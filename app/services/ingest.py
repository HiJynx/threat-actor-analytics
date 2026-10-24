"""Normalizes connector output into the database: de-duplicates indicators, merges
actors across providers by name/alias, and links indicators to actors."""

import hashlib
import re
from collections import defaultdict

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.config import get_settings
from app.connectors.base import (
    INDICATOR_TYPES,
    ActorRecord,
    FetchResult,
    IndicatorRecord,
    normalize_indicator_type,
    normalize_indicator_value,
)
from app.models import ActorIndicator, Indicator, Observation, ThreatActor, utcnow

IGNORED_ACTOR_KEYS = {"", "unknown", "none", "na", "unattributed", "other", "null", "notattributed"}
LINK_PRIORITY = {"malware": 1, "tag": 2, "reported": 3}
COMMIT_EVERY = 500


def actor_key(name: str | None) -> str:
    return re.sub(r"[^a-z0-9]", "", (name or "").lower())


def _merge(existing: list | None, new) -> list:
    out, seen = list(existing or []), {str(x).lower() for x in existing or []}
    for item in new or []:
        if item and str(item).lower() not in seen:
            seen.add(str(item).lower())
            out.append(item)
    return out


def _min(a, b):
    return b if a is None else a if b is None else min(a, b)


def _max(a, b):
    return b if a is None else a if b is None else max(a, b)


class ActorIndex:
    """In-memory lookup of actors by normalized name/alias and by malware family."""

    def __init__(self, db: Session):
        self.by_name: dict[str, ThreatActor] = {}
        self.by_key: dict[str, ThreatActor] = {}  # names and aliases
        self._malware: dict[str, list[ThreatActor]] | None = None
        for actor in db.scalars(select(ThreatActor)):
            self.add(actor)

    def add(self, actor: ThreatActor) -> None:
        self.by_name[actor_key(actor.name)] = actor
        for name in [actor.name, *(actor.aliases or [])]:
            key = actor_key(name)
            if len(key) >= 2:
                self.by_key.setdefault(key, actor)
        self._malware = None

    def find(self, *names: str) -> ThreatActor | None:
        keys = [actor_key(n) for n in names]
        for index in (self.by_name, self.by_key):  # exact names win over aliases
            for key in keys:
                if key in index:
                    return index[key]
        return None

    @property
    def malware_map(self) -> dict[str, list[ThreatActor]]:
        if self._malware is None:
            mapping: dict[str, list[ThreatActor]] = defaultdict(list)
            for actor in {id(a): a for a in self.by_key.values()}.values():
                for mw in actor.malware or []:
                    mapping[actor_key(mw)].append(actor)
            self._malware = dict(mapping)
        return self._malware


def upsert_actor(
    db: Session, index: ActorIndex, rec: ActorRecord, source: str, profiled: set[int] | None = None
) -> ThreatActor | None:
    """Create or merge an actor. ``profiled`` tracks actors that already received a full
    profile (one with a description) in this batch."""
    name = (rec.name or "").strip()
    if actor_key(name) in IGNORED_ACTOR_KEYS or len(actor_key(name)) < 2:
        return None

    actor = index.by_name.get(actor_key(name)) or index.find(name, *rec.aliases)
    # Two full profiles with different names in one batch are distinct actors even when
    # they share an alias (ATT&CK lists "LuminousMoth" as a Mustang Panda alias and as a group).
    if (
        actor is not None and profiled is not None and rec.description
        and id(actor) in profiled and actor_key(actor.name) != actor_key(name)
    ):
        actor = None
    is_new = actor is None
    if is_new:
        actor = ThreatActor(
            name=name[:255], aliases=[], description="", target_sectors=[], target_countries=[],
            techniques=[], malware=[], sources=[], references=[],
        )
        db.add(actor)
    index_size = (len(actor.aliases or []), len(actor.malware or []))

    own_key = actor_key(actor.name)
    actor.aliases = [a for a in _merge(actor.aliases, [name, *rec.aliases]) if actor_key(a) != own_key]
    if rec.description and not actor.description:
        actor.description = rec.description
    actor.country = actor.country or (rec.country[:64] if rec.country else None)
    actor.motivation = actor.motivation or (rec.motivation[:128] if rec.motivation else None)
    actor.target_sectors = _merge(actor.target_sectors, rec.target_sectors)
    actor.target_countries = _merge(actor.target_countries, rec.target_countries)
    actor.malware = _merge(actor.malware, rec.malware)
    actor.references = _merge(actor.references, rec.references)
    actor.sources = _merge(actor.sources, [source])

    known = {t["id"] for t in actor.techniques or []}
    new_techniques = []
    for t in rec.techniques:
        if t.get("id") and t["id"] not in known:
            known.add(t["id"])
            new_techniques.append({"id": t["id"], "name": t.get("name", "")})
    if new_techniques:
        actor.techniques = list(actor.techniques or []) + new_techniques

    actor.first_seen = _min(actor.first_seen, rec.first_seen)
    actor.last_seen = _max(actor.last_seen, rec.last_seen)
    if is_new or index_size != (len(actor.aliases), len(actor.malware)):
        index.add(actor)
    if profiled is not None and rec.description:
        profiled.add(id(actor))
    return actor


class IndicatorIngest:
    def __init__(self, db: Session, index: ActorIndex, source: str):
        self.db, self.index, self.source = db, index, source
        self.max_malware_actors = get_settings().max_actors_per_malware_link
        self.cache: dict[str, Indicator] = {}
        self.observed: set[tuple[str, object]] = set()
        self.linked: set[tuple[int, int]] = set()

    def add(self, rec: IndicatorRecord) -> bool:
        itype = normalize_indicator_type(rec.type) or (rec.type if rec.type in INDICATOR_TYPES else None)
        value = normalize_indicator_value(itype, rec.value) if itype else None
        if not value:
            return False
        if itype in ("ipv4", "ipv6"):
            itype = "ipv6" if ":" in value else "ipv4"

        key = hashlib.sha256(f"{itype}|{value}".encode()).hexdigest()
        ind = self.cache.get(key)
        if ind is None:
            ind = self.db.scalar(select(Indicator).where(Indicator.key == key))
            if ind is None:
                ind = Indicator(key=key, type=itype, value=value, tags=[], sources=[], enrichment={})
                self.db.add(ind)
            self.cache[key] = ind

        if rec.malware and not ind.malware:
            ind.malware = rec.malware[:255]
        ind.tags = _merge(ind.tags, rec.tags)[:50]
        if rec.confidence is not None:
            ind.confidence = max(ind.confidence or 0, int(rec.confidence))
        ind.sources = _merge(ind.sources, [self.source])
        ind.first_seen = _min(ind.first_seen, rec.first_seen or rec.last_seen)
        ind.last_seen = _max(ind.last_seen, rec.last_seen or rec.first_seen)

        self._observe(ind, key, (rec.first_seen or rec.last_seen or utcnow()).date())
        for actor, method in self._attribute(rec):
            self._link(ind, actor, method)
        return True

    def _observe(self, ind: Indicator, key: str, day) -> None:
        if (key, day) in self.observed:
            return
        self.observed.add((key, day))
        if ind.id is not None and self.db.scalar(
            select(Observation.id).where(
                Observation.indicator_id == ind.id,
                Observation.source == self.source,
                Observation.observed_on == day,
            )
        ):
            return
        self.db.add(Observation(indicator=ind, source=self.source, observed_on=day))

    def _attribute(self, rec: IndicatorRecord):
        """Yield (actor, method), strongest evidence first."""
        for name in rec.actors:
            actor = upsert_actor(self.db, self.index, ActorRecord(name=name), self.source)
            if actor:
                yield actor, "reported"
        malware_keys = self.index.malware_map
        for tag in rec.tags:
            key = actor_key(tag)
            # skip short tags and tags that are really malware names (e.g. "Snake")
            if len(key) >= 5 and key not in malware_keys:
                actor = self.index.by_key.get(key)
                if actor:
                    yield actor, "tag"
        if rec.malware:
            candidates = malware_keys.get(actor_key(rec.malware), [])
            if 0 < len(candidates) <= self.max_malware_actors:
                for actor in candidates:
                    yield actor, "malware"

    def _link(self, ind: Indicator, actor: ThreatActor, method: str) -> None:
        pair = (id(ind), id(actor))
        if pair in self.linked:
            return
        self.linked.add(pair)
        if ind.id is not None and actor.id is not None:
            existing = self.db.get(ActorIndicator, (actor.id, ind.id))
            if existing:
                if LINK_PRIORITY[method] > LINK_PRIORITY.get(existing.method, 0):
                    existing.method = method
                return
        self.db.add(ActorIndicator(actor=actor, indicator=ind, method=method, source=self.source))


def ingest_result(db: Session, result: FetchResult, source: str) -> tuple[int, int]:
    """Store a FetchResult. Returns (actors_upserted, indicators_upserted)."""
    index = ActorIndex(db)
    profiled: set[int] = set()
    n_actors = sum(1 for rec in result.actors if upsert_actor(db, index, rec, source, profiled))
    db.commit()

    ingest = IndicatorIngest(db, index, source)
    n_indicators = 0
    for i, rec in enumerate(result.indicators, 1):
        n_indicators += ingest.add(rec)
        if i % COMMIT_EVERY == 0:
            db.commit()
    db.commit()
    return n_actors, n_indicators
