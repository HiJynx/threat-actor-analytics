"""Minimal STIX 2.1 -> normalized records mapper (used by the TAXII connector and the
/api/ingest/stix push endpoint)."""

import re
from collections import defaultdict

from app.connectors.base import ActorRecord, FetchResult, IndicatorRecord, parse_dt

ACTOR_TYPES = ("intrusion-set", "threat-actor")

# matches comparisons such as  ipv4-addr:value = '1.2.3.4'  or  file:hashes.'SHA-256' = '...'
_COMPARISON = re.compile(r"([a-z0-9-]+):([A-Za-z0-9_.'\-]+)\s*=\s*'((?:[^'\\]|\\.)*)'")
_PATH_TYPES = {
    ("ipv4-addr", "value"): "ipv4",
    ("ipv6-addr", "value"): "ipv6",
    ("domain-name", "value"): "domain",
    ("url", "value"): "url",
    ("email-addr", "value"): "email",
}
_HASH_TYPES = {"md5": "md5", "sha1": "sha1", "sha256": "sha256"}


def pattern_iocs(pattern: str | None):
    for obj, path, value in _COMPARISON.findall(pattern or ""):
        path = path.replace("'", "").lower()
        if obj == "file" and path.startswith("hashes."):
            itype = _HASH_TYPES.get(path.split(".", 1)[1].replace("-", ""))
        else:
            itype = _PATH_TYPES.get((obj, path))
        if itype:
            yield itype, value.replace("\\'", "'")


def _technique_id(obj: dict) -> str:
    for ref in obj.get("external_references", []):
        if ref.get("source_name") == "mitre-attack" and ref.get("external_id"):
            return ref["external_id"]
    return obj.get("name", "")


def parse_stix_objects(objects: list[dict]) -> FetchResult:
    by_id = {o["id"]: o for o in objects if isinstance(o, dict) and o.get("id")}
    actor_ids = {oid for oid, o in by_id.items() if o.get("type") in ACTOR_TYPES}
    relationships = [o for o in by_id.values() if o.get("type") == "relationship"]

    techniques, malware = defaultdict(dict), defaultdict(set)
    sectors, countries = defaultdict(set), defaultdict(set)
    indicator_actors, indicator_malware = defaultdict(set), {}
    campaign_actors = defaultdict(set)

    for rel in relationships:
        if rel.get("relationship_type") == "attributed-to" and rel.get("target_ref") in actor_ids:
            campaign_actors[rel.get("source_ref")].add(rel["target_ref"])

    for rel in relationships:
        rtype, src_id, tgt_id = rel.get("relationship_type"), rel.get("source_ref"), rel.get("target_ref")
        src, tgt = by_id.get(src_id), by_id.get(tgt_id)
        if not src or not tgt:
            continue
        if src_id in actor_ids:
            if rtype == "uses" and tgt["type"] == "attack-pattern":
                tid = _technique_id(tgt)
                techniques[src_id][tid] = {"id": tid, "name": tgt.get("name", "")}
            elif rtype == "uses" and tgt["type"] in ("malware", "tool"):
                malware[src_id].add(tgt.get("name"))
            elif rtype == "targets" and tgt["type"] == "identity":
                sectors[src_id].update(tgt.get("sectors") or [])
            elif rtype == "targets" and tgt["type"] == "location":
                countries[src_id].add(tgt.get("country") or tgt.get("name"))
        if src["type"] == "indicator" and rtype == "indicates":
            if tgt_id in actor_ids:
                indicator_actors[src_id].add(tgt_id)
            elif tgt["type"] == "campaign":
                indicator_actors[src_id].update(campaign_actors[tgt_id])
            elif tgt["type"] == "malware":
                indicator_malware[src_id] = tgt.get("name")

    result = FetchResult()
    for aid in actor_ids:
        a = by_id[aid]
        result.actors.append(
            ActorRecord(
                name=a.get("name", ""),
                aliases=[x for x in a.get("aliases", []) if x != a.get("name")],
                description=a.get("description", ""),
                motivation=a.get("primary_motivation"),
                target_sectors=sorted(s for s in sectors[aid] if s),
                target_countries=sorted(c for c in countries[aid] if c),
                techniques=list(techniques[aid].values()),
                malware=sorted(m for m in malware[aid] if m),
                references=[r["url"] for r in a.get("external_references", []) if r.get("url")],
                first_seen=parse_dt(a.get("first_seen") or a.get("created")),
                last_seen=parse_dt(a.get("last_seen") or a.get("modified")),
            )
        )

    for oid, o in by_id.items():
        if o.get("type") != "indicator":
            continue
        actors = [by_id[a]["name"] for a in indicator_actors[oid] if by_id[a].get("name")]
        tags = list(o.get("labels") or []) + list(o.get("indicator_types") or [])
        for itype, value in pattern_iocs(o.get("pattern")):
            result.indicators.append(
                IndicatorRecord(
                    type=itype,
                    value=value,
                    actors=actors,
                    malware=indicator_malware.get(oid),
                    tags=tags,
                    confidence=o.get("confidence"),
                    first_seen=parse_dt(o.get("valid_from") or o.get("created")),
                    last_seen=parse_dt(o.get("modified")),
                )
            )
    return result
