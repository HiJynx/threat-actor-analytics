from collections import Counter
from datetime import timedelta

from sqlalchemy import desc, distinct, func, select
from sqlalchemy.orm import Session

from app.models import ActorIndicator, Indicator, IngestionRun, Observation, ThreatActor, utcnow


def _count(db: Session, stmt) -> int:
    return db.scalar(stmt) or 0


def overview(db: Session) -> dict:
    now = utcnow()
    last_run = db.scalar(select(IngestionRun).order_by(desc(IngestionRun.started_at)).limit(1))
    active_30d = (
        select(func.count(distinct(ActorIndicator.actor_id)))
        .join(Indicator, Indicator.id == ActorIndicator.indicator_id)
        .where(Indicator.last_seen >= now - timedelta(days=30))
    )
    return {
        "actors": _count(db, select(func.count(ThreatActor.id))),
        "indicators": _count(db, select(func.count(Indicator.id))),
        "attributed_indicators": _count(db, select(func.count(distinct(ActorIndicator.indicator_id)))),
        "active_actors_30d": _count(db, active_30d),
        "new_indicators_24h": _count(db, select(func.count(Indicator.id)).where(Indicator.created_at >= now - timedelta(days=1))),
        "new_indicators_7d": _count(db, select(func.count(Indicator.id)).where(Indicator.created_at >= now - timedelta(days=7))),
        "sources": _count(db, select(func.count(distinct(Observation.source)))),
        "last_run": {
            "connector": last_run.connector, "status": last_run.status,
            "started_at": last_run.started_at.isoformat() + "Z",
        } if last_run else None,
    }


def top_actors(db: Session, limit: int = 10, days: int | None = None) -> list[dict]:
    n = func.count(distinct(ActorIndicator.indicator_id)).label("indicators")
    stmt = (
        select(ThreatActor.id, ThreatActor.name, n)
        .join(ActorIndicator, ActorIndicator.actor_id == ThreatActor.id)
        .group_by(ThreatActor.id, ThreatActor.name)
        .order_by(desc(n))
        .limit(limit)
    )
    if days:
        stmt = stmt.join(Observation, Observation.indicator_id == ActorIndicator.indicator_id).where(
            Observation.observed_on >= utcnow().date() - timedelta(days=days)
        )
    return [{"id": r.id, "name": r.name, "indicators": r.indicators} for r in db.execute(stmt)]


def trending_actors(db: Session, window: int = 7, limit: int = 10) -> list[dict]:
    """Actors whose observed indicator volume grew most vs. the previous window."""
    today = utcnow().date()

    def counts(start, end) -> dict[int, int]:
        stmt = (
            select(ActorIndicator.actor_id, func.count(distinct(Observation.indicator_id)))
            .join(Observation, Observation.indicator_id == ActorIndicator.indicator_id)
            .where(Observation.observed_on > start, Observation.observed_on <= end)
            .group_by(ActorIndicator.actor_id)
        )
        return dict(db.execute(stmt).all())

    current = counts(today - timedelta(days=window), today)
    previous = counts(today - timedelta(days=2 * window), today - timedelta(days=window))
    names = dict(db.execute(select(ThreatActor.id, ThreatActor.name).where(ThreatActor.id.in_(current))).all())
    rows = [
        {"id": aid, "name": names.get(aid, "?"), "current": c, "previous": previous.get(aid, 0),
         "change": c - previous.get(aid, 0)}
        for aid, c in current.items()
    ]
    return sorted(rows, key=lambda r: (r["change"], r["current"]), reverse=True)[:limit]


def indicator_types(db: Session) -> list[dict]:
    rows = db.execute(select(Indicator.type, func.count(Indicator.id)).group_by(Indicator.type).order_by(desc(func.count(Indicator.id))))
    return [{"type": t, "count": c} for t, c in rows]


def timeline(db: Session, days: int = 30, actor_id: int | None = None) -> list[dict]:
    start = utcnow().date() - timedelta(days=days - 1)
    stmt = (
        select(Observation.observed_on, func.count(distinct(Observation.indicator_id)))
        .where(Observation.observed_on >= start)
        .group_by(Observation.observed_on)
    )
    if actor_id:
        stmt = stmt.join(ActorIndicator, ActorIndicator.indicator_id == Observation.indicator_id).where(
            ActorIndicator.actor_id == actor_id
        )
    counts = {str(d): c for d, c in db.execute(stmt)}
    return [{"date": str(start + timedelta(days=i)), "count": counts.get(str(start + timedelta(days=i)), 0)} for i in range(days)]


def by_source(db: Session) -> list[dict]:
    n = func.count(distinct(Observation.indicator_id))
    rows = db.execute(select(Observation.source, n).group_by(Observation.source).order_by(desc(n)))
    return [{"source": s, "count": c} for s, c in rows]


def top_malware(db: Session, limit: int = 10) -> list[dict]:
    n = func.count(Indicator.id)
    rows = db.execute(
        select(Indicator.malware, n).where(Indicator.malware.is_not(None)).group_by(Indicator.malware).order_by(desc(n)).limit(limit)
    )
    return [{"malware": m, "count": c} for m, c in rows]


def attribution_methods(db: Session) -> list[dict]:
    rows = db.execute(select(ActorIndicator.method, func.count()).group_by(ActorIndicator.method))
    return [{"method": m, "count": c} for m, c in rows]


def top_techniques(db: Session, limit: int = 15) -> list[dict]:
    counter, names = Counter(), {}
    for techniques in db.scalars(select(ThreatActor.techniques)):
        for t in techniques or []:
            counter[t["id"]] += 1
            names.setdefault(t["id"], t.get("name", ""))
    return [{"id": tid, "name": names[tid], "actors": c} for tid, c in counter.most_common(limit)]


def targeting(db: Session, limit: int = 12) -> dict:
    sectors, countries = Counter(), Counter()
    for s, c in db.execute(select(ThreatActor.target_sectors, ThreatActor.target_countries)):
        sectors.update(x for x in s or [] if x)
        countries.update(x for x in c or [] if x)
    return {
        "sectors": [{"name": k, "actors": v} for k, v in sectors.most_common(limit)],
        "countries": [{"name": k, "actors": v} for k, v in countries.most_common(limit)],
    }


def similar_actors(db: Session, actor: ThreatActor, limit: int = 6) -> list[dict]:
    """Rank other actors by Jaccard similarity of ATT&CK techniques plus shared malware."""
    mine_t = {t["id"] for t in actor.techniques or []}
    mine_m = {m.lower() for m in actor.malware or []}
    if not mine_t and not mine_m:
        return []
    scored = []
    for other in db.scalars(select(ThreatActor).where(ThreatActor.id != actor.id)):
        theirs_t = {t["id"] for t in other.techniques or []}
        theirs_m = {m.lower() for m in other.malware or []}
        union = mine_t | theirs_t
        jaccard = len(mine_t & theirs_t) / len(union) if union else 0.0
        shared_m = sorted(m for m in other.malware or [] if m.lower() in mine_m)
        score = jaccard + 0.05 * len(shared_m)
        if score > 0:
            scored.append({
                "id": other.id, "name": other.name, "score": round(score, 3),
                "shared_techniques": len(mine_t & theirs_t), "shared_malware": shared_m[:8],
            })
    return sorted(scored, key=lambda r: r["score"], reverse=True)[:limit]
