import csv
import io
import logging
import secrets
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Literal

from fastapi import BackgroundTasks, Body, Depends, FastAPI, Header, HTTPException, Query
from fastapi.responses import FileResponse, StreamingResponse
from fastapi.staticfiles import StaticFiles
from sqlalchemy import String, cast, desc, func, or_, select
from sqlalchemy.orm import Session, selectinload

from app.config import get_settings
from app.connectors import REGISTRY, all_connectors, get_connector, load_connectors
from app.database import get_db, init_db
from app.models import ActorIndicator, Indicator, IngestionRun, Observation, ThreatActor, utcnow
from app.schemas import RecordsIn
from app.services import analytics
from app.services.stix import parse_stix_objects
from app.services.sync import _redact, next_run, run_connector, run_ingestion, start_scheduler, stop_scheduler

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
# httpx logs full request URLs at INFO, and some providers take the API key as a query parameter
logging.getLogger("httpx").setLevel(logging.WARNING)
STATIC_DIR = Path(__file__).parent / "static"
SOURCE_PATTERN = r"^[a-z0-9_\-]{2,64}$"


@asynccontextmanager
async def lifespan(app: FastAPI):
    init_db()
    load_connectors()
    start_scheduler()
    yield
    stop_scheduler()


app = FastAPI(
    title="Threat Actor Analytics",
    version="1.0.0",
    description="Aggregate, attribute and analyze threat actor intelligence from multiple providers.",
    lifespan=lifespan,
)


def require_api_key(x_api_key: str | None = Header(default=None)) -> None:
    expected = get_settings().app_api_key
    if expected and not secrets.compare_digest(x_api_key or "", expected):
        raise HTTPException(status_code=401, detail="Invalid or missing X-API-Key header")


# ---------------------------------------------------------------- serializers

def _iso(dt) -> str | None:
    return dt.isoformat() + "Z" if dt else None


def actor_summary(a: ThreatActor, indicators: int = 0) -> dict:
    return {
        "id": a.id, "name": a.name, "aliases": a.aliases, "country": a.country, "motivation": a.motivation,
        "sources": a.sources, "techniques": len(a.techniques or []), "malware": len(a.malware or []),
        "indicators": indicators, "first_seen": _iso(a.first_seen), "last_seen": _iso(a.last_seen),
    }


def indicator_out(i: Indicator) -> dict:
    return {
        "id": i.id, "type": i.type, "value": i.value, "malware": i.malware, "tags": i.tags,
        "confidence": i.confidence, "sources": i.sources, "enrichment": i.enrichment,
        "first_seen": _iso(i.first_seen), "last_seen": _iso(i.last_seen), "created_at": _iso(i.created_at),
        "actors": [{"id": l.actor.id, "name": l.actor.name, "method": l.method} for l in i.actor_links],
    }


def run_out(r: IngestionRun) -> dict:
    return {
        "id": r.id, "connector": r.connector, "status": r.status, "actors": r.actors, "indicators": r.indicators,
        "message": r.message, "started_at": _iso(r.started_at), "finished_at": _iso(r.finished_at),
    }


# ------------------------------------------------------------------- meta

@app.get("/health", tags=["meta"])
def health():
    return {"status": "ok"}


@app.get("/api/meta", tags=["meta"])
def meta():
    return {"auth_required": bool(get_settings().app_api_key), "version": app.version}


# ------------------------------------------------------------------ stats

@app.get("/api/stats/dashboard", tags=["analytics"])
def dashboard(days: int = Query(30, ge=7, le=365), db: Session = Depends(get_db)):
    return {
        "overview": analytics.overview(db),
        "top_actors": analytics.top_actors(db, limit=10, days=days),
        "trending_actors": analytics.trending_actors(db),
        "timeline": analytics.timeline(db, days=days),
        "indicator_types": analytics.indicator_types(db),
        "sources": analytics.by_source(db),
        "malware": analytics.top_malware(db),
        "techniques": analytics.top_techniques(db),
        "targeting": analytics.targeting(db),
        "attribution": analytics.attribution_methods(db),
    }


@app.get("/api/stats/overview", tags=["analytics"])
def stats_overview(db: Session = Depends(get_db)):
    return analytics.overview(db)


@app.get("/api/stats/timeline", tags=["analytics"])
def stats_timeline(days: int = Query(30, ge=1, le=365), actor_id: int | None = None, db: Session = Depends(get_db)):
    return analytics.timeline(db, days=days, actor_id=actor_id)


@app.get("/api/stats/techniques", tags=["analytics"])
def stats_techniques(limit: int = Query(25, ge=1, le=200), db: Session = Depends(get_db)):
    return analytics.top_techniques(db, limit=limit)


# ----------------------------------------------------------------- actors

@app.get("/api/actors", tags=["actors"])
def list_actors(
    q: str | None = None,
    source: str | None = None,
    sort: Literal["indicators", "name", "last_seen", "techniques"] = "indicators",
    limit: int = Query(50, ge=1, le=500),
    offset: int = Query(0, ge=0),
    db: Session = Depends(get_db),
):
    counts = (
        select(ActorIndicator.actor_id, func.count().label("n")).group_by(ActorIndicator.actor_id).subquery()
    )
    n = func.coalesce(counts.c.n, 0).label("n")
    stmt = select(ThreatActor, n).outerjoin(counts, counts.c.actor_id == ThreatActor.id)
    if q:
        like = f"%{q.lower()}%"
        stmt = stmt.where(or_(
            func.lower(ThreatActor.name).like(like),
            func.lower(cast(ThreatActor.aliases, String)).like(like),
            func.lower(cast(ThreatActor.malware, String)).like(like),
        ))
    if source:
        stmt = stmt.where(cast(ThreatActor.sources, String).like(f'%"{source}"%'))
    total = db.scalar(select(func.count()).select_from(stmt.subquery()))

    order = {
        "indicators": (desc(n), ThreatActor.name),
        "name": (ThreatActor.name,),
        "last_seen": (desc(ThreatActor.last_seen), ThreatActor.name),
        "techniques": (desc(func.length(cast(ThreatActor.techniques, String))), ThreatActor.name),
    }[sort]
    rows = db.execute(stmt.order_by(*order).limit(limit).offset(offset)).all()
    return {"total": total, "items": [actor_summary(a, count) for a, count in rows]}


@app.get("/api/actors/{actor_id}", tags=["actors"])
def get_actor(actor_id: int, db: Session = Depends(get_db)):
    actor = db.get(ThreatActor, actor_id)
    if not actor:
        raise HTTPException(404, "Actor not found")
    types = db.execute(
        select(Indicator.type, func.count())
        .join(ActorIndicator, ActorIndicator.indicator_id == Indicator.id)
        .where(ActorIndicator.actor_id == actor_id)
        .group_by(Indicator.type)
    ).all()
    methods = db.execute(
        select(ActorIndicator.method, func.count()).where(ActorIndicator.actor_id == actor_id).group_by(ActorIndicator.method)
    ).all()
    return {
        **actor_summary(actor, sum(c for _, c in types)),
        "description": actor.description,
        "target_sectors": actor.target_sectors,
        "target_countries": actor.target_countries,
        "techniques": actor.techniques,
        "malware": actor.malware,
        "references": actor.references,
        "indicator_types": [{"type": t, "count": c} for t, c in types],
        "attribution": [{"method": m, "count": c} for m, c in methods],
        "timeline": analytics.timeline(db, days=90, actor_id=actor_id),
        "similar": analytics.similar_actors(db, actor),
    }


# ------------------------------------------------------------- indicators

def _indicator_query(q, type, source, actor_id, malware, attributed):
    stmt = select(Indicator)
    if q:
        stmt = stmt.where(func.lower(Indicator.value).like(f"%{q.lower()}%"))
    if type:
        stmt = stmt.where(Indicator.type == type)
    if source:
        stmt = stmt.where(cast(Indicator.sources, String).like(f'%"{source}"%'))
    if malware:
        stmt = stmt.where(func.lower(Indicator.malware) == malware.lower())
    if actor_id:
        stmt = stmt.where(Indicator.actor_links.any(ActorIndicator.actor_id == actor_id))
    if attributed is not None:
        has_actor = Indicator.actor_links.any()
        stmt = stmt.where(has_actor if attributed else ~has_actor)
    return stmt


@app.get("/api/indicators", tags=["indicators"])
def list_indicators(
    q: str | None = None,
    type: str | None = None,
    source: str | None = None,
    actor_id: int | None = None,
    malware: str | None = None,
    attributed: bool | None = None,
    limit: int = Query(50, ge=1, le=500),
    offset: int = Query(0, ge=0),
    db: Session = Depends(get_db),
):
    stmt = _indicator_query(q, type, source, actor_id, malware, attributed)
    total = db.scalar(select(func.count()).select_from(stmt.subquery()))
    rows = db.scalars(
        stmt.options(selectinload(Indicator.actor_links).selectinload(ActorIndicator.actor))
        .order_by(desc(Indicator.last_seen), desc(Indicator.id))
        .limit(limit).offset(offset)
    ).all()
    return {"total": total, "items": [indicator_out(i) for i in rows]}


@app.get("/api/indicators/export", tags=["indicators"])
def export_indicators(
    format: Literal["csv", "txt"] = "csv",
    q: str | None = None,
    type: str | None = None,
    source: str | None = None,
    actor_id: int | None = None,
    malware: str | None = None,
    attributed: bool | None = None,
    limit: int = Query(10000, ge=1, le=100000),
    db: Session = Depends(get_db),
):
    """Export indicators as CSV, or as a plain-text blocklist (one value per line)."""
    stmt = _indicator_query(q, type, source, actor_id, malware, attributed)
    rows = db.scalars(
        stmt.options(selectinload(Indicator.actor_links).selectinload(ActorIndicator.actor))
        .order_by(desc(Indicator.last_seen)).limit(limit)
    ).all()
    buf = io.StringIO()
    if format == "txt":
        buf.write("\n".join(i.value for i in rows) + "\n")
        media, ext = "text/plain", "txt"
    else:
        writer = csv.writer(buf)
        writer.writerow(["type", "value", "actors", "malware", "confidence", "sources", "first_seen", "last_seen", "tags"])
        for i in rows:
            writer.writerow([
                i.type, i.value, ";".join(l.actor.name for l in i.actor_links), i.malware or "", i.confidence or "",
                ";".join(i.sources), _iso(i.first_seen) or "", _iso(i.last_seen) or "", ";".join(map(str, i.tags)),
            ])
        media, ext = "text/csv", "csv"
    return StreamingResponse(
        iter([buf.getvalue()]), media_type=media,
        headers={"Content-Disposition": f'attachment; filename="indicators.{ext}"'},
    )


@app.post("/api/indicators/{indicator_id}/enrich", tags=["indicators"], dependencies=[Depends(require_api_key)])
def enrich_indicator(indicator_id: int, db: Session = Depends(get_db)):
    """Look the indicator up in every configured provider that supports its type."""
    ind = db.get(Indicator, indicator_id)
    if not ind:
        raise HTTPException(404, "Indicator not found")
    enrichment, ran = dict(ind.enrichment or {}), []
    for connector in all_connectors(get_settings()):
        if not connector.configured or ind.type not in connector.enrich_types:
            continue
        try:
            res = connector.enrich(ind.type, ind.value)
        except Exception as exc:
            res = {"error": _redact(f"{type(exc).__name__}: {exc}")[:500]}
        res["checked_at"] = _iso(utcnow())
        enrichment[connector.name] = res
        ran.append(connector.name)
    if not ran:
        raise HTTPException(400, f"No configured provider can enrich indicators of type '{ind.type}'")
    ind.enrichment = enrichment
    db.commit()
    db.refresh(ind)
    return indicator_out(ind)


# ------------------------------------------------------------- connectors

@app.get("/api/connectors", tags=["connectors"])
def list_connectors(db: Session = Depends(get_db)):
    preferred = ["mitre_attack", "otx", "threatfox", "pulsedive", "virustotal", "abuseipdb"]
    connectors = sorted(
        all_connectors(get_settings()),
        key=lambda c: (preferred.index(c.name) if c.name in preferred else len(preferred), c.name == "taxii", c.name),
    )
    out = []
    for c in connectors:
        last = db.scalar(
            select(IngestionRun).where(IngestionRun.connector == c.name).order_by(desc(IngestionRun.started_at)).limit(1)
        )
        nr = next_run(c.name)
        out.append({
            "name": c.name, "title": c.title, "description": c.description, "homepage": c.homepage,
            "enabled": c.enabled, "supports_feed": c.supports_feed, "enrich_types": list(c.enrich_types),
            "required_env": [s.upper() for s in c.required_settings],
            "last_run": run_out(last) if last else None,
            "next_run": nr.isoformat() if nr else None,
        })
    return out


@app.post("/api/connectors/{name}/sync", tags=["connectors"], dependencies=[Depends(require_api_key)])
def sync_connector(name: str, background: BackgroundTasks):
    connector = get_connector(name, get_settings())
    if connector is None:
        raise HTTPException(404, "Unknown connector")
    if not connector.supports_feed:
        raise HTTPException(400, f"{connector.title} is enrichment-only")
    if not connector.enabled:
        raise HTTPException(400, f"{connector.title} is not configured; set {', '.join(s.upper() for s in connector.required_settings)}")
    background.add_task(run_connector, name)
    return {"status": "queued", "connector": name}


@app.get("/api/sources", tags=["connectors"])
def list_sources(db: Session = Depends(get_db)):
    """Every source name seen in the data (built-in connectors and pushed sources)."""
    names = set(REGISTRY) | set(db.scalars(select(Observation.source).distinct()))
    for sources in db.scalars(select(ThreatActor.sources)):
        names.update(sources or [])
    return sorted(names)


@app.get("/api/runs", tags=["connectors"])
def list_runs(connector: str | None = None, limit: int = Query(50, ge=1, le=500), db: Session = Depends(get_db)):
    stmt = select(IngestionRun).order_by(desc(IngestionRun.started_at)).limit(limit)
    if connector:
        stmt = stmt.where(IngestionRun.connector == connector)
    return [run_out(r) for r in db.scalars(stmt)]


# ----------------------------------------------------------- push ingest

def _check_source(source: str) -> None:
    if source in REGISTRY:
        raise HTTPException(400, f"'{source}' is reserved for the built-in connector; choose another source name")


@app.post("/api/ingest/records", tags=["ingest"], dependencies=[Depends(require_api_key)])
def ingest_records(payload: RecordsIn):
    """Push actors and indicators from any tool or provider in the native JSON format."""
    _check_source(payload.source)
    result = payload.to_result()
    return run_ingestion(payload.source, lambda db: result)


@app.post("/api/ingest/stix", tags=["ingest"], dependencies=[Depends(require_api_key)])
def ingest_stix(
    bundle: dict = Body(..., description="A STIX 2.1 bundle"),
    source: str = Query("stix_upload", pattern=SOURCE_PATTERN),
):
    """Push a STIX 2.1 bundle (intrusion-set, threat-actor, indicator, relationship...)."""
    _check_source(source)
    if bundle.get("type") != "bundle" or not isinstance(bundle.get("objects"), list):
        raise HTTPException(422, "Body must be a STIX 2.1 bundle with an 'objects' array")
    result = parse_stix_objects(bundle["objects"])
    return run_ingestion(source, lambda db: result)


# ---------------------------------------------------------------- web UI

app.mount("/static", StaticFiles(directory=STATIC_DIR), name="static")


@app.get("/", include_in_schema=False)
def index():
    return FileResponse(STATIC_DIR / "index.html")
