"""Runs connectors (on demand or on a schedule) and records each ingestion run."""

import logging
import threading
from collections import defaultdict
from collections.abc import Callable
from datetime import datetime, timedelta, timezone

from apscheduler.schedulers.background import BackgroundScheduler
from sqlalchemy import desc, func, select
from sqlalchemy.orm import Session

from app.config import get_settings
from app.connectors import all_connectors, get_connector
from app.connectors.base import FetchContext, FetchResult
from app.database import SessionLocal
from app.models import ActorIndicator, IngestionRun, ThreatActor, utcnow
from app.services.ingest import ingest_result

log = logging.getLogger(__name__)
_locks: dict[str, threading.Lock] = defaultdict(threading.Lock)
_scheduler: BackgroundScheduler | None = None


def _redact(message: str) -> str:
    """Strip API keys from error text (e.g. keys passed as URL query parameters)."""
    settings = get_settings()
    for field, value in settings.model_dump().items():
        if isinstance(value, str) and len(value) >= 8 and field.endswith(("_key", "_password", "_value")):
            message = message.replace(value, "***")
    return message


def known_actor_names(db: Session, limit: int = 500) -> list[str]:
    n = func.count(ActorIndicator.indicator_id).label("n")
    rows = db.execute(
        select(ThreatActor.name, n)
        .outerjoin(ActorIndicator)
        .group_by(ThreatActor.id, ThreatActor.name, ThreatActor.updated_at)
        .order_by(desc(n), desc(ThreatActor.updated_at))
        .limit(limit)
    )
    return [r.name for r in rows]


def last_success(db: Session, source: str) -> datetime | None:
    return db.scalar(
        select(func.max(IngestionRun.started_at)).where(
            IngestionRun.connector == source, IngestionRun.status == "success"
        )
    )


def run_ingestion(source: str, produce: Callable[[Session], FetchResult]) -> dict:
    """Create an IngestionRun, call produce(db) for records, store them, finish the run."""
    lock = _locks[source]
    if not lock.acquire(blocking=False):
        return {"connector": source, "status": "skipped", "message": "A run is already in progress"}
    try:
        with SessionLocal() as db:
            run = IngestionRun(connector=source, status="running")
            db.add(run)
            db.commit()
            try:
                result = produce(db)
                run.actors, run.indicators = ingest_result(db, result, source)
                run.status = "success"
                run.message = f"Received {len(result.actors)} actor and {len(result.indicators)} indicator records"
            except Exception as exc:
                db.rollback()
                run.status = "error"
                run.message = _redact(f"{type(exc).__name__}: {exc}")[:2000]
                log.error("Ingestion from %s failed: %s", source, run.message)
                log.debug("Traceback for %s failure", source, exc_info=True)
            run.finished_at = utcnow()
            db.commit()
            return {
                "id": run.id, "connector": source, "status": run.status, "actors": run.actors,
                "indicators": run.indicators, "message": run.message,
            }
    finally:
        lock.release()


def run_connector(name: str) -> dict:
    connector = get_connector(name, get_settings())
    if connector is None or not connector.supports_feed:
        raise ValueError(f"Unknown or non-feed connector: {name}")
    if not connector.enabled:
        return {"connector": name, "status": "skipped", "message": "Connector is not configured"}

    def produce(db: Session) -> FetchResult:
        ctx = FetchContext(since=last_success(db, name), known_actors=known_actor_names(db))
        return connector.fetch(ctx)

    return run_ingestion(name, produce)


def start_scheduler() -> None:
    global _scheduler
    settings = get_settings()
    _scheduler = BackgroundScheduler(timezone="UTC")
    now = datetime.now(timezone.utc)
    interval = timedelta(minutes=settings.sync_interval_minutes)

    feeds = [c for c in all_connectors(settings) if c.supports_feed and c.enabled]
    # ATT&CK first: its actor profiles make later malware/tag attribution possible.
    feeds.sort(key=lambda c: c.name != "mitre_attack")

    with SessionLocal() as db:
        for i, connector in enumerate(feeds):
            job_kwargs = {}
            last = last_success(db, connector.name)
            if settings.sync_on_startup and (last is None or utcnow() - last > interval):
                delay = 5 if i == 0 else 60 + i * 20
                job_kwargs["next_run_time"] = now + timedelta(seconds=delay)
            _scheduler.add_job(
                run_connector, "interval", minutes=settings.sync_interval_minutes,
                args=[connector.name], id=connector.name, max_instances=1, coalesce=True, **job_kwargs,
            )
            log.info("Scheduled connector %s every %s min", connector.name, settings.sync_interval_minutes)
    _scheduler.start()


def stop_scheduler() -> None:
    if _scheduler:
        _scheduler.shutdown(wait=False)


def next_run(name: str) -> datetime | None:
    job = _scheduler.get_job(name) if _scheduler else None
    return job.next_run_time if job else None
