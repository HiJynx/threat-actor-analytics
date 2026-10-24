"""Request bodies for the push-ingest API (/api/ingest/records)."""

from datetime import datetime

from pydantic import BaseModel, Field

from app.connectors.base import ActorRecord, FetchResult, IndicatorRecord, parse_dt


class TechniqueIn(BaseModel):
    id: str = Field(examples=["T1566"])
    name: str = ""


class ActorIn(BaseModel):
    name: str = Field(min_length=2, max_length=255, examples=["APT28"])
    aliases: list[str] = []
    description: str = ""
    country: str | None = None
    motivation: str | None = None
    target_sectors: list[str] = []
    target_countries: list[str] = []
    techniques: list[TechniqueIn] = []
    malware: list[str] = []
    references: list[str] = []
    first_seen: datetime | None = None
    last_seen: datetime | None = None


class IndicatorIn(BaseModel):
    type: str = Field(examples=["ipv4"], description="ipv4, ipv6, domain, url, md5, sha1, sha256, email or cve")
    value: str = Field(min_length=1, max_length=4096)
    actors: list[str] = []
    malware: str | None = None
    tags: list[str] = []
    confidence: int | None = Field(default=None, ge=0, le=100)
    first_seen: datetime | None = None
    last_seen: datetime | None = None


class RecordsIn(BaseModel):
    source: str = Field(pattern=r"^[a-z0-9_\-]{2,64}$", examples=["internal_soc"])
    actors: list[ActorIn] = []
    indicators: list[IndicatorIn] = []

    def to_result(self) -> FetchResult:
        def actor(a: ActorIn) -> ActorRecord:
            data = a.model_dump()
            data["first_seen"], data["last_seen"] = parse_dt(a.first_seen), parse_dt(a.last_seen)
            return ActorRecord(**data)

        def indicator(i: IndicatorIn) -> IndicatorRecord:
            data = i.model_dump()
            data["first_seen"], data["last_seen"] = parse_dt(i.first_seen), parse_dt(i.last_seen)
            return IndicatorRecord(**data)

        return FetchResult(actors=[actor(a) for a in self.actors], indicators=[indicator(i) for i in self.indicators])
