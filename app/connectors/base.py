"""Connector framework.

A connector turns a provider's API into normalized ``ActorRecord`` / ``IndicatorRecord``
objects. The ingestion service handles de-duplication, alias merging, attribution
and storage, so connectors only need to fetch and map fields.

To add a provider, drop a new module in ``app/connectors/`` (see README):

    from app.connectors import register
    from app.connectors.base import BaseConnector, FetchContext, FetchResult

    @register
    class MyProvider(BaseConnector):
        name = "myprovider"
        title = "My Provider"
        required_settings = ("myprovider_api_key",)

        def fetch(self, ctx: FetchContext) -> FetchResult:
            ...
"""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass, field
from datetime import datetime, timezone

import httpx
from dateutil import parser as dateparser

from app.config import Settings

INDICATOR_TYPES = ("ipv4", "ipv6", "domain", "url", "md5", "sha1", "sha256", "email", "cve")

_TYPE_ALIASES = {
    "ip": "ipv4", "ipv4": "ipv4", "ipv4-addr": "ipv4", "ip:port": "ipv4", "ipv6": "ipv6", "ipv6-addr": "ipv6",
    "domain": "domain", "hostname": "domain", "domain-name": "domain", "fqdn": "domain",
    "url": "url", "uri": "url",
    "md5": "md5", "md5_hash": "md5", "filehash-md5": "md5",
    "sha1": "sha1", "sha-1": "sha1", "sha1_hash": "sha1", "filehash-sha1": "sha1",
    "sha256": "sha256", "sha-256": "sha256", "sha256_hash": "sha256", "filehash-sha256": "sha256",
    "email": "email", "email-addr": "email",
    "cve": "cve",
}


def normalize_indicator_type(raw: str | None) -> str | None:
    if not raw:
        return None
    return _TYPE_ALIASES.get(raw.strip().lower())


def normalize_indicator_value(itype: str, value: str) -> str | None:
    """Canonicalize a value; returns None when it is not valid for its type."""
    value = (value or "").strip()
    if not value:
        return None
    if itype in ("ipv4", "ipv6"):
        # ThreatFox style "1.2.3.4:443" and "[::1]:443"
        if itype == "ipv4" and value.count(":") == 1:
            value = value.split(":", 1)[0]
        value = value.strip("[]")
        try:
            ip = ipaddress.ip_address(value.split("]")[0])
        except ValueError:
            return None
        return str(ip)
    if itype in ("domain", "email", "md5", "sha1", "sha256"):
        value = value.lower().rstrip(".")
        if itype == "md5" and not re.fullmatch(r"[0-9a-f]{32}", value):
            return None
        if itype == "sha1" and not re.fullmatch(r"[0-9a-f]{40}", value):
            return None
        if itype == "sha256" and not re.fullmatch(r"[0-9a-f]{64}", value):
            return None
        return value
    if itype == "cve":
        return value.upper()
    return value


def parse_dt(value) -> datetime | None:
    """Parse ISO strings, '2024-01-01 10:00:00 UTC', or epoch seconds into naive UTC."""
    if value in (None, "", 0):
        return None
    try:
        if isinstance(value, datetime):
            dt = value
        elif isinstance(value, (int, float)) or (isinstance(value, str) and value.isdigit()):
            dt = datetime.fromtimestamp(float(value), tz=timezone.utc)
        else:
            dt = dateparser.parse(str(value))
    except (ValueError, OverflowError, TypeError):
        return None
    if dt.tzinfo is not None:
        dt = dt.astimezone(timezone.utc).replace(tzinfo=None)
    return dt


@dataclass
class ActorRecord:
    name: str
    aliases: list[str] = field(default_factory=list)
    description: str = ""
    country: str | None = None
    motivation: str | None = None
    target_sectors: list[str] = field(default_factory=list)
    target_countries: list[str] = field(default_factory=list)
    techniques: list[dict] = field(default_factory=list)  # {"id": "T1566", "name": "Phishing"}
    malware: list[str] = field(default_factory=list)
    references: list[str] = field(default_factory=list)
    first_seen: datetime | None = None
    last_seen: datetime | None = None


@dataclass
class IndicatorRecord:
    type: str
    value: str
    actors: list[str] = field(default_factory=list)  # actor names attributed by the provider
    malware: str | None = None
    tags: list[str] = field(default_factory=list)
    confidence: int | None = None
    first_seen: datetime | None = None
    last_seen: datetime | None = None


@dataclass
class FetchResult:
    actors: list[ActorRecord] = field(default_factory=list)
    indicators: list[IndicatorRecord] = field(default_factory=list)


@dataclass
class FetchContext:
    since: datetime | None = None  # start time of the last successful run (naive UTC)
    known_actors: list[str] = field(default_factory=list)  # actor names, most-active first


class ConnectorError(Exception):
    pass


class BaseConnector:
    name: str = ""
    title: str = ""
    description: str = ""
    homepage: str = ""
    required_settings: tuple[str, ...] = ()
    supports_feed: bool = True  # implements fetch()
    enrich_types: tuple[str, ...] = ()  # indicator types enrich() supports

    def __init__(self, settings: Settings):
        self.settings = settings

    @property
    def configured(self) -> bool:
        return all(getattr(self.settings, s, None) for s in self.required_settings)

    @property
    def enabled(self) -> bool:
        return self.configured

    def client(self, headers: dict | None = None, **kwargs) -> httpx.Client:
        return httpx.Client(
            timeout=self.settings.http_timeout,
            headers={"User-Agent": "threat-actor-analytics/1.0", **(headers or {})},
            follow_redirects=True,
            **kwargs,
        )

    def fetch(self, ctx: FetchContext) -> FetchResult:
        raise NotImplementedError

    def enrich(self, indicator_type: str, value: str) -> dict:
        raise NotImplementedError
