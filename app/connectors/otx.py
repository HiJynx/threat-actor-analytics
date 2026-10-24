from datetime import timedelta

from app.connectors import register
from app.connectors.base import (
    ActorRecord,
    BaseConnector,
    FetchContext,
    FetchResult,
    IndicatorRecord,
    normalize_indicator_type,
    parse_dt,
)
from app.models import utcnow


@register
class OTXConnector(BaseConnector):
    name = "otx"
    title = "AlienVault OTX (LevelBlue)"
    description = "Community threat pulses with adversary attribution, ATT&CK IDs and IOCs."
    homepage = "https://otx.alienvault.com/"
    required_settings = ("otx_api_key",)
    enrich_types = ("ipv4", "ipv6", "domain", "url", "md5", "sha1", "sha256")

    BASE = "https://otx.alienvault.com/api/v1"

    def _http(self):
        return self.client(headers={"X-OTX-API-KEY": self.settings.otx_api_key})

    def fetch(self, ctx: FetchContext) -> FetchResult:
        since = ctx.since or utcnow() - timedelta(days=self.settings.otx_lookback_days)
        url = f"{self.BASE}/pulses/subscribed"
        params = {"limit": 50, "modified_since": since.strftime("%Y-%m-%dT%H:%M:%S")}
        result = FetchResult()

        with self._http() as http:
            for _ in range(self.settings.otx_max_pages):
                resp = http.get(url, params=params)
                resp.raise_for_status()
                data = resp.json()
                for pulse in data.get("results", []):
                    self._map_pulse(pulse, result)
                url, params = data.get("next"), None
                if not url:
                    break
        return result

    def _map_pulse(self, pulse: dict, result: FetchResult) -> None:
        adversary = (pulse.get("adversary") or "").strip()
        malware = [
            (m.get("display_name") or m.get("id")) if isinstance(m, dict) else str(m)
            for m in pulse.get("malware_families") or []
        ]
        malware = [m for m in malware if m]
        modified = parse_dt(pulse.get("modified"))

        if adversary:
            techniques = [
                {"id": a.get("id"), "name": a.get("name") or a.get("display_name", "")}
                if isinstance(a, dict) else {"id": str(a), "name": ""}
                for a in pulse.get("attack_ids") or []
            ]
            result.actors.append(
                ActorRecord(
                    name=adversary,
                    target_countries=list(pulse.get("targeted_countries") or []),
                    target_sectors=list(pulse.get("industries") or []),
                    techniques=[t for t in techniques if t["id"]],
                    malware=malware,
                    references=[f"https://otx.alienvault.com/pulse/{pulse.get('id')}"],
                    first_seen=parse_dt(pulse.get("created")),
                    last_seen=modified,
                )
            )

        tags = [str(t) for t in (pulse.get("tags") or [])][:15]
        for ind in pulse.get("indicators") or []:
            itype = normalize_indicator_type(ind.get("type"))
            if not itype:
                continue
            result.indicators.append(
                IndicatorRecord(
                    type=itype,
                    value=ind.get("indicator", ""),
                    actors=[adversary] if adversary else [],
                    malware=malware[0] if malware else None,
                    tags=tags,
                    first_seen=parse_dt(ind.get("created")) or modified,
                    last_seen=modified,
                )
            )

    def enrich(self, indicator_type: str, value: str) -> dict:
        section = {
            "ipv4": "IPv4", "ipv6": "IPv6", "domain": "domain", "url": "url",
            "md5": "file", "sha1": "file", "sha256": "file",
        }[indicator_type]
        with self._http() as http:
            resp = http.get(f"{self.BASE}/indicators/{section}/{value}/general")
            if resp.status_code == 404:
                return {"found": False}
            resp.raise_for_status()
            data = resp.json()
        pulses = (data.get("pulse_info") or {}).get("pulses") or []
        return {
            "found": True,
            "pulse_count": (data.get("pulse_info") or {}).get("count", len(pulses)),
            "adversaries": sorted({p["adversary"] for p in pulses if p.get("adversary")}),
            "recent_pulses": [p.get("name") for p in pulses[:5]],
            "link": f"https://otx.alienvault.com/indicator/{'ip' if section.startswith('IP') else section}/{value}",
        }
