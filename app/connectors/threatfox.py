from app.connectors import register
from app.connectors.base import (
    BaseConnector,
    ConnectorError,
    FetchContext,
    FetchResult,
    IndicatorRecord,
    normalize_indicator_type,
    parse_dt,
)


@register
class ThreatFoxConnector(BaseConnector):
    name = "threatfox"
    title = "abuse.ch ThreatFox"
    description = "Malware IOCs (C2 IPs, domains, URLs, hashes) tagged by malware family."
    homepage = "https://threatfox.abuse.ch/"
    required_settings = ("abusech_auth_key",)
    enrich_types = ("ipv4", "domain", "url", "md5", "sha256")

    API = "https://threatfox-api.abuse.ch/api/v1/"

    def _post(self, payload: dict) -> dict:
        with self.client(headers={"Auth-Key": self.settings.abusech_auth_key}) as http:
            resp = http.post(self.API, json=payload)
            resp.raise_for_status()
            return resp.json()

    def fetch(self, ctx: FetchContext) -> FetchResult:
        data = self._post({"query": "get_iocs", "days": max(1, min(self.settings.threatfox_days, 7))})
        status = data.get("query_status")
        if status == "no_result":
            return FetchResult()
        if status != "ok":
            raise ConnectorError(f"ThreatFox query_status={status}: {data.get('data')}")

        result = FetchResult()
        for item in data.get("data") or []:
            itype = normalize_indicator_type(item.get("ioc_type"))
            if not itype:
                continue
            tags = [str(t) for t in (item.get("tags") or [])]
            if item.get("threat_type"):
                tags.append(item["threat_type"])
            if item.get("ioc_type") == "ip:port" and ":" in item.get("ioc", ""):
                tags.append("port:" + item["ioc"].rsplit(":", 1)[1])
            result.indicators.append(
                IndicatorRecord(
                    type=itype,
                    value=item.get("ioc", ""),
                    malware=item.get("malware_printable") or None,
                    tags=tags,
                    confidence=item.get("confidence_level"),
                    first_seen=parse_dt(item.get("first_seen")),
                    last_seen=parse_dt(item.get("last_seen")) or parse_dt(item.get("first_seen")),
                )
            )
        return result

    def enrich(self, indicator_type: str, value: str) -> dict:
        if indicator_type in ("md5", "sha256"):
            data = self._post({"query": "search_hash", "hash": value})
        else:
            data = self._post({"query": "search_ioc", "search_term": value})
        if data.get("query_status") != "ok":
            return {"found": False}
        hits = data.get("data") or []
        return {
            "found": True,
            "hits": len(hits),
            "malware": sorted({h.get("malware_printable") for h in hits if h.get("malware_printable")}),
            "threat_types": sorted({h.get("threat_type") for h in hits if h.get("threat_type")}),
            "link": f"https://threatfox.abuse.ch/ioc/{hits[0]['id']}/" if hits and hits[0].get("id") else None,
        }
