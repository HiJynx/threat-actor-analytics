from app.connectors import register
from app.connectors.base import BaseConnector, FetchContext, FetchResult, IndicatorRecord, parse_dt


@register
class AbuseIPDBConnector(BaseConnector):
    name = "abuseipdb"
    title = "AbuseIPDB"
    description = "High-confidence abusive IP blacklist plus per-IP abuse reputation lookups."
    homepage = "https://www.abuseipdb.com/"
    required_settings = ("abuseipdb_api_key",)
    enrich_types = ("ipv4", "ipv6")

    API = "https://api.abuseipdb.com/api/v2"

    def _http(self):
        return self.client(headers={"Key": self.settings.abuseipdb_api_key, "Accept": "application/json"})

    def fetch(self, ctx: FetchContext) -> FetchResult:
        params = {
            "confidenceMinimum": self.settings.abuseipdb_confidence_min,
            "limit": self.settings.abuseipdb_blacklist_limit,
        }
        with self._http() as http:
            resp = http.get(f"{self.API}/blacklist", params=params)
            resp.raise_for_status()
            rows = resp.json().get("data", [])

        result = FetchResult()
        for row in rows:
            ip = row.get("ipAddress", "")
            tags = ["abusive-ip"]
            if row.get("countryCode"):
                tags.append(f"country:{row['countryCode']}")
            result.indicators.append(
                IndicatorRecord(
                    type="ipv6" if ":" in ip else "ipv4",
                    value=ip,
                    tags=tags,
                    confidence=row.get("abuseConfidenceScore"),
                    last_seen=parse_dt(row.get("lastReportedAt")),
                )
            )
        return result

    def enrich(self, indicator_type: str, value: str) -> dict:
        with self._http() as http:
            resp = http.get(f"{self.API}/check", params={"ipAddress": value, "maxAgeInDays": 90})
            resp.raise_for_status()
            d = resp.json().get("data", {})
        return {
            "found": True,
            "abuse_confidence": d.get("abuseConfidenceScore"),
            "total_reports": d.get("totalReports"),
            "country": d.get("countryCode"),
            "isp": d.get("isp"),
            "usage_type": d.get("usageType"),
            "is_tor": d.get("isTor"),
            "last_reported": d.get("lastReportedAt"),
            "link": f"https://www.abuseipdb.com/check/{value}",
        }
