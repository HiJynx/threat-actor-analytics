import base64

from app.connectors import register
from app.connectors.base import BaseConnector


@register
class VirusTotalConnector(BaseConnector):
    name = "virustotal"
    title = "VirusTotal"
    description = "On-demand IOC enrichment: detection ratios, reputation and threat labels."
    homepage = "https://www.virustotal.com/"
    required_settings = ("virustotal_api_key",)
    supports_feed = False  # threat actor/feed endpoints are premium-only
    enrich_types = ("ipv4", "ipv6", "domain", "url", "md5", "sha1", "sha256")

    API = "https://www.virustotal.com/api/v3"

    def enrich(self, indicator_type: str, value: str) -> dict:
        if indicator_type in ("ipv4", "ipv6"):
            path, gui = f"ip_addresses/{value}", f"ip-address/{value}"
        elif indicator_type == "domain":
            path, gui = f"domains/{value}", f"domain/{value}"
        elif indicator_type == "url":
            url_id = base64.urlsafe_b64encode(value.encode()).decode().rstrip("=")
            path, gui = f"urls/{url_id}", f"url/{url_id}"
        else:
            path, gui = f"files/{value}", f"file/{value}"

        with self.client(headers={"x-apikey": self.settings.virustotal_api_key}) as http:
            resp = http.get(f"{self.API}/{path}")
            if resp.status_code == 404:
                return {"found": False}
            resp.raise_for_status()
            attrs = resp.json()["data"]["attributes"]

        stats = attrs.get("last_analysis_stats") or {}
        return {
            "found": True,
            "malicious": stats.get("malicious", 0),
            "suspicious": stats.get("suspicious", 0),
            "harmless": stats.get("harmless", 0),
            "undetected": stats.get("undetected", 0),
            "reputation": attrs.get("reputation"),
            "threat_label": (attrs.get("popular_threat_classification") or {}).get("suggested_threat_label"),
            "tags": attrs.get("tags", [])[:15],
            "country": attrs.get("country"),
            "as_owner": attrs.get("as_owner"),
            "link": f"https://www.virustotal.com/gui/{gui}",
        }
