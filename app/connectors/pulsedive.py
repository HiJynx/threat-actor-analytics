import time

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


def _walk_indicators(node):
    """Pulsedive groups linked indicators differently per endpoint; collect any
    dict that looks like an indicator wherever it appears."""
    if isinstance(node, dict):
        if "indicator" in node and "type" in node:
            yield node
        else:
            for v in node.values():
                yield from _walk_indicators(v)
    elif isinstance(node, list):
        for v in node:
            yield from _walk_indicators(v)


@register
class PulsediveConnector(BaseConnector):
    name = "pulsedive"
    title = "Pulsedive"
    description = "Enriches known actors with Pulsedive threat profiles and their linked IOCs."
    homepage = "https://pulsedive.com/"
    required_settings = ("pulsedive_api_key",)
    enrich_types = ("ipv4", "ipv6", "domain", "url")

    API = "https://pulsedive.com/api/info.php"

    def _get(self, http, **params) -> dict:
        resp = http.get(self.API, params={**params, "key": self.settings.pulsedive_api_key})
        if resp.status_code == 404:
            return {}
        resp.raise_for_status()
        data = resp.json()
        return {} if "error" in data else data

    def fetch(self, ctx: FetchContext) -> FetchResult:
        result = FetchResult()
        names = ctx.known_actors[: self.settings.pulsedive_max_threats]
        with self.client() as http:
            for name in names:
                threat = self._get(http, threat=name)
                time.sleep(self.settings.pulsedive_request_delay)  # free tier rate limit
                if not threat.get("tid"):
                    continue
                refs = [threat["wikireference"]] if threat.get("wikireference") else []
                refs += [n["link"] for n in threat.get("news") or [] if isinstance(n, dict) and n.get("link")]
                result.actors.append(
                    ActorRecord(
                        name=name,
                        aliases=[a for a in (threat.get("othernames") or []) if isinstance(a, str)],
                        description=threat.get("description") or threat.get("wikisummary") or "",
                        references=refs[:10] + [f"https://pulsedive.com/threat/?tid={threat['tid']}"],
                        first_seen=parse_dt(threat.get("stamp_added")),
                        last_seen=parse_dt(threat.get("stamp_seen") or threat.get("stamp_updated")),
                    )
                )

                links = self._get(http, tid=threat["tid"], get="links")
                time.sleep(self.settings.pulsedive_request_delay)
                for ind in _walk_indicators(links):
                    itype = normalize_indicator_type(ind.get("type"))
                    if itype:
                        result.indicators.append(
                            IndicatorRecord(
                                type=itype,
                                value=str(ind["indicator"]),
                                actors=[name],
                                tags=[f"pulsedive-risk:{ind['risk']}"] if ind.get("risk") else [],
                                first_seen=parse_dt(ind.get("stamp_linked") or ind.get("stamp_added")),
                                last_seen=parse_dt(ind.get("stamp_seen")),
                            )
                        )
        return result

    def enrich(self, indicator_type: str, value: str) -> dict:
        with self.client() as http:
            data = self._get(http, indicator=value)
        if not data:
            return {"found": False}
        return {
            "found": True,
            "risk": data.get("risk"),
            "threats": [t.get("name") for t in data.get("threats") or [] if isinstance(t, dict)],
            "feeds": [f.get("name") for f in data.get("feeds") or [] if isinstance(f, dict)],
            "link": f"https://pulsedive.com/indicator/?iid={data['iid']}" if data.get("iid") else None,
        }
