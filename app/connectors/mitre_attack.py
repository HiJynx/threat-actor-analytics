import re

from app.connectors import register
from app.connectors.base import ActorRecord, BaseConnector, FetchContext, FetchResult, parse_dt

_CITATION = re.compile(r"\(Citation:[^)]*\)")


def _mitre_ref(obj: dict) -> dict:
    for ref in obj.get("external_references", []):
        if ref.get("source_name") == "mitre-attack":
            return ref
    return {}


@register
class MitreAttackConnector(BaseConnector):
    name = "mitre_attack"
    title = "MITRE ATT&CK (Enterprise)"
    description = "Baseline threat group profiles: aliases, techniques and software. No API key needed."
    homepage = "https://attack.mitre.org/groups/"

    @property
    def enabled(self) -> bool:
        return self.settings.mitre_enabled

    def fetch(self, ctx: FetchContext) -> FetchResult:
        with self.client() as http:
            resp = http.get(self.settings.mitre_attack_url)
            resp.raise_for_status()
            objects = resp.json().get("objects", [])

        live = [o for o in objects if not o.get("revoked") and not o.get("x_mitre_deprecated")]
        by_id = {o["id"]: o for o in live}
        groups = {o["id"]: o for o in live if o.get("type") == "intrusion-set"}
        techniques: dict[str, list[dict]] = {gid: [] for gid in groups}
        software: dict[str, list[str]] = {gid: [] for gid in groups}

        for rel in live:
            if rel.get("type") != "relationship" or rel.get("relationship_type") != "uses":
                continue
            gid, target = rel.get("source_ref"), by_id.get(rel.get("target_ref"))
            if gid not in groups or not target:
                continue
            if target["type"] == "attack-pattern":
                tid = _mitre_ref(target).get("external_id")
                if tid:
                    techniques[gid].append({"id": tid, "name": target.get("name", "")})
            elif target["type"] in ("malware", "tool"):
                software[gid].append(target["name"])

        actors = []
        for gid, g in groups.items():
            ref = _mitre_ref(g)
            aliases = [a for a in g.get("aliases", []) if a != g["name"]]
            description = _CITATION.sub("", g.get("description", "")).strip()
            actors.append(
                ActorRecord(
                    name=g["name"],
                    aliases=aliases,
                    description=description,
                    motivation=g.get("primary_motivation"),
                    techniques=sorted(techniques[gid], key=lambda t: t["id"]),
                    malware=sorted(set(software[gid])),
                    references=[ref["url"]] if ref.get("url") else [],
                    first_seen=parse_dt(g.get("first_seen") or g.get("created")),
                    last_seen=parse_dt(g.get("last_seen") or g.get("modified")),
                )
            )
        return FetchResult(actors=actors)
