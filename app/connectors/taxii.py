from app.connectors import register
from app.connectors.base import BaseConnector, FetchContext, FetchResult
from app.services.stix import parse_stix_objects


@register
class TaxiiConnector(BaseConnector):
    name = "taxii"
    title = "Generic TAXII 2.1 Collection"
    description = "Pull STIX 2.1 intrusion sets, threat actors and indicators from any TAXII server."
    homepage = "https://oasis-open.github.io/cti-documentation/taxii/intro"
    required_settings = ("taxii_collection_url",)

    MAX_PAGES = 50

    def fetch(self, ctx: FetchContext) -> FetchResult:
        s = self.settings
        headers = {"Accept": "application/taxii+json;version=2.1"}
        if s.taxii_auth_header and s.taxii_auth_value:
            headers[s.taxii_auth_header] = s.taxii_auth_value
        auth = (s.taxii_username, s.taxii_password) if s.taxii_username else None

        url = s.taxii_collection_url.rstrip("/") + "/objects/"
        params = {"limit": 500}
        if ctx.since:
            params["added_after"] = ctx.since.strftime("%Y-%m-%dT%H:%M:%S.000Z")

        objects: list[dict] = []
        with self.client(headers=headers, auth=auth) as http:
            for _ in range(self.MAX_PAGES):
                resp = http.get(url, params=params)
                resp.raise_for_status()
                envelope = resp.json()
                objects.extend(envelope.get("objects", []))
                if not (envelope.get("more") and envelope.get("next")):
                    break
                params["next"] = envelope["next"]
        return parse_stix_objects(objects)
