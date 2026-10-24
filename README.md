# Threat Actor Analytics

A self-hosted, Docker-deployable platform that aggregates threat actor intelligence from multiple
providers. It merges actor profiles across vendors (APT28 = Fancy Bear = Sofacy = Forest Blizzard),
attributes indicators to actors, and turns the result into analytics:

- **Dashboard**: indicator activity over time, most-active and trending actors, indicator types,
  malware families, most common MITRE ATT&CK techniques, targeted sectors and countries, and how
  each attribution was made.
- **Actor profiles**: aliases, description, ATT&CK techniques (linked to attack.mitre.org),
  malware and tools, a 90-day activity timeline, attributed IOCs, and **similar actors** ranked by
  TTP overlap (Jaccard similarity on techniques plus shared malware).
- **Indicator explorer**: de-duplicated IOCs across all sources, with filters, on-demand
  enrichment (VirusTotal, OTX, ThreatFox, Pulsedive, AbuseIPDB) and CSV or plain-text blocklist
  export.
- **Pluggable ingestion**: built-in provider connectors on a schedule, a generic TAXII 2.1 client,
  and **push APIs** (native JSON and STIX 2.1) so any other provider or tool can send data in.

The UI has no external dependencies (no CDNs), so it works in air-gapped SOC environments.

---

## Quick start

```bash
cp .env.example .env
# Edit .env: set POSTGRES_PASSWORD, APP_API_KEY, and the API keys of the providers you use
docker compose up -d --build
```

Open **http://localhost:8000**. Interactive API docs are at **/docs**.

On first start the app syncs MITRE ATT&CK, which needs no key, to load ~170 threat group profiles,
then every connector that has a key. After that it syncs every `SYNC_INTERVAL_MINUTES` (default 6h).
You can also press **Sync now** on the *Sources* page.

> **Set `APP_API_KEY`.** Without it, the sync, ingest and enrich endpoints are open to anyone who can
> reach the port. In the UI, click **API key** in the top bar to save it in your browser. For
> anything beyond localhost, put the app behind a TLS reverse proxy (Caddy, Traefik, nginx).

Running without Docker, for development, uses SQLite:

```bash
pip install -r requirements.txt
uvicorn app.main:app --reload
```

---

## 5 reputable threat intelligence providers with free API keys

All five are built in. Paste a key into `.env` and restart to enable one.

| # | Provider | What it gives this app | Free access | Get a key | `.env` variable |
|---|----------|------------------------|-------------|-----------|-----------------|
| 1 | **AlienVault OTX** (LevelBlue Open Threat Exchange) | Community "pulses" with **adversary attribution**, targeted countries and industries, ATT&CK technique IDs, malware families and IOCs. The richest free *actor-centric* feed. Also used for enrichment. | Free account, free API key | https://otx.alienvault.com → Settings → API Key | `OTX_API_KEY` |
| 2 | **abuse.ch ThreatFox** | Fresh malware IOCs (C2 IP:port, domains, URLs, hashes) with malware family and confidence. Linked to actors through malware and tag matching. Also used for enrichment. | Free Auth-Key (fair-use) | https://auth.abuse.ch (sign in, then "Optional: API Key") | `ABUSECH_AUTH_KEY` |
| 3 | **Pulsedive** | Threat profiles (aliases, descriptions, news) for actors you already track, plus their linked IOCs. Also used for risk-scored enrichment. | Free community tier (rate-limited) | https://pulsedive.com → Account → API | `PULSEDIVE_API_KEY` |
| 4 | **VirusTotal** (Google) | On-demand IOC enrichment: AV detection ratio, reputation, threat label, tags, ASN or country. | Free public API: 4 req/min, 500/day, non-commercial use | https://www.virustotal.com/gui/my-apikey | `VIRUSTOTAL_API_KEY` |
| 5 | **AbuseIPDB** | Blacklist of high-confidence abusive IPs, plus per-IP abuse score, ISP, usage type and Tor flag. | Free tier: ~1,000 checks/day, limited blacklist calls | https://www.abuseipdb.com/account/api | `ABUSEIPDB_API_KEY` |

Free-tier limits and terms change, so check each provider's current terms, especially before any
commercial use. The defaults are chosen to stay inside free quotas: 6h sync interval, a 2.5s delay
between Pulsedive calls, and a capped AbuseIPDB blacklist size.

**Also included, no key needed:** MITRE ATT&CK Enterprise, the baseline for actor profiles,
techniques and software.

**Other options** you can add with the generic TAXII connector or a small plugin (see below):
GreyNoise Community API, IBM X-Force Exchange, CIRCL / MISP OSINT feeds, Shodan, URLhaus /
MalwareBazaar (same abuse.ch key), and ISAC TAXII feeds.

---

## How attribution works

Each actor-indicator link records the **method**, so analysts can weigh the evidence:

| Method | Meaning | Strength |
|---|---|---|
| `reported` | The provider attributed the indicator (OTX pulse adversary, Pulsedive threat, STIX `indicates` relationship, or the `actors` field in the push API). | Strong |
| `tag` | A provider tag (e.g. ThreatFox tag `APT28`) matches an actor name or alias. Short tags, and tags that are really malware names (e.g. "Snake"), are ignored. | Medium |
| `malware` | The indicator's malware family is used by **only a few known actors** per ATT&CK or provider data. Families used by many actors, such as Cobalt Strike or Mimikatz, are skipped (`MAX_ACTORS_PER_MALWARE_LINK`, default 3). | Inferred: treat as a lead |

Actors are merged across sources by normalized name and alias. Exact names win over aliases, and
two full profiles with different names in the same batch stay separate even when a vendor alias
overlaps. ATT&CK, for example, lists "LuminousMoth" both as its own group and as a Mustang Panda
alias.

---

## Ingesting from other providers

There are three ways to connect another provider, from least to most effort.

### 1. Generic TAXII 2.1 (no code)

Many vendors, ISACs, MISP and OpenCTI expose TAXII 2.1. Set:

```env
TAXII_COLLECTION_URL=https://taxii.example.org/api/root/collections/<id>
TAXII_USERNAME=...            # basic auth, or:
TAXII_AUTH_HEADER=Authorization
TAXII_AUTH_VALUE=Bearer <token>
```

The connector maps `intrusion-set`, `threat-actor`, `indicator`, `attack-pattern`, `malware`/`tool`
and `relationship` objects (`uses`, `targets`, `indicates`, `attributed-to`) into the data model.

### 2. Push APIs (from scripts, SOAR, SIEM, other platforms)

Both endpoints require `X-API-Key` when `APP_API_KEY` is set. `source` is any name you choose, but
built-in connector names are reserved.

**Native JSON**: `POST /api/ingest/records`

```bash
curl -X POST http://localhost:8000/api/ingest/records \
  -H "X-API-Key: $APP_API_KEY" -H "Content-Type: application/json" \
  -d '{
    "source": "internal_soc",
    "actors": [{"name": "APT28", "country": "RU", "target_sectors": ["Government"],
                "techniques": [{"id": "T1566", "name": "Phishing"}]}],
    "indicators": [{"type": "ipv4", "value": "203.0.113.10", "actors": ["Fancy Bear"],
                    "malware": "X-Agent", "confidence": 80, "tags": ["phishing"],
                    "first_seen": "2026-10-15T10:00:00Z"}]
  }'
```

Indicator types: `ipv4`, `ipv6`, `domain`, `url`, `md5`, `sha1`, `sha256`, `email`, `cve`. Common
vendor spellings such as `IPv4`, `hostname`, `FileHash-SHA256` and `ip:port` are normalized.

**STIX 2.1 bundle**: `POST /api/ingest/stix?source=partner_isac`, with the bundle as the body.

Samples are in [`examples/`](examples/). Files can also be uploaded from the *Sources* page.

### 3. Write a connector plugin (scheduled pull from any API)

Drop a module into `app/connectors/`. It is discovered automatically and appears in the UI and
scheduler. Return normalized records; the ingest service handles de-duplication, alias merging,
attribution and storage.

```python
# app/connectors/greynoise.py
from app.connectors import register
from app.connectors.base import BaseConnector, FetchContext, FetchResult, IndicatorRecord, parse_dt


@register
class GreyNoiseConnector(BaseConnector):
    name = "greynoise"                         # unique id, used as the source name
    title = "GreyNoise Community"
    description = "Internet scanner / benign-noise classification."
    homepage = "https://www.greynoise.io/"
    required_settings = ("greynoise_api_key",)  # connector is enabled only when these are set
    supports_feed = False                       # True if you implement fetch()
    enrich_types = ("ipv4",)                    # indicator types enrich() supports

    def enrich(self, indicator_type: str, value: str) -> dict:
        with self.client(headers={"key": self.settings.greynoise_api_key}) as http:
            r = http.get(f"https://api.greynoise.io/v3/community/{value}")
            if r.status_code == 404:
                return {"found": False}
            r.raise_for_status()
            d = r.json()
        return {"found": True, "classification": d.get("classification"), "noise": d.get("noise"),
                "riot": d.get("riot"), "name": d.get("name"), "link": d.get("link")}

    # For a feed, implement fetch() and return actors and/or indicators:
    # def fetch(self, ctx: FetchContext) -> FetchResult:
    #     # ctx.since = start of last successful run; ctx.known_actors = names, most active first
    #     return FetchResult(indicators=[IndicatorRecord(type="ipv4", value="1.2.3.4", actors=["APT28"])])
```

Then add the setting to `app/config.py` (`greynoise_api_key: str = ""`) and `.env`
(`GREYNOISE_API_KEY=...`), and rebuild.

---

## Architecture

```
┌──────────── Docker Compose ─────────────────────────────────────────────┐
│  app (FastAPI + Uvicorn, 1 worker)                       db (Postgres 16)│
│  ├─ Web UI (static, dependency-free)            ◄──────► actors          │
│  ├─ REST API  /api/*  (OpenAPI at /docs)                 indicators      │
│  ├─ Scheduler (APScheduler) ─► connectors/*               actor_indicators│
│  │     mitre_attack · otx · threatfox · pulsedive          observations  │
│  │     abuseipdb · virustotal · taxii · <your plugin>      ingestion_runs│
│  ├─ Push ingest  /api/ingest/records · /api/ingest/stix                  │
│  └─ Ingest service: normalize → dedupe → merge aliases → attribute       │
└──────────────────────────────────────────────────────────────────────────┘
```

| Path | Purpose |
|---|---|
| `app/connectors/` | One module per provider, plus `base.py` (framework and normalized records) |
| `app/services/ingest.py` | De-duplication, alias merging, attribution |
| `app/services/stix.py` | STIX 2.1 mapper (TAXII connector and STIX push endpoint) |
| `app/services/analytics.py` | Dashboard aggregations, trending, similarity |
| `app/services/sync.py` | Run tracking, scheduling, secret redaction |
| `app/static/` | Web UI |

The app runs a **single Uvicorn worker** on purpose, because the scheduler runs in-process. To scale
reads, run more replicas with the scheduler moved to one dedicated instance.

## Key API endpoints

| Method | Path | Description |
|---|---|---|
| GET | `/api/stats/dashboard?days=30` | All dashboard aggregates |
| GET | `/api/actors?q=&source=&sort=` | Search actors |
| GET | `/api/actors/{id}` | Actor profile, timeline, similar actors |
| GET | `/api/indicators?q=&type=&source=&actor_id=&malware=&attributed=` | Search indicators |
| GET | `/api/indicators/export?format=csv\|txt&…` | Export (CSV or blocklist) |
| POST | `/api/indicators/{id}/enrich` | Enrich with every configured provider |
| GET | `/api/connectors` | Connector status, last and next run |
| POST | `/api/connectors/{name}/sync` | Trigger a sync |
| POST | `/api/ingest/records` | Push native JSON |
| POST | `/api/ingest/stix?source=` | Push a STIX 2.1 bundle |
| GET | `/api/runs` | Ingestion history |

## Security notes

- Set `APP_API_KEY`. Read endpoints are open by design (internal dashboard); keep the app on an
  internal network or behind an authenticating reverse proxy if the data is sensitive.
- Provider keys are only read from the environment. They are redacted from stored error messages,
  and httpx request logging is suppressed because some providers take keys as URL parameters.
- The container runs as a non-root user. All provider data is HTML-escaped in the UI, since IOC
  values are attacker-controlled strings.
