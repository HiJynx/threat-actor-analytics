from functools import lru_cache

from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """All configuration is read from environment variables (or a .env file)."""

    model_config = SettingsConfigDict(env_file=".env", extra="ignore")

    # --- Core ---------------------------------------------------------------
    database_url: str = "sqlite:///./data/taa.db"
    # When set, every write endpoint (sync, ingest, enrich) requires header X-API-Key.
    app_api_key: str = ""
    sync_interval_minutes: int = 360
    sync_on_startup: bool = True
    http_timeout: float = 60.0
    # Inferred malware->actor links are skipped when a malware family maps to
    # more actors than this (e.g. Cobalt Strike), to avoid noisy attribution.
    max_actors_per_malware_link: int = 3

    # --- MITRE ATT&CK (no key required) ---------------------------------------
    mitre_enabled: bool = True
    mitre_attack_url: str = (
        "https://raw.githubusercontent.com/mitre-attack/attack-stix-data/"
        "master/enterprise-attack/enterprise-attack.json"
    )

    # --- AlienVault / LevelBlue OTX -------------------------------------------
    otx_api_key: str = ""
    otx_lookback_days: int = 7
    otx_max_pages: int = 20

    # --- abuse.ch ThreatFox ---------------------------------------------------
    abusech_auth_key: str = ""
    threatfox_days: int = 3

    # --- Pulsedive ------------------------------------------------------------
    pulsedive_api_key: str = ""
    pulsedive_max_threats: int = 25
    pulsedive_request_delay: float = 2.5

    # --- VirusTotal (enrichment only on the free tier) ------------------------
    virustotal_api_key: str = ""

    # --- AbuseIPDB ------------------------------------------------------------
    abuseipdb_api_key: str = ""
    abuseipdb_confidence_min: int = 90
    abuseipdb_blacklist_limit: int = 1000

    # --- Generic TAXII 2.1 collection (any STIX/TAXII provider) ----------------
    taxii_collection_url: str = ""
    taxii_username: str = ""
    taxii_password: str = ""
    taxii_auth_header: str = ""  # e.g. "Authorization" or "X-API-Key"
    taxii_auth_value: str = ""


@lru_cache
def get_settings() -> Settings:
    return Settings()
