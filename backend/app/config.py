"""Runtime configuration for the IntelPulse triage backend.

Every external dependency (Redis, Postgres, each threat-intel API, the MaxMind
database) is optional: a missing key disables that provider instead of breaking
the request. That keeps `docker compose up` usable for a reviewer who has no
API keys at all.
"""
from __future__ import annotations

from functools import lru_cache
from pathlib import Path

from pydantic import AliasChoices, Field, SecretStr
from pydantic_settings import BaseSettings, SettingsConfigDict

BACKEND_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_DATA_DIR = BACKEND_ROOT / "data"
# The console's pages: web/ beside backend/ in the repository, /srv/web in the image.
DEFAULT_WEB_DIR = BACKEND_ROOT.parent / "web"


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=(BACKEND_ROOT.parent / ".env", ".env"),
        env_file_encoding="utf-8",
        extra="ignore",
    )

    # --- service ---------------------------------------------------------
    app_name: str = "IntelPulse"
    environment: str = "development"
    # /docs and /redoc load Swagger's and ReDoc's scripts from a CDN onto this origin, where a
    # signed-in admin's session lives. Unset: on, except with ENVIRONMENT=production.
    # /openapi.json is always served: it is data, not script.
    api_docs: bool | None = None
    log_level: str = "INFO"
    # The dashboards allowed to call this API from a browser: the compose web
    # service, the local dev server and the published demo. "*" used to be the
    # default, which let any page the analyst had open drive the local API.
    cors_origins: str = (
        "http://localhost:8080,http://127.0.0.1:8080,"
        "http://localhost:8123,http://127.0.0.1:8123,"
        "https://vinitrami-soc.github.io"
    )
    # The shared token of IntelPulse 1.x, deprecated: still accepted as
    # "Authorization: Bearer <token>" for the endpoints 1.x had, inside the
    # default organization. Create scoped API tokens instead; it goes in v3.
    api_token: str | None = None
    # Session cookies are Secure. Browsers accept them over plain HTTP on
    # localhost; set false only to test on another plain-HTTP address.
    cookie_secure: bool = True
    data_dir: Path = DEFAULT_DATA_DIR
    # Served at / when the folder exists, so the console and the API share one origin.
    web_dir: Path | None = DEFAULT_WEB_DIR
    # With INTELPULSE_INDEX_PUBLIC_PAGES=true, robots.txt lets search engines read the product,
    # privacy and help pages, and sitemap.xml lists them. Off, robots.txt turns every crawler away.
    index_public_pages: bool = Field(
        False, validation_alias=AliasChoices("INTELPULSE_INDEX_PUBLIC_PAGES", "INDEX_PUBLIC_PAGES")
    )
    # 32 random bytes in base64, or a file holding them. It seals raw alert
    # text, provider keys and ticket credentials; the server will not start
    # without one (`make keys` prints a fresh key).
    encryption_key: SecretStr | None = None
    encryption_key_file: Path | None = None

    # --- storage ---------------------------------------------------------
    database_url: str = "sqlite+aiosqlite:///./data/intelpulse.db"
    redis_url: str | None = None
    cache_ttl_seconds: int = 86_400          # 24h — matches the free-tier quotas
    cache_negative_ttl_seconds: int = 3_600  # provider errors are retried sooner

    # --- provider credentials (all optional) -----------------------------
    abuseipdb_api_key: str | None = None
    otx_api_key: str | None = None
    greynoise_api_key: str | None = None
    abusech_auth_key: str | None = None   # shared by ThreatFox + URLhaus

    # --- provider behaviour ----------------------------------------------
    provider_timeout_seconds: float = 8.0

    # ── ticket delivery ------------------------------------------------
    # Set a base URL to turn a sink on; the health endpoint reports which are
    # configured, and the dashboard only offers a button for those.
    jira_base_url: str | None = None
    jira_email: str | None = None
    jira_api_token: str | None = None
    jira_project_key: str | None = None
    jira_issue_type: str = "Task"
    servicenow_base_url: str | None = None
    servicenow_user: str | None = None
    servicenow_password: str | None = None
    servicenow_table: str = "incident"
    ticket_timeout_seconds: float = 12.0
    # Off by default: a sink URL that resolves into reserved space is usually a
    # typo or an SSRF attempt, not a self-hosted instance. Operators running
    # Jira or ServiceNow on an internal network turn this on deliberately.
    ticket_allow_private_host: bool = False
    # Comma-separated hosts that may resolve into private space when the switch
    # above is on, besides JIRA_BASE_URL / SERVICENOW_BASE_URL. A host a
    # workspace admin types into Settings never gets this unless named here.
    ticket_private_hosts: str = ""
    max_iocs_per_request: int = 100
    max_upload_bytes: int = 5 * 1024 * 1024
    max_request_bytes: int = 1024 * 1024      # JSON bodies; uploads use the limit above
    max_ingest_bytes: int = 5 * 1024 * 1024   # one batch of events, compressed or not
    max_input_chars: int = 200_000            # one paste; beyond this the answer is a file
    # RFC 5737 / RFC 3849 documentation addresses are non-routable and therefore
    # dropped during extraction. The bundled offline demo dataset uses exactly
    # those ranges (that is what they are for), so the demo path opts back in.
    allow_documentation_ranges: bool = False
    abuseipdb_max_age_days: int = 90

    # --- request-path defences ---------------------------------------------
    rate_limit_enabled: bool = True
    rate_limit_window_seconds: int = 60
    rate_limit_triage: int = 30      # enrichment spends third-party quota
    rate_limit_user_triage: int = 30  # triages a minute for each person or token, on top of the address
    signup_per_address_daily: int = 3  # new accounts one address may make in 24 hours
    # GET /healthz: the worker's heartbeat may be this old, and this much of the disk must be free
    healthz_beat_max_age_seconds: int = 300
    healthz_min_free_percent: float = 5.0
    public_url: str = ""  # where people reach this server, for the links it hands out
    # Email (optional): with SMTP_HOST, SMTP_FROM and PUBLIC_URL set, addresses are confirmed and
    # forgotten passwords reset by email. Without them an admin sets a member's password.
    smtp_host: str = ""
    smtp_port: int = 587
    smtp_user: str = ""
    smtp_password: str = ""
    smtp_from: str = ""
    smtp_tls: str = "starttls"  # starttls | ssl | none
    rate_limit_write: int = 60
    rate_limit_read: int = 240
    rate_limit_ingest: int = 600      # batches of events
    # Only enable behind a proxy you control: otherwise any client can forge
    # X-Forwarded-For and mint a fresh rate-limit identity per request.
    trust_forwarded_for: bool = False
    # With TRUST_FORWARDED_FOR, read the client's address from this one header instead of
    # X-Forwarded-For: behind Cloudflare, CF-Connecting-IP is set by Cloudflare alone, while the
    # first X-Forwarded-For entry is whatever the client sent.
    client_ip_header: str = ""
    json_logs: bool = True

    # --- offline datasets --------------------------------------------------
    geoip_city_db: Path = DEFAULT_DATA_DIR / "GeoLite2-City.mmdb"
    geoip_asn_db: Path = DEFAULT_DATA_DIR / "GeoLite2-ASN.mmdb"

    # --- composite scoring weights ---------------------------------------
    # Weights are relative: the engine normalises by the weight of the signals
    # that actually returned data, so one dead API cannot deflate a verdict.
    weight_abuseipdb: float = Field(default=1.0, ge=0)
    weight_otx: float = Field(default=0.9, ge=0)
    weight_threatfox: float = Field(default=1.2, ge=0)
    weight_urlhaus: float = Field(default=1.1, ge=0)
    weight_local_blocklist: float = Field(default=1.0, ge=0)
    weight_greynoise: float = Field(default=0.6, ge=0)
    weight_geo_asn: float = Field(default=0.25, ge=0)

    # GreyNoise "benign" means internet background noise (Shodan, Censys,
    # research scanners). It suppresses but never zeroes a verdict.
    greynoise_benign_multiplier: float = 0.45
    score_high_threshold: int = 70
    score_medium_threshold: int = 40
    score_low_threshold: int = 15

    @property
    def cors_origin_list(self) -> list[str]:
        return [o.strip() for o in self.cors_origins.split(",") if o.strip()]

    @property
    def cors_allows_any(self) -> bool:
        return "*" in self.cors_origin_list

    @property
    def provider_weights(self) -> dict[str, float]:
        return {
            "abuseipdb": self.weight_abuseipdb,
            "otx": self.weight_otx,
            "threatfox": self.weight_threatfox,
            "urlhaus": self.weight_urlhaus,
            "local_blocklist": self.weight_local_blocklist,
            "greynoise": self.weight_greynoise,
            "geoip": self.weight_geo_asn,
        }


@lru_cache
def get_settings() -> Settings:
    return Settings()


settings = get_settings()
