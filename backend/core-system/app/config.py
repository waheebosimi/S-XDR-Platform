"""Central configuration.

All config is taken from environment variables (loaded by docker-compose via .env).

We intentionally keep defaults safe for local dev.
"""

import os

from pydantic import BaseModel, Field, model_validator


def _env(name: str, default: str = "") -> str:
    return os.getenv(name, default)


def _env_int(name: str, default: int) -> int:
    raw = os.getenv(name)
    if raw is None or raw == "":
        return default
    return int(raw)


def _env_float(name: str, default: float) -> float:
    raw = os.getenv(name)
    if raw is None or raw == "":
        return default
    return float(raw)


def _env_bool(*names: str, default: bool = False) -> bool:
    raw = None
    for name in names:
        value = os.getenv(name)
        if value is not None and value != "":
            raw = value
            break
    if raw is None:
        return default
    return raw.strip().lower() in {"1", "true", "yes", "on"}


class Settings(BaseModel):
    # Core
    service_name: str = Field(default="S-XDR Core System")
    host: str = Field(default=_env("CORE_SYSTEM_HOST", "0.0.0.0"), alias="CORE_SYSTEM_HOST")
    port: int = Field(default=_env_int("CORE_SYSTEM_PORT", 8000), alias="CORE_SYSTEM_PORT")
    log_level: str = Field(default=_env("LOG_LEVEL", "INFO"), alias="LOG_LEVEL")

    # Redis
    redis_host: str = Field(default=_env("REDIS_HOST", "redis"), alias="REDIS_HOST")
    redis_port: int = Field(default=_env_int("REDIS_PORT", 6379), alias="REDIS_PORT")
    redis_db: int = Field(default=_env_int("REDIS_DB", 0), alias="REDIS_DB")
    redis_prefix: str = Field(default=_env("REDIS_PREFIX", "sxdr"), alias="REDIS_PREFIX")

    # Suricata
    suricata_eve_path: str = Field(default=_env("SURICATA_LOG_PATH", "/var/log/suricata/eve.json"), alias="SURICATA_LOG_PATH")

    # Wazuh / OpenSearch (Indexer)
    wazuh_indexer_url: str = Field(default=_env("WAZUH_INDEXER_URL"), alias="WAZUH_INDEXER_URL")
    wazuh_index_pattern: str = Field(default=_env("WAZUH_INDEX_PATTERN", "wazuh-alerts-4.x-*"), alias="WAZUH_INDEX_PATTERN")
    wazuh_indexer_user: str = Field(default=_env("WAZUH_INDEXER_USER"), alias="WAZUH_INDEXER_USER")
    wazuh_indexer_password: str = Field(default=_env("WAZUH_INDEXER_PASSWORD"), alias="WAZUH_INDEXER_PASSWORD")
    wazuh_ssl_verify: bool = Field(default=_env_bool("WAZUH_SSL_VERIFY", "WAZUH_INDEXER_VERIFY_TLS", default=False), alias="WAZUH_SSL_VERIFY")

    # Processing loop
    poll_interval_seconds: float = Field(default=_env_float("POLL_INTERVAL_SECONDS", 2.0), alias="POLL_INTERVAL_SECONDS")
    batch_size: int = Field(default=_env_int("BATCH_SIZE", 200), alias="BATCH_SIZE")

    # Storage
    incidents_jsonl_path: str = Field(default=_env("INCIDENTS_JSONL_PATH", "/app/data/incidents.jsonl"), alias="INCIDENTS_JSONL_PATH")

    # Incident Engine (Dedup / Lifecycle)
    incident_cooldown_seconds: int = Field(default=_env_int("INCIDENT_COOLDOWN_SECONDS", 600), alias="INCIDENT_COOLDOWN_SECONDS")
    incident_auto_close_seconds: int = Field(default=_env_int("INCIDENT_AUTO_CLOSE_SECONDS", 1800), alias="INCIDENT_AUTO_CLOSE_SECONDS")
    incident_max_evidence: int = Field(default=_env_int("INCIDENT_MAX_EVIDENCE", 50), alias="INCIDENT_MAX_EVIDENCE")
    incidents_jsonl_daily_rotation: bool = Field(default=_env_bool("INCIDENTS_JSONL_DAILY_ROTATION", default=True), alias="INCIDENTS_JSONL_DAILY_ROTATION")
    incidents_jsonl_max_mb: int = Field(default=_env_int("INCIDENTS_JSONL_MAX_MB", 50), alias="INCIDENTS_JSONL_MAX_MB")

    @model_validator(mode="after")
    def validate_wazuh_indexer_credentials(self) -> "Settings":
        if self.wazuh_indexer_url and (not self.wazuh_indexer_user or not self.wazuh_indexer_password):
            raise ValueError("WAZUH_INDEXER_USER and WAZUH_INDEXER_PASSWORD are required when WAZUH_INDEXER_URL is set")
        return self

    class Config:
        populate_by_name = True


def load_settings() -> Settings:
    # Pydantic reads env automatically when model is instantiated with no args
    return Settings()
