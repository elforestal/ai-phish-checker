"""Settings, from environment variables only.

Locally (APP_ENV=local, the default) values may also come from a .env file in
the working directory. In production .env is never read: values come from
Cloud Run environment variables and Google Secret Manager.
"""

from __future__ import annotations

import os
from typing import Literal

from pydantic import Field, SecretStr, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


# True only once Stage 5 has built Cloudflare Turnstile and the per-visitor
# counters. A code constant, not a setting, so the privacy page can't be made to
# describe protections that don't exist.
ABUSE_CONTROLS_ACTIVE = False


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=None, extra="ignore", case_sensitive=False)

    app_env: Literal["local", "production"] = "local"

    # Claude agent
    anthropic_api_key: SecretStr = SecretStr("")
    claude_model: str = "claude-haiku-5-5"
    # How much the model thinks (Haiku 5.5 default is medium). xhigh/max not offered.
    claude_effort: Literal["low", "medium", "high"] = "medium"
    price_input_per_mtok: float = Field(0.10, ge=0)
    price_output_per_mtok: float = Field(0.50, ge=0)

    # Google Web Risk (Lookup API only)
    web_risk_api_key: SecretStr = SecretStr("")

    # urlscan.io (off until written permission for commercial use)
    urlscan_enabled: bool = False
    urlscan_api_key: SecretStr = SecretStr("")

    # Cloudflare Turnstile
    turnstile_site_key: str = ""
    turnstile_secret_key: SecretStr = SecretStr("")

    # Rate limits and daily caps
    counter_store: Literal["memory", "firestore"] = "memory"
    gcp_project: str = ""
    rate_limit_secret: SecretStr = SecretStr("")
    per_visitor_limit_10min: int = Field(5, ge=1)
    per_visitor_limit_day: int = Field(20, ge=1)
    daily_check_cap: int = Field(300, ge=1)
    daily_spend_cap_usd: float = Field(2.00, gt=0)
    trusted_proxy_hops: int = Field(0, ge=0, le=5)

    # Per-check limits
    max_input_bytes: int = Field(10240, ge=256, le=65536)
    max_links: int = Field(5, ge=1, le=20)
    max_tool_calls: int = Field(5, ge=1, le=20)
    check_deadline_seconds: int = Field(60, ge=5, le=300)

    # Python output checks. false is only for the injection test comparison.
    output_checks_enabled: bool = True

    @model_validator(mode="after")
    def _production_rules(self) -> Settings:
        if self.app_env != "production":
            return self
        problems = []
        if not self.output_checks_enabled:
            problems.append("OUTPUT_CHECKS_ENABLED must be true in production")
        if self.counter_store != "firestore":
            problems.append("COUNTER_STORE must be firestore in production")
        if self.trusted_proxy_hops < 1:
            problems.append("TRUSTED_PROXY_HOPS must be at least 1 in production")
        if not self.anthropic_api_key.get_secret_value():
            problems.append("ANTHROPIC_API_KEY must be set in production")
        if not self.web_risk_api_key.get_secret_value():
            problems.append("WEB_RISK_API_KEY must be set in production")
        if problems:
            raise ValueError("; ".join(problems))
        return self

    @property
    def max_body_bytes(self) -> int:
        """Hard cap on a request body. Form encoding can triple the size of
        non-ASCII text, plus room for the Turnstile token and other fields."""
        return self.max_input_bytes * 3 + 8192


def load_settings() -> Settings:
    env_file = ".env" if os.environ.get("APP_ENV", "local") == "local" else None
    return Settings(_env_file=env_file)
