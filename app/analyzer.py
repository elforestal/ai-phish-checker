"""The analysis step, behind a small interface.

The real analyzer is the Claude agent (app/agent.py). PlaceholderAnalyzer is
used locally when no ANTHROPIC_API_KEY is set, and reports honestly that no
analysis ran.
"""

from __future__ import annotations

from typing import Protocol

from app.config import Settings
from app.extract import Extraction
from app.result import CheckResult, RiskLevel


class Analyzer(Protocol):
    async def analyze(self, extraction: Extraction, *, allow_live_scan: bool) -> CheckResult: ...


class PlaceholderAnalyzer:
    """Development stand-in. Invents nothing and refuses to run in production."""

    def __init__(self, settings: Settings):
        if settings.app_env == "production":
            raise RuntimeError("The placeholder analyzer must not run in production")

    async def analyze(self, extraction: Extraction, *, allow_live_scan: bool) -> CheckResult:
        return CheckResult(
            risk_level=RiskLevel.COULD_NOT_CHECK,
            checks_incomplete=(
                "Link and message analysis isn't connected yet (development placeholder).",
            ),
            placeholder=True,
        )
