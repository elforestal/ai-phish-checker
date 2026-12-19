import pytest
from fastapi.testclient import TestClient

from app.config import Settings
from app.main import create_app
from app.result import CheckResult, Evidence, RiskLevel


def make_settings(**overrides) -> Settings:
    """Test settings: never reads .env, fake keys only."""
    return Settings(_env_file=None, **overrides)


class StubAnalyzer:
    """Returns a fixed result and records what it was given."""

    def __init__(self, result: CheckResult | None = None, error: Exception | None = None):
        self.result = result or CheckResult(risk_level=RiskLevel.NO_KNOWN_THREATS_FOUND)
        self.error = error
        self.calls = []

    async def analyze(self, extraction, *, allow_live_scan):
        self.calls.append({"extraction": extraction, "allow_live_scan": allow_live_scan})
        if self.error:
            raise self.error
        return self.result


@pytest.fixture
def client():
    return TestClient(create_app(make_settings()))


WEB_RISK_RESULT = CheckResult(
    risk_level=RiskLevel.LIKELY_PHISHING,
    reasons=("Google lists this link as a known phishing site.",),
    evidence=(Evidence("L1", "web_risk", "Listed by Google Web Risk as social engineering."),),
    next_steps=("Delete the message.",),
)
