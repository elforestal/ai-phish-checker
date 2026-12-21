"""Settings rules and client IP resolution."""

import pytest
from pydantic import ValidationError

from app.config import load_settings
from app.security import client_ip
from tests.unit.conftest import make_settings

PROD = dict(app_env="production", counter_store="firestore", trusted_proxy_hops=1,
            anthropic_api_key="fake-anthropic-key", web_risk_api_key="fake-web-risk-key")


# --- settings ---

def test_defaults_are_safe():
    s = make_settings()
    assert s.output_checks_enabled is True
    assert s.urlscan_enabled is False
    assert s.claude_model == "claude-haiku-5-5"


def test_production_refuses_output_checks_off():
    with pytest.raises(ValidationError, match="OUTPUT_CHECKS_ENABLED"):
        make_settings(**PROD, output_checks_enabled=False)


def test_production_requires_firestore_and_proxy_hops():
    with pytest.raises(ValidationError, match="COUNTER_STORE"):
        make_settings(**{**PROD, "counter_store": "memory"})
    with pytest.raises(ValidationError, match="TRUSTED_PROXY_HOPS"):
        make_settings(**{**PROD, "trusted_proxy_hops": 0})


def test_production_requires_api_keys():
    with pytest.raises(ValidationError, match="ANTHROPIC_API_KEY"):
        make_settings(**{**PROD, "anthropic_api_key": ""})
    with pytest.raises(ValidationError, match="WEB_RISK_API_KEY"):
        make_settings(**{**PROD, "web_risk_api_key": ""})


def test_local_allows_output_checks_off_for_tests():
    assert make_settings(output_checks_enabled=False).output_checks_enabled is False


def test_secrets_hidden_in_repr():
    s = make_settings(anthropic_api_key="sk-canary-123", rate_limit_secret="canary-secret")
    assert "sk-canary-123" not in repr(s) and "canary-secret" not in repr(s)
    assert s.anthropic_api_key.get_secret_value() == "sk-canary-123"


_ENV_VARS = ["APP_ENV", "CLAUDE_MODEL", "COUNTER_STORE", "TRUSTED_PROXY_HOPS", "OUTPUT_CHECKS_ENABLED",
             "ANTHROPIC_API_KEY", "WEB_RISK_API_KEY"]


def test_dotenv_read_locally(tmp_path, monkeypatch):
    for name in _ENV_VARS:
        monkeypatch.delenv(name, raising=False)
    monkeypatch.chdir(tmp_path)
    (tmp_path / ".env").write_text("CLAUDE_MODEL=from-dotenv\n", encoding="utf-8")
    assert load_settings().claude_model == "from-dotenv"


def test_dotenv_ignored_in_production(tmp_path, monkeypatch):
    for name in _ENV_VARS:
        monkeypatch.delenv(name, raising=False)
    monkeypatch.chdir(tmp_path)
    (tmp_path / ".env").write_text("CLAUDE_MODEL=from-dotenv\nOUTPUT_CHECKS_ENABLED=false\n",
                                   encoding="utf-8")
    monkeypatch.setenv("APP_ENV", "production")
    monkeypatch.setenv("COUNTER_STORE", "firestore")
    monkeypatch.setenv("TRUSTED_PROXY_HOPS", "1")
    monkeypatch.setenv("ANTHROPIC_API_KEY", "fake-anthropic-key")
    monkeypatch.setenv("WEB_RISK_API_KEY", "fake-web-risk-key")
    s = load_settings()
    assert s.claude_model == "claude-haiku-5-5"
    assert s.output_checks_enabled is True


# --- client IP ---

def scope(peer="10.0.0.9", xff=None):
    headers = [(b"x-forwarded-for", v.encode()) for v in ([xff] if isinstance(xff, str) else xff or [])]
    return {"client": (peer, 1234), "headers": headers}


def test_local_uses_socket_peer_and_ignores_header():
    assert client_ip(scope("127.0.0.1", "1.2.3.4"), 0) == "127.0.0.1"


def test_one_hop_takes_rightmost_entry():
    assert client_ip(scope(xff="203.0.113.7"), 1) == "203.0.113.7"


def test_spoofed_left_entries_ignored():
    # Client sent "6.6.6.6"; the trusted proxy appended the real address.
    assert client_ip(scope(xff="6.6.6.6, 203.0.113.7"), 1) == "203.0.113.7"
    assert client_ip(scope(xff=["6.6.6.6", "203.0.113.7"]), 1) == "203.0.113.7"


def test_two_hops():
    assert client_ip(scope(xff="6.6.6.6, 203.0.113.7, 35.191.0.1"), 2) == "203.0.113.7"


def test_missing_or_short_header_falls_back_to_peer():
    assert client_ip(scope("10.0.0.9"), 1) == "10.0.0.9"
    assert client_ip(scope("10.0.0.9", "203.0.113.7"), 2) == "10.0.0.9"


def test_garbage_entry_falls_back_to_peer():
    assert client_ip(scope("10.0.0.9", "not-an-ip"), 1) == "10.0.0.9"


def test_ipv6_normalized():
    assert client_ip(scope(xff="2001:DB8::1"), 1) == "2001:db8::1"
