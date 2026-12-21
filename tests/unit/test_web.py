"""Web skeleton: pages, headers, size limits, escaping, no content echo or logging."""

import pytest
from fastapi.testclient import TestClient

from app.analyzer import PlaceholderAnalyzer
from app.main import create_app
from app.result import CheckResult, Evidence, RiskLevel
from app.security import CSP
from tests.unit.conftest import WEB_RISK_RESULT, StubAnalyzer, make_settings

CANARY = "zq-canary-7f3a9"


def assert_security_headers(response, production=False):
    h = response.headers
    assert h["content-security-policy"] == CSP
    assert "frame-ancestors 'none'" in CSP and "default-src 'none'" in CSP
    assert "'unsafe-inline'" not in CSP
    assert "cloudflare" not in CSP  # no third-party origins until Stage 5 adds Turnstile
    assert h["x-content-type-options"] == "nosniff"
    assert h["x-frame-options"] == "DENY"
    assert h["referrer-policy"] == "no-referrer"
    assert h["cache-control"] == "no-store"
    assert "server" not in h
    assert ("strict-transport-security" in h) == production


# --- pages and headers ---

def test_home_page(client):
    r = client.get("/")
    assert r.status_code == 200
    assert 'action="/check"' in r.text and 'name="message"' in r.text
    assert "can be wrong" in r.text  # disclaimer
    assert 'href="/privacy"' in r.text
    assert_security_headers(r)


def test_privacy_page_covers_active_providers_only(client):
    r = client.get("/privacy")
    assert r.status_code == 200
    for words in ["Anthropic", "Google Web Risk", "RDAP", "don't store"]:
        assert words in r.text
    # Not built yet (Stage 5), so not described.
    for words in ["Turnstile", "per visitor", "one-way", "48 hours"]:
        assert words not in r.text
    assert "urlscan.io" not in r.text  # disabled by default
    assert_security_headers(r)


def test_privacy_page_describes_abuse_controls_once_active(monkeypatch):
    monkeypatch.setattr("app.config.ABUSE_CONTROLS_ACTIVE", True)
    r = TestClient(create_app(make_settings(), analyzer=StubAnalyzer())).get("/privacy")
    for words in ["Cloudflare Turnstile", "one-way", "changes every day", "within 48 hours"]:
        assert words in r.text


def test_no_inline_script_or_style(client):
    for path in ("/", "/privacy"):
        html = client.get(path).text
        assert "<script" not in html
        assert "style=" not in html and "<style" not in html


@pytest.mark.parametrize("path", ["/docs", "/redoc", "/openapi.json", "/nope"])
def test_api_docs_disabled_and_404_page(client, path):
    r = client.get(path)
    assert r.status_code == 404
    assert "Page not found" in r.text
    assert_security_headers(r)


def test_healthz(client):
    r = client.get("/healthz")
    assert r.status_code == 200 and r.text == "ok"


def test_hsts_only_in_production():
    settings = make_settings(app_env="production", counter_store="firestore", trusted_proxy_hops=1,
                             anthropic_api_key="fake-anthropic-key", web_risk_api_key="fake-web-risk-key")
    r = TestClient(create_app(settings, analyzer=StubAnalyzer())).get("/")
    assert_security_headers(r, production=True)


def test_placeholder_refuses_production():
    settings = make_settings(app_env="production", counter_store="firestore", trusted_proxy_hops=1,
                             anthropic_api_key="fake-anthropic-key", web_risk_api_key="fake-web-risk-key")
    with pytest.raises(RuntimeError):
        PlaceholderAnalyzer(settings)


# --- the check flow (placeholder analyzer) ---

def test_check_with_placeholder_is_honest(client):
    r = client.post("/check", data={"message": "Verify at https://evil-site.com/login now"})
    assert r.status_code == 200
    assert "We couldn&#39;t complete this check" in r.text
    assert "not a real result" in r.text
    assert "hxxps://evil-site[.]com/login" in r.text
    assert_security_headers(r)


def test_empty_message_rejected(client):
    r = client.post("/check", data={"message": "   "})
    assert r.status_code == 400
    assert_security_headers(r)


def test_message_over_limit_rejected_with_413(client):
    r = client.post("/check", data={"message": "a" * 10241})
    assert r.status_code == 413
    assert "Message too long" in r.text
    assert_security_headers(r)


def test_huge_body_rejected_before_reading(client):
    r = client.post("/check", content=b"message=" + b"a" * 50_000,
                    headers={"content-type": "application/x-www-form-urlencoded"})
    assert r.status_code == 413
    assert_security_headers(r)


def test_get_on_check_not_allowed(client):
    assert client.get("/check").status_code == 405


# --- output safety ---

def test_message_is_never_echoed(client):
    r = client.post("/check", data={"message": f"Hello {CANARY} please pay https://evil-site.com/x"})
    assert CANARY not in r.text


def test_links_are_never_clickable(client):
    r = client.post("/check", data={"message": "go https://evil-site.com/login and evil-two.com"})
    assert 'href="http' not in r.text.replace('href="https://forestalsecurity.com/"', "")
    assert "hxxps://evil-site[.]com/login" in r.text


def test_markup_in_link_is_escaped():
    analyzer = StubAnalyzer(CheckResult(
        risk_level=RiskLevel.SUSPICIOUS,
        reasons=("<script>alert(1)</script>",),
        evidence=(Evidence("L1", "rdap", '<img src=x onerror="alert(1)">'),),
        next_steps=("<b>bold</b>",),
    ))
    client = TestClient(create_app(make_settings(), analyzer=analyzer))
    r = client.post("/check", data={"message": 'https://evil-site.com/"><script>alert(1)</script>'})
    assert "<script>alert" not in r.text
    assert "<img src=x" not in r.text
    assert "<b>bold</b>" not in r.text
    assert "&lt;script&gt;" in r.text


def test_disguise_notes_and_google_advisory():
    analyzer = StubAnalyzer(WEB_RISK_RESULT)
    client = TestClient(create_app(make_settings(), analyzer=analyzer))
    r = client.post("/check", data={"message": "https://paypal.com:secret123@evil-site.com/login"})
    assert "Disguised as paypal[.]com" in r.text
    assert "really goes to evil-site[.]com" in r.text
    assert "secret123" not in r.text
    assert "Advisory provided by Google." in r.text
    assert "cannot guarantee" in r.text


def test_hidden_userinfo_note():
    client = TestClient(create_app(make_settings(), analyzer=StubAnalyzer()))
    r = client.post("/check", data={"message": "https://jdoe:secret123@evil-site.com/login"})
    assert "[hidden]" in r.text
    assert "jdoe" not in r.text and "secret123" not in r.text


def test_no_google_advisory_without_web_risk_evidence():
    result = CheckResult(
        risk_level=RiskLevel.SUSPICIOUS,
        evidence=(Evidence("L1", "rdap", "Domain registered 3 days ago."),),
    )
    client = TestClient(create_app(make_settings(), analyzer=StubAnalyzer(result)))
    r = client.post("/check", data={"message": "https://evil-site.com/"})
    assert "Advisory provided by Google." not in r.text


# --- live scan opt-in ---

def test_live_scan_box_hidden_and_ignored_when_urlscan_disabled():
    analyzer = StubAnalyzer()
    client = TestClient(create_app(make_settings(), analyzer=analyzer))
    assert "allow_live_scan" not in client.get("/").text
    client.post("/check", data={"message": "https://evil-site.com/", "allow_live_scan": "yes"})
    assert analyzer.calls[-1]["allow_live_scan"] is False


def test_live_scan_box_shown_when_urlscan_enabled():
    analyzer = StubAnalyzer()
    client = TestClient(create_app(make_settings(urlscan_enabled=True), analyzer=analyzer))
    assert 'name="allow_live_scan"' in client.get("/").text
    client.post("/check", data={"message": "https://evil-site.com/"})
    assert analyzer.calls[-1]["allow_live_scan"] is False
    client.post("/check", data={"message": "https://evil-site.com/", "allow_live_scan": "yes"})
    assert analyzer.calls[-1]["allow_live_scan"] is True


# --- errors and logs carry no content ---

def test_unhandled_error_gives_500_page_and_logs_type_only(capsys):
    analyzer = StubAnalyzer(error=RuntimeError(f"boom https://{CANARY}.example/x"))
    client = TestClient(create_app(make_settings(), analyzer=analyzer))
    r = client.post("/check", data={"message": "https://evil-site.com/"})
    assert r.status_code == 500
    assert "Something went wrong" in r.text and CANARY not in r.text
    assert_security_headers(r)
    out = capsys.readouterr().out
    assert '"error_type": "RuntimeError"' in out
    assert CANARY not in out


def test_check_logs_contain_no_content(capsys):
    client = TestClient(create_app(make_settings(), analyzer=StubAnalyzer(WEB_RISK_RESULT)))
    message = (f"Dear {CANARY}, verify https://{CANARY}-bank.com/login?u={CANARY} or "
               f"https://{CANARY}:pw@evil-site.com/ and http://192.168.1.1/")
    client.post("/check", data={"message": message})
    out = capsys.readouterr().out
    assert '"event": "check_done"' in out
    assert '"link_count": 2' in out
    assert CANARY not in out
    assert "evil-site" not in out and "192.168" not in out
