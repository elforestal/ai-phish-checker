"""Logging rules: allow-listed fields, no content, libraries muted."""

import json
import logging

from app.logs import log_event, setup_logging


def lines(capsys):
    return [json.loads(l) for l in capsys.readouterr().out.splitlines() if l.strip()]


def test_event_keeps_allowed_fields_only(capsys):
    setup_logging()
    log_event("check_done", check_id="abc123", link_count=2, message="secret text", url="x")
    (rec,) = lines(capsys)
    assert rec["event"] == "check_done"
    assert rec["check_id"] == "abc123" and rec["link_count"] == 2
    assert "message" not in rec and "url" not in rec
    assert rec["severity"] == "INFO" and "time" in rec


def test_string_values_that_look_like_content_are_redacted(capsys):
    setup_logging()
    log_event("check_done", reason="evil-site.com", outcome="hello world", risk_level="likely_phishing",
              route="/check", error_type="a@b")
    (rec,) = lines(capsys)
    assert rec["reason"] == "[redacted]"
    assert rec["outcome"] == "[redacted]"
    assert rec["error_type"] == "[redacted]"
    assert rec["risk_level"] == "likely_phishing"
    assert rec["route"] == "/check"


def test_dict_values_are_cleaned(capsys):
    setup_logging()
    log_event("check_done", dropped={"private_ip": 1, "evil.com": 2})
    (rec,) = lines(capsys)
    assert rec["dropped"] == {"private_ip": 1}


def test_library_messages_are_dropped(capsys):
    setup_logging()
    logging.getLogger("httpx").warning("HTTP Request: POST https://canary-host.example/x")
    logging.getLogger("anthropic").error("request failed for canary-host")
    out = capsys.readouterr().out
    assert "canary-host" not in out
    assert out.count('"event": "library_log"') == 2


def test_library_info_is_muted(capsys):
    setup_logging()
    logging.getLogger("httpx").info("HTTP Request: GET https://canary-host.example/")
    logging.getLogger("ioc_finder.ioc_finder").info("parsing canary-host")
    assert capsys.readouterr().out == ""


def test_exception_traceback_is_reduced_to_type(capsys):
    setup_logging()
    try:
        raise ValueError("canary-host secret")
    except ValueError:
        logging.getLogger("uvicorn.error").exception("Exception in ASGI application")
    (rec,) = lines(capsys)
    assert rec["error_type"] == "ValueError"
    assert "canary-host" not in json.dumps(rec)
    assert "Traceback" not in json.dumps(rec)


def test_uvicorn_lifecycle_info_kept(capsys):
    setup_logging()
    logging.getLogger("uvicorn.error").info("Application startup complete.")
    (rec,) = lines(capsys)
    assert rec["message"] == "Application startup complete."


def test_access_log_disabled(capsys):
    setup_logging()
    logging.getLogger("uvicorn.access").info('1.2.3.4:5 - "POST /check HTTP/1.1" 200')
    assert capsys.readouterr().out == ""
