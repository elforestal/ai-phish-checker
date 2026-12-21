"""Content-free JSON logging.

Rules:
- Our events go through log_event(). Only fields in ALLOWED_FIELDS are kept, and
  string values must be short plain tokens (letters, digits, _ / -). Anything
  with a dot, colon, @ or space (URLs, domains, emails, sentences) becomes
  "[redacted]".
- Records from libraries (uvicorn, httpx, Anthropic, Google) are reduced to
  logger name, level and exception type. Their messages and tracebacks are
  dropped, because they can contain URLs or request data. The only exception is
  uvicorn's own INFO lifecycle lines ("Uvicorn running on ...").
- The uvicorn access log is disabled.
"""

from __future__ import annotations

import json
import logging
import re
import sys
from datetime import datetime, timezone

ALLOWED_FIELDS = frozenset(
    {
        "check_id",
        "outcome",
        "risk_level",
        "link_count",
        "links_ignored",
        "dropped",
        "latency_ms",
        "status_code",
        "method",
        "route",
        "error_type",
        "input_bytes",
        "reason",
        "checks_incomplete",
        "placeholder",
        "tool",
        "tool_calls",
        "model_calls",
        "input_tokens",
        "output_tokens",
        "cost_usd",
    }
)
_SAFE_STR = re.compile(r"[A-Za-z0-9_/\-]{0,64}")
_SAFE_LIBRARY_INFO_LOGGERS = frozenset({"uvicorn.error"})
_QUIET_LIBRARIES = (
    "httpx", "httpcore", "anthropic", "google", "grpc", "urllib3", "multipart",
    "ioc_finder", "ioc_fanger",
)

_logger = logging.getLogger("phishchecker")


def _clean(value):
    if value is None or isinstance(value, bool):
        return value
    if isinstance(value, (int, float)):
        return value
    if isinstance(value, str):
        return value if _SAFE_STR.fullmatch(value) else "[redacted]"
    if isinstance(value, dict):
        return {
            k: _clean(v)
            for k, v in list(value.items())[:20]
            if isinstance(k, str) and _SAFE_STR.fullmatch(k)
        }
    if isinstance(value, (list, tuple)):
        return [_clean(v) for v in value[:20]]
    return "[redacted]"


def log_event(event: str, level: int = logging.INFO, **fields) -> None:
    """Log one event with allow-listed, content-free fields."""
    clean = {k: _clean(v) for k, v in fields.items() if k in ALLOWED_FIELDS}
    name = event if _SAFE_STR.fullmatch(event) else "invalid_event"
    _logger.log(level, name, extra={"pc_event": name, "pc_fields": clean})


class JsonFormatter(logging.Formatter):
    def format(self, record: logging.LogRecord) -> str:
        out = {
            "time": datetime.fromtimestamp(record.created, timezone.utc).isoformat(
                timespec="milliseconds"
            ),
            "severity": record.levelname,
        }
        if hasattr(record, "pc_event"):
            out["event"] = record.pc_event
            out.update(record.pc_fields)
        else:
            out["event"] = "library_log"
            out["logger"] = record.name[:64]
            if record.levelno == logging.INFO and record.name in _SAFE_LIBRARY_INFO_LOGGERS:
                out["message"] = record.getMessage()[:200]
        if record.exc_info and record.exc_info[0] is not None:
            out["error_type"] = record.exc_info[0].__name__
        return json.dumps(out, ensure_ascii=True)


class _StdoutHandler(logging.Handler):
    """Writes to whatever sys.stdout is at the time (works with test capture)."""

    def emit(self, record: logging.LogRecord) -> None:
        try:
            sys.stdout.write(self.format(record) + "\n")
            sys.stdout.flush()
        except Exception:  # never let logging break a request
            pass


def setup_logging() -> None:
    """Install the JSON handler and quiet everything else. Safe to call twice."""
    logging.raiseExceptions = False  # a failing handler must not print the record
    root = logging.getLogger()
    if not any(getattr(h, "pc_handler", False) for h in root.handlers):
        handler = _StdoutHandler()
        handler.pc_handler = True
        handler.setFormatter(JsonFormatter())
        root.addHandler(handler)
    root.setLevel(logging.INFO)

    for name in ("uvicorn", "uvicorn.error"):
        lg = logging.getLogger(name)
        lg.handlers.clear()
        lg.propagate = True
    access = logging.getLogger("uvicorn.access")
    access.handlers.clear()
    access.propagate = False
    access.disabled = True

    for name in _QUIET_LIBRARIES:
        logging.getLogger(name).setLevel(logging.WARNING)
