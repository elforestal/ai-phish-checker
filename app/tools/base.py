"""Shared pieces for the lookup tools: result type, safe HTTP fetch, errors."""

from __future__ import annotations

import json
import time
from dataclasses import dataclass, field
from typing import Any, Literal
from urllib.parse import urlsplit

import httpx

from app.extract import Link
from app.logs import log_event

ToolName = Literal["web_risk_lookup", "domain_age_rdap", "urlscan_search", "urlscan_scan"]
Source = Literal["web_risk", "rdap", "urlscan_search", "urlscan_scan"]
Status = Literal["ok", "error", "not_applicable"]

# The only error codes a tool may report. Never exception text, URLs or bodies.
ErrorCode = Literal[
    "not_configured",  # no API key set
    "disabled",  # feature switched off (urlscan.io)
    "not_opted_in",  # live scan without the visitor's opt-in
    "bad_link",  # link failed the tool's own safety check
    "timeout",
    "network",
    "rate_limited",
    "http_status",  # unexpected HTTP status (including redirects)
    "bad_response",  # response not in the expected shape
    "too_large",  # response over the size cap
    "no_rdap_server",  # IANA bootstrap has no RDAP server for this TLD
    "is_ip_address",  # RDAP domain lookup does not apply to IP literals
    "no_registered_domain",  # host is itself a public suffix (e.g. co.uk)
]

USER_AGENT = "ai-phish-checker/0.1"


class ToolError(Exception):
    """A tool failure with a fixed code. Carries no request data."""

    def __init__(self, code: ErrorCode):
        super().__init__(code)
        self.code: ErrorCode = code


@dataclass(frozen=True)
class ToolResult:
    tool: ToolName
    source: Source
    link_id: str
    status: Status
    data: dict[str, Any] = field(default_factory=dict)
    error: ErrorCode | None = None

    def for_model(self) -> dict[str, Any]:
        """The JSON object handed to the model as the tool result."""
        out: dict[str, Any] = {"tool": self.tool, "link_id": self.link_id, "status": self.status}
        if self.status == "ok":
            out["data"] = self.data
        else:
            out["error"] = self.error
        return out


def make_http_client() -> httpx.AsyncClient:
    """HTTP client for the tools: no redirects, no proxy or .netrc from the
    environment, short default timeout."""
    return httpx.AsyncClient(
        follow_redirects=False,
        trust_env=False,
        timeout=httpx.Timeout(8.0),
        headers={"User-Agent": USER_AGENT},
    )


def require_clean_link(link: Link) -> None:
    """Defence in depth: extraction already strips userinfo, but a tool refuses
    any URL that still has it, or any non-http(s) URL."""
    parts = urlsplit(link.url)
    if parts.scheme not in ("http", "https") or "@" in parts.netloc or not parts.hostname:
        raise ToolError("bad_link")


async def fetch_json(
    client: httpx.AsyncClient,
    method: str,
    url: str,
    *,
    max_bytes: int,
    timeout: float,
    **kwargs: Any,
) -> tuple[int, Any]:
    """Send one request, stream the body with a size cap, parse JSON.

    Returns (status_code, parsed JSON or None for an empty body). Raises
    ToolError with a fixed code; the original exception is dropped (`from
    None`) because its text can contain the URL.
    """
    try:
        async with client.stream(method, url, timeout=timeout, **kwargs) as resp:
            chunks: list[bytes] = []
            size = 0
            async for chunk in resp.aiter_bytes():
                size += len(chunk)
                if size > max_bytes:
                    raise ToolError("too_large")
                chunks.append(chunk)
            status = resp.status_code
    except ToolError:
        raise
    except httpx.TimeoutException:
        raise ToolError("timeout") from None
    except httpx.HTTPError:
        raise ToolError("network") from None

    if status == 429:
        raise ToolError("rate_limited")
    body = b"".join(chunks)
    if not body.strip():
        return status, None
    try:
        return status, json.loads(body)
    except ValueError:
        if 200 <= status < 300:
            raise ToolError("bad_response") from None
        return status, None


def log_tool(result: ToolResult, started: float) -> None:
    log_event(
        "tool_done",
        tool=result.tool,
        outcome=result.status,
        error_type=result.error,
        latency_ms=int((time.monotonic() - started) * 1000),
    )
