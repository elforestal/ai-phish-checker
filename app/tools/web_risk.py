"""Google Web Risk, Lookup API only (uris.search).

Rules (docs/PLAN.md, "Google Web Risk rules"):
- This module wraps exactly one endpoint, WEB_RISK_SEARCH_URL. There is no
  code for any other Web Risk API: the list-download APIs move lookups to paid
  pricing, and the submission and evaluation APIs may share submitted links
  with third parties. A unit test checks the whole app/ tree for this.
- One live lookup per check. Results are never cached, so nothing is reused
  after the response's expireTime.
- The API key goes in a request header, so it never appears in a URL.
- Sending a link to uris.search does not visit it.
"""

from __future__ import annotations

import time

import httpx
from pydantic import SecretStr

from app.extract import Link
from app.tools.base import ToolError, ToolResult, fetch_json, log_tool, require_clean_link

WEB_RISK_SEARCH_URL = "https://webrisk.googleapis.com/v1/uris:search"

THREAT_TYPES = ("MALWARE", "SOCIAL_ENGINEERING", "UNWANTED_SOFTWARE")

# Plain-English labels; anything outside this list is reported as "OTHER".
THREAT_LABELS = {
    "MALWARE": "malware",
    "SOCIAL_ENGINEERING": "social engineering (phishing)",
    "UNWANTED_SOFTWARE": "unwanted software",
}

MAX_RESPONSE_BYTES = 64 * 1024


class WebRiskTool:
    name = "web_risk_lookup"
    source = "web_risk"

    def __init__(self, api_key: SecretStr, client: httpx.AsyncClient, *, timeout: float = 8.0):
        self._key = api_key
        self._client = client
        self._timeout = timeout

    async def lookup(self, link: Link) -> ToolResult:
        started = time.monotonic()
        try:
            data = await self._lookup(link)
            result = ToolResult(self.name, self.source, link.link_id, "ok", data)
        except ToolError as e:
            result = ToolResult(self.name, self.source, link.link_id, "error", error=e.code)
        log_tool(result, started)
        return result

    async def _lookup(self, link: Link) -> dict:
        key = self._key.get_secret_value()
        if not key:
            raise ToolError("not_configured")
        require_clean_link(link)

        params = [("threatTypes", t) for t in THREAT_TYPES] + [("uri", link.url)]
        status, body = await fetch_json(
            self._client,
            "GET",
            WEB_RISK_SEARCH_URL,
            params=params,
            headers={"X-Goog-Api-Key": key},
            max_bytes=MAX_RESPONSE_BYTES,
            timeout=self._timeout,
        )
        if status != 200:
            raise ToolError("http_status")
        if body is None:
            body = {}
        if not isinstance(body, dict):
            raise ToolError("bad_response")

        threat = body.get("threat")
        if threat is None:
            return {"listed": False, "threat_types": []}
        if not isinstance(threat, dict) or not isinstance(threat.get("threatTypes"), list):
            raise ToolError("bad_response")
        types = []
        for t in threat["threatTypes"][:10]:
            label = t if isinstance(t, str) and t in THREAT_LABELS else "OTHER"
            if label not in types:
                types.append(label)
        if not types:
            raise ToolError("bad_response")
        return {"listed": True, "threat_types": types}
