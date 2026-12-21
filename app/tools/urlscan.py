"""urlscan.io search and private scan. OFF by default (URLSCAN_ENABLED=false).

urlscan.io's terms require written permission for commercial use, so this
stays off until that permission exists. While off, no request is ever made.
Tests use mocked responses only.

- Scans are always submitted with visibility "private" (VISIBILITY is a
  constant, not a setting). The template's bug was leaving it unset.
- A live scan makes urlscan.io visit the link, so it also requires the
  visitor's explicit opt-in for this check.
- Only allow-listed fields come back: verdict flag and score, the final
  domain (validated as a hostname) and scan counts. No page title, HTML,
  text or screenshots reach the model.
- The scan UUID from the response is validated before it is put in a URL.
"""

from __future__ import annotations

import asyncio
import re
import time
from collections.abc import Awaitable, Callable

import httpx
from pydantic import SecretStr

from app.extract import Link
from app.tools.base import ToolError, ToolResult, fetch_json, log_tool, require_clean_link

SEARCH_URL = "https://urlscan.io/api/v1/search/"
SCAN_URL = "https://urlscan.io/api/v1/scan/"
RESULT_URL = "https://urlscan.io/api/v1/result/{uuid}/"
VISIBILITY = "private"

MAX_SEARCH_BYTES = 1024 * 1024
MAX_RESULT_BYTES = 4 * 1024 * 1024

_UUID = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
_HOST = re.compile(r"^(?=.{1,253}$)(?:(?!-)[a-z0-9-]{1,63}(?<!-)\.)+[a-z0-9-]{2,63}$")
_DATE = re.compile(r"^\d{4}-\d{2}-\d{2}")


class UrlscanTool:
    def __init__(
        self,
        api_key: SecretStr,
        client: httpx.AsyncClient,
        *,
        enabled: bool,
        timeout: float = 8.0,
        first_poll_after: float = 10.0,
        poll_every: float = 2.0,
        max_wait: float = 30.0,
        sleep: Callable[[float], Awaitable[None]] = asyncio.sleep,
    ):
        self._key = api_key
        self._client = client
        self._enabled = enabled
        self._timeout = timeout
        self._first_poll_after = first_poll_after
        self._poll_every = poll_every
        self._max_wait = max_wait
        self._sleep = sleep

    # --- search: past public scans of the same domain (does not visit the link)

    async def search(self, link: Link) -> ToolResult:
        started = time.monotonic()
        try:
            data = await self._search(link)
            result = ToolResult("urlscan_search", "urlscan_search", link.link_id, "ok", data)
        except ToolError as e:
            result = ToolResult("urlscan_search", "urlscan_search", link.link_id, "error", error=e.code)
        log_tool(result, started)
        return result

    async def _search(self, link: Link) -> dict:
        key = self._check_enabled()
        require_clean_link(link)
        if link.is_ip or not _HOST.fullmatch(link.host):
            raise ToolError("bad_link")  # IP literals and odd hosts: no search
        status, body = await fetch_json(
            self._client,
            "GET",
            SEARCH_URL,
            params={"q": f'page.domain:"{link.host}"', "size": "10"},
            headers={"API-Key": key},
            max_bytes=MAX_SEARCH_BYTES,
            timeout=self._timeout,
        )
        if status != 200 or not isinstance(body, dict):
            raise ToolError("http_status" if status != 200 else "bad_response")
        results = body.get("results")
        total = body.get("total")
        if not isinstance(results, list) or not isinstance(total, int):
            raise ToolError("bad_response")
        flagged = 0
        latest = None
        for item in results[:10]:
            if not isinstance(item, dict):
                continue
            verdicts = item.get("verdicts")
            if isinstance(verdicts, dict) and verdicts.get("malicious") is True:
                flagged += 1
            task = item.get("task")
            when = task.get("time") if isinstance(task, dict) else None
            if isinstance(when, str) and _DATE.match(when):
                day = when[:10]
                latest = day if latest is None or day > latest else latest
        return {
            "scans_found": max(0, min(total, 10000)),
            "flagged_malicious_in_latest_10": flagged,
            "latest_scan_date": latest,
        }

    # --- live private scan (urlscan.io visits the link): opt-in only

    async def scan(self, link: Link, *, visitor_opted_in: bool) -> ToolResult:
        started = time.monotonic()
        try:
            data = await self._scan(link, visitor_opted_in)
            result = ToolResult("urlscan_scan", "urlscan_scan", link.link_id, "ok", data)
        except ToolError as e:
            result = ToolResult("urlscan_scan", "urlscan_scan", link.link_id, "error", error=e.code)
        log_tool(result, started)
        return result

    async def _scan(self, link: Link, visitor_opted_in: bool) -> dict:
        key = self._check_enabled()
        if not visitor_opted_in:
            raise ToolError("not_opted_in")
        require_clean_link(link)

        status, body = await fetch_json(
            self._client,
            "POST",
            SCAN_URL,
            json={"url": link.url, "visibility": VISIBILITY},
            headers={"API-Key": key},
            max_bytes=MAX_SEARCH_BYTES,
            timeout=self._timeout,
        )
        if status != 200:
            raise ToolError("http_status")
        uuid = body.get("uuid") if isinstance(body, dict) else None
        if not isinstance(uuid, str) or not _UUID.fullmatch(uuid):
            raise ToolError("bad_response")

        waited = self._first_poll_after
        await self._sleep(self._first_poll_after)
        while True:
            status, body = await fetch_json(
                self._client,
                "GET",
                RESULT_URL.format(uuid=uuid),
                headers={"API-Key": key},
                max_bytes=MAX_RESULT_BYTES,
                timeout=self._timeout,
            )
            if status == 200:
                return self._parse_result(link, body)
            if status != 404:
                raise ToolError("http_status")
            if waited + self._poll_every > self._max_wait:
                raise ToolError("timeout")
            await self._sleep(self._poll_every)
            waited += self._poll_every

    def _parse_result(self, link: Link, body) -> dict:
        if not isinstance(body, dict):
            raise ToolError("bad_response")
        verdicts = body.get("verdicts")
        overall = verdicts.get("overall") if isinstance(verdicts, dict) else None
        if not isinstance(overall, dict):
            raise ToolError("bad_response")
        malicious = overall.get("malicious")
        score = overall.get("score")
        page = body.get("page")
        final = page.get("domain") if isinstance(page, dict) else None
        final = final.lower() if isinstance(final, str) and _HOST.fullmatch(final.lower()) else None
        return {
            "malicious": malicious if isinstance(malicious, bool) else None,
            "score": max(-100, min(score, 100)) if isinstance(score, int) and not isinstance(score, bool) else None,
            "final_domain": final,
            "ended_on_other_domain": final is not None and final != link.host,
        }

    def _check_enabled(self) -> str:
        if not self._enabled:
            raise ToolError("disabled")
        key = self._key.get_secret_value()
        if not key:
            raise ToolError("not_configured")
        return key
