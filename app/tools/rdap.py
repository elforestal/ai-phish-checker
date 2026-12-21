"""Domain age from RDAP, the registries' public registration data service.

- The registry server for each top-level domain comes from IANA's bootstrap
  file (IANA_BOOTSTRAP_URL). Only https servers listed there are contacted, and
  redirects are not followed, so a query never goes anywhere else.
- Only the domain name is sent, never the full link, path or query.
- The bootstrap file is public metadata, not visitor data; it is cached in
  memory for a day.
- Only the registration date (and the age computed from it) is returned. No
  registrant, registrar or free text reaches the model.

The registered domain (example.co.uk for login.example.co.uk) comes from the
Public Suffix List bundled in the pinned `publicsuffixlist` package. The list
is read from the package's own file and is never downloaded at runtime; it is
updated by upgrading the pin. Only the list's ICANN section is used, because
that is the level at which registries hold registrations (evil.github.io is
registered as github.io). One registry query per tool call.
"""

from __future__ import annotations

import asyncio
import re
import time
from collections.abc import Callable
from datetime import UTC, date, datetime
from functools import cache

import httpx
from publicsuffixlist import PublicSuffixList

from app.extract import Link
from app.tools.base import ToolError, ToolResult, fetch_json, log_tool, require_clean_link

IANA_BOOTSTRAP_URL = "https://data.iana.org/rdap/dns.json"
BOOTSTRAP_TTL_SECONDS = 24 * 3600
MAX_BOOTSTRAP_BYTES = 2 * 1024 * 1024
MAX_RDAP_BYTES = 512 * 1024

_LABEL = re.compile(r"^(?!-)[a-z0-9-]{1,63}(?<!-)$")
_BASE_URL = re.compile(r"^https://[a-z0-9.-]+(?::\d{1,5})?(?:/[A-Za-z0-9._~/-]*)?$")


class RdapTool:
    name = "domain_age_rdap"
    source = "rdap"

    def __init__(
        self,
        client: httpx.AsyncClient,
        *,
        timeout: float = 8.0,
        today: Callable[[], date] | None = None,
    ):
        self._client = client
        self._timeout = timeout
        self._today = today or (lambda: datetime.now(UTC).date())
        self._servers: dict[str, str] | None = None
        self._fetched_at = 0.0
        self._lock = asyncio.Lock()

    async def domain_age(self, link: Link) -> ToolResult:
        started = time.monotonic()
        try:
            if link.is_ip:
                raise ToolError("is_ip_address")
            data = await self._domain_age(link)
            result = ToolResult(self.name, self.source, link.link_id, "ok", data)
        except ToolError as e:
            not_applicable = ("is_ip_address", "no_rdap_server", "no_registered_domain")
            status = "not_applicable" if e.code in not_applicable else "error"
            result = ToolResult(self.name, self.source, link.link_id, status, error=e.code)
        log_tool(result, started)
        return result

    async def _domain_age(self, link: Link) -> dict:
        require_clean_link(link)
        labels = link.host.lower().rstrip(".").split(".")
        if len(labels) < 2 or not all(_LABEL.fullmatch(lb) for lb in labels):
            raise ToolError("bad_link")

        domain = registered_domain(".".join(labels))
        if domain is None:
            raise ToolError("no_registered_domain")  # the host is itself a public suffix

        servers = await self._bootstrap()
        base = servers.get(labels[-1])
        if base is None:
            raise ToolError("no_rdap_server")

        status, body = await fetch_json(
            self._client,
            "GET",
            f"{base}domain/{domain}",
            headers={"Accept": "application/rdap+json"},
            max_bytes=MAX_RDAP_BYTES,
            timeout=self._timeout,
        )
        if status == 404:
            return {"queried_domain": domain, "found": False}
        if status != 200:
            raise ToolError("http_status")
        return self._parse(domain, body)

    def _parse(self, domain: str, body) -> dict:
        if not isinstance(body, dict) or body.get("objectClassName") != "domain":
            raise ToolError("bad_response")
        events = body.get("events")
        registered: date | None = None
        if isinstance(events, list):
            for ev in events[:50]:
                if (
                    isinstance(ev, dict)
                    and ev.get("eventAction") == "registration"
                    and isinstance(ev.get("eventDate"), str)
                ):
                    registered = _parse_date(ev["eventDate"])
                    break
        today = self._today()
        if registered is None or registered > today or registered.year < 1985:
            return {"queried_domain": domain, "found": True, "registered_on": None, "age_days": None}
        return {
            "queried_domain": domain,
            "found": True,
            "registered_on": registered.isoformat(),
            "age_days": (today - registered).days,
        }

    async def _bootstrap(self) -> dict[str, str]:
        async with self._lock:
            fresh = time.monotonic() - self._fetched_at < BOOTSTRAP_TTL_SECONDS
            if self._servers is not None and fresh:
                return self._servers
            status, body = await fetch_json(
                self._client,
                "GET",
                IANA_BOOTSTRAP_URL,
                max_bytes=MAX_BOOTSTRAP_BYTES,
                timeout=self._timeout,
            )
            if status != 200:
                raise ToolError("http_status")
            self._servers = _parse_bootstrap(body)
            self._fetched_at = time.monotonic()
            return self._servers


@cache
def _psl() -> PublicSuffixList:
    """The bundled list, ICANN section only. Loaded once, from the package file."""
    return PublicSuffixList(only_icann=True, accept_unknown=True)


def registered_domain(host: str) -> str | None:
    """The domain a registry holds for this ASCII (punycode) host, or None if
    the host is itself a public suffix. A TLD newer than the bundled list is
    treated as a one-label suffix."""
    domain = _psl().privatesuffix(host.lower().rstrip("."))
    if domain is None or not all(_LABEL.fullmatch(lb) for lb in domain.split(".")):
        return None
    return domain


def _parse_bootstrap(body) -> dict[str, str]:
    """Map each TLD to its registry's https base URL (ending in "/")."""
    if not isinstance(body, dict) or not isinstance(body.get("services"), list):
        raise ToolError("bad_response")
    servers: dict[str, str] = {}
    for service in body["services"]:
        if not (isinstance(service, list) and len(service) == 2):
            continue
        tlds, urls = service
        if not (isinstance(tlds, list) and isinstance(urls, list)):
            continue
        base = next(
            (u for u in urls if isinstance(u, str) and _BASE_URL.fullmatch(u.lower())), None
        )
        if base is None:
            continue
        base = base if base.endswith("/") else base + "/"
        for tld in tlds:
            if isinstance(tld, str) and _LABEL.fullmatch(tld.lower()):
                servers[tld.lower()] = base
    if not servers:
        raise ToolError("bad_response")
    return servers


def _parse_date(value: str) -> date | None:
    try:
        return datetime.fromisoformat(value[:40]).date()
    except ValueError:
        return None
