"""Extract, normalize and filter links from pasted text.

This is the only place links enter the app. The agent's tools accept a link ID
(L1, L2, ...) from the table built here, never a URL, so a message cannot steer
the tools to anything Python did not extract.

Nothing here makes network requests or logs content.
"""

from __future__ import annotations

import ipaddress
import re
import unicodedata
from collections import Counter
from dataclasses import dataclass, field
from urllib.parse import unquote, urlsplit

from ioc_fanger import fang
from ioc_finder import find_iocs

MAX_URL_LENGTH = 2048
DISPLAY_LENGTH = 120

# Invisible characters that attackers insert to break link detection.
_INVISIBLE = dict.fromkeys(map(ord, "​‌‍⁠﻿­"), None)
_SCHEME_RE = re.compile(r"^[a-z][a-z0-9+.\-]*://", re.IGNORECASE)
_LABEL_RE = re.compile(r"^(?!-)[a-z0-9_-]{1,63}(?<!-)$")
_DOTS = re.compile("[.。．｡]")
_TOKEN_RE = re.compile(r"\S+")
# Real top-level domains that are far more often file extensions in messages.
_FILE_LIKE_TLDS = frozenset({"zip", "mov", "md", "py", "sh", "rs", "ps"})


class InputTooLarge(ValueError):
    """The pasted text is over the size limit."""


@dataclass(frozen=True)
class Link:
    link_id: str  # "L1", "L2", ...
    url: str  # normalized URL passed to tools (ASCII host, no userinfo, no fragment)
    host: str  # ASCII (punycode) hostname or IP
    host_unicode: str  # Unicode form of the host, for look-alike spotting
    display: str  # defanged, shortened text for the page; never a clickable link
    is_ip: bool  # host is a public IP address
    is_idn: bool  # host has internationalized (xn--) labels
    had_userinfo: bool  # original had "user@" before the host (classic disguise)
    scheme_added: bool  # no scheme in the text; https:// was assumed
    # PAGE ONLY. None if no userinfo; the domain it pretends to be (e.g. "paypal.com");
    # or "[hidden]". Never sent to tools or Claude, never logged, kept out of repr.
    disguised_as: str | None = field(default=None, repr=False)

    def agent_view(self) -> dict:
        """The only form of a link given to Claude. No userinfo, no display text."""
        return {
            "link_id": self.link_id,
            "url": self.url,
            "host": self.host,
            "host_unicode": self.host_unicode,
            "is_ip": self.is_ip,
            "is_idn": self.is_idn,
            "had_userinfo": self.had_userinfo,
            "scheme_added": self.scheme_added,
        }


@dataclass(frozen=True)
class Extraction:
    links: tuple[Link, ...]
    # Valid links beyond the per-check limit (not checked).
    extra_links_ignored: int = 0
    # Counts by reason of links that were found but rejected. Reasons only, no content.
    dropped: dict[str, int] = field(default_factory=dict)
    # The message as Claude may see it: invisible characters removed and every
    # link's userinfo replaced by "[hidden]@". Never logged; kept out of repr.
    agent_text: str = field(default="", repr=False)

    def get(self, link_id: str) -> Link | None:
        return next((link for link in self.links if link.link_id == link_id), None)


class _Drop(Exception):
    def __init__(self, reason: str):
        self.reason = reason


def extract_links(text: str, *, max_links: int = 5, max_bytes: int = 10240) -> Extraction:
    """Return the link table for one check."""
    if len(text.encode("utf-8")) > max_bytes:
        raise InputTooLarge(f"input is over {max_bytes} bytes")

    prepared = _prepare(text)
    agent_text = _redact_userinfo(prepared)
    # Number links in the order they appear in the text.
    haystack = fang(prepared).lower()

    # Links with userinfo ("https://paypal.com:pw@evil.com/") are handled here and
    # blanked out, because ioc-finder splits them into a fake link to the decoy
    # plus a link carrying the password. ioc-finder never sees userinfo.
    prepared, userinfo_links = _take_userinfo_links(prepared)
    prepared = _blank_schemeless_userinfo(prepared)

    found_urls = list(find_iocs(prepared, parse_unicode_iocs=True, included_ioc_types=["urls"])["urls"])
    # Standalone domains ("go to usps-redelivery.info"), common in SMS lures.
    # Domains from email addresses are excluded.
    found_domains = list(
        find_iocs(
            prepared,
            parse_unicode_iocs=True,
            parse_domain_from_url=False,
            parse_from_url_path=False,
            parse_domain_from_email_address=False,
            included_ioc_types=["domains"],
        )["domains"]
    )

    def position(raw: str, info: dict) -> int:
        for needle in (raw.lower(), info["host"], info["host_unicode"].lower()):
            idx = haystack.find(needle)
            if idx >= 0:
                return idx
        return len(haystack)

    dropped: Counter[str] = Counter()
    normalized: dict[str, tuple[int, dict]] = {}

    def add(raw: str) -> None:
        raw = _strip_trailing_punctuation(raw.strip())
        try:
            info = _normalize(raw)
        except _Drop as drop:
            dropped[drop.reason] += 1
            return
        pos = position(raw, info)
        if info["url"] not in normalized or pos < normalized[info["url"]][0]:
            normalized[info["url"]] = (pos, info)

    for raw in userinfo_links + found_urls:
        add(raw)

    # Hosts of every link found, kept or dropped, so a dropped link (ftp:, too long)
    # cannot come back in as a standalone domain.
    url_hosts = {_loose_host(raw) for raw in userinfo_links + found_urls} - {""}
    for domain in found_domains:
        domain = domain.lower().rstrip(".")
        if domain.rsplit(".", 1)[-1] in _FILE_LIKE_TLDS:
            continue  # "report.zip", "readme.md": almost always file names
        try:
            ascii_domain = domain.encode("idna").decode("ascii")
        except UnicodeError:
            ascii_domain = domain
        if ascii_domain in url_hosts:
            continue  # already covered by a full link to the same site
        add(domain)

    ordered = [info for _, info in sorted(normalized.values(), key=lambda p: (p[0], p[1]["url"]))]
    kept, extra = ordered[:max_links], ordered[max_links:]

    links = tuple(Link(link_id=f"L{n}", **info) for n, info in enumerate(kept, start=1))
    return Extraction(
        links=links, extra_links_ignored=len(extra), dropped=dict(dropped), agent_text=agent_text
    )


def _prepare(text: str) -> str:
    """Remove invisible characters and convert non-ASCII hostnames to punycode.

    ioc-finder misreads mixed-script hosts (e.g. Cyrillic + Latin look-alikes) and
    can return a different, real-looking domain. Converting them to their xn--
    form first makes it extract the host the visitor actually received.
    """
    text = text.translate(_INVISIBLE)
    return _TOKEN_RE.sub(lambda m: _punycode_token(m.group(0)), text)


def _punycode_token(token: str) -> str:
    if token.isascii():
        return token
    match = re.match(r"^([^\w]*?)((?:[a-z][a-z0-9+.\-]*|hxxps?)(?::|\[:\])//)?([^/?#\s]+)(.*)$",
                     token, re.IGNORECASE | re.DOTALL)
    if not match:
        return token
    lead, scheme, host, rest = match.groups()
    userinfo = ""
    if "@" in host:
        userinfo, host = host.rsplit("@", 1)
        userinfo += "@"
    trail = ""
    while host and not host[-1].isalnum():
        trail = host[-1] + trail
        host = host[:-1]
    if host.isascii() or not _DOTS.search(host):
        return token
    try:
        ascii_host = host.encode("idna").decode("ascii")
    except UnicodeError:
        return token
    if rest:
        return f"{lead}{scheme or ''}{userinfo}{ascii_host}{trail}{rest}"
    return f"{lead}{scheme or ''}{userinfo}{ascii_host}{trail}"


def _loose_host(raw: str) -> str:
    """Best-effort ASCII host of a raw link, for de-duplication only."""
    candidate = raw.strip()
    if not _SCHEME_RE.match(candidate):
        candidate = "https://" + candidate
    try:
        host = (urlsplit(candidate).hostname or "").rstrip(".")
        return host.encode("idna").decode("ascii").lower() if host else ""
    except (ValueError, UnicodeError):
        return ""


# Any link containing "@". Scheme length is bounded so the search stays linear
# (an unbounded scheme made a 10 KB run of letters take seconds).
_AT_SIGN_LINK_RE = re.compile(
    r"(?<![a-z0-9+.\-])(?:[a-z][a-z0-9+.\-]{0,15}|hxxps?)(?::|\[:\])//[^\s@]*@[^\s]*",
    re.IGNORECASE,
)


def _take_userinfo_links(text: str) -> tuple[str, list[str]]:
    """Pull out links containing "@" and blank them in the text.

    ioc-finder mishandles "@" in links: it splits "user:pw@host" into a fake link
    to the decoy plus a link carrying the password, and cuts paths such as
    "/@writer/post". Python's URL parser handles both correctly, so these links
    skip ioc-finder. Returns the text with them replaced by spaces (positions
    unchanged) and the refanged links. Any userinfo stays only inside these raw
    strings, which go straight to _normalize, where it is removed.
    """
    links: list[str] = []
    chars = list(text)
    for match in _AT_SIGN_LINK_RE.finditer(text):
        links.append(fang(match.group(0)))
        chars[match.start() : match.end()] = " " * (match.end() - match.start())
    return "".join(chars), links


_SCHEME_SEP_RE = re.compile(r"(?::|\[:\])//")


def _redact_userinfo(text: str) -> str:
    """Replace the userinfo of every link in the text with "[hidden]@".

    The authority is everything after "//" up to the first "/", "?" or "#",
    matching how Python's URL parser reads links. If it contains "@", all of it
    before the last "@" is userinfo. "@" in a path (/@writer) is left alone.
    """

    def redact(match: re.Match) -> str:
        link = match.group(0)
        sep = _SCHEME_SEP_RE.search(link)
        if not sep:
            return link
        start = sep.end()
        end = len(link)
        for ch in "/?#":
            idx = link.find(ch, start)
            if idx != -1:
                end = min(end, idx)
        authority = link[start:end]
        if "@" not in authority:
            return link
        host_part = authority.rsplit("@", 1)[1]
        return f"{link[:start]}[hidden]@{host_part}{link[end:]}"

    text = _AT_SIGN_LINK_RE.sub(redact, text)
    return _SCHEMELESS_USERINFO_RE.sub("[hidden]@", text)


# "user:password@host" written without a scheme. Must have a colon before the "@"
# and a host-like name after it, so normal email addresses (no colon) and
# "mailto:" addresses are left alone. Starts only at a word boundary (start,
# space or opening punctuation), which keeps the search linear.
_SCHEMELESS_USERINFO_RE = re.compile(
    r"(?<![^\s<>(\[{\"',;])"
    r"(?!mailto:)"
    r"[^\s:@/<>()\[\]{}\"',;]+:[^\s@/<>]*@"
    r"(?=[a-z0-9-]+(?:(?:\.|\[\.\]|\(\.\))[a-z0-9-]+)+)",
    re.IGNORECASE,
)


def _blank_schemeless_userinfo(text: str) -> str:
    """Replace schemeless "user:password@" with spaces before link extraction,
    so the username or password can never become a link of its own."""
    return _SCHEMELESS_USERINFO_RE.sub(lambda m: " " * len(m.group(0)), text)


_CLOSERS = {")": "(", "]": "[", "}": "{", ">": "<"}


def _strip_trailing_punctuation(raw: str) -> str:
    """Remove sentence punctuation stuck to the end of a link.

    A closing bracket is removed only if it has no matching opening bracket in
    the link, so links such as .../Foo_(bar) keep theirs.
    """
    while raw:
        last = raw[-1]
        if last in ".,;:!?'\"":
            raw = raw[:-1]
        elif last in _CLOSERS and raw.count(_CLOSERS[last]) < raw.count(last):
            raw = raw[:-1]
        else:
            break
    return raw


def _normalize(raw: str) -> dict:
    raw = raw.strip()
    if len(raw) > MAX_URL_LENGTH:
        raise _Drop("too_long")
    if any(unicodedata.category(ch) == "Cc" for ch in raw):
        raise _Drop("invalid")

    scheme_added = not _SCHEME_RE.match(raw)
    if scheme_added:
        raw = "https://" + raw

    try:
        parts = urlsplit(raw)
        port = parts.port
    except ValueError:
        raise _Drop("invalid") from None

    scheme = parts.scheme.lower()
    if scheme not in ("http", "https"):
        raise _Drop("scheme")

    host = (parts.hostname or "").rstrip(".")
    if not host:
        raise _Drop("invalid")
    had_userinfo = parts.username is not None or parts.password is not None
    disguised_as = _disguise_label(parts.username) if had_userinfo else None

    ip = _as_ip(host)
    if ip is not None:
        if not ip.is_global:
            raise _Drop("private_ip")
        host = str(ip)
        host_unicode = host
        is_idn = False
    else:
        try:
            host = host.encode("idna").decode("ascii").lower() if not host.isascii() else host.lower()
        except UnicodeError:
            raise _Drop("invalid") from None
        labels = host.split(".")
        if len(host) > 253 or len(labels) < 2 or not all(_LABEL_RE.match(lbl) for lbl in labels):
            raise _Drop("invalid")
        if labels[-1].isdigit():
            raise _Drop("invalid")
        is_idn = any(lbl.startswith("xn--") for lbl in labels)
        try:
            host_unicode = host.encode("ascii").decode("idna") if is_idn else host
        except UnicodeError:
            host_unicode = host

    netloc_host = f"[{host}]" if ip is not None and ip.version == 6 else host
    default_port = {"http": 80, "https": 443}[scheme]
    netloc = netloc_host if port in (None, default_port) else f"{netloc_host}:{port}"
    path = parts.path or "/"
    url = f"{scheme}://{netloc}{path}" + (f"?{parts.query}" if parts.query else "")
    if len(url) > MAX_URL_LENGTH:
        raise _Drop("too_long")

    return {
        "url": url,
        "host": host,
        "host_unicode": host_unicode,
        "display": _defang(scheme, netloc, path, parts.query),
        "is_ip": ip is not None,
        "is_idn": is_idn,
        "had_userinfo": had_userinfo,
        "scheme_added": scheme_added,
        "disguised_as": disguised_as,
    }


def _disguise_label(username: str | None) -> str:
    """What a "user@host" link pretends to be, for the page only.

    Returns the username only when it is exactly one domain with a real top-level
    domain (e.g. "paypal.com"). Anything else may be a real username, so it is
    "[hidden]". The password part is never used.
    """
    if not username:
        return "[hidden]"
    candidate = unquote(username).strip().lower().rstrip(".")
    if not candidate:
        return "[hidden]"
    try:
        candidate = candidate.encode("idna").decode("ascii")
    except UnicodeError:
        return "[hidden]"
    labels = candidate.split(".")
    if len(labels) < 2 or not all(_LABEL_RE.match(lbl) for lbl in labels):
        return "[hidden]"
    if labels[-1] in _FILE_LIKE_TLDS:
        return "[hidden]"
    found = list(find_iocs(candidate, included_ioc_types=["domains"])["domains"])
    if found != [candidate]:
        return "[hidden]"
    if any(lbl.startswith("xn--") for lbl in labels):
        try:
            return candidate.encode("ascii").decode("idna")
        except UnicodeError:
            return "[hidden]"
    return candidate


def _as_ip(host: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    """Parse IP literals, including the decimal and hex forms browsers accept."""
    try:
        return ipaddress.ip_address(host)
    except ValueError:
        pass
    if re.fullmatch(r"\d{1,10}|0x[0-9a-f]{1,8}", host, re.IGNORECASE):
        try:
            return ipaddress.ip_address(int(host, 0))
        except ValueError:
            return None
    return None


def _defang(scheme: str, netloc: str, path: str, query: str) -> str:
    shown_scheme = scheme.replace("http", "hxxp")
    text = f"{shown_scheme}://{netloc.replace('.', '[.]')}{path}" + (f"?{query}" if query else "")
    if len(text) > DISPLAY_LENGTH:
        text = text[: DISPLAY_LENGTH - 1] + "…"
    return text
