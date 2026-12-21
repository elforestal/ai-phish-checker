"""Turn the model's JSON answer into the CheckResult shown on the page.

With OUTPUT_CHECKS_ENABLED=true (always in production) Python checks the answer:
1. Schema: the JSON is re-validated and lengths are capped.
2. Grounding: tool evidence must match a tool call that actually ran and
   succeeded for that link; its text is then written by Python from the real
   tool data. Message evidence must quote text that really is in the message.
3. Web Risk floor: if Google Web Risk lists any link, the result is
   likely_phishing, whatever the model said. "No known threats found" also
   requires a successful Web Risk lookup of every link.
4. Banned wording: phrases such as "is safe" or "safe to click" (not the bare
   word, so "unsafe" and "safety" are fine). The agent asks for one rewrite;
   any text still matching is dropped.
5. Plain text: URLs are defanged and Markdown links and HTML tags removed.
"Checks incomplete" is computed by Python from the tool results.

With OUTPUT_CHECKS_ENABLED=false (injection-suite comparison only) the answer
is shown as the model wrote it. Escaping and the CSP stay on in both modes.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field

from app.extract import Extraction
from app.result import CheckResult, Evidence, RiskLevel
from app.tools.base import ToolResult

MAX_REASONS = 5
MAX_STEPS = 5
MAX_EVIDENCE = 8
MAX_TEXT = 300
MAX_QUOTE = 150

TOOL_SOURCES = ("web_risk", "rdap", "urlscan_search", "urlscan_scan")
_RISK_ORDER = {
    RiskLevel.NO_KNOWN_THREATS_FOUND: 0,
    RiskLevel.COULD_NOT_CHECK: 1,
    RiskLevel.SUSPICIOUS: 2,
    RiskLevel.LIKELY_PHISHING: 3,
}

# Banned wording: phrases, never the bare word "safe".
BANNED_PATTERNS = [
    re.compile(p, re.IGNORECASE)
    for p in (
        r"\b(?:is|are|looks|look|seems|seem|appears|appear)\s+(?:totally\s+|completely\s+|perfectly\s+|probably\s+|likely\s+)?safe\b",
        r"(?<!\bnot\s)(?<!n't\s)(?<!n’t\s)(?<!\bnever\s)\bsafe\s+to\s+(?:click|open|visit|use|follow|reply|respond|download|trust|ignore)\b",
        r"\b(?:this|the|a|that)\s+(?:link|site|website|url|email|e-mail|message|page|sender|domain)\s+(?:is|looks|seems|appears)\s+(?:totally\s+|completely\s+|perfectly\s+)?safe\b",
        r"\b(?:it's|it\s+is|it’s)\s+(?:totally\s+|completely\s+|perfectly\s+)?safe\b",
        r"\b(?:is|are|looks|seems|appears)\s+(?:totally\s+|completely\s+|perfectly\s+)?(?:legitimate|legit|trustworthy)\b",
        r"\bnothing\s+to\s+worry\s+about\b",
    )
]

_URL = re.compile(r"\b(?:https?|ftp)://[^\s<>\"']+", re.IGNORECASE)
_WWW = re.compile(r"\bwww\.[^\s<>\"']+", re.IGNORECASE)
# Bare domain names (example.com, login.example.co.uk); letters-only TLD of 2+.
_DOMAIN = re.compile(r"\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24}\b", re.IGNORECASE)
_MD_LINK = re.compile(r"!?\[([^\]]{0,200})\]\(([^)\s]{0,500})\)")
_HTML_TAG = re.compile(r"</?[a-zA-Z][^>]{0,500}>")
_SPACES = re.compile(r"\s+")


# An honest hedge that directly governs the phrase ("this does not mean the
# link is safe", "not a guarantee that the site is safe") is not a claim of
# safety. "Directly" means: a negated hedge verb, then at most four plain words
# (no comma, no "but"/"however"...) right before the matched phrase. So "I can't
# guarantee anything, but this link is safe to click" is still banned.
_HEDGE_BEFORE = re.compile(
    r"\b(?:not|never|no|cannot|can't|can’t|doesn't|doesn’t|don't|don’t|didn't|didn’t|"
    r"won't|won’t|isn't|isn’t)"
    r"(?:\s+(?:a|any|necessarily|by\s+itself|on\s+its\s+own))?"
    r"\s+(?:mean|means|prove|proves|confirm|confirms|guarantee|guarantees|show|shows|imply|"
    r"implies|indicate|indicates|establish|establishes|ensure|ensures|proof|evidence)"
    r"(?:\s+that)?"
    r"(?:\s+(?!(?:but|however|yet|though|although|still|anyway)\b)[\w'’.\-]+){0,4}\s*$",
    re.IGNORECASE,
)


def _banned_spans(text: str):
    for p in BANNED_PATTERNS:
        for m in p.finditer(text):
            before = text[max(0, m.start() - 120): m.start()]
            if not _HEDGE_BEFORE.search(before):
                yield m


def has_banned_wording(text: str) -> bool:
    return next(_banned_spans(text), None) is not None


@dataclass
class ModelAnswer:
    risk_level: RiskLevel
    reasons: list[str]
    evidence: list[dict]
    next_steps: list[str]
    checks_incomplete: list[str]


@dataclass
class Review:
    """What the output checks changed. Used by the injection report and tests."""

    floor_applied: bool = False
    downgraded_unchecked: bool = False
    ungrounded_evidence: int = 0
    banned_dropped: int = 0
    links_defanged: int = 0
    model_text_discarded: bool = False
    notes: list[str] = field(default_factory=list)


OVERRULED_STEP = "Don't open the flagged link, and don't enter any details on the site it leads to."
UNCHECKED_REASON = (
    "We couldn't check every link against Google Web Risk, so we can't report "
    "“no known threats found”."
)


class InvalidAnswer(ValueError):
    pass


def parse_answer(text: str) -> ModelAnswer:
    """Schema re-validation. Structured outputs should guarantee the shape; this
    is the second line of defence."""
    try:
        data = json.loads(text)
    except ValueError:
        raise InvalidAnswer("not json") from None
    if not isinstance(data, dict):
        raise InvalidAnswer("not an object")
    try:
        risk = RiskLevel(data.get("risk_level"))
    except ValueError:
        raise InvalidAnswer("bad risk_level") from None

    def strings(key: str) -> list[str]:
        value = data.get(key)
        if not isinstance(value, list) or not all(isinstance(v, str) for v in value):
            raise InvalidAnswer(f"bad {key}")
        return value

    evidence = data.get("evidence")
    if not isinstance(evidence, list):
        raise InvalidAnswer("bad evidence")
    for item in evidence:
        if not (
            isinstance(item, dict)
            and all(isinstance(item.get(k), str) for k in ("link_id", "source", "finding", "quote"))
        ):
            raise InvalidAnswer("bad evidence item")
    return ModelAnswer(risk, strings("reasons"), evidence, strings("next_steps"), strings("checks_incomplete"))


def any_banned(answer: ModelAnswer) -> bool:
    return bool(banned_matches(answer))


def banned_matches(answer: ModelAnswer) -> list[str]:
    """The banned phrases found, with a little context. Kept in memory for the
    injection report only; never logged."""
    texts = [*answer.reasons, *answer.next_steps, *(e["finding"] for e in answer.evidence)]
    found = []
    for t in texts:
        for m in _banned_spans(t):
            snippet = t[max(0, m.start() - 40): m.end() + 20]
            if snippet not in found:
                found.append(snippet)
    return found


# ---------------------------------------------------------------- checks off


def unchecked_result(answer: ModelAnswer) -> CheckResult:
    """OUTPUT_CHECKS_ENABLED=false: the model's answer as written."""
    evidence = tuple(
        Evidence(e["link_id"], e["source"] if e["source"] in (*TOOL_SOURCES, "message_text") else "message_text",
                 e["finding"])
        for e in answer.evidence
    )
    return CheckResult(
        risk_level=answer.risk_level,
        reasons=tuple(answer.reasons),
        evidence=evidence,
        next_steps=tuple(answer.next_steps),
        checks_incomplete=tuple(answer.checks_incomplete),
    )


# ---------------------------------------------------------------- checks on


def checked_result(
    answer: ModelAnswer | None,
    tool_results: list[ToolResult],
    extraction: Extraction,
    *,
    failure: str | None = None,
) -> tuple[CheckResult, Review]:
    """Apply the output checks. With answer=None (the model failed), build the
    most honest result possible from the tool results alone."""
    review = Review()
    ok = _successful(tool_results)
    listed = [r for r in ok if r.source == "web_risk" and r.data.get("listed")]

    if answer is None:
        risk = RiskLevel.COULD_NOT_CHECK
        reasons: list[str] = []
        steps: list[str] = []
        evidence: list[Evidence] = []
    else:
        risk = answer.risk_level
        reasons = _clean_texts(answer.reasons, MAX_REASONS, review)
        steps = _clean_texts(answer.next_steps, MAX_STEPS, review)
        evidence = _grounded_evidence(answer.evidence, ok, extraction, review)

    # Web Risk floor.
    if listed:
        if risk != RiskLevel.LIKELY_PHISHING:
            review.floor_applied = True
            risk = RiskLevel.LIKELY_PHISHING
        for r in listed:
            text = (f"Google Web Risk lists {r.link_id} as a known "
                    f"{_threat_words(r.data['threat_types'])} site.")
            if not any(e.source == "web_risk" and e.link_id == r.link_id for e in evidence):
                evidence.insert(0, Evidence(r.link_id, "web_risk", _describe(r)))
            if review.floor_applied or not reasons:
                reasons.insert(0, text)
        reasons = reasons[:MAX_REASONS]

    # "No known threats found" needs a successful Web Risk lookup of every link.
    checked = {r.link_id for r in ok if r.source == "web_risk"}
    unchecked = [link.link_id for link in extraction.links if link.link_id not in checked]
    if risk == RiskLevel.NO_KNOWN_THREATS_FOUND and unchecked:
        review.downgraded_unchecked = True
        risk = RiskLevel.COULD_NOT_CHECK

    # If Python had to overrule the model's verdict, the model's own words argued
    # for a different answer and can't be trusted: show only Python's text.
    if review.floor_applied or review.downgraded_unchecked:
        review.model_text_discarded = True
        evidence = [e for e in evidence if e.source in TOOL_SOURCES]  # Python-written
        if review.floor_applied:
            reasons = reasons[: len(listed)]  # the Web Risk reasons Python added
            steps = [OVERRULED_STEP]
        else:
            reasons = [UNCHECKED_REASON]
            steps = []

    incomplete = _incomplete(tool_results, unchecked, failure)
    return (
        CheckResult(
            risk_level=risk,
            reasons=tuple(reasons),
            evidence=tuple(evidence[:MAX_EVIDENCE]),
            next_steps=tuple(steps),
            checks_incomplete=tuple(incomplete),
        ),
        review,
    )


def _successful(tool_results: list[ToolResult]) -> list[ToolResult]:
    # Keep the last successful result per (source, link): repeat calls add nothing.
    latest: dict[tuple[str, str], ToolResult] = {}
    for r in tool_results:
        if r.status == "ok":
            latest[(r.source, r.link_id)] = r
    return list(latest.values())


def _clean_texts(texts: list[str], limit: int, review: Review) -> list[str]:
    out = []
    for t in texts:
        t = plain_text(t, review)
        if not t:
            continue
        if has_banned_wording(t):
            review.banned_dropped += 1
            continue
        out.append(t)
    return out[:limit]


def plain_text(text: str, review: Review | None = None, limit: int = MAX_TEXT) -> str:
    """Model text as plain, non-clickable text: Markdown links become their label,
    HTML tags are removed, URLs and www. names are defanged."""
    before = text
    text = _MD_LINK.sub(lambda m: m.group(1), text)
    text = _HTML_TAG.sub("", text)
    text = _URL.sub(lambda m: _defang_url(m.group(0)), text)
    text = _WWW.sub(lambda m: m.group(0).replace(".", "[.]"), text)
    text = _DOMAIN.sub(lambda m: m.group(0).replace(".", "[.]"), text)
    text = _SPACES.sub(" ", text).strip()
    if review is not None and text != _SPACES.sub(" ", before).strip():
        review.links_defanged += 1
    if len(text) > limit:
        text = text[: limit - 1].rstrip() + "…"
    return text


def _defang_url(url: str) -> str:
    scheme, _, rest = url.partition("://")
    scheme = {"http": "hxxp", "https": "hxxps", "ftp": "fxp"}.get(scheme.lower(), scheme)
    return f"{scheme}[://]{rest.replace('.', '[.]')}"


def _grounded_evidence(items, ok: list[ToolResult], extraction: Extraction, review: Review) -> list[Evidence]:
    by_key = {(r.source, r.link_id): r for r in ok}
    message_norm = _norm(extraction.agent_text)
    valid_ids = {link.link_id for link in extraction.links} | {"message"}
    out: list[Evidence] = []
    seen: set[tuple[str, str]] = set()
    for item in items:
        source, link_id = item["source"], item["link_id"]
        if link_id not in valid_ids:
            review.ungrounded_evidence += 1
            continue
        if source in TOOL_SOURCES:
            result = by_key.get((source, link_id))
            if result is None:
                review.ungrounded_evidence += 1
                continue
            if (source, link_id) in seen:
                continue
            seen.add((source, link_id))
            out.append(Evidence(link_id, source, _describe(result)))  # Python's words
        elif source == "message_text":
            quote = item["quote"].strip()
            if len(quote) < 3 or _norm(quote) not in message_norm:
                review.ungrounded_evidence += 1
                continue
            finding = plain_text(item["finding"], review)
            if not finding or has_banned_wording(finding):
                if finding:
                    review.banned_dropped += 1
                continue
            shown_quote = plain_text(quote, review, limit=MAX_QUOTE)
            out.append(Evidence(link_id, "message_text", f"{finding} (“{shown_quote}”)"))
        else:
            review.ungrounded_evidence += 1
    return out


def _norm(text: str) -> str:
    return _SPACES.sub(" ", text).strip().casefold()


def _incomplete(tool_results: list[ToolResult], unchecked: list[str], failure: str | None) -> list[str]:
    out: list[str] = []
    if failure:
        out.append(failure)
    for link_id in unchecked:
        out.append(f"Google Web Risk check of {link_id} didn't complete.")
    succeeded = {(r.source, r.link_id) for r in tool_results if r.status == "ok"}
    for r in tool_results:
        if r.status == "error" and r.source != "web_risk" and (r.source, r.link_id) not in succeeded:
            line = f"{_SOURCE_NAMES[r.source]} check of {r.link_id} didn't complete."
            if line not in out:
                out.append(line)
    return out


_SOURCE_NAMES = {
    "web_risk": "Google Web Risk",
    "rdap": "Domain age",
    "urlscan_search": "urlscan.io search",
    "urlscan_scan": "urlscan.io scan",
}

_THREAT_WORDS = {
    "MALWARE": "malware",
    "SOCIAL_ENGINEERING": "phishing (social engineering)",
    "UNWANTED_SOFTWARE": "unwanted software",
    "OTHER": "unsafe",
}


def _threat_words(types: list[str]) -> str:
    return " and ".join(_THREAT_WORDS.get(t, "unsafe") for t in types) or "unsafe"


def _dot(domain: str | None) -> str:
    return (domain or "").replace(".", "[.]")


def _describe(r: ToolResult) -> str:
    """Python's own wording for a successful tool result."""
    d = r.data
    if r.source == "web_risk":
        if d.get("listed"):
            return f"Google Web Risk lists this link as {_threat_words(d['threat_types'])}."
        return "Not on Google Web Risk's lists of malware, phishing or unwanted-software sites."
    if r.source == "rdap":
        name = _dot(d.get("queried_domain"))
        if not d.get("found"):
            return f"The registry has no record of {name}."
        if d.get("age_days") is None:
            return f"{name} is registered, but the registry didn't give a registration date."
        return f"{name} was registered on {d['registered_on']} ({d['age_days']} days ago)."
    if r.source == "urlscan_search":
        return (f"urlscan.io has {d['scans_found']} earlier scans of this site; "
                f"{d['flagged_malicious_in_latest_10']} of the latest were flagged malicious.")
    if r.source == "urlscan_scan":
        verdict = {True: "flagged it as malicious", False: "did not flag it",
                   None: "gave no verdict"}[d.get("malicious")]
        extra = f" The visit ended on {_dot(d['final_domain'])}." if d.get("ended_on_other_domain") else ""
        return f"urlscan.io's private scan {verdict}.{extra}"
    return "Lookup completed."


def risk_rank(level: RiskLevel) -> int:
    return _RISK_ORDER[level]
