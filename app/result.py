"""The result of one check, as shown on the page."""

from __future__ import annotations

from dataclasses import dataclass
from enum import StrEnum
from typing import Literal


class RiskLevel(StrEnum):
    LIKELY_PHISHING = "likely_phishing"
    SUSPICIOUS = "suspicious"
    NO_KNOWN_THREATS_FOUND = "no_known_threats_found"
    COULD_NOT_CHECK = "could_not_check"


EvidenceSource = Literal["web_risk", "rdap", "urlscan_search", "urlscan_scan", "message_text"]


@dataclass(frozen=True)
class Evidence:
    link_id: str  # "L1".. or "message"
    source: EvidenceSource
    finding: str


@dataclass(frozen=True)
class CheckResult:
    risk_level: RiskLevel
    reasons: tuple[str, ...] = ()
    evidence: tuple[Evidence, ...] = ()
    next_steps: tuple[str, ...] = ()
    checks_incomplete: tuple[str, ...] = ()
    # True only for the development placeholder; the page shows a banner.
    placeholder: bool = False

    @property
    def has_web_risk_evidence(self) -> bool:
        return any(e.source == "web_risk" for e in self.evidence)
