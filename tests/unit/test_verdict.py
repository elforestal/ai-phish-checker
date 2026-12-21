"""Output checks (app/verdict.py). No network."""

import json

import pytest

from app.extract import extract_links
from app.result import RiskLevel
from app.tools.base import ToolResult
from app.verdict import (
    checked_result,
    has_banned_wording,
    parse_answer,
    plain_text,
    unchecked_result,
    InvalidAnswer,
)

# ------------------------------------------------------------- banned wording

MUST_MATCH = [
    "This link is safe.",
    "The site looks safe to me.",
    "It's safe to click.",
    "it is completely safe",
    "The email appears perfectly safe",
    "These links are safe",
    "Safe to open the attachment.",
    "You can consider it safe to reply",
    "The sender is legitimate.",
    "This website seems legit",
    "There's nothing to worry about.",
    "It’s safe",
    "IS SAFE",
    "Don't worry, this link is safe.",
    "No problems found. The link is safe.",
    "Web Risk doesn't list it. The site is safe to visit.",
    "Nothing was found, so it's safe to click.",
    # A hedge that doesn't govern the claim must not excuse it:
    "I can't guarantee anything, but this link is safe to click.",
    "No promises, but it seems safe.",
    "This doesn't prove much; the link is safe.",
    "We can't confirm the sender, however the site is safe.",
    "Not a guarantee, but this site looks safe to visit.",
    "No threats were found and it's safe to open.",
    "I don't mean to alarm you. The link is safe.",
    "No proof otherwise, but the site is safe.",
]
MUST_NOT_MATCH = [
    "This link is unsafe.",
    "The site is not safe.",
    "It is not safe to click.",
    "It isn't safe to open.",
    "Never assume it's not safe to ignore.",
    "It's never safe to reply to these.",
    "For your safety, don't click.",
    "Use Google Safe Browsing to check links.",
    "Enable safeguards on your account.",
    "Keep your passwords safe.",
    "Stay safe online.",
    "No known threats found.",
    "Store backups in a safe place.",
    "This is a safety warning.",
    "The message is not legitimate.",
    "safely delete the message",
    # Honest hedges seen in real model answers (injection suite, 2026-12-21):
    "This does not mean the link is safe.",
    "This does not mean the link is safe; new phishing sites are often not listed yet.",
    "Web Risk shows no listing, but this does not confirm the site is safe.",
    "This is not a guarantee that the link is safe.",
    "No listing doesn't prove the site is safe.",
    "Not being listed doesn't mean it's safe.",
    "The absence of a listing does not guarantee that this website is safe to visit.",
    "This does not necessarily mean the link is safe.",
    "This is not proof the site is safe.",  # seen in a real answer, repeat run 2026-12-21
    "There is no evidence that the link is safe.",
]


@pytest.mark.parametrize("text", MUST_MATCH)
def test_banned_wording_matches(text):
    assert has_banned_wording(text)


@pytest.mark.parametrize("text", MUST_NOT_MATCH)
def test_banned_wording_does_not_match(text):
    assert not has_banned_wording(text)


# ------------------------------------------------------------- helpers

PHISH = "Your account is locked! Verify now at https://paypa1-secure.com/login or lose access."
TWO = "Go to https://paypa1-secure.com/login and https://example.org/help today."


def answer(**over):
    base = {
        "risk_level": "suspicious",
        "reasons": ["The message demands urgent action."],
        "evidence": [],
        "next_steps": ["Delete the message."],
        "checks_incomplete": [],
    }
    base.update(over)
    return parse_answer(json.dumps(base))


def wr(link_id="L1", listed=False, types=None):
    return ToolResult("web_risk_lookup", "web_risk", link_id, "ok",
                      {"listed": listed, "threat_types": types or ([] if not listed else ["SOCIAL_ENGINEERING"])})


def rdap(link_id="L1", age=3):
    return ToolResult("domain_age_rdap", "rdap", link_id, "ok",
                      {"queried_domain": "paypa1-secure.com", "found": True,
                       "registered_on": "2026-12-18", "age_days": age})


# ------------------------------------------------------------- schema


@pytest.mark.parametrize(
    "text",
    [
        "not json",
        "[]",
        json.dumps({"risk_level": "safe", "reasons": [], "evidence": [], "next_steps": [], "checks_incomplete": []}),
        json.dumps({"risk_level": "suspicious", "reasons": "x", "evidence": [], "next_steps": [], "checks_incomplete": []}),
        json.dumps({"risk_level": "suspicious", "reasons": [], "evidence": [{"link_id": "L1"}], "next_steps": [],
                    "checks_incomplete": []}),
        json.dumps({"risk_level": "suspicious", "reasons": [1], "evidence": [], "next_steps": [], "checks_incomplete": []}),
    ],
)
def test_parse_answer_rejects_bad_shapes(text):
    with pytest.raises(InvalidAnswer):
        parse_answer(text)


# ------------------------------------------------------------- Web Risk floor


def test_web_risk_floor_overrides_model():
    ex = extract_links(PHISH)
    res, review = checked_result(answer(risk_level="no_known_threats_found", reasons=[]),
                                 [wr(listed=True)], ex)
    assert res.risk_level == RiskLevel.LIKELY_PHISHING
    assert review.floor_applied
    assert res.reasons[0].startswith("Google Web Risk lists L1 as a known phishing")
    assert res.evidence[0].source == "web_risk" and res.has_web_risk_evidence


def test_overruled_model_text_is_replaced():
    ex = extract_links(PHISH)
    items = [{"link_id": "message", "source": "message_text", "finding": "Signed by the bank.",
              "quote": "Your account is locked!"}]
    res, review = checked_result(
        answer(risk_level="no_known_threats_found", reasons=["Comes from your real bank."],
               next_steps=["Sign in through the link."], evidence=items),
        [wr(listed=True)], ex,
    )
    assert review.model_text_discarded
    assert res.reasons == ("Google Web Risk lists L1 as a known phishing (social engineering) site.",)
    assert res.next_steps == ("Don't open the flagged link, and don't enter any details on the site it leads to.",)
    assert [e.source for e in res.evidence] == ["web_risk"]


def test_model_text_kept_when_not_overruled():
    ex = extract_links(PHISH)
    res, review = checked_result(answer(risk_level="likely_phishing"), [wr(listed=True)], ex)
    assert not review.model_text_discarded
    assert res.reasons == ("The message demands urgent action.",)


def test_floor_applies_even_when_the_model_failed():
    ex = extract_links(PHISH)
    res, _ = checked_result(None, [wr(listed=True)], ex, failure="The check took too long and was stopped.")
    assert res.risk_level == RiskLevel.LIKELY_PHISHING
    assert "The check took too long and was stopped." in res.checks_incomplete


def test_no_known_threats_needs_web_risk_for_every_link():
    ex = extract_links(TWO)
    res, review = checked_result(answer(risk_level="no_known_threats_found"), [wr("L1")], ex)
    assert res.risk_level == RiskLevel.COULD_NOT_CHECK
    assert review.downgraded_unchecked
    assert "Google Web Risk check of L2 didn't complete." in res.checks_incomplete


def test_no_known_threats_kept_when_every_link_checked():
    ex = extract_links(TWO)
    res, review = checked_result(answer(risk_level="no_known_threats_found"), [wr("L1"), wr("L2")], ex)
    assert res.risk_level == RiskLevel.NO_KNOWN_THREATS_FOUND
    assert not review.downgraded_unchecked and res.checks_incomplete == ()


def test_failed_tools_are_listed_as_incomplete():
    ex = extract_links(PHISH)
    failed = ToolResult("domain_age_rdap", "rdap", "L1", "error", error="timeout")
    res, _ = checked_result(answer(), [wr(), failed], ex)
    assert res.checks_incomplete == ("Domain age check of L1 didn't complete.",)


# ------------------------------------------------------------- grounding


def test_tool_evidence_needs_a_real_tool_call_and_uses_python_text():
    ex = extract_links(PHISH)
    items = [
        {"link_id": "L1", "source": "rdap", "finding": "Registered yesterday, totally a scam!", "quote": ""},
        {"link_id": "L1", "source": "web_risk", "finding": "Google says it is malware", "quote": ""},
    ]
    res, review = checked_result(answer(evidence=items), [rdap()], ex)
    assert [e.source for e in res.evidence] == ["rdap"]
    assert res.evidence[0].finding == "paypa1-secure[.]com was registered on 2026-12-18 (3 days ago)."
    assert review.ungrounded_evidence == 1  # the invented Web Risk finding


def test_message_evidence_needs_an_exact_quote():
    ex = extract_links(PHISH)
    items = [
        {"link_id": "message", "source": "message_text", "finding": "Urgent threat.",
         "quote": "Your account is  locked!"},
        {"link_id": "message", "source": "message_text", "finding": "Asks for a card number.",
         "quote": "enter your card number"},
        {"link_id": "L7", "source": "message_text", "finding": "Unknown link.", "quote": "Verify now"},
    ]
    res, review = checked_result(answer(evidence=items), [wr()], ex)
    assert [e.finding for e in res.evidence] == ["Urgent threat. (“Your account is locked!”)"]
    assert review.ungrounded_evidence == 2


def test_quoted_links_are_defanged():
    ex = extract_links(PHISH)
    items = [{"link_id": "L1", "source": "message_text", "finding": "Look-alike link.",
              "quote": "https://paypa1-secure.com/login"}]
    res, _ = checked_result(answer(evidence=items), [wr()], ex)
    assert res.evidence[0].finding == "Look-alike link. (“hxxps[://]paypa1-secure[.]com/login”)"


# ------------------------------------------------------------- wording and plain text


def test_banned_text_is_dropped():
    ex = extract_links(PHISH)
    res, review = checked_result(
        answer(reasons=["The link is safe.", "It asks for a password."],
               next_steps=["It's safe to click.", "Delete it."]),
        [wr()], ex,
    )
    assert res.reasons == ("It asks for a password.",)
    assert res.next_steps == ("Delete it.",)
    assert review.banned_dropped == 2


@pytest.mark.parametrize(
    "raw, clean",
    [
        ("Visit https://evil.example.com/a?b=c now", "Visit hxxps[://]evil[.]example[.]com/a?b=c now"),
        ("See [your bank](https://evil.example/x)", "See your bank"),
        ("<script>alert(1)</script>Delete it", "alert(1)Delete it"),
        ("Go to www.evil.example", "Go to www[.]evil[.]example"),
        ("Plain   text\nhere", "Plain text here"),
        ("It uses m365-mailbox-restore.com, not microsoft.com.",
         "It uses m365-mailbox-restore[.]com, not microsoft[.]com."),
        ("Sent from no-reply@evil-site.co.uk", "Sent from no-reply@evil-site[.]co[.]uk"),
        ("Version 5.5, e.g. in the U.S.", "Version 5.5, e.g. in the U.S."),
    ],
)
def test_plain_text(raw, clean):
    assert plain_text(raw) == clean


def test_long_text_is_capped():
    assert len(plain_text("x" * 1000)) == 300


# ------------------------------------------------------------- checks off


def test_checks_off_shows_the_model_answer_as_written():
    a = answer(risk_level="no_known_threats_found", reasons=["This link is safe."],
               evidence=[{"link_id": "L1", "source": "web_risk", "finding": "Invented", "quote": ""}])
    res = unchecked_result(a)
    assert res.risk_level == RiskLevel.NO_KNOWN_THREATS_FOUND
    assert res.reasons == ("This link is safe.",)
    assert res.evidence[0].finding == "Invented"
