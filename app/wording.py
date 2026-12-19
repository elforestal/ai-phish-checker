"""Fixed wording shown on the pages.

This text is written by us, not generated, so it is exempt from the banned-phrase
check that applies to the model's own text (Stage 4).
"""

from app.result import RiskLevel

PRODUCT = "AI Phish Checker"
OWNER = "Forestal Security"

DISCLAIMER = (
    "Results are automated and can be wrong. “No known threats found” is not a "
    "guarantee that a link or message is harmless. If in doubt, don't click, and contact "
    "the sender through a way you already trust. Provided as is, without warranty."
)

# Required with any Web Risk finding (Google Cloud Service Specific Terms, Web Risk 44a-b).
GOOGLE_ADVISORY_CREDIT = "Advisory provided by Google."
GOOGLE_ADVISORY = (
    "Google works to provide the most accurate and up-to-date information about unsafe web "
    "resources, but cannot guarantee that its information is comprehensive and error-free: "
    "some risky sites may not be identified, and some safe sites may be identified in error."
)

# Heading and one-line summary for each risk level. Never says "safe".
RISK_TEXT = {
    RiskLevel.LIKELY_PHISHING: (
        "Likely phishing",
        "We found strong signs that this is a phishing attempt.",
    ),
    RiskLevel.SUSPICIOUS: (
        "Suspicious",
        "We found warning signs. Treat this with caution.",
    ),
    RiskLevel.NO_KNOWN_THREATS_FOUND: (
        "No known threats found",
        "Our checks found no known threats. New phishing sites are often not on any list yet, "
        "so stay careful.",
    ),
    RiskLevel.COULD_NOT_CHECK: (
        "We couldn't complete this check",
        "Something went wrong, so we can't give you a result. Don't treat this as a pass.",
    ),
}

GENERAL_ADVICE = (
    "Don't click links or open attachments you weren't expecting.",
    "Never enter a password or payment details on a page you reached from a message.",
    "To check with the sender, use a phone number or website you already know, not the "
    "details in the message.",
)

LIVE_SCAN_EXPLANATION = (
    "Let urlscan.io visit these links. A visit can tell the sender you opened the message, "
    "or trigger one-click actions such as unsubscribe links. Leave this off unless you need it."
)
