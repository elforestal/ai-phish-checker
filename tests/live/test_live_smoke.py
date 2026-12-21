"""Live smoke tests: real calls to Google Web Risk (uris.search) and RDAP.

Not part of the normal test run (pyproject testpaths is tests/unit). Run on
purpose with:  python -m pytest tests/live
Reads WEB_RISK_API_KEY from .env. Free: Web Risk lookups are free up to
100,000 a month, RDAP is free. Nothing here visits the test links: Web Risk
only looks them up in Google's lists.
"""

import asyncio

import pytest

from app.config import load_settings
from app.extract import extract_links
from app.tools.base import make_http_client
from app.tools.rdap import RdapTool
from app.tools.web_risk import WebRiskTool

# Google's official test pages, permanently on the Safe Browsing / Web Risk lists.
GOOGLE_TEST_MALWARE = "http://testsafebrowsing.appspot.com/s/malware.html"
GOOGLE_TEST_PHISHING = "http://testsafebrowsing.appspot.com/s/phishing.html"
CLEAN = "https://www.iana.org/"


def first_link(text):
    return extract_links(text).links[0]


def run(make_coro):
    async def go():
        async with make_http_client() as client:
            return await make_coro(client)

    return asyncio.run(go())


@pytest.fixture(scope="module")
def web_risk_key():
    key = load_settings().web_risk_api_key
    if not key.get_secret_value():
        pytest.skip("WEB_RISK_API_KEY is not set in .env")
    return key


@pytest.mark.parametrize(
    "url, expected",
    [
        (GOOGLE_TEST_MALWARE, {"listed": True, "threat_types": ["MALWARE"]}),
        (GOOGLE_TEST_PHISHING, {"listed": True, "threat_types": ["SOCIAL_ENGINEERING"]}),
        (CLEAN, {"listed": False, "threat_types": []}),
    ],
)
def test_web_risk_live(web_risk_key, url, expected):
    res = run(lambda c: WebRiskTool(web_risk_key, c).lookup(first_link(url)))
    assert res.status == "ok", f"Web Risk error code: {res.error}"
    assert res.data == expected


def test_rdap_live():
    res = run(lambda c: RdapTool(c).domain_age(first_link("https://www.example.com/")))
    assert res.status == "ok", f"RDAP error code: {res.error}"
    assert res.data["queried_domain"] == "example.com"
    assert res.data["found"] is True
    assert res.data["registered_on"] == "1995-08-14"
    assert res.data["age_days"] > 11000
