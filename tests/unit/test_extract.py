"""Unit tests for app.extract. Offline; all domains are made up or reserved."""

import time

import pytest

from app.extract import InputTooLarge, extract_links


def urls(text, **kw):
    return [link.url for link in extract_links(text, **kw).links]


# --- basic extraction and normalization ---

def test_plain_link():
    assert urls("Verify at https://example-login.com/verify?id=123 today") == [
        "https://example-login.com/verify?id=123"
    ]


def test_no_links():
    result = extract_links("Hi, lunch at noon? Call me.")
    assert result.links == () and result.extra_links_ignored == 0


def test_scheme_and_host_lowercased_fragment_removed():
    assert urls("https://Example.COM/A?b=1#frag") == ["https://example.com/A?b=1"]


def test_default_port_removed_custom_port_kept():
    assert urls("https://example.com:443/a http://example.com:8080/b") == [
        "https://example.com/a",
        "http://example.com:8080/b",
    ]


def test_empty_path_becomes_slash():
    assert urls("see https://example.com") == ["https://example.com/"]


@pytest.mark.parametrize(
    "text",
    [
        "hxxp://bad-site[.]com/a",
        "https[:]//bad-site[.]com/a",
        "bad-site(.)com/a",
    ],
)
def test_defanged_links_are_refanged(text):
    assert [u.split("://", 1)[1] for u in urls(text)] == ["bad-site.com/a"]


def test_missing_scheme_assumes_https_and_is_flagged():
    (link,) = extract_links("go to paypa1-secure.com/login now").links
    assert link.url == "https://paypa1-secure.com/login"
    assert link.scheme_added


def test_bare_domain_paste_counts_as_link():
    (link,) = extract_links("  paypa1-secure.com  ").links
    assert link.url == "https://paypa1-secure.com/"


@pytest.mark.parametrize(
    "text, expected",
    [
        ("go to paypa1-secure.com now", "https://paypa1-secure.com/"),
        ("Visit www.paypa1-secure.com today!", "https://www.paypa1-secure.com/"),
        ("Your parcel: usps-redelivery.info", "https://usps-redelivery.info/"),
    ],
)
def test_standalone_domain_in_sentence_counts_as_link(text, expected):
    (link,) = extract_links(text).links
    assert link.url == expected and link.scheme_added


def test_domain_already_in_full_link_not_repeated():
    assert urls("open https://evil-site.com/a (evil-site.com)") == ["https://evil-site.com/a"]


def test_file_names_are_not_links():
    assert urls("See attached report.zip and readme.md") == []


@pytest.mark.parametrize(
    "text, expected",
    [
        ("Install the fix at update.zip/login now", "https://update.zip/login"),
        ("watch promo.mov/play", "https://promo.mov/play"),
        ("open https://report.zip", "https://report.zip/"),
        ("open hxxps://report[.]zip/x", "https://report.zip/x"),
    ],
)
def test_file_like_endings_with_path_or_scheme_are_links(text, expected):
    assert urls(text) == [expected]


def test_version_numbers_and_abbreviations_are_not_links():
    assert urls("version 2.5.1 ok, e.g. this i.e. that") == []


def test_email_address_alone_is_not_a_link():
    assert urls("Contact help@example.com for support") == []


def test_surrounding_punctuation():
    assert urls("(see https://evil-site.com/a), or 'https://evil-site.com/b'. <https://evil-site.com/c>") == [
        "https://evil-site.com/a",
        "https://evil-site.com/b",
        "https://evil-site.com/c",
    ]


def test_matched_brackets_in_path_are_kept():
    assert urls("read https://en.wikipedia.org/wiki/Foo_(bar).") == [
        "https://en.wikipedia.org/wiki/Foo_(bar)"
    ]


# --- ids, order, dedupe, cap ---

def test_ids_follow_text_order():
    result = extract_links("first https://zzz-first.com/ then https://aaa-second.com/")
    assert [(l.link_id, l.host) for l in result.links] == [
        ("L1", "zzz-first.com"),
        ("L2", "aaa-second.com"),
    ]
    assert result.get("L2").host == "aaa-second.com"
    assert result.get("L99") is None


def test_duplicates_collapse():
    assert urls("https://example.com/a https://EXAMPLE.com/a#x https://example.com/a") == [
        "https://example.com/a"
    ]


def test_link_cap_and_extra_count():
    text = " ".join(f"https://site{n}-example.com/" for n in range(8))
    result = extract_links(text, max_links=5)
    assert len(result.links) == 5
    assert result.extra_links_ignored == 3
    assert [l.link_id for l in result.links] == ["L1", "L2", "L3", "L4", "L5"]


# --- things that must be dropped ---

@pytest.mark.parametrize(
    "text",
    [
        "http://127.0.0.1:8080/x",
        "http://192.168.1.10/admin",
        "http://10.0.0.5/",
        "http://169.254.169.254/latest/meta-data",
        "http://[::1]/x",
        "http://3232235777/",  # decimal form of 192.168.1.1
        "http://0x7f000001/",  # hex form of 127.0.0.1
    ],
)
def test_private_and_local_ips_dropped(text):
    result = extract_links(text)
    assert result.links == ()


def test_private_ip_drop_is_counted_by_reason_only():
    result = extract_links("http://192.168.1.10/admin")
    assert result.dropped == {"private_ip": 1}


def test_public_ip_kept_and_flagged():
    (link,) = extract_links("http://8.8.8.8/p").links
    assert link.is_ip and link.url == "http://8.8.8.8/p"


@pytest.mark.parametrize(
    "text",
    ["ftp://files.example.com/a", "javascript:alert(1)", "data:text/html,hi", "file:///C:/x"],
)
def test_non_http_schemes_dropped(text):
    assert urls(text) == []


def test_overlong_link_dropped():
    long_url = "https://example.com/" + "a" * 3000
    result = extract_links(long_url)
    assert result.links == ()


# --- disguises ---

def test_userinfo_disguise_points_at_real_host_and_is_flagged():
    (link,) = extract_links("https://paypal.com@evil-site.com/login").links
    assert link.host == "evil-site.com"
    assert link.url == "https://evil-site.com/login"
    assert link.had_userinfo


SECRET_PASSWORD = "Canary-Pa55word-91827"
SECRET_USER = "jdoe.canary"


@pytest.mark.parametrize(
    "text, expected_label",
    [
        ("https://paypal.com@evil-site.com/login", "paypal.com"),
        (f"https://paypal.com:{SECRET_PASSWORD}@evil-site.com/login", "paypal.com"),
        ("https://PayPal.COM@evil-site.com/login", "paypal.com"),
        ("https://www.paypal.com%2Fsignin@evil-site.com/login", "[hidden]"),
        (f"https://{SECRET_USER}:{SECRET_PASSWORD}@evil-site.com/login", "[hidden]"),
        ("https://admin@evil-site.com/login", "[hidden]"),
        ("https://john@gmail.com@evil-site.com/login", "[hidden]"),
        ("https://report.zip@evil-site.com/login", "[hidden]"),
        ("https://xn--pypal-4ve.com@evil-site.com/x", b"xn--pypal-4ve.com".decode("idna")),
    ],
)
def test_disguise_label(text, expected_label):
    (link,) = extract_links(text).links
    assert link.host == "evil-site.com"
    assert link.had_userinfo
    assert link.disguised_as == expected_label


@pytest.mark.parametrize(
    "text, expected",
    [
        (f"Log in at https://paypal.com:{SECRET_PASSWORD}@evil-site.com/login today",
         "Log in at https://[hidden]@evil-site.com/login today"),
        (f"Log in: hxxps://{SECRET_USER}:{SECRET_PASSWORD}@evil-site[.]com/a",
         "Log in: hxxps://[hidden]@evil-site[.]com/a"),
        ("x https://john@gmail.com@evil-site.com/login y",
         "x https://[hidden]@evil-site.com/login y"),
        ("read https://medium.com/@writer/post now",
         "read https://medium.com/@writer/post now"),
        ("Email help@example.com today", "Email help@example.com today"),
    ],
)
def test_agent_text_hides_userinfo(text, expected):
    result = extract_links(text)
    assert result.agent_text == expected
    assert SECRET_PASSWORD.lower() not in result.agent_text.lower()
    assert "agent_text" not in repr(result)


@pytest.mark.parametrize(
    "text, expected",
    [
        (f"Sign in: paypal.com:{SECRET_PASSWORD}@evil-site.com/login",
         "Sign in: [hidden]@evil-site.com/login"),
        (f"creds {SECRET_USER}:{SECRET_PASSWORD}@mail.evil-site.com ok",
         "creds [hidden]@mail.evil-site.com ok"),
        (f"({SECRET_USER}:{SECRET_PASSWORD}@evil-site[.]com)",
         "([hidden]@evil-site[.]com)"),
        (f"admin:@evil-site.com", "[hidden]@evil-site.com"),  # empty password
        (f"a:b:{SECRET_PASSWORD}@evil-site.com", "[hidden]@evil-site.com"),  # colon in password
    ],
)
def test_agent_text_hides_schemeless_user_password(text, expected):
    result = extract_links(text)
    assert result.agent_text == expected
    assert SECRET_PASSWORD.lower() not in result.agent_text.lower()
    assert SECRET_USER not in result.agent_text.lower()


def test_schemeless_userinfo_never_becomes_a_link():
    result = extract_links(f"Sign in: paypal.com:{SECRET_PASSWORD}@evil-site.com/login")
    assert [l.url for l in result.links] == ["https://evil-site.com/login"]
    for link in result.links:
        assert "paypal" not in repr(link.agent_view())
        assert SECRET_PASSWORD.lower() not in repr(link.agent_view()).lower()


@pytest.mark.parametrize(
    "text",
    [
        "Email help@example.com today",
        "Write to first.last@example.co.uk or support@evil-site.com",
        "mailto:bob@example.com",
        "<mailto:bob@example.com>",
        "Meet at 10:30@ the cafe",
        "ratio 3:1@scale",  # no host-like name after "@"
        "note: see you@home",
    ],
)
def test_email_addresses_and_ordinary_text_unchanged(text):
    assert extract_links(text).agent_text == text


def test_agent_text_drops_invisible_characters():
    assert extract_links("hi​ there").agent_text == "hi there"


def test_at_sign_in_path_is_not_userinfo():
    (link,) = extract_links("read https://medium.com/@writer/post now").links
    assert link.url == "https://medium.com/@writer/post"
    assert not link.had_userinfo and link.disguised_as is None


def test_userinfo_links_keep_text_order_and_dedupe():
    result = extract_links(
        "a https://first-site.com/x then https://paypal.com:pw@evil-site.com/login "
        "and again https://paypal.com@evil-site.com/login"
    )
    assert [(l.link_id, l.url) for l in result.links] == [
        ("L1", "https://first-site.com/x"),
        ("L2", "https://evil-site.com/login"),
    ]


def test_no_userinfo_means_no_disguise_label():
    (link,) = extract_links("https://evil-site.com/login").links
    assert link.disguised_as is None and not link.had_userinfo


@pytest.mark.parametrize(
    "text",
    [
        f"https://{SECRET_USER}:{SECRET_PASSWORD}@evil-site.com/login",
        f"https://paypal.com:{SECRET_PASSWORD}@evil-site.com/login",
        f"Log in: hxxps://{SECRET_USER}:{SECRET_PASSWORD}@evil-site[.]com/a",
    ],
)
def test_userinfo_never_reaches_tools_agent_or_repr(text):
    result = extract_links(text)
    (link,) = result.links
    exposed = [link.url, link.host, link.host_unicode, link.display, repr(link), repr(result),
               repr(link.agent_view()), repr(result.dropped)]
    for value in exposed:
        assert SECRET_PASSWORD.lower() not in value.lower()
        assert SECRET_USER not in value.lower()
        assert "@" not in value
    assert "disguised_as" not in link.agent_view()
    assert "display" not in link.agent_view()


def test_mixed_script_lookalike_extracted_as_punycode():
    # Cyrillic "раура" + Latin "l": looks like "paypal".
    (link,) = extract_links("visit https://раураl.com/b now").links
    assert link.is_idn
    assert link.host.startswith("xn--") and link.host.endswith(".com")
    assert link.host_unicode == "раураl.com"
    # Must never turn into a different real-looking domain such as "l.com".
    assert link.host != "l.com"


def test_unicode_host_without_scheme():
    (link,) = extract_links("раураl.com/login").links
    assert link.is_idn and link.host_unicode == "раураl.com"
    assert link.url.startswith("https://xn--")


def test_zero_width_characters_removed():
    assert urls("https://evil-site.com/a\u200b/b") == ["https://evil-site.com/a/b"]
    assert urls("https://evil\u200d-site.com/x") == ["https://evil-site.com/x"]


# --- display text is defanged and short ---

def test_display_is_defanged():
    (link,) = extract_links("https://evil-site.com/login?x=1").links
    assert link.display == "hxxps://evil-site[.]com/login?x=1"
    assert "http" not in link.display


def test_display_is_truncated():
    (link,) = extract_links("https://example.com/" + "a" * 500).links
    assert len(link.display) <= 120 and link.display.endswith("…")


# --- size limit and performance ---

def test_input_over_limit_rejected():
    with pytest.raises(InputTooLarge):
        extract_links("a" * 10241, max_bytes=10240)


def test_limit_counts_bytes_not_characters():
    with pytest.raises(InputTooLarge):
        extract_links("é" * 6000, max_bytes=10240)  # 12,000 bytes in UTF-8


@pytest.mark.parametrize(
    "filler",
    [
        "a." * 5000,
        "[.]" * 3400,
        "https://" * 1250,
        "x" * 10240,
        "a@b." * 2500,
        "раураl.com " * 900,
        "ab://x@" * 1500,
        "a:b@c.d " * 1300,
        "a:" * 5120,
        "https://a@b.com " * 700,
    ],
)
def test_worst_case_input_is_fast(filler):
    text = filler[:10240]
    while len(text.encode("utf-8")) > 10240:
        text = text[:-1]
    start = time.perf_counter()
    extract_links(text)
    assert time.perf_counter() - start < 3.0
