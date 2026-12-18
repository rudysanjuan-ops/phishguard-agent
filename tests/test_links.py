from checks import links
from parser import parse_text


def codes(signals):
    return [s.code for s in signals]


def test_registered_domain():
    assert links.registered_domain("mail.login.example.com") == "example.com"
    assert links.registered_domain("bank.co.uk") == "bank.co.uk"
    assert links.registered_domain("login.examp1e-bank.test") == "examp1e-bank.test"
    assert links.registered_domain("203.0.113.5") == "203.0.113.5"


def test_homoglyph_lookalike_is_flagged():
    signals = links.check_lookalike("login.examp1e-bank.test")
    assert codes(signals) == ["lookalike_domain"]
    assert "example-bank.example" in signals[0].evidence


def test_typo_lookalike_is_flagged():
    assert codes(links.check_lookalike("micros0ft.example")) == ["lookalike_domain"]
    assert codes(links.check_lookalike("amazom.test")) == ["lookalike_domain"]


def test_brand_inside_other_domain_is_flagged():
    assert codes(links.check_lookalike("account-paypa1.test")) == ["brand_in_domain"]


def test_official_and_unrelated_domains_are_not_flagged():
    assert links.check_lookalike("www.paypal.com") == []
    assert links.check_lookalike("example.com") == []
    assert links.check_lookalike("docs.example.org") == []


def test_url_text_checks():
    assert codes(links.check_link_url("http://203.0.113.45/login")) == ["ip_address_link"]
    assert codes(links.check_link_url("https://bit.ly/abc")) == ["url_shortener"]
    assert codes(links.check_link_url("https://xn--pypal-4ve.com/")) == ["punycode_domain"]
    assert links.check_link_url("https://www.example.com/news") == []


def test_link_text_mismatch():
    assert codes(links.check_link_text_mismatch("http://evil.test/x", "https://www.example-bank.example")) == [
        "link_text_mismatch"
    ]
    assert links.check_link_text_mismatch("https://www.example.com/a", "www.example.com") == []
    assert links.check_link_text_mismatch("http://evil.test/x", "Click here") == []


def test_new_domain_uses_lookup_and_skips_reserved():
    assert codes(links.check_domain_age("shop-deals.com", age_lookup=lambda d: 3)) == ["new_domain"]
    assert links.check_domain_age("shop-deals.com", age_lookup=lambda d: 900) == []
    assert links.check_domain_age("shop-deals.com", age_lookup=lambda d: None) == []  # unknown is neutral

    def must_not_call(domain):
        raise AssertionError("reserved domains must not be looked up")

    assert links.check_domain_age("evil.test", age_lookup=must_not_call) == []


def test_run_offline_on_lookalike_sample(load_sample):
    signals = links.run(load_sample("03_phish_lookalike_bank.eml"), online=False)
    assert set(codes(signals)) == {"link_text_mismatch", "lookalike_domain"}


def test_run_offline_on_safe_sample(load_sample):
    assert links.run(load_sample("01_safe_newsletter.eml"), online=False) == []


def test_run_never_fetches_links(monkeypatch):
    """Guard: any attempt to open a network connection fails the test."""
    import socket

    def blocked(*args, **kwargs):
        raise AssertionError("links must never be fetched")

    monkeypatch.setattr(socket, "create_connection", blocked)
    monkeypatch.setattr(socket.socket, "connect", blocked)
    links.run(parse_text("Go to http://203.0.113.9/a and https://bit.ly/x"), online=False)
