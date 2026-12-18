from parser import domain_of, parse_text


def test_parses_sender_and_reply_to(load_sample):
    email = load_sample("03_phish_lookalike_bank.eml")
    assert email.from_name == "Example Bank Security"
    assert email.from_address == "security@examp1e-bank.test"
    assert email.from_domain == "examp1e-bank.test"
    assert email.reply_to_domain == "freemail.invalid"
    assert email.has_headers


def test_html_link_keeps_visible_text(load_sample):
    email = load_sample("03_phish_lookalike_bank.eml")
    link = email.links[0]
    assert link.url == "http://examp1e-bank.test/login/verify"
    assert link.text == "https://www.example-bank.example/secure"
    assert link.domain == "examp1e-bank.test"
    assert len(email.links) == 1  # the visible text is not counted as a second link


def test_finds_phone_numbers(load_sample):
    assert load_sample("03_phish_lookalike_bank.eml").phone_numbers == ["+1 555 010 0199"]
    assert load_sample("05_scam_gift_card_injection.eml").phone_numbers == ["+44 20 7946 0958"]


def test_multipart_links_are_not_duplicated(load_sample):
    email = load_sample("04_phish_brand_ip_link.eml")
    assert [link.url for link in email.links] == [
        "http://203.0.113.45/paypal/update",
        "https://bit.ly/3xAmPle",
    ]


def test_domains_list_is_unique(load_sample):
    email = load_sample("01_safe_newsletter.eml")
    assert email.domains == ["example.com", "www.example.com"]


def test_plain_pasted_text_has_no_headers():
    email = parse_text("Please check https://intranet.example.com/page today.")
    assert not email.has_headers
    assert email.from_address == ""
    assert [link.url for link in email.links] == ["https://intranet.example.com/page"]


def test_pasted_text_with_header_lines_reads_sender():
    email = parse_text("From: Someone <a@example.com>\nSubject: Hi\n\nBody with www.example.net/x")
    assert email.from_address == "a@example.com"
    assert email.subject == "Hi"
    assert email.links[0].domain == "www.example.net"
    assert not email.has_headers  # no Received/Authentication-Results, so no header check


def test_dates_are_not_phone_numbers():
    assert parse_text("Meeting on 2026-12-07 at 10:00").phone_numbers == []


def test_domain_of_handles_ports_and_userinfo():
    assert domain_of("http://user@Example.COM:8080/path") == "example.com"
    assert domain_of("www.example.org/a") == "www.example.org"
