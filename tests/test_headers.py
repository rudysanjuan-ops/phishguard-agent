from checks import headers
from parser import parse_eml, parse_text


def codes(signals):
    return [s.code for s in signals]


def test_reads_auth_results(load_sample):
    assert headers.read_auth_results(load_sample("03_phish_lookalike_bank.eml")) == {
        "spf": "fail",
        "dkim": "none",
        "dmarc": "fail",
    }


def test_passing_auth_gives_no_signals(load_sample):
    assert headers.run(load_sample("01_safe_newsletter.eml"), online=False) == []


def test_failing_auth_signals(load_sample):
    signals = headers.check_auth_results(load_sample("04_phish_brand_ip_link.eml"))
    assert codes(signals) == ["spf_softfail", "dkim_fail", "dmarc_fail"]


def test_reply_to_mismatch(load_sample):
    signals = headers.check_sender(load_sample("05_scam_gift_card_injection.eml"))
    assert codes(signals) == ["reply_to_mismatch"]
    assert "jordan.private@other-mail.invalid" in signals[0].evidence


def test_display_name_impersonation(load_sample):
    signals = headers.check_sender(load_sample("04_phish_brand_ip_link.eml"))
    assert "display_name_impersonation" in codes(signals)


def test_missing_auth_header_is_reported():
    email = parse_eml(b"From: a@example.com\nReceived: from x\nSubject: hi\n\nbody")
    assert codes(headers.check_auth_results(email)) == ["no_auth_results"]


def test_pasted_text_skips_header_checks():
    assert headers.run(parse_text("Just some text https://www.example.com"), online=False) == []


def test_online_checks_use_lookups_and_skip_reserved():
    raw = b"From: a@shop-deals.com\nDKIM-Signature: v=1; d=shop-deals.com\nReceived: x\n\nbody"
    email = parse_eml(raw)
    signals = headers.check_online(email, dkim_verify=lambda raw: False, dmarc_lookup=lambda d: False)
    assert codes(signals) == ["dkim_signature_invalid", "no_dmarc_record"]

    reserved = parse_eml(b"From: a@example.com\nReceived: x\n\nbody")
    assert headers.check_online(reserved, dkim_verify=None, dmarc_lookup=None) == []
