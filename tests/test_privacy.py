import asyncio

from ai_agents.privacy import PersonalData, apply_replacements, redact, redact_patterns
from parser import parse_text


def run(coro):
    return asyncio.run(coro)


def test_patterns_hide_contact_and_financial_data():
    text, counts = redact_patterns(
        "Mail maria.lopez@example.org or call +1 555 010 0199. "
        "Card 4111 1111 1111 1111, IBAN GB82 WEST 1234 5698 7654 32, SSN 123-45-6789."
    )
    assert "maria.lopez" not in text and "[EMAIL]@example.org" in text
    assert "[PHONE]" in text and "[CARD]" in text and "[IBAN]" in text and "[ID]" in text
    assert counts["email addresses"] == 1


def test_urls_keep_domain_but_hide_path_and_query():
    text, _ = redact_patterns("Go to http://user@examp1e-bank.test/login?email=maria@example.org&id=991 now")
    assert text == "Go to http://examp1e-bank.test/[PATH] now"


def test_url_without_path_is_unchanged():
    text, _ = redact_patterns("See https://www.example.com today")
    assert text == "See https://www.example.com today"


def test_replacements_skip_domains_and_short_strings():
    found = PersonalData(names=["Maria Lopez", "examp1e-bank.test", "Al"], addresses=["12 Oak Street"], account_numbers=[])
    text, counts = apply_replacements(
        "Dear Maria Lopez of 12 Oak Street, visit examp1e-bank.test. Al", found, keep=["examp1e-bank.test"]
    )
    assert text == "Dear [NAME] of [ADDRESS], visit examp1e-bank.test. Al"
    assert counts == {"names": 1, "addresses": 1}


def test_redact_uses_local_finder_result():
    async def fake_finder(text):
        return PersonalData(names=["Maria Lopez"], addresses=[], account_numbers=["CUST-88812"])

    email = parse_text("Hi Maria Lopez, your customer number CUST-88812 is locked. Visit http://examp1e-bank.test/x")
    redacted = run(redact(email, finder=fake_finder))
    assert "Maria" not in redacted.text and "CUST-88812" not in redacted.text
    assert "examp1e-bank.test" in redacted.text
    assert redacted.local_ai_used
    assert redacted.domains == ["examp1e-bank.test"]


def test_redact_reports_when_local_ai_fails():
    async def broken_finder(text):
        raise ConnectionError("Ollama is not running")

    redacted = run(redact(parse_text("Call +1 555 010 0199"), finder=broken_finder))
    assert not redacted.local_ai_used
    assert "[PHONE]" in redacted.text  # pattern layer still applied


def test_hide_reuses_found_names_on_other_text():
    async def fake_finder(text):
        return PersonalData(names=["Jordan Smith"], addresses=[], account_numbers=[])

    email = parse_text("From: Jordan Smith CEO <ceo@freemail.invalid>\nReceived: x\n\nBuy gift cards")
    redacted = run(redact(email, finder=fake_finder))
    evidence = "Display name 'Jordan Smith CEO'; replies go to jordan.private@other-mail.invalid"
    assert redacted.hide(evidence) == "Display name '[NAME] CEO'; replies go to [EMAIL]@other-mail.invalid"


def test_name_parts_are_hidden_as_whole_words():
    found = PersonalData(names=["Jordan Smith"], addresses=[], account_numbers=[])
    text, _ = apply_replacements("Thanks, Jordan. Jordan Smith, Smithfield office", found, keep=[])
    assert text == "Thanks, [NAME]. [NAME], Smithfield office"
