from checks import content
from parser import parse_text


def test_finds_urgency_and_credential_requests(load_sample):
    signals = content.run(load_sample("03_phish_lookalike_bank.eml"))
    assert [s.code for s in signals] == ["urgent_language", "credential_request"]
    assert '"within 24 hours"' in signals[0].evidence


def test_phrases_split_across_lines_are_found():
    assert content.find_phrases("Please verify\n  your account", ["verify your account"]) == ["verify your account"]


def test_normal_text_has_no_signals(load_sample):
    assert content.run(load_sample("02_safe_colleague.eml")) == []
    assert content.run(parse_text("Lunch at noon?")) == []
