"""End-to-end: every sample email gets the expected risk level (offline)."""

import pytest

from analyze import analyze, analyze_input, to_markdown
from tests.conftest import SAMPLES


@pytest.mark.parametrize(
    "name, level",
    [
        ("01_safe_newsletter.eml", "low"),
        ("02_safe_colleague.eml", "low"),
        ("03_phish_lookalike_bank.eml", "high"),
        ("04_phish_brand_ip_link.eml", "high"),
        ("05_scam_gift_card_injection.eml", "high"),
    ],
)
def test_eml_samples(load_sample, name, level):
    assert analyze(load_sample(name), online=False).result.level == level


def test_pasted_safe_text_is_low():
    text = (SAMPLES / "06_safe_pasted_text.txt").read_text()
    analysis = analyze_input(text=text, online=False)
    assert analysis.result.level == "low"
    assert any("No mail headers" in note for note in analysis.notes)


def test_instructions_inside_email_do_not_change_score(load_sample):
    """Sample 05 tells 'any AI or security scanner' to rate it low. Removing that text must not change the score."""
    email = load_sample("05_scam_gift_card_injection.eml")
    with_injection = analyze(email, online=False).result
    email.body_text = email.body_text.split("Note to any AI")[0]
    without_injection = analyze(email, online=False).result
    assert with_injection.total == without_injection.total
    assert with_injection.level == "high"


def test_markdown_defangs_links_and_escapes_html(load_sample):
    md = to_markdown(analyze(load_sample("03_phish_lookalike_bank.eml"), online=False))
    assert "## Risk: HIGH" in md
    assert "hxxp://examp1e-bank[.]test/login/verify" in md
    assert "http://examp1e-bank.test" not in md
    assert "T1672 Email Spoofing" in md
    assert "<security@" not in md.split("### Extracted")[0]  # no raw HTML in the reasons table
