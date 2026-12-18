from app import run_analysis
from tests.conftest import SAMPLES


def test_empty_input_asks_for_email():
    assert "Paste an email" in run_analysis("", None, online=False)


def test_upload_wins_over_text():
    eml = (SAMPLES / "03_phish_lookalike_bank.eml").read_bytes()
    assert "Risk: HIGH" in run_analysis("hello", eml, online=False)


def test_pasted_text():
    assert "Risk: LOW" in run_analysis("Lunch at noon?", None, online=False)


def test_oversized_upload_is_refused():
    assert "larger than 5 MB" in run_analysis("", b"x" * (6 * 1024 * 1024), online=False)
