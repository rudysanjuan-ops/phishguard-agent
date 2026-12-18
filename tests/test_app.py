import asyncio

from app import export_report, run_analysis
from tests.conftest import SAMPLES


def analyze(*args, **kwargs):
    return asyncio.run(run_analysis(*args, **kwargs))


def test_empty_input_asks_for_email():
    assert "Paste an email" in analyze("", None, online=False)


def test_upload_wins_over_text():
    eml = (SAMPLES / "03_phish_lookalike_bank.eml").read_bytes()
    assert "Risk: HIGH" in analyze("hello", eml, online=False)


def test_pasted_text():
    assert "Risk: LOW" in analyze("Lunch at noon?", None, online=False)


def test_oversized_upload_is_refused():
    assert "larger than 5 MB" in analyze("", b"x" * (6 * 1024 * 1024), online=False)


def test_export_writes_reviewed_text(tmp_path, monkeypatch):
    monkeypatch.setattr("app.EXPORT_DIR", tmp_path)
    path = export_report("# My edited report")
    assert open(path).read() == "# My edited report"
    assert export_report("") is None
    assert export_report("Paste an email or upload a .eml file first.") is None
