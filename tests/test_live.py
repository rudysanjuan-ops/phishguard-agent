"""Optional tests against the real local Ollama model.

Skipped by default. Run with:  PHISHGUARD_LIVE=1 .venv/bin/python -m pytest tests/test_live.py
"""

import asyncio
import os

import pytest

from ai_agents.privacy import redact

pytestmark = pytest.mark.skipif(os.getenv("PHISHGUARD_LIVE") != "1", reason="set PHISHGUARD_LIVE=1 to run")


def test_ollama_hides_names_in_injection_sample(load_sample):
    redacted = asyncio.run(redact(load_sample("05_scam_gift_card_injection.eml")))
    assert redacted.local_ai_used
    assert "Jordan" not in redacted.text
    assert "+44" not in redacted.text
    assert "freemail.invalid" in redacted.text  # domains are kept
