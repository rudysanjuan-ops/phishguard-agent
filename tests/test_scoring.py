import ast
from pathlib import Path

import pytest

from checks import Signal
from scoring import RULES, level_for, score

ROOT = Path(__file__).parent.parent


def test_levels():
    assert level_for(0) == "low"
    assert level_for(2) == "low"
    assert level_for(3) == "medium"
    assert level_for(5) == "medium"
    assert level_for(6) == "high"


def test_no_signals_is_low():
    result = score([])
    assert (result.level, result.total, result.reasons) == ("low", 0, [])


def test_points_add_up_and_reasons_keep_evidence():
    result = score([Signal("dmarc_fail", "DMARC=fail"), Signal("lookalike_domain", "examp1e-bank.test")])
    assert result.total == 7
    assert result.level == "high"
    assert result.reasons[0].code == "lookalike_domain"  # highest points first
    assert result.reasons[0].evidence == "examp1e-bank.test"


def test_same_rule_counts_once():
    result = score([Signal("ip_address_link", "a"), Signal("ip_address_link", "b")])
    assert result.total == 3
    assert len(result.reasons) == 2


def test_attack_mapping_is_unique():
    result = score([Signal("spf_fail", ""), Signal("dmarc_fail", ""), Signal("dkim_missing", "")])
    assert result.attack_techniques == [("T1672", "Email Spoofing")]


def test_unknown_signal_code_fails_loudly():
    with pytest.raises(KeyError):
        score([Signal("made_up_code", "")])


def test_every_emitted_signal_code_has_a_rule():
    """Scan the checks' source for Signal("code", ...) and make sure each code is in RULES."""
    emitted = set()
    for path in (ROOT / "checks").glob("*.py"):
        for node in ast.walk(ast.parse(path.read_text())):
            if isinstance(node, ast.Call) and getattr(node.func, "id", "") == "Signal" and node.args:
                if isinstance(node.args[0], ast.Constant):
                    emitted.add(node.args[0].value)
    assert emitted, "expected to find Signal codes"
    assert emitted <= set(RULES)
