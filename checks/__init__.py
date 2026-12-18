"""Checks look at a ParsedEmail and return Signals: facts with evidence.

A check never assigns points. Points live in one place: scoring.RULES.
"""

from dataclasses import dataclass


@dataclass(frozen=True)
class Signal:
    code: str  # must be a key in scoring.RULES
    evidence: str  # what exactly was seen, shown to the user
