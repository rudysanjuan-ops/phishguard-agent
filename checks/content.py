"""Wording checks: pressure, and requests for credentials or money.

Plain phrase matching. The email text is only searched, never followed, so
instructions written inside an email cannot change the result.
"""

import config
from checks import Signal
from parser import ParsedEmail


def find_phrases(text: str, phrases: list[str]) -> list[str]:
    lowered = " ".join(text.lower().split())
    return [phrase for phrase in phrases if phrase in lowered]


def run(email: ParsedEmail) -> list[Signal]:
    text = f"{email.subject}\n{email.body_text}"
    signals = []
    urgent = find_phrases(text, config.URGENT_PHRASES)
    if urgent:
        signals.append(Signal("urgent_language", "Pressure wording: " + ", ".join(f'"{p}"' for p in urgent)))
    asks = find_phrases(text, config.CREDENTIAL_PHRASES)
    if asks:
        signals.append(Signal("credential_request", "Asks for login or personal data: " + ", ".join(f'"{p}"' for p in asks)))
    money = find_phrases(text, config.PAYMENT_PHRASES)
    if money:
        signals.append(Signal("payment_request", "Asks for money or payment details: " + ", ".join(f'"{p}"' for p in money)))
    return signals
