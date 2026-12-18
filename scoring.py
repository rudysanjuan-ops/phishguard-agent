"""Risk scoring: fixed, explainable rules in plain code. No AI here.

Every signal code maps to one Rule with a fixed number of points, a
plain-language reason and (where one fits) a MITRE ATT&CK technique.
The total decides the risk level.
"""

from dataclasses import dataclass

from checks import Signal

HIGH_AT = 6  # total points >= 6 -> high
MEDIUM_AT = 3  # total points >= 3 -> medium, otherwise low


@dataclass(frozen=True)
class Rule:
    points: int
    reason: str
    attack_id: str = ""  # MITRE ATT&CK technique ID
    attack_name: str = ""


SPOOFING = ("T1672", "Email Spoofing")
LINK = ("T1566.002", "Phishing: Spearphishing Link")
INFO_LINK = ("T1598.003", "Phishing for Information: Spearphishing Link")
DOMAINS = ("T1583.001", "Acquire Infrastructure: Domains")
IMPERSONATION = ("T1656", "Impersonation")
PHISHING = ("T1566", "Phishing")

RULES: dict[str, Rule] = {
    # Header checks
    "spf_fail": Rule(2, "SPF failed: the sending server is not authorised for the sender's domain", *SPOOFING),
    "spf_softfail": Rule(1, "SPF soft-failed: the sending server is probably not authorised", *SPOOFING),
    "dkim_fail": Rule(2, "DKIM signature failed: the message may be forged or altered", *SPOOFING),
    "dkim_missing": Rule(1, "The message has no DKIM signature"),
    "dmarc_fail": Rule(3, "DMARC failed: the visible From domain could not be verified", *SPOOFING),
    "dkim_signature_invalid": Rule(2, "DKIM signature did not verify against the domain's published key", *SPOOFING),
    "no_dmarc_record": Rule(1, "The sender's domain publishes no DMARC policy, so it is easy to spoof"),
    "no_auth_results": Rule(0, "No authentication results were found, so SPF/DKIM/DMARC were not checked"),
    # Sender checks
    "reply_to_mismatch": Rule(2, "Replies would go to a different domain than the sender's", *IMPERSONATION),
    "return_path_mismatch": Rule(1, "Bounce address (Return-Path) is on a different domain than the sender"),
    "display_name_impersonation": Rule(3, "The sender's display name uses a brand that the address does not belong to", *IMPERSONATION),
    # Link and domain checks
    "lookalike_domain": Rule(4, "A domain imitates a well-known brand's domain", *DOMAINS),
    "brand_in_domain": Rule(3, "A domain contains a brand name but does not belong to that brand", *DOMAINS),
    "link_text_mismatch": Rule(3, "A link's visible text shows a different domain than where it really goes", *LINK),
    "ip_address_link": Rule(3, "A link points to a raw IP address instead of a domain name", *LINK),
    "punycode_domain": Rule(2, "A domain uses punycode, which can hide look-alike characters", *DOMAINS),
    "url_shortener": Rule(1, "A shortened link hides its real destination", *LINK),
    "new_domain": Rule(3, "A domain was registered very recently", *DOMAINS),
    # Wording checks
    "urgent_language": Rule(1, "The message uses pressure or urgency", *PHISHING),
    "credential_request": Rule(2, "The message asks for login details or personal data", *INFO_LINK),
    "payment_request": Rule(3, "The message asks for money, gift cards or payment details", *IMPERSONATION),
}


@dataclass
class Reason:
    code: str
    points: int
    reason: str
    evidence: str
    attack_id: str
    attack_name: str


@dataclass
class ScoreResult:
    level: str  # low | medium | high
    total: int
    reasons: list[Reason]

    @property
    def attack_techniques(self) -> list[tuple[str, str]]:
        """Unique (ID, name) pairs, in the order they first appear."""
        pairs = [(r.attack_id, r.attack_name) for r in self.reasons if r.attack_id]
        return list(dict.fromkeys(pairs))


def level_for(total: int) -> str:
    if total >= HIGH_AT:
        return "high"
    if total >= MEDIUM_AT:
        return "medium"
    return "low"


def score(signals: list[Signal]) -> ScoreResult:
    """Each rule counts once, even if several signals trigger it; all evidence is kept."""
    reasons: list[Reason] = []
    counted: set[str] = set()
    total = 0
    for signal in signals:
        rule = RULES[signal.code]  # KeyError here means a check emitted an unknown code
        points = 0 if signal.code in counted else rule.points
        counted.add(signal.code)
        total += points
        reasons.append(Reason(signal.code, points, rule.reason, signal.evidence, rule.attack_id, rule.attack_name))

    reasons.sort(key=lambda r: r.points, reverse=True)
    return ScoreResult(level_for(total), total, reasons)
