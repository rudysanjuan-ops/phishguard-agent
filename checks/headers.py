"""Sender and header checks.

SPF/DKIM/DMARC results are read from the Authentication-Results header that the
receiving mail server added. When online, we also re-verify the DKIM signature
(dkimpy) and look up whether the sender domain publishes a DMARC record (checkdmarc).
"""

import re

import config
from checks import Signal
from checks.links import domain_name, is_reserved, registered_domain
from parser import ParsedEmail

AUTH_RE = re.compile(r"\b(spf|dkim|dmarc)\s*=\s*([a-z]+)", re.IGNORECASE)


def read_auth_results(email: ParsedEmail) -> dict[str, str]:
    """{'spf': 'pass', 'dkim': 'fail', 'dmarc': 'none'} from the top Authentication-Results header."""
    values = email.headers.get("authentication-results", [])
    if not values:
        return {}
    results = {}
    for method, result in AUTH_RE.findall(values[0]):  # top header = added by our own server
        results.setdefault(method.lower(), result.lower())
    return results


def check_auth_results(email: ParsedEmail) -> list[Signal]:
    results = read_auth_results(email)
    if not results:
        return [Signal("no_auth_results", "No Authentication-Results header, so SPF/DKIM/DMARC could not be checked")]

    signals = []
    spf, dkim, dmarc = results.get("spf"), results.get("dkim"), results.get("dmarc")
    if spf == "fail":
        signals.append(Signal("spf_fail", "SPF=fail: the sending server is not allowed to send for this domain"))
    elif spf == "softfail":
        signals.append(Signal("spf_softfail", "SPF=softfail: the sending server is probably not allowed for this domain"))
    if dkim == "fail":
        signals.append(Signal("dkim_fail", "DKIM=fail: the signature does not match, the message may have been altered"))
    elif dkim in (None, "none"):
        signals.append(Signal("dkim_missing", "DKIM=none: the message is not signed"))
    if dmarc == "fail":
        signals.append(Signal("dmarc_fail", "DMARC=fail: the From domain did not pass alignment"))
    return signals


def check_sender(email: ParsedEmail) -> list[Signal]:
    """Reply-To / Return-Path pointing somewhere else, and brand names in the display name."""
    signals = []
    from_reg = registered_domain(email.from_domain)
    if email.reply_to and from_reg and registered_domain(email.reply_to_domain) != from_reg:
        signals.append(Signal("reply_to_mismatch", f"Replies go to {email.reply_to}, not the sender's domain {from_reg}"))
    if email.return_path and from_reg and registered_domain(email.return_path.split("@")[-1]) != from_reg:
        signals.append(Signal("return_path_mismatch", f"Return-Path {email.return_path} differs from sender domain {from_reg}"))

    name = email.from_name.lower()
    for brand_domain in config.KNOWN_BRANDS:
        brand = domain_name(brand_domain).replace("-", " ")
        if brand in name and from_reg != brand_domain:
            signals.append(
                Signal("display_name_impersonation", f"Display name '{email.from_name}' mentions {brand_domain} but sender is {from_reg}")
            )
            break
    return signals


def verify_dkim_signature(raw: bytes) -> bool:
    """Re-check the DKIM signature using the public key in DNS. Network call."""
    import dkim

    try:
        return bool(dkim.verify(raw))
    except Exception:
        return False


def has_dmarc_record(domain: str) -> bool | None:
    """True/False if the domain does/doesn't publish DMARC, None if the lookup failed. Network call."""
    from checkdmarc.dmarc import DMARCRecordNotFound, get_dmarc_record

    try:
        get_dmarc_record(domain)
        return True
    except DMARCRecordNotFound:
        return False
    except Exception:
        return None


def check_online(email: ParsedEmail, dkim_verify=verify_dkim_signature, dmarc_lookup=has_dmarc_record) -> list[Signal]:
    domain = registered_domain(email.from_domain)
    if not domain or is_reserved(domain):
        return []
    signals = []
    if "dkim-signature" in email.headers and not dkim_verify(email.raw):
        signals.append(Signal("dkim_signature_invalid", f"DKIM signature for {domain} did not verify against its DNS key"))
    if dmarc_lookup(domain) is False:
        signals.append(Signal("no_dmarc_record", f"{domain} publishes no DMARC policy, so it is easier to spoof"))
    return signals


def run(email: ParsedEmail, online: bool = config.ONLINE_LOOKUPS, **lookups) -> list[Signal]:
    signals = check_sender(email)
    if email.has_headers:
        signals += check_auth_results(email)
        if online:
            signals += check_online(email, **lookups)
    return signals
