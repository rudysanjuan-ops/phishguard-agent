"""Link and domain checks.

Links are NEVER opened or fetched. We only look at the text of the URL, and
(when online) do a WHOIS lookup on the domain to find its age.
"""

import ipaddress
import re
from datetime import datetime, timezone

import tldextract
from rapidfuzz import fuzz
from rapidfuzz.distance import Levenshtein

import config
from checks import Signal
from parser import ParsedEmail, domain_of

# Use the bundled public-suffix list; never download it at runtime.
_extract = tldextract.TLDExtract(suffix_list_urls=())

# Characters attackers swap in to imitate letters (examp1e -> example).
HOMOGLYPHS = str.maketrans({"0": "o", "1": "l", "3": "e", "4": "a", "5": "s", "7": "t", "$": "s", "@": "a"})
LOOKALIKE_MIN_SIMILARITY = 85  # rapidfuzz ratio, 0-100


def is_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host.strip("[]"))
        return True
    except ValueError:
        return False


def registered_domain(host: str) -> str:
    """mail.login.example.com -> example.com. Unknown suffixes (like .test) keep the last two labels."""
    if not host or is_ip(host):
        return host
    parts = _extract(host)
    if parts.suffix:
        return f"{parts.domain}.{parts.suffix}"
    return ".".join(host.split(".")[-2:])


def domain_name(host: str) -> str:
    """The name part without the suffix: login.examp1e-bank.test -> examp1e-bank."""
    return registered_domain(host).split(".")[0]


def is_reserved(host: str) -> bool:
    """Documentation/test domains (example.com, .test, ...). No WHOIS lookups for these."""
    return registered_domain(host) in config.RESERVED_DOMAINS or host.endswith(config.RESERVED_SUFFIXES)


def normalize(name: str) -> str:
    """Undo common letter swaps: 'paypa1' -> 'paypal', 'rnicrosoft' -> 'microsoft'."""
    return name.lower().translate(HOMOGLYPHS).replace("rn", "m").replace("vv", "w")


def check_lookalike(host: str) -> list[Signal]:
    """Compare a domain against KNOWN_BRANDS."""
    reg = registered_domain(host)
    if not reg or is_ip(host) or reg in config.KNOWN_BRANDS:
        return []
    name = domain_name(host)
    for brand_domain in config.KNOWN_BRANDS:
        brand = domain_name(brand_domain)
        one_char_off = len(name) >= 5 and Levenshtein.distance(name, brand) == 1
        if normalize(name) == brand or one_char_off or fuzz.ratio(name, brand) >= LOOKALIKE_MIN_SIMILARITY:
            return [Signal("lookalike_domain", f"{reg} looks like {brand_domain}")]
        if brand in normalize(name):
            return [Signal("brand_in_domain", f"{reg} contains the brand name '{brand}' but is not {brand_domain}")]
    return []


def check_link_url(url: str) -> list[Signal]:
    """Checks on the URL text itself."""
    host = domain_of(url)
    signals = []
    if is_ip(host):
        signals.append(Signal("ip_address_link", f"Link points to a raw IP address: {url}"))
    if "xn--" in host:
        signals.append(Signal("punycode_domain", f"Domain uses punycode (can hide look-alike letters): {host}"))
    if registered_domain(host) in config.URL_SHORTENERS:
        signals.append(Signal("url_shortener", f"Shortened link hides the real destination: {url}"))
    return signals


def check_link_text_mismatch(url: str, text: str) -> list[Signal]:
    """The visible text shows one domain but the link goes to another."""
    if not re.match(r"^(https?://|www\.)", text.strip(), re.IGNORECASE):
        return []
    shown, actual = registered_domain(domain_of(text)), registered_domain(domain_of(url))
    if shown and actual and shown != actual:
        return [Signal("link_text_mismatch", f"Link text shows {shown} but goes to {actual}")]
    return []


def get_domain_age_days(domain: str) -> int | None:
    """Age of a domain from WHOIS, or None if unknown. Network call."""
    import whois  # imported here so tests and offline mode never touch it

    try:
        created = whois.whois(domain, quiet=True).get("creation_date")
    except Exception:  # WHOIS servers fail in many ways; unknown is fine
        return None
    if isinstance(created, list):
        created = min(created)
    if not isinstance(created, datetime):
        return None
    if created.tzinfo is None:
        created = created.replace(tzinfo=timezone.utc)
    return (datetime.now(timezone.utc) - created).days


def check_domain_age(host: str, age_lookup=get_domain_age_days) -> list[Signal]:
    reg = registered_domain(host)
    if not reg or is_ip(host) or is_reserved(host):
        return []
    age = age_lookup(reg)
    if age is not None and age < config.NEW_DOMAIN_DAYS:
        return [Signal("new_domain", f"{reg} was registered {age} days ago")]
    return []


def run(email: ParsedEmail, online: bool = config.ONLINE_LOOKUPS, age_lookup=get_domain_age_days) -> list[Signal]:
    signals: list[Signal] = []
    for link in email.links:
        signals += check_link_url(link.url)
        signals += check_link_text_mismatch(link.url, link.text)

    checked = set()
    for host in email.domains:
        reg = registered_domain(host)
        if reg in checked:
            continue
        checked.add(reg)
        signals += check_lookalike(host)
        if online:
            signals += check_domain_age(host, age_lookup)

    return list(dict.fromkeys(signals))  # drop exact duplicates, keep order
