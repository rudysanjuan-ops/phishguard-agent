"""Turn a raw .eml file or pasted text into a ParsedEmail.

Only reads the email. Links are extracted as text and never opened.
"""

import re
from dataclasses import dataclass, field
from email import policy
from email.message import EmailMessage
from email.parser import BytesParser
from email.utils import parseaddr
from html.parser import HTMLParser
from urllib.parse import urlsplit

URL_RE = re.compile(r"""(?:https?://|www\.)[^\s<>"')\]]+""", re.IGNORECASE)
# Loose international phone pattern: optional +, 9-15 digits with spaces/dashes/dots/brackets.
PHONE_RE = re.compile(r"(?<![\w/])\+?\d[\d\s().-]{7,}\d(?![\w/])")
HEADER_LINE_RE = re.compile(r"^[A-Za-z][A-Za-z0-9-]*:\s")


@dataclass
class Link:
    url: str
    text: str = ""  # visible link text (from HTML), empty for plain-text links

    @property
    def domain(self) -> str:
        return domain_of(self.url)


@dataclass
class ParsedEmail:
    from_name: str = ""
    from_address: str = ""
    reply_to: str = ""
    return_path: str = ""
    subject: str = ""
    body_text: str = ""
    links: list[Link] = field(default_factory=list)
    phone_numbers: list[str] = field(default_factory=list)
    headers: dict[str, list[str]] = field(default_factory=dict)  # lower-case name -> values
    has_headers: bool = False
    raw: bytes = b""

    @property
    def from_domain(self) -> str:
        return email_domain(self.from_address)

    @property
    def reply_to_domain(self) -> str:
        return email_domain(self.reply_to)

    @property
    def domains(self) -> list[str]:
        """Unique domains from the sender, reply-to and links, in order seen."""
        found = [self.from_domain, self.reply_to_domain] + [link.domain for link in self.links]
        return list(dict.fromkeys(d for d in found if d))


def email_domain(address: str) -> str:
    return address.rsplit("@", 1)[-1].lower() if "@" in address else ""


def domain_of(url: str) -> str:
    """Host part of a URL, lower-case, without port or user info."""
    if not re.match(r"^[a-z][a-z0-9+.-]*://", url, re.IGNORECASE):
        url = "http://" + url
    try:
        host = urlsplit(url).hostname or ""
    except ValueError:
        return ""
    return host.lower().rstrip(".")


class _LinkCollector(HTMLParser):
    """Collects <a href> links with their visible text, and the page's plain text."""

    def __init__(self):
        super().__init__()
        self.links: list[Link] = []
        self.text_parts: list[str] = []
        self._href = None
        self._link_text: list[str] = []

    def handle_starttag(self, tag, attrs):
        if tag == "a":
            self._href = dict(attrs).get("href")
            self._link_text = []
        elif tag in ("br", "p", "div", "tr", "li"):
            self.text_parts.append("\n")

    def handle_endtag(self, tag):
        if tag == "a" and self._href is not None:
            if self._href.lower().startswith(("http://", "https://", "www.")):
                self.links.append(Link(self._href.strip(), " ".join("".join(self._link_text).split())))
            self._href = None

    def handle_data(self, data):
        self.text_parts.append(data)
        if self._href is not None:
            self._link_text.append(data)


def parse_eml(raw: bytes) -> ParsedEmail:
    """Parse a full email (headers + body) from bytes."""
    msg: EmailMessage = BytesParser(policy=policy.default).parsebytes(raw)

    text_parts, html_parts = [], []
    for part in msg.walk():
        if part.is_multipart() or part.get_content_disposition() == "attachment":
            continue
        ctype = part.get_content_type()
        if ctype in ("text/plain", "text/html"):
            try:
                content = part.get_content()
            except (LookupError, ValueError):
                content = part.get_payload(decode=True).decode("utf-8", errors="replace")
            (text_parts if ctype == "text/plain" else html_parts).append(content)

    links: list[Link] = []
    for html in html_parts:
        collector = _LinkCollector()
        collector.feed(html)
        links.extend(collector.links)
        if not text_parts:  # HTML-only email: use its text as the body
            text_parts.append("".join(collector.text_parts))

    body = "\n".join(text_parts)
    # Plain-text URLs. Skip ones that are only the visible text of an HTML link:
    # that text is not where the link goes.
    link_texts = {link.text for link in links}
    links.extend(Link(url) for url in URL_RE.findall(body) if url not in link_texts)

    from_name, from_address = parseaddr(str(msg.get("From", "")))
    headers: dict[str, list[str]] = {}
    for name, value in msg.items():
        headers.setdefault(name.lower(), []).append(str(value))

    return ParsedEmail(
        from_name=from_name,
        from_address=from_address.lower(),
        reply_to=parseaddr(str(msg.get("Reply-To", "")))[1].lower(),
        return_path=parseaddr(str(msg.get("Return-Path", "")))[1].lower(),
        subject=str(msg.get("Subject", "")),
        body_text=body.strip(),
        links=_unique_links(links),
        phone_numbers=_find_phones(body),
        headers=headers,
        has_headers=bool(headers),
        raw=raw,
    )


def parse_text(text: str) -> ParsedEmail:
    """Parse pasted text. If it starts with header lines (From:, Subject:, ...) they are read too."""
    first_line = text.lstrip().splitlines()[0] if text.strip() else ""
    if HEADER_LINE_RE.match(first_line):
        parsed = parse_eml(text.lstrip().encode("utf-8"))
        parsed.has_headers = "received" in parsed.headers or "authentication-results" in parsed.headers
        return parsed
    return ParsedEmail(
        body_text=text.strip(),
        links=_unique_links([Link(url) for url in URL_RE.findall(text)]),
        phone_numbers=_find_phones(text),
    )


def _unique_links(links: list[Link]) -> list[Link]:
    """Drop duplicate URLs, keeping the first one (HTML links come first, so their text is kept)."""
    seen, result = set(), []
    for link in links:
        url = link.url.rstrip(".,;:")
        if url not in seen:
            seen.add(url)
            result.append(Link(url, link.text))
    return result


def _find_phones(text: str) -> list[str]:
    phones = []
    for match in PHONE_RE.findall(text):
        digits = re.sub(r"\D", "", match)
        if 9 <= len(digits) <= 15 and match.strip() not in phones:
            phones.append(match.strip())
    return phones
