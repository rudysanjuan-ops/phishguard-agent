"""Pipeline: parse -> run checks in parallel -> score -> Markdown summary."""

from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass

import config
from checks import Signal, content, headers, links
from parser import ParsedEmail, parse_eml, parse_text
from scoring import ScoreResult, score


@dataclass
class Analysis:
    email: ParsedEmail
    result: ScoreResult
    notes: list[str]  # what was skipped, so the user knows the limits


def run_checks(email: ParsedEmail, online: bool) -> list[Signal]:
    """The checks are independent, so they run at the same time (WHOIS/DNS lookups are slow)."""
    with ThreadPoolExecutor(max_workers=3) as pool:
        futures = [
            pool.submit(headers.run, email, online),
            pool.submit(links.run, email, online),
            pool.submit(content.run, email),
        ]
        return [signal for future in futures for signal in future.result()]


def analyze(email: ParsedEmail, online: bool = config.ONLINE_LOOKUPS) -> Analysis:
    notes = []
    if not email.has_headers:
        notes.append("No mail headers were given, so SPF/DKIM/DMARC were not checked. Upload the .eml file for a fuller check.")
    if not online:
        notes.append("Online lookups are off, so domain age, DKIM keys and DMARC records were not checked.")
    result = score(run_checks(email, online))
    if result.level != "high":
        notes.append("A low score does not mean an email is safe. It only means these checks found little.")
    return Analysis(email, result, notes)


def analyze_input(text: str = "", eml_bytes: bytes | None = None, online: bool = config.ONLINE_LOOKUPS) -> Analysis:
    email = parse_eml(eml_bytes) if eml_bytes else parse_text(text)
    return analyze(email, online)


def to_markdown(analysis: Analysis) -> str:
    email, result = analysis.email, analysis.result
    lines = [
        f"## Risk: {result.level.upper()} ({result.total} points)",
        "",
        "### Reasons",
    ]
    if result.reasons:
        lines += ["| Points | Reason | Evidence | ATT&CK |", "|---|---|---|---|"]
        for r in result.reasons:
            attack = f"{r.attack_id} {r.attack_name}" if r.attack_id else ""
            lines.append(f"| {r.points} | {cell(r.reason)} | {cell(r.evidence)} | {attack} |")
    else:
        lines.append("No warning signs found by the rule checks.")

    lines += ["", "### Extracted indicators"]
    lines.append(f"- **From:** {cell(email.from_name)} <{email.from_address}>" if email.from_address else "- **From:** (not given)")
    if email.reply_to:
        lines.append(f"- **Reply-To:** {email.reply_to}")
    lines.append(f"- **Subject:** {cell(email.subject) or '(none)'}")
    lines.append("- **Domains:** " + (", ".join(f"`{d}`" for d in email.domains) or "(none)"))
    lines.append("- **Links (not opened):** " + (", ".join(f"`{_defang(link.url)}`" for link in email.links) or "(none)"))
    lines.append("- **Phone numbers:** " + (", ".join(email.phone_numbers) or "(none)"))

    lines += ["", "### Notes"] + [f"- {note}" for note in analysis.notes]
    return "\n".join(lines)


def cell(text: str) -> str:
    """Make email text safe inside a Markdown table: no pipes, no line breaks, no HTML."""
    return text.replace("|", "\\|").replace("\n", " ").replace("<", "&lt;").replace(">", "&gt;")


def _defang(url: str) -> str:
    """http://evil.test -> hxxp://evil[.]test so the link is not clickable."""
    return url.replace("http", "hxxp", 1).replace(".", "[.]")
