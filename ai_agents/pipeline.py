"""Stage 2 pipeline: hide personal data -> research -> write report.

Every AI step can fail (Ollama off, no Gemini key, rate limit). The report
still comes out: it falls back to the rule-based parts, with a note saying why.
"""

import config
from ai_agents.privacy import redact
from ai_agents.report import assemble, build_prompt, clean_wording, is_consistent, write_text
from ai_agents.research import ResearchResult, research
from analyze import Analysis


async def build_report(
    analysis: Analysis,
    online: bool,
    provider: str = config.MODEL_PROVIDER,
    redact_fn=redact,
    research_fn=research,
    write_fn=write_text,
) -> str:
    notes = []

    # 1. Hide personal data locally.
    redacted = await redact_fn(analysis.email)
    if not redacted.local_ai_used and provider != "ollama":
        notes.append(
            "The local AI (Ollama) is not available, so names could not be hidden. "
            "To protect your data, nothing was sent to the cloud model. This is the rule-based report only."
        )
        return assemble(analysis, ResearchResult(), None, notes)
    if redacted.hidden_counts:
        hidden = ", ".join(f"{label}: {n}" for label, n in redacted.hidden_counts.items())
        notes.append(f"Hidden before any AI step: {hidden}.")

    # 2. Research public reports (sees domains only).
    try:
        found = await research_fn(redacted.domains, online)
    except Exception as error:
        found = ResearchResult(notes=[f"Research could not run ({type(error).__name__}). No reports does not mean safe."])

    # 3. Write the explanation (cannot change the score).
    try:
        text = await write_fn(build_prompt(analysis, redacted, found))
    except Exception as error:
        text = None
        notes.append(f"The AI explanation could not be written ({type(error).__name__}); rule-based report shown.")
    if text:
        text = clean_wording(text)
    if text and not is_consistent(text, analysis.result.level):
        text = None
        notes.append("The AI explanation was discarded because it did not match the rule-based result.")

    if text:
        notes.append(f"Explanation written by AI ({provider}). Please review it before sharing.")
    return assemble(analysis, found, text, notes)
