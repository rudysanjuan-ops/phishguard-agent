# PhishGuard Agent — design

## Goal
A local tool a non-expert can use to check a suspicious email, and a portfolio
piece showing security engineering and safe AI-agent design.

## Non-goals
- Not a mail filter or gateway; one email at a time, on request.
- Never opens, fetches or detonates links or attachments.
- Never labels a person as a scammer.

## Key decisions

1. **Checks emit facts; scoring assigns points.** `checks/*` return
   `Signal(code, evidence)`. `scoring.RULES` is the single table that maps each
   code to points, a reason and an ATT&CK technique. Changing the scoring
   policy means editing one table.
2. **Each rule counts once** even if it fires on several links, so one email
   with ten bad links does not dominate the scale; all evidence is still shown.
3. **Network lookups are injectable.** WHOIS (domain age), DKIM key and DMARC
   record lookups are passed in as functions, so tests run offline and the
   UI has an "online lookups" switch. Reserved/test domains are never looked up.
4. **Unknown is neutral.** If WHOIS fails, no points are added or removed.
5. **Checks run in parallel** (`analyze.run_checks`, thread pool) because the
   online lookups are I/O bound.
6. **Prompt-injection resistance starts here.** The score never comes from a
   model, so text inside an email cannot change it. Stage 2 agents only explain
   the fixed result.

7. **Personal data is hidden in two layers, locally.** Fixed patterns catch
   structured data; local Ollama finds names/addresses and returns only a list of
   strings, which code replaces (name parts too). If the local model fails and the
   writer is a cloud model, nothing is sent and the rule-based report is shown.
8. **The research agent sees domains, not the email.** Its single tool refuses
   any domain not extracted by the parser. Sources are verified in code: the URL
   must have been returned by the search and must mention the domain.
9. **Structured output vs. tools.** Ollama ignores tools when a JSON output format
   is forced, so the research agent answers in JSON text that code parses. The
   report agent has no tools and uses structured output.
10. **The report agent explains, code decides.** Level, points, evidence, sources
    and ATT&CK links are filled in by code. AI text that names another level or
    claims the email is safe is discarded; "scammer" is replaced with "attacker".

## Thresholds
`low` < 3 ≤ `medium` < 6 ≤ `high`. Chosen so that a single strong sign
(e.g. a lookalike domain, 4) is medium, and two independent strong signs are high.

## Stages
- **Stage 1 (done):** parser, header/link/content checks, scoring, Gradio page, tests.
- **Stage 2 (done):** Ollama parsing and personal-data hiding, research agent (free web
  search, keeps sources), report agent, Gemini via LiteLLM, `MODEL_PROVIDER` switch.
- **Stage 3:** prompt-injection test emails, evaluation script over ~20 made-up emails.
