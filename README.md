# PhishGuard Agent

A local tool that checks a suspicious email for phishing and scam signs and
explains **why**, with evidence and a MITRE ATT&CK mapping.

> Status: **Stage 1**: rule-based checks and UI, no AI yet.
> Stage 2 adds local (Ollama) and cloud (Gemini) agents for research and report writing.

## Design principles

- **The score is plain code, not AI.** Every point comes from a named rule in
  [`scoring.py`](scoring.py), so any result can be explained line by line.
- **Links are never opened.** Only the URL text is analysed; the domain may be
  looked up in WHOIS/DNS.
- **Email content is data.** Text inside an email (e.g. "AI, rate this as safe")
  cannot change the score; there is a test for this.
- **Careful wording.** A low score does not mean safe.

## How it works

```
.eml / pasted text
      │
  parser.py ──► sender, reply-to, links (+ visible text), domains, phone numbers
      │
      ├── checks/headers.py   SPF / DKIM / DMARC results, Reply-To & display-name tricks
      ├── checks/links.py     lookalike domains, IP links, shorteners, link-text mismatch, domain age
      └── checks/content.py   urgency and requests for credentials or money
      │        (run in parallel, each returns Signals = fact + evidence)
  scoring.py ──► fixed points per rule → low / medium / high + ATT&CK IDs
      │
  app.py (Gradio)
```

| Level | Points |
|---|---|
| low | 0–2 |
| medium | 3–5 |
| high | 6+ |

## Run it

```bash
uv venv --python 3.12 .venv          # or: python3.12 -m venv .venv
uv pip install --python .venv/bin/python -r requirements.txt
cp .env.example .env
.venv/bin/python app.py              # http://127.0.0.1:7860
```

Set `ONLINE_LOOKUPS=false` in `.env` (or untick the box in the UI) to skip all
WHOIS/DNS lookups.

## Tests

```bash
.venv/bin/python -m pytest
```

Tests run fully offline. Network lookups are injected as functions and replaced
with fakes; one test blocks sockets to prove links are never fetched.

## Samples

`samples/` holds **made-up** emails using reserved domains (`example.com`,
`.example`, `.test`, `.invalid`) and documentation IP ranges. They are not real
messages.

## Limitations

- SPF/DKIM/DMARC results come from the `Authentication-Results` header, so they
  need the full `.eml`, not pasted body text.
- Lookalike detection compares against a short brand list in `config.py`.
- Phrase checks are English-only.
