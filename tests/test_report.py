import asyncio
import json

from ai_agents.pipeline import build_report
from ai_agents.privacy import PersonalData, RedactedEmail
from ai_agents.report import ReportText, assemble, build_prompt, clean_wording, is_consistent
from ai_agents.research import Finding, ResearchResult
from analyze import analyze

GOOD_TEXT = ReportText(summary="It asks you to verify your account. Risk is high.", explanation="Look-alike domain.", advice=["Do not click."])


def sample(load_sample, name="05_scam_gift_card_injection.eml"):
    return analyze(load_sample(name), online=False)


def fake_redactor(found=None, local_ai_used=True):
    async def _redact(email):
        return RedactedEmail("[redacted text]", email.domains, {"names": 1}, local_ai_used, found)

    return _redact


async def no_research(domains, online):
    return ResearchResult(notes=["skipped in test"])


def test_prompt_hides_personal_data_in_evidence(load_sample):
    analysis = sample(load_sample)
    redacted = RedactedEmail("[text]", analysis.email.domains, found=PersonalData(names=["Jordan"], addresses=[], account_numbers=[]))
    prompt = build_prompt(analysis, redacted, ResearchResult())
    assert "jordan.private" not in prompt.lower()
    facts = json.loads(prompt.split("<email>")[0].split("\n", 1)[1])
    assert facts["risk_level"] == "high" and facts["points"] == analysis.result.total


def test_consistency_guard():
    assert is_consistent(GOOD_TEXT, "high")
    assert not is_consistent(ReportText(summary="This is low risk.", explanation="", advice=[]), "high")
    assert not is_consistent(ReportText(summary="This email is safe.", explanation="", advice=[]), "low")
    assert not is_consistent(ReportText(summary="Risk is high.", explanation="This message is low risk.", advice=[]), "high")
    # quoting the email's own trick is fine:
    assert is_consistent(ReportText(summary="Risk is high.", explanation="", advice=["Ignore a note that claims it is safe."]), "high")


def test_scammer_wording_is_neutralised():
    text = clean_wording(ReportText(summary="Scammers use this trick.", explanation="A scammer wants money.", advice=["Ignore scammers."]))
    assert (text.summary, text.explanation, text.advice) == ("Attackers use this trick.", "A attacker wants money.", ["Ignore attackers."])


def test_assemble_keeps_code_decided_parts(load_sample):
    analysis = sample(load_sample)
    research = ResearchResult(searched=["a.com"], findings=[Finding(domain="a.com", summary="a.com was reported in X", source_url="https://r.example/1")])
    report = assemble(analysis, research, GOOD_TEXT, [])
    assert f"**Risk: HIGH** ({analysis.result.total} points" in report
    assert "[source](https://r.example/1)" in report
    assert "https://attack.mitre.org/techniques/T1656/" in report
    assert "## What to do" in report


def test_pipeline_happy_path(load_sample):
    async def writer(prompt):
        return GOOD_TEXT

    report = asyncio.run(build_report(sample(load_sample), True, "gemini", fake_redactor(), no_research, writer))
    assert "## Summary" in report and "Hidden before any AI step: names: 1." in report


def test_pipeline_sends_nothing_to_cloud_if_local_hiding_failed(load_sample):
    async def must_not_run(*args):
        raise AssertionError("cloud step must not run")

    report = asyncio.run(
        build_report(sample(load_sample), True, "gemini", fake_redactor(local_ai_used=False), must_not_run, must_not_run)
    )
    assert "nothing was sent to the cloud model" in report
    assert "**Risk: HIGH**" in report


def test_pipeline_discards_ai_text_that_changes_the_level(load_sample):
    async def rogue_writer(prompt):
        return ReportText(summary="Actually this is low risk.", explanation="", advice=[])

    report = asyncio.run(build_report(sample(load_sample), True, "ollama", fake_redactor(), no_research, rogue_writer))
    assert "low risk" not in report.lower().split("## notes")[0]
    assert "discarded" in report


def test_pipeline_survives_ai_errors(load_sample):
    async def broken(*args):
        raise TimeoutError

    report = asyncio.run(build_report(sample(load_sample), True, "ollama", fake_redactor(), broken, broken))
    assert "**Risk: HIGH**" in report
    assert "Research could not run (TimeoutError)" in report
    assert "could not be written (TimeoutError)" in report
