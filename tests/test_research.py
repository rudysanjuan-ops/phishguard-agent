import asyncio
import json

from ai_agents.research import Finding, domains_to_research, parse_findings, research, run_search, verify

RESULT = {"title": "Phishing alert", "href": "https://reports.example.org/1", "body": "paypa1-login.com sent fake emails"}


def test_only_public_registered_domains_are_researched():
    hosts = ["mail.paypa1-login.com", "login.paypa1-login.com", "evil.test", "example.com", "203.0.113.5"]
    assert domains_to_research(hosts) == ["paypa1-login.com"]


def test_tool_refuses_domains_not_on_the_list():
    def must_not_search(query):
        raise AssertionError("should not search")

    answer = run_search("attacker-chosen.com", ["paypa1-login.com"], must_not_search, {})
    assert answer.startswith("Refused")


def test_tool_records_results_it_returns():
    seen = {}
    answer = run_search("PAYPA1-login.com ", ["paypa1-login.com"], lambda q: [RESULT], seen)
    assert json.loads(answer)[0]["url"] == RESULT["href"]
    assert seen == {RESULT["href"]: RESULT}


def test_verify_drops_made_up_or_unrelated_sources():
    seen = {RESULT["href"]: RESULT, "https://other.example.net": {"title": "x", "href": "https://other.example.net", "body": "no"}}
    findings = [
        Finding(domain="paypa1-login.com", summary="reported", source_url=RESULT["href"]),  # real
        Finding(domain="paypa1-login.com", summary="reported", source_url="https://invented.example"),  # never returned
        Finding(domain="paypa1-login.com", summary="reported", source_url="https://other.example.net"),  # doesn't mention it
        Finding(domain="other.com", summary="reported", source_url=RESULT["href"]),  # not on the list
    ]
    assert verify(findings, ["paypa1-login.com"], seen) == findings[:1]


def test_parse_findings_reads_json_inside_text():
    answer = 'Here you go:\n{"findings": [{"domain": "a.com", "summary": "s", "source_url": "u"}]}'
    assert parse_findings(answer)[0].domain == "a.com"
    assert parse_findings("no json here") == []
    assert parse_findings('{"broken": ') == []


def test_research_skips_when_offline_or_only_test_domains():
    offline = asyncio.run(research(["paypa1-login.com"], online=False))
    assert "Online lookups are off" in offline.notes[0]
    reserved = asyncio.run(research(["evil.test", "example.com"], online=True))
    assert reserved.searched == [] and "test and reserved" in reserved.notes[0]


def test_tool_tries_a_second_query_when_first_is_empty():
    queries = []

    def search(query):
        queries.append(query)
        return [RESULT] if len(queries) == 2 else []

    run_search("paypa1-login.com", ["paypa1-login.com"], search, {})
    assert len(queries) == 2
    assert run_search("paypa1-login.com", ["paypa1-login.com"], lambda q: [], {}) == "No results found."
