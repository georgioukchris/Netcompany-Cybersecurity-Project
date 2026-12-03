"""Sensitive Data Intelligence and investigation helpers: categories, shares, privacy."""
import json

from dlp.intelligence import TRANSITIONS, analyse_incident, build_intelligence, categorize_findings


def test_categorize_findings():
    """The primary category is the most severe one; ties go to credentials; injection is a threat.
    Expected: FINANCIAL, CREDENTIALS, THREAT, none"""
    c = categorize_findings([{"type": "PERSON_NAME", "severity": "medium", "count": 2},
                             {"type": "IBAN", "severity": "critical", "count": 1}])
    assert c["primary_category"] == "FINANCIAL"
    assert c["categories"] == ["PERSONAL", "FINANCIAL"]
    c = categorize_findings([{"type": "API_SECRET", "severity": "critical", "count": 1},
                             {"type": "HEALTH_DATA", "severity": "critical", "count": 1}])
    assert c["primary_category"] == "CREDENTIALS"
    assert categorize_findings([{"type": "PROMPT_INJECTION", "severity": "high", "count": 1}])["primary_category"] == "THREAT"
    assert categorize_findings([])["primary_category"] is None


def test_build_intelligence_shares_and_trend():
    """Five categories, correct shares, epoch-keyed trend, injection counted separately, no values.
    Expected: as asserted"""
    intel = build_intelligence(
        [{"type": "EMAIL", "findings": 3, "incidents": 2}, {"type": "IBAN", "findings": 1, "incidents": 1},
         {"type": "PROMPT_INJECTION", "findings": 2, "incidents": 2}],
        [{"bucket": 1763460000, "type": "EMAIL", "findings": 3}],
        [{"provider": "chatgpt", "type": "EMAIL", "findings": 3}],
        {"total": 10, "with_findings": 4}, hours=24, bucket_seconds=3600)
    cats = {c["key"]: c for c in intel["categories"]}
    assert list(cats) == ["PERSONAL", "FINANCIAL", "CREDENTIALS", "BUSINESS", "MEDICAL"]
    assert cats["PERSONAL"]["share"] == 75.0 and cats["FINANCIAL"]["share"] == 25.0
    assert intel["trend"] == [{"bucket": 1763460000, "PERSONAL": 3, "FINANCIAL": 0, "CREDENTIALS": 0,
                               "BUSINESS": 0, "MEDICAL": 0}]
    assert intel["hours"] == 24 and intel["bucket_seconds"] == 3600
    assert intel["threat_signals"] == 2 and intel["total_findings"] == 4
    assert abs(sum(c["share"] for c in intel["categories"]) - 100) < 0.2
    assert not any(k in json.dumps(intel) for k in ('prompt"', 'value"', 'match"'))


def test_analyse_incident():
    """Vault findings are labelled, an unapproved provider is the first recommendation, team source parsed.
    Expected: as asserted; RESOLVED is final; no values in the output"""
    a = analyse_incident({"id": 1, "user_id": "team:Finance", "tool_name": "chatgpt", "action": "PSEUDONYMIZE",
                          "findings": [{"type": "PERSON_NAME", "severity": "medium", "count": 1, "source": "vault"}]},
                         {"same_provider_24h": 0, "same_source_24h": 0, "same_source_open": 0}, "UNAPPROVED")
    assert "vault" in a["findings"][0]["detected_by"]
    assert "UNAPPROVED" in a["recommendations"][0]
    assert a["team_or_user"] == "Finance" and "extension" in a["source"].lower()
    assert all("RESOLVED" not in t["from"] for t in TRANSITIONS.values())
    assert not any(k in json.dumps(a) for k in ('prompt"', 'value"', 'match"'))
