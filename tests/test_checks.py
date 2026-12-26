"""Tests for AuthRage access-control checks."""

from authrage.checks import evaluate_case, body_similarity
from authrage.scoring import score_findings, grade_for_score, summarize
from authrage.rules import get_rule, make_finding


def _resp(status, body="", headers=None, url="http://localhost/test", method="GET"):
    return {
        "status": status,
        "body": body,
        "headers": headers or {},
        "url": url,
        "method": method,
        "elapsed_ms": 1.0,
        "error": None,
    }


def test_anon_2xx_on_protected_case_flags_missing_auth():
    case = {
        "id": "get-user",
        "method": "GET",
        "path": "/users/1",
        "owner_role": "user",
        "allow_roles": ["admin", "user"],
        "deny_roles": ["anon"],
    }
    responses = {
        "user": _resp(200, '{"id":1,"email":"u@example.com"}'),
        "anon": _resp(200, '{"id":1,"email":"u@example.com"}'),
    }
    findings = evaluate_case(case, responses)
    rule_ids = [f["rule_id"] for f in findings]
    assert "ARZ003" in rule_ids
    arz003 = [f for f in findings if f["rule_id"] == "ARZ003"][0]
    assert arz003["severity"] == "critical"
    assert arz003["role"] == "anon"


def test_deny_role_2xx_flags_bfla():
    case = {
        "id": "admin-action",
        "method": "POST",
        "path": "/admin/reset",
        "owner_role": "admin",
        "allow_roles": ["admin"],
        "deny_roles": ["user"],
    }
    responses = {
        "admin": _resp(200, '{"ok":true}'),
        "user": _resp(200, '{"ok":true}'),
    }
    findings = evaluate_case(case, responses)
    rule_ids = [f["rule_id"] for f in findings]
    assert "ARZ002" in rule_ids
    arz002 = [f for f in findings if f["rule_id"] == "ARZ002"][0]
    assert arz002["severity"] == "high"
    assert arz002["role"] == "user"


def test_deny_role_same_as_owner_flags_bola_idor():
    case = {
        "id": "get-user-2",
        "method": "GET",
        "path": "/users/2",
        "owner_role": "user",
        "allow_roles": ["user", "admin"],
        "deny_roles": ["other_user"],
    }
    owner_body = '{"id":2,"name":"Alice","email":"alice@example.com"}'
    responses = {
        "user": _resp(200, owner_body),
        "other_user": _resp(200, owner_body),
    }
    findings = evaluate_case(case, responses)
    rule_ids = [f["rule_id"] for f in findings]
    assert "ARZ001" in rule_ids
    arz001 = [f for f in findings if f["rule_id"] == "ARZ001"][0]
    assert arz001["severity"] == "high"
    assert arz001["role"] == "other_user"
    assert arz001["evidence"]["body_similarity_to_owner"] >= 0.85


def test_deny_role_5xx_flags_inconsistent_auth():
    case = {
        "id": "get-secret",
        "method": "GET",
        "path": "/secret",
        "owner_role": "admin",
        "allow_roles": ["admin"],
        "deny_roles": ["user"],
    }
    responses = {
        "admin": _resp(200, '{"secret":"ok"}'),
        "user": _resp(500, '{"error":"boom"}'),
    }
    findings = evaluate_case(case, responses)
    rule_ids = [f["rule_id"] for f in findings]
    assert "ARZ004" in rule_ids
    arz004 = [f for f in findings if f["rule_id"] == "ARZ004"][0]
    assert arz004["severity"] == "medium"


def test_sensitive_id_leakage_heuristic():
    case = {
        "id": "profile",
        "method": "GET",
        "path": "/me",
        "owner_role": "user",
        "allow_roles": ["user"],
        "deny_roles": ["anon"],
    }
    responses = {
        "user": _resp(200, '{"id":1,"email":"alice@example.com","api_key":"sk_live_123"}'),
        "anon": _resp(403, '{"error":"forbidden"}'),
    }
    findings = evaluate_case(case, responses)
    arz005 = [f for f in findings if f["rule_id"] == "ARZ005"]
    assert arz005
    assert any(f["role"] == "user" for f in arz005)
    assert any("email" in h or "api_key" in h for f in arz005 for h in f["evidence"].get("sensitive_hits", []))


def test_no_false_positive_when_deny_role_denied():
    case = {
        "id": "safe",
        "method": "GET",
        "path": "/users/1",
        "owner_role": "user",
        "allow_roles": ["user"],
        "deny_roles": ["anon", "other_user"],
    }
    responses = {
        "user": _resp(200, '{"id":1,"name":"Alice"}'),
        "anon": _resp(401, '{"error":"unauthorized"}'),
        "other_user": _resp(403, '{"error":"forbidden"}'),
    }
    findings = evaluate_case(case, responses)
    # no access-control failure findings (ARZ005 may trigger on name/id-like fields? id appears but email/token/api_key no)
    access_ids = {"ARZ001", "ARZ002", "ARZ003", "ARZ004"}
    assert not [f for f in findings if f["rule_id"] in access_ids]


def test_body_similarity_basic():
    assert body_similarity('{"a":1}', '{"a":1}') == 1.0
    assert body_similarity('{"a":1}', '{"b":2}') < 0.8
    assert body_similarity('', '') == 1.0


def test_scoring_weights_and_grades():
    assert grade_for_score(0) == "A"
    assert grade_for_score(3) == "B"
    assert grade_for_score(8) == "C"
    assert grade_for_score(15) == "D"
    assert grade_for_score(25) == "F"
    findings = [
        make_finding("ARZ003", case_id="c1", role="anon"),
        make_finding("ARZ002", case_id="c2", role="user"),
    ]
    result = score_findings(findings)
    assert result["score"] == 40  # critical 25 + high 15
    assert result["grade"] == "F"
    assert result["counts"]["critical"] == 1
    assert result["counts"]["high"] == 1
    assert "grade=" in summarize(findings)


def test_rules_have_required_fields():
    for rid in ["ARZ001", "ARZ002", "ARZ003", "ARZ004", "ARZ005"]:
        rule = get_rule(rid)
        assert rule["rule_id"] == rid
        assert rule["severity"] in {"critical", "high", "medium", "low", "info"}
        assert rule["title"]


def test_object_id_path_with_different_id_mismatch_flags_bola():
    case = {
        "id": "get-user-9",
        "method": "GET",
        "path": "/users/9",
        "owner_role": "user",
        "allow_roles": ["user", "admin"],
        "deny_roles": ["other_user"],
    }
    responses = {
        "user": _resp(200, '{"id":9,"name":"Alice","role":"user"}'),
        # deny role gets different object's data (id mismatch) on an object-id endpoint
        "other_user": _resp(200, '{"id":42,"name":"Bob","role":"user"}'),
    }
    findings = evaluate_case(case, responses)
    rule_ids = [f["rule_id"] for f in findings]
    assert "ARZ002" in rule_ids  # still a BFLA/access-control failure
    assert "ARZ001" in rule_ids  # also BOLA/IDOR due to object-id mismatch
    arz001 = [f for f in findings if f["rule_id"] == "ARZ001"][0]
    assert arz001["severity"] == "high"
    assert arz001["evidence"]["object_id_path"] is True
    assert arz001["evidence"]["id_mismatches"]
    assert arz001["evidence"]["id_mismatches"][0]["key"] == "id"


def test_arz005_does_not_flag_normal_id_fields_alone():
    case = {
        "id": "profile-id-only",
        "method": "GET",
        "path": "/items/1",
        "owner_role": "user",
        "allow_roles": ["user"],
        "deny_roles": [],
    }
    responses = {
        "user": _resp(200, '{"id":1,"user_id":2,"accountId":3,"name":"Alice","status":"active"}'),
    }
    findings = evaluate_case(case, responses)
    arz005 = [f for f in findings if f["rule_id"] == "ARZ005"]
    assert arz005 == []
