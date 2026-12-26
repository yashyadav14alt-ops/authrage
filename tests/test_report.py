from __future__ import annotations

import json

from authrage.report import (
    render_console,
    render_html,
    render_json,
    render_markdown,
    render_report,
    render_sarif,
)


def sample_result():
    return {
        "meta": {"name": "demo-api", "base_url": "https://api.example.test", "mode": "run"},
        "findings": [
            {
                "rule_id": "ARZ001",
                "title": "BOLA/IDOR",
                "severity": "high",
                "case_id": "get-user-1",
                "role": "anon",
                "method": "GET",
                "path": "/users/1",
                "message": "anon received 200 for owner-only object",
                "evidence": {"owner_status": 200, "role_status": 200},
                "remediation": "Enforce object-level authorization.",
            },
            {
                "rule_id": "ARZ003",
                "title": "Missing auth",
                "severity": "medium",
                "case_id": "admin-list-users",
                "role": "anon",
                "method": "GET",
                "path": "/admin/users",
                "message": "anon received success",
                "evidence": {"status": 200},
            },
        ],
    }


def test_render_console_ascii_and_contains_findings():
    out = render_console(sample_result())
    assert "AuthRage report: demo-api" in out
    assert "[HIGH] ARZ001" in out
    assert "No findings." not in out
    out.encode("ascii")  # must be ASCII-safe


def test_render_console_no_findings():
    out = render_console({"meta": {"name": "empty"}, "findings": []})
    assert "No findings." in out


def test_render_json_round_trip():
    payload = json.loads(render_json(sample_result()))
    assert payload["meta"]["name"] == "demo-api"
    assert payload["summary"]["total"] == 2
    assert payload["summary"]["high"] == 1
    assert payload["summary"]["medium"] == 1
    assert payload["findings"][0]["rule_id"] == "ARZ001"


def test_render_markdown_has_table():
    out = render_markdown(sample_result())
    assert "# AuthRage report: demo-api" in out
    assert "| Severity | Rule | Case | Role | Endpoint | Message |" in out
    assert "| HIGH | ARZ001 |" in out


def test_render_html_escapes_user_content():
    result = {
        "meta": {"name": "<demo>"},
        "findings": [
            {
                "rule_id": "ARZ001",
                "title": "<script>alert(1)</script>",
                "severity": "high",
                "case_id": "x<y",
                "role": "anon",
                "method": "GET",
                "path": "/users/<id>",
                "message": "bad <b>stuff</b>",
                "evidence": {"note": "<img onerror=1>"},
            }
        ],
    }
    out = render_html(result)
    assert "<script>alert(1)</script>" not in out
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in out
    assert "&lt;demo&gt;" in out
    assert "<b>stuff</b>" not in out
    assert "&lt;img onerror=1&gt;" in out


def test_render_sarif_structure():
    payload = json.loads(render_sarif(sample_result()))
    assert payload["version"] == "2.1.0"
    assert payload["runs"][0]["tool"]["driver"]["name"] == "AuthRage"
    results = payload["runs"][0]["results"]
    assert len(results) == 2
    assert results[0]["ruleId"] == "ARZ001"
    assert results[0]["level"] == "error"
    assert results[0]["properties"]["severity"] == "high"


def test_render_report_dispatch_and_unknown_format():
    result = sample_result()
    assert "AuthRage report" in render_report(result, "console")
    assert json.loads(render_report(result, "json"))["summary"]["total"] == 2
    assert render_report(result, "markdown").startswith("# AuthRage report")
    assert "<!doctype html>" in render_report(result, "html").lower()
    assert json.loads(render_report(result, "sarif"))["version"] == "2.1.0"
    try:
        render_report(result, "nope")
    except ValueError as e:
        assert "unsupported format" in str(e)
    else:
        raise AssertionError("expected ValueError")


def test_render_console_shows_base_url_mode_and_counts():
    result = {
        "meta": {
            "name": "demo-api",
            "base_url": "https://api.example.test",
            "mode": "dry-run",
            "cases_total": 2,
            "requests_planned": 6,
            "requests_sent": 0,
        },
        "findings": [],
    }
    out = render_console(result)
    assert "Target: https://api.example.test" in out
    assert "Mode: dry-run" in out
    assert "Cases: 2" in out
    assert "Requests sent: 0" in out
    assert "Requests planned: 6" in out


def test_render_markdown_shows_base_url_and_mode():
    result = {
        "meta": {"name": "demo-api", "base_url": "https://api.example.test", "mode": "send"},
        "findings": [],
    }
    out = render_markdown(result)
    assert "- **Target:** https://api.example.test" in out
    assert "- **Mode:** send" in out


def test_render_html_shows_base_url_and_mode():
    result = {
        "meta": {"name": "demo-api", "base_url": "https://api.example.test", "mode": "send"},
        "findings": [],
    }
    out = render_html(result)
    assert "<strong>Target:</strong> <code>https://api.example.test</code>" in out
    assert "<strong>Mode:</strong> send" in out


def test_render_json_preserves_meta():
    result = {
        "meta": {"name": "demo-api", "base_url": "https://api.example.test", "mode": "dry-run"},
        "findings": [],
    }
    payload = json.loads(render_json(result))
    assert payload["meta"]["base_url"] == "https://api.example.test"
    assert payload["meta"]["mode"] == "dry-run"
