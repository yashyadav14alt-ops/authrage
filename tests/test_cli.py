from __future__ import annotations

import json
from pathlib import Path

import authrage.cli as cli


def sample_spec():
    return {
        "name": "demo-api",
        "base_url": "https://api.example.test",
        "roles": {
            "admin": {"headers": {"Authorization": "Bearer ADMIN"}},
            "user": {"headers": {"Authorization": "Bearer USER"}},
            "anon": {"headers": {}},
        },
        "cases": [
            {
                "id": "get-user-1",
                "method": "GET",
                "path": "/users/1",
                "owner_role": "user",
                "allow_roles": ["admin", "user"],
                "deny_roles": ["anon"],
                "expect": {"status": 200},
            }
        ],
    }


def test_run_refuses_without_send_or_dry_run(capsys, monkeypatch):
    called = {"load": False}

    def fake_load(_):
        called["load"] = True
        return sample_spec()

    monkeypatch.setattr(cli, "_load_spec", fake_load)
    code = cli.main(["run", "spec.json"])
    captured = capsys.readouterr()
    assert code == 2
    assert "Refusing to send requests without --send" in captured.err
    assert "Use --dry-run to validate spec only." in captured.err
    assert called["load"] is False


def test_run_dry_run_renders_plan_and_exits_zero(capsys, monkeypatch):
    monkeypatch.setattr(cli, "_load_spec", lambda _: sample_spec())
    code = cli.main(["run", "spec.json", "--dry-run", "--format", "json"])
    captured = capsys.readouterr()
    assert code == 0
    payload = json.loads(captured.out)
    assert payload["meta"]["mode"] == "dry-run"
    assert payload["meta"]["requests_sent"] == 0
    assert payload["meta"]["cases_total"] == 1
    # planned roles are allow+deny = admin,user,anon
    roles = [p["role"] for p in payload["planned_requests"]]
    assert roles == ["admin", "user", "anon"]
    assert payload["planned_requests"][0]["url"] == "https://api.example.test/users/1"


def test_run_dry_run_writes_output_file(tmp_path, monkeypatch):
    monkeypatch.setattr(cli, "_load_spec", lambda _: sample_spec())
    out = tmp_path / "out.json"
    code = cli.main(["run", "spec.json", "--dry-run", "--format", "json", "-o", str(out)])
    assert code == 0
    payload = json.loads(out.read_text(encoding="utf-8"))
    assert payload["meta"]["mode"] == "dry-run"
    assert payload["summary"]["total"] == 0


def test_plan_writes_skeleton(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(cli, "_load_openapi", lambda _: {"openapi": "3.0.0", "paths": {}})
    expected = {
        "name": "generated",
        "base_url": "https://api.example.test",
        "roles": {"anon": {"headers": {}}},
        "cases": [],
    }
    monkeypatch.setattr(cli, "_build_plan", lambda _: expected)
    out = tmp_path / "plan.json"
    code = cli.main(["plan", "openapi.json", "-o", str(out)])
    captured = capsys.readouterr()
    assert code == 0
    assert "Wrote plan to" in captured.err
    payload = json.loads(out.read_text(encoding="utf-8"))
    assert payload == expected


def test_run_send_exits_1_when_finding_meets_threshold(monkeypatch, capsys):
    monkeypatch.setattr(cli, "_load_spec", lambda _: sample_spec())

    def fake_run(spec, *, timeout, send):
        assert send is True
        assert timeout == 5.0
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
                    "message": "anon got 200",
                    "evidence": {"status": 200},
                }
            ],
        }

    monkeypatch.setattr(cli, "_run_spec", fake_run)
    code = cli.main(
        ["run", "spec.json", "--send", "--timeout", "5", "--format", "json", "--fail-on", "high"]
    )
    captured = capsys.readouterr()
    assert code == 1
    payload = json.loads(captured.out)
    assert payload["summary"]["high"] == 1


def test_run_send_exits_0_when_below_threshold(monkeypatch, capsys):
    monkeypatch.setattr(cli, "_load_spec", lambda _: sample_spec())
    monkeypatch.setattr(
        cli,
        "_run_spec",
        lambda spec, *, timeout, send: {
            "meta": {"name": "demo-api", "mode": "run"},
            "findings": [
                {
                    "rule_id": "ARZ005",
                    "title": "Sensitive ID leakage",
                    "severity": "low",
                    "case_id": "get-user-1",
                    "role": "user",
                    "method": "GET",
                    "path": "/users/1",
                    "message": "heuristic",
                    "evidence": {},
                }
            ],
        },
    )
    code = cli.main(["run", "spec.json", "--send", "--fail-on", "high", "--format", "json"])
    captured = capsys.readouterr()
    assert code == 0
    payload = json.loads(captured.out)
    assert payload["summary"]["low"] == 1


def test_invalid_format_is_usage_error(capsys):
    # argparse will reject invalid choices before our code runs, returning exit 2
    code = cli.main(["run", "spec.json", "--dry-run", "--format", "xml"])
    assert code == 2


def test_plan_from_har_flag(monkeypatch, tmp_path, capsys):
    monkeypatch.setattr(cli, "_load_har", lambda p: {"log": {"entries": []}})
    expected = {"name": "har-plan", "base_url": "https://api.example.test", "roles": {}, "cases": []}
    monkeypatch.setattr(cli, "_build_plan_from_har", lambda har: expected)
    out = tmp_path / "plan.json"
    code = cli.main(["plan", "capture.har", "--har", "-o", str(out)])
    captured = capsys.readouterr()
    assert code == 0
    assert json.loads(out.read_text(encoding="utf-8")) == expected
    assert "Wrote plan to" in captured.err


def test_plan_from_har_auto_detect_extension(monkeypatch, tmp_path):
    monkeypatch.setattr(cli, "_load_har", lambda p: {"log": {"entries": []}})
    monkeypatch.setattr(cli, "_build_plan_from_har", lambda har: {"name": "har", "cases": []})
    out = tmp_path / "plan.json"
    code = cli.main(["plan", "input.har", "-o", str(out)])
    assert code == 0
    assert json.loads(out.read_text(encoding="utf-8"))["name"] == "har"


def test_plan_from_har_auto_detect_content(monkeypatch, tmp_path):
    har_path = tmp_path / "capture.json"
    har_path.write_text(json.dumps({"log": {"entries": [{"request": {}}]}}), encoding="utf-8")
    monkeypatch.setattr(cli, "_load_har", lambda p: json.loads(Path(p).read_text(encoding="utf-8")))
    monkeypatch.setattr(cli, "_build_plan_from_har", lambda har: {"name": "from-content", "cases": []})
    out = tmp_path / "plan.json"
    code = cli.main(["plan", str(har_path), "-o", str(out)])
    assert code == 0
    assert json.loads(out.read_text(encoding="utf-8"))["name"] == "from-content"


def test_plan_creates_parent_dirs(monkeypatch, tmp_path):
    monkeypatch.setattr(cli, "_load_openapi", lambda _: {"openapi": "3.0.0"})
    monkeypatch.setattr(cli, "_build_plan", lambda _: {"name": "x", "cases": []})
    out = tmp_path / "nested" / "dir" / "plan.json"
    code = cli.main(["plan", "openapi.json", "-o", str(out)])
    assert code == 0
    assert out.exists()
    assert json.loads(out.read_text(encoding="utf-8"))["name"] == "x"


def test_run_dry_run_creates_parent_dirs(monkeypatch, tmp_path):
    monkeypatch.setattr(cli, "_load_spec", lambda _: sample_spec())
    out = tmp_path / "nested" / "report.json"
    code = cli.main(["run", "spec.json", "--dry-run", "--format", "json", "-o", str(out)])
    assert code == 0
    assert out.exists()
    payload = json.loads(out.read_text(encoding="utf-8"))
    assert payload["meta"]["mode"] == "dry-run"


def test_run_send_normalizes_result_meta(monkeypatch, capsys):
    monkeypatch.setattr(cli, "_load_spec", lambda _: sample_spec())

    class FakeResult:
        findings = []
        responses = {"get-user-1": {"admin": {"status": 200}}}

    monkeypatch.setattr(cli, "_run_spec", lambda spec, *, timeout, send: FakeResult())
    code = cli.main(["run", "spec.json", "--send", "--format", "json"])
    captured = capsys.readouterr()
    assert code == 0
    payload = json.loads(captured.out)
    assert payload["meta"]["name"] == "demo-api"
    assert payload["meta"]["base_url"] == "https://api.example.test"
    assert payload["meta"]["mode"] == "send"
    assert payload["meta"]["requests_sent"] == 1
