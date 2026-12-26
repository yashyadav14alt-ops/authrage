from __future__ import annotations

import json
from pathlib import Path

import pytest

from authrage.planner import (
    build_plan,
    build_role_matrix,
    generate_matrix_spec,
    plan_from_har,
    plan_from_openapi,
)
from authrage.loader import SpecLoadError, load_spec


def _write_openapi(tmp_path: Path, data: dict) -> Path:
    p = tmp_path / "openapi.json"
    p.write_text(json.dumps(data), encoding="utf-8")
    return p


def _minimal_openapi() -> dict:
    return {
        "openapi": "3.0.3",
        "info": {"title": "Sample API", "version": "1.0.0"},
        "servers": [{"url": "https://api.example.test/"}],
        "paths": {
            "/users/{id}": {
                "get": {
                    "operationId": "getUserById",
                    "security": [{"bearerAuth": []}],
                    "responses": {"200": {"description": "ok"}},
                },
                "delete": {
                    "operationId": "deleteUser",
                    "security": [{"bearerAuth": []}],
                    "responses": {"204": {"description": "deleted"}},
                },
            },
            "/health": {
                "get": {
                    "operationId": "healthCheck",
                    "responses": {"200": {"description": "ok"}},
                }
            },
        },
    }


def test_plan_from_openapi_builds_skeleton(tmp_path: Path) -> None:
    spec = plan_from_openapi(_write_openapi(tmp_path, _minimal_openapi()))

    assert spec["name"] == "sample-api"
    assert spec["base_url"] == "https://api.example.test"
    assert set(spec["roles"].keys()) == {"admin", "user", "anon"}
    assert spec["roles"]["admin"]["headers"]
    assert spec["roles"]["user"]["headers"]
    assert spec["roles"]["anon"]["headers"] == {}

    cases = {c["id"]: c for c in spec["cases"]}
    assert "get-user-by-id" in cases
    assert "delete-user" in cases
    assert "health-check" in cases

    get_user = cases["get-user-by-id"]
    assert get_user["method"] == "GET"
    assert get_user["path"] == "/users/{id}"
    assert get_user["deny_roles"] == ["anon"]
    assert "admin" in get_user["allow_roles"]
    assert "user" in get_user["allow_roles"]

    # public endpoint should not be marked as denied for anon by default
    health = cases["health-check"]
    assert "deny_roles" not in health or "anon" not in health.get("deny_roles", [])
    assert "anon" in health.get("allow_roles", [])


def test_plan_from_openapi_uses_global_security(tmp_path: Path) -> None:
    doc = _minimal_openapi()
    doc["security"] = [{"bearerAuth": []}]
    # remove operation-level security; global should apply
    del doc["paths"]["/users/{id}"]["get"]["security"]
    spec = plan_from_openapi(_write_openapi(tmp_path, doc))
    cases = {c["id"]: c for c in spec["cases"]}
    assert cases["get-user-by-id"]["deny_roles"] == ["anon"]


def test_plan_from_openapi_empty_security_means_public(tmp_path: Path) -> None:
    doc = _minimal_openapi()
    doc["paths"]["/users/{id}"]["get"]["security"] = []
    spec = plan_from_openapi(_write_openapi(tmp_path, doc))
    cases = {c["id"]: c for c in spec["cases"]}
    assert "anon" not in cases["get-user-by-id"].get("deny_roles", [])


def test_plan_from_openapi_output_is_loadable_after_filling_placeholders(tmp_path: Path) -> None:
    # The planner returns a skeleton; it should already be structurally valid for load_spec
    # (roles/cases present, methods/paths normalized). This ensures CLI plan->run pipeline works.
    spec_dict = plan_from_openapi(_write_openapi(tmp_path, _minimal_openapi()))
    p = tmp_path / "spec.json"
    p.write_text(json.dumps(spec_dict), encoding="utf-8")
    spec = load_spec(p)
    assert spec.name == "sample-api"
    assert len(spec.cases) == 3
    assert all(c.path.startswith("/") for c in spec.cases)
    assert all(c.method == c.method.upper() for c in spec.cases)


def test_plan_from_openapi_rejects_missing_paths(tmp_path: Path) -> None:
    with pytest.raises(SpecLoadError, match="no paths"):
        plan_from_openapi(_write_openapi(tmp_path, {"openapi": "3.0.0", "info": {"title": "x"}}))


def test_plan_from_openapi_rejects_missing_file(tmp_path: Path) -> None:
    with pytest.raises(SpecLoadError, match="not found"):
        plan_from_openapi(tmp_path / "nope.json")

def test_plan_from_openapi_guesses_admin_owner_for_admin_path(tmp_path: Path) -> None:
    doc = _minimal_openapi()
    doc["paths"]["/admin/users"] = {
        "get": {
            "operationId": "listAdminUsers",
            "security": [{"bearerAuth": []}],
            "responses": {"200": {"description": "ok"}},
        }
    }
    spec = plan_from_openapi(_write_openapi(tmp_path, doc))
    cases = {c["id"]: c for c in spec["cases"]}
    admin_case = cases["list-admin-users"]
    assert admin_case["owner_role"] == "admin"
    assert admin_case["allow_roles"] == ["admin"]
    assert admin_case["deny_roles"] == ["anon"]


def test_build_plan_accepts_openapi_dict(tmp_path: Path) -> None:
    spec = build_plan(_minimal_openapi())
    assert spec["name"] == "sample-api"
    assert any(c["id"] == "get-user-by-id" for c in spec["cases"])


def _write_har(tmp_path: Path, data: dict) -> Path:
    p = tmp_path / "sample.har"
    p.write_text(json.dumps(data), encoding="utf-8")
    return p


def _minimal_har() -> dict:
    return {
        "log": {
            "version": "1.2",
            "creator": {"name": "t", "version": "1"},
            "entries": [
                {
                    "request": {
                        "method": "GET",
                        "url": "https://api.example.test/users/42?verbose=true",
                        "headers": [
                            {"name": "Authorization", "value": "Bearer REAL_SECRET"},
                            {"name": "Accept", "value": "application/json"},
                        ],
                        "queryString": [{"name": "verbose", "value": "true"}],
                    },
                    "response": {"status": 200},
                },
                {
                    "request": {
                        "method": "POST",
                        "url": "https://api.example.test/users",
                        "headers": [
                            {"name": "Authorization", "value": "Bearer REAL_SECRET"},
                            {"name": "Content-Type", "value": "application/json"},
                        ],
                        "queryString": [],
                        "postData": {
                            "mimeType": "application/json",
                            "text": "{\"name\":\"Alice\"}",
                        },
                    },
                    "response": {"status": 201},
                },
                {
                    # duplicate of first - should be deduped
                    "request": {
                        "method": "GET",
                        "url": "https://api.example.test/users/42?verbose=true",
                        "headers": [{"name": "Authorization", "value": "Bearer REAL_SECRET"}],
                        "queryString": [{"name": "verbose", "value": "true"}],
                    },
                    "response": {"status": 200},
                },
                {
                    # different host - should be excluded
                    "request": {
                        "method": "GET",
                        "url": "https://evil.example.test/steal",
                        "headers": [],
                        "queryString": [],
                    },
                    "response": {"status": 200},
                },
            ],
        }
    }


def test_plan_from_har_builds_skeleton(tmp_path: Path) -> None:
    spec = plan_from_har(_write_har(tmp_path, _minimal_har()))

    assert spec["name"] == "har-plan"
    assert spec["base_url"] == "https://api.example.test"
    assert "admin" in spec["roles"]
    assert "user" in spec["roles"]
    assert "anon" in spec["roles"]

    # redaction: no real secret should leak
    spec_text = json.dumps(spec)
    assert "REAL_SECRET" not in spec_text

    cases = spec["cases"]
    # deduped: 2 unique same-host entries
    assert len(cases) == 2

    get_case = next(c for c in cases if c["method"] == "GET")
    assert get_case["path"] == "/users/42"
    assert get_case["params"] == {"verbose": "true"}
    assert get_case["expect"]["status"] == 200
    assert get_case["deny_roles"] == ["anon"]
    assert "admin" in get_case["allow_roles"]

    post_case = next(c for c in cases if c["method"] == "POST")
    assert post_case["path"] == "/users"
    assert post_case["body"] == {"name": "Alice"}
    assert post_case["expect"]["status"] == 201


def test_plan_from_har_redacts_auth_headers_in_roles(tmp_path: Path) -> None:
    spec = plan_from_har(_write_har(tmp_path, _minimal_har()))
    # captured role should exist and be redacted
    assert "captured" in spec["roles"]
    captured_headers = spec["roles"]["captured"]["headers"]
    # structure kept (has Authorization key)
    assert any(k.lower() == "authorization" for k in captured_headers)
    # value redacted
    for k, v in captured_headers.items():
        if k.lower() == "authorization":
            assert "REAL_SECRET" not in v
            assert "REDACTED" in v


def test_plan_from_har_same_host_only(tmp_path: Path) -> None:
    spec = plan_from_har(_write_har(tmp_path, _minimal_har()))
    assert all("/steal" not in c["path"] for c in spec["cases"])
    assert all(c["path"].startswith("/") for c in spec["cases"])


def test_plan_from_har_output_is_loadable(tmp_path: Path) -> None:
    spec_dict = plan_from_har(_write_har(tmp_path, _minimal_har()))
    p = tmp_path / "spec.json"
    p.write_text(json.dumps(spec_dict), encoding="utf-8")
    spec = load_spec(p)
    assert spec.name == "har-plan"
    assert len(spec.cases) == 2


def test_plan_from_har_rejects_empty_entries(tmp_path: Path) -> None:
    har = {"log": {"version": "1.2", "entries": []}}
    with pytest.raises(SpecLoadError, match="empty"):
        plan_from_har(_write_har(tmp_path, har))


def test_plan_from_har_rejects_missing_file(tmp_path: Path) -> None:
    with pytest.raises(SpecLoadError, match="not found"):
        plan_from_har(tmp_path / "nope.har")


def test_plan_from_openapi_includes_matrix_field(tmp_path: Path) -> None:
    spec = plan_from_openapi(_write_openapi(tmp_path, _minimal_openapi()))
    cases = {c["id"]: c for c in spec["cases"]}

    get_user = cases["get-user-by-id"]
    assert "matrix" in get_user
    matrix = {m["role"]: m["expected"] for m in get_user["matrix"]}
    assert matrix["admin"] == "allow"
    assert matrix["user"] == "allow"
    assert matrix["anon"] == "deny"

    health = cases["health-check"]
    health_matrix = {m["role"]: m["expected"] for m in health["matrix"]}
    assert health_matrix == {"admin": "allow", "user": "allow", "anon": "allow"}


def test_plan_from_openapi_uses_x_authrage_hints(tmp_path: Path) -> None:
    doc = _minimal_openapi()
    doc["paths"]["/reports/{id}"] = {
        "get": {
            "operationId": "getReport",
            "security": [{"bearerAuth": []}],
            "x-authrage": {
                "owner_role": "analyst",
                "allow_roles": ["admin", "analyst"],
                "deny_roles": ["user", "anon"],
                "notes": "Analyst-owned report",
            },
            "responses": {"200": {"description": "ok"}},
        }
    }
    spec = plan_from_openapi(_write_openapi(tmp_path, doc))
    case = next(c for c in spec["cases"] if c["id"] == "get-report")

    assert case["owner_role"] == "analyst"
    assert case["allow_roles"] == ["admin", "analyst"]
    assert case["deny_roles"] == ["user", "anon"]
    assert case["notes"] == "Analyst-owned report"
    assert case["x-authrage"]["owner_role"] == "analyst"
    matrix = {m["role"]: m["expected"] for m in case["matrix"]}
    assert matrix["analyst"] == "allow"
    assert matrix["user"] == "deny"
    assert matrix["anon"] == "deny"


def test_plan_from_openapi_x_authrage_skip(tmp_path: Path) -> None:
    doc = _minimal_openapi()
    doc["paths"]["/internal/ping"] = {
        "get": {
            "operationId": "internalPing",
            "x-authrage": {"skip": True},
            "responses": {"200": {"description": "ok"}},
        }
    }
    spec = plan_from_openapi(_write_openapi(tmp_path, doc))
    ids = {c["id"] for c in spec["cases"]}
    assert "internal-ping" not in ids
    # existing cases still present
    assert "health-check" in ids


def test_build_role_matrix_from_spec_dict() -> None:
    spec = {
        "roles": {"admin": {}, "user": {}, "anon": {}},
        "cases": [
            {"id": "c1", "method": "GET", "path": "/x", "allow_roles": ["admin", "user"], "deny_roles": ["anon"]},
            {"id": "c2", "method": "POST", "path": "/y", "allow_roles": ["admin"], "deny_roles": ["user", "anon"]},
        ],
    }
    matrix = build_role_matrix(spec)
    assert len(matrix) == 6
    c1 = [m for m in matrix if m["case_id"] == "c1"]
    assert {(m["role"], m["expected"]) for m in c1} == {("admin", "allow"), ("user", "allow"), ("anon", "deny")}
    c2 = [m for m in matrix if m["case_id"] == "c2"]
    assert {(m["role"], m["expected"]) for m in c2} == {("admin", "allow"), ("user", "deny"), ("anon", "deny")}
    assert all(m["method"] == "GET" for m in c1)
    assert all(m["path"] == "/y" for m in c2)


def test_build_role_matrix_from_cases_and_roles_list() -> None:
    cases = [
        {"id": "c1", "method": "GET", "path": "/x", "allow_roles": ["admin"], "deny_roles": ["anon"]},
    ]
    matrix = build_role_matrix(cases, roles=["admin", "user", "anon"])
    assert [(m["role"], m["expected"]) for m in matrix] == [
        ("admin", "allow"),
        ("user", "unknown"),
        ("anon", "deny"),
    ]


def test_build_role_matrix_infers_roles_when_missing() -> None:
    cases = [
        {"id": "c1", "method": "GET", "path": "/x", "allow_roles": ["owner"], "deny_roles": ["other"]},
    ]
    matrix = build_role_matrix(cases)
    assert {(m["role"], m["expected"]) for m in matrix} == {("owner", "allow"), ("other", "deny")}


def test_generate_matrix_spec_from_openapi_path(tmp_path: Path) -> None:
    openapi_path = _write_openapi(tmp_path, _minimal_openapi())
    out = tmp_path / "matrix-spec.json"
    spec = generate_matrix_spec(openapi_path, out_path=out)

    assert out.exists()
    on_disk = json.loads(out.read_text(encoding="utf-8"))
    assert on_disk["name"] == spec["name"]
    assert "role_matrix" in spec
    assert len(spec["role_matrix"]) > 0
    # every case should have a matrix
    assert all("matrix" in c for c in spec["cases"])
    # role_matrix entries have expected keys
    entry = spec["role_matrix"][0]
    assert {"case_id", "role", "expected", "method", "path"}.issubset(entry.keys())


def test_generate_matrix_spec_accepts_spec_dict_and_fills_matrix() -> None:
    spec_dict = {
        "name": "s",
        "base_url": "https://api.example.test",
        "roles": {"admin": {"headers": {}}, "anon": {"headers": {}}},
        "cases": [
            {"id": "c1", "method": "GET", "path": "/health", "allow_roles": ["admin", "anon"]},
        ],
    }
    result = generate_matrix_spec(spec_dict)
    assert result["cases"][0]["matrix"] == [
        {"role": "admin", "expected": "allow"},
        {"role": "anon", "expected": "allow"},
    ]
    assert len(result["role_matrix"]) == 2
    # original dict not mutated
    assert "matrix" not in spec_dict["cases"][0]
