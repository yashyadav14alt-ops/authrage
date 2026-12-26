from __future__ import annotations

import json
from pathlib import Path

import pytest

from authrage.planner import plan_from_openapi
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
