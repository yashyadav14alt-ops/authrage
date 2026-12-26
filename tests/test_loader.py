from __future__ import annotations

import json
from pathlib import Path

import pytest

from authrage.loader import SpecLoadError, load_spec


def _write_spec(tmp_path: Path, data: dict) -> Path:
    p = tmp_path / "spec.json"
    p.write_text(json.dumps(data), encoding="utf-8")
    return p


def _base_spec() -> dict:
    return {
        "name": "my-api",
        "base_url": "https://api.example.test/",
        "roles": {
            "admin": {"headers": {"Authorization": "Bearer ADMIN"}},
            "user": {"headers": {"Authorization": "Bearer USER"}},
            "anon": {"headers": {}},
        },
        "cases": [
            {
                "id": "get-user-1",
                "method": "get",
                "path": "users/1",
                "owner_role": "user",
                "allow_roles": ["admin", "user"],
                "deny_roles": ["anon"],
                "expect": {"status": 200},
            }
        ],
    }


def test_load_spec_normalizes_and_parses(tmp_path: Path) -> None:
    p = _write_spec(tmp_path, _base_spec())
    spec = load_spec(p)

    assert spec.name == "my-api"
    assert spec.base_url == "https://api.example.test"
    assert spec.source_file == str(p)
    assert set(spec.roles.keys()) == {"admin", "user", "anon"}
    assert spec.roles["admin"].headers["Authorization"] == "Bearer ADMIN"

    assert len(spec.cases) == 1
    case = spec.cases[0]
    assert case.id == "get-user-1"
    assert case.method == "GET"
    assert case.path == "/users/1"
    assert case.owner_role == "user"
    assert case.allow_roles == ["admin", "user"]
    assert case.deny_roles == ["anon"]
    assert case.expect_status == 200


def test_load_spec_accepts_expect_status_field(tmp_path: Path) -> None:
    data = _base_spec()
    data["cases"][0].pop("expect")
    data["cases"][0]["expect_status"] = 201
    spec = load_spec(_write_spec(tmp_path, data))
    assert spec.cases[0].expect_status == 201


def test_load_spec_rejects_unknown_role_reference(tmp_path: Path) -> None:
    data = _base_spec()
    data["cases"][0]["deny_roles"] = ["ghost"]
    with pytest.raises(SpecLoadError, match="unknown role"):
        load_spec(_write_spec(tmp_path, data))


def test_load_spec_rejects_duplicate_case_id(tmp_path: Path) -> None:
    data = _base_spec()
    data["cases"].append({**data["cases"][0]})
    with pytest.raises(SpecLoadError, match="duplicate case id"):
        load_spec(_write_spec(tmp_path, data))


def test_load_spec_rejects_bad_method(tmp_path: Path) -> None:
    data = _base_spec()
    data["cases"][0]["method"] = "FETCH"
    with pytest.raises(SpecLoadError, match="method"):
        load_spec(_write_spec(tmp_path, data))


def test_load_spec_rejects_missing_cases(tmp_path: Path) -> None:
    data = _base_spec()
    data["cases"] = []
    with pytest.raises(SpecLoadError, match="cases"):
        load_spec(_write_spec(tmp_path, data))


def test_load_spec_rejects_invalid_json(tmp_path: Path) -> None:
    p = tmp_path / "spec.json"
    p.write_text("{nope", encoding="utf-8")
    with pytest.raises(SpecLoadError, match="invalid JSON"):
        load_spec(p)


def test_load_spec_missing_file(tmp_path: Path) -> None:
    with pytest.raises(SpecLoadError, match="not found"):
        load_spec(tmp_path / "missing.json")
