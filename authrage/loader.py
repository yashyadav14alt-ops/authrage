from __future__ import annotations

import json
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from .models import Case, Role, Spec


class SpecLoadError(ValueError):
    """Raised when a spec file is invalid."""


def _expect_dict(value: Any, ctx: str) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise SpecLoadError(f"{ctx} must be an object")
    return value


def _expect_list(value: Any, ctx: str) -> list[Any]:
    if not isinstance(value, list):
        raise SpecLoadError(f"{ctx} must be a list")
    return value


def _expect_str(value: Any, ctx: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise SpecLoadError(f"{ctx} must be a non-empty string")
    return value


def _normalize_headers(value: Any, ctx: str) -> dict[str, str]:
    if value is None:
        return {}
    obj = _expect_dict(value, ctx)
    out: dict[str, str] = {}
    for k, v in obj.items():
        if not isinstance(k, str) or not k:
            raise SpecLoadError(f"{ctx} keys must be non-empty strings")
        if not isinstance(v, str):
            raise SpecLoadError(f"{ctx}.{k} must be a string")
        out[k] = v
    return out


def _normalize_roles(value: Any) -> dict[str, Role]:
    obj = _expect_dict(value, "roles")
    if not obj:
        raise SpecLoadError("roles must not be empty")
    roles: dict[str, Role] = {}
    for name, raw in obj.items():
        if not isinstance(name, str) or not name.strip():
            raise SpecLoadError("role names must be non-empty strings")
        r = _expect_dict(raw, f"roles.{name}")
        headers = _normalize_headers(r.get("headers", {}), f"roles.{name}.headers")
        roles[name] = Role(name=name, headers=headers)
    return roles


def _normalize_roles_ref(value: Any, ctx: str, known: set[str]) -> list[str]:
    if value is None:
        return []
    items = _expect_list(value, ctx)
    out: list[str] = []
    for i, item in enumerate(items):
        name = _expect_str(item, f"{ctx}[{i}]")
        if name not in known:
            raise SpecLoadError(f"{ctx}[{i}] references unknown role {name!r}")
        out.append(name)
    return out


def _normalize_method(value: Any, ctx: str) -> str:
    method = _expect_str(value, ctx).upper()
    allowed = {"GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"}
    if method not in allowed:
        raise SpecLoadError(f"{ctx} must be one of {sorted(allowed)}")
    return method


def _normalize_path(value: Any, ctx: str) -> str:
    path = _expect_str(value, ctx)
    if not path.startswith("/"):
        path = "/" + path
    return path


def _normalize_expect_status(case: dict[str, Any], ctx: str) -> int | None:
    if "expect_status" in case and case["expect_status"] is not None:
        v = case["expect_status"]
        if not isinstance(v, int) or isinstance(v, bool):
            raise SpecLoadError(f"{ctx}.expect_status must be an integer")
        return v
    expect = case.get("expect")
    if expect is None:
        return None
    exp = _expect_dict(expect, f"{ctx}.expect")
    status = exp.get("status")
    if status is None:
        return None
    if not isinstance(status, int) or isinstance(status, bool):
        raise SpecLoadError(f"{ctx}.expect.status must be an integer")
    return status


def _normalize_case(raw: Any, index: int, known_roles: set[str]) -> Case:
    ctx = f"cases[{index}]"
    obj = _expect_dict(raw, ctx)
    case_id = _expect_str(obj.get("id"), f"{ctx}.id")
    method = _normalize_method(obj.get("method"), f"{ctx}.method")
    path = _normalize_path(obj.get("path"), f"{ctx}.path")

    owner_role = obj.get("owner_role")
    if owner_role is not None:
        owner_role = _expect_str(owner_role, f"{ctx}.owner_role")
        if owner_role not in known_roles:
            raise SpecLoadError(f"{ctx}.owner_role references unknown role {owner_role!r}")

    allow_roles = _normalize_roles_ref(obj.get("allow_roles"), f"{ctx}.allow_roles", known_roles)
    deny_roles = _normalize_roles_ref(obj.get("deny_roles"), f"{ctx}.deny_roles", known_roles)

    body = obj.get("body")
    params = obj.get("params")
    if params is not None:
        params = _expect_dict(params, f"{ctx}.params")

    expect_status = _normalize_expect_status(obj, ctx)

    return Case(
        id=case_id,
        method=method,
        path=path,
        owner_role=owner_role,
        allow_roles=allow_roles,
        deny_roles=deny_roles,
        body=body,
        params=params,
        expect_status=expect_status,
    )


def load_spec(path: str | Path) -> Spec:
    p = Path(path)
    try:
        text = p.read_text(encoding="utf-8")
    except FileNotFoundError as e:
        raise SpecLoadError(f"spec file not found: {p}") from e
    except OSError as e:
        raise SpecLoadError(f"cannot read spec file {p}: {e}") from e

    try:
        data = json.loads(text)
    except json.JSONDecodeError as e:
        raise SpecLoadError(f"invalid JSON in {p}: {e}") from e

    obj = _expect_dict(data, "spec")
    name = _expect_str(obj.get("name"), "name")
    base_url = _expect_str(obj.get("base_url"), "base_url").rstrip("/")
    roles = _normalize_roles(obj.get("roles"))
    known_roles = set(roles.keys())

    cases_raw = _expect_list(obj.get("cases"), "cases")
    if not cases_raw:
        raise SpecLoadError("cases must not be empty")
    seen_ids: set[str] = set()
    cases: list[Case] = []
    for i, raw in enumerate(cases_raw):
        case = _normalize_case(raw, i, known_roles)
        if case.id in seen_ids:
            raise SpecLoadError(f"duplicate case id: {case.id!r}")
        seen_ids.add(case.id)
        cases.append(case)

    return Spec(name=name, base_url=base_url, roles=roles, cases=cases, source_file=str(p))


def load_openapi(path: str | Path) -> dict[str, Any]:
    """Load an OpenAPI JSON file and return parsed object."""
    source = Path(path)
    try:
        raw = source.read_text(encoding='utf-8-sig')
    except FileNotFoundError as e:
        raise SpecLoadError(f'OpenAPI file not found: {source}') from e
    try:
        data = json.loads(raw)
    except Exception as e:
        raise SpecLoadError(f'invalid JSON in {source}: {e}') from e
    if not isinstance(data, dict):
        raise SpecLoadError('OpenAPI document must be a JSON object')
    return data


def load_har(path: str | Path) -> dict[str, Any]:
    """Load a HAR JSON file and return the parsed object."""
    source = Path(path)
    try:
        raw = source.read_text(encoding="utf-8-sig")
    except FileNotFoundError as e:
        raise SpecLoadError(f"HAR file not found: {source}") from e
    except OSError as e:
        raise SpecLoadError(f"cannot read HAR file {source}: {e}") from e
    try:
        data = json.loads(raw)
    except json.JSONDecodeError as e:
        raise SpecLoadError(f"invalid JSON in {source}: {e}") from e
    if not isinstance(data, dict):
        raise SpecLoadError("HAR document must be a JSON object")
    log = data.get("log")
    if not isinstance(log, dict):
        raise SpecLoadError("HAR document must contain a log object")
    entries = log.get("entries")
    if not isinstance(entries, list):
        raise SpecLoadError("HAR log.entries must be a list")
    return data
