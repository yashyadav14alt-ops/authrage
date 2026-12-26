from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

from .loader import SpecLoadError


_HTTP_METHODS = {"get", "post", "put", "patch", "delete", "head", "options"}


def _slug(text: str) -> str:
    s = text.strip()
    # split camelCase / PascalCase boundaries
    s = re.sub(r"([a-z0-9])([A-Z])", r"\1-\2", s)
    s = re.sub(r"([A-Z]+)([A-Z][a-z])", r"\1-\2", s)
    s = s.lower()
    s = re.sub(r"[^a-z0-9]+", "-", s)
    s = s.strip("-")
    return s or "case"


def _load_json(path: str | Path) -> dict[str, Any]:
    p = Path(path)
    try:
        data = json.loads(p.read_text(encoding="utf-8"))
    except FileNotFoundError as e:
        raise SpecLoadError(f"OpenAPI file not found: {p}") from e
    except OSError as e:
        raise SpecLoadError(f"cannot read OpenAPI file {p}: {e}") from e
    except json.JSONDecodeError as e:
        raise SpecLoadError(f"invalid JSON in {p}: {e}") from e
    if not isinstance(data, dict):
        raise SpecLoadError("OpenAPI document must be a JSON object")
    return data


def _has_security(operation: dict[str, Any], root: dict[str, Any]) -> bool:
    # Operation-level security overrides global. An explicit empty list means no auth.
    if "security" in operation:
        sec = operation.get("security")
        return isinstance(sec, list) and len(sec) > 0
    sec = root.get("security")
    return isinstance(sec, list) and len(sec) > 0


def _normalize_path(path: str) -> str:
    path = path.strip()
    if not path.startswith("/"):
        path = "/" + path
    return path


def plan_from_openapi(openapi_path: str | Path) -> dict[str, Any]:
    """Return a spec dict skeleton from an OpenAPI document (no network)."""
    doc = _load_json(openapi_path)
    paths = doc.get("paths")
    if not isinstance(paths, dict) or not paths:
        raise SpecLoadError("OpenAPI document has no paths")

    title = ""
    info = doc.get("info")
    if isinstance(info, dict):
        t = info.get("title")
        if isinstance(t, str) and t.strip():
            title = t.strip()
    name = _slug(title) if title else "openapi-plan"

    base_url = "https://api.example.test"
    servers = doc.get("servers")
    if isinstance(servers, list) and servers:
        first = servers[0]
        if isinstance(first, dict):
            url = first.get("url")
            if isinstance(url, str) and url.strip():
                base_url = url.strip().rstrip("/")

    cases: list[dict[str, Any]] = []
    seen_ids: set[str] = set()

    for raw_path, path_item in paths.items():
        if not isinstance(raw_path, str) or not isinstance(path_item, dict):
            continue
        path = _normalize_path(raw_path)
        for method, op in path_item.items():
            if method.lower() not in _HTTP_METHODS:
                continue
            if not isinstance(op, dict):
                op = {}
            op_id = op.get("operationId")
            if isinstance(op_id, str) and op_id.strip():
                case_id = _slug(op_id)
            else:
                case_id = _slug(f"{method}-{path}")
            # ensure uniqueness
            base_id = case_id
            n = 2
            while case_id in seen_ids:
                case_id = f"{base_id}-{n}"
                n += 1
            seen_ids.add(case_id)

            case: dict[str, Any] = {
                "id": case_id,
                "method": method.upper(),
                "path": path,
            }

            if _has_security(op, doc):
                case["owner_role"] = "user"
                case["allow_roles"] = ["admin", "user"]
                case["deny_roles"] = ["anon"]
                case["expect"] = {"status": 200}
            else:
                # public endpoint skeleton - still testable
                case["allow_roles"] = ["admin", "user", "anon"]

            # include a hint for path params
            params = []
            for source in (path_item.get("parameters"), op.get("parameters")):
                if isinstance(source, list):
                    for p in source:
                        if isinstance(p, dict) and p.get("in") == "path":
                            nm = p.get("name")
                            if isinstance(nm, str) and nm:
                                params.append(nm)
            if params:
                case["notes"] = f"Path params: {', '.join(params)}. Replace with real IDs."

            cases.append(case)

    if not cases:
        raise SpecLoadError("OpenAPI document contains no HTTP operations")

    spec: dict[str, Any] = {
        "name": name,
        "base_url": base_url,
        "roles": {
            "admin": {"headers": {"Authorization": "Bearer ADMIN_TOKEN"}},
            "user": {"headers": {"Authorization": "Bearer USER_TOKEN"}},
            "anon": {"headers": {}},
        },
        "cases": cases,
    }
    return spec


def build_plan(openapi: Any) -> dict[str, Any]:
    """Build a test-plan skeleton from an OpenAPI dict or path."""
    if isinstance(openapi, (str, Path)):
        return plan_from_openapi(openapi)
    if isinstance(openapi, dict):
        # write temp? no - instead handle dict directly
        # reuse plan_from_openapi logic by simulating: accept dict by saving logic
        # simplest: monkey through a temp file
        import tempfile, os, json as _json
        fd, tmp = tempfile.mkstemp(suffix='.json', prefix='authrage-openapi-')
        os.close(fd)
        try:
            Path(tmp).write_text(_json.dumps(openapi), encoding='utf-8')
            return plan_from_openapi(tmp)
        finally:
            try: os.remove(tmp)
            except Exception: pass
    raise TypeError('openapi must be a dict or path')
