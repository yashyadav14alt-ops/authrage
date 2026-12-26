from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any
from urllib.parse import parse_qsl, urlsplit

from .loader import SpecLoadError, load_har


_HTTP_METHODS = {"get", "post", "put", "patch", "delete", "head", "options"}
_AUTH_HEADER_NAMES = {
    "authorization",
    "proxy-authorization",
    "cookie",
    "set-cookie",
    "x-api-key",
    "x-auth-token",
    "x-csrf-token",
    "x-xsrf-token",
    "api-key",
    "apikey",
    "x-session-token",
    "x-access-token",
}
_REDACTED = "<REDACTED>"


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
    if not path:
        return "/"
    if not path.startswith("/"):
        path = "/" + path
    return path


def _guess_owner_role(path: str, operation: dict[str, Any] | None = None) -> str:
    # Explicit extension wins.
    if isinstance(operation, dict):
        ext = operation.get("x-owner-role") or operation.get("x-authrage-owner-role")
        if isinstance(ext, str) and ext.strip():
            return ext.strip()
        hint = _get_x_authrage(operation)
        owner = hint.get("owner_role")
        if isinstance(owner, str) and owner.strip():
            return owner.strip()
    p = path.lower()
    # Common admin/privileged path markers.
    admin_markers = ("/admin", "/internal", "/management", "/staff", "/backoffice")
    if any(marker in p for marker in admin_markers):
        return "admin"
    return "user"


def _dedupe_roles(roles: list[str]) -> list[str]:
    out: list[str] = []
    for r in roles:
        if r not in out:
            out.append(r)
    return out


def _normalize_role_list(value: Any) -> list[str]:
    if not isinstance(value, list):
        return []
    out: list[str] = []
    for item in value:
        if isinstance(item, str) and item.strip():
            name = item.strip()
            if name not in out:
                out.append(name)
    return out


def _get_x_authrage(operation: dict[str, Any]) -> dict[str, Any]:
    hint = operation.get("x-authrage")
    if isinstance(hint, dict):
        return hint
    return {}


def _case_matrix(case: dict[str, Any], roles: list[str] | None = None) -> list[dict[str, str]]:
    allow = {r for r in (case.get("allow_roles") or []) if isinstance(r, str)}
    deny = {r for r in (case.get("deny_roles") or []) if isinstance(r, str)}
    role_names = roles if roles is not None else list(dict.fromkeys([*list(case.get("allow_roles") or []), *list(case.get("deny_roles") or [])]))
    out: list[dict[str, str]] = []
    for role in role_names:
        if not isinstance(role, str) or not role:
            continue
        if role in deny:
            expected = "deny"
        elif role in allow:
            expected = "allow"
        else:
            expected = "unknown"
        out.append({"role": role, "expected": expected})
    return out


def build_role_matrix(spec_or_cases: Any, roles: Any = None) -> list[dict[str, Any]]:
    """Expand cases into per-role test expectations (allow/deny/unknown).

    Accepts a spec dict (with "cases") or a list of case dicts. ``roles`` may be
    a list of role names, a roles dict (spec["roles"]), or None to infer.
    """
    if isinstance(spec_or_cases, dict):
        cases = spec_or_cases.get("cases", [])
        if roles is None:
            roles = spec_or_cases.get("roles")
    elif isinstance(spec_or_cases, list):
        cases = spec_or_cases
    else:
        raise TypeError("spec_or_cases must be a spec dict or a list of cases")

    if not isinstance(cases, list):
        raise TypeError("spec cases must be a list")

    role_names: list[str] = []
    if isinstance(roles, dict):
        role_names = [str(k) for k in roles.keys()]
    elif isinstance(roles, list):
        role_names = [str(r) for r in roles if isinstance(r, str) and r]
    elif roles is None:
        seen: set[str] = set()
        for case in cases:
            if not isinstance(case, dict):
                continue
            for key in ("allow_roles", "deny_roles"):
                for r in case.get(key, []) or []:
                    if isinstance(r, str) and r not in seen:
                        seen.add(r)
                        role_names.append(r)
    else:
        raise TypeError("roles must be a list, dict, or None")

    matrix: list[dict[str, Any]] = []
    for case in cases:
        if not isinstance(case, dict):
            continue
        case_id = case.get("id", "")
        method = str(case.get("method", "GET")).upper()
        path = case.get("path", "")
        allow = {r for r in (case.get("allow_roles") or []) if isinstance(r, str)}
        deny = {r for r in (case.get("deny_roles") or []) if isinstance(r, str)}
        test_roles = role_names
        if not test_roles:
            test_roles = list(dict.fromkeys([*list(case.get("allow_roles") or []), *list(case.get("deny_roles") or [])]))
        for role in test_roles:
            if role in deny:
                expected = "deny"
            elif role in allow:
                expected = "allow"
            else:
                expected = "unknown"
            matrix.append(
                {
                    "case_id": case_id,
                    "role": role,
                    "expected": expected,
                    "method": method,
                    "path": path,
                }
            )
    return matrix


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
            hint = _get_x_authrage(op)
            if hint.get("skip") is True:
                continue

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

            secured = _has_security(op, doc)
            explicit_allow = _normalize_role_list(hint.get("allow_roles"))
            explicit_deny = _normalize_role_list(hint.get("deny_roles"))
            explicit_owner = hint.get("owner_role")

            if secured or explicit_allow or explicit_deny or (isinstance(explicit_owner, str) and explicit_owner.strip()):
                owner_role = _guess_owner_role(path, op)
                case["owner_role"] = owner_role
                if explicit_allow:
                    case["allow_roles"] = explicit_allow
                else:
                    case["allow_roles"] = _dedupe_roles(["admin", owner_role])
                if explicit_deny:
                    case["deny_roles"] = explicit_deny
                else:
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

            hint_notes = hint.get("notes")
            if isinstance(hint_notes, str) and hint_notes.strip():
                case["notes"] = hint_notes.strip()

            # matrix field listing roles to test
            matrix_roles = _dedupe_roles(["admin", "user", "anon", *case.get("allow_roles", []), *case.get("deny_roles", [])])
            case["matrix"] = _case_matrix(case, matrix_roles)

            # surface x-authrage hints when present (without overriding normalized fields)
            if hint:
                case["x-authrage"] = hint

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

def _is_auth_header(name: str) -> bool:
    lower = name.strip().lower()
    if lower in _AUTH_HEADER_NAMES:
        return True
    # heuristic: obvious auth-related names
    tokens = re.split(r"[^a-z0-9]+", lower)
    return any(t in {"auth", "authorization", "cookie", "token", "secret", "session", "apikey", "key"} for t in tokens)


def _redact_headers(headers: dict[str, Any]) -> dict[str, str]:
    out: dict[str, str] = {}
    for k, v in headers.items():
        if not isinstance(k, str) or not k:
            continue
        if not isinstance(v, str):
            v = "" if v is None else str(v)
        out[k] = _REDACTED if _is_auth_header(k) else v
    return out


def _headers_from_har_list(values: Any) -> dict[str, str]:
    # HAR headers are list of {"name":..., "value":...}
    out: dict[str, str] = {}
    if not isinstance(values, list):
        return out
    for item in values:
        if not isinstance(item, dict):
            continue
        name = item.get("name")
        value = item.get("value")
        if not isinstance(name, str) or not name.strip():
            continue
        if not isinstance(value, str):
            value = "" if value is None else str(value)
        # preserve first-seen casing/name; last value wins for simplicity
        out[name] = value
    return out


def _query_from_har(request: dict[str, Any], url: str) -> dict[str, Any]:
    qlist = request.get("queryString")
    if isinstance(qlist, list) and qlist:
        out: dict[str, Any] = {}
        for item in qlist:
            if not isinstance(item, dict):
                continue
            name = item.get("name")
            if not isinstance(name, str) or not name:
                continue
            value = item.get("value")
            if not isinstance(value, str):
                value = "" if value is None else str(value)
            # repeated params become list
            if name in out:
                existing = out[name]
                if isinstance(existing, list):
                    existing.append(value)
                else:
                    out[name] = [existing, value]
            else:
                out[name] = value
        return out
    # fallback: parse from URL
    try:
        pairs = parse_qsl(urlsplit(url).query, keep_blank_values=True)
    except Exception:
        return {}
    out2: dict[str, Any] = {}
    for k, v in pairs:
        if k in out2:
            existing = out2[k]
            if isinstance(existing, list):
                existing.append(v)
            else:
                out2[k] = [existing, v]
        else:
            out2[k] = v
    return out2


def _body_from_har(request: dict[str, Any]) -> Any:
    post = request.get("postData")
    if not isinstance(post, dict):
        return None
    text = post.get("text")
    if not isinstance(text, str) or text == "":
        # some HARs use params
        params = post.get("params")
        if isinstance(params, list) and params:
            out: dict[str, Any] = {}
            for item in params:
                if not isinstance(item, dict):
                    continue
                name = item.get("name")
                if not isinstance(name, str) or not name:
                    continue
                value = item.get("value")
                if not isinstance(value, str):
                    value = "" if value is None else str(value)
                out[name] = value
            return out or None
        return None
    mime = post.get("mimeType")
    mime_l = mime.lower() if isinstance(mime, str) else ""
    if "json" in mime_l or text.lstrip().startswith(("{", "[")):
        try:
            return json.loads(text)
        except Exception:
            return text
    return text


def _status_from_har(response: Any) -> int | None:
    if not isinstance(response, dict):
        return None
    status = response.get("status")
    if isinstance(status, int) and not isinstance(status, bool) and status > 0:
        return status
    return None


def _origin(url: str) -> tuple[str, str, int | None] | None:
    try:
        parts = urlsplit(url)
    except Exception:
        return None
    if not parts.scheme or not parts.hostname:
        return None
    return (parts.scheme.lower(), parts.hostname.lower(), parts.port)


def _base_url_from_origin(origin: tuple[str, str, int | None]) -> str:
    scheme, host, port = origin
    netloc = host
    if port is not None:
        # omit default ports
        if not ((scheme == "http" and port == 80) or (scheme == "https" and port == 443)):
            netloc = f"{host}:{port}"
    return f"{scheme}://{netloc}"


def _fingerprint(value: Any) -> str:
    try:
        return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    except Exception:
        return str(value)


def plan_from_har(har_path: str | Path | dict[str, Any]) -> dict[str, Any]:
    """Return a spec dict skeleton from a HAR file or dict (no network)."""
    doc = load_har(har_path) if not isinstance(har_path, dict) else har_path
    log = doc.get("log", {})
    entries = log.get("entries", []) if isinstance(log, dict) else []
    if not isinstance(entries, list) or not entries:
        raise SpecLoadError("HAR log.entries is empty")

    # First pass: determine base origin from first entry with absolute URL.
    base_origin: tuple[str, str, int | None] | None = None
    base_url = "https://api.example.test"
    for entry in entries:
        if not isinstance(entry, dict):
            continue
        req = entry.get("request")
        if not isinstance(req, dict):
            continue
        url = req.get("url")
        if not isinstance(url, str) or not url.strip():
            continue
        origin = _origin(url)
        if origin is not None:
            base_origin = origin
            base_url = _base_url_from_origin(origin)
            break

    cases: list[dict[str, Any]] = []
    seen_case_keys: set[tuple[str, str, str, str]] = set()
    seen_ids: set[str] = set()
    saw_auth_header = False

    for entry in entries:
        if not isinstance(entry, dict):
            continue
        req = entry.get("request")
        resp = entry.get("response")
        if not isinstance(req, dict):
            continue
        method = req.get("method")
        url = req.get("url")
        if not isinstance(method, str) or not method.strip():
            continue
        if not isinstance(url, str) or not url.strip():
            continue
        method_u = method.upper().strip()
        if method_u not in {m.upper() for m in _HTTP_METHODS}:
            # skip non-HTTP methods / CONNECT etc.
            continue

        origin = _origin(url)
        if origin is not None:
            if base_origin is not None and origin != base_origin:
                continue  # different host
        # relative URL: allowed

        try:
            parts = urlsplit(url)
        except Exception:
            continue
        path = _normalize_path(parts.path or "/")
        query = _query_from_har(req, url)
        body = _body_from_har(req)
        status = _status_from_har(resp)

        req_headers = _headers_from_har_list(req.get("headers"))
        if any(_is_auth_header(k) for k in req_headers.keys()):
            saw_auth_header = True

        # dedupe
        key = (method_u, path, _fingerprint(query), _fingerprint(body))
        if key in seen_case_keys:
            continue
        seen_case_keys.add(key)

        base_id = _slug(f"{method_u}-{path}")
        case_id = base_id
        n = 2
        while case_id in seen_ids:
            case_id = f"{base_id}-{n}"
            n += 1
        seen_ids.add(case_id)

        case: dict[str, Any] = {
            "id": case_id,
            "method": method_u,
            "path": path,
        }
        if query:
            case["params"] = query
        if body is not None:
            case["body"] = body

        secured = any(_is_auth_header(k) for k in req_headers.keys())
        owner_role = _guess_owner_role(path)
        if secured:
            case["owner_role"] = owner_role
            case["allow_roles"] = _dedupe_roles(["admin", owner_role])
            case["deny_roles"] = ["anon"]
        else:
            case["allow_roles"] = ["admin", "user", "anon"]

        if status is not None:
            case["expect"] = {"status": status}

        cases.append(case)

    if not cases:
        raise SpecLoadError("HAR contains no importable same-host HTTP entries")

    # Roles: always include defaults. Use redacted placeholders for auth-bearing roles.
    roles: dict[str, Any] = {
        "admin": {"headers": {"Authorization": f"Bearer {_REDACTED}"}},
        "user": {"headers": {"Authorization": f"Bearer {_REDACTED}"}},
        "anon": {"headers": {}},
    }
    # If we saw auth headers, also emit a captured role showing structure but redacted values.
    if saw_auth_header:
        # Collect a representative set of auth headers from the first secured request.
        captured: dict[str, str] = {}
        for entry in entries:
            if not isinstance(entry, dict):
                continue
            req = entry.get("request")
            if not isinstance(req, dict):
                continue
            hdrs = _headers_from_har_list(req.get("headers"))
            auth_hdrs = {k: v for k, v in hdrs.items() if _is_auth_header(k)}
            if auth_hdrs:
                captured = _redact_headers(auth_hdrs)
                break
        if captured:
            roles["captured"] = {"headers": captured}

    spec: dict[str, Any] = {
        "name": "har-plan",
        "base_url": base_url,
        "roles": roles,
        "cases": cases,
    }
    return spec


def build_plan(source: Any) -> dict[str, Any]:
    """Build a test-plan skeleton from an OpenAPI/HAR dict or file path."""
    if isinstance(source, (str, Path)):
        # try to detect HAR vs OpenAPI by content
        p = Path(source)
        try:
            data = json.loads(p.read_text(encoding="utf-8"))
        except Exception:
            # fall back to openapi planner which has its own errors
            return plan_from_openapi(source)
        if isinstance(data, dict) and isinstance(data.get("log"), dict):
            return plan_from_har(source)
        return plan_from_openapi(source)
    if isinstance(source, dict):
        # Heuristic: HAR has log.entries
        if isinstance(source.get("log"), dict):
            import os
            import tempfile

            fd, tmp = tempfile.mkstemp(suffix=".har.json", prefix="authrage-har-")
            os.close(fd)
            try:
                Path(tmp).write_text(json.dumps(source), encoding="utf-8")
                return plan_from_har(tmp)
            finally:
                try:
                    os.remove(tmp)
                except Exception:
                    pass
        import os
        import tempfile

        fd, tmp = tempfile.mkstemp(suffix=".json", prefix="authrage-openapi-")
        os.close(fd)
        try:
            Path(tmp).write_text(json.dumps(source), encoding="utf-8")
            return plan_from_openapi(tmp)
        finally:
            try:
                os.remove(tmp)
            except Exception:
                pass
    raise TypeError("source must be a dict or path")


def generate_matrix_spec(openapi_or_spec_path: str | Path | dict[str, Any], out_path: str | Path | None = None) -> dict[str, Any]:
    """Build/load a spec and ensure each case has a role matrix.

    Accepts an OpenAPI/spec dict, or a path to an OpenAPI/HAR/spec JSON file.
    When out_path is provided, writes the resulting spec JSON.
    """
    source = openapi_or_spec_path
    spec: dict[str, Any]
    if isinstance(source, dict):
        if "cases" in source and "roles" in source and "paths" not in source and "log" not in source:
            spec = json.loads(json.dumps(source))
        else:
            spec = build_plan(source)
    else:
        p = Path(source)
        data = _load_json(p)
        if "cases" in data and "roles" in data and "paths" not in data and "log" not in data:
            spec = data
        elif isinstance(data.get("log"), dict):
            spec = plan_from_har(p)
        else:
            spec = plan_from_openapi(p)

    roles = spec.get("roles", {})
    role_names = list(roles.keys()) if isinstance(roles, dict) else []
    cases = spec.get("cases", [])
    if isinstance(cases, list):
        for case in cases:
            if not isinstance(case, dict):
                continue
            if "matrix" not in case:
                case["matrix"] = _case_matrix(case, role_names)

    # Top-level summary matrix
    spec["role_matrix"] = build_role_matrix(spec, role_names)

    if out_path is not None:
        out = Path(out_path)
        out.write_text(json.dumps(spec, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return spec

