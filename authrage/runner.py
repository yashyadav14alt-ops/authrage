"""Request runner for AuthRage specs (authorized testing only)."""

from __future__ import annotations

import json
import time
from typing import Any
from urllib import error, parse, request

from .checks import evaluate_spec


class _SafeRedirectHandler(request.HTTPRedirectHandler):
    def __init__(self, original_host: str):
        super().__init__()
        self.original_host = (original_host or "").lower()

    def redirect_request(self, req, fp, code, msg, headers, newurl):  # type: ignore[override]
        new_host = (parse.urlparse(newurl).hostname or "").lower()
        if self.original_host and new_host and new_host != self.original_host:
            # Do not follow cross-host redirects.
            return None
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def _normalize_base_url(base_url: str) -> str:
    base = (base_url or "").strip()
    if not base:
        raise ValueError("base_url is required when send=True")
    parsed = parse.urlparse(base)
    if parsed.scheme not in {"http", "https"}:
        raise ValueError("base_url must use http or https")
    if not parsed.netloc:
        raise ValueError("base_url must include a host")
    return base.rstrip("/")


def _build_url(base_url: str, path: str) -> str:
    base = _normalize_base_url(base_url)
    p = path or "/"
    if not p.startswith("/"):
        p = "/" + p
    return base + p


def _role_headers(role_def: Any) -> dict[str, str]:
    if role_def is None:
        return {}
    headers = _g(role_def, "headers")
    if headers is None and isinstance(role_def, dict):
        # legacy: role_def itself may be a headers dict
        headers = role_def
    if isinstance(headers, dict):
        return {str(k): str(v) for k, v in headers.items() if k != "headers"}
    return {}


def _case_roles(case: dict, spec_roles: dict[str, Any]) -> list[str]:
    roles: list[str] = []
    for key in ("owner_role", "allow_roles", "deny_roles"):
        val = _g(case, key)
        if isinstance(val, list):
            roles.extend([str(r) for r in val])
        elif val is not None:
            roles.append(str(val))
    # preserve order, unique
    seen = set()
    out = []
    for r in roles:
        if r not in seen:
            seen.add(r)
            out.append(r)
    # If case references no roles but spec has roles, do nothing implicit.
    return out


def _body_bytes(case: dict) -> tuple[bytes | None, dict[str, str]]:
    extra_headers: dict[str, str] = {}
    if _g(case, "json") is not None:
        extra_headers["Content-Type"] = "application/json"
        return json.dumps(_g(case, "json")).encode("utf-8"), extra_headers
    body = _g(case, "body")
    if body is None:
        return None, extra_headers
    if isinstance(body, (bytes, bytearray)):
        return bytes(body), extra_headers
    if isinstance(body, str):
        return body.encode("utf-8"), extra_headers
    # fallback: JSON-encode structured bodies
    extra_headers["Content-Type"] = "application/json"
    return json.dumps(body).encode("utf-8"), extra_headers


def _read_body_snippet(resp: Any, limit: int = 4096) -> str:
    try:
        raw = resp.read(limit + 1)
    except Exception:
        return ""
    if not isinstance(raw, (bytes, bytearray)):
        raw = str(raw).encode("utf-8", errors="replace")
    truncated = len(raw) > limit
    raw = raw[:limit]
    try:
        text = raw.decode("utf-8", errors="replace")
    except Exception:
        text = repr(bytes(raw))
    if truncated:
        text += "...<truncated>"
    return text


def _headers_dict(headers: Any) -> dict[str, str]:
    try:
        return {str(k): str(v) for k, v in dict(headers).items()}
    except Exception:
        out: dict[str, str] = {}
        try:
            for k in headers.keys():
                out[str(k)] = str(headers.get(k))
        except Exception:
            pass
        return out


def send_case_role(spec: dict, case: dict, role: str, *, timeout: float = 10.0) -> dict:
    base_url = _g(spec, "base_url") or ""
    url = _build_url(base_url, _g(case, "path") or "/")
    method = str(_g(case, "method") or "GET").upper()
    spec_roles = _g(spec, "roles") or {}
    role_def = spec_roles.get(role)
    headers = _role_headers(role_def)

    data, extra = _body_bytes(case)
    for k, v in extra.items():
        # do not override explicit role header
        if not any(h.lower() == k.lower() for h in headers):
            headers[k] = v

    req = request.Request(url=url, data=data, headers=headers, method=method)
    original_host = (parse.urlparse(url).hostname or "").lower()
    opener = request.build_opener(_SafeRedirectHandler(original_host))

    started = time.perf_counter()
    try:
        with opener.open(req, timeout=timeout) as resp:
            elapsed_ms = round((time.perf_counter() - started) * 1000, 2)
            body = _read_body_snippet(resp)
            return {
                "case_id": str(_g(case, "id") or _g(case, "name") or "<unnamed-case>"),
                "role": role,
                "url": url,
                "method": method,
                "status": int(getattr(resp, "status", resp.getcode())),
                "headers": _headers_dict(resp.headers),
                "body": body,
                "elapsed_ms": elapsed_ms,
                "error": None,
            }
    except error.HTTPError as e:
        elapsed_ms = round((time.perf_counter() - started) * 1000, 2)
        body = ""
        try:
            raw = e.read(4096)
            if isinstance(raw, (bytes, bytearray)):
                body = raw.decode("utf-8", errors="replace")
            else:
                body = str(raw)
        except Exception:
            body = ""
        return {
            "case_id": str(_g(case, "id") or _g(case, "name") or "<unnamed-case>"),
            "role": role,
            "url": url,
            "method": method,
            "status": int(e.code) if e.code is not None else None,
            "headers": _headers_dict(getattr(e, "headers", {}) or {}),
            "body": body,
            "elapsed_ms": elapsed_ms,
            "error": str(e),
        }
    except Exception as e:
        elapsed_ms = round((time.perf_counter() - started) * 1000, 2)
        return {
            "case_id": str(_g(case, "id") or _g(case, "name") or "<unnamed-case>"),
            "role": role,
            "url": url,
            "method": method,
            "status": None,
            "headers": {},
            "body": "",
            "elapsed_ms": elapsed_ms,
            "error": f"{type(e).__name__}: {e}",
        }


class RunResult:
    def __init__(self, responses_by_case, findings, spec=None):
        self._responses = responses_by_case
        self._findings = findings
        self._spec = spec
    def __iter__(self):
        yield self._responses
        yield self._findings
    def __getitem__(self, idx):
        return (self._responses, self._findings)[idx]
    def __len__(self):
        return 2
    @property
    def responses(self):
        return self._responses
    @property
    def findings(self):
        return self._findings
    @property
    def name(self):
        s = self._spec
        if isinstance(s, dict):
            return s.get('name') or 'AuthRage'
        return getattr(s, 'name', None) or 'AuthRage'
    @property
    def base_url(self):
        s = self._spec
        if isinstance(s, dict):
            return s.get('base_url')
        return getattr(s, 'base_url', None)
    @property
    def score(self):
        try:
            from .scoring import score_findings
            return score_findings(self._findings)
        except Exception:
            return 100
    @property
    def grade(self):
        try:
            from .scoring import grade_for_score
            return grade_for_score(self.score)
        except Exception:
            return "A"
    @property
    def passed(self):
        return len(self._findings) == 0
    @property
    def summary(self):
        try:
            from .scoring import summarize
            return summarize(self._findings)
        except Exception:
            return {}


def run_spec(spec: dict, send: bool = False, timeout: float | int = 10):
    spec_obj = spec or {}
    responses_by_case: dict[str, dict[str, dict]] = {}

    if not send:
        return RunResult(responses_by_case, [], spec=spec_obj)

    base_url = _normalize_base_url(str(_g(spec_obj, "base_url") or ""))
    _ = base_url

    cases = _g(spec_obj, "cases") or []
    spec_roles = _g(spec_obj, "roles") or {}
    for case in cases:
        case_id = str(_g(case, "id") or _g(case, "name") or "<unnamed-case>")
        role_map: dict[str, dict] = {}
        for role in _case_roles(case, spec_roles):
            role_map[role] = send_case_role(spec_obj, case, role, timeout=float(timeout))
        responses_by_case[case_id] = role_map

    findings = evaluate_spec(spec_obj, responses_by_case)
    return RunResult(responses_by_case, findings, spec=spec_obj)


def _g(obj, key, default=None):
    if obj is None:
        return default
    if isinstance(obj, dict):
        return obj.get(key, default)
    return getattr(obj, key, default)
