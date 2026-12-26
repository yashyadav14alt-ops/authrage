"""Access-control checks for AuthRage."""

from __future__ import annotations

import re
from difflib import SequenceMatcher
from typing import Any

from .rules import make_finding

def _g(obj, key, default=None):
    if obj is None:
        return default
    if isinstance(obj, dict):
        return obj.get(key, default)
    return getattr(obj, key, default)



SENSITIVE_FIELD_RE = re.compile(
    r"(?i)\b(email|e-mail|api[_-]?key|secret|token|access[_-]?token|refresh[_-]?token|private[_-]?key|password|ssn)\b"
)
SENSITIVE_VALUE_RES = [
    re.compile(r"(?i)bearer\s+[a-z0-9\-._~+/]+=*"),
    re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"),
    re.compile(r"(?i)\beyJ[a-zA-Z0-9_\-]{10,}\.[a-zA-Z0-9_\-]{10,}\.[a-zA-Z0-9_\-]{10,}\b"),
    re.compile(r"(?i)\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b"),
]
ID_KEY_RE = re.compile(r"(?i)(^id$|_id$|userId|accountId|ownerId|tenantId|email)")
# Paths with a numeric/UUID-like object identifier segment (e.g. /users/123, /items/abc-def-...).
OBJECT_ID_SEGMENT_RE = re.compile(
    r"/(\d+|[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}|[0-9a-fA-F]{16,})(?:/|$)"
)


def _status(resp: dict | None) -> int | None:
    if not resp:
        return None
    val = _g(resp, "status")
    try:
        return int(val) if val is not None else None
    except Exception:
        return None


def _body(resp: dict | None) -> str:
    if not resp:
        return ""
    body = _g(resp, "body", "")
    if body is None:
        return ""
    if isinstance(body, (bytes, bytearray)):
        try:
            return body.decode("utf-8", errors="replace")
        except Exception:
            return repr(body)
    if isinstance(body, str):
        return body
    try:
        import json

        return json.dumps(body, sort_keys=True)
    except Exception:
        return str(body)


def _is_2xx(status: int | None) -> bool:
    return status is not None and 200 <= status < 300


def _is_5xx(status: int | None) -> bool:
    return status is not None and 500 <= status < 600


def _normalize_text(text: str) -> str:
    return re.sub(r"\s+", " ", text).strip().lower()


def body_similarity(a: str, b: str) -> float:
    """Simple token/sequence similarity ratio in [0,1]."""
    a_n = _normalize_text(a)
    b_n = _normalize_text(b)
    if not a_n and not b_n:
        return 1.0
    if not a_n or not b_n:
        return 0.0
    if a_n == b_n:
        return 1.0
    # token Jaccard
    a_tokens = set(re.findall(r"[a-z0-9_@.\-]+", a_n))
    b_tokens = set(re.findall(r"[a-z0-9_@.\-]+", b_n))
    if not a_tokens and not b_tokens:
        token_ratio = 1.0
    else:
        union = a_tokens | b_tokens
        token_ratio = (len(a_tokens & b_tokens) / len(union)) if union else 0.0
    # sequence ratio (stdlib) captures ordering/structure similarity
    seq_ratio = SequenceMatcher(None, a_n, b_n).ratio()
    return round((0.5 * token_ratio) + (0.5 * seq_ratio), 4)


def extract_ids(obj: Any, prefix: str = "") -> dict[str, set[str]]:
    """Extract identifier-like fields from JSON-like data."""
    found: dict[str, set[str]] = {}
    if isinstance(obj, dict):
        for k, v in obj.items():
            key = str(k)
            path = f"{prefix}.{key}" if prefix else key
            if ID_KEY_RE.search(key):
                if isinstance(v, (str, int, float, bool)) and str(v) != "":
                    found.setdefault(key.lower(), set()).add(str(v))
            if isinstance(v, (dict, list)):
                child = extract_ids(v, path)
                for ck, cv in child.items():
                    found.setdefault(ck, set()).update(cv)
    elif isinstance(obj, list):
        for i, item in enumerate(obj):
            child = extract_ids(item, f"{prefix}[{i}]")
            for ck, cv in child.items():
                found.setdefault(ck, set()).update(cv)
    return found


def parse_body_json(text: str) -> Any:
    try:
        import json

        return json.loads(text)
    except Exception:
        return None


def _same_key_ids(owner_body: str, other_body: str) -> list[dict]:
    owner_json = parse_body_json(owner_body)
    other_json = parse_body_json(other_body)
    if owner_json is None or other_json is None:
        return []
    owner_ids = extract_ids(owner_json)
    other_ids = extract_ids(other_json)
    overlaps = []
    for k, owner_vals in owner_ids.items():
        other_vals = other_ids.get(k, set())
        common = sorted(owner_vals & other_vals)
        if common:
            overlaps.append({"key": k, "values": common[:5]})
    return overlaps


def _id_mismatches(owner_body: str, other_body: str) -> list[dict]:
    """Return id-like keys present in both bodies but with disjoint values (different object)."""
    owner_json = parse_body_json(owner_body)
    other_json = parse_body_json(other_body)
    if owner_json is None or other_json is None:
        return []
    owner_ids = extract_ids(owner_json)
    other_ids = extract_ids(other_json)
    mismatches = []
    for k, owner_vals in owner_ids.items():
        other_vals = other_ids.get(k, set())
        if owner_vals and other_vals and owner_vals.isdisjoint(other_vals):
            mismatches.append({
                "key": k,
                "owner_values": sorted(owner_vals)[:5],
                "other_values": sorted(other_vals)[:5],
            })
    return mismatches


def _path_has_object_id(path: str | None) -> bool:
    if not path:
        return False
    return bool(OBJECT_ID_SEGMENT_RE.search(str(path)))


def _looks_sensitive(body: str) -> list[str]:
    hits: list[str] = []
    if not body:
        return hits
    m = SENSITIVE_FIELD_RE.search(body)
    if m:
        hits.append(f"field:{m.group(1).lower()}")
    for rx in SENSITIVE_VALUE_RES:
        vm = rx.search(body)
        if vm:
            snippet = vm.group(0)
            if len(snippet) > 48:
                snippet = snippet[:45] + "..."
            hits.append(f"value:{snippet}")
    # de-dup while preserving order
    seen = set()
    out = []
    for h in hits:
        if h not in seen:
            seen.add(h)
            out.append(h)
    return out


def _is_anon_role(role: str) -> bool:
    r = (role or "").strip().lower()
    return r in {"anon", "anonymous", "unauth", "unauthenticated", "noauth", "none"}


def _responses_by_role_map(responses_by_role: dict[str, dict] | None) -> dict[str, dict]:
    return dict(responses_by_role or {})


def evaluate_case(case: dict, responses_by_role: dict[str, dict] | None) -> list[dict]:
    """Evaluate one case's role responses and return findings."""
    findings: list[dict] = []
    case_id = str(_g(case, "id") or _g(case, "name") or "<unnamed-case>")
    allow_roles = [str(r) for r in (_g(case, "allow_roles") or [])]
    deny_roles = [str(r) for r in (_g(case, "deny_roles") or [])]
    owner_role = _g(case, "owner_role")
    owner_role = str(owner_role) if owner_role is not None else None
    responses = _responses_by_role_map(responses_by_role)

    owner_resp = responses.get(owner_role) if owner_role else None
    owner_status = _status(owner_resp)
    owner_body = _body(owner_resp)
    owner_ok = _is_2xx(owner_status)

    for role in deny_roles:
        resp = responses.get(role)
        if not resp:
            continue
        status = _status(resp)
        body = _body(resp)
        err = _g(resp, "error")
        evidence_base = {
            "role": role,
            "status": status,
            "owner_role": owner_role,
            "owner_status": owner_status,
            "url": _g(resp, "url"),
            "method": _g(resp, "method") or _g(case, "method"),
            "path": _g(case, "path"),
        }

        if _is_5xx(status):
            findings.append(make_finding(
                "ARZ004",
                case_id=case_id,
                role=role,
                message=f"Denied role '{role}' received server error {status}; auth may be inconsistently handled.",
                evidence={**evidence_base, "error": err},
            ))
            continue

        if _is_2xx(status):
            similar = None
            id_overlaps: list[dict] = []
            id_mismatches: list[dict] = []
            if owner_ok:
                similar = body_similarity(owner_body, body)
                id_overlaps = _same_key_ids(owner_body, body)
                id_mismatches = _id_mismatches(owner_body, body)

            is_anon = _is_anon_role(role)
            case_path = str(_g(case, "path") or "")
            object_id_path = _path_has_object_id(case_path)
            if is_anon:
                findings.append(make_finding(
                    "ARZ003",
                    case_id=case_id,
                    role=role,
                    message=f"Anonymous role '{role}' received success status {status} on a protected case.",
                    evidence={
                        **evidence_base,
                        "body_similarity_to_owner": similar,
                        "id_overlaps": id_overlaps,
                        "id_mismatches": id_mismatches,
                    },
                ))
            else:
                findings.append(make_finding(
                    "ARZ002",
                    case_id=case_id,
                    role=role,
                    message=f"Denied role '{role}' received success status {status}; endpoint may allow unauthorized function access.",
                    evidence={
                        **evidence_base,
                        "body_similarity_to_owner": similar,
                        "id_overlaps": id_overlaps,
                        "id_mismatches": id_mismatches,
                    },
                ))

            # BOLA/IDOR signal: denied role got 2xx comparable to owner success.
            owner_like = False
            if owner_ok:
                if similar is not None and similar >= 0.85:
                    owner_like = True
                if id_overlaps:
                    owner_like = True
                # If both 2xx and no owner body available, still suspicious when same status.
                if similar is None and status == owner_status:
                    owner_like = True

            # Object-id path + different object's data (id mismatch) is also BOLA/IDOR:
            # deny role accessed an object endpoint and got a different object's data.
            bola_id_mismatch = bool(owner_ok and object_id_path and id_mismatches)

            if owner_like or bola_id_mismatch:
                reason = "comparable to owner response"
                if bola_id_mismatch and not owner_like:
                    reason = "different object data on object-id endpoint (id mismatch)"
                elif bola_id_mismatch and owner_like:
                    reason = "comparable to owner response with object-id indicators"
                findings.append(make_finding(
                    "ARZ001",
                    case_id=case_id,
                    role=role,
                    message=(
                        f"Denied role '{role}' received a success response {reason} "
                        f"relative to owner role '{owner_role}' (possible BOLA/IDOR)."
                    ),
                    evidence={
                        **evidence_base,
                        "body_similarity_to_owner": similar,
                        "id_overlaps": id_overlaps,
                        "id_mismatches": id_mismatches,
                        "object_id_path": object_id_path,
                        "owner_body_excerpt": owner_body[:200],
                        "role_body_excerpt": body[:200],
                    },
                ))

    # Sensitive leakage heuristic: check any observed response (owner/allow/deny).
    seen_roles = set()
    for role_name in [*([owner_role] if owner_role else []), *allow_roles, *deny_roles]:
        if not role_name or role_name in seen_roles:
            continue
        seen_roles.add(role_name)
        resp = responses.get(role_name)
        if not resp:
            continue
        body = _body(resp)
        hits = _looks_sensitive(body)
        if hits:
            findings.append(make_finding(
                "ARZ005",
                case_id=case_id,
                role=role_name,
                message=f"Response for role '{role_name}' contains sensitive-looking fields/values.",
                evidence={
                    "role": role_name,
                    "status": _status(resp),
                    "url": _g(resp, "url"),
                    "sensitive_hits": hits[:10],
                    "body_excerpt": body[:200],
                },
                severity="medium",
            ))

    return findings


def evaluate_spec(spec: dict, responses_by_case: dict[str, dict[str, dict]] | None) -> list[dict]:
    findings: list[dict] = []
    responses_by_case = responses_by_case or {}
    for case in (_g(spec, "cases") or []):
        case_id = str(_g(case, "id") or _g(case, "name") or "<unnamed-case>")
        findings.extend(evaluate_case(case, responses_by_case.get(case_id, {})))
    return findings