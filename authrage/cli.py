from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any, Sequence

from .report import render_report

SEVERITY_ORDER = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}
DEFAULT_FORMAT = "console"
FORMATS = ["console", "json", "markdown", "html", "sarif"]


def _eprint(msg: str) -> None:
    print(msg, file=sys.stderr)


def _severity_value(name: str) -> int:
    key = (name or "").lower().strip()
    if key not in SEVERITY_ORDER:
        raise argparse.ArgumentTypeError(
            f"invalid severity {name!r}; choose from critical, high, medium, low, info"
        )
    return SEVERITY_ORDER[key]


def _load_spec(path: str) -> Any:
    from .loader import load_spec  # lazy

    return load_spec(path)


def _load_openapi(path: str) -> Any:
    from .loader import load_openapi  # lazy

    return load_openapi(path)


def _load_har(path: str) -> Any:
    from .loader import load_har  # lazy

    return load_har(path)


def _build_plan(openapi: Any) -> Any:
    # Support a couple of plausible planner names.
    try:
        from .planner import build_plan  # type: ignore

        return build_plan(openapi)
    except Exception:
        from .planner import plan_from_openapi  # type: ignore

        return plan_from_openapi(openapi)


def _build_plan_from_har(har: Any) -> Any:
    try:
        from .planner import build_plan_from_har  # type: ignore

        return build_plan_from_har(har)
    except Exception:
        from .planner import plan_from_har  # type: ignore

        return plan_from_har(har)


def _run_spec(spec: Any, *, timeout: float, send: bool) -> Any:
    from .runner import run_spec  # lazy

    return run_spec(spec, timeout=timeout, send=send)


def _planned_cases(spec: Any) -> dict[str, Any]:
    # spec may be dict or object
    if isinstance(spec, dict):
        cases = spec.get("cases", []) or []
        name = spec.get("name") or "spec"
        base_url = spec.get("base_url") or ""
        roles = spec.get("roles") or {}
    else:
        cases = getattr(spec, "cases", []) or []
        name = getattr(spec, "name", "spec")
        base_url = getattr(spec, "base_url", "")
        roles = getattr(spec, "roles", {}) or {}

    planned: list[dict[str, Any]] = []
    for case in cases:
        if isinstance(case, dict):
            case_id = case.get("id") or ""
            method = (case.get("method") or "GET").upper()
            path = case.get("path") or ""
            allow = case.get("allow_roles") or []
            deny = case.get("deny_roles") or []
        else:
            case_id = getattr(case, "id", "")
            method = str(getattr(case, "method", "GET")).upper()
            path = getattr(case, "path", "")
            allow = getattr(case, "allow_roles", []) or []
            deny = getattr(case, "deny_roles", []) or []
        role_names = []
        for r in list(allow) + list(deny):
            if r not in role_names:
                role_names.append(r)
        if not role_names:
            # fall back to all declared roles
            if isinstance(roles, dict):
                role_names = list(roles.keys())
            else:
                role_names = [getattr(r, "name", str(r)) for r in roles]
        for role in role_names:
            planned.append(
                {
                    "case_id": case_id,
                    "method": method,
                    "path": path,
                    "role": role,
                    "url": (base_url.rstrip("/") + "/" + path.lstrip("/")) if base_url else path,
                }
            )
    return {"name": name, "base_url": base_url, "cases": cases, "planned": planned}


def _spec_meta(spec: Any) -> dict[str, Any]:
    if isinstance(spec, dict):
        return {
            "name": spec.get("name") or "spec",
            "base_url": spec.get("base_url") or "",
            "cases_total": len(spec.get("cases") or []),
        }
    return {
        "name": getattr(spec, "name", "spec") or "spec",
        "base_url": getattr(spec, "base_url", "") or "",
        "cases_total": len(getattr(spec, "cases", []) or []),
    }


def _result_for_dry_run(spec: Any) -> dict[str, Any]:
    plan = _planned_cases(spec)
    planned = plan["planned"]
    cases = plan["cases"]
    return {
        "meta": {
            "name": plan["name"],
            "base_url": plan["base_url"],
            "mode": "dry-run",
            "cases_total": len(cases),
            "requests_planned": len(planned),
            "requests_sent": 0,
        },
        "summary": {"total": 0, "critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0},
        "findings": [],
        "planned_requests": planned,
    }


def _max_severity(findings: list[Any]) -> int:
    max_val = -1
    for f in findings:
        if isinstance(f, dict):
            sev = str(f.get("severity", "info")).lower()
        else:
            sev = str(getattr(f, "severity", "info")).lower()
        max_val = max(max_val, SEVERITY_ORDER.get(sev, 0))
    return max_val


def _extract_findings(result: Any) -> list[Any]:
    if isinstance(result, dict):
        return result.get("findings", []) or []
    return getattr(result, "findings", []) or []


def _normalize_result(result: Any, *, spec: Any = None, mode: str = "send") -> Any:
    """Ensure result has meta.name/base_url/mode for reporting."""
    if isinstance(result, dict):
        meta = dict(result.get("meta") or {})
        if spec is not None:
            sm = _spec_meta(spec)
            meta.setdefault("name", sm["name"])
            meta.setdefault("base_url", sm["base_url"])
            meta.setdefault("cases_total", sm["cases_total"])
        meta.setdefault("mode", mode)
        out = dict(result)
        out["meta"] = meta
        # convenience top-level aliases (some consumers look here)
        out.setdefault("name", meta.get("name"))
        out.setdefault("base_url", meta.get("base_url"))
        out.setdefault("mode", meta.get("mode"))
        return out

    findings = _extract_findings(result)
    meta: dict[str, Any] = {}
    if spec is not None:
        meta.update(_spec_meta(spec))
    meta["mode"] = mode
    for attr, key in (("spec_name", "name"), ("name", "name"), ("base_url", "base_url")):
        v = getattr(result, attr, None)
        if v and not meta.get(key):
            meta[key] = v
    responses = getattr(result, "responses", None)
    if isinstance(responses, dict):
        meta.setdefault("requests_sent", sum(len(v) for v in responses.values() if isinstance(v, dict)))
    out: dict[str, Any] = {"meta": meta, "findings": findings}
    if isinstance(responses, dict):
        out["responses"] = responses
    return out


def _ensure_parent_dir(path: str | None) -> None:
    if not path:
        return
    p = Path(path)
    parent = p.parent
    if str(parent) and not parent.exists():
        parent.mkdir(parents=True, exist_ok=True)


def _write_output(text: str, output: str | None) -> None:
    if output:
        _ensure_parent_dir(output)
        Path(output).write_text(text, encoding="utf-8")
    else:
        # console already has newline; other renderers also end with newline
        sys.stdout.write(text)


def _looks_like_har(obj: Any) -> bool:
    if not isinstance(obj, dict):
        return False
    log = obj.get("log")
    if isinstance(log, dict) and isinstance(log.get("entries"), list):
        return True
    # some HAR-ish files have entries at top level
    if isinstance(obj.get("entries"), list) and ("version" in obj or "creator" in obj):
        return True
    return False


def _detect_plan_format(path: str, explicit: str | None = None, har_flag: bool = False) -> str:
    if har_flag:
        return "har"
    if explicit:
        fmt = explicit.lower().strip()
        if fmt not in ("har", "openapi"):
            raise ValueError(f"unsupported --from format {explicit!r}; use har or openapi")
        return fmt
    p = Path(path)
    if p.suffix.lower() == ".har":
        return "har"
    # content sniff for .json files that are actually HARs
    try:
        raw = p.read_text(encoding="utf-8")
        obj = json.loads(raw)
        if _looks_like_har(obj):
            return "har"
    except Exception:
        pass
    return "openapi"


def _cmd_plan(args: argparse.Namespace) -> int:
    input_path = args.input
    explicit = getattr(args, "from_format", None)
    har_flag = bool(getattr(args, "har", False))
    try:
        fmt = _detect_plan_format(input_path, explicit=explicit, har_flag=har_flag)
    except Exception as e:
        _eprint(f"error: {e}")
        return 2

    try:
        if fmt == "har":
            har = _load_har(input_path)
            try:
                plan = _build_plan_from_har(har)
            except Exception as e:
                _eprint(f"error: failed to build plan from HAR: {e}")
                return 2
        else:
            openapi = _load_openapi(input_path)
            try:
                plan = _build_plan(openapi)
            except Exception as e:
                _eprint(f"error: failed to build plan: {e}")
                return 2
    except Exception as e:
        label = "HAR" if fmt == "har" else "OpenAPI"
        _eprint(f"error: failed to load {label}: {e}")
        return 2

    # plan may be dict or model
    if hasattr(plan, "model_dump"):
        payload = plan.model_dump()  # pydantic-like, unlikely but harmless
    elif hasattr(plan, "to_dict"):
        payload = plan.to_dict()
    elif isinstance(plan, dict):
        payload = plan
    else:
        # best-effort object to dict
        payload = {
            k: getattr(plan, k)
            for k in ("name", "base_url", "roles", "cases")
            if hasattr(plan, k)
        }
        if not payload:
            _eprint("error: planner returned unsupported plan type")
            return 2

    text = json.dumps(payload, indent=2, ensure_ascii=False) + "\n"
    out = args.output
    if out:
        _ensure_parent_dir(out)
        Path(out).write_text(text, encoding="utf-8")
        _eprint(f"Wrote plan to {out}")
    else:
        sys.stdout.write(text)
    return 0


def _cmd_run(args: argparse.Namespace) -> int:
    fmt = (args.format or DEFAULT_FORMAT).lower()
    if fmt not in FORMATS:
        _eprint(f"error: unsupported format {fmt!r}")
        return 2

    # Safety gate
    if not args.send and not args.dry_run:
        _eprint(
            "Refusing to send requests without --send (authorized targets only). "
            "Use --dry-run to validate spec only."
        )
        return 2

    try:
        spec = _load_spec(args.spec)
    except Exception as e:
        _eprint(f"error: failed to load spec: {e}")
        return 2

    if args.dry_run:
        result = _result_for_dry_run(spec)
        try:
            rendered = render_report(result, fmt)
        except Exception as e:
            _eprint(f"error: failed to render report: {e}")
            return 2
        _write_output(rendered, args.output)
        return 0

    # --send mode
    try:
        result = _run_spec(spec, timeout=float(args.timeout), send=True)
    except Exception as e:
        _eprint(f"error: run failed: {e}")
        return 2

    result = _normalize_result(result, spec=spec, mode="send")

    try:
        rendered = render_report(result, fmt)
    except Exception as e:
        _eprint(f"error: failed to render report: {e}")
        return 2
    _write_output(rendered, args.output)

    findings = _extract_findings(result)
    threshold = _severity_value(args.fail_on)
    if findings and _max_severity(findings) >= threshold:
        return 1
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="authrage",
        description="AuthRage - authorized API access-control testing (IDOR/BOLA/BFLA).",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    run = sub.add_parser("run", help="Run an authz test spec (safe by default).")
    run.add_argument("spec", help="Path to spec JSON file.")
    run.add_argument(
        "--format",
        choices=FORMATS,
        default=DEFAULT_FORMAT,
        help="Report format (default: console).",
    )
    run.add_argument("-o", "--output", help="Write report to file instead of stdout.")
    run.add_argument(
        "--fail-on",
        default="high",
        help="Exit 1 when a finding meets this severity or higher (default: high).",
    )
    run.add_argument(
        "--timeout",
        type=float,
        default=10.0,
        help="Per-request timeout in seconds (default: 10).",
    )
    run.add_argument(
        "--dry-run",
        action="store_true",
        help="Validate spec and show planned cases without sending requests.",
    )
    run.add_argument(
        "--send",
        action="store_true",
        help="Actually send HTTP requests (authorized targets only).",
    )
    run.set_defaults(func=_cmd_run)

    plan = sub.add_parser(
        "plan",
        help="Generate a test-plan skeleton from OpenAPI or HAR (no requests sent).",
    )
    plan.add_argument("input", help="Path to OpenAPI JSON or HAR file.")
    plan.add_argument(
        "--from",
        dest="from_format",
        choices=["har", "openapi"],
        help="Input format (default: auto-detect by extension/content).",
    )
    plan.add_argument(
        "--har",
        action="store_true",
        help="Treat input as HAR (shorthand for --from har).",
    )
    plan.add_argument("-o", "--output", help="Write plan JSON to file instead of stdout.")
    plan.set_defaults(func=_cmd_plan)

    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    try:
        args = parser.parse_args(argv)
    except SystemExit as e:
        # argparse uses exit 2 for usage errors already; preserve it.
        code = e.code
        if code is None:
            return 0
        if isinstance(code, int):
            return code
        return 2
    try:
        return int(args.func(args))
    except KeyboardInterrupt:
        _eprint("interrupted")
        return 2
    except Exception as e:
        _eprint(f"error: {e}")
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
