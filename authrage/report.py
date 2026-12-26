from __future__ import annotations

import html
import json
from typing import Any, Iterable, Mapping


SEVERITY_ORDER = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}


def _get(obj: Any, key: str, default: Any = None) -> Any:
    if isinstance(obj, Mapping):
        return obj.get(key, default)
    return getattr(obj, key, default)


def _severity(value: Any) -> str:
    sev = str(_get(value, "severity", "") or "info").lower()
    return sev if sev in SEVERITY_ORDER else "info"


def _finding_dict(f: Any) -> dict[str, Any]:
    if isinstance(f, Mapping):
        d = dict(f)
    else:
        d = {}
        for k in (
            "rule_id",
            "id",
            "title",
            "severity",
            "case_id",
            "role",
            "endpoint",
            "method",
            "path",
            "message",
            "evidence",
            "remediation",
        ):
            v = getattr(f, k, None)
            if v is not None:
                d[k] = v
    # normalize
    d["rule_id"] = d.get("rule_id") or d.get("id") or "ARZ000"
    d["severity"] = _severity(d)
    d["title"] = d.get("title") or ""
    d["case_id"] = d.get("case_id") or ""
    d["role"] = d.get("role") or ""
    d["method"] = (d.get("method") or "").upper()
    d["path"] = d.get("path") or d.get("endpoint") or ""
    d["message"] = d.get("message") or ""
    d["evidence"] = d.get("evidence") or {}
    d["remediation"] = d.get("remediation") or ""
    return d


def _findings(result: Any) -> list[dict[str, Any]]:
    raw = _get(result, "findings", None)
    if raw is None and isinstance(result, list):
        raw = result
    if raw is None:
        raw = []
    return [_finding_dict(f) for f in raw]


def _summary(result: Any, findings: list[dict[str, Any]]) -> dict[str, Any]:
    summary = _get(result, "summary", None)
    if isinstance(summary, Mapping):
        out = dict(summary)
        out.setdefault("total", len(findings))
        for sev in SEVERITY_ORDER:
            out.setdefault(sev, sum(1 for f in findings if f["severity"] == sev))
        return out
    counts = {sev: sum(1 for f in findings if f["severity"] == sev) for sev in SEVERITY_ORDER}
    counts["total"] = len(findings)
    return counts


def _meta(result: Any) -> dict[str, Any]:
    meta = _get(result, "meta", None)
    if isinstance(meta, Mapping):
        return dict(meta)
    # gather common fields
    out: dict[str, Any] = {}
    for k in ("name", "spec_name", "base_url", "mode", "cases_total", "requests_sent", "requests_planned"):
        v = _get(result, k, None)
        if v is not None:
            out[k] = v
    if "name" not in out and out.get("spec_name"):
        out["name"] = out["spec_name"]
    # infer mode from dry_run flag
    if "mode" not in out:
        dry = _get(result, "dry_run", None)
        if dry is True:
            out["mode"] = "dry-run"
        elif dry is False:
            out["mode"] = "run"
    return out


def render_console(result: Any) -> str:
    findings = _findings(result)
    summary = _summary(result, findings)
    meta = _meta(result)
    lines: list[str] = []
    title = meta.get("name") or "AuthRage"
    lines.append(f"AuthRage report: {title}")
    if meta.get("base_url"):
        lines.append(f"Target: {meta['base_url']}")
    if meta.get("mode"):
        lines.append(f"Mode: {meta['mode']}")
    if meta.get("cases_total") is not None:
        lines.append(f"Cases: {meta['cases_total']}")
    if meta.get("requests_sent") is not None:
        lines.append(f"Requests sent: {meta['requests_sent']}")
    if meta.get("requests_planned") is not None:
        lines.append(f"Requests planned: {meta['requests_planned']}")
    lines.append(
        "Summary: total={total} critical={critical} high={high} medium={medium} low={low} info={info}".format(
            total=summary.get("total", len(findings)),
            critical=summary.get("critical", 0),
            high=summary.get("high", 0),
            medium=summary.get("medium", 0),
            low=summary.get("low", 0),
            info=summary.get("info", 0),
        )
    )
    if not findings:
        lines.append("No findings.")
        return "\n".join(lines) + "\n"
    lines.append("")
    lines.append("Findings:")
    for i, f in enumerate(findings, 1):
        loc = " ".join(x for x in [f.get("method", ""), f.get("path", "")] if x).strip()
        where = f" case={f['case_id']}" if f.get("case_id") else ""
        role = f" role={f['role']}" if f.get("role") else ""
        lines.append(
            f"{i}. [{f['severity'].upper()}] {f['rule_id']} {f.get('title','').strip()}".rstrip()
        )
        if loc or where or role:
            lines.append(f"   endpoint:{(' ' + loc) if loc else ''}{where}{role}".rstrip())
        if f.get("message"):
            lines.append(f"   message: {f['message']}")
        if f.get("remediation"):
            lines.append(f"   fix: {f['remediation']}")
    return "\n".join(lines) + "\n"

def render_json(result: Any, *, indent: int = 2) -> str:
    findings = _findings(result)
    payload = {
        "meta": _meta(result),
        "summary": _summary(result, findings),
        "findings": findings,
    }
    # preserve extra top-level fields if result is mapping
    if isinstance(result, Mapping):
        for k, v in result.items():
            if k not in payload and k not in ("findings", "summary", "meta"):
                payload[k] = v
    return json.dumps(payload, indent=indent, ensure_ascii=False, sort_keys=False) + "\n"


def _md_escape(text: Any) -> str:
    s = str(text or "")
    # Prevent table/heading breakage; keep it readable.
    return s.replace("|", "\\|").replace("\n", "<br>")


def render_markdown(result: Any) -> str:
    findings = _findings(result)
    summary = _summary(result, findings)
    meta = _meta(result)
    lines: list[str] = []
    name = meta.get("name") or "AuthRage"
    lines.append(f"# AuthRage report: {_md_escape(name)}")
    lines.append("")
    if meta.get("base_url"):
        lines.append(f"- **Target:** {_md_escape(meta['base_url'])}")
    if meta.get("mode"):
        lines.append(f"- **Mode:** {_md_escape(meta['mode'])}")
    if meta.get("cases_total") is not None:
        lines.append(f"- **Cases:** {_md_escape(meta['cases_total'])}")
    if meta.get("requests_sent") is not None:
        lines.append(f"- **Requests sent:** {_md_escape(meta['requests_sent'])}")
    if meta.get("requests_planned") is not None:
        lines.append(f"- **Requests planned:** {_md_escape(meta['requests_planned'])}")
    lines.append(f"- **Total findings:** {summary.get('total', len(findings))}")
    lines.append("")
    lines.append("## Summary")
    lines.append("")
    lines.append("| Severity | Count |")
    lines.append("|---|---:|")
    for sev in ["critical", "high", "medium", "low", "info"]:
        lines.append(f"| {sev} | {summary.get(sev, 0)} |")
    lines.append("")
    lines.append("## Findings")
    lines.append("")
    if not findings:
        lines.append("No findings.")
        lines.append("")
        return "\n".join(lines)
    lines.append("| Severity | Rule | Case | Role | Endpoint | Message |")
    lines.append("|---|---|---|---|---|---|")
    for f in findings:
        endpoint = " ".join(x for x in [f.get("method", ""), f.get("path", "")] if x).strip()
        lines.append(
            "| {sev} | {rule} | {case} | {role} | {endpoint} | {msg} |".format(
                sev=_md_escape(f["severity"].upper()),
                rule=_md_escape(f.get("rule_id", "")),
                case=_md_escape(f.get("case_id", "")),
                role=_md_escape(f.get("role", "")),
                endpoint=_md_escape(endpoint),
                msg=_md_escape(f.get("message", "")),
            )
        )
    lines.append("")
    return "\n".join(lines)


def _html_text(value: Any) -> str:
    return html.escape(str(value or ""), quote=True)

def render_html(result: Any) -> str:
    findings = _findings(result)
    summary = _summary(result, findings)
    meta = _meta(result)
    name = _html_text(meta.get("name") or "AuthRage")
    base_url = _html_text(meta.get("base_url") or "")
    mode = _html_text(meta.get("mode") or "")
    rows = []
    for f in findings:
        endpoint = " ".join(x for x in [f.get("method", ""), f.get("path", "")] if x).strip()
        evidence = f.get("evidence")
        try:
            evidence_text = json.dumps(evidence, ensure_ascii=False, sort_keys=True)
        except Exception:
            evidence_text = str(evidence)
        rows.append(
            "<tr>"
            f"<td>{_html_text(f['severity'].upper())}</td>"
            f"<td>{_html_text(f.get('rule_id',''))}</td>"
            f"<td>{_html_text(f.get('title',''))}</td>"
            f"<td>{_html_text(f.get('case_id',''))}</td>"
            f"<td>{_html_text(f.get('role',''))}</td>"
            f"<td><code>{_html_text(endpoint)}</code></td>"
            f"<td>{_html_text(f.get('message',''))}</td>"
            f"<td><code>{_html_text(evidence_text)}</code></td>"
            "</tr>"
        )
    rows_html = "\n".join(rows) if rows else (
        '<tr><td colspan="8">No findings.</td></tr>'
    )
    meta_rows = ""
    if base_url:
        meta_rows += f"<p><strong>Target:</strong> <code>{base_url}</code></p>"
    if mode:
        meta_rows += f"<p><strong>Mode:</strong> {mode}</p>"
    if meta.get("cases_total") is not None:
        meta_rows += f"<p><strong>Cases:</strong> {_html_text(meta.get('cases_total'))}</p>"
    if meta.get("requests_sent") is not None:
        meta_rows += f"<p><strong>Requests sent:</strong> {_html_text(meta.get('requests_sent'))}</p>"
    if meta.get("requests_planned") is not None:
        meta_rows += f"<p><strong>Requests planned:</strong> {_html_text(meta.get('requests_planned'))}</p>"
    return f"""<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>AuthRage report - {name}</title>
  <style>
    body {{ font-family: ui-sans-serif, system-ui, -apple-system, Segoe UI, Roboto, Arial, sans-serif; margin: 24px; color: #111; }}
    code {{ font-family: ui-monospace, SFMono-Regular, Consolas, monospace; font-size: 0.95em; }}
    table {{ border-collapse: collapse; width: 100%; margin-top: 16px; }}
    th, td {{ border: 1px solid #ddd; padding: 8px; vertical-align: top; text-align: left; }}
    th {{ background: #f6f6f6; }}
    .summary span {{ display: inline-block; margin-right: 12px; }}
  </style>
</head>
<body>
  <h1>AuthRage report: {name}</h1>
  {meta_rows}
  <p class="summary">
    <span><strong>Total:</strong> {_html_text(summary.get('total', len(findings)))}</span>
    <span><strong>Critical:</strong> {_html_text(summary.get('critical', 0))}</span>
    <span><strong>High:</strong> {_html_text(summary.get('high', 0))}</span>
    <span><strong>Medium:</strong> {_html_text(summary.get('medium', 0))}</span>
    <span><strong>Low:</strong> {_html_text(summary.get('low', 0))}</span>
    <span><strong>Info:</strong> {_html_text(summary.get('info', 0))}</span>
  </p>
  <table>
    <thead>
      <tr>
        <th>Severity</th><th>Rule</th><th>Title</th><th>Case</th><th>Role</th><th>Endpoint</th><th>Message</th><th>Evidence</th>
      </tr>
    </thead>
    <tbody>
      {rows_html}
    </tbody>
  </table>
</body>
</html>
"""


_SARIF_LEVEL = {
    "critical": "error",
    "high": "error",
    "medium": "warning",
    "low": "note",
    "info": "note",
}


def render_sarif(result: Any) -> str:
    findings = _findings(result)
    rules: dict[str, dict[str, Any]] = {}
    results = []
    for f in findings:
        rule_id = str(f.get("rule_id") or "ARZ000")
        if rule_id not in rules:
            rules[rule_id] = {
                "id": rule_id,
                "name": rule_id,
                "shortDescription": {"text": f.get("title") or rule_id},
                "defaultConfiguration": {"level": _SARIF_LEVEL.get(f["severity"], "note")},
                "properties": {"severity": f["severity"]},
            }
        endpoint = " ".join(x for x in [f.get("method", ""), f.get("path", "")] if x).strip()
        message = f.get("message") or f.get("title") or rule_id
        results.append(
            {
                "ruleId": rule_id,
                "level": _SARIF_LEVEL.get(f["severity"], "note"),
                "message": {"text": str(message)},
                "properties": {
                    "severity": f["severity"],
                    "caseId": f.get("case_id", ""),
                    "role": f.get("role", ""),
                    "endpoint": endpoint,
                    "evidence": f.get("evidence", {}),
                },
            }
        )
    sarif = {
        "version": "2.1.0",
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "AuthRage",
                        "informationUri": "https://github.com/vercel-labs/authrage",
                        "rules": list(rules.values()),
                    }
                },
                "results": results,
            }
        ],
    }
    return json.dumps(sarif, indent=2, ensure_ascii=False) + "\n"


def render_report(result: Any, fmt: str = "console") -> str:
    fmt = (fmt or "console").lower()
    if fmt == "console":
        return render_console(result)
    if fmt == "json":
        return render_json(result)
    if fmt == "markdown" or fmt == "md":
        return render_markdown(result)
    if fmt == "html":
        return render_html(result)
    if fmt == "sarif":
        return render_sarif(result)
    raise ValueError(f"unsupported format: {fmt}")
