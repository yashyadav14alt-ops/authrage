"""Scoring for AuthRage findings."""

from __future__ import annotations

from .rules import SEVERITY_ORDER, SEVERITY_WEIGHTS


def severity_weight(severity: str) -> int:
    return int(SEVERITY_WEIGHTS.get(str(severity).lower(), 0))


def score_findings(findings: list[dict]) -> dict:
    counts = {sev: 0 for sev in SEVERITY_ORDER}
    total = 0
    for f in findings:
        sev = str(f.get("severity", "info")).lower()
        if sev not in counts:
            counts[sev] = 0
        counts[sev] += 1
        total += severity_weight(sev)
    grade = grade_for_score(total, counts)
    return {
        "score": total,
        "grade": grade,
        "counts": counts,
        "total_findings": len(findings),
    }


def grade_for_score(score: int, counts: dict[str, int] | None = None) -> str:
    counts = counts or {}
    if counts.get("critical", 0) > 0 or score >= 25:
        return "F"
    if counts.get("high", 0) > 0 or score >= 15:
        return "D"
    if score >= 8:
        return "C"
    if score >= 3:
        return "B"
    return "A"


def summarize(findings: list[dict]) -> str:
    s = score_findings(findings)
    parts = [f"{k}={v}" for k, v in s["counts"].items() if v]
    detail = ", ".join(parts) if parts else "no findings"
    return f"grade={s['grade']} score={s['score']} ({detail})"
