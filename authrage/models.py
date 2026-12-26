from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Optional


SEVERITY_ORDER = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}


@dataclass
class Role:
    headers: dict[str, str] = field(default_factory=dict)
    name: str = ""


@dataclass
class Case:
    id: str
    method: str
    path: str
    owner_role: Optional[str] = None
    allow_roles: list[str] = field(default_factory=list)
    deny_roles: list[str] = field(default_factory=list)
    body: Any = None
    params: Optional[dict[str, Any]] = None
    expect_status: Optional[int] = None


@dataclass
class Spec:
    name: str
    base_url: str
    roles: dict[str, Role]
    cases: list[Case]
    source_file: Optional[str] = None


@dataclass
class ResponseSnapshot:
    role: str
    case_id: str
    status: Optional[int]
    headers: dict[str, str]
    body_text: str
    elapsed_ms: float
    error: Optional[str] = None


@dataclass
class Finding:
    code: str
    severity: str
    title: str
    detail: str
    evidence: dict[str, Any]
    recommendation: str
    case_id: str
    endpoint: str


@dataclass
class RunResult:
    spec_name: str
    base_url: str
    findings: list[Finding] = field(default_factory=list)
    snapshots: list[ResponseSnapshot] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    dry_run: bool = False

    @property
    def counts(self) -> dict[str, int]:
        out = {k: 0 for k in SEVERITY_ORDER}
        for f in self.findings:
            sev = (f.severity or "").lower()
            if sev in out:
                out[sev] += 1
        return out

    @property
    def max_severity(self) -> str:
        best = "info"
        best_n = -1
        for f in self.findings:
            sev = (f.severity or "").lower()
            n = SEVERITY_ORDER.get(sev, -1)
            if n > best_n:
                best_n = n
                best = sev
        return best if self.findings else "none"
