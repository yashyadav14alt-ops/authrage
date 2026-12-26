"""Rule definitions for AuthRage findings."""

from __future__ import annotations

SEVERITY_WEIGHTS = {
    "critical": 25,
    "high": 15,
    "medium": 8,
    "low": 3,
    "info": 0,
}

SEVERITY_ORDER = ["critical", "high", "medium", "low", "info"]


RULES = {
    "ARZ001": {
        "rule_id": "ARZ001",
        "title": "BOLA/IDOR: object access control failure",
        "severity": "high",
        "description": (
            "A denied or non-owner role received a successful response comparable to an authorized owner "
            "response, or accessed a different object on an object-id endpoint (id mismatch)."
        ),
        "remediation": "Enforce object-level authorization checks for the requested resource and role.",
    },
    "ARZ002": {
        "rule_id": "ARZ002",
        "title": "BFLA: function/role access control failure",
        "severity": "high",
        "description": "A denied lower-privilege or anonymous role received a success response on a protected endpoint.",
        "remediation": "Enforce role/function-level authorization before performing the action.",
    },
    "ARZ003": {
        "rule_id": "ARZ003",
        "title": "Missing authentication",
        "severity": "critical",
        "description": "An anonymous request succeeded on a protected case.",
        "remediation": "Require authentication and reject unauthenticated requests with 401/403.",
    },
    "ARZ004": {
        "rule_id": "ARZ004",
        "title": "Inconsistent authentication handling",
        "severity": "medium",
        "description": "A denied role triggered a server error (5xx), indicating broken or inconsistent auth handling.",
        "remediation": "Handle authorization failures explicitly and return deterministic 401/403 responses.",
    },
    "ARZ005": {
        "rule_id": "ARZ005",
        "title": "Sensitive identifier/data leakage",
        "severity": "medium",
        "description": "Response body appears to contain sensitive identifiers or secret-like fields.",
        "remediation": "Minimize response fields and avoid exposing secrets, tokens, or unnecessary PII.",
    },
}


def get_rule(rule_id: str) -> dict:
    return dict(RULES.get(rule_id, {
        "rule_id": rule_id,
        "title": "Unknown rule",
        "severity": "info",
        "description": "",
        "remediation": "",
    }))


def make_finding(rule_id: str, *, case_id: str, role: str = "", message: str = "", evidence: dict | None = None,
                 severity: str | None = None, title: str | None = None) -> dict:
    rule = get_rule(rule_id)
    return {
        "rule_id": rule_id,
        "severity": severity or rule["severity"],
        "title": title or rule["title"],
        "case_id": case_id,
        "role": role,
        "message": message or rule["description"],
        "evidence": evidence or {},
        "remediation": rule.get("remediation", ""),
    }
