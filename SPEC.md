# AuthRage MVP Spec (authorized testing only)

Goal: CLI for authorized API access-control testing. Replays requests across roles and reports IDOR/BOLA/BFLA/missing-auth signals. No crawling. No exploitation beyond replaying user-provided requests.

## CLI
- `authrage run spec.json [--format console|json|markdown|html|sarif] [-o FILE] [--fail-on high] [--timeout 10] [--dry-run]`
- `authrage plan openapi.json -o spec.json` (generate test-plan skeleton from OpenAPI; no requests sent)
- exit 0 pass, 1 findings>=threshold, 2 usage error

## Spec JSON
```json
{
  "name": "my-api",
  "base_url": "https://api.example.test",
  "roles": {
    "admin": {"headers": {"Authorization": "Bearer ADMIN"}},
    "user": {"headers": {"Authorization": "Bearer USER"}},
    "anon": {"headers": {}}
  },
  "cases": [
    {
      "id": "get-user-1",
      "method": "GET",
      "path": "/users/1",
      "owner_role": "user",
      "allow_roles": ["admin","user"],
      "deny_roles": ["anon"],
      "expect": {"status": 200}
    }
  ]
}
```

## Findings
- ARZ001 BOLA/IDOR: deny_role or non-owner role gets same success status/body similarity as owner for object endpoint.
- ARZ002 BFLA: low/anon role allowed on endpoint intended for admin/owner only.
- ARZ003 Missing auth: anon gets success on protected case.
- ARZ004 Inconsistent auth: deny_role gets 5xx/server error (potential broken auth).
- ARZ005 Sensitive ID leakage: response contains other user's id/email/token-like fields (heuristic).

Severity: critical/high/medium/low/info. Scoring like AgentRecon.

## Safety
- Only sends to base_url from spec. Requires explicit `--send` flag to actually make HTTP requests; default dry-run/plan mode.
- No destructive payloads. No fuzzing. Uses only provided cases.

## Modules
- models.py, loader.py, planner.py, runner.py, checks.py, scoring.py, report.py, cli.py, rules.py
- tests with local http.server mock (stdlib) on localhost.

## Examples
- examples/spec.json
- examples/openapi.json
