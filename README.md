# AuthRage

AuthRage is a small, stdlib-only Python CLI for **authorized** API access-control testing.

It replays **user-provided** requests across roles and reports signals for:

- `ARZ001` BOLA/IDOR (object access-control failures)
- `ARZ002` BFLA (function/role access-control failures)
- `ARZ003` Missing auth
- `ARZ004` Inconsistent auth (unexpected 5xx on denied access)
- `ARZ005` Sensitive ID leakage (heuristic)

## Safety / legal

**Authorized testing only.** Do not use AuthRage against systems you do not own or do not have explicit written permission to test.

- Safe by default: `run` refuses to send network requests unless you pass `--send`.
- `--dry-run` validates a spec and shows planned cases with **no network traffic**.
- No crawling, no fuzzing, no destructive payloads.
- The tool only replays cases you define in the spec.
- You are responsible for complying with laws, contracts, and program rules.

## Requirements

- Python 3.10+
- No third-party runtime dependencies

## Install (local)

```bash
# from the repo root
uv venv
uv pip install -e .
```

Or with pip:

```bash
python -m venv .venv
.venv\Scripts\activate
pip install -e .
```

## Spec format

`examples/spec.json`:

```json
{
  "name": "demo-api",
  "base_url": "https://api.example.test",
  "roles": {
    "admin": {"headers": {"Authorization": "Bearer ADMIN_TOKEN"}},
    "user": {"headers": {"Authorization": "Bearer USER_TOKEN"}},
    "anon": {"headers": {}}
  },
  "cases": [
    {
      "id": "get-user-1",
      "method": "GET",
      "path": "/users/1",
      "owner_role": "user",
      "allow_roles": ["admin", "user"],
      "deny_roles": ["anon"],
      "expect": {"status": 200}
    }
  ]
}
```

## Usage

Validate a spec and render planned requests (no network):

```bash
authrage run examples/spec.json --dry-run
```

Generate a plan skeleton from OpenAPI (no network):

```bash
authrage plan examples/openapi.json -o plan.json
```

Run against an **authorized** target (sends requests):

```bash
authrage run examples/spec.json --send --format console
```

Write a report to a file:

```bash
authrage run examples/spec.json --send --format json --output report.json
```

Fail CI when findings meet a severity threshold (default: `high`):

```bash
authrage run examples/spec.json --send --fail-on high
```

## Exit codes

- `0`: success / no findings at or above `--fail-on`
- `1`: findings at or above `--fail-on`
- `2`: usage/safety error (including refusing to send without `--send`)

## Report formats

- `console` (ASCII-safe)
- `json`
- `markdown`
- `html`
- `sarif`

## Development

Run tests:

```bash
uv run pytest -q
```

## Status

MVP. Expect false positives/negatives. Review findings manually before acting.
