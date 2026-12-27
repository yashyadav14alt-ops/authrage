# AuthRage

[![CI](https://github.com/yashyadav14alt-ops/authrage/actions/workflows/ci.yml/badge.svg)](https://github.com/yashyadav14alt-ops/authrage/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/yashyadav14alt-ops/authrage)](https://github.com/yashyadav14alt-ops/authrage/releases)
[![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)

[![Python](https://img.shields.io/badge/python-3.10%2B-blue)](pyproject.toml)
[![License: MIT](https://img.shields.io/badge/license-MIT-green)](LICENSE)
[![Tests](https://img.shields.io/badge/tests-pytest-brightgreen)](tests/)
[![Deps](https://img.shields.io/badge/deps-stdlib--only-lightgrey)](pyproject.toml)

AuthRage is a small, stdlib-only Python CLI for **authorized** API access-control testing.

It replays **user-provided** requests across roles and reports signals for:

- `ARZ001` BOLA/IDOR (object access-control failures)
- `ARZ002` BFLA (function/role access-control failures)
- `ARZ003` Missing auth
- `ARZ004` Inconsistent auth (unexpected 5xx on denied access)
- `ARZ005` Sensitive ID leakage (heuristic)

## Authorized use only

**Do not use AuthRage against systems you do not own or do not have explicit written permission to test.**

- You are responsible for complying with laws, contracts, and program rules.
- The tool only replays cases you define in a spec. It does not crawl or fuzz.
- Review findings manually before acting; outputs can include false positives/negatives.

## Safe by default

- `run` refuses to send network requests unless you pass `--send`.
- `--dry-run` validates a spec and shows planned cases with **no network traffic**.
- No destructive payloads. No captcha/bot-check bypass.

## Quickstart

Requirements: Python 3.10+ (no third-party runtime dependencies).

### Local demo (safe, localhost)
```bash
python examples/demo_api.py
# in another terminal:
python -m authrage run examples/demo_spec.json --send --format html -o report.html
```

```bash
# from the repo root
uv venv
uv pip install -e .

# validate a spec (no network)
uv run authrage run examples/spec.json --dry-run

# generate a plan skeleton from OpenAPI (no network)
uv run authrage plan examples/openapi.json -o plan.json

# run against an AUTHORIZED target (sends requests)
uv run authrage run examples/spec.json --send --format console
```

If you do not use `uv`, `pip install -e .` in a venv works too.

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

Generate a plan skeleton from a HAR export (no network, auto-detected by extension/content):

```bash
authrage plan capture.har --har -o plan.json
# or: authrage plan capture.har --from har -o plan.json
```

Run against an **authorized** target (sends requests):

```bash
authrage run examples/spec.json --send --format console
```

Write a report to a file (parent directories are created as needed):

```bash
authrage run examples/spec.json --send --format json --output reports/report.json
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

Reports include spec name, target/base URL, mode, and summary counts.


## Free vs Pro

| | Free (MIT) | Pro (Insane) |
|---|---|---|
| Spec-driven role replay (IDOR/BOLA/BFLA) | Yes | Yes |
| OpenAPI/HAR import | Yes | Yes |
| JSON/Markdown/HTML/SARIF reports | Yes | Yes |
| Safe-by-default local/authorized mode | Yes | Yes |
| Auto auth-matrix generation from real traffic | - | Yes |
| Deep object-state diffing / multi-step flows | - | Yes |
| CI policy gates + PR comments | - | Yes |
| Team dashboard / hosted reports | - | Yes |
| Continuous regression monitoring | - | Yes |

**Free CLI stays free (MIT).** Pro is the "insane" tier for teams securing APIs ? contact: yashyadav14alt-ops@users.noreply.github.com.
## Limitations

- MVP: heuristic checks may miss issues or report false positives.
- No crawling, spidering, or endpoint discovery; you define the cases.
- No automatic auth/token acquisition; provide role headers in the spec.
- HAR/OpenAPI planning generates a skeleton - review and edit before use.
- Only HTTP(S) requests defined by the spec are sent (and only with `--send`).

## Development

Run tests:

```bash
uv run pytest -q
```

## Status

MVP. Expect false positives/negatives. Review findings manually before acting.


## Related tools

- [VibeGuard](https://github.com/yashyadav14alt-ops/vibeguard) ? fast static security scanner for vibe-coded projects.
