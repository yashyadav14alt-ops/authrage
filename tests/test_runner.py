"""Tests for AuthRage runner using local stdlib http.server."""

from __future__ import annotations

import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from authrage.runner import run_spec


class Handler(BaseHTTPRequestHandler):
    def log_message(self, format, *args):  # noqa: A003
        # silence test output
        return

    def _read_json_body(self):
        length = int(self.headers.get("Content-Length", "0") or 0)
        raw = self.rfile.read(length) if length else b""
        if not raw:
            return None
        try:
            return json.loads(raw.decode("utf-8"))
        except Exception:
            return raw.decode("utf-8", errors="replace")

    def _send(self, status: int, payload: dict | str, headers: dict | None = None):
        body = payload if isinstance(payload, str) else json.dumps(payload)
        data = body.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):  # noqa: N802
        auth = self.headers.get("Authorization", "")
        if self.path == "/public":
            return self._send(200, {"ok": True, "path": self.path})
        if self.path == "/users/1":
            if auth == "Bearer ADMIN":
                return self._send(200, {"id": 1, "name": "Alice", "email": "alice@example.com", "role": "admin-view"})
            if auth == "Bearer USER1":
                return self._send(200, {"id": 1, "name": "Alice", "email": "alice@example.com", "role": "owner"})
            # Missing/other auth: properly denied
            return self._send(401, {"error": "unauthorized"})
        if self.path == "/users/2":
            # vulnerable: returns object regardless of auth
            return self._send(200, {"id": 2, "name": "Bob", "email": "bob@example.com"})
        if self.path == "/admin/stats":
            if auth == "Bearer ADMIN":
                return self._send(200, {"stats": "secret"})
            if auth == "Bearer USER1":
                # BFLA: low-priv user allowed
                return self._send(200, {"stats": "secret"})
            return self._send(403, {"error": "forbidden"})
        if self.path == "/broken":
            if auth == "Bearer USER1":
                return self._send(500, {"error": "internal"})
            if auth == "Bearer ADMIN":
                return self._send(200, {"ok": True})
            return self._send(401, {"error": "unauthorized"})
        if self.path == "/redirect-same":
            self.send_response(302)
            self.send_header("Location", "/public")
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        return self._send(404, {"error": "not found"})

    def do_POST(self):  # noqa: N802
        return self.do_GET()


def _start_server():
    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    port = server.server_address[1]
    return server, thread, port


def _stop_server(server, thread):
    server.shutdown()
    server.server_close()
    thread.join(timeout=2)


def test_run_spec_dry_run_makes_no_network_calls():
    spec = {
        "name": "dry",
        "base_url": "http://127.0.0.1:9",  # unreachable; should not be called
        "roles": {"anon": {"headers": {}}},
        "cases": [
            {
                "id": "c1",
                "method": "GET",
                "path": "/users/1",
                "owner_role": "user",
                "allow_roles": ["user"],
                "deny_roles": ["anon"],
            }
        ],
    }
    responses, findings = run_spec(spec, send=False, timeout=1)
    assert responses == {}
    assert findings == []


def test_run_spec_send_captures_responses_and_finds_missing_auth():
    server, thread, port = _start_server()
    try:
        spec = {
            "name": "local",
            "base_url": f"http://127.0.0.1:{port}",
            "roles": {
                "admin": {"headers": {"Authorization": "Bearer ADMIN"}},
                "user": {"headers": {"Authorization": "Bearer USER1"}},
                "anon": {"headers": {}},
            },
            "cases": [
                {
                    "id": "get-user-2",
                    "method": "GET",
                    "path": "/users/2",
                    "owner_role": "admin",
                    "allow_roles": ["admin"],
                    "deny_roles": ["anon"],
                }
            ],
        }
        responses, findings = run_spec(spec, send=True, timeout=5)
        assert "get-user-2" in responses
        case_resps = responses["get-user-2"]
        assert "anon" in case_resps
        assert "admin" in case_resps
        # response shape
        anon = case_resps["anon"]
        assert anon["status"] == 200
        assert anon["method"] == "GET"
        assert anon["url"].endswith("/users/2")
        assert "body" in anon
        assert isinstance(anon["elapsed_ms"], (int, float))
        assert isinstance(anon["headers"], dict)

        rule_ids = [f["rule_id"] for f in findings]
        assert "ARZ003" in rule_ids
    finally:
        _stop_server(server, thread)


def test_run_spec_detects_bfla_and_idor_signals():
    server, thread, port = _start_server()
    try:
        spec = {
            "name": "local-bfla",
            "base_url": f"http://127.0.0.1:{port}",
            "roles": {
                "admin": {"headers": {"Authorization": "Bearer ADMIN"}},
                "user": {"headers": {"Authorization": "Bearer USER1"}},
                "anon": {"headers": {}},
            },
            "cases": [
                {
                    "id": "admin-stats",
                    "method": "GET",
                    "path": "/admin/stats",
                    "owner_role": "admin",
                    "allow_roles": ["admin"],
                    "deny_roles": ["user", "anon"],
                }
            ],
        }
        responses, findings = run_spec(spec, send=True, timeout=5)
        assert responses["admin-stats"]["user"]["status"] == 200
        rule_ids = [f["rule_id"] for f in findings]
        # user is non-anon denied role getting 2xx => BFLA
        assert "ARZ002" in rule_ids
        # anon gets 2xx? admin/stats returns 403 for anon in our handler, so no ARZ003
        assert "ARZ003" not in rule_ids
        # BOLA/IDOR also plausible since same as owner success
        assert "ARZ001" in rule_ids
    finally:
        _stop_server(server, thread)


def test_run_spec_detects_inconsistent_auth_5xx():
    server, thread, port = _start_server()
    try:
        spec = {
            "name": "local-5xx",
            "base_url": f"http://127.0.0.1:{port}",
            "roles": {
                "admin": {"headers": {"Authorization": "Bearer ADMIN"}},
                "user": {"headers": {"Authorization": "Bearer USER1"}},
                "anon": {"headers": {}},
            },
            "cases": [
                {
                    "id": "broken-case",
                    "method": "GET",
                    "path": "/broken",
                    "owner_role": "admin",
                    "allow_roles": ["admin"],
                    "deny_roles": ["user"],
                }
            ],
        }
        responses, findings = run_spec(spec, send=True, timeout=5)
        assert responses["broken-case"]["user"]["status"] == 500
        rule_ids = [f["rule_id"] for f in findings]
        assert "ARZ004" in rule_ids
    finally:
        _stop_server(server, thread)


def test_run_spec_no_findings_when_properly_denied():
    server, thread, port = _start_server()
    try:
        spec = {
            "name": "safe",
            "base_url": f"http://127.0.0.1:{port}",
            "roles": {
                "admin": {"headers": {"Authorization": "Bearer ADMIN"}},
                "user": {"headers": {"Authorization": "Bearer USER1"}},
                "anon": {"headers": {}},
            },
            "cases": [
                {
                    "id": "safe-user-1",
                    "method": "GET",
                    "path": "/users/1",
                    "owner_role": "user",
                    "allow_roles": ["admin", "user"],
                    "deny_roles": ["anon"],
                }
            ],
        }
        responses, findings = run_spec(spec, send=True, timeout=5)
        assert responses["safe-user-1"]["anon"]["status"] == 401
        access_ids = {"ARZ001", "ARZ002", "ARZ003", "ARZ004"}
        assert not [f for f in findings if f["rule_id"] in access_ids]
    finally:
        _stop_server(server, thread)


def test_run_spec_same_host_redirect_followed():
    server, thread, port = _start_server()
    try:
        spec = {
            "name": "redir",
            "base_url": f"http://127.0.0.1:{port}",
            "roles": {"anon": {"headers": {}}},
            "cases": [
                {
                    "id": "redir-case",
                    "method": "GET",
                    "path": "/redirect-same",
                    "owner_role": "anon",
                    "allow_roles": ["anon"],
                    "deny_roles": [],
                }
            ],
        }
        responses, findings = run_spec(spec, send=True, timeout=5)
        # same-host redirect should be followed to /public
        resp = responses["redir-case"]["anon"]
        assert resp["status"] == 200
        assert "ok" in resp["body"]
    finally:
        _stop_server(server, thread)
