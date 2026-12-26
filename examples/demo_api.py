"""Tiny local demo API with intentional auth issues for AuthRage demos.

Run:
    python examples/demo_api.py
Serves on http://127.0.0.1:8766
"""
from __future__ import annotations

import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

HOST = "127.0.0.1"
PORT = 8766

USERS = {
    "2": {"id": 2, "name": "Bob", "email": "bob@example.test", "role": "user"},
}


def _role_from_auth(header: str | None) -> str | None:
    if not header:
        return None
    if header == "Bearer ADMIN_TOKEN":
        return "admin"
    if header == "Bearer USER_TOKEN":
        return "user"
    return None


class Handler(BaseHTTPRequestHandler):
    def log_message(self, fmt: str, *args: object) -> None:  # silence default stderr logging
        return

    def _send_json(self, status: int, payload: dict) -> None:
        body = json.dumps(payload).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self) -> None:  # noqa: N802 (stdlib name)
        role = _role_from_auth(self.headers.get("Authorization"))
        if self.path.rstrip("/") == "/users/2":
            if role is None:
                self._send_json(401, {"error": "unauthorized"})
                return
            # Intentional BOLA: any authenticated role (including non-admin user)
            # can read user 2's record.
            self._send_json(200, USERS["2"])
            return

        if self.path == "/health":
            self._send_json(200, {"ok": True})
            return

        self._send_json(404, {"error": "not found"})


def serve(host: str = HOST, port: int = PORT) -> ThreadingHTTPServer:
    server = ThreadingHTTPServer((host, port), Handler)
    return server


if __name__ == "__main__":
    server = serve()
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
