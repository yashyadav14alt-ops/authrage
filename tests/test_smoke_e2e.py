from __future__ import annotations

import importlib.util
import json
import os
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request
from pathlib import Path


REPO_ROOT = Path(__file__).resolve().parents[1]
DEMO_API = REPO_ROOT / "examples" / "demo_api.py"
DEMO_SPEC = REPO_ROOT / "examples" / "demo_spec.json"


def _load_demo_module():
    spec = importlib.util.spec_from_file_location("demo_api", DEMO_API)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _wait_for_server(url: str, timeout: float = 5.0) -> None:
    deadline = time.time() + timeout
    last_err: Exception | None = None
    while time.time() < deadline:
        try:
            req = urllib.request.Request(url, method="GET")
            with urllib.request.urlopen(req, timeout=0.5) as resp:
                resp.read()
            return
        except Exception as e:  # server may be up but return 401; that's fine
            last_err = e
            # If we got an HTTP error, the server is responding.
            if isinstance(e, urllib.error.HTTPError):
                return
            time.sleep(0.05)
    raise RuntimeError(f"demo server did not start: {last_err}")


def test_demo_spec_run_reports_bola_or_bfla():
    demo = _load_demo_module()
    server = demo.serve(demo.HOST, demo.PORT)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        _wait_for_server(f"http://{demo.HOST}:{demo.PORT}/users/2")

        env = os.environ.copy()
        # Ensure local package is importable when running from repo root.
        existing = env.get("PYTHONPATH", "")
        env["PYTHONPATH"] = str(REPO_ROOT) + (os.pathsep + existing if existing else "")

        proc = subprocess.run(
            [
                sys.executable,
                "-m",
                "authrage",
                "run",
                str(DEMO_SPEC),
                "--send",
                "--format",
                "json",
            ],
            cwd=str(REPO_ROOT),
            env=env,
            capture_output=True,
            text=True,
            timeout=30,
        )

        assert proc.returncode == 1, (
            f"expected exit code 1, got {proc.returncode}\n"
            f"stdout:\n{proc.stdout}\n"
            f"stderr:\n{proc.stderr}"
        )

        payload = json.loads(proc.stdout)
        findings = payload.get("findings", [])
        rule_ids = {f.get("rule_id") for f in findings if isinstance(f, dict)}
        assert rule_ids & {"ARZ001", "ARZ002"}, (
            f"expected ARZ001 or ARZ002 finding, got {rule_ids}\n"
            f"findings: {findings}"
        )
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)
