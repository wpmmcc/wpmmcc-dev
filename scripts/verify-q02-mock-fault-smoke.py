#!/usr/bin/env python3
"""Q02 · Mock fault-mode smoke for CI Fast.

1. Runs `mock_fault_modes.self_check` (parser + short-circuit helpers).
2. Spins a loopback panel Handler (same wiring as Broker Mock) with
   `WPMMCC_MOCK_FAULT=http_429` and asserts the probe returns 429 before auth logic.
3. Confirms unset env leaves the happy probe path intact (200).

Does NOT claim vendor sandbox canaries or local OCI registry fakes.
local-mock E2E has no vendor HTTP Handler (real cloud-api); fault injection
applies to protocol mocks: external-api + broker panel.
"""

from __future__ import annotations

import json
import os
import sys
import threading
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))

from mock_fault_modes import (  # noqa: E402
    FaultConfig,
    apply_before_handle,
    describe_modes,
    self_check,
)


NO_PROXY = urllib.request.build_opener(urllib.request.ProxyHandler({}))


def _apply_fault_to_handler(handler: BaseHTTPRequestHandler) -> bool:
    """Return True if the request was fully answered by a fault short-circuit."""
    cfg = FaultConfig.from_env()
    if not cfg.modes and cfg.delay_ms <= 0:
        return False
    action = apply_before_handle(cfg)
    if action.short_circuit is None:
        return False
    code, body, headers = action.short_circuit
    handler.send_response(code)
    for k, v in headers.items():
        handler.send_header(k, v)
    handler.send_header("Content-Length", str(len(body)))
    handler.send_header("Connection", "close")
    handler.end_headers()
    if body and handler.command != "HEAD":
        handler.wfile.write(body)
    return True


def start_probe_server() -> tuple[ThreadingHTTPServer, int]:
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, fmt: str, *args: object) -> None:
            return

        def do_GET(self) -> None:
            if _apply_fault_to_handler(self):
                return
            body = json.dumps({"ok": True, "probe": "q02"}).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    srv = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    port = int(srv.server_address[1])
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv, port


def http_get(url: str) -> tuple[int, bytes]:
    req = urllib.request.Request(url, method="GET")
    try:
        with NO_PROXY.open(req, timeout=5) as resp:
            return int(resp.status), resp.read()
    except urllib.error.HTTPError as e:
        return int(e.code), e.read()


def main() -> int:
    print("== Q02 step1: mock_fault_modes self_check ==")
    self_check()

    print("== Q02 step2: loopback Handler + WPMMCC_MOCK_FAULT=http_429 ==")
    prev = os.environ.get("WPMMCC_MOCK_FAULT")
    srv, port = start_probe_server()
    url = f"http://127.0.0.1:{port}/probe"
    try:
        os.environ["WPMMCC_MOCK_FAULT"] = "http_429"
        code, body = http_get(url)
        assert code == 429, f"expected 429 under fault, got {code} body={body!r}"
        assert b"rate_limited" in body or b"http_429" in body, body
        print("  fault http_429 -> 429 OK")

        os.environ.pop("WPMMCC_MOCK_FAULT", None)
        code2, body2 = http_get(url)
        assert code2 == 200, f"expected 200 without fault, got {code2}"
        assert json.loads(body2.decode()).get("ok") is True
        print("  clear fault -> 200 OK")
    finally:
        srv.shutdown()
        if prev is None:
            os.environ.pop("WPMMCC_MOCK_FAULT", None)
        else:
            os.environ["WPMMCC_MOCK_FAULT"] = prev

    cfg = FaultConfig.from_env({"WPMMCC_MOCK_FAULT": "http_500"})
    print("Q02_MOCK_FAULT_SMOKE_OK", describe_modes(cfg))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
