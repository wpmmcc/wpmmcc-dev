#!/usr/bin/env python3
"""Run a durable local official-site stack for desktop dogfooding.

Starts:
  - cloud-api on 127.0.0.1:8787 (SQLite under ./.cloud-data-local)
  - web-portal Vite on 127.0.0.1:5173 (default)

Also prints a short checklist for:
  - free register / sandbox Pro membership
  - admin official template publish
  - desktop local API pairing (WPMMCC_ALLOW_LOCAL_API_URL=1)

Usage:
  python3 scripts/run-local-official-stack.py
  python3 scripts/run-local-official-stack.py --skip-build
  python3 scripts/run-local-official-stack.py --grant-pro creator@example.com
"""

from __future__ import annotations

import argparse
import hashlib
import hmac
import base64
import json
import os
import pathlib
import signal
import subprocess
import sys
import time
import urllib.error
import urllib.request


REPO = pathlib.Path(__file__).resolve().parent.parent
DEFAULT_API = "http://127.0.0.1:8787"
DEFAULT_ADMIN_SECRET = "dev-admin-secret"
DEFAULT_BILLING_HMAC = "mock-billing-hmac"
DATA_DIR = REPO / ".cloud-data-local"


def wait_http(url: str, timeout_s: float = 45.0) -> None:
    deadline = time.time() + timeout_s
    last_err = ""
    while time.time() < deadline:
        try:
            with urllib.request.urlopen(url, timeout=2) as resp:
                if 200 <= resp.status < 500:
                    return
        except Exception as exc:  # noqa: BLE001
            last_err = str(exc)
        time.sleep(0.4)
    raise RuntimeError(f"Timed out waiting for {url}: {last_err}")


def http_json(
    method: str,
    url: str,
    body: dict | None = None,
    headers: dict[str, str] | None = None,
    raw_body: bytes | None = None,
) -> dict:
    raw = raw_body if raw_body is not None else (None if body is None else json.dumps(body).encode("utf-8"))
    req = urllib.request.Request(url, data=raw, method=method)
    if raw is not None:
        req.add_header("Content-Type", "application/json")
    for k, v in (headers or {}).items():
        req.add_header(k, v)
    with urllib.request.urlopen(req, timeout=20) as resp:
        payload = resp.read().decode("utf-8")
        return json.loads(payload) if payload.strip() else {}


def pick_free_port(preferred: int = 5173) -> int:
    import socket

    for port in range(preferred, preferred + 20):
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            try:
                sock.bind(("127.0.0.1", port))
                return port
            except OSError:
                continue
    raise RuntimeError("No free local port for web-portal")


def ensure_binary(skip_build: bool) -> pathlib.Path:
    bin_path = REPO / "target" / "debug" / "wpmmcc-cloud-api"
    if bin_path.is_file() and skip_build:
        return bin_path
    subprocess.run(
        ["cargo", "build", "-p", "wpmmcc-cloud-api"],
        cwd=REPO,
        check=True,
    )
    if not bin_path.is_file():
        raise FileNotFoundError(bin_path)
    return bin_path


def grant_pro(email: str) -> None:
    email = email.strip().lower()
    if not email:
        raise ValueError("email required")
    # Register (ignore if already exists)
    try:
        http_json(
            "POST",
            f"{DEFAULT_API}/v1/auth/register",
            {
                "email": email,
                "password": "password123",
                "device_id": "local-official-stack",
            },
        )
        print(f"[INFO] registered {email}")
    except urllib.error.HTTPError as exc:
        print(f"[INFO] register skipped ({exc.code}) for {email}")

    login = http_json(
        "POST",
        f"{DEFAULT_API}/v1/auth/login",
        {
            "email": email,
            "password": "password123",
            "device_id": "local-official-stack",
        },
    )
    token = login.get("access_token")
    if not isinstance(token, str) or not token:
        raise RuntimeError(f"login failed for {email}: {login}")

    checkout = http_json(
        "POST",
        f"{DEFAULT_API}/v1/billing/checkout",
        {"sku": "membership_annual_15usd", "provider": "sandbox"},
        headers={"Authorization": f"Bearer {token}"},
    )
    order_id = checkout.get("order_id")
    if not isinstance(order_id, str) or not order_id:
        raise RuntimeError(f"checkout failed: {checkout}")

    body = {"order_id": order_id}
    raw = json.dumps(body, separators=(",", ":")).encode("utf-8")
    sig = base64.b64encode(
        hmac.new(DEFAULT_BILLING_HMAC.encode("utf-8"), raw, hashlib.sha256).digest()
    ).decode("ascii")
    http_json(
        "POST",
        f"{DEFAULT_API}/v1/billing/webhook",
        raw_body=raw,
        headers={"X-Billing-Signature": sig},
    )
    me = http_json(
        "GET",
        f"{DEFAULT_API}/v1/me",
        headers={"Authorization": f"Bearer {token}"},
    )
    print(
        "[OK] Pro membership:",
        {
            "email": me.get("email"),
            "is_paid_member": me.get("is_paid_member"),
            "membership_expires_at": me.get("membership_expires_at"),
        },
    )


def main() -> int:
    parser = argparse.ArgumentParser(description="Run local official cloud-api + web-portal stack")
    parser.add_argument("--skip-build", action="store_true")
    parser.add_argument("--no-portal", action="store_true", help="Only start cloud-api")
    parser.add_argument(
        "--grant-pro",
        metavar="EMAIL",
        help="After API is up, register/login and grant sandbox Pro membership",
    )
    parser.add_argument("--api-port", type=int, default=8787)
    args = parser.parse_args()

    api_bin = ensure_binary(args.skip_build)
    DATA_DIR.mkdir(parents=True, exist_ok=True)

    env = os.environ.copy()
    env["WPMMCC_EXPOSE_DEV_TOKENS"] = "1"

    api_cmd = [
        str(api_bin),
        "--listen",
        f"127.0.0.1:{args.api_port}",
        "--data-dir",
        str(DATA_DIR),
        "--admin-secret",
        DEFAULT_ADMIN_SECRET,
        "--billing-hmac-secret",
        DEFAULT_BILLING_HMAC,
    ]
    print("[INFO] starting cloud-api:", " ".join(api_cmd))
    api_proc = subprocess.Popen(api_cmd, cwd=REPO, env=env)

    children: list[subprocess.Popen] = [api_proc]
    portal_proc: subprocess.Popen | None = None

    def shutdown(*_args: object) -> None:
        for p in reversed(children):
            if p.poll() is None:
                p.send_signal(signal.SIGTERM)
        time.sleep(0.4)
        for p in reversed(children):
            if p.poll() is None:
                p.kill()

    signal.signal(signal.SIGINT, lambda *_: (_ for _ in ()).throw(KeyboardInterrupt()))
    signal.signal(signal.SIGTERM, lambda *_: (_ for _ in ()).throw(KeyboardInterrupt()))

    try:
        wait_http(f"http://127.0.0.1:{args.api_port}/health")
        print(f"[OK] cloud-api ready at http://127.0.0.1:{args.api_port}")

        portal_port = None
        if not args.no_portal:
            portal_port = pick_free_port(5173)
            portal_env = env.copy()
            portal_env["VITE_CLOUD_API_URL"] = f"http://127.0.0.1:{args.api_port}"
            portal_cmd = [
                "pnpm",
                "--dir",
                "apps/web-portal",
                "exec",
                "vite",
                "--host",
                "127.0.0.1",
                "--port",
                str(portal_port),
                "--strictPort",
            ]
            print("[INFO] starting web-portal:", " ".join(portal_cmd))
            portal_proc = subprocess.Popen(portal_cmd, cwd=REPO, env=portal_env)
            children.append(portal_proc)
            time.sleep(2.0)
            if portal_proc.poll() is not None:
                print(
                    f"[WARN] web-portal exited early (code={portal_proc.returncode}); "
                    "cloud-api stays up for API/desktop dogfooding"
                )
                portal_proc = None
                portal_port = None
            else:
                print(f"[OK] web-portal launching at http://127.0.0.1:{portal_port}")

        if args.grant_pro:
            grant_pro(args.grant_pro)

        portal_line = (
            f"http://127.0.0.1:{portal_port}"
            if portal_port
            else "(portal not running — use --no-portal or free a Vite port)"
        )
        print(
            f"""
=== Local official stack checklist ===
1) Portal:  {portal_line}
2) API:     http://127.0.0.1:{args.api_port}
3) Admin:   portal admin console, X-Admin-Secret={DEFAULT_ADMIN_SECRET}
4) Pro:     BillingPanel → sandbox channel → membership_annual_15usd
            or: python3 scripts/run-local-official-stack.py --grant-pro creator@example.com
5) Desktop: WPMMCC_ALLOW_LOCAL_API_URL=1
            then in Account page enable custom API → http://127.0.0.1:{args.api_port}
6) Data:    memberships live under ~/.wpmmcc-dev/memberships/<account>/
Ctrl+C to stop.
"""
        )

        while True:
            if api_proc.poll() is not None:
                raise RuntimeError(f"cloud-api exited with code {api_proc.returncode}")
            if portal_proc is not None and portal_proc.poll() is not None:
                print(
                    f"[WARN] web-portal exited (code={portal_proc.returncode}); "
                    "keeping cloud-api running"
                )
                portal_proc = None
            time.sleep(1.0)
    except KeyboardInterrupt:
        print("\n[INFO] stopping local official stack...")
        return 0
    except Exception as exc:  # noqa: BLE001
        print(f"[FAIL] {exc}", file=sys.stderr)
        return 1
    finally:
        shutdown()


if __name__ == "__main__":
    raise SystemExit(main())
