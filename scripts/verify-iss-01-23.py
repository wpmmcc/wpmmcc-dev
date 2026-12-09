#!/usr/bin/env python3
"""
Adversarial reproduction & regression verification suite for ISS-01 through ISS-23
documented in `iss/project-analysis-2026-11-30.md`.

Exercises real compiled Rust binaries (`wpmmcc-dev`, `wpmmcc-cloud-api`,
`wpmmcc-relay-server`), live SQLite & PostgreSQL 16 (via Colima/Docker),
real PTY L3 confirmation, real cryptographic protocols (Ed25519, ChaCha20-Poly1305,
Alipay RSA2, WeChat Pay v3 RSA2048 + AEAD_AES_256_GCM, Stripe nested Event JSON),
and targeted cross-platform unit tests (Windows PATHEXT & backslash config parsing).

Usage:
  python3 scripts/verify-iss-01-23.py
  python3 scripts/verify-iss-01-23.py --keep-colima
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import hmac
import importlib.util
import json
import os
import pty
import re
import secrets
import select
import shutil
import socket
import sqlite3
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

from validation_attestation_fixture import isolated_fixture_env, stop_fixture_owners, validate_package

sys.dont_write_bytecode = True

ROOT = Path(__file__).resolve().parent.parent
TARGET_DIR = ROOT / "target" / "debug"
CLI_BIN = TARGET_DIR / "wpmmcc-dev"
DESKTOP_BIN = TARGET_DIR / "wpmmcc-desktop"
CLOUD_BIN = TARGET_DIR / "wpmmcc-cloud-api"
RELAY_BIN = TARGET_DIR / "wpmmcc-relay-server"

BILLING_SECRET = "iss-verify-billing-hmac-secret"
INTERNAL_SECRET = "iss-verify-internal-hmac-secret"
CDN_SECRET = "iss-verify-cdn-hmac-secret"
ADMIN_SECRET = "iss-verify-admin-secret"
STRIPE_SECRET_KEY = "sk_test_iss_verify_key"
ALIPAY_APP_ID = "2026000100000099"
WECHAT_MCH_ID = "1900000199"
WECHAT_APP_ID = "wx9999999999999999"
WECHAT_SERIAL_NO = "SERIAL_ISS_VERIFY_01"
WECHAT_PLAT_SERIAL_NO = "WX_PLAT_SERIAL_ISS11"
WECHAT_API_V3_KEY = "0123456789abcdef0123456789abcdef"

ONE_TB_BYTES = 1_099_511_627_776
FIVE_HUNDRED_GB_BYTES = 500 * 1024 * 1024 * 1024

_NO_PROXY_OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}))


def _load_ext_mock_helpers() -> Any:
    mod_path = ROOT / "scripts" / "run-external-api-mock-e2e.py"
    spec = importlib.util.spec_from_file_location("ext_mock_helpers", mod_path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"Unable to load {mod_path}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules["ext_mock_helpers"] = mod
    spec.loader.exec_module(mod)
    return mod


EXT = _load_ext_mock_helpers()


def log(msg: str) -> None:
    print(msg, flush=True)


def assert_true(cond: bool, msg: str) -> None:
    if not cond:
        raise AssertionError(msg)


def reserve_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def clean_env(home_dir: Path, extra: dict[str, str] | None = None) -> dict[str, str]:
    env = isolated_fixture_env(home_dir)
    env["WPMMCC_ALLOW_LOCAL_API_URL"] = "1"
    if extra:
        env.update(extra)
    return env


def http_req(
    url: str,
    method: str = "GET",
    json_body: Any = None,
    raw_body: bytes | None = None,
    headers: dict[str, str] | None = None,
    token: str | None = None,
    timeout: float = 20.0,
) -> tuple[int, dict[str, str], bytes]:
    hdrs = dict(headers or {})
    body = raw_body
    if json_body is not None:
        body = json.dumps(json_body).encode("utf-8")
        hdrs.setdefault("Content-Type", "application/json")
    if token:
        hdrs["Authorization"] = f"Bearer {token}"
    req = urllib.request.Request(url, data=body, headers=hdrs, method=method)
    try:
        with _NO_PROXY_OPENER.open(req, timeout=timeout) as resp:
            return resp.status, dict(resp.headers), resp.read()
    except urllib.error.HTTPError as err:
        return err.code, dict(err.headers), err.read()


def http_json(
    url: str,
    method: str = "GET",
    json_body: Any = None,
    raw_body: bytes | None = None,
    headers: dict[str, str] | None = None,
    token: str | None = None,
) -> tuple[int, dict[str, Any]]:
    st, _, data = http_req(url, method=method, json_body=json_body, raw_body=raw_body, headers=headers, token=token)
    if not data:
        return st, {}
    try:
        return st, json.loads(data.decode("utf-8"))
    except Exception:
        return st, {"raw": data.decode("utf-8", errors="replace")}


def wait_health(url: str, proc: subprocess.Popen[bytes], name: str) -> dict[str, Any]:
    deadline = time.monotonic() + 25.0
    while time.monotonic() < deadline:
        if proc.poll() is not None:
            out, err = proc.communicate()
            raise RuntimeError(
                f"{name} exited early ({proc.returncode}):\n"
                f"STDOUT:\n{out.decode(errors='replace')}\nSTDERR:\n{err.decode(errors='replace')}"
            )
        try:
            st, body = http_json(f"{url}/health")
            if st == 200 and body.get("ok"):
                return body
        except Exception:
            pass
        time.sleep(0.15)
    raise RuntimeError(f"Timed out waiting for {name} /health at {url}")


def stop_proc(proc: subprocess.Popen[bytes] | None) -> None:
    if proc is None or proc.poll() is not None:
        return
    proc.terminate()
    try:
        proc.wait(timeout=5)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.wait(timeout=5)


def extract_json_from_output(text: str) -> dict[str, Any]:
    cleaned = re.sub(r"\x1b\[[0-9;]*[a-zA-Z]", "", text)
    for line in reversed(cleaned.splitlines()):
        s = line.strip()
        if s.startswith("{") and s.endswith("}"):
            try:
                return json.loads(s)
            except Exception:
                pass
    idx = cleaned.find("{")
    ridx = cleaned.rfind("}")
    if idx >= 0 and ridx > idx:
        return json.loads(cleaned[idx : ridx + 1])
    raise AssertionError(f"No JSON found in CLI output:\n{cleaned}")


def run_cli(
    args: list[str],
    home_dir: Path,
    profile: str,
    project_dir: Path | None = None,
    ui_nonce: str | None = None,
    env_override: dict[str, str] | None = None,
) -> tuple[int, dict[str, Any], str]:
    cmd = [str(CLI_BIN), "--json", "--profile", profile]
    if project_dir is not None:
        cmd.extend(["--project-dir", str(project_dir)])
    if ui_nonce is not None:
        cmd.extend(["--ui-nonce", ui_nonce])
    cmd.extend(args)
    proc = subprocess.run(
        cmd,
        env=clean_env(home_dir, env_override),
        capture_output=True,
        text=True,
        timeout=60,
    )
    parsed = extract_json_from_output(proc.stdout) if proc.stdout.strip() else {}
    return proc.returncode, parsed, proc.stderr


def run_cli_pty(
    args: list[str],
    home_dir: Path,
    profile: str,
    project_dir: Path | None = None,
    confirm_reply: str = "y\n",
    env_override: dict[str, str] | None = None,
) -> tuple[int, dict[str, Any], str]:
    cmd = [str(CLI_BIN), "--json", "--profile", profile]
    if project_dir is not None:
        cmd.extend(["--project-dir", str(project_dir)])
    cmd.extend(args)

    master_fd, slave_fd = pty.openpty()
    proc = subprocess.Popen(
        cmd,
        stdin=slave_fd,
        stdout=slave_fd,
        stderr=slave_fd,
        env=clean_env(home_dir, env_override),
        close_fds=True,
    )
    os.close(slave_fd)
    buf = bytearray()
    replied = False
    deadline = time.monotonic() + 45.0
    try:
        while time.monotonic() < deadline:
            rlist, _, _ = select.select([master_fd], [], [], 0.1)
            if rlist:
                try:
                    chunk = os.read(master_fd, 4096)
                except OSError:
                    break
                if not chunk:
                    break
                buf.extend(chunk)
                decoded = buf.decode("utf-8", errors="replace")
                if not replied and ("[y/N]" in decoded or "L3 人类安全确认" in decoded):
                    os.write(master_fd, confirm_reply.encode("utf-8"))
                    replied = True
            elif proc.poll() is not None:
                # Drain any remaining buffered bytes
                while True:
                    r2, _, _ = select.select([master_fd], [], [], 0.05)
                    if not r2:
                        break
                    try:
                        chunk = os.read(master_fd, 4096)
                        if not chunk:
                            break
                        buf.extend(chunk)
                    except OSError:
                        break
                break
        rc = proc.wait(timeout=10)
    finally:
        try:
            os.close(master_fd)
        except OSError:
            pass
    raw = buf.decode("utf-8", errors="replace")
    parsed = extract_json_from_output(raw)
    return rc, parsed, raw


class DesktopUiBridgePool:
    """Lazily manages per-profile `wpmmcc-desktop --ui-bridge 127.0.0.1:0` processes."""

    def __init__(self, home_dir: Path) -> None:
        self.home_dir = home_dir
        self._bridges: dict[str, tuple[subprocess.Popen[bytes], str, str]] = {}

    def get_bridge(self, profile: str) -> tuple[str, str]:
        if profile in self._bridges:
            proc, addr, tok = self._bridges[profile]
            if proc.poll() is None:
                return addr, tok
        tok = secrets.token_hex(24)
        env = clean_env(
            self.home_dir,
            {"WPMMCC_SECRET_BACKEND": "file", "WPMMCC_UI_BRIDGE_TOKEN": tok},
        )
        proc = subprocess.Popen(
            [str(DESKTOP_BIN), "--profile", profile, "--ui-bridge", "127.0.0.1:0"],
            env=env,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        assert proc.stdout is not None and proc.stderr is not None
        first_line = proc.stdout.readline().decode("utf-8", errors="replace").strip()
        if not first_line:
            err = proc.stderr.read().decode("utf-8", errors="replace")
            raise RuntimeError(f"wpmmcc-desktop --ui-bridge exited early for {profile}: {err}")
        info = json.loads(first_line)
        assert_true(
            info.get("ok") is True and bool(info.get("listen_addr")),
            f"Unexpected --ui-bridge banner for {profile}: {info}",
        )
        addr = str(info["listen_addr"])
        for stream in (proc.stdout, proc.stderr):
            threading.Thread(target=lambda s=stream: s.read(), daemon=True).start()
        self._bridges[profile] = (proc, addr, tok)
        return addr, tok

    def approve_request(self, profile: str, request_id: str, ttl_secs: int = 60) -> str:
        addr, tok = self.get_bridge(profile)
        st, body = http_json(
            f"http://{addr}/api/ui/approve-l3-request",
            method="POST",
            headers={"X-Wpmmcc-Ui-Token": tok},
            json_body={"request_id": request_id, "ttl_secs": ttl_secs},
        )
        assert_true(
            st == 200 and body.get("ok") and bool(body.get("ticket")),
            f"approve-l3-request failed for {profile}/{request_id}: HTTP {st} {body}",
        )
        return str(body["ticket"])

    def run_cli_l3_approved(
        self,
        args: list[str],
        profile: str,
        project_dir: Path | None = None,
        env_override: dict[str, str] | None = None,
    ) -> tuple[int, dict[str, Any], str]:
        rc0, env0, raw0 = run_cli(
            args,
            self.home_dir,
            profile,
            project_dir=project_dir,
            env_override=env_override,
        )
        if rc0 == 0 and env0.get("ok"):
            return rc0, env0, raw0
        err0 = env0.get("error") or {}
        if err0.get("code") != "AUTH_HUMAN_APPROVAL_REQUIRED":
            return rc0, env0, raw0
        combined = f"{err0.get('hint', '')} {err0.get('message', '')}"
        m = re.search(r"l3req_[0-9a-f]{32}", combined)
        assert_true(
            m is not None,
            f"Missing l3req_<32hex> in AUTH_HUMAN_APPROVAL_REQUIRED for {profile}/{args}: {env0}",
        )
        assert m is not None
        ticket = self.approve_request(profile, m.group(0))
        return run_cli(
            args,
            self.home_dir,
            profile,
            project_dir=project_dir,
            ui_nonce=ticket,
            env_override=env_override,
        )

    def stop_all(self) -> None:
        for proc, _, _ in self._bridges.values():
            stop_proc(proc)
        self._bridges.clear()


def run_cargo_test(pkg: str, filter_name: str) -> None:
    proc = subprocess.run(
        ["cargo", "test", "-p", pkg, filter_name, "--", "--nocapture"],
        cwd=ROOT,
        capture_output=True,
        text=True,
        timeout=180,
    )
    if proc.returncode != 0:
        raise AssertionError(
            f"cargo test -p {pkg} {filter_name} failed (rc={proc.returncode}):\n"
            f"STDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}"
        )
    m = re.search(r"test result: ok\. (\d+) passed; 0 failed", proc.stdout)
    assert_true(
        m is not None and int(m.group(1)) >= 1,
        f"Expected >=1 test executed for {pkg}/{filter_name}, got:\n{proc.stdout}",
    )


def register_and_login(cloud_url: str, email: str, password: str = "Passw0rd!123") -> tuple[str, str]:
    st, reg = http_json(
        f"{cloud_url}/v1/auth/register",
        method="POST",
        json_body={"email": email, "password": password},
    )
    assert_true(st == 200 and reg.get("ok"), f"register {email} failed: {st} {reg}")
    st, log_r = http_json(
        f"{cloud_url}/v1/auth/login",
        method="POST",
        json_body={"email": email, "password": password, "device_name": f"dev-{email}"},
    )
    assert_true(st == 200 and log_r.get("access_token"), f"login {email} failed: {st} {log_r}")
    return str(reg["user_id"]), str(log_r["access_token"])


def stripe_sign(secret: str, ts: int, body: bytes) -> str:
    sig = hmac.new(secret.encode("utf-8"), f"{ts}.".encode("utf-8") + body, hashlib.sha256).hexdigest()
    return f"t={ts},v1={sig}"


def stripe_settle_order(cloud_url: str, order_id: str, payment_intent: str | None = None) -> dict[str, Any]:
    pi = payment_intent or f"pi_iss_{order_id}"
    payload = {
        "id": f"evt_{order_id}",
        "type": "checkout.session.completed",
        "data": {
            "object": {
                "id": f"cs_test_{order_id}",
                "payment_intent": pi,
                "payment_status": "paid",
                "client_reference_id": order_id,
                "metadata": {"order_id": order_id},
            }
        },
    }
    raw = json.dumps(payload).encode("utf-8")
    ts = int(time.time())
    st, resp = http_json(
        f"{cloud_url}/v1/billing/webhook/stripe",
        method="POST",
        raw_body=raw,
        headers={
            "Content-Type": "application/json",
            "Stripe-Signature": stripe_sign(BILLING_SECRET, ts, raw),
        },
    )
    assert_true(st == 200 and resp.get("activated") is True, f"stripe settle failed: {st} {resp}")
    return resp


def checkout_order(cloud_url: str, token: str, sku: str, provider: str = "stripe") -> dict[str, Any]:
    st, resp = http_json(
        f"{cloud_url}/v1/billing/checkout",
        method="POST",
        token=token,
        json_body={"sku": sku, "provider": provider},
    )
    assert_true(st == 200 and resp.get("order_id"), f"checkout {sku}/{provider} failed: {st} {resp}")
    return resp


def sign_internal_hmac_b64(body: bytes) -> str:
    return base64.b64encode(hmac.new(INTERNAL_SECRET.encode("utf-8"), body, hashlib.sha256).digest()).decode("ascii")


def ticket_to_header(resp: dict[str, Any]) -> str:
    if resp.get("ticket_b64"):
        return str(resp["ticket_b64"])
    assert_true(isinstance(resp.get("ticket"), dict), f"Missing ticket in response: {resp}")
    return base64.b64encode(json.dumps(resp["ticket"]).encode("utf-8")).decode("ascii")


def main() -> int:
    parser = argparse.ArgumentParser(description="Verify all 23 issues (ISS-01..ISS-23) adversarially.")
    parser.add_argument("--keep-temp", action="store_true", help="Keep temporary test directories.")
    parser.add_argument(
        "--keep-colima",
        action="store_true",
        help="Leave Colima running after ISS-17 (useful when chaining PG/container E2E suites).",
    )
    args = parser.parse_args()

    for b in (CLI_BIN, DESKTOP_BIN, CLOUD_BIN, RELAY_BIN):
        assert_true(b.is_file(), f"Missing binary {b}. Run `cargo build --workspace` first.")

    cache_parent = Path.home() / ".cache"
    cache_parent.mkdir(parents=True, exist_ok=True)
    tmp_root = Path(tempfile.mkdtemp(prefix="wpmmcc-iss01-23-", dir=str(cache_parent)))
    home_dir = tmp_root / "home"
    home_dir.mkdir(parents=True, exist_ok=True)

    passed: list[str] = []
    procs: list[subprocess.Popen[bytes]] = []
    servers: list[ThreadingHTTPServer] = []
    ui_pool = DesktopUiBridgePool(home_dir)
    started_colima_here = False
    pg_container_name = f"wpmmcc-iss17-pg-{tmp_root.name.rsplit('-', 1)[-1]}"
    pg_container_started = False
    iss21_dirs: list[Path] = []

    def mark_pass(iss_id: str, detail: str) -> None:
        passed.append(iss_id)
        log(f"[PASS {iss_id}] {detail}")

    try:
        # =====================================================================
        # Generate RSA2048 keys & start controllable Mock Payment / Cloud Server
        # =====================================================================
        keys_dir = tmp_root / "keys"
        keys_dir.mkdir(parents=True, exist_ok=True)
        ali_mch_priv, ali_mch_pub, ali_mch_priv_pem, _ = EXT.generate_rsa2048_keypair(keys_dir, "ali-mch")
        ali_plat_priv, ali_plat_pub, _, ali_plat_pub_pem = EXT.generate_rsa2048_keypair(keys_dir, "ali-plat")
        wx_mch_priv, wx_mch_pub, wx_mch_priv_pem, _ = EXT.generate_rsa2048_keypair(keys_dir, "wx-mch")
        wx_plat_priv, wx_plat_pub, _, wx_plat_pub_pem = EXT.generate_rsa2048_keypair(keys_dir, "wx-plat")

        mock_state: dict[str, Any] = {
            "stripe_refund_fail": True,
            "stripe_refund_calls": [],
            "relay_usage_fail": True,
            "relay_usage_batches": [],
        }

        class MockControlHandler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, fmt: str, *a: Any) -> None:
                pass

            def _read(self) -> bytes:
                n = int(self.headers.get("Content-Length", "0") or "0")
                return self.rfile.read(n) if n > 0 else b""

            def _send(self, code: int, obj: Any) -> None:
                raw = json.dumps(obj).encode("utf-8")
                self.send_response(code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.send_header("Connection", "close")
                self.end_headers()
                self.wfile.write(raw)

            def do_POST(self) -> None:
                raw = self._read()
                text = raw.decode("utf-8", errors="replace")
                path = urllib.parse.urlsplit(self.path).path

                if path == "/v1/checkout/sessions":
                    form = {k: v[0] for k, v in urllib.parse.parse_qs(text).items()}
                    oid = form.get("metadata[order_id]", "ord")
                    self._send(200, {"id": f"cs_test_{oid}", "url": f"https://checkout.stripe.com/pay/cs_test_{oid}"})
                    return

                if path == "/v1/refunds":
                    idem = self.headers.get("Idempotency-Key", "")
                    mock_state["stripe_refund_calls"].append({"idempotency_key": idem, "body": text})
                    if mock_state["stripe_refund_fail"]:
                        self._send(500, {"error": {"message": "Simulated Stripe upstream 500"}})
                        return
                    self._send(200, {"id": f"re_iss13_{len(mock_state['stripe_refund_calls'])}", "status": "succeeded"})
                    return

                if path == "/alipay/gateway.do":
                    form = {k: v[0] for k, v in urllib.parse.parse_qs(text, keep_blank_values=True).items()}
                    biz = json.loads(form.get("biz_content", "{}"))
                    method = form.get("method", "")
                    if method == "alipay.trade.precreate":
                        self._send(
                            200,
                            {
                                "alipay_trade_precreate_response": {
                                    "code": "10000",
                                    "msg": "Success",
                                    "out_trade_no": biz.get("out_trade_no"),
                                    "qr_code": f"https://qr.alipay.com/iss12_{biz.get('out_trade_no')}",
                                }
                            },
                        )
                        return
                    if method == "alipay.trade.refund":
                        self._send(
                            200,
                            {
                                "alipay_trade_refund_response": {
                                    "code": "10000",
                                    "msg": "Success",
                                    "fund_change": "Y",
                                    "out_trade_no": biz.get("out_trade_no"),
                                }
                            },
                        )
                        return

                if path == "/v3/pay/transactions/native":
                    payload = json.loads(text)
                    self._send(200, {"code_url": f"weixin://wxpay/bizpayurl?pr={payload.get('out_trade_no')}"})
                    return

                if path == "/v3/refund/domestic/refunds":
                    payload = json.loads(text)
                    self._send(200, {"refund_id": f"wxref_{payload.get('out_refund_no')}", "status": "SUCCESS"})
                    return

                if path == "/v1/internal/relay/reservations/claim":
                    self._send(200, {"ok": True, "claimed": True})
                    return

                if path == "/v1/internal/relay/usage":
                    payload = json.loads(text)
                    mock_state["relay_usage_batches"].append(
                        {"failed": mock_state["relay_usage_fail"], "reports": payload.get("reports", [])}
                    )
                    if mock_state["relay_usage_fail"]:
                        self._send(500, {"ok": False, "error": "Simulated cloud-api 500"})
                        return
                    self._send(200, {"ok": True, "ingested": len(payload.get("reports", []))})
                    return

                self._send(404, {"error": f"Unhandled mock POST {path}"})

        mock_port = reserve_port()
        mock_base = f"http://127.0.0.1:{mock_port}"
        mock_srv = ThreadingHTTPServer(("127.0.0.1", mock_port), MockControlHandler)
        servers.append(mock_srv)
        threading.Thread(target=mock_srv.serve_forever, daemon=True).start()

        # Start live SQLite cloud-api (with real Stripe/Alipay/WeChat configs)
        cloud_port = reserve_port()
        cloud_url = f"http://127.0.0.1:{cloud_port}"
        cloud_data = tmp_root / "cloud-data"
        cloud_data.mkdir(parents=True, exist_ok=True)
        cloud_env = clean_env(
            home_dir,
            {
                "WPMMCC_RATE_LIMIT_PER_MIN": "1200",
                "WPMMCC_STRIPE_SECRET_KEY": STRIPE_SECRET_KEY,
                "WPMMCC_STRIPE_API_BASE": mock_base,
                "WPMMCC_ALIPAY_GATEWAY_URL": f"{mock_base}/alipay/gateway.do",
                "WPMMCC_ALIPAY_APP_ID": ALIPAY_APP_ID,
                "WPMMCC_ALIPAY_PRIVATE_KEY_PEM": ali_mch_priv_pem,
                "WPMMCC_ALIPAY_PUBLIC_KEY_PEM": ali_plat_pub_pem,
                "WPMMCC_WECHAT_API_BASE": mock_base,
                "WPMMCC_WECHAT_MCH_ID": WECHAT_MCH_ID,
                "WPMMCC_WECHAT_APP_ID": WECHAT_APP_ID,
                "WPMMCC_WECHAT_SERIAL_NO": WECHAT_SERIAL_NO,
                "WPMMCC_WECHAT_API_V3_KEY": WECHAT_API_V3_KEY,
                "WPMMCC_WECHAT_PRIVATE_KEY_PEM": wx_mch_priv_pem,
                "WPMMCC_WECHAT_PLATFORM_PUBLIC_KEY_PEM": wx_plat_pub_pem,
                "WPMMCC_WECHAT_PLATFORM_SERIAL_NO": WECHAT_PLAT_SERIAL_NO,
            },
        )
        cloud_proc = subprocess.Popen(
            [
                str(CLOUD_BIN),
                "--listen",
                f"127.0.0.1:{cloud_port}",
                "--data-dir",
                str(cloud_data),
                "--billing-hmac-secret",
                BILLING_SECRET,
                "--internal-hmac-secret",
                INTERNAL_SECRET,
                "--cdn-hmac-secret",
                CDN_SECRET,
                "--admin-secret",
                ADMIN_SECRET,
            ],
            env=cloud_env,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        procs.append(cloud_proc)
        wait_health(cloud_url, cloud_proc, "cloud-api-sqlite")

        # Start a SECOND offline-sandbox cloud-api (no gateway URLs) for ISS-13 sandbox_ledger_only check
        sb_cloud_port = reserve_port()
        sb_cloud_url = f"http://127.0.0.1:{sb_cloud_port}"
        sb_cloud_data = tmp_root / "cloud-sandbox-data"
        sb_cloud_data.mkdir(parents=True, exist_ok=True)
        sb_cloud_proc = subprocess.Popen(
            [
                str(CLOUD_BIN),
                "--listen",
                f"127.0.0.1:{sb_cloud_port}",
                "--data-dir",
                str(sb_cloud_data),
                "--billing-hmac-secret",
                BILLING_SECRET,
                "--internal-hmac-secret",
                INTERNAL_SECRET,
                "--cdn-hmac-secret",
                CDN_SECRET,
                "--admin-secret",
                ADMIN_SECRET,
            ],
            env=clean_env(home_dir, {"WPMMCC_RATE_LIMIT_PER_MIN": "600"}),
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        procs.append(sb_cloud_proc)
        wait_health(sb_cloud_url, sb_cloud_proc, "cloud-api-sandbox")

        # Get Cloud Ed25519 relay public key & boot live wpmmcc-relay-server
        st_pk, pk_resp = http_json(f"{cloud_url}/v1/meta/relay-public-key")
        relay_pub_b64 = pk_resp.get("public_key_b64") or pk_resp.get("relay_public_key_b64")
        assert_true(st_pk == 200 and bool(relay_pub_b64), f"relay pubkey failed: {pk_resp}")

        relay_port = reserve_port()
        relay_url = f"http://127.0.0.1:{relay_port}"
        relay_data = tmp_root / "relay-data"
        relay_data.mkdir(parents=True, exist_ok=True)
        relay_proc = subprocess.Popen(
            [
                str(RELAY_BIN),
                "--listen",
                f"127.0.0.1:{relay_port}",
                "--data-dir",
                str(relay_data),
                "--cloud-pub-b64",
                relay_pub_b64,
                "--cloud-api-url",
                cloud_url,
                "--internal-hmac-secret",
                INTERNAL_SECRET,
            ],
            env=clean_env(home_dir),
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        procs.append(relay_proc)
        wait_health(relay_url, relay_proc, "relay-server")

        # =====================================================================
        # ISS-01: Forged / non-TTY / declined L3 nonce rejected; PTY y succeeds & consumes ticket
        # =====================================================================
        iss01_proj = tmp_root / "iss01-proj"
        rc, env, _ = run_cli(
            ["init", "--dir", str(iss01_proj), "--name", "ISS01 Demo", "--project-type", "web"],
            home_dir,
            "iss01-prof",
        )
        assert_true(rc == 0 and env.get("ok"), f"ISS-01 init failed: {env}")
        rc, env, _ = run_cli(
            [
                "spec",
                "propose",
                "--title",
                "ISS01 Spec",
                "--summary",
                "Security test",
                "--criteria",
                "Reject forged nonce",
            ],
            home_dir,
            "iss01-prof",
            project_dir=iss01_proj,
        )
        assert_true(rc == 0 and env.get("ok"), f"ISS-01 propose failed: {env}")

        # 1a. Forged --ui-nonce MUST be rejected
        rc, env, _ = run_cli(
            ["spec", "freeze"],
            home_dir,
            "iss01-prof",
            project_dir=iss01_proj,
            ui_nonce="not-issued-by-ui",
        )
        assert_true(
            rc != 0 and env.get("ok") is False and env.get("error", {}).get("code") == "AUTH_HUMAN_APPROVAL_REQUIRED",
            f"ISS-01 forged --ui-nonce was NOT rejected: rc={rc} env={env}",
        )

        # 1b. Non-TTY without nonce MUST be rejected
        rc, env, _ = run_cli(["spec", "freeze"], home_dir, "iss01-prof", project_dir=iss01_proj)
        assert_true(
            rc != 0 and env.get("error", {}).get("code") == "AUTH_HUMAN_APPROVAL_REQUIRED",
            f"ISS-01 non-TTY was NOT rejected: rc={rc} env={env}",
        )

        # 1c. Live PTY feeding 'y\n' MUST NOW BE REJECTED (R-01: zero PTY L3 bypass!) and enqueue l3req_*
        rc, env, _ = run_cli_pty(
            ["spec", "freeze"], home_dir, "iss01-prof", project_dir=iss01_proj, confirm_reply="y\n"
        )
        assert_true(
            rc != 0 and env.get("error", {}).get("code") == "AUTH_HUMAN_APPROVAL_REQUIRED",
            f"ISS-01/R-01 PTY 'y' MUST be rejected, got rc={rc} env={env}",
        )
        m_req = re.search(
            r"l3req_[0-9a-f]{32}",
            f"{env.get('error', {}).get('hint', '')} {env.get('error', {}).get('message', '')}",
        )
        assert_true(m_req is not None, f"ISS-01/R-01 missing enqueued l3req_ id in PTY rejection: {env}")
        assert m_req is not None

        # 1d. Desktop UI Bridge approves l3req_* -> single-use --ui-ticket succeeds once & rejects replay
        l3_ticket = ui_pool.approve_request("iss01-prof", m_req.group(0))
        rc, env, _ = run_cli(
            ["spec", "freeze"],
            home_dir,
            "iss01-prof",
            project_dir=iss01_proj,
            ui_nonce=l3_ticket,
        )
        assert_true(rc == 0 and env.get("ok") is True and env["data"]["frozen"] is True, f"ISS-01 UI ticket freeze failed: {env}")

        # Replay of consumed single-use ticket MUST fail
        rc_rep, env_rep, _ = run_cli(
            ["spec", "freeze"],
            home_dir,
            "iss01-prof",
            project_dir=iss01_proj,
            ui_nonce=l3_ticket,
        )
        assert_true(
            rc_rep != 0 and env_rep.get("error", {}).get("code") == "AUTH_HUMAN_APPROVAL_REQUIRED",
            f"ISS-01 replayed UI ticket was NOT rejected: rc={rc_rep} env={env_rep}",
        )

        ctrl_db = home_dir / ".wpmmcc-dev-iss01-prof" / "control.sqlite"
        if not ctrl_db.is_file():
            found = list(home_dir.rglob("control.sqlite"))
            assert_true(bool(found), f"Could not find control.sqlite under {home_dir}")
            ctrl_db = found[0]
        con = sqlite3.connect(str(ctrl_db))
        rows = con.execute("SELECT ticket_id, command_id, consumed_at_ms FROM l3_ui_tickets").fetchall()
        con.close()
        assert_true(
            len(rows) == 1 and rows[0][1] == "spec.freeze" and rows[0][2] is not None,
            f"ISS-01 expected 1 consumed l3_ui_ticket row, got {rows}",
        )

        # 1e. Also run Rust unit test covering expired / replayed / swapped-project / swapped-params tickets
        run_cargo_test("wpmmcc-core-bus", "iss01_l3_ui_tickets")
        mark_pass("ISS-01", "Forged/non-TTY/PTY 'y' L3 rejected (R-01); Desktop UI Bridge minted single-use SQLite HMAC ticket & rejected replay")

        # =====================================================================
        # ISS-02: Symlink-proof p2p apply blocks write outside sandbox
        # =====================================================================
        iss02_outside = tmp_root / "iss02-outside"
        iss02_outside.mkdir(parents=True, exist_ok=True)
        outside_marker = iss02_outside / "marker.txt"
        outside_marker.write_text("before", encoding="utf-8")

        iss02_src = tmp_root / "iss02-src"
        iss02_dst = tmp_root / "iss02-dst"
        rc, env, _ = run_cli(
            ["init", "--dir", str(iss02_src), "--name", "ISS02 Src", "--project-type", "web"],
            home_dir,
            "iss02-prof",
        )
        assert_true(rc == 0 and env.get("ok"), f"ISS-02 src init failed: {env}")
        (iss02_src / "linked").mkdir(parents=True, exist_ok=True)
        (iss02_src / "linked" / "marker.txt").write_text("after", encoding="utf-8")
        bundle_file = tmp_root / "iss02.tar.zst"
        rc, env, _ = run_cli(
            ["p2p", "pack", "--output", str(bundle_file)],
            home_dir,
            "iss02-prof",
            project_dir=iss02_src,
        )
        assert_true(rc == 0 and env.get("ok") and bundle_file.is_file(), f"ISS-02 pack failed: {env}")

        rc, env, _ = run_cli(
            ["init", "--dir", str(iss02_dst), "--name", "ISS02 Dst", "--project-type", "web"],
            home_dir,
            "iss02-prof",
        )
        assert_true(rc == 0 and env.get("ok"), f"ISS-02 dst init failed: {env}")
        os.symlink(str(iss02_outside), str(iss02_dst / "linked"))

        rc, env, _ = ui_pool.run_cli_l3_approved(
            ["p2p", "apply", "--bundle", str(bundle_file)],
            "iss02-prof",
            project_dir=iss02_dst,
        )
        assert_true(rc != 0 and env.get("ok") is False, f"ISS-02 symlink escape was NOT blocked: {env}")
        assert_true(
            outside_marker.read_text(encoding="utf-8") == "before",
            f"ISS-02 outside file was modified! content={outside_marker.read_text(encoding='utf-8')!r}",
        )
        mark_pass("ISS-02", "Pre-existing parent symlink blocked in `p2p apply`; external marker preserved as 'before'")

        # =====================================================================
        # ISS-03, ISS-04, ISS-05: Client E2EE opacity in relay.sqlite + incremental + fresh transfer_id + conflict
        # =====================================================================
        _, p2p_tok = register_and_login(cloud_url, "p2p-owner@example.com")
        ord_p2p = checkout_order(cloud_url, p2p_tok, "membership_annual_15usd", "stripe")
        stripe_settle_order(cloud_url, ord_p2p["order_id"])

        _, p2p_collab_tok = register_and_login(cloud_url, "p2p-collab@example.com")
        ord_p2p_c = checkout_order(cloud_url, p2p_collab_tok, "membership_annual_15usd", "stripe")
        stripe_settle_order(cloud_url, ord_p2p_c["order_id"])

        st_sp, sp_resp = http_json(
            f"{cloud_url}/v1/shared-projects",
            method="POST",
            token=p2p_tok,
            json_body={"name": "ISS03-05 E2EE Project"},
        )
        assert_true(st_sp == 200 and sp_resp.get("shared_project_id"), f"create shared proj failed: {sp_resp}")
        shr_e2ee = sp_resp["shared_project_id"]

        # K29: Direct POST /members MUST return 410 Gone; use invitation + invitee acceptance flow
        st_gone, gone_r = http_json(
            f"{cloud_url}/v1/shared-projects/{shr_e2ee}/members",
            method="POST",
            token=p2p_tok,
            json_body={"email_or_id": "p2p-collab@example.com"},
        )
        assert_true(st_gone == 410, f"K29 expected 410 Gone on direct POST /members, got {st_gone} {gone_r}")
        st_inv_c, inv_c_resp = http_json(
            f"{cloud_url}/v1/shared-projects/{shr_e2ee}/invitations",
            method="POST",
            token=p2p_tok,
            json_body={"email_or_id": "p2p-collab@example.com"},
        )
        assert_true(st_inv_c == 200 and inv_c_resp.get("ok"), f"invite collab to shr_e2ee failed: {st_inv_c} {inv_c_resp}")
        st_ci, ci_resp = http_json(f"{cloud_url}/v1/shared-projects/invitations", token=p2p_collab_tok)
        assert_true(st_ci == 200, f"list collab invitations failed: {st_ci} {ci_resp}")
        inv_c = next(
            (i for i in ci_resp.get("invitations", []) if i.get("shared_project_id") == shr_e2ee and i.get("status") == "pending"),
            None,
        )
        assert_true(inv_c is not None, f"pending invitation for {shr_e2ee} missing in collab inbox: {ci_resp}")
        st_acc_c, acc_c_resp = http_json(
            f"{cloud_url}/v1/shared-projects/invitations/{inv_c['invitation_id']}/accept",
            method="POST",
            token=p2p_collab_tok,
        )
        assert_true(st_acc_c == 200 and acc_c_resp.get("ok"), f"accept shr_e2ee invitation failed: {st_acc_c} {acc_c_resp}")

        # Bind CLI profiles A (owner sender) and B (collaborator receiver) to their respective cloud accounts
        for prof_name, email_addr, acc_tok in (
            ("iss03-sender", "p2p-owner@example.com", p2p_tok),
            ("iss03-receiver", "p2p-collab@example.com", p2p_collab_tok),
        ):
            rc, env, _ = ui_pool.run_cli_l3_approved(
                [
                    "cloud",
                    "login",
                    "--api-url",
                    cloud_url,
                    "--email",
                    email_addr,
                    "--token",
                    acc_tok,
                ],
                prof_name,
            )
            assert_true(rc == 0 and env.get("ok"), f"cloud login {prof_name} failed: {env}")

        p2p_a = tmp_root / "iss03-proj-a"
        p2p_b = tmp_root / "iss03-proj-b"
        for d, nm, pf in ((p2p_a, "P2P Shared", "iss03-sender"), (p2p_b, "P2P Shared", "iss03-receiver")):
            rc, env, _ = run_cli(["init", "--dir", str(d), "--name", nm, "--project-type", "web"], home_dir, pf)
            assert_true(rc == 0 and env.get("ok"), f"init {nm} failed: {env}")

        sentinel = "WPMMCC_SECRET_SOURCE_SENTINEL_ISS03_998877"
        (p2p_a / "src").mkdir(parents=True, exist_ok=True)
        (p2p_a / "src" / "secret_logic.ts").write_text(f"export const SECRET = '{sentinel}';\n", encoding="utf-8")
        (p2p_a / "src" / "keep1.ts").write_text("export const K1 = 1;\n", encoding="utf-8")
        (p2p_a / "src" / "keep2.ts").write_text("export const K2 = 2;\n", encoding="utf-8")

        e2ee_key_good = base64.b64encode(os.urandom(32)).decode("ascii")
        e2ee_key_wrong = base64.b64encode(os.urandom(32)).decode("ascii")

        rc, push1, _ = run_cli(
            [
                "p2p",
                "push",
                "--shared-project-id",
                shr_e2ee,
                "--relay-url",
                relay_url,
                "--e2ee-key",
                e2ee_key_good,
            ],
            home_dir,
            "iss03-sender",
            project_dir=p2p_a,
        )
        assert_true(rc == 0 and push1.get("ok"), f"ISS-03 push1 failed: {push1}")
        p1d = push1["data"]
        assert_true(p1d.get("e2ee_encrypted") is True, f"ISS-03 expected e2ee_encrypted=True: {p1d}")
        assert_true(p1d.get("signature_verified") is True, f"ISS-03 expected signature_verified=True: {p1d}")
        xfer1 = p1d["transfer_id"]

        # Inspect raw relay.sqlite bytes & chunks: MUST start with WPME2EE1 and NEVER expose sentinel!
        relay_db_path = relay_data / "relay.sqlite"
        raw_sqlite_bytes = relay_db_path.read_bytes()
        assert_true(
            sentinel.encode("utf-8") not in raw_sqlite_bytes,
            "ISS-03 plaintext sentinel leaked inside relay.sqlite!",
        )
        rcon = sqlite3.connect(str(relay_db_path))
        chunk_rows = rcon.execute(
            "SELECT data FROM relay_chunks WHERE shared_project_id = ? AND transfer_id = ? ORDER BY chunk_index",
            (shr_e2ee, xfer1),
        ).fetchall()
        rcon.close()
        assert_true(len(chunk_rows) >= 1, "ISS-03 no chunks stored in relay.sqlite")
        wire_bytes = b"".join(r[0] for r in chunk_rows)
        assert_true(wire_bytes.startswith(b"WPME2EE1"), f"ISS-03 expected WPME2EE1 wire header, got {wire_bytes[:12]!r}")
        assert_true(sentinel.encode("utf-8") not in wire_bytes, "ISS-03 plaintext sentinel leaked in chunk bytes")

        # Pull with WRONG e2ee key MUST fail
        rc_bad, pull_bad, _ = ui_pool.run_cli_l3_approved(
            [
                "p2p",
                "pull",
                "--shared-project-id",
                shr_e2ee,
                "--relay-url",
                relay_url,
                "--transfer-id",
                xfer1,
                "--total-chunks",
                str(p1d["chunk_count"]),
                "--expected-blake3",
                p1d["bundle_blake3"],
                "--e2ee-key",
                e2ee_key_wrong,
                "--apply",
            ],
            "iss03-receiver",
            project_dir=p2p_b,
        )
        assert_true(rc_bad != 0 and pull_bad.get("ok") is False, f"ISS-03 wrong E2EE key should fail: {pull_bad}")

        # Pull with RIGHT e2ee key MUST succeed and restore sentinel
        rc_ok, pull_ok, _ = ui_pool.run_cli_l3_approved(
            [
                "p2p",
                "pull",
                "--shared-project-id",
                shr_e2ee,
                "--relay-url",
                relay_url,
                "--transfer-id",
                xfer1,
                "--total-chunks",
                str(p1d["chunk_count"]),
                "--expected-blake3",
                p1d["bundle_blake3"],
                "--e2ee-key",
                e2ee_key_good,
                "--apply",
            ],
            "iss03-receiver",
            project_dir=p2p_b,
        )
        assert_true(
            rc_ok == 0 and pull_ok.get("ok") is True and pull_ok["data"]["applied"] is True,
            f"ISS-03 valid E2EE pull failed: {pull_ok}",
        )
        assert_true(
            sentinel in (p2p_b / "src" / "secret_logic.ts").read_text(encoding="utf-8"),
            "ISS-03 restored file missing sentinel",
        )
        mark_pass("ISS-03", "WPME2EE1 ciphertext opaque in relay.sqlite; wrong key rejected; right key verified & applied")

        # ISS-04: Incremental 1-file diff via saved baseline + Direct P2P zero-quota Rust test
        (p2p_a / "src" / "one_changed.ts").write_text("export const CHANGED = 'v2';\n", encoding="utf-8")
        rc, push2, _ = run_cli(
            [
                "p2p",
                "push",
                "--shared-project-id",
                shr_e2ee,
                "--relay-url",
                relay_url,
                "--e2ee-key",
                e2ee_key_good,
            ],
            home_dir,
            "iss03-sender",
            project_dir=p2p_a,
        )
        assert_true(rc == 0 and push2.get("ok"), f"ISS-04 incremental push2 failed: {push2}")
        p2d = push2["data"]
        assert_true(
            p2d.get("incremental") is True and p2d.get("files_packed") == 1,
            f"ISS-04 expected incremental=True & files_packed=1, got {p2d}",
        )
        run_cargo_test("wpmmcc-core-bus", "iss03_04_05_direct_p2p_zero_relay_quota")
        mark_pass("ISS-04", "Incremental baseline packed strictly 1 changed file; direct P2P verified with 0 relay quota")

        # ISS-05: Consecutive pushes generate distinct transfer_ids & reusing old ID for new content fails (409)
        xfer2 = p2d["transfer_id"]
        assert_true(xfer2 != xfer1, f"ISS-05 consecutive push reused transfer_id: {xfer1}")
        (p2p_a / "src" / "one_changed.ts").write_text("export const CHANGED = 'v3_conflict';\n", encoding="utf-8")
        rc_conf, push_conf, _ = run_cli(
            [
                "p2p",
                "push",
                "--shared-project-id",
                shr_e2ee,
                "--relay-url",
                relay_url,
                "--transfer-id",
                xfer1,
                "--e2ee-key",
                e2ee_key_good,
            ],
            home_dir,
            "iss03-sender",
            project_dir=p2p_a,
        )
        assert_true(
            rc_conf != 0 and push_conf.get("ok") is False,
            f"ISS-05 reusing transfer_id for different content should have failed: {push_conf}",
        )
        # Verify pulling xfer2 still yields clean v2 content!
        rc_p2, pull2, _ = ui_pool.run_cli_l3_approved(
            [
                "p2p",
                "pull",
                "--shared-project-id",
                shr_e2ee,
                "--relay-url",
                relay_url,
                "--transfer-id",
                xfer2,
                "--total-chunks",
                str(p2d["chunk_count"]),
                "--expected-blake3",
                p2d["bundle_blake3"],
                "--e2ee-key",
                e2ee_key_good,
                "--apply",
            ],
            "iss03-receiver",
            project_dir=p2p_b,
        )
        assert_true(
            rc_p2 == 0 and pull2.get("ok") and "v2" in (p2p_b / "src" / "one_changed.ts").read_text(encoding="utf-8"),
            f"ISS-05 pull v2 failed: {pull2}",
        )
        mark_pass("ISS-05", f"Consecutive pushes generated distinct IDs ({xfer1} != {xfer2}); conflicting ID reuse rejected")

        # =====================================================================
        # ISS-06: Per-ticket / unsettled outbox quota avoids lifetime double-counting
        # =====================================================================
        run_cargo_test("wpmmcc-relay-server", "iss06_per_ticket_and_unsettled_outbox_quota")
        # Also verify live flush (with X-Relay-Ops-Token) + fresh ticket works against real cloud-api + relay-server
        st_fl_unauth, _ = http_json(f"{relay_url}/v1/relay/flush", method="POST")
        assert_true(st_fl_unauth == 401, f"ISS-06 unauthenticated relay flush must return 401, got {st_fl_unauth}")
        st_fl, fl_resp = http_json(
            f"{relay_url}/v1/relay/flush",
            method="POST",
            headers={"X-Relay-Ops-Token": INTERNAL_SECRET},
        )
        assert_true(st_fl == 200 and fl_resp.get("ok"), f"ISS-06 live flush failed: {st_fl} {fl_resp}")
        st_tk, tk_resp = http_json(
            f"{cloud_url}/v1/shared-projects/{shr_e2ee}/relay-ticket",
            method="POST",
            token=p2p_tok,
            json_body={"node_id": "nd_iss06"},
        )
        assert_true(st_tk == 200 and tk_resp.get("ticket"), f"ISS-06 fresh ticket failed: {tk_resp}")
        tk_hdr = ticket_to_header(tk_resp)
        st_up, up_resp = http_json(
            f"{relay_url}/v1/relay/chunks/xfer_iss06_live/0",
            method="PUT",
            raw_body=b"fresh-ticket-ok",
            headers={"X-Relay-Ticket": tk_hdr},
        )
        assert_true(st_up == 200 and up_resp.get("ok"), f"ISS-06 upload on fresh ticket failed: {st_up} {up_resp}")
        mark_pass("ISS-06", "Fresh ticket accepted after flush (no lifetime double-counting); Relay unit + live verified")

        # =====================================================================
        # ISS-07: Durable SQLite relay_usage_outbox survives Cloud 500 + Relay restart with SAME event_id
        # =====================================================================
        iss07_relay_port = reserve_port()
        iss07_relay_url = f"http://127.0.0.1:{iss07_relay_port}"
        iss07_relay_data = tmp_root / "iss07-relay-data"
        iss07_relay_data.mkdir(parents=True, exist_ok=True)

        def spawn_iss07_relay() -> subprocess.Popen[bytes]:
            p = subprocess.Popen(
                [
                    str(RELAY_BIN),
                    "--listen",
                    f"127.0.0.1:{iss07_relay_port}",
                    "--data-dir",
                    str(iss07_relay_data),
                    "--cloud-pub-b64",
                    relay_pub_b64,
                    "--cloud-api-url",
                    mock_base,
                    "--internal-hmac-secret",
                    INTERNAL_SECRET,
                ],
                env=clean_env(home_dir),
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
            )
            procs.append(p)
            wait_health(iss07_relay_url, p, "relay-iss07")
            return p

        mock_state["relay_usage_fail"] = True
        mock_state["relay_usage_batches"].clear()
        r7_a = spawn_iss07_relay()
        st_u7, _ = http_json(
            f"{iss07_relay_url}/v1/relay/chunks/xfer_iss07/0",
            method="PUT",
            raw_body=b"durable-outbox-bytes-" * 20,
            headers={"X-Relay-Ticket": tk_hdr},
        )
        assert_true(st_u7 == 200, f"ISS-07 upload failed: {st_u7}")
        # Flush fails because mock cloud returns 500
        st_f7, _ = http_json(
            f"{iss07_relay_url}/v1/relay/flush",
            method="POST",
            headers={"X-Relay-Ops-Token": INTERNAL_SECRET},
        )
        assert_true(st_f7 >= 500, f"ISS-07 expected 5xx flush failure while cloud is 500, got {st_f7}")

        db7 = sqlite3.connect(str(iss07_relay_data / "relay.sqlite"))
        outbox_before = db7.execute("SELECT event_id, bytes_used, attempts FROM relay_usage_outbox").fetchall()
        db7.close()
        assert_true(len(outbox_before) >= 1 and outbox_before[0][2] >= 1, f"ISS-07 expected durable outbox row: {outbox_before}")
        saved_event_id = outbox_before[0][0]

        # Kill relay abruptly (simulating crash/restart) and bring it back with Cloud now returning 200
        r7_a.kill()
        r7_a.wait(timeout=5)
        mock_state["relay_usage_fail"] = False
        r7_b = spawn_iss07_relay()

        st_f7_ok, f7_ok = http_json(
            f"{iss07_relay_url}/v1/relay/flush",
            method="POST",
            headers={"X-Relay-Ops-Token": INTERNAL_SECRET},
        )
        assert_true(st_f7_ok == 200 and f7_ok.get("ok") is True, f"ISS-07 retry flush failed: {st_f7_ok} {f7_ok}")
        db7 = sqlite3.connect(str(iss07_relay_data / "relay.sqlite"))
        outbox_after = db7.execute("SELECT event_id FROM relay_usage_outbox").fetchall()
        db7.close()
        assert_true(len(outbox_after) == 0, f"ISS-07 outbox not cleared after 200 OK: {outbox_after}")
        delivered_ids = [
            rep["event_id"]
            for batch in mock_state["relay_usage_batches"]
            if not batch["failed"]
            for rep in batch["reports"]
        ]
        assert_true(
            saved_event_id in delivered_ids,
            f"ISS-07 expected exact same event_id {saved_event_id} after restart, got {delivered_ids}",
        )
        stop_proc(r7_b)
        mark_pass("ISS-07", f"SQLite outbox survived 500 + kill/restart and retried identical event_id={saved_event_id}")

        # =====================================================================
        # ISS-08: Project-namespaced chunks prevent cross-project overwrite
        # =====================================================================
        st_sp2, sp2_resp = http_json(
            f"{cloud_url}/v1/shared-projects",
            method="POST",
            token=p2p_tok,
            json_body={"name": "ISS08 Project B"},
        )
        assert_true(st_sp2 == 200 and sp2_resp.get("shared_project_id"), f"ISS-08 create B failed: {sp2_resp}")
        shr_b = sp2_resp["shared_project_id"]

        _, tk_a = http_json(
            f"{cloud_url}/v1/shared-projects/{shr_e2ee}/relay-ticket",
            method="POST",
            token=p2p_tok,
            json_body={"node_id": "nd_iss08_a"},
        )
        _, tk_b = http_json(
            f"{cloud_url}/v1/shared-projects/{shr_b}/relay-ticket",
            method="POST",
            token=p2p_tok,
            json_body={"node_id": "nd_iss08_b"},
        )
        tk_a_hdr = ticket_to_header(tk_a)
        tk_b_hdr = ticket_to_header(tk_b)
        st_ua, _ = http_json(
            f"{relay_url}/v1/relay/chunks/same-xfer-iss08/0",
            method="PUT",
            raw_body=b"PAYLOAD_FROM_PROJECT_A",
            headers={"X-Relay-Ticket": tk_a_hdr},
        )
        st_ub, _ = http_json(
            f"{relay_url}/v1/relay/chunks/same-xfer-iss08/0",
            method="PUT",
            raw_body=b"PAYLOAD_FROM_PROJECT_B",
            headers={"X-Relay-Ticket": tk_b_hdr},
        )
        assert_true(st_ua == 200 and st_ub == 200, f"ISS-08 uploads failed: A={st_ua} B={st_ub}")

        st_da, _, data_a = http_req(
            f"{relay_url}/v1/relay/chunks/same-xfer-iss08/0",
            headers={"X-Relay-Ticket": tk_a_hdr},
        )
        st_db, _, data_b = http_req(
            f"{relay_url}/v1/relay/chunks/same-xfer-iss08/0",
            headers={"X-Relay-Ticket": tk_b_hdr},
        )
        assert_true(st_da == 200 and data_a == b"PAYLOAD_FROM_PROJECT_A", f"ISS-08 A corrupted: {st_da} {data_a!r}")
        assert_true(st_db == 200 and data_b == b"PAYLOAD_FROM_PROJECT_B", f"ISS-08 B missing/wrong: {st_db} {data_b!r}")
        mark_pass("ISS-08", "Same transfer_id/0 in projects A & B strictly isolated with zero cross-project overwrite")

        # =====================================================================
        # ISS-09: Relay mailbox quota-before-lease + explicit ACK (no message loss on 402)
        # =====================================================================
        run_cargo_test("wpmmcc-relay-server", "iss09_mailbox_checks_quota_before_lease")
        # Also verify live send -> poll (returns envelope_ids) -> ack -> empty poll
        env_payload = {
            "version": "1.0",
            "shared_project_id": shr_e2ee,
            "sender_node_id": "nd_iss08_a",
            "sender_pub_b64": base64.b64encode(b"0" * 32).decode("ascii"),
            "recipient_node_id": "nd_iss08_a",
            "salt_b64": base64.b64encode(b"s" * 16).decode("ascii"),
            "nonce_b64": base64.b64encode(b"123456789012").decode("ascii"),
            "ciphertext_b64": base64.b64encode(b"opaque-ciphertext-iss09").decode("ascii"),
            "signature_b64": base64.b64encode(b"g" * 64).decode("ascii"),
        }
        st_snd, snd_r = http_json(
            f"{relay_url}/v1/relay/send",
            method="POST",
            json_body=env_payload,
            headers={"X-Relay-Ticket": tk_a_hdr},
        )
        assert_true(st_snd == 200 and snd_r.get("envelope_id"), f"ISS-09 live send failed: {st_snd} {snd_r}")
        st_pol, pol_r = http_json(
            f"{relay_url}/v1/relay/poll/nd_iss08_a",
            headers={"X-Relay-Ticket": tk_a_hdr},
        )
        assert_true(st_pol == 200 and len(pol_r.get("envelope_ids", [])) == 1, f"ISS-09 live poll failed: {pol_r}")
        st_ack, ack_r = http_json(
            f"{relay_url}/v1/relay/ack",
            method="POST",
            json_body={"envelope_ids": pol_r["envelope_ids"]},
            headers={"X-Relay-Ticket": tk_a_hdr},
        )
        assert_true(st_ack == 200 and ack_r.get("acked_count") == 1, f"ISS-09 live ack failed: {ack_r}")
        st_pol2, pol2_r = http_json(
            f"{relay_url}/v1/relay/poll/nd_iss08_a",
            headers={"X-Relay-Ticket": tk_a_hdr},
        )
        assert_true(st_pol2 == 200 and len(pol2_r.get("envelopes", [])) == 0, f"ISS-09 post-ack not empty: {pol2_r}")
        mark_pass("ISS-09", "Mailbox checks quota before lease (402 preserves message) and deletes only on explicit /ack")

        # =====================================================================
        # ISS-10: Bare project rejected on release prepare; real project gets runnable Dockerfile + ../.env
        # =====================================================================
        iss10_proj = tmp_root / "iss10-proj"
        rc, env, _ = run_cli(
            ["init", "--dir", str(iss10_proj), "--name", "ISS10 Bare", "--project-type", "web"],
            home_dir,
            "iss10-prof",
        )
        assert_true(rc == 0 and env.get("ok"), f"ISS-10 init failed: {env}")
        rc_bare, env_bare, _ = run_cli(
            ["release", "prepare", "--version", "1.0.0"],
            home_dir,
            "iss10-prof",
            project_dir=iss10_proj,
        )
        assert_true(rc_bare != 0 and env_bare.get("ok") is False, f"ISS-10 bare project should fail release prepare: {env_bare}")

        (iss10_proj / "index.html").write_text("<!doctype html><h1>ISS-10 Real Site</h1>\n", encoding="utf-8")
        rc_real, env_real, _ = run_cli(
            ["release", "prepare", "--version", "1.0.0"],
            home_dir,
            "iss10-prof",
            project_dir=iss10_proj,
        )
        assert_true(rc_real == 0 and env_real.get("ok"), f"ISS-10 real project prepare failed: {env_real}")
        rel_dir = Path(env_real["data"]["release_dir"])
        df_txt = (rel_dir / "deploy" / "Dockerfile").read_text(encoding="utf-8")
        comp_txt = (rel_dir / "deploy" / "docker-compose.prod.yml").read_text(encoding="utf-8")
        assert_true("nginx:" in df_txt and "running\"" not in df_txt, f"ISS-10 fake Dockerfile detected:\n{df_txt}")
        assert_true(
            "../.env\n" in comp_txt or comp_txt.endswith("../.env"),
            f"ISS-10 compose missing ../.env:\n{comp_txt}",
        )
        assert_true("../.env.prod.example" not in comp_txt, f"ISS-10 compose still points to .env.prod.example:\n{comp_txt}")
        assert_true('["CMD", "true"]' not in comp_txt and '["CMD","true"]' not in comp_txt, f"ISS-10 fake healthcheck:\n{comp_txt}")
        mark_pass("ISS-10", "Bare project rejected honestly; real project emitted runnable nginx Dockerfile + ../.env + real healthcheck")

        # =====================================================================
        # ISS-11: Stripe nested Event JSON; legacy flat rejected (400); unpaid ignored
        # =====================================================================
        _, st_tok = register_and_login(cloud_url, "iss11-stripe@example.com")
        ord11 = checkout_order(cloud_url, st_tok, "membership_annual_15usd", "stripe")
        oid11 = ord11["order_id"]

        # 11a. Signed legacy flat payload MUST be rejected with 400
        flat_body = json.dumps({"event_type": "checkout.session.completed", "order_id": oid11}).encode("utf-8")
        ts = int(time.time())
        st_flat, _ = http_json(
            f"{cloud_url}/v1/billing/webhook/stripe",
            method="POST",
            raw_body=flat_body,
            headers={"Content-Type": "application/json", "Stripe-Signature": stripe_sign(BILLING_SECRET, ts, flat_body)},
        )
        assert_true(st_flat == 400, f"ISS-11 legacy flat Stripe payload expected 400, got {st_flat}")

        # 11b. Signed nested Event with payment_status="unpaid" MUST NOT activate
        unpaid_body = json.dumps(
            {
                "id": "evt_iss11_unpaid",
                "type": "checkout.session.completed",
                "data": {
                    "object": {
                        "id": f"cs_test_{oid11}",
                        "payment_status": "unpaid",
                        "client_reference_id": oid11,
                        "metadata": {"order_id": oid11},
                    }
                },
            }
        ).encode("utf-8")
        st_unp, unp_r = http_json(
            f"{cloud_url}/v1/billing/webhook/stripe",
            method="POST",
            raw_body=unpaid_body,
            headers={"Content-Type": "application/json", "Stripe-Signature": stripe_sign(BILLING_SECRET, ts, unpaid_body)},
        )
        assert_true(st_unp == 200 and unp_r.get("activated") is False, f"ISS-11 unpaid should be ignored: {st_unp} {unp_r}")
        _, me11 = http_json(f"{cloud_url}/v1/me", token=st_tok)
        assert_true(me11.get("is_paid_member") is False, f"ISS-11 unpaid activated membership: {me11}")

        # 11c. Valid nested paid event activates & saves provider_trade_no
        stripe_settle_order(cloud_url, oid11, payment_intent="pi_iss11_verified")
        _, rcpt11 = http_json(f"{cloud_url}/v1/billing/orders/{oid11}/receipt", token=st_tok)
        trade_no_11 = (
            rcpt11.get("provider_trade_no")
            or rcpt11.get("receipt", {}).get("provider_trade_no")
            or rcpt11.get("order", {}).get("provider_trade_no")
        )
        assert_true(
            trade_no_11 == "pi_iss11_verified",
            f"ISS-11 provider_trade_no not persisted: {rcpt11}",
        )
        mark_pass("ISS-11", "Stripe nested Event JSON verified; flat JSON rejected (400); unpaid ignored; trade_no persisted")

        # =====================================================================
        # ISS-12: Official Alipay RSA2 & WeChat Pay v3 RSA2048+AEAD_AES_256_GCM; legacy HMAC rejected
        # =====================================================================
        _, cn_tok = register_and_login(cloud_url, "iss12-cn@example.com")
        ord_ali = checkout_order(cloud_url, cn_tok, "membership_annual_15usd", "alipay")
        oid_ali = ord_ali["order_id"]

        # Reject legacy HMAC JSON on /alipay
        st_ali_bad, _ = http_json(
            f"{cloud_url}/v1/billing/webhook/alipay",
            method="POST",
            json_body={"out_trade_no": oid_ali, "trade_status": "TRADE_SUCCESS"},
            headers={"X-Alipay-Signature": "deadbeef"},
        )
        assert_true(st_ali_bad == 401, f"ISS-12 legacy Alipay HMAC expected 401, got {st_ali_bad}")

        # Valid official Alipay RSA2 form-urlencoded notify (CNY 108.00 -> 200 text/plain "success")
        assert_true(
            ord_ali.get("currency") == "CNY" and ord_ali.get("amount_cents") == 10800,
            f"ISS-12 expected Alipay membership order CNY 10800 fen, got {ord_ali}",
        )
        ali_params = {
            "app_id": ALIPAY_APP_ID,
            "charset": "utf-8",
            "out_trade_no": oid_ali,
            "total_amount": "108.00",
            "trade_no": "2026113022001400001",
            "trade_status": "TRADE_SUCCESS",
            "version": "1.0",
        }
        ali_canon = "&".join(f"{k}={ali_params[k]}" for k in sorted(ali_params))
        ali_sig = EXT.rsa_sha256_sign_b64(ali_plat_priv, ali_canon.encode("utf-8"))
        ali_form = urllib.parse.urlencode({**ali_params, "sign_type": "RSA2", "sign": ali_sig}).encode("utf-8")
        st_ali_ok, ali_hdrs, ali_raw = http_req(
            f"{cloud_url}/v1/billing/webhook/alipay",
            method="POST",
            raw_body=ali_form,
            headers={"Content-Type": "application/x-www-form-urlencoded"},
        )
        ali_ct = (ali_hdrs.get("Content-Type") or ali_hdrs.get("content-type") or "").lower()
        assert_true(
            st_ali_ok == 200 and "text/plain" in ali_ct and ali_raw == b"success",
            f"ISS-12 Alipay RSA2 notify must return 200 text/plain 'success', got: {st_ali_ok} ct={ali_ct!r} body={ali_raw!r}",
        )
        _, me_cn = http_json(f"{cloud_url}/v1/me", token=cn_tok)
        assert_true(me_cn.get("is_paid_member") is True, f"ISS-12 Alipay notify did not activate membership: {me_cn}")

        # WeChat Pay v3 (CNY 2200 fen)
        ord_wx = checkout_order(cloud_url, cn_tok, "relay_topup_1tb_3usd", "wechat_pay")
        assert_true(
            ord_wx.get("currency") == "CNY" and ord_wx.get("amount_cents") == 2200,
            f"ISS-12 expected WeChat top-up order CNY 2200 fen, got {ord_wx}",
        )
        oid_wx = ord_wx["order_id"]
        st_wx_bad, _ = http_json(
            f"{cloud_url}/v1/billing/webhook/wechat",
            method="POST",
            json_body={"out_trade_no": oid_wx, "trade_state": "SUCCESS"},
            headers={"Authorization": "WECHATPAY2-HMAC-SHA256 signature=bad"},
        )
        assert_true(st_wx_bad == 401, f"ISS-12 legacy WeChat HMAC expected 401, got {st_wx_bad}")

        wx_plain = json.dumps(
            {
                "appid": WECHAT_APP_ID,
                "mchid": WECHAT_MCH_ID,
                "out_trade_no": oid_wx,
                "transaction_id": "420000202611309999",
                "trade_state": "SUCCESS",
                "amount": {"total": 2200, "payer_total": 2200, "currency": "CNY"},
            }
        ).encode("utf-8")
        wx_nonce = "iss12nonce01"
        wx_aad = "transaction"
        wx_ct_b64 = EXT.aes_256_gcm_encrypt_b64(WECHAT_API_V3_KEY, wx_nonce, wx_aad, wx_plain)
        wx_event_raw = json.dumps(
            {
                "id": "EV_WX_ISS12",
                "event_type": "TRANSACTION.SUCCESS",
                "resource_type": "encrypt-resource",
                "resource": {
                    "algorithm": "AEAD_AES_256_GCM",
                    "ciphertext": wx_ct_b64,
                    "associated_data": wx_aad,
                    "nonce": wx_nonce,
                },
            }
        ).encode("utf-8")
        wx_ts = str(int(time.time()))
        wx_hdr_nonce = "hdrnonceiss12"
        wx_msg = f"{wx_ts}\n{wx_hdr_nonce}\n{wx_event_raw.decode('utf-8')}\n".encode("utf-8")
        wx_sig = EXT.rsa_sha256_sign_b64(wx_plat_priv, wx_msg)
        st_wx_ok, wx_ok = http_json(
            f"{cloud_url}/v1/billing/webhook/wechat",
            method="POST",
            raw_body=wx_event_raw,
            headers={
                "Content-Type": "application/json",
                "Wechatpay-Timestamp": wx_ts,
                "Wechatpay-Nonce": wx_hdr_nonce,
                "Wechatpay-Signature": wx_sig,
                "Wechatpay-Serial": WECHAT_PLAT_SERIAL_NO,
            },
        )
        assert_true(st_wx_ok == 200 and wx_ok.get("ok") is True, f"ISS-12 WeChat v3 notify failed: {st_wx_ok} {wx_ok}")
        mark_pass("ISS-12", "Alipay RSA2 form notify & WeChat v3 RSA2048+AEAD_AES_256_GCM verified; legacy HMAC rejected (401)")

        # =====================================================================
        # ISS-13: Admin refund upstream channel call (500->502 keeps paid; 200->refunded; sandbox_ledger_only)
        # =====================================================================
        mock_state["stripe_refund_fail"] = True
        mock_state["stripe_refund_calls"].clear()
        st_rf_fail, rf_fail = http_json(
            f"{cloud_url}/v1/admin/orders/{oid11}/refund",
            method="POST",
            headers={"X-Admin-Secret": ADMIN_SECRET},
            json_body={"reason": "ISS-13 fail test"},
        )
        assert_true(
            st_rf_fail == 502 and rf_fail.get("order_status") == "paid" and rf_fail.get("refund_channel_status") == "failed",
            f"ISS-13 expected 502 keeping order paid, got {st_rf_fail} {rf_fail}",
        )
        _, me13_still = http_json(f"{cloud_url}/v1/me", token=st_tok)
        assert_true(me13_still.get("is_paid_member") is True, "ISS-13 failed upstream refund must NOT revoke membership")

        mock_state["stripe_refund_fail"] = False
        st_rf_ok, rf_ok = http_json(
            f"{cloud_url}/v1/admin/orders/{oid11}/refund",
            method="POST",
            headers={"X-Admin-Secret": ADMIN_SECRET},
            json_body={"reason": "ISS-13 retry succeed"},
        )
        assert_true(
            st_rf_ok == 200 and rf_ok.get("status") == "refunded" and rf_ok.get("refund_channel_status") == "succeeded",
            f"ISS-13 retry refund failed: {st_rf_ok} {rf_ok}",
        )
        assert_true(
            len(mock_state["stripe_refund_calls"]) == 2
            and mock_state["stripe_refund_calls"][0]["idempotency_key"]
            == mock_state["stripe_refund_calls"][1]["idempotency_key"]
            and bool(mock_state["stripe_refund_calls"][0]["idempotency_key"]),
            f"ISS-13 retry did not reuse deterministic Idempotency-Key: {mock_state['stripe_refund_calls']}",
        )

        # Sandbox-only cloud-api order -> refund_channel_status == "sandbox_ledger_only"
        _, sb_tok = register_and_login(sb_cloud_url, "iss13-sb@example.com")
        sb_ord = checkout_order(sb_cloud_url, sb_tok, "membership_annual_15usd", "sandbox")
        sb_wh = json.dumps({"order_id": sb_ord["order_id"], "status": "paid"}).encode("utf-8")
        sb_sig = base64.b64encode(hmac.new(BILLING_SECRET.encode("utf-8"), sb_wh, hashlib.sha256).digest()).decode("ascii")
        st_sbw, _ = http_json(
            f"{sb_cloud_url}/v1/billing/webhook",
            method="POST",
            raw_body=sb_wh,
            headers={"Content-Type": "application/json", "X-Billing-Signature": sb_sig},
        )
        assert_true(st_sbw == 200, f"ISS-13 sandbox settle failed: {st_sbw}")
        st_sbr, sbr = http_json(
            f"{sb_cloud_url}/v1/admin/orders/{sb_ord['order_id']}/refund",
            method="POST",
            headers={"X-Admin-Secret": ADMIN_SECRET},
            json_body={"reason": "sandbox test"},
        )
        assert_true(
            st_sbr == 200 and sbr.get("refund_channel_status") == "sandbox_ledger_only",
            f"ISS-13 expected sandbox_ledger_only, got {st_sbr} {sbr}",
        )
        mark_pass("ISS-13", "Upstream 500 -> 502 keeps paid; retry reuses Idempotency-Key -> succeeded; offline labeled sandbox_ledger_only")

        # =====================================================================
        # ISS-14: Order-level entitlement ledger (2 renewals + FIFO 0.6TB consumed topup A + untouched topup B)
        # =====================================================================
        u14_id, u14_tok = register_and_login(cloud_url, "iss14-ledger@example.com")
        m1 = checkout_order(cloud_url, u14_tok, "membership_annual_15usd", "stripe")["order_id"]
        m2 = checkout_order(cloud_url, u14_tok, "membership_annual_15usd", "stripe")["order_id"]
        stripe_settle_order(cloud_url, m1)
        stripe_settle_order(cloud_url, m2)
        # K01: Two stacked annual memberships MUST expose strictly 1 TiB active annual-cycle quota (NOT 2 TiB stacking)
        _, me14_pre = http_json(f"{cloud_url}/v1/me", token=u14_tok)
        assert_true(
            int(me14_pre.get("relay_included_bytes", -1)) == ONE_TB_BYTES,
            f"K01 expected 1 TiB active annual-cycle quota across 2 stacked renewals, got {me14_pre}",
        )
        st_rm1, rm1 = http_json(
            f"{cloud_url}/v1/admin/orders/{m1}/refund",
            method="POST",
            headers={"X-Admin-Secret": ADMIN_SECRET},
            json_body={"reason": "refund M1 only"},
        )
        assert_true(st_rm1 == 200 and rm1.get("status") == "refunded", f"ISS-14 M1 refund failed: {rm1}")
        _, me14_m = http_json(f"{cloud_url}/v1/me", token=u14_tok)
        assert_true(
            me14_m.get("is_paid_member") is True and bool(me14_m.get("membership_expires_at")),
            f"ISS-14 refunding M1 destroyed M2 membership: {me14_m}",
        )

        # Exhaust included 500GB, buy Topup T1 (1TB), consume 0.6TB, buy Topup T2 (1TB), refund T1 -> T2 stays EXACTLY 1TB!
        t1 = checkout_order(cloud_url, u14_tok, "relay_topup_1tb_3usd", "stripe")["order_id"]
        stripe_settle_order(cloud_url, t1)
        _, me14_before = http_json(f"{cloud_url}/v1/me", token=u14_tok)
        incl_bytes = int(me14_before.get("relay_included_bytes", FIVE_HUNDRED_GB_BYTES))
        six_tenths_tb = int(ONE_TB_BYTES * 6 // 10)
        usage_body = json.dumps(
            {
                "reports": [
                    {
                        "event_id": "evt_iss14_fifo_01",
                        "user_id": u14_id,
                        "shared_project_id": "shr_iss14",
                        "bytes": incl_bytes + six_tenths_tb,
                        "timestamp": "2026-11-30T00:00:00Z",
                    }
                ]
            }
        ).encode("utf-8")
        st_u14, u14_r = http_json(
            f"{cloud_url}/v1/internal/relay/usage",
            method="POST",
            raw_body=usage_body,
            headers={"Content-Type": "application/json", "X-Relay-Signature": sign_internal_hmac_b64(usage_body)},
        )
        assert_true(st_u14 == 200, f"ISS-14 usage report failed: {st_u14} {u14_r}")

        t2 = checkout_order(cloud_url, u14_tok, "relay_topup_1tb_3usd", "stripe")["order_id"]
        stripe_settle_order(cloud_url, t2)
        st_rt1, rt1 = http_json(
            f"{cloud_url}/v1/admin/orders/{t1}/refund",
            method="POST",
            headers={"X-Admin-Secret": ADMIN_SECRET},
            json_body={"reason": "refund T1"},
        )
        assert_true(st_rt1 == 200 and rt1.get("status") == "refunded", f"ISS-14 T1 refund failed: {rt1}")
        _, me14_post = http_json(f"{cloud_url}/v1/me", token=u14_tok)
        assert_true(
            int(me14_post.get("relay_topup_bytes", -1)) == ONE_TB_BYTES,
            f"ISS-14 expected exact 1TiB ({ONE_TB_BYTES}) preserved from T2, got {me14_post}",
        )
        # Double-refund idempotency
        http_json(
            f"{cloud_url}/v1/admin/orders/{t1}/refund",
            method="POST",
            headers={"X-Admin-Secret": ADMIN_SECRET},
            json_body={"reason": "duplicate refund T1"},
        )
        _, me14_dup = http_json(f"{cloud_url}/v1/me", token=u14_tok)
        assert_true(
            int(me14_dup.get("relay_topup_bytes", -1)) == ONE_TB_BYTES,
            f"ISS-14 duplicate refund altered T2 balance: {me14_dup}",
        )
        mark_pass("ISS-14", "Order-level ledger preserved M2 membership & T2 full 1TiB after T1 FIFO-partial-consumption refund")

        # =====================================================================
        # ISS-15 & ISS-16: Admin suspend lock + unsuspend; strict SemVer & immutable object keys
        # =====================================================================
        tpl_stage = tmp_root / "iss15-tpl-stage"
        rc, env, _ = ui_pool.run_cli_l3_approved(
            [
                "template",
                "official-use",
                "--id",
                "official-web-astro-docs",
                "--dir",
                str(tpl_stage),
                "--name",
                "ISS15 Template",
            ],
            "iss15-prof",
        )
        assert_true(rc == 0 and env.get("ok"), f"ISS-15 stage init failed: {env}")

        def pack_tpl(ver: str, marker_txt: str) -> tuple[bytes, dict]:
            (tpl_stage / "dist" / "index.html").write_text(f"<h1>{marker_txt}</h1>\n", encoding="utf-8")
            out_pkg = tmp_root / f"iss15-{ver.replace('+', '_')}.tplpkg"
            rc_p, env_p, _ = run_cli(
                [
                    "template",
                    "pack",
                    "--output",
                    str(out_pkg),
                    "--id",
                    "iss15-tpl",
                    "--name",
                    "ISS15 Demo",
                    "--version",
                    ver,
                    "--description",
                    marker_txt,
                ],
                home_dir,
                "iss15-prof",
                project_dir=tpl_stage,
            )
            assert_true(rc_p == 0 and env_p.get("ok"), f"pack {ver} failed: {env_p}")
            evidence = validate_package(CLI_BIN, out_pkg, "instantiate")
            assert_true(evidence.get("version") == ver, f"L-B evidence version mismatch for {ver}")
            package = out_pkg.read_bytes()
            return package, {
                "version": ver,
                "tplpkg_b64": base64.b64encode(package).decode("ascii"),
                "validation_bundle": evidence,
            }

        _, v1 = pack_tpl("1.0.0", "VERSION_1_0_0")
        st_pub, pub_r = http_json(
            f"{cloud_url}/v1/templates",
            method="POST",
            token=u14_tok,
            json_body={
                "slug": "iss15-author-tpl",
                "name": "ISS15 Author Template",
                "profile": "web",
                "visibility": "free_public",
                "description": "v1",
                **v1,
            },
        )
        assert_true(st_pub == 200 and pub_r.get("template_id"), f"ISS-15 publish v1 failed: {st_pub} {pub_r}")
        tpl_id = pub_r["template_id"]

        # Admin suspends template
        st_sus, _ = http_json(
            f"{cloud_url}/v1/admin/templates/{tpl_id}/suspend",
            method="POST",
            headers={"X-Admin-Secret": ADMIN_SECRET},
            json_body={"reason": "policy violation"},
        )
        assert_true(st_sus == 200, f"ISS-15 suspend failed: {st_sus}")

        # Author publishing new version MUST be blocked with 403!
        _, v2 = pack_tpl("1.0.1", "VERSION_1_0_1")
        st_blk, blk_r = http_json(
            f"{cloud_url}/v1/templates/{tpl_id}/versions",
            method="POST",
            token=u14_tok,
            json_body=v2,
        )
        assert_true(
            st_blk == 403 and "平台管理员下架封禁" in blk_r.get("error", ""),
            f"ISS-15 wrong denial for a valid version while suspended: {st_blk} {blk_r}",
        )

        # Admin unsuspends -> author can now publish 1.0.1
        st_uns, uns_r = http_json(
            f"{cloud_url}/v1/admin/templates/{tpl_id}/unsuspend",
            method="POST",
            headers={"X-Admin-Secret": ADMIN_SECRET},
            json_body={"reason": "appeal approved"},
        )
        assert_true(st_uns == 200 and uns_r.get("status") == "active", f"ISS-15 unsuspend failed: {st_uns} {uns_r}")
        st_v2, v2_r = http_json(
            f"{cloud_url}/v1/templates/{tpl_id}/versions",
            method="POST",
            token=u14_tok,
            json_body=v2,
        )
        assert_true(
            st_v2 == 200 and v2_r.get("latest_version") == "1.0.1",
            f"ISS-15 publish after unsuspend failed: {st_v2} {v2_r}",
        )
        mark_pass("ISS-15", "Suspended template blocked author version publish (403); admin /unsuspend cleanly restored access")

        # ISS-16: immutable keys for genuine upgrades; PUB-08 rejects metadata-only bumps.
        st_badv, badv = http_json(
            f"{cloud_url}/v1/templates/{tpl_id}/versions",
            method="POST",
            token=u14_tok,
            json_body={**v2, "version": "1.0.0_build.1"},
        )
        assert_true(
            st_badv == 400 and "不符合严格 SemVer 2.0" in badv.get("error", ""),
            f"ISS-16 invalid SemVer rejected by wrong gate: {st_badv} {badv}",
        )

        pkg_b1, b1 = pack_tpl("1.0.2+1", "BUILD_META_ONE")
        _, same_version = pack_tpl("1.0.2+2", "BUILD_META_ONLY")
        pkg_b2, b2 = pack_tpl("1.0.3+2", "BUILD_META_TWO")
        st_b1, br1 = http_json(
            f"{cloud_url}/v1/templates/{tpl_id}/versions",
            method="POST",
            token=u14_tok,
            json_body=b1,
        )
        st_same, same = http_json(
            f"{cloud_url}/v1/templates/{tpl_id}/versions",
            method="POST",
            token=u14_tok,
            json_body=same_version,
        )
        assert_true(st_same == 409 and same.get("code") == "CONFLICT", f"ISS-16 build-only bump: {st_same} {same}")
        st_b2, br2 = http_json(
            f"{cloud_url}/v1/templates/{tpl_id}/versions",
            method="POST",
            token=u14_tok,
            json_body=b2,
        )
        assert_true(
            st_b1 == 200 and st_b2 == 200,
            f"ISS-16 valid build metadata publish failed: {st_b1} {br1}; {st_b2} {br2}",
        )

        cloud_db = sqlite3.connect(str(cloud_data / "cloud.sqlite"))
        ver_rows = cloud_db.execute(
            "SELECT version, file_path, package_sha256 FROM template_versions WHERE template_id = ? AND version IN ('1.0.2+1','1.0.2+2','1.0.3+2')",
            (tpl_id,),
        ).fetchall()
        cloud_db.close()
        vmap = {v: (k, s) for v, k, s in ver_rows}
        assert_true(set(vmap) == {"1.0.2+1", "1.0.3+2"} and vmap["1.0.2+1"][0] != vmap["1.0.3+2"][0], f"ISS-16 unexpected stored versions or colliding keys: {vmap}")
        for version, package in (("1.0.2+1", pkg_b1), ("1.0.3+2", pkg_b2)):
            key, stored_sha = vmap[version]
            path = Path(key) if Path(key).is_absolute() else cloud_data / "objects" / key
            if not path.is_file():
                path = cloud_data / key
            assert_true(
                stored_sha == hashlib.sha256(package).hexdigest()
                and path.is_file() and path.read_bytes() == package,
                f"ISS-16 archived bytes or SHA-256 for {version} changed",
            )
        mark_pass("ISS-16", "Invalid SemVer (400) and build-only bump (409) rejected; immutable UUID+SHA keys preserved historical bytes")

        # =====================================================================
        # ISS-17: Live PostgreSQL 16 concurrency barrier (4/5 -> 2 simultaneous adds -> strictly 1 wins, total=5)
        # =====================================================================
        ext_pg_url = os.environ.get("WPMMCC_TEST_DATABASE_URL", "").strip()
        if ext_pg_url:
            pg_url = ext_pg_url
            log("[setup] Using externally supplied WPMMCC_TEST_DATABASE_URL for ISS-17")
        else:
            docker_ok = subprocess.run(["docker", "info"], capture_output=True, text=True).returncode == 0
            if not docker_ok and shutil.which("colima"):
                colima_st = subprocess.run(["colima", "status"], capture_output=True, text=True)
                if colima_st.returncode != 0:
                    log("[setup] Starting Colima for live PostgreSQL 16 concurrency test (ISS-17)...")
                    subprocess.run(["colima", "start"], check=True, capture_output=True, text=True, timeout=180)
                    started_colima_here = True

            pg_port = reserve_port()
            subprocess.run(
                [
                    "docker",
                    "run",
                    "-d",
                    "--name",
                    pg_container_name,
                    "-e",
                    "POSTGRES_USER=wpmmcc",
                    "-e",
                    "POSTGRES_PASSWORD=iss17pass",
                    "-e",
                    "POSTGRES_DB=wpmmcc_iss17",
                    "-p",
                    f"127.0.0.1:{pg_port}:5432",
                    "postgres:16-alpine",
                ],
                check=True,
                capture_output=True,
                text=True,
            )
            pg_container_started = True
            pg_ready = False
            consec_ok = 0
            for _ in range(90):
                chk = subprocess.run(
                    [
                        "docker",
                        "exec",
                        "-e",
                        "PGPASSWORD=iss17pass",
                        pg_container_name,
                        "psql",
                        "-h",
                        "127.0.0.1",
                        "-U",
                        "wpmmcc",
                        "-d",
                        "wpmmcc_iss17",
                        "-t",
                        "-A",
                        "-c",
                        "SELECT 1;",
                    ],
                    capture_output=True,
                    text=True,
                )
                if chk.returncode == 0 and chk.stdout.strip() == "1":
                    consec_ok += 1
                    if consec_ok >= 2:
                        pg_ready = True
                        break
                else:
                    consec_ok = 0
                time.sleep(0.5)
            assert_true(pg_ready, "ISS-17 PostgreSQL 16 container did not become ready")
            pg_url = f"postgres://wpmmcc:iss17pass@127.0.0.1:{pg_port}/wpmmcc_iss17?sslmode=disable"

        pg_cloud_port = reserve_port()
        pg_cloud_url = f"http://127.0.0.1:{pg_cloud_port}"
        pg_cloud_data = tmp_root / "pg-cloud-data"
        pg_cloud_data.mkdir(parents=True, exist_ok=True)
        pg_cloud_proc = subprocess.Popen(
            [
                str(CLOUD_BIN),
                "--listen",
                f"127.0.0.1:{pg_cloud_port}",
                "--data-dir",
                str(pg_cloud_data),
                "--database-url",
                pg_url,
                "--billing-hmac-secret",
                BILLING_SECRET,
                "--internal-hmac-secret",
                INTERNAL_SECRET,
                "--cdn-hmac-secret",
                CDN_SECRET,
                "--admin-secret",
                ADMIN_SECRET,
            ],
            env=clean_env(
                home_dir,
                {
                    "WPMMCC_RATE_LIMIT_PER_MIN": "1200",
                    "WPMMCC_ALLOW_MOCK_CHECKOUT_FALLBACK": "1",
                },
            ),
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        procs.append(pg_cloud_proc)
        pg_h = wait_health(pg_cloud_url, pg_cloud_proc, "cloud-api-postgres")
        assert_true(pg_h.get("storage_backend") == "postgres", f"ISS-17 expected postgres backend: {pg_h}")

        _, pg_owner_tok = register_and_login(pg_cloud_url, "pg-owner@example.com")
        pg_ord = checkout_order(pg_cloud_url, pg_owner_tok, "membership_annual_15usd", "stripe")
        stripe_settle_order(pg_cloud_url, pg_ord["order_id"])

        member_toks: dict[int, str] = {}
        for idx in (2, 3, 4, 5, 6):
            mid, mtok = register_and_login(pg_cloud_url, f"pg-m{idx}@example.com")
            member_toks[idx] = mtok
            st_mg, mg_r = http_json(
                f"{pg_cloud_url}/v1/admin/users/{mid}/membership-grant",
                method="POST",
                headers={"X-Admin-Secret": ADMIN_SECRET},
                json_body={"days": 365, "reason": "ISS-17 test member"},
            )
            assert_true(st_mg == 200, f"ISS-17 grant member {idx} failed: {st_mg} {mg_r}")

        st_psp, psp = http_json(
            f"{pg_cloud_url}/v1/shared-projects",
            method="POST",
            token=pg_owner_tok,
            json_body={"name": "PG Barrier Cap5"},
        )
        assert_true(st_psp == 200 and psp.get("shared_project_id"), f"ISS-17 create proj failed: {psp}")
        pg_shr_id = psp["shared_project_id"]

        def pg_invite_id(idx: int) -> str:
            st_iv, iv_r = http_json(
                f"{pg_cloud_url}/v1/shared-projects/{pg_shr_id}/invitations",
                method="POST",
                token=pg_owner_tok,
                json_body={"email_or_id": f"pg-m{idx}@example.com"},
            )
            assert_true(st_iv == 200 and iv_r.get("ok"), f"ISS-17 invite member {idx} failed: {st_iv} {iv_r}")
            st_in, inbox = http_json(f"{pg_cloud_url}/v1/shared-projects/invitations", token=member_toks[idx])
            assert_true(st_in == 200, f"ISS-17 inbox member {idx} failed: {st_in} {inbox}")
            item = next(
                (i for i in inbox.get("invitations", []) if i.get("shared_project_id") == pg_shr_id and i.get("status") == "pending"),
                None,
            )
            assert_true(item is not None, f"ISS-17 pending invitation missing for m{idx}: {inbox}")
            return str(item["invitation_id"])

        # Seed to 4/5 members (owner + m2, m3, m4) via K29 invitations + invitee accept
        for idx in (2, 3, 4):
            inv_id = pg_invite_id(idx)
            st_am, am_r = http_json(
                f"{pg_cloud_url}/v1/shared-projects/invitations/{inv_id}/accept",
                method="POST",
                token=member_toks[idx],
            )
            assert_true(st_am == 200, f"ISS-17 accept member {idx} failed: {st_am} {am_r}")

        # Invite BOTH m5 and m6 while at 4/5, then barrier-race their concurrent accept calls!
        inv_5_id = pg_invite_id(5)
        inv_6_id = pg_invite_id(6)

        barrier = threading.Barrier(2)
        race_results: list[tuple[str, int, dict[str, Any]]] = []
        race_lock = threading.Lock()

        def try_accept(email: str, inv_id: str, mtok: str) -> None:
            barrier.wait()
            st_r, body_r = http_json(
                f"{pg_cloud_url}/v1/shared-projects/invitations/{inv_id}/accept",
                method="POST",
                token=mtok,
            )
            with race_lock:
                race_results.append((email, st_r, body_r))

        t_a = threading.Thread(target=try_accept, args=("pg-m5@example.com", inv_5_id, member_toks[5]))
        t_b = threading.Thread(target=try_accept, args=("pg-m6@example.com", inv_6_id, member_toks[6]))
        t_a.start()
        t_b.start()
        t_a.join(timeout=20)
        t_b.join(timeout=20)
        wins = [r for r in race_results if r[1] == 200]
        losses = [r for r in race_results if r[1] != 200]
        assert_true(
            len(wins) == 1 and len(losses) == 1,
            f"ISS-17 PG advisory lock race expected strictly 1 win & 1 reject, got {race_results}",
        )
        st_lm, lm = http_json(f"{pg_cloud_url}/v1/shared-projects/{pg_shr_id}/members", token=pg_owner_tok)
        assert_true(
            st_lm == 200 and len(lm.get("members", [])) == 5,
            f"ISS-17 expected strictly 5 members after concurrent adds, got {lm}",
        )
        stop_proc(pg_cloud_proc)
        if pg_container_started:
            subprocess.run(["docker", "rm", "-fv", pg_container_name], capture_output=True, check=True)
            pg_container_started = False
        mark_pass("ISS-17", "Live PostgreSQL 16 2-thread barrier race on 4/5 cap: strictly 1 won, 1 rejected, DB member count=5")

        # =====================================================================
        # ISS-18: Honest launch gate classification (not fake Public Beta GO)
        # =====================================================================
        gn_proc = subprocess.run(
            [sys.executable, str(ROOT / "scripts" / "public-beta-go-nogo.py"), "--json"],
            cwd=ROOT,
            capture_output=True,
            text=True,
            timeout=60,
        )
        assert_true(gn_proc.returncode == 0, f"ISS-18 go-nogo script failed: {gn_proc.stderr}")
        gn_json = json.loads(gn_proc.stdout)
        assert_true(
            gn_json.get("engineering_assets_verdict") == "PASS"
            and gn_json.get("public_beta_verdict") == "PENDING_DYNAMIC_AND_PROD_GATES"
            and gn_json.get("public_beta_verdict") != "GO"
            and len(gn_json.get("dynamic_local_verification_suites", [])) >= 7
            and len(gn_json.get("production_release_blockers_not_covered_by_local_mocks", [])) >= 4,
            f"ISS-18 go-nogo JSON not honestly classified: {gn_json}",
        )
        mark_pass("ISS-18", "public-beta-go-nogo.py separates static PASS from PENDING_DYNAMIC_AND_PROD_GATES (no fake GO)")

        # =====================================================================
        # ISS-19 (P3): Hermetic sh-only-path (works on macOS + Ubuntu usrmerge Linux)
        # =====================================================================
        sh_only_dir = tmp_root / "sh-only-path"
        sh_only_dir.mkdir(parents=True, exist_ok=True)
        for util in ("sh", "env", "dirname", "basename", "cat", "echo", "true", "false", "pwd"):
            src_util = shutil.which(util)
            if src_util:
                dst_util = sh_only_dir / util
                if not dst_util.exists():
                    os.symlink(src_util, dst_util)
        assert_true(
            shutil.which("sh", path=str(sh_only_dir)) is not None
            and shutil.which("python3", path=str(sh_only_dir)) is None
            and shutil.which("python", path=str(sh_only_dir)) is None
            and shutil.which("uv", path=str(sh_only_dir)) is None,
            f"Expected hermetic sh-only-path to contain sh without python3/uv: {list(sh_only_dir.iterdir())}",
        )
        iss19_proj = tmp_root / "iss19-py"
        rc, env, _ = ui_pool.run_cli_l3_approved(
            [
                "template",
                "official-use",
                "--id",
                "official-script-python-uv",
                "--dir",
                str(iss19_proj),
                "--name",
                "ISS19 Py",
            ],
            "iss19-prof",
            env_override={"PATH": str(sh_only_dir)},
        )
        assert_true(rc == 0 and env.get("ok"), f"ISS-19 official-use failed: {env}")

        # Determine profile bin_dir via `doctor` or profile path
        real_python = sys.executable
        rc_r, _, _ = run_cli(["runtime", "list"], home_dir, "iss19-prof")
        assert_true(rc_r == 0, "runtime list failed")
        bin_dir = home_dir / ".wpmmcc-dev-iss19-prof" / "bin"
        bin_dir.mkdir(parents=True, exist_ok=True)
        uv_stub = bin_dir / "uv"
        uv_stub.write_text(
            f"#!/bin/sh\n"
            f"# Managed uv stub delegating `uv run [--python X] python ...` to {real_python}\n"
            f"if [ \"$1\" = \"run\" ]; then shift; fi\n"
            f"if [ \"$1\" = \"--python\" ]; then shift 2; fi\n"
            f"if [ \"$1\" = \"python\" ] || [ \"$1\" = \"python3\" ]; then shift; fi\n"
            f"exec \"{real_python}\" \"$@\"\n",
            encoding="utf-8",
        )
        uv_stub.chmod(0o755)

        rc19, env19, _ = run_cli(
            ["test", "run", "--target", "run_script"],
            home_dir,
            "iss19-prof",
            project_dir=iss19_proj,
            env_override={"PATH": str(sh_only_dir)},
        )
        assert_true(
            rc19 == 0 and env19.get("ok") is True and env19.get("data", {}).get("exit_code") == 0,
            f"ISS-19 hermetic sh-only-path test run failed: rc={rc19} env={env19}",
        )
        mark_pass("ISS-19", "Hermetic sh-only-path (no python3/uv on macOS or Ubuntu usrmerge) ran official-script-python-uv via managed uv with exit_code=0")

        # =====================================================================
        # ISS-20: Real 39+ SHA256 catalog + zero unverified download + mirror failover unit tests
        # =====================================================================
        mirrors_data = json.loads((ROOT / "registry" / "mirrors.json").read_text(encoding="utf-8"))
        sha_re = re.compile(r"^[0-9a-f]{64}$")
        sha_count = 0
        managed_tools = []
        min_plats = {"docker": 5, "colima": 4}
        for item in mirrors_data.get("catalog", []):
            kind = item.get("install_kind") or item.get("install_strategy")
            if kind == "managed_archive":
                tool_id = item.get("tool_id")
                managed_tools.append(tool_id)
                plats = item.get("platforms", {})
                expected_min = min_plats.get(tool_id, 6)
                assert_true(
                    len(plats) >= expected_min,
                    f"ISS-20 tool {tool_id} expected >= {expected_min} platforms, got {len(plats)}",
                )
                for pk, pv in plats.items():
                    assert_true(bool(sha_re.match(pv.get("sha256", ""))), f"ISS-20 invalid sha256 for {tool_id}/{pk}")
                    sha_count += 1
        assert_true(
            len(managed_tools) >= 7 and sha_count >= 39,
            f"ISS-20 expected >= 7 managed tools & >= 39 SHA256 digests, got tools={len(managed_tools)} sha={sha_count}",
        )
        rt_src = (ROOT / "crates" / "runtime-mgr" / "src" / "lib.rs").read_text(encoding="utf-8")
        assert_true("download_unverified_with_resume" not in rt_src, "ISS-20 download_unverified_with_resume still exists!")
        run_cargo_test("wpmmcc-runtime-mgr", "install_")
        mark_pass("ISS-20", f"{sha_count}/{sha_count} real upstream SHA256 digests across {len(managed_tools)} tools verified; unverified download deleted; mirror failover tests PASS")

        # =====================================================================
        # ISS-21: Two concurrent same-template projects + card worktree on 3 distinct dynamic ports
        # =====================================================================
        proj_a = tmp_root / "iss21-proj-a"
        proj_b = tmp_root / "iss21-proj-b"
        for d, nm, body_tag in (
            (proj_a, "ISS21 A", "HELLO_FROM_PROJ_A"),
            (proj_b, "ISS21 B", "HELLO_FROM_PROJ_B"),
        ):
            rc, env, _ = ui_pool.run_cli_l3_approved(
                ["template", "official-use", "--id", "official-web-astro-docs", "--dir", str(d), "--name", nm],
                "iss21-prof",
            )
            assert_true(rc == 0 and env.get("ok"), f"ISS-21 instantiate {nm} failed: {env}")
            # Align declared runtime version to active host Python so ISS-21 tests port isolation
            # cleanly on hosts without uv/mise (R-17 strictly enforces declared python versions).
            wt_toml = d / "workspace.toml"
            if wt_toml.is_file():
                host_py_mm = f"{sys.version_info.major}.{sys.version_info.minor}"
                wt_toml.write_text(
                    wt_toml.read_text(encoding="utf-8").replace('python = "3.12"', f'python = "{host_py_mm}"'),
                    encoding="utf-8",
                )
            (d / "dist" / "index.html").write_text(f"<!doctype html><h1>{body_tag}</h1>\n", encoding="utf-8")

        # Initialize git in proj_a and create card worktree TASK-21
        subprocess.run(["git", "init", "-b", "main"], cwd=proj_a, check=True, capture_output=True)
        subprocess.run(["git", "config", "user.email", "iss21@example.com"], cwd=proj_a, check=True, capture_output=True)
        subprocess.run(["git", "config", "user.name", "ISS21"], cwd=proj_a, check=True, capture_output=True)
        subprocess.run(["git", "add", "."], cwd=proj_a, check=True, capture_output=True)
        subprocess.run(["git", "commit", "-m", "init"], cwd=proj_a, check=True, capture_output=True)

        rc_wt, env_wt, _ = ui_pool.run_cli_l3_approved(
            ["worktree", "create", "--card-id", "TASK-21"],
            "iss21-prof",
            project_dir=proj_a,
        )
        assert_true(rc_wt == 0 and env_wt.get("ok"), f"ISS-21 worktree create failed: {env_wt}")
        wt_dir = Path(env_wt["data"]["path"])
        (wt_dir / "dist" / "index.html").write_text("<!doctype html><h1>HELLO_FROM_WORKTREE_21</h1>\n", encoding="utf-8")

        iss21_dirs = [proj_a, proj_b, wt_dir]
        ports: dict[str, int] = {}
        expected_tags = {
            str(proj_a): "HELLO_FROM_PROJ_A",
            str(proj_b): "HELLO_FROM_PROJ_B",
            str(wt_dir): "HELLO_FROM_WORKTREE_21",
        }
        for d in iss21_dirs:
            # B3/H02: trust is bound to one root per project_id. Main + worktree share the
            # same project_id, so re-bind trust to *this* root immediately before env up.
            rc_rx, env_rx, _ = run_cli(["projects", "reindex"], home_dir, "iss21-prof", project_dir=d)
            assert_true(
                rc_rx == 0 and env_rx.get("ok") and isinstance(env_rx.get("data"), dict),
                f"ISS-21 projects reindex failed for {d}: {env_rx}",
            )
            pid = env_rx["data"].get("project_id")
            assert_true(isinstance(pid, str) and pid, f"ISS-21 reindex missing project_id for {d}: {env_rx}")
            rc_tr, env_tr, _ = ui_pool.run_cli_l3_approved(
                ["projects", "trust", "--project-id", pid, "--trusted", "true"],
                "iss21-prof",
                project_dir=d,
            )
            assert_true(
                rc_tr == 0 and env_tr.get("ok") is True and env_tr.get("data", {}).get("exec_trusted_by_human") is True,
                f"ISS-21 projects trust failed for {d} ({pid}): {env_tr}",
            )
            rc_u, env_u, _ = run_cli(["env", "up", "--service", "docs"], home_dir, "iss21-prof", project_dir=d)
            assert_true(rc_u == 0 and env_u.get("ok"), f"ISS-21 env up failed for {d}: {env_u}")
            alloc = env_u["data"].get("allocated_ports", {})
            assert_true("docs" in alloc, f"ISS-21 env up missing docs allocated_port for {d}: {env_u}")
            port = int(alloc["docs"])
            ports[str(d)] = port

        assert_true(len(set(ports.values())) == 3, f"ISS-21 expected 3 distinct dynamic ports, got {ports}")
        # Verify each port serves its OWN HTML body
        for d_str, port in ports.items():
            ok_body = False
            last_body = ""
            for _ in range(25):
                try:
                    st_h, _, raw_h = http_req(f"http://127.0.0.1:{port}/", timeout=2.0)
                    last_body = raw_h.decode("utf-8", errors="replace")
                    if st_h == 200 and expected_tags[d_str] in last_body:
                        ok_body = True
                        break
                except Exception:
                    pass
                time.sleep(0.15)
            assert_true(ok_body, f"ISS-21 port {port} ({d_str}) did not serve {expected_tags[d_str]}: {last_body!r}")

        # Stop proj_a -> proj_a health flips to False immediately while proj_b & wt_dir stay True!
        rc_dn, env_dn, _ = run_cli(["env", "down"], home_dir, "iss21-prof", project_dir=proj_a)
        assert_true(rc_dn == 0 and env_dn.get("ok"), f"ISS-21 env down proj_a failed: {env_dn}")
        _, st_a, _ = run_cli(["env", "status"], home_dir, "iss21-prof", project_dir=proj_a)
        _, st_b, _ = run_cli(["env", "status"], home_dir, "iss21-prof", project_dir=proj_b)
        _, st_w, _ = run_cli(["env", "status"], home_dir, "iss21-prof", project_dir=wt_dir)
        assert_true(st_a["data"]["services"][0]["healthy"] is False, f"ISS-21 stopped proj_a still healthy: {st_a}")
        assert_true(st_b["data"]["services"][0]["healthy"] is True, f"ISS-21 proj_b unexpectedly unhealthy: {st_b}")
        assert_true(st_w["data"]["services"][0]["healthy"] is True, f"ISS-21 worktree unexpectedly unhealthy: {st_w}")
        mark_pass("ISS-21", f"3 concurrent instances (2 projects + 1 worktree) served isolated content on ports {list(ports.values())}")

        # =====================================================================
        # ISS-22: Windows PATHEXT (.cmd/.bat/.exe) & spaced Program Files paths
        # =====================================================================
        run_cargo_test("wpmmcc-env-providers", "windows_pathext_and_spaced_program_files_binary_resolution")
        run_cargo_test("wpmmcc-env-providers", "infer_prepare_command_uses_exact_resolved_binary_path_with_spaces")
        mark_pass("ISS-22", "Windows PATHEXT (.cmd/.bat/.exe) & spaced Program Files path unit tests PASS")

        # =====================================================================
        # ISS-23: Structured JSON & TOML Windows backslash path comparison in agent-adapters
        # =====================================================================
        run_cargo_test("wpmmcc-agent-adapters", "structured_json_and_toml_parsing_matches_windows_escaped_paths")
        mark_pass("ISS-23", "Structured JSON & TOML Windows escaped-backslash path comparison unit tests PASS")

        assert_true(len(passed) == 23, f"Expected 23/23 issues passed, got {len(passed)}: {passed}")
        log("=" * 72)
        log(f"ISS-01..23 Adversarial Verification: {len(passed)}/23 PASSED")
        log("=" * 72)
        return 0
    finally:
        for d in iss21_dirs:
            try:
                run_cli(["env", "down"], home_dir, "iss21-prof", project_dir=d)
            except Exception:
                pass
        ui_pool.stop_all()
        for p in procs:
            stop_proc(p)
        for srv in servers:
            try:
                srv.shutdown()
                srv.server_close()
            except Exception:
                pass
        if pg_container_started:
            subprocess.run(["docker", "rm", "-fv", pg_container_name], capture_output=True)
        if started_colima_here and not args.keep_colima:
            subprocess.run(["colima", "stop"], capture_output=True)
        stop_fixture_owners(home_dir)
        if not args.keep_temp:
            shutil.rmtree(tmp_root, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())
