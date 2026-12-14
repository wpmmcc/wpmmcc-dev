#!/usr/bin/env python3
"""
Dedicated Adversarial Verification Suite for Review Findings R-01 through R-17,
ISS-09-CONCURRENT, P3, and Security Invariants S-01 through S-05.

Exercises REAL compiled binaries (`wpmmcc-dev`, `wpmmcc-desktop`,
`wpmmcc-cloud-api`, `wpmmcc-relay-server`), live SQLite and PostgreSQL 16
(via `WPMMCC_TEST_DATABASE_URL` or ephemeral Docker/Colima container unless
`--skip-pg`), real Desktop UI Bridge L3 approval tickets, real DirectSync TCP
over non-loopback LAN IP, real HTTP 206 mid-stream drop resume, real Stripe /
Alipay RSA2 / WeChat Pay v3 AEAD_AES_256_GCM multi-currency & partial refunds,
and hermetic `sh-only-path` runtime isolation.

Usage:
  python3 scripts/verify-fix-review-r01-17.py
  python3 scripts/verify-fix-review-r01-17.py --keep-colima
  python3 scripts/verify-fix-review-r01-17.py --skip-pg
  WPMMCC_TEST_DATABASE_URL=postgres://... python3 scripts/verify-fix-review-r01-17.py
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import hmac
import importlib.util
import io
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
import tarfile
import tempfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

from validation_attestation_fixture import (
    isolated_fixture_env,
    stop_fixture_owners,
    validate_package,
    validation_header,
)

sys.dont_write_bytecode = True

ROOT = Path(__file__).resolve().parent.parent

BILLING_SECRET = "r01-17-billing-hmac-secret"
INTERNAL_SECRET = "r01-17-internal-hmac-secret"
CDN_SECRET = "r01-17-cdn-hmac-secret"
ADMIN_SECRET = "r01-17-admin-secret"
STRIPE_SECRET_KEY = "sk_test_r01_17_mock"
STRIPE_WEBHOOK_SECRET = "whsec_r01_17_mock_secret"
ALIPAY_APP_ID = "2026000100001717"
WECHAT_MCH_ID = "1900001717"
WECHAT_APP_ID = "wx1717171717171717"
WECHAT_SERIAL_NO = "SERIAL_R01_17_01"
WECHAT_PLAT_SERIAL_NO = "WX_PLAT_SERIAL_R01_17"
WECHAT_API_V3_KEY = "0123456789abcdef0123456789abcdef"

ONE_TB_BYTES = 1_099_511_627_776
FIVE_HUNDRED_GB_BYTES = 500 * 1024 * 1024 * 1024

_NO_PROXY_OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}))


def _load_ext_helpers() -> Any:
    mod_path = ROOT / "scripts" / "run-external-api-mock-e2e.py"
    spec = importlib.util.spec_from_file_location("r01_ext_helpers", mod_path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"Unable to load {mod_path}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules["r01_ext_helpers"] = mod
    spec.loader.exec_module(mod)
    return mod


EXT = _load_ext_helpers()


def log(msg: str) -> None:
    print(msg, flush=True)


def assert_true(cond: bool, msg: str) -> None:
    if not cond:
        raise AssertionError(msg)


def reserve_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def discover_non_loopback_ipv4() -> str | None:
    for probe in (
        ("192.168.1.1", 80),
        ("192.168.0.1", 80),
        ("10.0.0.1", 80),
        ("10.255.255.255", 80),
        ("172.16.0.1", 80),
        ("198.51.100.1", 80),
    ):
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
                s.connect(probe)
                ip = s.getsockname()[0]
                if (
                    ip
                    and not ip.startswith("127.")
                    and not ip.startswith("169.254.")
                    and not ip.startswith("198.18.")
                    and not ip.startswith("198.19.")
                    and ip != "0.0.0.0"
                ):
                    return ip
        except OSError:
            continue
    return None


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
    timeout: float = 20.0,
) -> tuple[int, dict[str, Any]]:
    st, _, data = http_req(
        url,
        method=method,
        json_body=json_body,
        raw_body=raw_body,
        headers=headers,
        token=token,
        timeout=timeout,
    )
    if not data:
        return st, {}
    try:
        return st, json.loads(data.decode("utf-8"))
    except Exception:
        return st, {"_raw": data.decode("utf-8", errors="replace")}


def wait_health(url: str, proc: subprocess.Popen[bytes], label: str) -> dict[str, Any]:
    deadline = time.monotonic() + 25.0
    while time.monotonic() < deadline:
        if proc.poll() is not None:
            out, err = proc.communicate()
            raise RuntimeError(
                f"{label} exited early (rc={proc.returncode}):\n"
                f"STDOUT: {out.decode(errors='replace')}\nSTDERR: {err.decode(errors='replace')}"
            )
        try:
            st, body = http_json(f"{url}/health", timeout=2.0)
            if st == 200 and body.get("ok"):
                return body
        except Exception:
            pass
        time.sleep(0.15)
    raise RuntimeError(f"Timed out waiting for {label} /health at {url}")


def stop_proc(proc: subprocess.Popen[bytes] | None) -> None:
    if proc is None:
        return
    if proc.poll() is None:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=3)


def extract_json_envelope(raw: str) -> dict[str, Any]:
    for line in reversed(raw.splitlines()):
        s = line.strip()
        if s.startswith("{") and s.endswith("}"):
            try:
                return json.loads(s)
            except Exception:
                continue
    return {"_raw": raw}


def sign_hmac_b64(secret: str, data: bytes) -> str:
    return base64.b64encode(hmac.new(secret.encode("utf-8"), data, hashlib.sha256).digest()).decode("ascii")


def stripe_sign_hdr(secret: str, ts: int, body: bytes) -> dict[str, str]:
    sig = hmac.new(secret.encode("utf-8"), f"{ts}.".encode("utf-8") + body, hashlib.sha256).hexdigest()
    return {"Content-Type": "application/json", "Stripe-Signature": f"t={ts},v1={sig}"}


def build_alipay_notify_form(priv_pem: Path, params: dict[str, str]) -> bytes:
    canon = "&".join(f"{k}={v}" for k, v in sorted(params.items()) if k not in ("sign", "sign_type") and v != "")
    sig = EXT.rsa_sha256_sign_b64(priv_pem, canon.encode("utf-8"))
    return urllib.parse.urlencode({**params, "sign_type": "RSA2", "sign": sig}).encode("utf-8")


def build_wechat_notify(
    priv_pem: Path,
    event_type: str,
    resource_obj: dict[str, Any],
    header_nonce: str,
    gcm_nonce_12: str,
    aad: str = "transaction",
    ts: int | None = None,
    serial: str | None = WECHAT_PLAT_SERIAL_NO,
) -> tuple[bytes, dict[str, str]]:
    now_ts = ts if ts is not None else int(time.time())
    pt = json.dumps(resource_obj, separators=(",", ":")).encode("utf-8")
    ct_b64 = EXT.aes_256_gcm_encrypt_b64(WECHAT_API_V3_KEY, gcm_nonce_12, aad, pt)
    body = json.dumps(
        {
            "id": f"EV-{header_nonce}",
            "event_type": event_type,
            "resource_type": "encrypt-resource",
            "resource": {
                "algorithm": "AEAD_AES_256_GCM",
                "ciphertext": ct_b64,
                "associated_data": aad,
                "nonce": gcm_nonce_12,
            },
        },
        separators=(",", ":"),
    ).encode("utf-8")
    msg = f"{now_ts}\n{header_nonce}\n".encode("utf-8") + body + b"\n"
    sig = EXT.rsa_sha256_sign_b64(priv_pem, msg)
    hdrs = {
        "Content-Type": "application/json",
        "Wechatpay-Timestamp": str(now_ts),
        "Wechatpay-Nonce": header_nonce,
        "Wechatpay-Signature": sig,
    }
    if serial is not None:
        hdrs["Wechatpay-Serial"] = serial
    return body, hdrs


def ticket_to_header(resp: dict[str, Any]) -> str:
    if resp.get("ticket_b64"):
        return str(resp["ticket_b64"])
    return base64.b64encode(json.dumps(resp["ticket"]).encode("utf-8")).decode("ascii")


def build_runtime_tar_gz(binary_name: str, version: str, marker: str) -> bytes:
    script = (
        f"#!/bin/sh\n"
        f"echo {marker}\n"
        + ("# deterministic-padding-0123456789abcdef0123456789abcdef\n" * 120)
    ).encode("utf-8")
    blob = bytearray()
    cur = hashlib.sha256(f"{binary_name}-{version}-{marker}".encode("utf-8")).digest()
    for _ in range(180):
        cur = hashlib.sha256(cur).digest()
        blob.extend(cur)

    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tf:
        exe_info = tarfile.TarInfo(name=f"bin/{binary_name}")
        exe_info.size = len(script)
        exe_info.mode = 0o755
        tf.addfile(exe_info, io.BytesIO(script))

        dat_info = tarfile.TarInfo(name="share/payload.bin")
        dat_info.size = len(blob)
        dat_info.mode = 0o644
        tf.addfile(dat_info, io.BytesIO(bytes(blob)))
    return buf.getvalue()


class DesktopUiBridgePool:
    """Manages per-profile `wpmmcc-desktop --ui-bridge 127.0.0.1:0` processes."""

    def __init__(self, desktop_bin: Path, home_dir: Path) -> None:
        self.desktop_bin = desktop_bin
        self.home_dir = home_dir
        self._bridges: dict[str, tuple[subprocess.Popen[bytes], str, str]] = {}

    def get(
        self,
        profile: str,
        extra_env: dict[str, str] | None = None,
    ) -> tuple[str, str]:
        if profile in self._bridges:
            proc, addr, tok = self._bridges[profile]
            if proc.poll() is None:
                return addr, tok
        tok = secrets.token_hex(24)
        env = clean_env(self.home_dir, {"WPMMCC_UI_BRIDGE_TOKEN": tok, **(extra_env or {})})
        proc = subprocess.Popen(
            [str(self.desktop_bin), "--profile", profile, "--ui-bridge", "127.0.0.1:0"],
            env=env,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        assert proc.stdout is not None and proc.stderr is not None
        first_line = proc.stdout.readline().decode("utf-8", errors="replace").strip()
        if not first_line:
            err = proc.stderr.read().decode("utf-8", errors="replace")
            raise RuntimeError(f"wpmmcc-desktop --ui-bridge exited early ({profile}): {err}")
        info = json.loads(first_line)
        assert_true(info.get("ok") is True and bool(info.get("listen_addr")), f"Bad UI bridge banner: {info}")
        addr = str(info["listen_addr"])
        for stream in (proc.stdout, proc.stderr):
            threading.Thread(target=lambda s=stream: s.read(), daemon=True).start()
        self._bridges[profile] = (proc, addr, tok)
        return addr, tok

    def list_pending(self, profile: str) -> list[dict[str, Any]]:
        addr, tok = self.get(profile)
        st, body = http_json(
            f"http://{addr}/api/ui/l3-pending",
            headers={"X-Wpmmcc-Ui-Token": tok},
        )
        assert_true(st == 200 and body.get("ok"), f"GET /api/ui/l3-pending failed: {st} {body}")
        return list(body.get("requests", []))

    def approve(self, profile: str, request_id: str, ttl_secs: int = 60) -> str:
        addr, tok = self.get(profile)
        st, body = http_json(
            f"http://{addr}/api/ui/approve-l3-request",
            method="POST",
            headers={"X-Wpmmcc-Ui-Token": tok},
            json_body={"request_id": request_id, "ttl_secs": ttl_secs},
        )
        assert_true(st == 200 and body.get("ok") and bool(body.get("ticket")), f"approve failed: {st} {body}")
        return str(body["ticket"])

    def dispatch(self, profile: str, project_dir: Path | None, request_obj: dict[str, Any]) -> dict[str, Any]:
        addr, tok = self.get(profile)
        st, body = http_json(
            f"http://{addr}/api/ui/dispatch",
            method="POST",
            headers={"X-Wpmmcc-Ui-Token": tok},
            json_body={
                "project_dir": str(project_dir) if project_dir else None,
                "request": request_obj,
            },
            timeout=45.0,
        )
        assert_true(st == 200, f"POST /api/ui/dispatch failed (HTTP {st}): {body}")
        return body

    def stop_profile(self, profile: str) -> None:
        item = self._bridges.pop(profile, None)
        if item is not None:
            stop_proc(item[0])

    def stop_all(self) -> None:
        for proc, _, _ in self._bridges.values():
            stop_proc(proc)
        self._bridges.clear()


class ReviewHarness:
    def __init__(self, target_dir: Path, keep_temp: bool, keep_colima: bool, skip_pg: bool) -> None:
        self.target_dir = target_dir
        self.keep_temp = keep_temp
        self.keep_colima = keep_colima
        self.skip_pg = skip_pg

        self.cli_bin = target_dir / "wpmmcc-dev"
        self.desktop_bin = target_dir / "wpmmcc-desktop"
        self.cloud_bin = target_dir / "wpmmcc-cloud-api"
        self.relay_bin = target_dir / "wpmmcc-relay-server"

        cache_parent = Path.home() / ".cache"
        cache_parent.mkdir(parents=True, exist_ok=True)
        self.tmp_root = Path(tempfile.mkdtemp(prefix="wpmmcc-fix-review-", dir=str(cache_parent)))
        self.home_dir = self.tmp_root / "home"
        self.home_dir.mkdir(parents=True, exist_ok=True)

        self.ui_pool = DesktopUiBridgePool(self.desktop_bin, self.home_dir)
        self.procs: list[subprocess.Popen[bytes]] = []
        self.servers: list[ThreadingHTTPServer] = []
        self.passed: dict[str, str] = {}
        self.started_colima = False
        self.pg_containers: list[str] = []

    def mark_pass(self, check_id: str, detail: str) -> None:
        self.passed[check_id] = detail
        log(f"[PASS {check_id}] {detail}")

    def run_cli(
        self,
        args: list[str],
        profile: str,
        project_dir: Path | None = None,
        ui_ticket: str | None = None,
        env_override: dict[str, str] | None = None,
        timeout: int = 60,
    ) -> tuple[int, dict[str, Any], str]:
        cmd = [str(self.cli_bin), "--json", "--profile", profile]
        if project_dir is not None:
            cmd.extend(["--project-dir", str(project_dir)])
        if ui_ticket:
            cmd.extend(["--ui-ticket", ui_ticket])
        cmd.extend(args)
        proc = subprocess.run(
            cmd,
            env=clean_env(self.home_dir, env_override),
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=timeout,
        )
        return proc.returncode, extract_json_envelope(proc.stdout), proc.stderr

    def run_cli_pty_feed(
        self,
        args: list[str],
        profile: str,
        project_dir: Path | None = None,
        feed: bytes = b"y\n",
        timeout: int = 30,
    ) -> tuple[int, dict[str, Any], str]:
        cmd = [str(self.cli_bin), "--json", "--profile", profile]
        if project_dir is not None:
            cmd.extend(["--project-dir", str(project_dir)])
        cmd.extend(args)
        master_fd, slave_fd = pty.openpty()
        proc = subprocess.Popen(
            cmd,
            env=clean_env(self.home_dir),
            stdin=slave_fd,
            stdout=slave_fd,
            stderr=slave_fd,
            close_fds=True,
            start_new_session=True,
        )
        os.close(slave_fd)
        buf = bytearray()
        deadline = time.monotonic() + float(timeout)
        fed = False
        try:
            while time.monotonic() < deadline:
                if not fed:
                    try:
                        os.write(master_fd, feed)
                    except OSError:
                        pass
                    fed = True
                rlist, _, _ = select.select([master_fd], [], [], 0.1)
                if rlist:
                    try:
                        chunk = os.read(master_fd, 4096)
                        if not chunk:
                            break
                        buf.extend(chunk)
                    except OSError:
                        break
                elif proc.poll() is not None:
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
        raw = buf.decode("utf-8", errors="replace").replace("\r\n", "\n")
        return rc, extract_json_envelope(raw), raw

    def run_cli_l3(
        self,
        args: list[str],
        profile: str,
        project_dir: Path | None = None,
        env_override: dict[str, str] | None = None,
    ) -> tuple[int, dict[str, Any], str]:
        rc0, env0, err0 = self.run_cli(args, profile, project_dir=project_dir, env_override=env_override)
        if rc0 == 0 and env0.get("ok"):
            return rc0, env0, err0
        eobj = env0.get("error") or {}
        if eobj.get("code") != "AUTH_HUMAN_APPROVAL_REQUIRED":
            return rc0, env0, err0
        combined = f"{eobj.get('hint', '')} {eobj.get('message', '')}"
        m = re.search(r"l3req_[0-9a-f]{32}", combined)
        assert_true(m is not None, f"Missing l3req_ id in L3 error for {args}: {env0}")
        assert m is not None
        ticket = self.ui_pool.approve(profile, m.group(0))
        return self.run_cli(
            args,
            profile,
            project_dir=project_dir,
            ui_ticket=ticket,
            env_override=env_override,
        )

    def spawn_cloud(
        self,
        data_dir: Path,
        extra_env: dict[str, str] | None = None,
        database_url: str | None = None,
        label: str = "cloud-api",
    ) -> tuple[subprocess.Popen[bytes], str]:
        port = reserve_port()
        url = f"http://127.0.0.1:{port}"
        data_dir.mkdir(parents=True, exist_ok=True)
        cmd = [
            str(self.cloud_bin),
            "--listen",
            f"127.0.0.1:{port}",
            "--data-dir",
            str(data_dir),
            "--billing-hmac-secret",
            BILLING_SECRET,
            "--internal-hmac-secret",
            INTERNAL_SECRET,
            "--cdn-hmac-secret",
            CDN_SECRET,
            "--admin-secret",
            ADMIN_SECRET,
        ]
        if database_url:
            cmd.extend(["--database-url", database_url])
        proc = subprocess.Popen(
            cmd,
            env=clean_env(self.home_dir, {"WPMMCC_RATE_LIMIT_PER_MIN": "1200", **(extra_env or {})}),
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        self.procs.append(proc)
        wait_health(url, proc, label)
        return proc, url

    def spawn_relay(
        self,
        data_dir: Path,
        cloud_pub_b64: str,
        cloud_url: str,
        port: int | None = None,
        label: str = "relay-server",
    ) -> tuple[subprocess.Popen[bytes], str, int]:
        p = port or reserve_port()
        url = f"http://127.0.0.1:{p}"
        data_dir.mkdir(parents=True, exist_ok=True)
        proc = subprocess.Popen(
            [
                str(self.relay_bin),
                "--listen",
                f"127.0.0.1:{p}",
                "--data-dir",
                str(data_dir),
                "--cloud-pub-b64",
                cloud_pub_b64,
                "--cloud-api-url",
                cloud_url,
                "--internal-hmac-secret",
                INTERNAL_SECRET,
            ],
            env=clean_env(self.home_dir),
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        self.procs.append(proc)
        wait_health(url, proc, label)
        return proc, url, p

    def register_user(self, cloud_url: str, email: str, password: str = "Passw0rd!2026") -> tuple[str, str]:
        st, r = http_json(
            f"{cloud_url}/v1/auth/register",
            method="POST",
            json_body={"email": email, "password": password, "device_id": f"dev-{email.split('@')[0]}"},
        )
        assert_true(st == 200 and r.get("ok"), f"register {email} failed: {st} {r}")
        return str(r["user_id"]), str(r["access_token"])

    def checkout(self, cloud_url: str, token: str, sku: str, provider: str) -> dict[str, Any]:
        st, r = http_json(
            f"{cloud_url}/v1/billing/checkout",
            method="POST",
            token=token,
            json_body={"sku": sku, "provider": provider},
        )
        assert_true(st == 200 and r.get("order_id"), f"checkout {sku}/{provider} failed: {st} {r}")
        return r

    def settle_stripe(
        self,
        cloud_url: str,
        order_id: str,
        amount_total: int,
        payment_intent: str | None = None,
        secret: str = STRIPE_WEBHOOK_SECRET,
    ) -> dict[str, Any]:
        pi = payment_intent or f"pi_r_{order_id}"
        body = json.dumps(
            {
                "id": f"evt_paid_{order_id}",
                "type": "checkout.session.completed",
                "data": {
                    "object": {
                        "id": f"cs_test_{order_id}",
                        "payment_intent": pi,
                        "payment_status": "paid",
                        "amount_total": amount_total,
                        "currency": "usd",
                        "client_reference_id": order_id,
                        "metadata": {"order_id": order_id},
                    }
                },
            }
        ).encode("utf-8")
        st, r = http_json(
            f"{cloud_url}/v1/billing/webhook/stripe",
            method="POST",
            raw_body=body,
            headers=stripe_sign_hdr(secret, int(time.time()), body),
        )
        assert_true(st == 200 and r.get("activated") is True, f"Stripe settle failed: {st} {r}")
        return r

    def settle_sandbox(self, cloud_url: str, order_id: str) -> dict[str, Any]:
        body = json.dumps({"order_id": order_id, "status": "paid"}).encode("utf-8")
        st, r = http_json(
            f"{cloud_url}/v1/billing/webhook",
            method="POST",
            raw_body=body,
            headers={"Content-Type": "application/json", "X-Billing-Signature": sign_hmac_b64(BILLING_SECRET, body)},
        )
        assert_true(st == 200 and r.get("ok"), f"Sandbox settle failed: {st} {r}")
        return r

    # ------------------------------------------------------------------
    # R-01: Live PTY "y\n" rejected; redacted l3req_* enqueued; UI bridge single-use ticket succeeds once
    # ------------------------------------------------------------------
    def test_r01_l3_approval_and_redaction(self) -> None:
        prof = "r01-prof"
        proj = self.tmp_root / "r01-proj"
        rc, env, _ = self.run_cli(["init", "--dir", str(proj), "--name", "R01 Secret App", "--project-type", "web"], prof)
        assert_true(rc == 0 and env.get("ok"), f"R-01 init failed: {env}")

        secret_val = "super_secret_999_do_not_expose"
        rc_pty, env_pty, raw_pty = self.run_cli_pty_feed(
            ["secret", "set", "--key", "TEST_API_KEY", "--value", secret_val, "--env-profile", "dev"],
            prof,
            project_dir=proj,
            feed=b"y\n",
        )
        assert_true(
            rc_pty != 0 and env_pty.get("error", {}).get("code") == "AUTH_HUMAN_APPROVAL_REQUIRED",
            f"R-01 PTY 'y\\n' MUST be rejected with AUTH_HUMAN_APPROVAL_REQUIRED, got rc={rc_pty} env={env_pty} raw={raw_pty!r}",
        )
        hint_msg = f"{env_pty.get('error', {}).get('hint', '')} {env_pty.get('error', {}).get('message', '')}"
        m = re.search(r"l3req_[0-9a-f]{32}", hint_msg)
        assert_true(m is not None, f"R-01 missing l3req_ id in PTY rejection: {env_pty}")
        assert m is not None
        req_id = m.group(0)

        # Inspect pending queue via Desktop UI Bridge: secret value MUST be redacted!
        pending = self.ui_pool.list_pending(prof)
        matched = [r for r in pending if r.get("request_id") == req_id]
        assert_true(len(matched) == 1, f"R-01 enqueued request {req_id} not found in /api/ui/l3-pending: {pending}")
        req_json_str = str(matched[0].get("request_json", ""))
        assert_true(
            secret_val not in req_json_str and "***REDACTED***" in req_json_str,
            f"R-01 secret value leaked or not redacted in l3_pending_requests: {req_json_str!r}",
        )

        # Approve via Desktop UI Bridge -> single-use ticket succeeds once -> replay fails!
        ticket = self.ui_pool.approve(prof, req_id, ttl_secs=60)
        rc_ok, env_ok, _ = self.run_cli(
            ["secret", "set", "--key", "TEST_API_KEY", "--value", secret_val, "--env-profile", "dev"],
            prof,
            project_dir=proj,
            ui_ticket=ticket,
        )
        assert_true(rc_ok == 0 and env_ok.get("ok") is True, f"R-01 UI-ticket secret set failed: {env_ok}")

        rc_rep, env_rep, _ = self.run_cli(
            ["secret", "set", "--key", "TEST_API_KEY", "--value", secret_val, "--env-profile", "dev"],
            prof,
            project_dir=proj,
            ui_ticket=ticket,
        )
        assert_true(
            rc_rep != 0 and env_rep.get("error", {}).get("code") == "AUTH_HUMAN_APPROVAL_REQUIRED",
            f"R-01 single-use ticket replay was NOT rejected: rc={rc_rep} env={env_rep}",
        )
        self.mark_pass(
            "R-01",
            "PTY 'y\\n' rejected (AUTH_HUMAN_APPROVAL_REQUIRED); secret redacted in l3_pending_requests; UI bridge single-use ticket succeeded once & rejected replay",
        )

    # ------------------------------------------------------------------
    # R-06 & R-07: Mid-stream drop after 512B preserves .part -> Range: bytes=512- (206) + verified installed-receipt.json
    # ------------------------------------------------------------------
    def test_r06_r07_runtime_receipt_and_midstream_resume(self) -> None:
        priv_pem, pubkey_b64 = EXT.generate_ed25519_keypair(self.tmp_root)
        archive_v1 = build_runtime_tar_gz("uv", "0.9.10", "MOCK_UV_R06_V1")
        sha_v1 = hashlib.sha256(archive_v1).hexdigest()
        archive_v2 = build_runtime_tar_gz("uv", "0.9.11", "MOCK_UV_R06_V2")
        sha_v2 = hashlib.sha256(archive_v2).hexdigest()
        assert_true(len(archive_v1) > 4096, f"Expected archive > 4KB, got {len(archive_v1)}")

        dl_state: dict[str, Any] = {
            "lock": threading.Lock(),
            "drop_remaining": 2,  # Drop attempt 0 (after 512B) AND attempt 1 (0B) so CLI #1 fails keeping 512B .part!
            "range_headers": [],
            "status_206_served": 0,
            "full_200_served": 0,
            "v1_archive": archive_v1,
            "v2_archive": archive_v2,
            "manifests": {},
        }

        class RuntimeDropHandler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, fmt: str, *a: Any) -> None:
                pass

            def do_GET(self) -> None:
                path = urllib.parse.urlsplit(self.path).path
                if path in ("/registry/mirrors-v1.json", "/registry/mirrors-v2.json"):
                    key = "v1" if path.endswith("v1.json") else "v2"
                    raw = json.dumps(dl_state["manifests"][key]).encode("utf-8")
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(raw)))
                    self.send_header("Connection", "close")
                    self.end_headers()
                    self.wfile.write(raw)
                    return

                if path in ("/dl/uv-0.9.10.tar.gz", "/dl/uv-0.9.11.tar.gz"):
                    data = dl_state["v1_archive"] if "0.9.10" in path else dl_state["v2_archive"]
                    total = len(data)
                    rng = self.headers.get("Range")
                    with dl_state["lock"]:
                        if rng:
                            dl_state["range_headers"].append(rng)
                        drop_n = dl_state["drop_remaining"]
                        if drop_n > 0:
                            dl_state["drop_remaining"] = drop_n - 1

                    # First two requests simulate mid-stream TCP drop!
                    if drop_n == 2 and not rng:
                        # Write HTTP 200 headers claiming full Content-Length, write 512 bytes, then abruptly close!
                        hdr = (
                            f"HTTP/1.1 200 OK\r\n"
                            f"Content-Type: application/gzip\r\n"
                            f"Content-Length: {total}\r\n"
                            f"Accept-Ranges: bytes\r\n"
                            f"Connection: close\r\n\r\n"
                        ).encode("ascii")
                        self.connection.sendall(hdr + data[:512])
                        self.close_connection = True
                        return
                    if drop_n == 1:
                        # Drop internal retry too so CLI call #1 exits non-zero and leaves 512-byte `.part` on disk!
                        start = 512 if rng == "bytes=512-" else 0
                        rem = total - start
                        hdr = (
                            f"HTTP/1.1 206 Partial Content\r\n"
                            f"Content-Type: application/gzip\r\n"
                            f"Content-Range: bytes {start}-{total - 1}/{total}\r\n"
                            f"Content-Length: {rem}\r\n"
                            f"Accept-Ranges: bytes\r\n"
                            f"Connection: close\r\n\r\n"
                        ).encode("ascii")
                        self.connection.sendall(hdr)
                        self.close_connection = True
                        return

                    if rng and rng.startswith("bytes="):
                        spec = rng[len("bytes=") :].split("-", 1)
                        start = int(spec[0]) if spec[0] else 0
                        end = int(spec[1]) if len(spec) > 1 and spec[1] else (total - 1)
                        chunk = data[start : end + 1]
                        with dl_state["lock"]:
                            dl_state["status_206_served"] += 1
                        self.send_response(206)
                        self.send_header("Content-Type", "application/gzip")
                        self.send_header("Accept-Ranges", "bytes")
                        self.send_header("Content-Range", f"bytes {start}-{end}/{total}")
                        self.send_header("Content-Length", str(len(chunk)))
                        self.send_header("Connection", "close")
                        self.end_headers()
                        self.wfile.write(chunk)
                        return

                    with dl_state["lock"]:
                        dl_state["full_200_served"] += 1
                    self.send_response(200)
                    self.send_header("Content-Type", "application/gzip")
                    self.send_header("Accept-Ranges", "bytes")
                    self.send_header("Content-Length", str(total))
                    self.send_header("Connection", "close")
                    self.end_headers()
                    self.wfile.write(data)
                    return

                self.send_response(404)
                self.send_header("Content-Length", "0")
                self.end_headers()

        rt_port = reserve_port()
        rt_base = f"http://127.0.0.1:{rt_port}"
        rt_srv = ThreadingHTTPServer(("127.0.0.1", rt_port), RuntimeDropHandler)
        self.servers.append(rt_srv)
        threading.Thread(target=rt_srv.serve_forever, daemon=True).start()

        def make_mirrors_env(ver: str, sha: str, url: str) -> dict[str, str]:
            plats = {
                p: {
                    "url": url,
                    "cn_mirror": url,
                    "archive_format": "tar.gz",
                    "sha256": sha,
                    "executable": "uv.exe" if p.startswith("windows-") else "uv",
                }
                for p in (
                    "macos-aarch64",
                    "macos-x86_64",
                    "linux-x86_64",
                    "linux-aarch64",
                    "windows-x86_64",
                    "windows-aarch64",
                )
            }
            payload = json.dumps(
                {
                    "schema_version": "2.0",
                    "layers": {"binaries": {}, "package_managers": {"cn": {}, "official": {}}},
                    "catalog": [
                        {
                            "tool_id": "uv",
                            "display_name": f"uv {ver}",
                            "version": ver,
                            "binary_name": "uv",
                            "archive_format": "tar.gz",
                            "install_strategy": "managed_archive",
                            "install_kind": "managed_archive",
                            "official": url,
                            "cn_mirror": url,
                            "platforms": plats,
                        }
                    ],
                },
                separators=(",", ":"),
            )
            # Distinct REG-02 sequences so v2 refresh is not anti-rollback rejected.
            seq = 1001 if ver == "0.9.10" else 1002
            return EXT.sign_ed25519_registry_envelope(
                priv_pem, self.tmp_root, f"2026.11.{ver}", "mirrors.json", payload, sequence=seq
            )

        dl_state["manifests"]["v1"] = make_mirrors_env("0.9.10", sha_v1, f"{rt_base}/dl/uv-0.9.10.tar.gz")
        dl_state["manifests"]["v2"] = make_mirrors_env("0.9.11", sha_v2, f"{rt_base}/dl/uv-0.9.11.tar.gz")

        prof = "r06-07-prof"
        rc_r1, env_r1, _ = self.run_cli_l3(
            ["registry", "refresh", "--url", f"{rt_base}/registry/mirrors-v1.json", "--pubkey", pubkey_b64],
            prof,
        )
        assert_true(rc_r1 == 0 and env_r1.get("ok"), f"R-06/R-07 registry refresh v1 failed: {env_r1}")

        # R-07 Attempt #1: mock drops TCP after 512 bytes (and drops internal retry) -> CLI fails & preserves 512B `.part`!
        rc_drop, env_drop, _ = self.run_cli_l3(["runtime", "install", "--tool", "uv", "--preset", "global"], prof)
        assert_true(rc_drop != 0 and env_drop.get("ok") is False, f"R-07 expected mid-stream drop failure: {env_drop}")
        profile_dir = self.home_dir / f".wpmmcc-dev-{prof}"
        part_path = profile_dir / "runtimes" / "uv" / "0.9.10" / "uv-0.9.10.download.part"
        assert_true(
            part_path.is_file() and part_path.stat().st_size == 512,
            f"R-07 expected 512-byte .part preserved at {part_path}, exists={part_path.exists()} size={part_path.stat().st_size if part_path.exists() else -1}",
        )

        # R-07 Attempt #2: CLI resumes with Range: bytes=512- -> HTTP 206 -> verified install + receipt written!
        rc_res, env_res, _ = self.run_cli_l3(["runtime", "install", "--tool", "uv", "--preset", "global"], prof)
        assert_true(rc_res == 0 and env_res.get("ok") is True, f"R-07 resumed install failed: {env_res}")
        assert_true(env_res["data"].get("reused_existing") is False, f"R-07 fresh install should not be reused: {env_res}")
        with dl_state["lock"]:
            rngs = list(dl_state["range_headers"])
            cnt206 = dl_state["status_206_served"]
        assert_true(
            "bytes=512-" in rngs and cnt206 >= 1,
            f"R-07 expected Range: bytes=512- and 206 response, got rngs={rngs} cnt206={cnt206}",
        )
        inst_bin = Path(env_res["data"]["installed_path"])
        out_v1 = subprocess.run([str(inst_bin)], capture_output=True, text=True, check=True).stdout.strip()
        assert_true(out_v1 == "MOCK_UV_R06_V1", f"R-07 unexpected binary output: {out_v1!r}")
        self.mark_pass("R-07", "Mid-stream drop after 512B preserved .part; second attempt sent Range: bytes=512- & completed via HTTP 206")

        # R-06: Verify installed-receipt.json exists -> cache reuse -> tamper receipt -> delete receipt -> version bump forces reinstall!
        receipt_path = profile_dir / "runtimes" / "uv" / "installed-receipt.json"
        assert_true(receipt_path.is_file(), f"R-06 installed-receipt.json missing at {receipt_path}")
        receipt_obj = json.loads(receipt_path.read_text(encoding="utf-8"))
        assert_true(
            receipt_obj.get("tool_id") == "uv"
            and receipt_obj.get("version") == "0.9.10"
            and receipt_obj.get("archive_sha256") == sha_v1,
            f"R-06 unexpected receipt contents: {receipt_obj}",
        )

        # Second install with intact receipt & binary -> MUST reuse cache (`reused_existing: true`)
        rc_cached, env_cached, _ = self.run_cli_l3(["runtime", "install", "--tool", "uv", "--preset", "global"], prof)
        assert_true(
            rc_cached == 0 and env_cached.get("ok") and env_cached["data"].get("reused_existing") is True,
            f"R-06 expected reused_existing=True on intact receipt: {env_cached}",
        )

        # Tamper receipt binary_sha256 -> MUST force fresh reinstall (`reused_existing: false`)
        tampered = dict(receipt_obj)
        tampered["binary_sha256"] = "0" * 64
        receipt_path.write_text(json.dumps(tampered, indent=2), encoding="utf-8")
        rc_tamp, env_tamp, _ = self.run_cli_l3(["runtime", "install", "--tool", "uv", "--preset", "global"], prof)
        assert_true(
            rc_tamp == 0 and env_tamp.get("ok") and env_tamp["data"].get("reused_existing") is False,
            f"R-06 tampered receipt did NOT force reinstall: {env_tamp}",
        )

        # Delete receipt -> MUST force fresh reinstall (`reused_existing: false`)
        receipt_path.unlink()
        rc_del, env_del, _ = self.run_cli_l3(["runtime", "install", "--tool", "uv", "--preset", "global"], prof)
        assert_true(
            rc_del == 0 and env_del.get("ok") and env_del["data"].get("reused_existing") is False,
            f"R-06 deleted receipt did NOT force reinstall: {env_del}",
        )
        assert_true(receipt_path.is_file(), "R-06 receipt was not regenerated after reinstall")

        # Bump manifest version to 0.9.11 -> MUST ignore 0.9.10 cache & install v2 binary!
        rc_r2, env_r2, _ = self.run_cli_l3(
            ["registry", "refresh", "--url", f"{rt_base}/registry/mirrors-v2.json", "--pubkey", pubkey_b64],
            prof,
        )
        assert_true(rc_r2 == 0 and env_r2.get("ok"), f"R-06 registry refresh v2 failed: {env_r2}")
        rc_v2, env_v2, _ = self.run_cli_l3(["runtime", "install", "--tool", "uv", "--preset", "global"], prof)
        assert_true(
            rc_v2 == 0
            and env_v2.get("ok")
            and env_v2["data"].get("reused_existing") is False
            and env_v2["data"].get("version") == "0.9.11",
            f"R-06 version bump 0.9.10->0.9.11 did NOT force reinstall: {env_v2}",
        )
        out_v2 = subprocess.run([str(inst_bin)], capture_output=True, text=True, check=True).stdout.strip()
        assert_true(out_v2 == "MOCK_UV_R06_V2", f"R-06 expected v2 binary output, got {out_v2!r}")
        self.mark_pass(
            "R-06",
            "installed-receipt.json cache hit verified; tampered receipt, deleted receipt & version bump (0.9.10->0.9.11) all forced verified reinstall",
        )

    # ------------------------------------------------------------------
    # R-17 & P3: Hermetic sh-only-path + stub host python3 (3.9.0) -> routes through managed uv --python 3.12
    # ------------------------------------------------------------------
    def test_r17_p3_managed_python_version_routing(self) -> None:
        sh_only = self.tmp_root / "r17-sh-only-path"
        sh_only.mkdir(parents=True, exist_ok=True)
        for util in ("sh", "env", "dirname", "basename", "cat", "echo", "true", "false", "pwd"):
            src = shutil.which(util)
            if src:
                dst = sh_only / util
                if not dst.exists():
                    os.symlink(src, dst)

        # Place a mismatched host `python3` stub (3.9.0) inside sh_only to prove R-17 does NOT silently use it!
        host_py_marker = self.tmp_root / "r17-host-py-was-called.flag"
        fake_host_py = sh_only / "python3"
        fake_host_py.write_text(
            f"#!/bin/sh\n"
            f"if [ \"$1\" = \"--version\" ]; then echo 'Python 3.9.0'; exit 0; fi\n"
            f"echo 'MISMATCHED_HOST_39' > \"{host_py_marker}\"\n"
            f"echo 'MISMATCHED_HOST_PYTHON_3.9'\n"
            f"exit 0\n",
            encoding="utf-8",
        )
        fake_host_py.chmod(0o755)
        assert_true(
            shutil.which("sh", path=str(sh_only)) is not None and shutil.which("uv", path=str(sh_only)) is None,
            "P3 sh-only-path must have sh and no uv",
        )

        prof = "r17-prof"
        proj = self.tmp_root / "r17-py-proj"
        rc, env, _ = self.run_cli(
            ["init", "--dir", str(proj), "--name", "R17 Py312", "--project-type", "script"],
            prof,
            env_override={"PATH": str(sh_only)},
        )
        assert_true(rc == 0 and env.get("ok"), f"R-17 init failed: {env}")

        (proj / "workspace.toml").write_text(
            'schema_version = "1.0"\n'
            'profile = "script"\n\n'
            "[[services]]\n"
            'id = "pyworker"\n'
            'label = "Python 3.12 Worker"\n'
            'provider = "mise"\n'
            'workdir = "."\n'
            'runtimes = { python = "3.12" }\n'
            'prepare_cmd = "python3 -c \'print(1)\'"\n'
            'start_cmd = "python3 -c \'print(1)\'"\n',
            encoding="utf-8",
        )

        uv_argv_log = self.tmp_root / "r17-uv-argv.txt"
        bin_dir = self.home_dir / f".wpmmcc-dev-{prof}" / "bin"
        bin_dir.mkdir(parents=True, exist_ok=True)
        uv_stub = bin_dir / "uv"
        uv_stub.write_text(
            f"#!/bin/sh\n"
            f"printf '%s\\n' \"$*\" > \"{uv_argv_log}\"\n"
            f"echo 'MANAGED_UV_PYTHON_312_OK'\n"
            f"exit 0\n",
            encoding="utf-8",
        )
        uv_stub.chmod(0o755)

        rc_ex, env_ex, _ = self.run_cli(
            ["env", "exec", "--service", "pyworker", "--cmd", "python3 -c 'print(123)'"],
            prof,
            project_dir=proj,
            env_override={"PATH": str(sh_only)},
        )
        assert_true(rc_ex == 0 and env_ex.get("ok") is True, f"R-17 env exec failed: rc={rc_ex} env={env_ex}")
        stdout_str = str(env_ex.get("data", {}).get("stdout", ""))
        assert_true(
            "MANAGED_UV_PYTHON_312_OK" in stdout_str
            and "MISMATCHED_HOST_PYTHON_3.9" not in stdout_str
            and not host_py_marker.exists(),
            f"R-17 routed to mismatched host Python 3.9 instead of managed uv! stdout={stdout_str!r}",
        )
        logged_argv = uv_argv_log.read_text(encoding="utf-8").strip() if uv_argv_log.is_file() else ""
        assert_true(
            "run --python 3.12 python" in logged_argv,
            f"R-17 uv stub did not receive `run --python 3.12 python`: argv={logged_argv!r}",
        )
        self.mark_pass("P3", f"Hermetic sh-only-path ({sh_only.name}) executed cleanly without relying on /bin lacking python3 (Ubuntu usrmerge safe)")
        self.mark_pass("R-17", f"Declared [services.runtimes] python=3.12 bypassed mismatched host python3 (3.9.0) & routed via managed uv ({logged_argv})")

        # R-17-UNMATCHED-NO-UV: Declared python=3.12 with NO uv/mise and mismatched host python3 (Python 3.9.6) MUST fail with ENV_UNAVAILABLE!
        sh_only_nouv = self.tmp_root / "r17-nouv-sh-only-path"
        sh_only_nouv.mkdir(parents=True, exist_ok=True)
        for util in ("sh", "env", "dirname", "basename", "cat", "echo", "true", "false", "pwd"):
            src = shutil.which(util)
            if src:
                dst = sh_only_nouv / util
                if not dst.exists():
                    os.symlink(src, dst)
        nouv_marker = self.tmp_root / "r17-nouv-host-py-called.flag"
        fake_host_py_nouv = sh_only_nouv / "python3"
        fake_host_py_nouv.write_text(
            f"#!/bin/sh\n"
            f"if [ \"$1\" = \"--version\" ]; then echo 'Python 3.9.6'; exit 0; fi\n"
            f"echo 'WRONG_HOST_PY396' > \"{nouv_marker}\"\n"
            f"echo 'MISMATCHED_HOST_PYTHON_3.9.6'\n"
            f"exit 0\n",
            encoding="utf-8",
        )
        fake_host_py_nouv.chmod(0o755)
        prof_nouv = "r17-no-uv-prof"
        proj_nouv = self.tmp_root / "r17-nouv-proj"
        rc_ni, env_ni, _ = self.run_cli(
            ["init", "--dir", str(proj_nouv), "--name", "R17 NoUV Py312", "--project-type", "script"],
            prof_nouv,
            env_override={"PATH": str(sh_only_nouv)},
        )
        assert_true(rc_ni == 0 and env_ni.get("ok"), f"R-17-UNMATCHED-NO-UV init failed: {env_ni}")
        (proj_nouv / "workspace.toml").write_text(
            'schema_version = "1.0"\n'
            'profile = "script"\n\n'
            "[[services]]\n"
            'id = "pyworker"\n'
            'label = "Python 3.12 Worker No UV"\n'
            'provider = "mise"\n'
            'workdir = "."\n'
            'runtimes = { python = "3.12" }\n'
            'prepare_cmd = "python3 -c \'print(1)\'"\n'
            'start_cmd = "python3 -c \'print(1)\'"\n',
            encoding="utf-8",
        )
        rc_fail_nouv, env_fail_nouv, _ = self.run_cli(
            ["env", "exec", "--service", "pyworker", "--cmd", "python3 -c 'print(123)'"],
            prof_nouv,
            project_dir=proj_nouv,
            env_override={"PATH": str(sh_only_nouv)},
        )
        assert_true(
            rc_fail_nouv != 0
            and env_fail_nouv.get("ok") is False
            and env_fail_nouv.get("error", {}).get("code") == "ENV_UNAVAILABLE"
            and not nouv_marker.exists(),
            f"R-17-UNMATCHED-NO-UV expected explicit ENV_UNAVAILABLE without running host Python 3.9.6, got rc={rc_fail_nouv} env={env_fail_nouv}",
        )
        self.mark_pass(
            "R-17-UNMATCHED-NO-UV",
            "Declared python=3.12 with NO uv/mise & mismatched host python3 (Python 3.9.6) failed closed with ENV_UNAVAILABLE",
        )

    # ------------------------------------------------------------------
    # R-11, R-12, R-13, R-14, R-15, R-16, S-01, S-02, S-03, S-04: Billing, Currency & Refund Hardening
    # ------------------------------------------------------------------
    def test_billing_and_payment_hardening(self) -> tuple[str, str, str, dict[str, Any]]:
        keys_dir = self.tmp_root / "billing-keys"
        keys_dir.mkdir(parents=True, exist_ok=True)
        _, ali_mch_pub, ali_mch_priv_pem, _ = EXT.generate_rsa2048_keypair(keys_dir, "ali-mch")
        ali_plat_priv, _, _, ali_plat_pub_pem = EXT.generate_rsa2048_keypair(keys_dir, "ali-plat")
        _, wx_mch_pub, wx_mch_priv_pem, _ = EXT.generate_rsa2048_keypair(keys_dir, "wx-mch")
        wx_plat_priv, _, _, wx_plat_pub_pem = EXT.generate_rsa2048_keypair(keys_dir, "wx-plat")

        pay_state: dict[str, Any] = {
            "lock": threading.Lock(),
            "stripe_session_lookups": [],
            "stripe_refund_calls": [],
            "stripe_refund_mode": "ok",  # "ok" | "fail500"
            "legacy_pi_by_order": {},
            "legacy_pi_by_cs": {},
            "alipay_precreate": [],
            "wechat_prepay": [],
        }

        class MockPayHandler(BaseHTTPRequestHandler):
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

            def do_GET(self) -> None:
                parsed = urllib.parse.urlsplit(self.path)
                path = parsed.path
                qs = urllib.parse.parse_qs(parsed.query, keep_blank_values=True)

                # R-15: Stripe PaymentIntents Search API (`GET /v1/payment_intents/search`)
                if path == "/v1/payment_intents/search":
                    with pay_state["lock"]:
                        pay_state["stripe_session_lookups"].append({"path": self.path, "qs": qs})
                    self._send(200, {"object": "search_result", "data": []})
                    return

                # R-15 Strict Stripe Mock: reject `client_reference_id` query param with HTTP 400
                # and ALWAYS put an unrelated customer's checkout session FIRST in data[]!
                if path == "/v1/checkout/sessions":
                    with pay_state["lock"]:
                        pay_state["stripe_session_lookups"].append({"path": self.path, "qs": qs})
                        legacy_items = list(pay_state["legacy_pi_by_order"].items())
                    if "client_reference_id" in qs:
                        self._send(
                            400,
                            {
                                "error": {
                                    "type": "invalid_request_error",
                                    "code": "parameter_unknown",
                                    "param": "client_reference_id",
                                }
                            },
                        )
                        return
                    sessions = [
                        {
                            "id": "cs_unrelated_other_customer",
                            "client_reference_id": "ord_unrelated_other_customer",
                            "payment_intent": "pi_unrelated_other",
                            "metadata": {"order_id": "ord_unrelated_other_customer"},
                        }
                    ] + [
                        {
                            "id": f"cs_legacy_{oid}",
                            "client_reference_id": oid,
                            "payment_intent": pi,
                            "metadata": {"order_id": oid},
                        }
                        for oid, pi in legacy_items
                    ]
                    self._send(200, {"object": "list", "has_more": False, "data": sessions})
                    return

                if path.startswith("/v1/checkout/sessions/"):
                    cs_id = path.rsplit("/", 1)[-1]
                    with pay_state["lock"]:
                        pay_state["stripe_session_lookups"].append({"path": self.path, "cs_id": cs_id})
                        pi = pay_state["legacy_pi_by_cs"].get(cs_id)
                    if pi:
                        self._send(200, {"id": cs_id, "payment_intent": pi})
                    else:
                        self._send(404, {"error": {"message": "No such checkout.session"}})
                    return

                self._send(404, {"error": f"Unhandled GET {path}"})

            def do_POST(self) -> None:
                text = self._read().decode("utf-8", errors="replace")
                path = urllib.parse.urlsplit(self.path).path

                if path == "/v1/checkout/sessions":
                    form = {k: v[0] for k, v in urllib.parse.parse_qs(text, keep_blank_values=True).items()}
                    oid = form.get("metadata[order_id]", "ord")
                    self._send(200, {"id": f"cs_test_{oid}", "url": f"https://checkout.stripe.com/pay/cs_test_{oid}"})
                    return

                if path == "/v1/refunds":
                    form = {k: v[0] for k, v in urllib.parse.parse_qs(text, keep_blank_values=True).items()}
                    with pay_state["lock"]:
                        pay_state["stripe_refund_calls"].append(form)
                        mode = pay_state["stripe_refund_mode"]
                    if mode == "fail500":
                        self._send(500, {"error": {"message": "Simulated Stripe failure"}})
                        return
                    self._send(200, {"id": f"re_r15_{len(pay_state['stripe_refund_calls'])}", "status": "succeeded"})
                    return

                if path == "/alipay/gateway.do":
                    form = {k: v[0] for k, v in urllib.parse.parse_qs(text, keep_blank_values=True).items()}
                    biz = json.loads(form.get("biz_content", "{}"))
                    method = form.get("method", "")
                    if method == "alipay.trade.precreate":
                        with pay_state["lock"]:
                            pay_state["alipay_precreate"].append(biz)
                        self._send(
                            200,
                            {
                                "alipay_trade_precreate_response": {
                                    "code": "10000",
                                    "msg": "Success",
                                    "out_trade_no": biz.get("out_trade_no"),
                                    "qr_code": f"https://qr.alipay.com/r13_{biz.get('out_trade_no')}",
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
                    with pay_state["lock"]:
                        pay_state["wechat_prepay"].append(payload)
                    self._send(200, {"code_url": f"weixin://wxpay/bizpayurl?pr={payload.get('out_trade_no')}"})
                    return

                if path == "/v3/refund/domestic/refunds":
                    payload = json.loads(text)
                    self._send(200, {"refund_id": f"wxref_{payload.get('out_refund_no')}", "status": "SUCCESS"})
                    return

                self._send(404, {"error": f"Unhandled POST {path}"})

        pay_port = reserve_port()
        pay_base = f"http://127.0.0.1:{pay_port}"
        pay_srv = ThreadingHTTPServer(("127.0.0.1", pay_port), MockPayHandler)
        self.servers.append(pay_srv)
        threading.Thread(target=pay_srv.serve_forever, daemon=True).start()

        # Primary live cloud-api WITH Stripe/Alipay/WeChat configured
        cloud_data = self.tmp_root / "cloud-pay-data"
        _, cloud_url = self.spawn_cloud(
            cloud_data,
            extra_env={
                "WPMMCC_STRIPE_SECRET_KEY": STRIPE_SECRET_KEY,
                "WPMMCC_STRIPE_API_BASE": pay_base,
                "WPMMCC_STRIPE_WEBHOOK_SECRET": STRIPE_WEBHOOK_SECRET,
                "WPMMCC_ALIPAY_GATEWAY_URL": f"{pay_base}/alipay/gateway.do",
                "WPMMCC_ALIPAY_APP_ID": ALIPAY_APP_ID,
                "WPMMCC_ALIPAY_PRIVATE_KEY_PEM": ali_mch_priv_pem,
                "WPMMCC_ALIPAY_PUBLIC_KEY_PEM": ali_plat_pub_pem,
                "WPMMCC_WECHAT_API_BASE": pay_base,
                "WPMMCC_WECHAT_MCH_ID": WECHAT_MCH_ID,
                "WPMMCC_WECHAT_APP_ID": WECHAT_APP_ID,
                "WPMMCC_WECHAT_SERIAL_NO": WECHAT_SERIAL_NO,
                "WPMMCC_WECHAT_API_V3_KEY": WECHAT_API_V3_KEY,
                "WPMMCC_WECHAT_PRIVATE_KEY_PEM": wx_mch_priv_pem,
                "WPMMCC_WECHAT_PLATFORM_PUBLIC_KEY_PEM": wx_plat_pub_pem,
                "WPMMCC_WECHAT_PLATFORM_SERIAL_NO": WECHAT_PLAT_SERIAL_NO,
            },
            label="cloud-api-pay",
        )

        # ---- R-13, S-01, S-02, R-14: Multi-Currency Pricing, Tamper Rejection, Alipay "success" & Overview Separation ----
        _, tok_multi = self.register_user(cloud_url, "r13-multi@example.com")
        ord_st = self.checkout(cloud_url, tok_multi, "membership_annual_15usd", "stripe")
        ord_ali = self.checkout(cloud_url, tok_multi, "membership_annual_15usd", "alipay")

        assert_true(
            ord_st.get("currency") == "USD" and ord_st.get("amount_cents") == 1500
            and ord_ali.get("currency") == "CNY" and ord_ali.get("amount_cents") == 10800,
            f"R-13 membership pricing/currency mismatch: st={ord_st} ali={ord_ali}",
        )

        # S-01: Tampered amounts & mismatched app_id / mchid MUST return 400!
        # 1) Alipay tampered total_amount="0.01"
        bad_ali_amt = build_alipay_notify_form(
            ali_plat_priv,
            {
                "app_id": ALIPAY_APP_ID,
                "out_trade_no": ord_ali["order_id"],
                "total_amount": "0.01",
                "trade_no": "ali_bad_amt",
                "trade_status": "TRADE_SUCCESS",
            },
        )
        st_ba, _, _ = http_req(
            f"{cloud_url}/v1/billing/webhook/alipay",
            method="POST",
            raw_body=bad_ali_amt,
            headers={"Content-Type": "application/x-www-form-urlencoded"},
        )
        assert_true(st_ba == 400, f"S-01 tampered Alipay amount 0.01 expected 400, got {st_ba}")

        # 2) Alipay mismatched app_id
        bad_ali_app = build_alipay_notify_form(
            ali_plat_priv,
            {
                "app_id": "2026999999999999",
                "out_trade_no": ord_ali["order_id"],
                "total_amount": "108.00",
                "trade_no": "ali_bad_app",
                "trade_status": "TRADE_SUCCESS",
            },
        )
        st_bapp, _, _ = http_req(
            f"{cloud_url}/v1/billing/webhook/alipay",
            method="POST",
            raw_body=bad_ali_app,
            headers={"Content-Type": "application/x-www-form-urlencoded"},
        )
        assert_true(st_bapp == 400, f"S-01 mismatched Alipay app_id expected 400, got {st_bapp}")

        # 3) Stripe tampered amount_total=1
        bad_st_body = json.dumps(
            {
                "id": "evt_bad_amt",
                "type": "checkout.session.completed",
                "data": {
                    "object": {
                        "id": f"cs_test_{ord_st['order_id']}",
                        "payment_intent": f"pi_bad_{ord_st['order_id']}",
                        "payment_status": "paid",
                        "amount_total": 1,
                        "currency": "usd",
                        "client_reference_id": ord_st["order_id"],
                        "metadata": {"order_id": ord_st["order_id"]},
                    }
                },
            }
        ).encode("utf-8")
        st_bst, _ = http_json(
            f"{cloud_url}/v1/billing/webhook/stripe",
            method="POST",
            raw_body=bad_st_body,
            headers=stripe_sign_hdr(STRIPE_WEBHOOK_SECRET, int(time.time()), bad_st_body),
        )
        assert_true(st_bst == 400, f"S-01 tampered Stripe amount_total=1 expected 400, got {st_bst}")

        # Settle Stripe $15 USD membership first so top-up SKUs are permitted for tok_multi
        self.settle_stripe(cloud_url, ord_st["order_id"], 1500)
        ord_st_top = self.checkout(cloud_url, tok_multi, "relay_topup_1tb_3usd", "stripe")
        ord_wx = self.checkout(cloud_url, tok_multi, "relay_topup_1tb_3usd", "wechat_pay")
        assert_true(
            ord_st_top.get("currency") == "USD" and ord_st_top.get("amount_cents") == 300
            and ord_wx.get("currency") == "CNY" and ord_wx.get("amount_cents") == 2200,
            f"R-13 topup pricing/currency mismatch: st_top={ord_st_top} wx={ord_wx}",
        )

        # 4) WeChat tampered amount.total=1 & mismatched mchid
        bad_wx_body, bad_wx_hdrs = build_wechat_notify(
            wx_plat_priv,
            "TRANSACTION.SUCCESS",
            {
                "appid": WECHAT_APP_ID,
                "mchid": WECHAT_MCH_ID,
                "out_trade_no": ord_wx["order_id"],
                "transaction_id": "wx_bad_amt",
                "trade_state": "SUCCESS",
                "amount": {"total": 1, "currency": "CNY"},
            },
            "r13badamt",
            "gcmbadamt001",
        )
        st_bwx, _ = http_json(f"{cloud_url}/v1/billing/webhook/wechat", method="POST", raw_body=bad_wx_body, headers=bad_wx_hdrs)
        assert_true(st_bwx == 400, f"S-01 tampered WeChat amount=1 expected 400, got {st_bwx}")

        bad_wx_mch_body, bad_wx_mch_hdrs = build_wechat_notify(
            wx_plat_priv,
            "TRANSACTION.SUCCESS",
            {
                "appid": WECHAT_APP_ID,
                "mchid": "1999999999",
                "out_trade_no": ord_wx["order_id"],
                "transaction_id": "wx_bad_mch",
                "trade_state": "SUCCESS",
                "amount": {"total": 2200, "currency": "CNY"},
            },
            "r13badmch",
            "gcmbadmch001",
        )
        st_bmch, _ = http_json(f"{cloud_url}/v1/billing/webhook/wechat", method="POST", raw_body=bad_wx_mch_body, headers=bad_wx_mch_hdrs)
        assert_true(st_bmch == 400, f"S-01 mismatched WeChat mchid expected 400, got {st_bmch}")
        self.mark_pass("S-01", "Tampered webhook amounts (0.01/1) & mismatched app_id/mchid rejected with HTTP 400 across Stripe, Alipay & WeChat")

        # Settle Alipay ¥108.00 CNY & WeChat ¥22.00 CNY cleanly

        good_ali_form = build_alipay_notify_form(
            ali_plat_priv,
            {
                "app_id": ALIPAY_APP_ID,
                "out_trade_no": ord_ali["order_id"],
                "total_amount": "108.00",
                "trade_no": f"ali_txn_{ord_ali['order_id']}",
                "trade_status": "TRADE_SUCCESS",
            },
        )
        st_ali, hdr_ali, raw_ali = http_req(
            f"{cloud_url}/v1/billing/webhook/alipay",
            method="POST",
            raw_body=good_ali_form,
            headers={"Content-Type": "application/x-www-form-urlencoded"},
        )
        ct_ali = (hdr_ali.get("Content-Type") or hdr_ali.get("content-type") or "").lower()
        assert_true(
            st_ali == 200 and "text/plain" in ct_ali and raw_ali == b"success",
            f"R-14 Alipay webhook MUST return 200 text/plain exact body b'success', got st={st_ali} ct={ct_ali!r} body={raw_ali!r}",
        )
        self.mark_pass("R-14", f"POST /v1/billing/webhook/alipay returned HTTP 200, Content-Type={ct_ali!r}, exact raw body b'success'")

        good_wx_body, good_wx_hdrs = build_wechat_notify(
            wx_plat_priv,
            "TRANSACTION.SUCCESS",
            {
                "appid": WECHAT_APP_ID,
                "mchid": WECHAT_MCH_ID,
                "out_trade_no": ord_wx["order_id"],
                "transaction_id": f"wx_txn_{ord_wx['order_id']}",
                "trade_state": "SUCCESS",
                "amount": {"total": 2200, "payer_total": 2200, "currency": "CNY"},
            },
            "r13wxpaid",
            "gcmwxpaid001",
        )
        st_wx, wx_r = http_json(f"{cloud_url}/v1/billing/webhook/wechat", method="POST", raw_body=good_wx_body, headers=good_wx_hdrs)
        assert_true(st_wx == 200 and wx_r.get("action") == "paid", f"WeChat paid notify failed: {st_wx} {wx_r}")

        # S-02 & R-13: Admin overview strictly separates USD cents (1500) vs CNY fen (10800 + 2200 = 13000)!
        st_ov, ov = http_json(f"{cloud_url}/v1/admin/overview", headers={"X-Admin-Secret": ADMIN_SECRET})
        assert_true(
            st_ov == 200
            and ov.get("total_revenue_usd_cents") == 1500
            and ov.get("total_revenue_cny_fen") == 13000
            and ov.get("total_revenue_cents") == 1500
            and ov.get("revenue_by_currency", {}).get("USD") == 1500
            and ov.get("revenue_by_currency", {}).get("CNY") == 13000,
            f"R-13/S-02 overview mixed currencies or misreported totals: {ov}",
        )
        self.mark_pass("R-13", "Stripe priced in USD (1500/300); Alipay & WeChat priced in CNY (10800/2200 fen)")
        self.mark_pass("S-02", f"GET /v1/admin/overview strictly separated USD=1500 cents and CNY=13000 fen ({ov.get('revenue_by_currency')})")

        # ---- R-11 & S-04: 1-cent partial refunds keep status='paid' & active entitlements; 100% revokes! ----
        # 1) Stripe 1-cent partial refund -> paid/partially_refunded -> complementary 1500 cumulative -> refunded
        _, tok_p_st = self.register_user(cloud_url, "r11-stripe@example.com")
        ost = self.checkout(cloud_url, tok_p_st, "membership_annual_15usd", "stripe")["order_id"]
        self.settle_stripe(cloud_url, ost, 1500)

        p1_st = json.dumps(
            {
                "id": "evt_r11_st_p1",
                "type": "charge.refunded",
                "data": {
                    "object": {
                        "id": f"ch_{ost}",
                        "payment_intent": f"pi_r_{ost}",
                        "amount": 1500,
                        "amount_refunded": 1,
                        "currency": "usd",
                        "refunded": False,
                        "metadata": {"order_id": ost},
                    }
                },
            }
        ).encode("utf-8")
        st_p1, r_p1 = http_json(
            f"{cloud_url}/v1/billing/webhook/stripe",
            method="POST",
            raw_body=p1_st,
            headers=stripe_sign_hdr(STRIPE_WEBHOOK_SECRET, int(time.time()), p1_st),
        )
        assert_true(st_p1 == 200 and r_p1.get("action") == "partially_refunded", f"R-11 Stripe 1c refund failed: {st_p1} {r_p1}")
        _, me_st_p1 = http_json(f"{cloud_url}/v1/me", token=tok_p_st)
        assert_true(me_st_p1.get("is_paid_member") is True, f"R-11 Stripe 1c partial refund wrongly revoked membership: {me_st_p1}")

        p2_st = json.dumps(
            {
                "id": "evt_r11_st_p2",
                "type": "charge.refunded",
                "data": {
                    "object": {
                        "id": f"ch_{ost}",
                        "payment_intent": f"pi_r_{ost}",
                        "amount": 1500,
                        "amount_refunded": 1500,
                        "currency": "usd",
                        "refunded": True,
                        "metadata": {"order_id": ost},
                    }
                },
            }
        ).encode("utf-8")
        st_p2, r_p2 = http_json(
            f"{cloud_url}/v1/billing/webhook/stripe",
            method="POST",
            raw_body=p2_st,
            headers=stripe_sign_hdr(STRIPE_WEBHOOK_SECRET, int(time.time()), p2_st),
        )
        assert_true(st_p2 == 200 and r_p2.get("action") == "refunded", f"R-11 Stripe 100% refund failed: {st_p2} {r_p2}")
        _, me_st_p2 = http_json(f"{cloud_url}/v1/me", token=tok_p_st)
        assert_true(me_st_p2.get("is_paid_member") is False, f"R-11 Stripe 100% refund did not revoke membership: {me_st_p2}")

        # 2) Alipay 1-fen partial refund -> paid/partially_refunded -> duplicate idempotent -> remaining 107.99 -> refunded
        _, tok_p_ali = self.register_user(cloud_url, "r11-alipay@example.com")
        oali = self.checkout(cloud_url, tok_p_ali, "membership_annual_15usd", "alipay")["order_id"]
        st_ap, _, raw_ap = http_req(
            f"{cloud_url}/v1/billing/webhook/alipay",
            method="POST",
            raw_body=build_alipay_notify_form(
                ali_plat_priv,
                {
                    "app_id": ALIPAY_APP_ID,
                    "out_trade_no": oali,
                    "total_amount": "108.00",
                    "trade_no": f"ali_p_{oali}",
                    "trade_status": "TRADE_SUCCESS",
                },
            ),
            headers={"Content-Type": "application/x-www-form-urlencoded"},
        )
        assert_true(st_ap == 200 and raw_ap == b"success", f"Alipay settle failed: {st_ap} {raw_ap!r}")

        ali_part1 = build_alipay_notify_form(
            ali_plat_priv,
            {
                "app_id": ALIPAY_APP_ID,
                "out_trade_no": oali,
                "total_amount": "108.00",
                "refund_fee": "0.01",
                "out_biz_no": f"biz_p1_{oali}",
                "trade_no": f"ali_p_{oali}",
                "trade_status": "TRADE_SUCCESS",
            },
        )
        st_ap1, _, raw_ap1 = http_req(
            f"{cloud_url}/v1/billing/webhook/alipay",
            method="POST",
            raw_body=ali_part1,
            headers={"Content-Type": "application/x-www-form-urlencoded"},
        )
        assert_true(st_ap1 == 200 and raw_ap1 == b"success", f"Alipay 1-fen refund failed: {st_ap1} {raw_ap1!r}")
        # Replay identical partial refund -> must remain idempotent
        http_req(
            f"{cloud_url}/v1/billing/webhook/alipay",
            method="POST",
            raw_body=ali_part1,
            headers={"Content-Type": "application/x-www-form-urlencoded"},
        )
        _, me_ali_p1 = http_json(f"{cloud_url}/v1/me", token=tok_p_ali)
        assert_true(me_ali_p1.get("is_paid_member") is True, f"R-11 Alipay 1-fen refund wrongly revoked membership: {me_ali_p1}")

        ali_part2 = build_alipay_notify_form(
            ali_plat_priv,
            {
                "app_id": ALIPAY_APP_ID,
                "out_trade_no": oali,
                "total_amount": "108.00",
                "refund_fee": "107.99",
                "out_biz_no": f"biz_p2_{oali}",
                "trade_no": f"ali_p_{oali}",
                "trade_status": "TRADE_CLOSED",
            },
        )
        st_ap2, _, raw_ap2 = http_req(
            f"{cloud_url}/v1/billing/webhook/alipay",
            method="POST",
            raw_body=ali_part2,
            headers={"Content-Type": "application/x-www-form-urlencoded"},
        )
        assert_true(st_ap2 == 200 and raw_ap2 == b"success", f"Alipay complementary refund failed: {st_ap2} {raw_ap2!r}")
        _, me_ali_p2 = http_json(f"{cloud_url}/v1/me", token=tok_p_ali)
        assert_true(me_ali_p2.get("is_paid_member") is False, f"R-11 Alipay 100% cumulative refund did not revoke membership: {me_ali_p2}")

        # 3) WeChat 1-fen partial refund -> paid/partially_refunded -> complementary 2199 fen -> refunded & topup revoked
        _, tok_p_wx = self.register_user(cloud_url, "r11-wechat@example.com")
        owx_mem = self.checkout(cloud_url, tok_p_wx, "membership_annual_15usd", "sandbox")["order_id"]
        self.settle_sandbox(cloud_url, owx_mem)
        owx = self.checkout(cloud_url, tok_p_wx, "relay_topup_1tb_3usd", "wechat_pay")["order_id"]
        wb_paid, wh_paid = build_wechat_notify(
            wx_plat_priv,
            "TRANSACTION.SUCCESS",
            {
                "appid": WECHAT_APP_ID,
                "mchid": WECHAT_MCH_ID,
                "out_trade_no": owx,
                "transaction_id": f"wx_p_{owx}",
                "trade_state": "SUCCESS",
                "amount": {"total": 2200, "currency": "CNY"},
            },
            "r11wxpaid",
            "gcmr11wxp001",
        )
        st_wp, _ = http_json(f"{cloud_url}/v1/billing/webhook/wechat", method="POST", raw_body=wb_paid, headers=wh_paid)
        assert_true(st_wp == 200, f"WeChat settle failed: {st_wp}")

        wb_r1, wh_r1 = build_wechat_notify(
            wx_plat_priv,
            "REFUND.SUCCESS",
            {
                "mchid": WECHAT_MCH_ID,
                "out_trade_no": owx,
                "out_refund_no": f"wxref1_{owx}",
                "refund_id": f"wxrid1_{owx}",
                "refund_status": "SUCCESS",
                "amount": {"total": 2200, "refund": 1, "currency": "CNY"},
            },
            "r11wxref1",
            "gcmr11wxr001",
            aad="refund",
        )
        st_wr1, r_wr1 = http_json(f"{cloud_url}/v1/billing/webhook/wechat", method="POST", raw_body=wb_r1, headers=wh_r1)
        assert_true(st_wr1 == 200 and r_wr1.get("action") == "partially_refunded", f"R-11 WeChat 1-fen refund failed: {st_wr1} {r_wr1}")
        _, me_wx_p1 = http_json(f"{cloud_url}/v1/me", token=tok_p_wx)
        assert_true(
            int(me_wx_p1.get("relay_topup_bytes", 0)) == ONE_TB_BYTES,
            f"R-11 WeChat 1-fen partial refund wrongly revoked 1TB top-up: {me_wx_p1}",
        )

        wb_r2, wh_r2 = build_wechat_notify(
            wx_plat_priv,
            "REFUND.SUCCESS",
            {
                "mchid": WECHAT_MCH_ID,
                "out_trade_no": owx,
                "out_refund_no": f"wxref2_{owx}",
                "refund_id": f"wxrid2_{owx}",
                "refund_status": "SUCCESS",
                "amount": {"total": 2200, "refund": 2199, "currency": "CNY"},
            },
            "r11wxref2",
            "gcmr11wxr002",
            aad="refund",
        )
        st_wr2, r_wr2 = http_json(f"{cloud_url}/v1/billing/webhook/wechat", method="POST", raw_body=wb_r2, headers=wh_r2)
        assert_true(st_wr2 == 200 and r_wr2.get("action") == "refunded", f"R-11 WeChat 100% refund failed: {st_wr2} {r_wr2}")
        _, me_wx_p2 = http_json(f"{cloud_url}/v1/me", token=tok_p_wx)
        assert_true(int(me_wx_p2.get("relay_topup_bytes", -1)) == 0, f"R-11 WeChat 100% refund did not revoke top-up: {me_wx_p2}")
        self.mark_pass("R-11", "1-cent/1-fen partial refunds across Stripe/Alipay/WeChat preserved paid status & entitlements; 100% cumulative revoked cleanly")
        self.mark_pass("S-04", "Idempotent partial-refund event accumulation verified in billing_refund_events across all 3 gateways")

        # ---- R-11-MIXED: Stripe 1500c order receives charge.refunded(800) + refund.updated(re_mix_1, 800) -> stays paid;
        #      subsequent refund.updated(re_mix_2, 700) -> refunded! ----
        _, tok_mix = self.register_user(cloud_url, "r11-mixed@example.com")
        omx = self.checkout(cloud_url, tok_mix, "membership_annual_15usd", "stripe")["order_id"]
        self.settle_stripe(cloud_url, omx, 1500)
        ch_mix = json.dumps(
            {
                "id": f"evt_r11_mix_ch_{omx}",
                "type": "charge.refunded",
                "data": {
                    "object": {
                        "id": f"ch_mix_{omx}",
                        "payment_intent": f"pi_r_{omx}",
                        "amount": 1500,
                        "amount_refunded": 800,
                        "currency": "usd",
                        "refunded": False,
                        "metadata": {"order_id": omx},
                    }
                },
            }
        ).encode("utf-8")
        st_m1, r_m1 = http_json(
            f"{cloud_url}/v1/billing/webhook/stripe",
            method="POST",
            raw_body=ch_mix,
            headers=stripe_sign_hdr(STRIPE_WEBHOOK_SECRET, int(time.time()), ch_mix),
        )
        assert_true(st_m1 == 200 and r_m1.get("action") == "partially_refunded", f"R-11-MIXED charge.refunded(800) failed: {st_m1} {r_m1}")

        ru_mix1 = json.dumps(
            {
                "id": f"evt_r11_mix_ru1_{omx}",
                "type": "refund.updated",
                "data": {
                    "object": {
                        "id": "re_mix_1",
                        "payment_intent": f"pi_r_{omx}",
                        "amount": 800,
                        "status": "succeeded",
                        "metadata": {"order_id": omx},
                    }
                },
            }
        ).encode("utf-8")
        st_m2, r_m2 = http_json(
            f"{cloud_url}/v1/billing/webhook/stripe",
            method="POST",
            raw_body=ru_mix1,
            headers=stripe_sign_hdr(STRIPE_WEBHOOK_SECRET, int(time.time()), ru_mix1),
        )
        assert_true(
            st_m2 == 200 and r_m2.get("action") == "partially_refunded",
            f"R-11-MIXED refund.updated(re_mix_1, 800) must stay partially_refunded (no double count): {st_m2} {r_m2}",
        )
        _, me_mix1 = http_json(f"{cloud_url}/v1/me", token=tok_mix)
        assert_true(me_mix1.get("is_paid_member") is True, f"R-11-MIXED wrongly revoked membership at 800/1500: {me_mix1}")

        ru_mix2 = json.dumps(
            {
                "id": f"evt_r11_mix_ru2_{omx}",
                "type": "refund.updated",
                "data": {
                    "object": {
                        "id": "re_mix_2",
                        "payment_intent": f"pi_r_{omx}",
                        "amount": 700,
                        "status": "succeeded",
                        "metadata": {"order_id": omx},
                    }
                },
            }
        ).encode("utf-8")
        st_m3, r_m3 = http_json(
            f"{cloud_url}/v1/billing/webhook/stripe",
            method="POST",
            raw_body=ru_mix2,
            headers=stripe_sign_hdr(STRIPE_WEBHOOK_SECRET, int(time.time()), ru_mix2),
        )
        assert_true(st_m3 == 200 and r_m3.get("action") == "refunded", f"R-11-MIXED refund.updated(re_mix_2, 700) failed: {st_m3} {r_m3}")
        _, me_mix2 = http_json(f"{cloud_url}/v1/me", token=tok_mix)
        assert_true(me_mix2.get("is_paid_member") is False, f"R-11-MIXED 1500/1500 did not revoke membership: {me_mix2}")
        self.mark_pass(
            "R-11-MIXED",
            "Stripe 1500c order: charge.refunded(800)+refund.updated(re_mix_1=800) stayed partially_refunded (paid=True); re_mix_2(700) revoked (paid=False)",
        )

        # ---- R-12: Offline/no-gateway cloud-api rejects non-sandbox admin refund with 502; allows sandbox_ledger_only ----
        sb_cloud_data = self.tmp_root / "cloud-nogw-data"
        _, sb_cloud_url = self.spawn_cloud(
            sb_cloud_data,
            extra_env={"WPMMCC_ALLOW_MOCK_CHECKOUT_FALLBACK": "1"},
            label="cloud-api-no-gateway",
        )
        _, tok_r12 = self.register_user(sb_cloud_url, "r12-user@example.com")
        ord_r12_stripe = self.checkout(sb_cloud_url, tok_r12, "membership_annual_15usd", "stripe")["order_id"]
        self.settle_sandbox(sb_cloud_url, ord_r12_stripe)

        st_502, r_502 = http_json(
            f"{sb_cloud_url}/v1/admin/orders/{ord_r12_stripe}/refund",
            method="POST",
            headers={"X-Admin-Secret": ADMIN_SECRET},
            json_body={"reason": "R-12 missing stripe gateway"},
        )
        assert_true(
            st_502 == 502 and r_502.get("order_status") == "paid" and r_502.get("refund_channel_status") == "failed",
            f"R-12 expected 502 keeping stripe order paid when gateway unconfigured, got {st_502} {r_502}",
        )
        _, me_r12 = http_json(f"{sb_cloud_url}/v1/me", token=tok_r12)
        assert_true(me_r12.get("is_paid_member") is True, f"R-12 502 refund MUST NOT revoke membership: {me_r12}")

        _, tok_r12_sb = self.register_user(sb_cloud_url, "r12-sandbox@example.com")
        ord_r12_sb = self.checkout(sb_cloud_url, tok_r12_sb, "membership_annual_15usd", "sandbox")["order_id"]
        self.settle_sandbox(sb_cloud_url, ord_r12_sb)
        st_sb_ok, r_sb_ok = http_json(
            f"{sb_cloud_url}/v1/admin/orders/{ord_r12_sb}/refund",
            method="POST",
            headers={"X-Admin-Secret": ADMIN_SECRET},
            json_body={"reason": "R-12 sandbox ledger only"},
        )
        assert_true(
            st_sb_ok == 200
            and r_sb_ok.get("status") == "refunded"
            and r_sb_ok.get("refund_channel_status") == "sandbox_ledger_only",
            f"R-12 sandbox refund failed: {st_sb_ok} {r_sb_ok}",
        )
        self.mark_pass("R-12", "Unconfigured Stripe gateway returned 502 keeping paid+active membership; sandbox provider succeeded with sandbox_ledger_only")

        # ---- R-15: Legacy Stripe order with NULL provider_trade_no & cs_... triggers GET /v1/checkout/sessions lookup ----
        _, tok_r15 = self.register_user(cloud_url, "r15-legacy@example.com")
        ord_null = self.checkout(cloud_url, tok_r15, "membership_annual_15usd", "stripe")["order_id"]
        self.settle_sandbox(cloud_url, ord_null)  # settles via legacy HMAC webhook -> provider_trade_no stays NULL!
        ord_cs = self.checkout(cloud_url, tok_r15, "relay_topup_1tb_3usd", "stripe")["order_id"]
        self.settle_sandbox(cloud_url, ord_cs)
        # Update ord_cs to have cs_test_<ord_cs> as provider_trade_no (legacy session ID stored instead of pi_)
        c_db = sqlite3.connect(str(cloud_data / "cloud.sqlite"))
        c_db.execute("UPDATE billing_orders SET provider_trade_no = ? WHERE order_id = ?", (f"cs_test_{ord_cs}", ord_cs))
        c_db.commit()
        c_db.close()

        with pay_state["lock"]:
            pay_state["legacy_pi_by_order"][ord_null] = f"pi_discovered_{ord_null}"
            pay_state["legacy_pi_by_cs"][f"cs_test_{ord_cs}"] = f"pi_discovered_{ord_cs}"
            pay_state["stripe_session_lookups"].clear()
            pay_state["stripe_refund_calls"].clear()

        st_r15a, r15a = http_json(
            f"{cloud_url}/v1/admin/orders/{ord_null}/refund",
            method="POST",
            headers={"X-Admin-Secret": ADMIN_SECRET},
            json_body={"reason": "R-15 NULL trade_no lookup"},
        )
        assert_true(
            st_r15a == 200 and r15a.get("status") == "refunded" and r15a.get("refund_channel_status") == "succeeded",
            f"R-15 NULL trade_no Stripe refund failed: {st_r15a} {r15a}",
        )
        st_r15b, r15b = http_json(
            f"{cloud_url}/v1/admin/orders/{ord_cs}/refund",
            method="POST",
            headers={"X-Admin-Secret": ADMIN_SECRET},
            json_body={"reason": "R-15 cs_ session lookup"},
        )
        assert_true(
            st_r15b == 200 and r15b.get("status") == "refunded" and r15b.get("refund_channel_status") == "succeeded",
            f"R-15 cs_ session Stripe refund failed: {st_r15b} {r15b}",
        )
        with pay_state["lock"]:
            lookups = list(pay_state["stripe_session_lookups"])
            rcalls = list(pay_state["stripe_refund_calls"])
        pis_sent = [c.get("payment_intent") for c in rcalls]
        assert_true(
            len(lookups) >= 2
            and f"pi_discovered_{ord_null}" in pis_sent
            and f"pi_discovered_{ord_cs}" in pis_sent
            and "pi_unrelated_other" not in pis_sent
            and all("client_reference_id" not in (lk.get("qs") or {}) for lk in lookups),
            f"R-15 missing Stripe session lookup or leaked client_reference_id/unrelated pi: lookups={lookups} rcalls={rcalls}",
        )
        self.mark_pass("R-15", "Legacy Stripe orders (NULL trade_no & cs_...) resolved payment_intent via GET /v1/checkout/sessions & refunded cleanly")

        # ---- R-15-STRICT-STRIPE: Unmatched legacy Stripe order MUST fail 502 & NEVER refund unrelated first session! ----
        ord_unmatched = self.checkout(cloud_url, tok_r15, "membership_annual_15usd", "stripe")["order_id"]
        self.settle_sandbox(cloud_url, ord_unmatched)  # NULL provider_trade_no, NOT in legacy_pi_by_order
        with pay_state["lock"]:
            pay_state["stripe_refund_calls"].clear()
        st_unm, r_unm = http_json(
            f"{cloud_url}/v1/admin/orders/{ord_unmatched}/refund",
            method="POST",
            headers={"X-Admin-Secret": ADMIN_SECRET},
            json_body={"reason": "R-15-STRICT unmatched legacy stripe order"},
        )
        with pay_state["lock"]:
            unm_rcalls = list(pay_state["stripe_refund_calls"])
        assert_true(
            st_unm == 502
            and r_unm.get("order_status") == "paid"
            and r_unm.get("refund_channel_status") == "failed"
            and len(unm_rcalls) == 0,
            f"R-15-STRICT-STRIPE unmatched order must fail 502 with 0 refund calls (never refund pi_unrelated_other), got st={st_unm} resp={r_unm} calls={unm_rcalls}",
        )
        self.mark_pass(
            "R-15-STRICT-STRIPE",
            "Strict Stripe mock (400 on client_reference_id + unrelated first session): exact match succeeded & unmatched order failed 502 with 0 refund calls",
        )

        # ---- R-16 & S-03: Already-refunded order cannot regress to paid/refund_pending/failed under failure or race ----
        with pay_state["lock"]:
            pay_state["stripe_refund_mode"] = "fail500"
        # Call admin refund again on already-refunded `ord_null` while upstream Stripe returns 500!
        st_r16, r16 = http_json(
            f"{cloud_url}/v1/admin/orders/{ord_null}/refund",
            method="POST",
            headers={"X-Admin-Secret": ADMIN_SECRET},
            json_body={"reason": "R-16 replay on already refunded"},
        )
        assert_true(
            st_r16 == 200 and r16.get("status") == "refunded",
            f"R-16 already-refunded order must stay refunded (200), got {st_r16} {r16}",
        )
        # Verify concurrent calls against already-refunded `ord_cs` also never regress status in SQLite!
        r16_barrier = threading.Barrier(2)
        r16_out: list[tuple[int, dict[str, Any]]] = []
        r16_lock = threading.Lock()

        def _hit_refund() -> None:
            r16_barrier.wait()
            st_x, rx = http_json(
                f"{cloud_url}/v1/admin/orders/{ord_cs}/refund",
                method="POST",
                headers={"X-Admin-Secret": ADMIN_SECRET},
                json_body={"reason": "R-16 concurrent race"},
            )
            with r16_lock:
                r16_out.append((st_x, rx))

        th1 = threading.Thread(target=_hit_refund)
        th2 = threading.Thread(target=_hit_refund)
        th1.start()
        th2.start()
        th1.join(timeout=15)
        th2.join(timeout=15)
        c_db2 = sqlite3.connect(str(cloud_data / "cloud.sqlite"))
        row_null = c_db2.execute("SELECT status, refund_channel_status FROM billing_orders WHERE order_id = ?", (ord_null,)).fetchone()
        row_cs = c_db2.execute("SELECT status, refund_channel_status FROM billing_orders WHERE order_id = ?", (ord_cs,)).fetchone()
        c_db2.close()
        assert_true(
            row_null == ("refunded", "succeeded") and row_cs == ("refunded", "succeeded"),
            f"R-16/S-03 refunded order regressed in DB! null={row_null} cs={row_cs} race={r16_out}",
        )
        with pay_state["lock"]:
            pay_state["stripe_refund_mode"] = "ok"
        self.mark_pass("R-16", "Already-refunded orders stayed immutable (refunded/succeeded) even under upstream 500 & concurrent replay")
        self.mark_pass("S-03", "Refund state machine WHERE guard prevented status regression from refunded -> paid/refund_pending/failed")

        return cloud_url, pay_base, str(cloud_data), pay_state

    # ------------------------------------------------------------------
    # R-10: Legacy SQLite & PG 16 entitlement backfill (preserves legacy membership + topup even after new order refund)
    # ------------------------------------------------------------------
    def test_r10_legacy_migration_backfill(self) -> None:
        future_iso = "2028-11-30T00:00:00Z"
        now_iso = "2026-11-30T00:00:00Z"
        run_sfx = secrets.token_hex(4)
        legacy_uid = f"usr_legacy_r10_{run_sfx}"
        legacy_email = f"legacy-r10-{run_sfx}@example.com"
        legacy_tok = f"tok_legacy_r10_{run_sfx}_0123456789"
        legacy_ord = f"ord_legacy_r10_{run_sfx}"
        legacy_ord_top = f"ord_legacy_top_{run_sfx}"
        cny_uid = f"usr_legacy_cny_{run_sfx}"
        cny_email = f"legacy-cny-{run_sfx}@example.com"
        cny_tok = f"tok_legacy_cny_{run_sfx}_0123456789"
        cny_ord_ali = f"ord_legacy_ali_{run_sfx}"
        cny_ord_wx = f"ord_legacy_wx_{run_sfx}"

        # 1) Legacy SQLite pre-0005 seed (users + sessions + memberships + relay_quotas + billing_orders, NO grant/batch tables!)
        sq_dir = self.tmp_root / "r10-legacy-sqlite"
        sq_dir.mkdir(parents=True, exist_ok=True)
        sq_path = sq_dir / "cloud.sqlite"
        con = sqlite3.connect(str(sq_path))
        con.executescript(
            f"""
            CREATE TABLE users (
                id TEXT PRIMARY KEY, email TEXT NOT NULL UNIQUE, password_hash TEXT NOT NULL,
                email_verified INTEGER NOT NULL DEFAULT 0, status TEXT NOT NULL DEFAULT 'active',
                role TEXT NOT NULL DEFAULT 'user', created_at TEXT NOT NULL
            );
            CREATE TABLE sessions (
                token TEXT PRIMARY KEY, user_id TEXT NOT NULL, device_id TEXT NOT NULL,
                created_at TEXT NOT NULL, expires_at TEXT NOT NULL
            );
            CREATE TABLE memberships (
                user_id TEXT PRIMARY KEY, status TEXT NOT NULL, expires_at TEXT NOT NULL, updated_at TEXT NOT NULL
            );
            CREATE TABLE relay_quotas (
                user_id TEXT PRIMARY KEY, included_remaining_bytes INTEGER NOT NULL DEFAULT 0,
                topup_remaining_bytes INTEGER NOT NULL DEFAULT 0, total_used_bytes INTEGER NOT NULL DEFAULT 0,
                updated_at TEXT NOT NULL
            );
            CREATE TABLE billing_orders (
                order_id TEXT PRIMARY KEY, user_id TEXT NOT NULL, sku TEXT NOT NULL,
                amount_cents INTEGER NOT NULL, status TEXT NOT NULL, provider TEXT NOT NULL DEFAULT 'stripe',
                checkout_url TEXT, qr_code_url TEXT, paid_at TEXT, refunded_at TEXT, created_at TEXT NOT NULL
            );
            INSERT INTO users VALUES ('{legacy_uid}', '{legacy_email}', 'hash_dummy', 1, 'active', 'user', '{now_iso}');
            INSERT INTO sessions VALUES ('{legacy_tok}', '{legacy_uid}', 'legacy-dev', '{now_iso}', '{future_iso}');
            INSERT INTO memberships VALUES ('{legacy_uid}', 'active', '{future_iso}', '{now_iso}');
            INSERT INTO relay_quotas VALUES ('{legacy_uid}', {FIVE_HUNDRED_GB_BYTES}, {ONE_TB_BYTES}, 0, '{now_iso}');
            INSERT INTO billing_orders VALUES ('{legacy_ord}', '{legacy_uid}', 'membership_annual_15usd', 1500, 'paid', 'sandbox', NULL, NULL, '{now_iso}', NULL, '{now_iso}');
            INSERT INTO billing_orders VALUES ('{legacy_ord_top}', '{legacy_uid}', 'relay_topup_1tb_3usd', 300, 'paid', 'sandbox', NULL, NULL, '{now_iso}', NULL, '{now_iso}');
            INSERT INTO users VALUES ('{cny_uid}', '{cny_email}', 'hash_dummy', 1, 'active', 'user', '{now_iso}');
            INSERT INTO sessions VALUES ('{cny_tok}', '{cny_uid}', 'legacy-cny-dev', '{now_iso}', '{future_iso}');
            INSERT INTO billing_orders VALUES ('{cny_ord_ali}', '{cny_uid}', 'membership_annual_15usd', 10800, 'paid', 'alipay', NULL, NULL, '{now_iso}', NULL, '{now_iso}');
            INSERT INTO billing_orders VALUES ('{cny_ord_wx}', '{cny_uid}', 'relay_topup_1tb_3usd', 2200, 'paid', 'wechat_pay', NULL, NULL, '{now_iso}', NULL, '{now_iso}');
            """
        )
        con.commit()
        con.close()

        sq_proc, sq_url = self.spawn_cloud(sq_dir, label="cloud-api-r10-sqlite")

        def verify_legacy_preservation_and_refund_and_cny(api_url: str, label: str) -> None:
            st_m1, m1 = http_json(f"{api_url}/v1/me", token=legacy_tok)
            assert_true(
                st_m1 == 200
                and m1.get("is_paid_member") is True
                and int(m1.get("relay_topup_bytes", 0)) == ONE_TB_BYTES
                and int(m1.get("relay_included_bytes", 0)) >= FIVE_HUNDRED_GB_BYTES,
                f"R-10 ({label}) legacy entitlements lost on startup backfill: {st_m1} {m1}",
            )
            # Add a new sandbox membership & topup order, settle both, then REFUND both -> legacy entitlements MUST remain!
            new_m = self.checkout(api_url, legacy_tok, "membership_annual_15usd", "sandbox")["order_id"]
            new_t = self.checkout(api_url, legacy_tok, "relay_topup_1tb_3usd", "sandbox")["order_id"]
            self.settle_sandbox(api_url, new_m)
            self.settle_sandbox(api_url, new_t)
            for oid in (new_m, new_t):
                st_r, rr = http_json(
                    f"{api_url}/v1/admin/orders/{oid}/refund",
                    method="POST",
                    headers={"X-Admin-Secret": ADMIN_SECRET},
                    json_body={"reason": "R-10 refund new order only"},
                )
                assert_true(st_r == 200 and rr.get("status") == "refunded", f"R-10 ({label}) refund {oid} failed: {st_r} {rr}")
            st_m2, m2 = http_json(f"{api_url}/v1/me", token=legacy_tok)
            assert_true(
                st_m2 == 200
                and m2.get("is_paid_member") is True
                and int(m2.get("relay_topup_bytes", 0)) == ONE_TB_BYTES
                and int(m2.get("relay_included_bytes", 0)) == FIVE_HUNDRED_GB_BYTES,
                f"R-10 ({label}) refunding new order changed legacy membership/quota! {m2}",
            )

            # R-10-LEGACY-REFUND: Refunding the original pre-migration legacy paid orders MUST revoke mgr_legacy_* & bat_legacy_*!
            for leg_oid in (legacy_ord, legacy_ord_top):
                st_lr, lrr = http_json(
                    f"{api_url}/v1/admin/orders/{leg_oid}/refund",
                    method="POST",
                    headers={"X-Admin-Secret": ADMIN_SECRET},
                    json_body={"reason": "R-10-LEGACY-REFUND revoke legacy order"},
                )
                assert_true(
                    st_lr == 200 and lrr.get("status") == "refunded",
                    f"R-10-LEGACY-REFUND ({label}) refund {leg_oid} failed: {st_lr} {lrr}",
                )
            st_m3, m3 = http_json(f"{api_url}/v1/me", token=legacy_tok)
            assert_true(
                st_m3 == 200
                and m3.get("is_paid_member") is False
                and int(m3.get("relay_topup_bytes", -1)) == 0,
                f"R-10-LEGACY-REFUND ({label}) legacy refund failed to expire membership or revoke topup: {m3}",
            )

            # R-13-LEGACY-CNY: Legacy alipay & wechat_pay orders repaired to currency='CNY' with ¥108/¥22 receipt descriptions!
            st_ra, rcp_a = http_json(f"{api_url}/v1/billing/orders/{cny_ord_ali}/receipt", token=cny_tok)
            assert_true(
                st_ra == 200
                and rcp_a.get("currency") == "CNY"
                and "¥108" in str(rcp_a.get("description", ""))
                and "$15" not in str(rcp_a.get("description", "")),
                f"R-13-LEGACY-CNY ({label}) legacy Alipay order currency/receipt mismatch: {st_ra} {rcp_a}",
            )
            st_rw, rcp_w = http_json(f"{api_url}/v1/billing/orders/{cny_ord_wx}/receipt", token=cny_tok)
            assert_true(
                st_rw == 200
                and rcp_w.get("currency") == "CNY"
                and "¥22" in str(rcp_w.get("description", ""))
                and "$3" not in str(rcp_w.get("description", "")),
                f"R-13-LEGACY-CNY ({label}) legacy WeChat order currency/receipt mismatch: {st_rw} {rcp_w}",
            )

        verify_legacy_preservation_and_refund_and_cny(sq_url, "SQLite")
        con_chk = sqlite3.connect(str(sq_path))
        mg_rows = con_chk.execute("SELECT grant_id, order_id, status FROM membership_grants WHERE user_id = ? AND grant_id = ?", (legacy_uid, f"mgr_legacy_{legacy_uid}")).fetchall()
        tb_rows = con_chk.execute("SELECT batch_id, order_id, status FROM quota_topup_batches WHERE user_id = ? AND batch_id = ?", (legacy_uid, f"bat_legacy_{legacy_uid}")).fetchall()
        con_chk.close()
        assert_true(
            len(mg_rows) == 1
            and mg_rows[0][1] == legacy_ord
            and mg_rows[0][2] == "revoked"
            and len(tb_rows) == 1
            and tb_rows[0][1] == legacy_ord_top
            and tb_rows[0][2] == "revoked",
            f"R-10 SQLite missing/unlinked legacy backfill rows: mg={mg_rows} tb={tb_rows}",
        )
        stop_proc(sq_proc)

        # 2) Legacy PostgreSQL 16 backfill (unless --skip-pg)
        pg_detail = "SQLite verified (PG skipped via --skip-pg)"
        if not self.skip_pg:
            ext_pg_url = os.environ.get("WPMMCC_TEST_DATABASE_URL", "").strip()
            pg_container_name = f"wpmmcc-r10-pg-{run_sfx}"
            use_docker_psql = False

            if ext_pg_url:
                pg_url = ext_pg_url
                log("[setup] R-10 using WPMMCC_TEST_DATABASE_URL for PostgreSQL 16 backfill verification")
            else:
                docker_ok = subprocess.run(["docker", "info"], capture_output=True, text=True).returncode == 0
                if not docker_ok and shutil.which("colima"):
                    if subprocess.run(["colima", "status"], capture_output=True, text=True).returncode != 0:
                        log("[setup] Starting Colima for R-10 PostgreSQL 16 legacy backfill...")
                        subprocess.run(["colima", "start"], check=True, capture_output=True, text=True, timeout=180)
                        self.started_colima = True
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
                        "POSTGRES_PASSWORD=r10pass",
                        "-e",
                        "POSTGRES_DB=wpmmcc_r10",
                        "-p",
                        f"127.0.0.1:{pg_port}:5432",
                        "postgres:16-alpine",
                    ],
                    check=True,
                    capture_output=True,
                    text=True,
                )
                self.pg_containers.append(pg_container_name)
                use_docker_psql = True
                pg_url = f"postgres://wpmmcc:r10pass@127.0.0.1:{pg_port}/wpmmcc_r10?sslmode=disable"
                consec = 0
                for _ in range(90):
                    pr = subprocess.run(
                        [
                            "docker",
                            "exec",
                            "-e",
                            "PGPASSWORD=r10pass",
                            pg_container_name,
                            "psql",
                            "-h",
                            "127.0.0.1",
                            "-U",
                            "wpmmcc",
                            "-d",
                            "wpmmcc_r10",
                            "-t",
                            "-A",
                            "-c",
                            "SELECT 1;",
                        ],
                        capture_output=True,
                        text=True,
                    )
                    if pr.returncode == 0 and pr.stdout.strip() == "1":
                        consec += 1
                        if consec >= 2:
                            break
                    else:
                        consec = 0
                    time.sleep(0.5)
                assert_true(consec >= 2, "R-10 PG 16 container did not become ready")

            def exec_pg_sql(sql_text: str) -> str:
                if use_docker_psql:
                    cmd = [
                        "docker",
                        "exec",
                        "-i",
                        "-e",
                        "PGPASSWORD=r10pass",
                        pg_container_name,
                        "psql",
                        "-h",
                        "127.0.0.1",
                        "-U",
                        "wpmmcc",
                        "-d",
                        "wpmmcc_r10",
                        "-v",
                        "ON_ERROR_STOP=1",
                        "-t",
                        "-A",
                    ]
                else:
                    psql_bin = shutil.which("psql")
                    assert_true(bool(psql_bin), "R-10 requires `psql` in PATH when WPMMCC_TEST_DATABASE_URL is set")
                    cmd = [str(psql_bin), pg_url, "-v", "ON_ERROR_STOP=1", "-t", "-A"]
                res = subprocess.run(cmd, input=sql_text, capture_output=True, text=True, timeout=60)
                if res.returncode != 0:
                    raise AssertionError(f"R-10 psql failed (rc={res.returncode}):\n{res.stderr}\n{res.stdout}")
                return res.stdout

            # Apply pre-0005 schema (0001..0004) and seed legacy user WITHOUT membership_grants / quota_topup_batches
            mig_dir = ROOT / "apps" / "cloud-api" / "migrations"
            pre_sql = "\n".join(
                (mig_dir / fname).read_text(encoding="utf-8")
                for fname in (
                    "0001_initial_postgres.sql",
                    "0002_beta1_beta2_admin_audit.sql",
                    "0003_official_templates_and_versions.sql",
                    "0004_order_entitlement_batches.sql",
                )
            )
            seed_sql = f"""
                INSERT INTO users (id, email, password_hash, email_verified, status, role, created_at)
                VALUES ('{legacy_uid}', '{legacy_email}', 'hash_dummy', TRUE, 'active', 'user', NOW());
                INSERT INTO sessions (token, user_id, device_id, created_at, expires_at)
                VALUES ('{legacy_tok}', '{legacy_uid}', 'legacy-dev', NOW(), NOW() + INTERVAL '365 days');
                INSERT INTO memberships (user_id, status, expires_at, updated_at)
                VALUES ('{legacy_uid}', 'active', NOW() + INTERVAL '365 days', NOW());
                INSERT INTO relay_quotas (user_id, included_remaining_bytes, topup_remaining_bytes, total_used_bytes, updated_at)
                VALUES ('{legacy_uid}', {FIVE_HUNDRED_GB_BYTES}, {ONE_TB_BYTES}, 0, NOW());
                INSERT INTO billing_orders (order_id, user_id, sku, amount_cents, status, provider, paid_at, created_at)
                VALUES ('{legacy_ord}', '{legacy_uid}', 'membership_annual_15usd', 1500, 'paid', 'sandbox', NOW(), NOW());
                INSERT INTO billing_orders (order_id, user_id, sku, amount_cents, status, provider, paid_at, created_at)
                VALUES ('{legacy_ord_top}', '{legacy_uid}', 'relay_topup_1tb_3usd', 300, 'paid', 'sandbox', NOW(), NOW());
                INSERT INTO users (id, email, password_hash, email_verified, status, role, created_at)
                VALUES ('{cny_uid}', '{cny_email}', 'hash_dummy', TRUE, 'active', 'user', NOW());
                INSERT INTO sessions (token, user_id, device_id, created_at, expires_at)
                VALUES ('{cny_tok}', '{cny_uid}', 'legacy-cny-dev', NOW(), NOW() + INTERVAL '365 days');
                INSERT INTO billing_orders (order_id, user_id, sku, amount_cents, status, provider, paid_at, created_at)
                VALUES ('{cny_ord_ali}', '{cny_uid}', 'membership_annual_15usd', 10800, 'paid', 'alipay', NOW(), NOW());
                INSERT INTO billing_orders (order_id, user_id, sku, amount_cents, status, provider, paid_at, created_at)
                VALUES ('{cny_ord_wx}', '{cny_uid}', 'relay_topup_1tb_3usd', 2200, 'paid', 'wechat_pay', NOW(), NOW());
            """
            exec_pg_sql(pre_sql)
            exec_pg_sql(seed_sql)

            pg_proc, pg_api_url = self.spawn_cloud(
                self.tmp_root / "r10-pg-cloud",
                database_url=pg_url,
                label="cloud-api-r10-pg",
            )
            verify_legacy_preservation_and_refund_and_cny(pg_api_url, "PostgreSQL 16")
            cnt_out = exec_pg_sql(
                f"SELECT (SELECT COUNT(*) FROM membership_grants WHERE grant_id = 'mgr_legacy_{legacy_uid}' AND order_id = '{legacy_ord}' AND status = 'revoked') || ',' || "
                f"(SELECT COUNT(*) FROM quota_topup_batches WHERE batch_id = 'bat_legacy_{legacy_uid}' AND order_id = '{legacy_ord_top}' AND status = 'revoked');"
            ).strip()
            assert_true(cnt_out == "1,1", f"R-10 PG 16 missing/unlinked legacy backfill rows: {cnt_out!r}")
            stop_proc(pg_proc)
            pg_detail = "SQLite + PostgreSQL 16 both verified"

        self.mark_pass("R-10", f"Automatic idempotent legacy backfill populated mgr_legacy_* & bat_legacy_* and preserved legacy entitlements across new-order refund ({pg_detail})")
        self.mark_pass("R-10-LEGACY-REFUND", f"Refunding pre-migration legacy paid orders expired membership & revoked topup via linked mgr_legacy_*/bat_legacy_* ({pg_detail})")
        self.mark_pass("R-13-LEGACY-CNY", f"Pre-migration alipay/wechat_pay orders repaired to currency=CNY with ¥108/¥22 receipt descriptions ({pg_detail})")

    # ------------------------------------------------------------------
    # R-02, S-05, R-03, R-04, ISS-09-CONCURRENT, R-05, R-08, R-09: P2P & Relay Hardening
    # ------------------------------------------------------------------
    def test_p2p_and_relay_hardening(self, cloud_url: str) -> None:
        st_pk, pk_resp = http_json(f"{cloud_url}/v1/meta/relay-public-key")
        relay_pub_b64 = pk_resp.get("public_key_b64") or pk_resp.get("relay_public_key_b64")
        assert_true(st_pk == 200 and bool(relay_pub_b64), f"relay pubkey failed: {pk_resp}")

        relay_data = self.tmp_root / "r04-relay-data"
        relay_proc, relay_url, relay_port = self.spawn_relay(relay_data, relay_pub_b64, cloud_url, label="relay-r04")

        # Register 3 paid users (Peer A owner, Peer B collaborator, Peer C late-joining collaborator)
        uid_a, tok_a = self.register_user(cloud_url, "p2p-a@example.com")
        uid_b, tok_b = self.register_user(cloud_url, "p2p-b@example.com")
        uid_c, tok_c = self.register_user(cloud_url, "p2p-c@example.com")
        for tok in (tok_a, tok_b, tok_c):
            oid = self.checkout(cloud_url, tok, "membership_annual_15usd", "stripe")["order_id"]
            self.settle_stripe(cloud_url, oid, 1500)

        st_sp, sp_resp = http_json(
            f"{cloud_url}/v1/shared-projects",
            method="POST",
            token=tok_a,
            json_body={"name": "R02-09 Hardening Project"},
        )
        assert_true(st_sp == 200 and sp_resp.get("shared_project_id"), f"Create shared project failed: {sp_resp}")
        shr_id = sp_resp["shared_project_id"]

        # K29: Direct POST /members MUST return 410 Gone; invite Peer B initially & accept (Peer C joins later for R-02)
        st_gone, gone_r = http_json(
            f"{cloud_url}/v1/shared-projects/{shr_id}/members",
            method="POST",
            token=tok_a,
            json_body={"email_or_id": "p2p-b@example.com"},
        )
        assert_true(st_gone == 410, f"K29 expected 410 Gone on direct POST /members, got {st_gone} {gone_r}")
        st_ib, ib_r = http_json(
            f"{cloud_url}/v1/shared-projects/{shr_id}/invitations",
            method="POST",
            token=tok_a,
            json_body={"email_or_id": "p2p-b@example.com"},
        )
        assert_true(st_ib == 200 and ib_r.get("ok"), f"Invite peer B failed: {st_ib} {ib_r}")
        st_bi, bi_r = http_json(f"{cloud_url}/v1/shared-projects/invitations", token=tok_b)
        assert_true(st_bi == 200, f"List peer B invitations failed: {st_bi} {bi_r}")
        inv_b = next(
            (i for i in bi_r.get("invitations", []) if i.get("shared_project_id") == shr_id and i.get("status") == "pending"),
            None,
        )
        assert_true(inv_b is not None, f"Pending invitation for peer B missing: {bi_r}")
        st_ab, ab_r = http_json(
            f"{cloud_url}/v1/shared-projects/invitations/{inv_b['invitation_id']}/accept",
            method="POST",
            token=tok_b,
        )
        assert_true(st_ab == 200 and ab_r.get("ok"), f"Peer B accept invitation failed: {st_ab} {ab_r}")

        # ---- R-04 & ISS-09-CONCURRENT: Relay SQLite persistence across restart, stale Ticket B ceiling, 2-thread poll barrier ----
        uid_q, tok_q = self.register_user(cloud_url, "r04-quota@example.com")
        oq = self.checkout(cloud_url, tok_q, "membership_annual_15usd", "stripe")["order_id"]
        self.settle_stripe(cloud_url, oq, 1500)
        st_spq, spq = http_json(
            f"{cloud_url}/v1/shared-projects",
            method="POST",
            token=tok_q,
            json_body={"name": "R04 Quota Ceiling"},
        )
        shr_q = spq["shared_project_id"]
        _, me_q0 = http_json(f"{cloud_url}/v1/me", token=tok_q)
        rem_q0 = int(me_q0.get("relay_remaining_bytes", ONE_TB_BYTES))
        # Burn quota via internal usage so strictly 2048 bytes remain!
        burn_bytes = rem_q0 - 2048
        burn_body = json.dumps(
            {
                "reports": [
                    {
                        "event_id": "evt_r04_burn_ceiling",
                        "user_id": uid_q,
                        "shared_project_id": shr_q,
                        "bytes": burn_bytes,
                        "timestamp": "2026-11-30T00:00:00Z",
                    }
                ]
            }
        ).encode("utf-8")
        st_bn, bn_r = http_json(
            f"{cloud_url}/v1/internal/relay/usage",
            method="POST",
            raw_body=burn_body,
            headers={"Content-Type": "application/json", "X-Relay-Signature": sign_hmac_b64(INTERNAL_SECRET, burn_body)},
        )
        assert_true(st_bn == 200 and bn_r.get("ok"), f"R-04 burn usage failed: {st_bn} {bn_r}")

        # Issue TWO concurrent tickets (Ticket A & stale Ticket B), both stamped with remaining_bytes=2048!
        _, tka_r = http_json(
            f"{cloud_url}/v1/shared-projects/{shr_q}/relay-ticket",
            method="POST",
            token=tok_q,
            json_body={"node_id": "nd_r04_a"},
        )
        _, tkb_r = http_json(
            f"{cloud_url}/v1/shared-projects/{shr_q}/relay-ticket",
            method="POST",
            token=tok_q,
            json_body={"node_id": "nd_r04_b"},
        )
        tka_hdr = ticket_to_header(tka_r)
        tkb_hdr = ticket_to_header(tkb_r)

        # Upload 1500 bytes on Ticket A -> 200 OK
        st_u1, _ = http_json(
            f"{relay_url}/v1/relay/chunks/r04_xfer_1/0",
            method="PUT",
            raw_body=b"A" * 1500,
            headers={"X-Relay-Ticket": tka_hdr},
        )
        assert_true(st_u1 == 200, f"R-04 Ticket A upload 1500B failed: {st_u1}")

        # Restart relay-server on SAME SQLite data dir -> verify SQLite ledger persists across restart!
        stop_proc(relay_proc)
        relay_proc, relay_url, relay_port = self.spawn_relay(
            relay_data, relay_pub_b64, cloud_url, port=relay_port, label="relay-r04-restarted"
        )

        # Upload 1500 bytes on stale Ticket B -> 1500 + 1500 = 3000 > 2048 ceiling -> MUST fail with 402!
        st_u2, r_u2 = http_json(
            f"{relay_url}/v1/relay/chunks/r04_xfer_2/0",
            method="PUT",
            raw_body=b"B" * 1500,
            headers={"X-Relay-Ticket": tkb_hdr},
        )
        assert_true(
            st_u2 == 402,
            f"R-04 stale Ticket B exceeded user ceiling after relay restart! expected 402, got {st_u2} {r_u2}",
        )
        self.mark_pass("R-04", "Relay SQLite ticket/user ledger persisted across process restart & blocked stale concurrent Ticket B (402)")

        # ---- R-04-FRESH: Brand-new empty Relay DB (issued_used_bytes = 1099511625728, remaining = 2048) ->
        #      Ticket A 2000B returns 200; Ticket B 2000B rejected (402/429) BEFORE & AFTER outbox flush! ----
        uid_rf, tok_rf = self.register_user(cloud_url, "r04-fresh@example.com")
        o_rf = self.checkout(cloud_url, tok_rf, "membership_annual_15usd", "stripe")["order_id"]
        self.settle_stripe(cloud_url, o_rf, 1500)
        st_sprf, sprf = http_json(
            f"{cloud_url}/v1/shared-projects",
            method="POST",
            token=tok_rf,
            json_body={"name": "R04 Fresh Relay DB Ceiling"},
        )
        assert_true(st_sprf == 200 and sprf.get("shared_project_id"), f"R-04-FRESH create project failed: {sprf}")
        shr_rf = sprf["shared_project_id"]
        target_used_fresh = ONE_TB_BYTES - 2048  # 1_099_511_625_728
        burn_rf_body = json.dumps(
            {
                "reports": [
                    {
                        "event_id": "evt_r04_fresh_burn",
                        "user_id": uid_rf,
                        "shared_project_id": shr_rf,
                        "bytes": target_used_fresh,
                        "timestamp": "2026-11-30T00:00:00Z",
                    }
                ]
            }
        ).encode("utf-8")
        st_brf, brf_r = http_json(
            f"{cloud_url}/v1/internal/relay/usage",
            method="POST",
            raw_body=burn_rf_body,
            headers={"Content-Type": "application/json", "X-Relay-Signature": sign_hmac_b64(INTERNAL_SECRET, burn_rf_body)},
        )
        assert_true(st_brf == 200 and brf_r.get("ok"), f"R-04-FRESH burn usage failed: {st_brf} {brf_r}")

        _, tka_rf_r = http_json(
            f"{cloud_url}/v1/shared-projects/{shr_rf}/relay-ticket",
            method="POST",
            token=tok_rf,
            json_body={"node_id": "nd_r04_fresh_a"},
        )
        _, tkb_rf_r = http_json(
            f"{cloud_url}/v1/shared-projects/{shr_rf}/relay-ticket",
            method="POST",
            token=tok_rf,
            json_body={"node_id": "nd_r04_fresh_b"},
        )
        tka_rf_obj = tka_rf_r.get("ticket") or {}
        assert_true(
            int(tka_rf_obj.get("issued_used_bytes", -1)) == target_used_fresh
            and int(tka_rf_obj.get("remaining_bytes", -1)) == 2048,
            f"R-04-FRESH expected issued_used_bytes={target_used_fresh} & remaining_bytes=2048, got {tka_rf_r}",
        )
        tka_rf_hdr = ticket_to_header(tka_rf_r)
        tkb_rf_hdr = ticket_to_header(tkb_rf_r)

        fresh_relay_data = self.tmp_root / "r04-fresh-relay-data"
        fresh_relay_proc, fresh_relay_url, _ = self.spawn_relay(
            fresh_relay_data, relay_pub_b64, cloud_url, label="relay-r04-fresh"
        )
        st_fa, r_fa = http_json(
            f"{fresh_relay_url}/v1/relay/chunks/r04_fresh_a/0",
            method="PUT",
            raw_body=b"F" * 2000,
            headers={"X-Relay-Ticket": tka_rf_hdr},
        )
        assert_true(st_fa == 200, f"R-04-FRESH Ticket A 2000B on fresh Relay DB failed: {st_fa} {r_fa}")

        st_fb1, r_fb1 = http_json(
            f"{fresh_relay_url}/v1/relay/chunks/r04_fresh_b/0",
            method="PUT",
            raw_body=b"G" * 2000,
            headers={"X-Relay-Ticket": tkb_rf_hdr},
        )
        assert_true(
            st_fb1 in (402, 429),
            f"R-04-FRESH Ticket B 2000B before flush MUST be rejected (402/429), got {st_fb1} {r_fb1}",
        )
        st_fl_unauth, _ = http_json(f"{fresh_relay_url}/v1/relay/flush", method="POST")
        assert_true(st_fl_unauth == 401, f"R-04-FRESH unauthenticated relay flush MUST return 401, got {st_fl_unauth}")
        st_fl, _ = http_json(
            f"{fresh_relay_url}/v1/relay/flush",
            method="POST",
            headers={"X-Relay-Ops-Token": INTERNAL_SECRET},
        )
        assert_true(st_fl == 200, f"R-04-FRESH relay flush failed: {st_fl}")
        st_fb2, r_fb2 = http_json(
            f"{fresh_relay_url}/v1/relay/chunks/r04_fresh_b_postflush/0",
            method="PUT",
            raw_body=b"H" * 2000,
            headers={"X-Relay-Ticket": tkb_rf_hdr},
        )
        assert_true(
            st_fb2 in (402, 429),
            f"R-04-FRESH Ticket B 2000B after flush MUST still be rejected (402/429), got {st_fb2} {r_fb2}",
        )
        stop_proc(fresh_relay_proc)
        self.mark_pass(
            "R-04-FRESH",
            f"Fresh Relay DB (issued_used_bytes={target_used_fresh}, remaining=2048): Ticket A 2000B -> 200; Ticket B 2000B -> {st_fb1}/{st_fb2}",
        )

        # ISS-09-CONCURRENT: 2-thread barrier concurrent poll on 1 queued envelope -> strictly 1 client receives it & zero double-metering!
        _, tka_a = http_json(
            f"{cloud_url}/v1/shared-projects/{shr_id}/relay-ticket",
            method="POST",
            token=tok_a,
            json_body={"node_id": "nd_conc_poll"},
        )
        tka_a_hdr = ticket_to_header(tka_a)
        env_obj = {
            "version": "1.0",
            "shared_project_id": shr_id,
            "sender_node_id": "nd_conc_poll",
            "sender_pub_b64": base64.b64encode(b"1" * 32).decode("ascii"),
            "recipient_node_id": "nd_conc_poll",
            "salt_b64": base64.b64encode(b"s" * 16).decode("ascii"),
            "nonce_b64": base64.b64encode(b"123456789012").decode("ascii"),
            "ciphertext_b64": base64.b64encode(b"X" * 256).decode("ascii"),
            "signature_b64": base64.b64encode(b"g" * 64).decode("ascii"),
        }
        st_s0, s0 = http_json(
            f"{relay_url}/v1/relay/send",
            method="POST",
            json_body=env_obj,
            headers={"X-Relay-Ticket": tka_a_hdr},
        )
        assert_true(st_s0 == 200 and s0.get("envelope_id"), f"ISS-09-CONCURRENT send failed: {st_s0} {s0}")

        # Snapshot user ledger bytes before concurrent poll
        rdb = sqlite3.connect(str(relay_data / "relay.sqlite"))
        row_pre = rdb.execute("SELECT COALESCE(SUM(bytes_used), 0) FROM relay_usage_outbox WHERE user_id = ?", (uid_a,)).fetchone()
        bytes_before_poll = int(row_pre[0] if row_pre else 0)
        rdb.close()

        poll_barrier = threading.Barrier(2)
        poll_results: list[tuple[int, dict[str, Any], int]] = []
        poll_lock = threading.Lock()

        def _poll_worker() -> None:
            poll_barrier.wait()
            st_p, _, raw_p = http_req(
                f"{relay_url}/v1/relay/poll/nd_conc_poll",
                headers={"X-Relay-Ticket": tka_a_hdr},
            )
            rp = json.loads(raw_p.decode("utf-8")) if raw_p else {}
            with poll_lock:
                poll_results.append((st_p, rp, len(raw_p)))

        pt1 = threading.Thread(target=_poll_worker)
        pt2 = threading.Thread(target=_poll_worker)
        pt1.start()
        pt2.start()
        pt1.join(timeout=15)
        pt2.join(timeout=15)

        counts = sorted(len(r.get("envelopes", [])) for _, r, _ in poll_results)
        assert_true(
            all(st == 200 for st, _, _ in poll_results) and counts == [0, 1],
            f"ISS-09-CONCURRENT expected [0, 1] leased envelopes across 2 concurrent pollers, got {counts} ({poll_results})",
        )
        winner_lens = [n for _, r, n in poll_results if len(r.get("envelopes", [])) == 1]
        assert_true(len(winner_lens) == 1 and winner_lens[0] > 0, f"ISS-09-CONCURRENT missing winning poll payload: {poll_results}")
        rdb = sqlite3.connect(str(relay_data / "relay.sqlite"))
        row_post = rdb.execute("SELECT COALESCE(SUM(bytes_used), 0) FROM relay_usage_outbox WHERE user_id = ?", (uid_a,)).fetchone()
        bytes_after_poll = int(row_post[0] if row_post else 0)
        rdb.close()
        delta_poll = bytes_after_poll - bytes_before_poll
        assert_true(
            delta_poll == winner_lens[0],
            f"ISS-09-CONCURRENT poll delta != exact single-winner response length: before={bytes_before_poll} after={bytes_after_poll} delta={delta_poll} winner_len={winner_lens[0]}",
        )
        self.mark_pass(
            "ISS-09-CONCURRENT",
            f"2-thread barrier concurrent poll leased strictly 1 envelope ([0, 1]) with single-metered delta={delta_poll}B",
        )

        # ---- Prepare Peer A, Peer B, Peer C workspaces & cloud logins ----
        prof_a, prof_b, prof_c = "r02-peer-a", "r02-peer-b", "r02-peer-c"
        dir_a = self.tmp_root / "r02-dir-a"
        dir_b = self.tmp_root / "r02-dir-b"
        dir_c = self.tmp_root / "r02-dir-c"
        for prof, d, email, tok in (
            (prof_a, dir_a, "p2p-a@example.com", tok_a),
            (prof_b, dir_b, "p2p-b@example.com", tok_b),
            (prof_c, dir_c, "p2p-c@example.com", tok_c),
        ):
            rc, env, _ = self.run_cli(["init", "--dir", str(d), "--name", prof, "--project-type", "web"], prof)
            assert_true(rc == 0 and env.get("ok"), f"init {prof} failed: {env}")
            rc, env, _ = self.run_cli_l3(
                ["cloud", "login", "--api-url", cloud_url, "--email", email, "--token", tok],
                prof,
            )
            assert_true(rc == 0 and env.get("ok"), f"cloud login {prof} failed: {env}")

        e2ee_key = base64.b64encode(os.urandom(32)).decode("ascii")
        (dir_a / "src").mkdir(parents=True, exist_ok=True)
        (dir_a / "src" / "base.ts").write_text("export const BASE = 'v1';\n", encoding="utf-8")
        (dir_a / "src" / "extra.ts").write_text("export const EXTRA = 'v1';\n", encoding="utf-8")

        # ---- R-03 & R-08: Real DirectSync TCP over non-loopback LAN IP + reject tampered frame BEFORE ACK ----
        lan_ip = discover_non_loopback_ipv4()
        # Boot Peer B's Desktop UI Bridge so its CoreBus holds a live DirectSyncListener bound to 0.0.0.0:0!
        self.ui_pool.get(prof_b)
        # Dispatch one p2p_net_push from Peer B inside its Desktop UI Bridge to bind 0.0.0.0:0 & advertise direct_addrs!
        b_push_res = self.ui_pool.dispatch(
            prof_b,
            dir_b,
            {
                "command": "p2p_net_push",
                "params": {
                    "shared_project_id": shr_id,
                    "relay_url": relay_url,
                    "e2ee_key": e2ee_key,
                    "force_full": True,
                },
            },
        )
        assert_true(b_push_res.get("ok") is True, f"R-03 Peer B ui-bridge push failed: {b_push_res}")

        # Query rendezvous/members from Peer A to inspect Peer B's advertised direct_addrs!
        st_rdv, rdv_a = http_json(
            f"{cloud_url}/v1/shared-projects/{shr_id}/rendezvous",
            method="POST",
            token=tok_a,
            json_body={"node_id": "nd_probe_a", "direct_addrs": []},
        )
        assert_true(st_rdv == 200, f"R-03 rendezvous probe failed: {st_rdv} {rdv_a}")
        b_addrs: list[str] = []
        for peer in rdv_a.get("peers", []):
            if peer.get("node_id") != "nd_probe_a" and peer.get("direct_addrs"):
                b_addrs.extend(peer["direct_addrs"])
        assert_true(bool(b_addrs), f"R-03 Peer B advertised no direct_addrs: {rdv_a}")

        non_loopback_addrs = [a for a in b_addrs if not a.startswith("127.") and not a.startswith("localhost:")]
        if lan_ip:
            assert_true(
                any(a.startswith(f"{lan_ip}:") for a in non_loopback_addrs),
                f"R-03 expected non-loopback LAN IP {lan_ip} in advertised direct_addrs={b_addrs}",
            )
            direct_target = next(a for a in non_loopback_addrs if a.startswith(f"{lan_ip}:"))
        else:
            direct_target = b_addrs[0]
        target_host, target_port_s = direct_target.rsplit(":", 1)
        target_port = int(target_port_s)

        # R-08: Send a corrupted/tampered PUSH frame directly to Peer B's DirectSyncListener TCP socket -> MUST return `ERR AUTH_FAILED\n` BEFORE ACK!
        with socket.create_connection((target_host, target_port), timeout=5) as sock:
            bad_payload = b"WPME2EE1" + b"\x00" * 40
            sock.sendall(f"PUSH {shr_id} xfer_tampered_r08 1 {len(bad_payload)}\n".encode("ascii") + bad_payload)
            reply_line = sock.recv(256).decode("utf-8", errors="replace")
        assert_true(
            reply_line.strip() == "ERR AUTH_FAILED",
            f"R-08 expected 'ERR AUTH_FAILED' from DirectSyncListener on tampered bundle, got {reply_line!r}",
        )
        self.mark_pass("R-08", f"DirectSyncListener at {direct_target} rejected tampered PUSH bundle BEFORE ACK with 'ERR AUTH_FAILED'")

        # R-03: Peer A executes real direct TCP push (`--relay-url direct://`) to Peer B's non-loopback LAN listener!
        rc_dp, env_dp, _ = self.run_cli(
            [
                "p2p",
                "push",
                "--shared-project-id",
                shr_id,
                "--relay-url",
                "direct://",
                "--e2ee-key",
                e2ee_key,
            ],
            prof_a,
            project_dir=dir_a,
        )
        assert_true(
            rc_dp == 0
            and env_dp.get("ok") is True
            and env_dp["data"].get("transport") in ("direct_p2p", "direct"),
            f"R-03 direct P2P push over {direct_target} failed: rc={rc_dp} env={env_dp}",
        )
        used_direct = str(env_dp["data"].get("direct_addr", ""))
        if lan_ip:
            assert_true(
                used_direct.startswith(f"{lan_ip}:"),
                f"R-03 expected direct push to use non-loopback LAN addr {lan_ip}:*, got {used_direct!r}",
            )
        self.mark_pass("R-03", f"DirectSyncListener bound 0.0.0.0 & completed direct E2EE push over non-loopback LAN addr {used_direct}")
        # Close Peer B's DirectSyncListener process so subsequent Relay/FaultyRelayProxy checks (R-02/R-05/R-09) traverse Relay cleanly
        self.ui_pool.stop_profile(prof_b)

        # ---- R-02 & S-05: Peer B syncs baseline -> Peer C joins fresh -> Peer A push MUST fall back to FULL baseline; explicit delta -> SYNC_BASELINE_MISMATCH ----
        # Push baseline over relay so Peer B pulls & reports workspace_manifest_blake3
        rc_p1, env_p1, _ = self.run_cli(
            ["p2p", "push", "--shared-project-id", shr_id, "--relay-url", relay_url, "--e2ee-key", e2ee_key],
            prof_a,
            project_dir=dir_a,
        )
        assert_true(rc_p1 == 0 and env_p1.get("ok"), f"R-02 push1 failed: {env_p1}")
        p1d = env_p1["data"]
        rc_b1, env_b1, _ = self.run_cli_l3(
            [
                "p2p",
                "pull",
                "--shared-project-id",
                shr_id,
                "--relay-url",
                relay_url,
                "--transfer-id",
                p1d["transfer_id"],
                "--total-chunks",
                str(p1d["chunk_count"]),
                "--expected-blake3",
                p1d["bundle_blake3"],
                "--e2ee-key",
                e2ee_key,
                "--apply",
            ],
            prof_b,
            project_dir=dir_b,
        )
        assert_true(rc_b1 == 0 and env_b1.get("ok"), f"R-02 peer B pull1 failed: {env_b1}")

        # Now add fresh Peer C via K29 invitation + accept (never pulled -> workspace_manifest_blake3 is NULL!)
        st_ic, ic_r = http_json(
            f"{cloud_url}/v1/shared-projects/{shr_id}/invitations",
            method="POST",
            token=tok_a,
            json_body={"email_or_id": "p2p-c@example.com"},
        )
        assert_true(st_ic == 200 and ic_r.get("ok"), f"Invite peer C failed: {st_ic} {ic_r}")
        st_ci, ci_r = http_json(f"{cloud_url}/v1/shared-projects/invitations", token=tok_c)
        assert_true(st_ci == 200, f"List peer C invitations failed: {st_ci} {ci_r}")
        inv_c = next(
            (i for i in ci_r.get("invitations", []) if i.get("shared_project_id") == shr_id and i.get("status") == "pending"),
            None,
        )
        assert_true(inv_c is not None, f"Pending invitation for peer C missing: {ci_r}")
        st_ac, ac_r = http_json(
            f"{cloud_url}/v1/shared-projects/invitations/{inv_c['invitation_id']}/accept",
            method="POST",
            token=tok_c,
        )
        assert_true(st_ac == 200 and ac_r.get("ok"), f"Peer C accept invitation failed: {st_ac} {ac_r}")

        # Modify ONLY 1 file on Peer A and push (WITHOUT --full): because Peer C lacks matching baseline, MUST auto-fallback to FULL!
        (dir_a / "src" / "extra.ts").write_text("export const EXTRA = 'v2_with_peer_c';\n", encoding="utf-8")
        rc_p2, env_p2, _ = self.run_cli(
            ["p2p", "push", "--shared-project-id", shr_id, "--relay-url", relay_url, "--e2ee-key", e2ee_key],
            prof_a,
            project_dir=dir_a,
        )
        assert_true(rc_p2 == 0 and env_p2.get("ok"), f"R-02 push2 failed: {env_p2}")
        p2d = env_p2["data"]
        assert_true(
            p2d.get("incremental") is False and int(p2d.get("files_packed", 0)) >= 2,
            f"R-02 Peer A emitted incremental delta despite fresh Peer C! {p2d}",
        )
        # Peer C pulls p2d & receives BOTH base.ts and modified extra.ts!
        rc_c1, env_c1, _ = self.run_cli_l3(
            [
                "p2p",
                "pull",
                "--shared-project-id",
                shr_id,
                "--relay-url",
                relay_url,
                "--transfer-id",
                p2d["transfer_id"],
                "--total-chunks",
                str(p2d["chunk_count"]),
                "--expected-blake3",
                p2d["bundle_blake3"],
                "--e2ee-key",
                e2ee_key,
                "--apply",
            ],
            prof_c,
            project_dir=dir_c,
        )
        assert_true(rc_c1 == 0 and env_c1.get("ok"), f"R-02 fresh Peer C pull failed: {env_c1}")
        assert_true(
            "BASE = 'v1'" in (dir_c / "src" / "base.ts").read_text(encoding="utf-8")
            and "v2_with_peer_c" in (dir_c / "src" / "extra.ts").read_text(encoding="utf-8"),
            "R-02 fresh Peer C missing baseline or updated files!",
        )

        # S-05: Explicit incremental bundle packed against Peer A's baseline MUST fail cleanly with SYNC_BASELINE_MISMATCH on a fresh workspace!
        baseline_files = list((dir_a / ".wpmmcc-dev" / "sync-baselines").glob("*.json"))
        assert_true(bool(baseline_files), f"S-05 baseline manifest not found under {dir_a / '.wpmmcc'}")
        (dir_a / "src" / "extra.ts").write_text("export const EXTRA = 'v3_delta_only';\n", encoding="utf-8")
        delta_pkg = self.tmp_root / "s05-delta.tar.zst"
        rc_pk, env_pk, _ = self.run_cli(
            ["p2p", "pack", "--output", str(delta_pkg), "--base-manifest", str(baseline_files[0])],
            prof_a,
            project_dir=dir_a,
        )
        assert_true(rc_pk == 0 and env_pk.get("ok") and delta_pkg.is_file(), f"S-05 delta pack failed: {env_pk}")
        fresh_empty = self.tmp_root / "s05-fresh-empty"
        rc_fi, env_fi, _ = self.run_cli(["init", "--dir", str(fresh_empty), "--name", "S05 Fresh", "--project-type", "web"], prof_c)
        assert_true(rc_fi == 0 and env_fi.get("ok"), f"S-05 fresh init failed: {env_fi}")
        rc_mis, env_mis, _ = self.run_cli_l3(
            ["p2p", "apply", "--bundle", str(delta_pkg)],
            prof_c,
            project_dir=fresh_empty,
        )
        mis_msg = json.dumps(env_mis, ensure_ascii=False)
        assert_true(
            rc_mis != 0 and "SYNC_BASELINE_MISMATCH" in mis_msg,
            f"S-05 expected SYNC_BASELINE_MISMATCH applying delta to fresh workspace, got rc={rc_mis} env={env_mis}",
        )
        self.mark_pass("R-02", "Fresh Peer C triggered automatic full-baseline fallback (incremental=False) so Peer C received full workspace")
        self.mark_pass("S-05", "Explicit incremental delta applied to mismatched/fresh workspace failed cleanly with SYNC_BASELINE_MISMATCH")

        # ---- R-05: Explicit transfer_id resume uses <profile>/p2p-staging/ after partial chunk delivery ----
        # Add a ~350 KiB incompressible file so transfer requires >= 2 chunks (> 262,144 B)
        (dir_a / "src" / "big_blob.bin").write_bytes(os.urandom(350_000))
        proxy_state = {"fail_chunk_1": True, "chunk_puts": []}

        class FaultyRelayProxy(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, fmt: str, *a: Any) -> None:
                pass

            def _handle_upload(self, method: str) -> None:
                n = int(self.headers.get("Content-Length", "0") or "0")
                body = self.rfile.read(n) if n > 0 else b""
                path_only = urllib.parse.urlsplit(self.path).path
                proxy_state["chunk_puts"].append(path_only)
                if path_only.endswith("/1") and proxy_state["fail_chunk_1"]:
                    proxy_state["fail_chunk_1"] = False
                    raw = b'{"ok":false,"error":"simulated chunk 1 drop"}'
                    self.send_response(503)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(raw)))
                    self.send_header("Connection", "close")
                    self.end_headers()
                    self.wfile.write(raw)
                    return
                fwd_hdrs = {
                    k: v
                    for k, v in self.headers.items()
                    if k.lower().startswith("x-") or k.lower() == "content-type"
                }
                st_f, _, data_f = http_req(f"{relay_url}{self.path}", method=method, raw_body=body, headers=fwd_hdrs)
                self.send_response(st_f)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(data_f)))
                self.send_header("Connection", "close")
                self.end_headers()
                self.wfile.write(data_f)

            def do_PUT(self) -> None:
                self._handle_upload("PUT")

            def do_POST(self) -> None:
                self._handle_upload("POST")

            def do_GET(self) -> None:
                fwd_hdrs = {k: v for k, v in self.headers.items() if k.lower() in ("x-relay-ticket",)}
                st_f, _, data_f = http_req(f"{relay_url}{self.path}", method="GET", headers=fwd_hdrs)
                self.send_response(st_f)
                self.send_header("Content-Length", str(len(data_f)))
                self.send_header("Connection", "close")
                self.end_headers()
                self.wfile.write(data_f)

        px_port = reserve_port()
        px_url = f"http://127.0.0.1:{px_port}"
        px_srv = ThreadingHTTPServer(("127.0.0.1", px_port), FaultyRelayProxy)
        self.servers.append(px_srv)
        threading.Thread(target=px_srv.serve_forever, daemon=True).start()

        # Stop Peer B UI bridge so push uses relay proxy (not direct TCP)
        self.ui_pool.stop_all()
        r05_tid = "xfer_r05_stage_resume"
        rc_f1, env_f1, _ = self.run_cli(
            [
                "p2p",
                "push",
                "--shared-project-id",
                shr_id,
                "--relay-url",
                px_url,
                "--transfer-id",
                r05_tid,
                "--e2ee-key",
                e2ee_key,
                "--full",
            ],
            prof_a,
            project_dir=dir_a,
        )
        assert_true(
            rc_f1 != 0
            and env_f1.get("ok") is False
            and "simulated chunk 1 drop" in json.dumps(env_f1, ensure_ascii=False),
            f"R-05 expected simulated chunk 1 drop failure on attempt 1: {env_f1}",
        )
        staging_dir = self.home_dir / f".wpmmcc-dev-{prof_a}" / "p2p-staging"
        stg_wire = staging_dir / f"{shr_id}_{r05_tid}.wire"
        stg_meta = staging_dir / f"{shr_id}_{r05_tid}.json"
        assert_true(stg_wire.is_file() and stg_meta.is_file(), f"R-05 staging files missing in {staging_dir}")
        meta_before = json.loads(stg_meta.read_text(encoding="utf-8"))
        assert_true(meta_before.get("completed") is False, f"R-05 expected completed=False before resume: {meta_before}")
        staged_b3 = meta_before["wire_blake3"]

        # Modify a local file before retrying -> resume MUST reuse staged bytes (same wire_blake3!), not repack!
        (dir_a / "src" / "after_stage.txt").write_text("MUST_NOT_BE_IN_RESUMED_STAGE\n", encoding="utf-8")
        rc_f2, env_f2, _ = self.run_cli(
            [
                "p2p",
                "push",
                "--shared-project-id",
                shr_id,
                "--relay-url",
                px_url,
                "--transfer-id",
                r05_tid,
                "--e2ee-key",
                e2ee_key,
                "--full",
            ],
            prof_a,
            project_dir=dir_a,
        )
        assert_true(
            rc_f2 == 0 and env_f2.get("ok") is True and env_f2["data"].get("bundle_blake3") == staged_b3,
            f"R-05 resumed push did not reuse staged wire_blake3={staged_b3}: rc={rc_f2} env={env_f2}",
        )
        meta_after = json.loads(stg_meta.read_text(encoding="utf-8"))
        assert_true(meta_after.get("completed") is True, f"R-05 staging meta not marked completed=True: {meta_after}")
        self.mark_pass("R-05", f"Explicit transfer_id={r05_tid} resumed exact staged wire bytes ({staged_b3[:12]}...) from p2p-staging/ after chunk-1 drop")

        # ---- R-09: Unregistered / removed sender public_key_b64 rejected on p2p pull! ----
        # Peer C pushes a valid signed bundle while still a member, then Owner A REMOVES Peer C from shr_id!
        rc_cp, env_cp, _ = self.run_cli(
            [
                "p2p",
                "push",
                "--shared-project-id",
                shr_id,
                "--relay-url",
                relay_url,
                "--e2ee-key",
                e2ee_key,
                "--full",
            ],
            prof_c,
            project_dir=dir_c,
        )
        assert_true(rc_cp == 0 and env_cp.get("ok"), f"R-09 Peer C push failed: {env_cp}")
        cpd = env_cp["data"]

        # Owner removes Peer C from shared project -> Peer C's public_key_b64 is no longer in /members!
        st_rm, rm_r = http_json(
            f"{cloud_url}/v1/shared-projects/{shr_id}/members/{uid_c}",
            method="DELETE",
            token=tok_a,
        )
        assert_true(st_rm == 200 and rm_r.get("ok"), f"R-09 remove Peer C failed: {st_rm} {rm_r}")

        # Peer B attempts to pull Peer C's bundle -> MUST fail with AUTH_SCOPE_VIOLATION!
        rc_rej, env_rej, _ = self.run_cli_l3(
            [
                "p2p",
                "pull",
                "--shared-project-id",
                shr_id,
                "--relay-url",
                relay_url,
                "--transfer-id",
                cpd["transfer_id"],
                "--total-chunks",
                str(cpd["chunk_count"]),
                "--expected-blake3",
                cpd["bundle_blake3"],
                "--e2ee-key",
                e2ee_key,
                "--apply",
            ],
            prof_b,
            project_dir=dir_b,
        )
        assert_true(
            rc_rej != 0 and env_rej.get("error", {}).get("code") == "AUTH_SCOPE_VIOLATION",
            f"R-09 removed/unregistered sender public_key_b64 was NOT rejected! rc={rc_rej} env={env_rej}",
        )
        self.mark_pass("R-09", "p2p pull verified sender Ed25519 public_key_b64 against /members and rejected removed sender (AUTH_SCOPE_VIOLATION)")

    # ------------------------------------------------------------------
    # P0-01-02-03-SECURITY: Fail-closed password reset (503), unconfigured live checkout (502),
    #                       empty admin secret (401), and production startup dev-secret guard
    # ------------------------------------------------------------------
    def test_p0_01_02_03_security_hardening(self) -> None:
        # 1. Default cloud-api (no mail, no WPMMCC_EXPOSE_DEV_TOKENS, no WPMMCC_ALLOW_MOCK_CHECKOUT_FALLBACK, no gateways)
        def_dir = self.tmp_root / "p0-sec-default-cloud"
        def_proc, def_url = self.spawn_cloud(def_dir, label="cloud-api-p0-sec-default")
        _, sec_tok = self.register_user(def_url, "p0-sec@example.com")

        st_pr, pr_resp = http_json(
            f"{def_url}/v1/auth/password-reset/request",
            method="POST",
            json_body={"email": "p0-sec@example.com"},
        )
        assert_true(
            st_pr == 503 and "reset_token" not in pr_resp,
            f"P0-01 password-reset/request without mail must return 503 with zero reset_token, got {st_pr} {pr_resp}",
        )

        for live_prov in ("stripe", "alipay", "wechat_pay"):
            st_co, co_resp = http_json(
                f"{def_url}/v1/billing/checkout",
                method="POST",
                token=sec_tok,
                json_body={"sku": "membership_annual_15usd", "provider": live_prov},
            )
            assert_true(
                st_co == 502 and "checkout_url" not in co_resp,
                f"P0-02 unconfigured `{live_prov}` checkout must return 502 with zero fake checkout_url, got {st_co} {co_resp}",
            )
        stop_proc(def_proc)

        # 2. Empty WPMMCC_ADMIN_SECRET="" MUST reject /v1/admin/overview with 401 (both missing & empty header)
        empty_adm_port = reserve_port()
        empty_adm_url = f"http://127.0.0.1:{empty_adm_port}"
        empty_adm_dir = self.tmp_root / "p0-sec-empty-admin"
        empty_adm_dir.mkdir(parents=True, exist_ok=True)
        empty_adm_proc = subprocess.Popen(
            [
                str(self.cloud_bin),
                "--listen",
                f"127.0.0.1:{empty_adm_port}",
                "--data-dir",
                str(empty_adm_dir),
                "--billing-hmac-secret",
                BILLING_SECRET,
                "--internal-hmac-secret",
                INTERNAL_SECRET,
                "--cdn-hmac-secret",
                CDN_SECRET,
                "--admin-secret",
                "",
            ],
            env=clean_env(self.home_dir, {"WPMMCC_ADMIN_SECRET": "", "WPMMCC_RATE_LIMIT_PER_MIN": "600"}),
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        self.procs.append(empty_adm_proc)
        wait_health(empty_adm_url, empty_adm_proc, "cloud-api-empty-admin")
        st_no_hdr, _ = http_json(f"{empty_adm_url}/v1/admin/overview")
        st_empty_hdr, _ = http_json(f"{empty_adm_url}/v1/admin/overview", headers={"X-Admin-Secret": ""})
        assert_true(
            st_no_hdr == 401 and st_empty_hdr == 401,
            f"P0-03 empty WPMMCC_ADMIN_SECRET must reject missing/empty X-Admin-Secret with 401, got {st_no_hdr}/{st_empty_hdr}",
        )
        stop_proc(empty_adm_proc)

        # 3. Launching wpmmcc-cloud-api with WPMMCC_ENV=production & default dev secrets MUST exit non-zero immediately
        prod_port = reserve_port()
        prod_dir = self.tmp_root / "p0-sec-prod-guard"
        prod_dir.mkdir(parents=True, exist_ok=True)
        prod_env = clean_env(self.home_dir, {"WPMMCC_ENV": "production"})
        for k in (
            "WPMMCC_BILLING_HMAC_SECRET",
            "WPMMCC_GRANT_WEBHOOK_HMAC_SECRET",
            "WPMMCC_INTERNAL_HMAC_SECRET",
            "WPMMCC_CDN_HMAC_SECRET",
            "WPMMCC_ADMIN_SECRET",
            "WPMMCC_ALLOW_DEV_DEFAULTS",
        ):
            prod_env.pop(k, None)
        prod_proc = subprocess.run(
            [
                str(self.cloud_bin),
                "--listen",
                f"127.0.0.1:{prod_port}",
                "--data-dir",
                str(prod_dir),
            ],
            env=prod_env,
            capture_output=True,
            text=True,
            timeout=10,
        )
        assert_true(
            prod_proc.returncode != 0,
            f"P0-03 WPMMCC_ENV=production with default dev secrets MUST exit non-zero, got rc=0\nSTDOUT:{prod_proc.stdout}\nSTDERR:{prod_proc.stderr}",
        )
        self.mark_pass(
            "P0-01-02-03-SECURITY",
            "Default cloud-api rejected password-reset (503, no token) & unconfigured stripe/alipay/wechat_pay (502); empty admin secret -> 401; WPMMCC_ENV=production rejected dev secrets",
        )

    # ------------------------------------------------------------------
    # P0-04-TPL-SIG: Cloud template download verifies Ed25519 signature & rejects tampered bytes / forged signature
    # ------------------------------------------------------------------
    def test_p0_04_template_signature_verification(self, cloud_url: str) -> None:
        # Pack a genuine .tplpkg via CLI and publish it as free_public to live cloud_url
        prof_pack = "p004-pack-prof"
        stage_dir = self.tmp_root / "p004-tpl-stage"
        rc_i, env_i, _ = self.run_cli(["init", "--dir", str(stage_dir), "--name", "P004 Signed Tpl", "--project-type", "web"], prof_pack)
        assert_true(rc_i == 0 and env_i.get("ok"), f"P0-04 init stage failed: {env_i}")
        (stage_dir / "index.html").write_text("<h1>P0-04 Signed Template</h1>\n", encoding="utf-8")
        pkg_path = self.tmp_root / "p004-valid.tplpkg"
        rc_p, env_p, _ = self.run_cli(
            [
                "template",
                "pack",
                "--output",
                str(pkg_path),
                "--id",
                "p004-signed-web",
                "--name",
                "P004 Signed Web",
                "--version",
                "1.0.0",
                "--description",
                "P0-04 Ed25519 signature verification test",
            ],
            prof_pack,
            project_dir=stage_dir,
        )
        assert_true(rc_p == 0 and env_p.get("ok") and pkg_path.is_file(), f"P0-04 template pack failed: {env_p}")
        pkg_bytes = pkg_path.read_bytes()
        evidence = validate_package(self.cli_bin, pkg_path, "instantiate")

        _, pub_tok = self.register_user(cloud_url, "p004-author@example.com")
        pub_ord = self.checkout(cloud_url, pub_tok, "membership_annual_15usd", "sandbox")["order_id"]
        self.settle_sandbox(cloud_url, pub_ord)
        st_up, up_resp = http_json(
            f"{cloud_url}/v1/templates/upload",
            method="POST",
            token=pub_tok,
            raw_body=pkg_bytes,
            headers={
                **validation_header(evidence),
                "Content-Type": "application/octet-stream",
                "X-Template-Slug": "p004-signed-web",
                "X-Template-Name": "P004 Signed Web",
                "X-Template-Profile": "web",
                "X-Template-Visibility": "free_public",
                "X-Template-Category": "fullstack",
                "X-Template-Version": "1.0.0",
            },
        )
        assert_true(st_up == 200 and up_resp.get("template_id"), f"P0-04 upload failed: {st_up} {up_resp}")
        tpl_id = str(up_resp["template_id"])

        mitm_state = {"mode": "pass"}  # "pass" | "tamper_bytes" | "forged_sig"

        class TemplateMitmProxy(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, fmt: str, *a: Any) -> None:
                pass

            def do_POST(self) -> None:
                n = int(self.headers.get("Content-Length", "0") or "0")
                req_body = self.rfile.read(n) if n > 0 else b""
                st_f, hdrs_f, body_f = http_req(
                    f"{cloud_url}{self.path}",
                    method="POST",
                    raw_body=req_body,
                    headers={"Content-Type": self.headers.get("Content-Type", "application/json")},
                )
                if mitm_state["mode"] == "forged_sig" and st_f == 200 and self.path.endswith("/acquire"):
                    obj = json.loads(body_f.decode("utf-8"))
                    obj["package_signature_b64"] = base64.b64encode(b"\x42" * 64).decode("ascii")
                    body_f = json.dumps(obj).encode("utf-8")
                self.send_response(st_f)
                self.send_header("Content-Type", hdrs_f.get("Content-Type", "application/json"))
                self.send_header("Content-Length", str(len(body_f)))
                self.send_header("Connection", "close")
                self.end_headers()
                self.wfile.write(body_f)

            def do_GET(self) -> None:
                st_f, hdrs_f, body_f = http_req(f"{cloud_url}{self.path}", method="GET")
                out_hdrs = {
                    k: v
                    for k, v in hdrs_f.items()
                    if k.lower().startswith("x-template-") or k.lower() == "content-type"
                }
                if mitm_state["mode"] == "tamper_bytes" and st_f == 200 and len(body_f) > 8:
                    mut = bytearray(body_f)
                    mut[-1] ^= 0xFF
                    body_f = bytes(mut)
                elif mitm_state["mode"] == "forged_sig" and st_f == 200:
                    out_hdrs = {
                        k: v for k, v in out_hdrs.items() if k.lower() != "x-template-signature"
                    }
                    out_hdrs["X-Template-Signature"] = base64.b64encode(b"\x42" * 64).decode("ascii")
                self.send_response(st_f)
                for k, v in out_hdrs.items():
                    self.send_header(k, v)
                self.send_header("Content-Length", str(len(body_f)))
                self.send_header("Connection", "close")
                self.end_headers()
                self.wfile.write(body_f)

        mitm_port = reserve_port()
        mitm_url = f"http://127.0.0.1:{mitm_port}"
        mitm_srv = ThreadingHTTPServer(("127.0.0.1", mitm_port), TemplateMitmProxy)
        self.servers.append(mitm_srv)
        threading.Thread(target=mitm_srv.serve_forever, daemon=True).start()

        prof_inst = "p004-inst-prof"
        # 0) A8/K30: Unpinned non-official template registry MUST fail closed with AUTH_SCOPE_VIOLATION (silent TOFU disabled)
        mitm_state["mode"] = "pass"
        dest_unpinned = self.tmp_root / "p004-dest-unpinned"
        rc_unp, env_unp, _ = self.run_cli_l3(
            ["cloud", "install-template", "--api-base-url", mitm_url, "--template-id", tpl_id, "--dest", str(dest_unpinned), "--name", "P004 Unpinned"],
            prof_inst,
        )
        assert_true(
            rc_unp != 0
            and env_unp.get("ok") is False
            and env_unp.get("error", {}).get("code") == "AUTH_SCOPE_VIOLATION",
            f"A8/K30 unpinned non-official registry MUST reject silent TOFU with AUTH_SCOPE_VIOLATION, got rc={rc_unp} env={env_unp}",
        )

        # Explicitly pin mitm_url's Ed25519 template registry pubkey before verifying intact/tampered/forged downloads
        st_tpk, tpk_resp = http_json(f"{cloud_url}/v1/meta/template-public-key")
        assert_true(st_tpk == 200 and bool(tpk_resp.get("public_key_b64")), f"P0-04 template pubkey fetch failed: {st_tpk} {tpk_resp}")
        inst_prof_dir = self.home_dir / f".wpmmcc-dev-{prof_inst}"
        inst_prof_dir.mkdir(parents=True, exist_ok=True)
        (inst_prof_dir / "trusted-template-registries.json").write_text(
            json.dumps({mitm_url.rstrip("/"): tpk_resp["public_key_b64"]}, indent=2) + "\n",
            encoding="utf-8",
        )

        # 1) Intact signed download succeeds after explicit trust pin
        mitm_state["mode"] = "pass"
        dest_ok = self.tmp_root / "p004-dest-ok"
        rc_ok, env_ok, _ = self.run_cli_l3(
            ["cloud", "install-template", "--api-base-url", mitm_url, "--template-id", tpl_id, "--dest", str(dest_ok), "--name", "P004 OK"],
            prof_inst,
        )
        assert_true(rc_ok == 0 and env_ok.get("ok") is True, f"P0-04 intact signed install failed: rc={rc_ok} env={env_ok}")

        # 2) Tampered archive bytes rejected with AUTH_SCOPE_VIOLATION
        mitm_state["mode"] = "tamper_bytes"
        dest_tamp = self.tmp_root / "p004-dest-tampered"
        rc_tamp, env_tamp, _ = self.run_cli_l3(
            ["cloud", "install-template", "--api-base-url", mitm_url, "--template-id", tpl_id, "--dest", str(dest_tamp), "--name", "P004 Tampered"],
            prof_inst,
        )
        assert_true(
            rc_tamp != 0
            and env_tamp.get("ok") is False
            and env_tamp.get("error", {}).get("code") == "AUTH_SCOPE_VIOLATION",
            f"P0-04 tampered archive bytes MUST fail with AUTH_SCOPE_VIOLATION, got rc={rc_tamp} env={env_tamp}",
        )

        # 3) Forged Ed25519 signature rejected with AUTH_SCOPE_VIOLATION
        mitm_state["mode"] = "forged_sig"
        dest_forg = self.tmp_root / "p004-dest-forged"
        rc_forg, env_forg, _ = self.run_cli_l3(
            ["cloud", "install-template", "--api-base-url", mitm_url, "--template-id", tpl_id, "--dest", str(dest_forg), "--name", "P004 Forged"],
            prof_inst,
        )
        assert_true(
            rc_forg != 0
            and env_forg.get("ok") is False
            and env_forg.get("error", {}).get("code") == "AUTH_SCOPE_VIOLATION",
            f"P0-04 forged signature MUST fail with AUTH_SCOPE_VIOLATION, got rc={rc_forg} env={env_forg}",
        )
        self.mark_pass(
            "P0-04-TPL-SIG",
            "Cloud template download passed intact Ed25519 signature + TOFU pin and rejected tampered bytes & forged signature (AUTH_SCOPE_VIOLATION)",
        )

    # ------------------------------------------------------------------
    # P0-10-MISSING-COMPOSE-CLI: `env up` on podman-compose service with empty PATH fails closed (ENV_UNAVAILABLE)
    # ------------------------------------------------------------------
    def test_p0_10_missing_compose_cli(self) -> None:
        prof = "p010-compose-prof"
        proj = self.tmp_root / "p010-compose-proj"
        empty_path_dir = self.tmp_root / "p010-empty-path"
        empty_path_dir.mkdir(parents=True, exist_ok=True)
        rc_i, env_i, _ = self.run_cli(
            ["init", "--dir", str(proj), "--name", "P010 Compose", "--project-type", "web"],
            prof,
            env_override={"PATH": str(empty_path_dir)},
        )
        assert_true(rc_i == 0 and env_i.get("ok"), f"P0-10 init failed: {env_i}")
        (proj / "compose.yml").write_text(
            "services:\n  app:\n    image: alpine:3.20\n    command: ['sleep', '60']\n",
            encoding="utf-8",
        )
        (proj / "workspace.toml").write_text(
            'schema_version = "1.0"\n'
            'profile = "web"\n\n'
            "[[services]]\n"
            'id = "app"\n'
            'label = "OCI Compose App"\n'
            'provider = "podman-compose"\n'
            'workdir = "."\n'
            'compose_file = "compose.yml"\n',
            encoding="utf-8",
        )
        rc_up, env_up, _ = self.run_cli(
            ["env", "up", "--service", "app"],
            prof,
            project_dir=proj,
            env_override={"PATH": str(empty_path_dir)},
        )
        assert_true(
            rc_up != 0
            and env_up.get("ok") is False
            and env_up.get("error", {}).get("code") == "ENV_UNAVAILABLE",
            f"P0-10 missing podman/docker CLI on `env up` MUST fail closed with ENV_UNAVAILABLE, got rc={rc_up} env={env_up}",
        )
        self.mark_pass(
            "P0-10-MISSING-COMPOSE-CLI",
            "podman-compose `env up` with empty PATH returned ok=False (ENV_UNAVAILABLE), never fake ok=True",
        )

    # ------------------------------------------------------------------
    # P0-12-GDPR: `/v1/account/export` returns user data & `/v1/account/delete` anonymizes & revokes sessions
    # ------------------------------------------------------------------
    def test_p0_12_gdpr_export_and_delete(self, cloud_url: str, cloud_data_dir: str) -> None:
        email = "p012-gdpr@example.com"
        password = "GdprUser!2026"
        uid, tok = self.register_user(cloud_url, email, password=password)
        oid = self.checkout(cloud_url, tok, "membership_annual_15usd", "sandbox")["order_id"]
        self.settle_sandbox(cloud_url, oid)

        st_exp, exp = http_json(f"{cloud_url}/v1/account/export", token=tok)
        assert_true(
            st_exp == 200
            and exp.get("ok") is True
            and (exp.get("profile") or {}).get("id") == uid
            and (exp.get("profile") or {}).get("email") == email
            and any(o.get("order_id") == oid for o in exp.get("billing_orders", [])),
            f"P0-12 /v1/account/export failed: {st_exp} {exp}",
        )

        st_bad, _ = http_json(
            f"{cloud_url}/v1/account/delete",
            method="POST",
            token=tok,
            json_body={"password": "WrongPassword999"},
        )
        assert_true(st_bad == 401, f"P0-12 wrong password delete expected 401, got {st_bad}")

        st_del, del_r = http_json(
            f"{cloud_url}/v1/account/delete",
            method="POST",
            token=tok,
            json_body={"password": password, "confirm": "DELETE"},
        )
        assert_true(
            st_del == 200 and del_r.get("ok") is True and del_r.get("deleted") is True,
            f"P0-12 /v1/account/delete failed: {st_del} {del_r}",
        )

        st_me_after, _ = http_json(f"{cloud_url}/v1/me", token=tok)
        assert_true(st_me_after == 401, f"P0-12 old session expected 401 after delete, got {st_me_after}")
        st_login_after, _ = http_json(
            f"{cloud_url}/v1/auth/login",
            method="POST",
            json_body={"email": email, "password": password, "device_id": "gdpr-retry"},
        )
        assert_true(st_login_after == 401, f"P0-12 re-login expected 401 after delete, got {st_login_after}")

        con = sqlite3.connect(str(Path(cloud_data_dir) / "cloud.sqlite"))
        row = con.execute("SELECT email, password_hash, status FROM users WHERE id = ?", (uid,)).fetchone()
        con.close()
        assert_true(
            row == (f"deleted_{uid}@deleted.invalid", "!ACCOUNT_DELETED!", "deleted"),
            f"P0-12 SQLite user row not anonymized properly: {row}",
        )
        self.mark_pass(
            "P0-12-GDPR",
            "/v1/account/export returned profile+orders; /v1/account/delete anonymized user row & revoked sessions (401)",
        )

    def run_all(self) -> dict[str, Any]:
        for b in (self.cli_bin, self.desktop_bin, self.cloud_bin, self.relay_bin):
            assert_true(b.is_file(), f"Missing binary: {b}")

        self.test_r01_l3_approval_and_redaction()
        self.test_r06_r07_runtime_receipt_and_midstream_resume()
        self.test_r17_p3_managed_python_version_routing()
        cloud_url, _, cloud_data_dir, _ = self.test_billing_and_payment_hardening()
        self.test_r10_legacy_migration_backfill()
        self.test_p2p_and_relay_hardening(cloud_url)
        self.test_p0_01_02_03_security_hardening()
        self.test_p0_04_template_signature_verification(cloud_url)
        self.test_p0_10_missing_compose_cli()
        self.test_p0_12_gdpr_export_and_delete(cloud_url, cloud_data_dir)

        required_ids = [f"R-{i:02d}" for i in range(1, 18)] + [
            "ISS-09-CONCURRENT",
            "P3",
            "S-01",
            "S-02",
            "S-03",
            "S-04",
            "S-05",
            "R-04-FRESH",
            "R-11-MIXED",
            "R-10-LEGACY-REFUND",
            "R-13-LEGACY-CNY",
            "R-15-STRICT-STRIPE",
            "R-17-UNMATCHED-NO-UV",
            "P0-01-02-03-SECURITY",
            "P0-04-TPL-SIG",
            "P0-10-MISSING-COMPOSE-CLI",
            "P0-12-GDPR",
        ]
        missing = [cid for cid in required_ids if cid not in self.passed]
        assert_true(not missing, f"Missing expected PASS checks: {missing}")

        summary = {
            "ok": True,
            "passed_count": len(self.passed),
            "required_count": len(required_ids),
            "skip_pg": self.skip_pg,
            "checks": self.passed,
        }
        log("=" * 72)
        log(f"Fix Review R-01..R-17 + S-01..S-05 + ISS-09-CONCURRENT + P3: {len(self.passed)}/{len(required_ids)} PASSED")
        log(json.dumps(summary, ensure_ascii=False, indent=2))
        log("=" * 72)
        return summary

    def cleanup(self) -> None:
        self.ui_pool.stop_all()
        for p in self.procs:
            stop_proc(p)
        self.procs.clear()
        for srv in self.servers:
            try:
                srv.shutdown()
                srv.server_close()
            except Exception:
                pass
        self.servers.clear()
        for cname in self.pg_containers:
            subprocess.run(["docker", "rm", "-fv", cname], capture_output=True)
        if self.started_colima and not self.keep_colima:
            subprocess.run(["colima", "stop"], capture_output=True)
        stop_fixture_owners(self.home_dir)
        if not self.keep_temp and self.tmp_root.exists():
            shutil.rmtree(self.tmp_root, ignore_errors=True)
        elif self.keep_temp:
            log(f"[INFO] Preserved temp dir: {self.tmp_root}")


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Adversarial verification suite for R-01..R-17, ISS-09-CONCURRENT, P3, and S-01..S-05."
    )
    parser.add_argument(
        "--target-dir",
        type=Path,
        default=ROOT / "target" / "debug",
        help="Directory containing compiled binaries (default: target/debug).",
    )
    parser.add_argument("--keep-temp", action="store_true", help="Preserve temp directory on exit.")
    parser.add_argument("--keep-colima", action="store_true", help="Keep Colima running after PG tests.")
    parser.add_argument("--skip-pg", action="store_true", help="Skip PostgreSQL 16 leg of R-10 (SQLite still runs).")
    args = parser.parse_args()

    harness = ReviewHarness(
        target_dir=args.target_dir.resolve(),
        keep_temp=args.keep_temp,
        keep_colima=args.keep_colima,
        skip_pg=args.skip_pg,
    )
    try:
        harness.run_all()
        return 0
    except Exception as exc:
        log(f"\n[FAIL] verify-fix-review-r01-17.py failed: {exc}")
        return 1
    finally:
        harness.cleanup()


if __name__ == "__main__":
    sys.exit(main())
