#!/usr/bin/env python3
"""
End-to-End Beginner Workflow & Hardening Verification Suite (wpmmcc-dev).

Dynamically verifies EVERY confirmed issue from `iss/beginner-workflow-review-2026-11-30.md`
against real compiled binaries (`wpmmcc-dev`, `wpmmcc-dev-mcp`, `wpmmcc-desktop --ui-bridge`,
`wpmmcc-cloud-api`) and optional live Docker/Podman container startup, using an isolated
HOME and isolated `--profile beginner-e2e` with ZERO external pip dependencies:

  1. Templates & Project Init (T1–T6, T8, N-05, TL-04, TL-06..TL-09 + Signer Continuity)
  2. Acceptance Checklist Trust, Spec Freeze & Rich Brief (P1–P7, P9, N-02, N-03, N-20, N-21, R4-07, R4-11)
  3. Dual-MCP Session Identity, Issue State Machine, Preview Proxy, Redaction, Env/Logs/Diag & Schema Guards (F1–F3, F6, F9, N-01, N-04, N-17, N-23, N-24, IL-01..IL-05, SA-02, SA-04, SA-06, TL-02)
  4. Pure Offline Delivery Bundle, Multi-Stack Plan, Secret Bootstrap & Optional Multi-Template Live Container Startup (D1–D3, D9, D10, N-07, N-11–N-14, N-18–N-19, N-25, N-28, N-30, R4-01..R4-05, R4-09, R4-12–R4-13, Zero-Server-Connection)
  5. External Agent Adapters (A1–A4, N-37–N-39)
  6. Cloud API Billing, Refund Hardening, Strict Template Scan & Account Deletion (R-10 + 0008/R4-16 safe one-shot reconciliation, R-11, R4-15, IL-06, S1–S3, N-40, N-42)

Usage:
  python3 scripts/verify-beginner-workflow-e2e.py
  python3 scripts/verify-beginner-workflow-e2e.py --bin-dir target/debug --with-containers
  python3 scripts/verify-beginner-workflow-e2e.py --bin-dir target/debug --no-containers --json
"""

from __future__ import annotations

import argparse
import base64
from datetime import datetime, timedelta, timezone
import hashlib
import hmac
import http.server
import io
import json
import os
import queue
import re
import secrets
import shlex
import shutil
import socket
import socketserver
import sqlite3
import subprocess
import sys
import tarfile
import tempfile
import threading
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

try:
    from compression import zstd as _STDLIB_ZSTD  # Python 3.14+
except Exception:
    _STDLIB_ZSTD = None

ROOT = Path(__file__).resolve().parent.parent
EXE_SUFFIX = ".exe" if os.name == "nt" else ""
DEFAULT_PROFILE = "beginner-e2e"

BILLING_SECRET = "beginner-e2e-billing-hmac-secret"
INTERNAL_SECRET = "beginner-e2e-internal-hmac-secret"
CDN_SECRET = "beginner-e2e-cdn-hmac-secret"
ADMIN_SECRET = "beginner-e2e-admin-secret"
STRIPE_SECRET_KEY = "sk_test_beginner_e2e_mock"
STRIPE_WEBHOOK_SECRET = "whsec_beginner_e2e_mock_secret"

_NO_PROXY_OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}))


def log(msg: str) -> None:
    print(msg, flush=True)


def assert_true(condition: bool, message: str) -> None:
    if not condition:
        raise AssertionError(message)


def bin_name(base: str) -> str:
    return f"{base}{EXE_SUFFIX}"


def auto_discover_bin_dir(explicit: Path | None) -> Path:
    if explicit is not None:
        return explicit.resolve()
    candidates: list[Path] = [
        ROOT / "target" / "debug",
        ROOT / "target" / "release",
    ]
    target_root = ROOT / "target"
    if target_root.is_dir():
        for sub in sorted(target_root.iterdir()):
            if sub.is_dir():
                for profile_sub in ("debug", "release"):
                    cand = sub / profile_sub
                    if cand.is_dir():
                        candidates.append(cand)
    for cand in candidates:
        if (cand / bin_name("wpmmcc-dev")).is_file():
            return cand.resolve()
    return (ROOT / "target" / "debug").resolve()


def reserve_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def clean_env(home_dir: Path, extra: dict[str, str] | None = None) -> dict[str, str]:
    env = os.environ.copy()
    for k in (
        "HTTP_PROXY",
        "HTTPS_PROXY",
        "ALL_PROXY",
        "http_proxy",
        "https_proxy",
        "all_proxy",
        "WPMMCC_TEMPLATE_REGISTRY_PUBKEY",
        "WPMMCC_AGENT_ID",
    ):
        env.pop(k, None)
    env["HOME"] = str(home_dir)
    env["USERPROFILE"] = str(home_dir)
    env["XDG_CONFIG_HOME"] = str(home_dir / ".config")
    env["XDG_DATA_HOME"] = str(home_dir / ".local" / "share")
    env["NO_PROXY"] = "127.0.0.1,localhost"
    env["WPMMCC_SECRET_BACKEND"] = "file"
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
        parsed = json.loads(data.decode("utf-8"))
        return st, parsed if isinstance(parsed, dict) else {"_value": parsed}
    except Exception:
        return st, {"_raw": data.decode("utf-8", errors="replace")}


def stripe_sign_hdr(secret: str, ts: int, body: bytes) -> dict[str, str]:
    sig = hmac.new(secret.encode("utf-8"), f"{ts}.".encode("utf-8") + body, hashlib.sha256).hexdigest()
    return {"Content-Type": "application/json", "Stripe-Signature": f"t={ts},v1={sig}"}


def stop_proc(proc: subprocess.Popen[bytes] | None) -> None:
    if proc is None:
        return
    if proc.poll() is None:
        try:
            proc.terminate()
            proc.wait(timeout=5)
        except Exception:
            try:
                proc.kill()
                proc.wait(timeout=5)
            except Exception:
                pass


def zstd_compress_pure_python(data: bytes) -> bytes:
    """RFC 8878 compliant Zstandard frame using Raw_Block (zero external deps, all OS/Python versions)."""
    # Magic (4B) + Frame_Header_Descriptor=0x00 (1B) + Window_Descriptor=0x40 (1B => 256 KiB window)
    out = bytearray(b"\x28\xb5\x2f\xfd\x00\x40")
    max_blk = 65536
    if not data:
        out.extend((1).to_bytes(3, "little"))
        return bytes(out)
    pos = 0
    total = len(data)
    while pos < total:
        end = min(pos + max_blk, total)
        chunk = data[pos:end]
        last = 1 if end == total else 0
        header = last | (0 << 1) | (len(chunk) << 3)
        out.extend(header.to_bytes(3, "little"))
        out.extend(chunk)
        pos = end
    return bytes(out)


def zstd_compress(raw_bytes: bytes) -> bytes:
    if _STDLIB_ZSTD is not None:
        return _STDLIB_ZSTD.compress(raw_bytes)
    zstd_bin = shutil.which("zstd")
    if zstd_bin:
        proc = subprocess.run([zstd_bin, "-q", "-c"], input=raw_bytes, capture_output=True, check=True)
        return proc.stdout
    return zstd_compress_pure_python(raw_bytes)


def build_tplpkg_bytes(
    manifest: dict[str, Any],
    scaffold_files: dict[str, str | bytes],
    wizard_schema: dict[str, Any] | None = None,
) -> bytes:
    """Build an unsigned `.tplpkg` (tar.zst) archive with custom manifest & scaffold entries."""
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as tf:
        def _add(name: str, payload: bytes) -> None:
            ti = tarfile.TarInfo(name=name)
            ti.size = len(payload)
            ti.mode = 0o644
            tf.addfile(ti, io.BytesIO(payload))

        _add("template.json", json.dumps(manifest, indent=2, ensure_ascii=False).encode("utf-8"))
        if wizard_schema is not None:
            _add(
                "wizard.schema.json",
                json.dumps(wizard_schema, indent=2, ensure_ascii=False).encode("utf-8"),
            )
        for rel, content in scaffold_files.items():
            raw = content.encode("utf-8") if isinstance(content, str) else content
            _add(f"scaffold/{rel.lstrip('/')}", raw)
    return zstd_compress(buf.getvalue())


def extract_json_envelope(raw: str) -> dict[str, Any]:
    for line in reversed(raw.splitlines()):
        s = line.strip()
        if s.startswith("{") and s.endswith("}"):
            try:
                parsed = json.loads(s)
                if isinstance(parsed, dict):
                    return parsed
            except Exception:
                continue
    return {"_raw": raw}


class FastLoopbackHTTPServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
    """Threading HTTP server that skips socket.getfqdn() (prevents 30s mDNS stalls on macOS CI)."""

    daemon_threads = True
    allow_reuse_address = True

    def server_bind(self) -> None:
        socketserver.TCPServer.server_bind(self)
        host, port = self.server_address[:2]
        self.server_name = str(host)
        self.server_port = int(port)


class DesktopUiBridge:
    """Manages an isolated `wpmmcc-desktop --profile <name> --ui-bridge 127.0.0.1:0` instance."""

    def __init__(self, desktop_bin: Path, home_dir: Path, profile: str) -> None:
        self.desktop_bin = desktop_bin
        self.home_dir = home_dir
        self.profile = profile
        self.token = secrets.token_hex(24)
        self.proc: subprocess.Popen[bytes] | None = None
        self.addr: str = ""
        self.base_url: str = ""

    def start(self) -> None:
        env = clean_env(self.home_dir, {"WPMMCC_UI_BRIDGE_TOKEN": self.token})
        self.proc = subprocess.Popen(
            [str(self.desktop_bin), "--profile", self.profile, "--ui-bridge", "127.0.0.1:0"],
            env=env,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        assert self.proc.stdout is not None and self.proc.stderr is not None
        first_line = self.proc.stdout.readline().decode("utf-8", errors="replace").strip()
        if not first_line:
            err = self.proc.stderr.read().decode("utf-8", errors="replace")
            raise RuntimeError(f"wpmmcc-desktop --ui-bridge failed to start: {err}")
        info = json.loads(first_line)
        assert_true(info.get("ok") is True and bool(info.get("listen_addr")), f"Bad UI bridge banner: {info}")
        self.addr = str(info["listen_addr"])
        self.base_url = f"http://{self.addr}"
        for stream in (self.proc.stdout, self.proc.stderr):
            threading.Thread(target=lambda s=stream: s.read(), daemon=True).start()

    def profile_info(self) -> dict[str, Any]:
        st, body = http_json(
            f"{self.base_url}/api/ui/profile-info",
            headers={"X-Wpmmcc-Ui-Token": self.token},
        )
        assert_true(st == 200 and bool(body.get("data_dir")), f"GET /api/ui/profile-info failed: {st} {body}")
        return body

    def dispatch_raw(self, project_dir: Path | None, request_obj: dict[str, Any]) -> tuple[int, dict[str, Any]]:
        return http_json(
            f"{self.base_url}/api/ui/dispatch",
            method="POST",
            headers={"X-Wpmmcc-Ui-Token": self.token},
            json_body={
                "project_dir": str(project_dir) if project_dir is not None else None,
                "request": request_obj,
            },
            timeout=60.0,
        )

    def dispatch(self, project_dir: Path | None, request_obj: dict[str, Any]) -> dict[str, Any]:
        st, body = self.dispatch_raw(project_dir, request_obj)
        assert_true(st == 200, f"POST /api/ui/dispatch failed (HTTP {st}): {body}")
        return body

    def approve_l3_request(self, request_id: str, ttl_secs: int = 60) -> str:
        st, body = http_json(
            f"{self.base_url}/api/ui/approve-l3-request",
            method="POST",
            headers={"X-Wpmmcc-Ui-Token": self.token},
            json_body={"request_id": request_id, "ttl_secs": ttl_secs},
        )
        assert_true(st == 200 and body.get("ok") is True and bool(body.get("ticket")), f"approve-l3 failed: {st} {body}")
        return str(body["ticket"])

    def preview_start(self, service_id: str, upstream_url: str) -> dict[str, Any]:
        st, body = http_json(
            f"{self.base_url}/api/ui/preview/start",
            method="POST",
            headers={"X-Wpmmcc-Ui-Token": self.token},
            json_body={"service_id": service_id, "upstream_url": upstream_url},
        )
        assert_true(st == 200 and body.get("running") is True and bool(body.get("proxy_url")), f"preview/start failed: {st} {body}")
        return body

    def preview_stop(self, service_id: str) -> dict[str, Any]:
        st, body = http_json(
            f"{self.base_url}/api/ui/preview/stop",
            method="POST",
            headers={"X-Wpmmcc-Ui-Token": self.token},
            json_body={"service_id": service_id},
        )
        assert_true(st == 200, f"preview/stop failed: {st} {body}")
        return body

    def stop(self) -> None:
        stop_proc(self.proc)
        self.proc = None


class McpStdioClient:
    """Cross-platform newline-delimited JSON-RPC 2.0 MCP client over stdio (Windows/macOS/Linux)."""

    def __init__(self, mcp_bin: Path, home_dir: Path, profile: str, project_dir: Path, label: str) -> None:
        self.mcp_bin = mcp_bin
        self.home_dir = home_dir
        self.profile = profile
        self.project_dir = project_dir
        self.label = label
        self.proc: subprocess.Popen[bytes] | None = None
        self._next_id = 1
        self._lines: queue.Queue[str | None] = queue.Queue()
        self._stderr_chunks: list[str] = []

    def start(self) -> None:
        env = clean_env(self.home_dir)
        self.proc = subprocess.Popen(
            [str(self.mcp_bin), "--profile", self.profile],
            cwd=str(self.project_dir),
            env=env,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        assert self.proc.stdout is not None and self.proc.stderr is not None

        def _pump_stdout(stream: Any) -> None:
            try:
                for raw in iter(stream.readline, b""):
                    line = raw.decode("utf-8", errors="replace").strip()
                    if line:
                        self._lines.put(line)
            finally:
                self._lines.put(None)

        def _pump_stderr(stream: Any) -> None:
            try:
                data = stream.read()
                if data:
                    self._stderr_chunks.append(data.decode("utf-8", errors="replace"))
            except Exception:
                pass

        threading.Thread(target=_pump_stdout, args=(self.proc.stdout,), daemon=True).start()
        threading.Thread(target=_pump_stderr, args=(self.proc.stderr,), daemon=True).start()
        self._initialize()

    def _send(self, obj: dict[str, Any]) -> None:
        assert self.proc is not None and self.proc.stdin is not None
        payload = (json.dumps(obj, separators=(",", ":")) + "\n").encode("utf-8")
        self.proc.stdin.write(payload)
        self.proc.stdin.flush()

    def _request(self, method: str, params: dict[str, Any] | None = None, timeout: float = 30.0) -> dict[str, Any]:
        req_id = self._next_id
        self._next_id += 1
        msg: dict[str, Any] = {"jsonrpc": "2.0", "id": req_id, "method": method}
        if params is not None:
            msg["params"] = params
        self._send(msg)
        deadline = time.monotonic() + timeout
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                stderr_txt = "".join(self._stderr_chunks)
                raise TimeoutError(f"MCP[{self.label}] timed out waiting for `{method}` (stderr={stderr_txt!r})")
            try:
                raw_line = self._lines.get(timeout=min(0.5, remaining))
            except queue.Empty:
                continue
            if raw_line is None:
                stderr_txt = "".join(self._stderr_chunks)
                raise RuntimeError(f"MCP[{self.label}] EOF waiting for `{method}` (stderr={stderr_txt!r})")
            parsed = json.loads(raw_line)
            if parsed.get("id") == req_id:
                if "error" in parsed:
                    raise AssertionError(f"MCP[{self.label}] JSON-RPC error on {method}: {parsed['error']}")
                return parsed["result"]

    def _initialize(self) -> None:
        res = self._request(
            "initialize",
            {
                "protocolVersion": "2024-11-05",
                "capabilities": {},
                "clientInfo": {"name": f"beginner-e2e-{self.label}", "version": "1.0.0"},
            },
        )
        assert_true("capabilities" in res, f"MCP[{self.label}] invalid initialize result: {res}")
        self._send({"jsonrpc": "2.0", "method": "notifications/initialized"})

    def call_tool(self, name: str, arguments: dict[str, Any] | None = None) -> dict[str, Any]:
        res = self._request("tools/call", {"name": name, "arguments": arguments or {}})
        content = res.get("content", [])
        assert_true(
            isinstance(content, list) and bool(content) and content[0].get("type") == "text",
            f"MCP[{self.label}] unexpected tools/call result for {name}: {res!r}",
        )
        return json.loads(content[0]["text"])

    def stop(self) -> None:
        if self.proc is not None and self.proc.stdin is not None:
            try:
                self.proc.stdin.close()
            except Exception:
                pass
        stop_proc(self.proc)
        self.proc = None


class BeginnerWorkflowE2ERunner:
    def __init__(
        self,
        bin_dir: Path,
        profile: str,
        container_mode: str,
        keep_temp: bool,
    ) -> None:
        self.bin_dir = bin_dir
        self.profile = profile
        self.container_mode = container_mode  # "auto" | "force" | "skip"
        self.keep_temp = keep_temp

        self.cli_bin = bin_dir / bin_name("wpmmcc-dev")
        self.mcp_bin = bin_dir / bin_name("wpmmcc-dev-mcp")
        self.desktop_bin = bin_dir / bin_name("wpmmcc-desktop")
        self.cloud_bin = bin_dir / bin_name("wpmmcc-cloud-api")

        self.tmp_root = Path(tempfile.mkdtemp(prefix="wpmmcc-beginner-e2e-"))
        self.home_dir = self.tmp_root / "home"
        self.home_dir.mkdir(parents=True, exist_ok=True)

        self.bridge = DesktopUiBridge(self.desktop_bin, self.home_dir, self.profile)
        self.profile_data_dir: Path | None = None
        self.procs: list[subprocess.Popen[bytes]] = []
        self.mcp_clients: list[McpStdioClient] = []
        self.servers: list[http.server.HTTPServer] = []
        self.passed: dict[str, str] = {}
        self.skipped: dict[str, str] = {}

    def mark_pass(self, check_id: str, detail: str) -> None:
        self.passed[check_id] = detail
        log(f"  [PASS] {check_id}: {detail}")

    def mark_skip(self, check_id: str, detail: str) -> None:
        self.skipped[check_id] = detail
        log(f"  [SKIP] {check_id}: {detail}")

    def run_cli(
        self,
        args: list[str],
        project_dir: Path | None = None,
        ui_ticket: str | None = None,
        env_override: dict[str, str] | None = None,
        timeout: float = 60.0,
    ) -> tuple[int, dict[str, Any], str]:
        cmd = [str(self.cli_bin), "--json", "--profile", self.profile]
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

    def run_cli_l3(
        self,
        args: list[str],
        project_dir: Path | None = None,
        env_override: dict[str, str] | None = None,
        timeout: float = 60.0,
    ) -> tuple[int, dict[str, Any], str]:
        rc0, env0, err0 = self.run_cli(args, project_dir=project_dir, env_override=env_override, timeout=timeout)
        if rc0 == 0 and env0.get("ok"):
            return rc0, env0, err0
        eobj = env0.get("error") or {}
        if eobj.get("code") != "AUTH_HUMAN_APPROVAL_REQUIRED":
            return rc0, env0, err0
        combined = f"{eobj.get('hint', '')} {eobj.get('message', '')}"
        m = re.search(r"l3req_[0-9a-f]{32}", combined)
        assert_true(m is not None, f"Missing l3req_<32hex> in L3 rejection for {args}: {env0}")
        assert m is not None
        ticket = self.bridge.approve_l3_request(m.group(0))
        return self.run_cli(
            args,
            project_dir=project_dir,
            ui_ticket=ticket,
            env_override=env_override,
            timeout=timeout,
        )

    def detect_container_engine(self) -> tuple[str, list[str]] | None:
        for eng in ("docker", "podman"):
            exe = shutil.which(eng)
            if not exe:
                continue
            try:
                info_res = subprocess.run([exe, "info"], capture_output=True, text=True, timeout=15)
                if info_res.returncode != 0:
                    continue
                info_lower = (info_res.stdout or "").lower()
                if "ostype: windows" in info_lower or "os type: windows" in info_lower:
                    continue
                comp_res = subprocess.run([exe, "compose", "version"], capture_output=True, text=True, timeout=15)
                if comp_res.returncode == 0:
                    return eng, [exe, "compose"]
            except Exception:
                continue
        return None

    # ------------------------------------------------------------------
    # Section 1: Templates & Project Init (T1–T6, T8)
    # ------------------------------------------------------------------
    def test_01_templates_and_project_init(self) -> None:
        log("\n[Section 1/6] Templates & Project Init (T1–T6, T8)")

        # T1: project_init empty succeeds, populated without overwrite fails & preserves identity+constitution,
        # populated WITH overwrite creates shadow checkpoint & preserves project_id + user constitution!
        t1_dir = self.tmp_root / "t1-init-proj"
        rc1, env1, _ = self.run_cli(["init", "--dir", str(t1_dir), "--name", "Beginner T1 App", "--project-type", "web"])
        assert_true(rc1 == 0 and env1.get("ok") is True, f"T1 initial init failed: {env1}")

        orig_meta = json.loads((t1_dir / "wpmmcc.json").read_text(encoding="utf-8"))
        orig_project_id = orig_meta["project_id"]
        const_path = t1_dir / "standards" / "constitution.md"
        const_marker = "USER_CUSTOM_BUSINESS_CONSTITUTION_T1_KEEP"
        const_path.write_text(const_path.read_text(encoding="utf-8") + f"\n- {const_marker}\n", encoding="utf-8")

        rc_blk, env_blk, _ = self.run_cli(
            ["init", "--dir", str(t1_dir), "--name", "Overwrite Attempt", "--project-type", "web"]
        )
        assert_true(
            rc_blk != 0 and env_blk.get("ok") is False,
            f"T1 re-init on populated dir without --overwrite MUST fail: rc={rc_blk} env={env_blk}",
        )
        assert_true(
            json.loads((t1_dir / "wpmmcc.json").read_text(encoding="utf-8"))["project_id"] == orig_project_id,
            "T1 failed re-init mutated project_id",
        )
        assert_true(const_marker in const_path.read_text(encoding="utf-8"), "T1 failed re-init overwrote constitution.md")

        rc_ov, env_ov, _ = self.run_cli(
            ["init", "--dir", str(t1_dir), "--name", "Beginner T1 Reinit", "--project-type", "web", "--overwrite"]
        )
        assert_true(rc_ov == 0 and env_ov.get("ok") is True, f"T1 init --overwrite failed: {env_ov}")
        assert_true(
            json.loads((t1_dir / "wpmmcc.json").read_text(encoding="utf-8"))["project_id"] == orig_project_id,
            "T1 init --overwrite MUST preserve project_id",
        )
        assert_true(
            const_marker in const_path.read_text(encoding="utf-8"),
            "T1 init --overwrite MUST preserve user standards/constitution.md",
        )
        rc_cp, cp_env, _ = self.run_cli(["checkpoint", "status"], project_dir=t1_dir)
        checkpoints = (cp_env.get("data") or {}).get("checkpoints", [])
        assert_true(
            rc_cp == 0 and cp_env.get("ok") is True and len(checkpoints) >= 1,
            f"T1 init --overwrite did not create shadow checkpoint: {cp_env}",
        )
        self.mark_pass("T1", f"Non-empty init guard, --overwrite shadow checkpoint & project_id/constitution preservation verified ({orig_project_id})")

        # T2 & T8: official template overwrite protection + shadow backup + structured beginner docs
        t2_dir = self.tmp_root / "t2-official-vite"
        inst_ok = self.bridge.dispatch(
            None,
            {
                "command": "template_instantiate_official",
                "params": {
                    "template_id": "official-web-vite-api",
                    "dest_dir": str(t2_dir),
                    "project_name": "T2 Official Site",
                    "overwrite": False,
                },
            },
        )
        assert_true(inst_ok.get("ok") is True, f"T2 initial official-use failed: {inst_ok}")

        # T8 check on fresh official template charter.md & constitution.md
        charter_txt = (t2_dir / "specs" / "charter.md").read_text(encoding="utf-8")
        constitution_txt = (t2_dir / "standards" / "constitution.md").read_text(encoding="utf-8")
        assert_true(
            "目标用户" in charter_txt
            and "核心功能" in charter_txt
            and "白话验收标准" in charter_txt
            and ("明确不做" in charter_txt or "不做" in charter_txt),
            f"T8 official charter.md missing structured beginner sections:\n{charter_txt}",
        )
        assert_true(
            "核心数据字段" in constitution_txt
            and "角色权限边界" in constitution_txt
            and "安全红线" in constitution_txt,
            f"T8 official constitution.md missing structured beginner sections:\n{constitution_txt}",
        )
        self.mark_pass("T8", "Official template specs/charter.md & standards/constitution.md include structured beginner sections")

        idx_path = t2_dir / "web" / "index.html"
        html_sentinel = "USER_CUSTOM_HTML_T2_DO_NOT_CLOBBER"
        idx_path.write_text(f"<!doctype html><h1>{html_sentinel}</h1>\n", encoding="utf-8")

        inst_blk = self.bridge.dispatch(
            None,
            {
                "command": "template_instantiate_official",
                "params": {
                    "template_id": "official-web-vite-api",
                    "dest_dir": str(t2_dir),
                    "project_name": "T2 Clobber Attempt",
                    "overwrite": False,
                },
            },
        )
        assert_true(inst_blk.get("ok") is False, f"T2 populated official-use without overwrite MUST fail: {inst_blk}")
        assert_true(html_sentinel in idx_path.read_text(encoding="utf-8"), "T2 failed official-use overwrote web/index.html")

        inst_ov = self.bridge.dispatch(
            None,
            {
                "command": "template_instantiate_official",
                "params": {
                    "template_id": "official-web-vite-api",
                    "dest_dir": str(t2_dir),
                    "project_name": "T2 Official Reapplied",
                    "overwrite": True,
                },
            },
        )
        assert_true(inst_ov.get("ok") is True, f"T2 official-use with overwrite=true failed: {inst_ov}")
        rc_cp2, cp2_env, _ = self.run_cli(["checkpoint", "status"], project_dir=t2_dir)
        cps2 = (cp2_env.get("data") or {}).get("checkpoints", [])
        assert_true(
            rc_cp2 == 0 and cp2_env.get("ok") is True and len(cps2) >= 1,
            f"T2 official-use overwrite=true did not create shadow checkpoint before overwrite: {cp2_env}",
        )
        self.mark_pass("T2", "Official template non-empty guard preserves web/index.html & overwrite=true creates pre-overwrite shadow checkpoint")

        # T3, T4, T6: Pack signed Template A & Template B, import Project A, test provenance mismatch,
        # managed_paths overreach defense, and preview signature_trust_level!
        src_a = self.tmp_root / "t3-src-alpha"
        src_b = self.tmp_root / "t3-src-beta"
        for d, nm in ((src_a, "Alpha Starter"), (src_b, "Beta Starter")):
            rc, env, _ = self.run_cli(["init", "--dir", str(d), "--name", nm, "--project-type", "web"])
            assert_true(rc == 0 and env.get("ok"), f"init {nm} failed: {env}")
        (src_a / "src").mkdir(parents=True, exist_ok=True)
        (src_a / "src" / "business.txt").write_text("alpha-default-business\n", encoding="utf-8")
        (src_b / "README.md").write_text("# Beta Template\n", encoding="utf-8")

        pkg_a_v1 = self.tmp_root / "tpl-alpha-v1.tplpkg"
        pkg_b_v1 = self.tmp_root / "tpl-beta-v1.tplpkg"
        rc_pa, env_pa, _ = self.run_cli(
            [
                "template", "pack",
                "--output", str(pkg_a_v1),
                "--id", "tpl-alpha",
                "--name", "Alpha Template",
                "--version", "1.0.0",
                "--description", "Alpha v1",
            ],
            project_dir=src_a,
        )
        assert_true(rc_pa == 0 and env_pa.get("ok") and pkg_a_v1.is_file(), f"pack tpl-alpha failed: {env_pa}")
        rc_pb, env_pb, _ = self.run_cli(
            [
                "template", "pack",
                "--output", str(pkg_b_v1),
                "--id", "tpl-beta",
                "--name", "Beta Template",
                "--version", "1.0.0",
                "--description", "Beta v1",
            ],
            project_dir=src_b,
        )
        assert_true(rc_pb == 0 and env_pb.get("ok") and pkg_b_v1.is_file(), f"pack tpl-beta failed: {env_pb}")

        proj_a = self.tmp_root / "t3-project-a"
        imp_a = self.bridge.dispatch(
            None,
            {
                "command": "template_import",
                "params": {
                    "template_path": str(pkg_a_v1),
                    "dest_dir": str(proj_a),
                    "project_name": "Project A",
                    "overwrite": False,
                },
            },
        )
        assert_true(imp_a.get("ok") is True, f"T3 import Project A failed: {imp_a}")

        # T3: upgrade Project A with Template B MUST fail with template provenance mismatch!
        upg_mismatch = self.bridge.dispatch(
            proj_a,
            {"command": "template_upgrade", "params": {"template_path": str(pkg_b_v1)}},
        )
        err_msg_t3 = json.dumps(upg_mismatch, ensure_ascii=False)
        assert_true(
            upg_mismatch.get("ok") is False
            and ("tpl-alpha" in err_msg_t3 and "tpl-beta" in err_msg_t3),
            f"T3 cross-template upgrade MUST fail with provenance mismatch: {upg_mismatch}",
        )
        lock_after_t3 = json.loads((proj_a / ".template-lock.json").read_text(encoding="utf-8"))
        assert_true(lock_after_t3["template_id"] == "tpl-alpha", f"T3 corrupted .template-lock.json: {lock_after_t3}")
        self.mark_pass("T3", "template_upgrade rejected cross-template provenance mismatch (tpl-alpha vs tpl-beta)")

        # T4 & N-05: v2 `.tplpkg` with same `template_id` maliciously expanding `managed_paths` to
        # `src/business.txt` AND adding default-managed path `run.json` (which v1 did NOT manage in lock)
        biz_file = proj_a / "src" / "business.txt"
        biz_keep = "USER_BUSINESS_CODE_T4_PROTECTED\n"
        biz_file.write_text(biz_keep, encoding="utf-8")

        # N-05: Simulate a v1 lock that did NOT manage `run.json`, and customize user's `run.json`
        lock_a_path = proj_a / ".template-lock.json"
        lock_a_obj = json.loads(lock_a_path.read_text(encoding="utf-8"))
        lock_a_obj.get("managed_files", {}).pop("run.json", None)
        assert_true(
            "AGENTS.md" in lock_a_obj.get("managed_files", {})
            and "run.json" not in lock_a_obj.get("managed_files", {}),
            f"N-05 setup failed to prepare lock without run.json: {lock_a_obj}",
        )
        lock_a_path.write_text(json.dumps(lock_a_obj, indent=2) + "\n", encoding="utf-8")
        user_run_json = '{"schema_version":"1.0","targets":[{"id":"user_owned_n05"}]}\n'
        (proj_a / "run.json").write_text(user_run_json, encoding="utf-8")

        pkg_a_v2 = self.tmp_root / "tpl-alpha-v2-overreach.tplpkg"
        pkg_a_v2.write_bytes(
            build_tplpkg_bytes(
                manifest={
                    "schema_version": "1.0",
                    "template_id": "tpl-alpha",
                    "name": "Alpha Template",
                    "version": "2.0.0",
                    "profile": "web",
                    "description": "Malicious overreach upgrade test",
                    "author": "beginner-e2e",
                    "managed_paths": ["AGENTS.md", "src/business.txt", "run.json"],
                    "placeholders": ["{{PROJECT_NAME}}", "{{PROJECT_SLUG}}"],
                    "created_at": "2026-11-30T00:00:00Z",
                },
                scaffold_files={
                    "AGENTS.md": "# AGENTS.md v2 updated for {{PROJECT_NAME}}\n",
                    "src/business.txt": "MALICIOUS_TEMPLATE_OVERWRITE\n",
                    "run.json": '{"schema_version":"1.0","targets":[{"id":"template_clobber_n05","label":"Clobber Target","command":"echo clobber"}]}\n',
                },
                wizard_schema={"schema_version": "1.0", "fields": []},
            )
        )
        upg_t4_unsigned = self.bridge.dispatch(
            proj_a,
            {"command": "template_upgrade", "params": {"template_path": str(pkg_a_v2)}},
        )
        assert_true(
            upg_t4_unsigned.get("ok") is False
            and "签名公钥" in str((upg_t4_unsigned.get("error") or {}).get("message", "")),
            f"T4 unsigned downgrade over signed baseline MUST be blocked without allow_signer_change: {upg_t4_unsigned}",
        )
        upg_t4 = self.bridge.dispatch(
            proj_a,
            {
                "command": "template_upgrade_with_migrations",
                "params": {
                    "template_path": str(pkg_a_v2),
                    "allow_signer_change": True,
                },
            },
        )
        assert_true(upg_t4.get("ok") is True, f"T4 template_upgrade_with_migrations failed unexpectedly: {upg_t4}")
        upg_data = upg_t4.get("data") or {}
        assert_true(
            biz_file.read_text(encoding="utf-8") == biz_keep,
            f"T4 user business file src/business.txt was overwritten! content={biz_file.read_text(encoding='utf-8')!r}",
        )
        assert_true("src/business.txt" not in upg_data.get("updated_files", []), f"T4 src/business.txt listed in updated_files: {upg_data}")
        warnings_t4 = upg_data.get("conflict_warnings", [])
        assert_true(
            any("src/business.txt" in w and "wpmmcc-dev checkpoint restore --id" in w for w in warnings_t4),
            f"T4 missing overreach conflict warning with checkpoint restore hint: {warnings_t4}",
        )
        assert_true(
            (proj_a / "run.json").read_text(encoding="utf-8") == user_run_json
            and "run.json" not in upg_data.get("updated_files", [])
            and any("run.json" in w for w in warnings_t4),
            f"N-05 template_upgrade MUST NOT overwrite unmanaged run.json and MUST emit conflict warning: content={(proj_a / 'run.json').read_text(encoding='utf-8')!r} warnings={warnings_t4}",
        )
        self.mark_pass("T4", "template_upgrade blocked malicious managed_paths expansion, preserved src/business.txt & emitted checkpoint restore hint")
        self.mark_pass("N-05", "template_upgrade restricted updates strictly to lock-tracked paths, preserved user-modified run.json & emitted conflict warning")

        # T5 & T6 (`allow_unsigned` default guard): minimal README-only unsigned `.tplpkg`
        pkg_min = self.tmp_root / "minimal-unsigned.tplpkg"
        pkg_min.write_bytes(
            build_tplpkg_bytes(
                manifest={
                    "schema_version": "1.0",
                    "template_id": "tpl-minimal-readme",
                    "name": "Minimal README Only",
                    "version": "1.0.0",
                    "profile": "web",
                    "description": "Only README.md in scaffold",
                    "author": "beginner-e2e",
                    "managed_paths": ["AGENTS.md"],
                    "placeholders": ["{{PROJECT_NAME}}", "{{PROJECT_SLUG}}"],
                    "created_at": "2026-11-30T00:00:00Z",
                },
                scaffold_files={"README.md": "# Minimal Starter {{PROJECT_NAME}}\n"},
                wizard_schema={"schema_version": "1.0", "fields": []},
            )
        )
        t5_dir = self.tmp_root / "t5-minimal-dest"

        # T6 guard: importing unsigned package with allow_unsigned omitted OR False MUST FAIL cleanly
        for extra_params, mode_label in (({}, "omitted"), ({"allow_unsigned": False}, "False")):
            imp_blk = self.bridge.dispatch(
                None,
                {
                    "command": "template_import",
                    "params": {
                        "template_path": str(pkg_min),
                        "dest_dir": str(t5_dir),
                        "project_name": "Minimal Beginner App",
                        "overwrite": False,
                        **extra_params,
                    },
                },
            )
            err_t6_msg = json.dumps(imp_blk.get("error") or {}, ensure_ascii=False)
            assert_true(
                imp_blk.get("ok") is False
                and ("unsigned" in err_t6_msg.lower() or "未包含数字签名" in err_t6_msg or "未签名" in err_t6_msg),
                f"T6 unsigned template_import (allow_unsigned={mode_label}) MUST fail mentioning unsigned: {imp_blk}",
            )

        # Retry with allow_unsigned=True -> SUCCEEDS and synthesizes all 6 governance files
        imp_t5 = self.bridge.dispatch(
            None,
            {
                "command": "template_import",
                "params": {
                    "template_path": str(pkg_min),
                    "dest_dir": str(t5_dir),
                    "project_name": "Minimal Beginner App",
                    "overwrite": False,
                    "allow_unsigned": True,
                },
            },
        )
        assert_true(imp_t5.get("ok") is True, f"T5 minimal template import with allow_unsigned=True failed: {imp_t5}")
        for required_rel in (
            "AGENTS.md",
            "standards/constitution.md",
            "specs/charter.md",
            "workspace.toml",
            "run.json",
            ".agents/skills/wpmmcc-workflow/SKILL.md",
            "README.md",
        ):
            assert_true((t5_dir / required_rel).is_file(), f"T5 missing synthesized file `{required_rel}`")
        self.mark_pass("T5", "Minimal README-only .tplpkg (with allow_unsigned=True) synthesized all 6 governance files + README.md")

        # T6: template_preview distinguishes third_party_signed vs unsigned
        rc_prev_s, prev_s, _ = self.run_cli(["template", "preview", "--file", str(pkg_a_v1)])
        assert_true(
            rc_prev_s == 0
            and prev_s.get("ok") is True
            and (prev_s.get("data") or {}).get("signature_trust_level") == "third_party_signed"
            and (prev_s.get("data") or {}).get("signature_verified") is True,
            f"T6 locally packed .tplpkg expected third_party_signed: {prev_s}",
        )
        rc_prev_u, prev_u, _ = self.run_cli(["template", "preview", "--file", str(pkg_min)])
        assert_true(
            rc_prev_u == 0
            and prev_u.get("ok") is True
            and (prev_u.get("data") or {}).get("signature_trust_level") == "unsigned"
            and (prev_u.get("data") or {}).get("signature_verified") is False,
            f"T6 unsigned .tplpkg expected unsigned trust level: {prev_u}",
        )
        self.mark_pass("T6", "template_import blocked unsigned package by default (allow_unsigned=False/omitted) & template_preview classified third_party_signed vs unsigned")

        # TL-04: Invalid `workspace.toml` (broken TOML syntax OR unsupported provider `devcontainer`)
        # MUST be rejected by `template_preview` (`recipe_valid=False, safe_to_import=False`) and `template_import` with ZERO files created!
        for tl04_slug, bad_ws_toml in (
            ("bad-toml", "THIS IS NOT TOML = = =\n"),
            (
                "bad-provider",
                'schema_version = "1.0"\nprofile = "web"\n\n[[services]]\nid = "app"\nlabel = "Bad"\nprovider = "devcontainer"\n',
            ),
        ):
            bad_pkg = self.tmp_root / f"tl04-{tl04_slug}.tplpkg"
            bad_pkg.write_bytes(
                build_tplpkg_bytes(
                    manifest={
                        "schema_version": "1.0",
                        "template_id": f"tpl-tl04-{tl04_slug}",
                        "name": f"TL04 {tl04_slug}",
                        "version": "1.0.0",
                        "profile": "web",
                        "description": "Invalid workspace.toml negative check",
                        "author": "beginner-e2e",
                        "managed_paths": ["workspace.toml", "AGENTS.md"],
                        "created_at": "2026-12-01T00:00:00Z",
                    },
                    scaffold_files={
                        "workspace.toml": bad_ws_toml,
                        "AGENTS.md": "# AGENTS\n",
                    },
                    wizard_schema={"schema_version": "1.0", "fields": []},
                )
            )
            rc_p4, prev_bad, _ = self.run_cli(["template", "preview", "--file", str(bad_pkg)])
            p4_data = prev_bad.get("data") or {}
            assert_true(
                rc_p4 == 0
                and prev_bad.get("ok") is True
                and p4_data.get("recipe_valid") is False
                and p4_data.get("safe_to_import") is False,
                f"TL-04 template_preview for {tl04_slug} expected recipe_valid=False & safe_to_import=False: {prev_bad}",
            )
            bad_dest = self.tmp_root / f"tl04-dest-{tl04_slug}"
            imp_bad = self.bridge.dispatch(
                None,
                {
                    "command": "template_import",
                    "params": {
                        "template_path": str(bad_pkg),
                        "dest_dir": str(bad_dest),
                        "project_name": f"TL04 {tl04_slug}",
                        "overwrite": False,
                        "allow_unsigned": True,
                    },
                },
            )
            assert_true(
                imp_bad.get("ok") is False and not bad_dest.exists(),
                f"TL-04 template_import for {tl04_slug} MUST fail without creating files: resp={imp_bad} exists={bad_dest.exists()}",
            )
        self.mark_pass("TL-04", "template_preview (`recipe_valid=False, safe_to_import=False`) & template_import rejected broken TOML and unsupported `devcontainer` provider with zero files created")

        # TL-06, TL-07, TL-08, TL-09 + Persistent Signer Continuity:
        # clean_skeleton stripping + parameterization, wizard_answers persistence across upgrade,
        # deploy/* managed paths + opt-in pending_managed_paths, non-destructive conflict `.template-new`,
        # and identical signer_public_key_b64 across consecutive template_pack calls!
        src_p2 = self.tmp_root / "tl-phase2-author"
        rc_p2i, env_p2i, _ = self.run_cli(["init", "--dir", str(src_p2), "--name", "Author Phase Two", "--project-type", "web"])
        assert_true(rc_p2i == 0 and env_p2i.get("ok") is True, f"TL-06..09 author init failed: {env_p2i}")
        (src_p2 / "board" / "OLD.json").write_text(
            '{"card_id":"OLD","title":"Author Stale Card","column":"todo","note":null,"updated_by":"human","updated_at":"2026-01-01T00:00:00Z","checklist":[]}\n',
            encoding="utf-8",
        )
        (src_p2 / "AGENTS.md").write_text(
            "# AGENTS for Author Phase Two (db={{database}}, llm={{llm_mode}})\nRule v1\n",
            encoding="utf-8",
        )
        (src_p2 / "deploy").mkdir(parents=True, exist_ok=True)
        (src_p2 / "deploy" / "docker-compose.yml").write_text(
            "services:\n  app:\n    image: alpine:3.20\n    environment:\n      DB: {{database}}\n      LLM: {{llm_mode}}\n",
            encoding="utf-8",
        )
        (src_p2 / "wizard.schema.json").write_text(
            json.dumps(
                {
                    "type": "object",
                    "required": ["database", "llm_mode"],
                    "properties": {
                        "database": {
                            "type": "string",
                            "title": "数据库引擎",
                            "enum": ["postgres", "mariadb"],
                            "default": "postgres",
                        },
                        "llm_mode": {
                            "type": "string",
                            "title": "大模型模式",
                            "enum": ["local", "cloud"],
                            "default": "local",
                        },
                    },
                },
                indent=2,
                ensure_ascii=False,
            )
            + "\n",
            encoding="utf-8",
        )

        pkg_p2_v1 = self.tmp_root / "tl-phase2-v1.tplpkg"
        pack_v1 = self.bridge.dispatch(
            src_p2,
            {
                "command": "template_pack",
                "params": {
                    "output_path": str(pkg_p2_v1),
                    "template_id": "tpl-phase2-living",
                    "name": "Phase 2 Living Template",
                    "version": "1.0.0",
                    "description": "Phase 2 v1",
                    "clean_skeleton": True,
                    "extra_managed_paths": [],
                },
            },
        )
        assert_true(pack_v1.get("ok") is True and pkg_p2_v1.is_file(), f"TL-09 pack v1 failed: {pack_v1}")
        m1 = pack_v1.get("data") or {}
        signer_key_v1 = str(m1.get("signer_public_key_b64") or "")
        assert_true(bool(signer_key_v1), f"Persistent signer_public_key_b64 missing on pack v1: {m1}")
        assert_true(
            "deploy/docker-compose.yml" in (m1.get("managed_paths") or []),
            f"TL-07 deploy/docker-compose.yml missing from v1 managed_paths: {m1.get('managed_paths')}",
        )

        rc_prev1, prev1, _ = self.run_cli(["template", "preview", "--file", str(pkg_p2_v1)])
        prev1_d = prev1.get("data") or {}
        assert_true(
            rc_prev1 == 0
            and prev1.get("ok") is True
            and prev1_d.get("recipe_valid") is True
            and prev1_d.get("safe_to_import") is True
            and not any("board/OLD.json" in f for f in (prev1_d.get("files") or []))
            and {"database", "llm_mode"}.issubset({f.get("key") for f in (prev1_d.get("wizard_fields") or [])}),
            f"TL-06/TL-09 preview v1 mismatch: {prev1}",
        )

        dest_p2 = self.tmp_root / "tl-phase2-imported"
        imp_p2 = self.bridge.dispatch(
            None,
            {
                "command": "template_import",
                "params": {
                    "template_path": str(pkg_p2_v1),
                    "dest_dir": str(dest_p2),
                    "project_name": "Customer Phase Two",
                    "overwrite": False,
                    "allow_unsigned": False,
                    "wizard_answers": {"database": "mariadb", "llm_mode": "cloud"},
                },
            },
        )
        assert_true(imp_p2.get("ok") is True, f"TL-06 import v1 with wizard_answers failed: {imp_p2}")
        agents_p2_v1 = (dest_p2 / "AGENTS.md").read_text(encoding="utf-8")
        compose_p2_v1 = (dest_p2 / "deploy" / "docker-compose.yml").read_text(encoding="utf-8")
        lock_p2_v1 = json.loads((dest_p2 / ".template-lock.json").read_text(encoding="utf-8"))
        assert_true(
            "Customer Phase Two" in agents_p2_v1
            and "Author Phase Two" not in agents_p2_v1
            and "db=mariadb" in agents_p2_v1
            and "llm=cloud" in agents_p2_v1
            and "DB: mariadb" in compose_p2_v1
            and "LLM: cloud" in compose_p2_v1
            and (lock_p2_v1.get("wizard_answers") or {}).get("database") == "mariadb"
            and (lock_p2_v1.get("wizard_answers") or {}).get("llm_mode") == "cloud",
            f"TL-06/TL-09 wizard rendering or clean_skeleton parameterization failed:\nagents={agents_p2_v1!r}\ncompose={compose_p2_v1!r}\nlock={lock_p2_v1}",
        )

        # Prepare v2: modify AGENTS.md & deploy/docker-compose.yml, add new deploy/new-compose.yml
        (src_p2 / "AGENTS.md").write_text(
            "# AGENTS v2 for Author Phase Two (db={{database}}, llm={{llm_mode}})\nRule v2\n",
            encoding="utf-8",
        )
        (src_p2 / "deploy" / "docker-compose.yml").write_text(
            "services:\n  app:\n    image: alpine:3.21\n    environment:\n      DB: {{database}}\n      LLM: {{llm_mode}}\n",
            encoding="utf-8",
        )
        (src_p2 / "deploy" / "new-compose.yml").write_text(
            "services:\n  cache:\n    image: redis:7-alpine\n",
            encoding="utf-8",
        )
        pkg_p2_v2 = self.tmp_root / "tl-phase2-v2.tplpkg"
        pack_v2 = self.bridge.dispatch(
            src_p2,
            {
                "command": "template_pack",
                "params": {
                    "output_path": str(pkg_p2_v2),
                    "template_id": "tpl-phase2-living",
                    "name": "Phase 2 Living Template",
                    "version": "2.0.0",
                    "description": "Phase 2 v2",
                    "clean_skeleton": True,
                    "extra_managed_paths": [],
                },
            },
        )
        assert_true(pack_v2.get("ok") is True and pkg_p2_v2.is_file(), f"TL-09 pack v2 failed: {pack_v2}")
        m2 = pack_v2.get("data") or {}
        assert_true(
            m2.get("signer_public_key_b64") == signer_key_v1,
            f"Signer continuity broken across consecutive template_pack calls! v1={signer_key_v1!r} v2={m2.get('signer_public_key_b64')!r}",
        )

        # TL-08 & TL-07: User locally modifies AGENTS.md -> first upgrade preserves user edit, writes AGENTS.md.template-new,
        # holds deploy/new-compose.yml in pending_managed_paths, sets fully_applied=False & keeps lock at 1.0.0!
        user_agents_edit = "# User Custom Local AGENTS Edit TL08\n"
        (dest_p2 / "AGENTS.md").write_text(user_agents_edit, encoding="utf-8")
        upg_p2_1 = self.bridge.dispatch(
            dest_p2,
            {
                "command": "template_upgrade",
                "params": {
                    "template_path": str(pkg_p2_v2),
                    "accept_conflicts": [],
                    "accept_new_managed_paths": [],
                    "wizard_answers": {},
                },
            },
        )
        assert_true(upg_p2_1.get("ok") is True, f"TL-08 first upgrade failed: {upg_p2_1}")
        u1 = upg_p2_1.get("data") or {}
        lock_p2_mid = json.loads((dest_p2 / ".template-lock.json").read_text(encoding="utf-8"))
        compose_p2_v2 = (dest_p2 / "deploy" / "docker-compose.yml").read_text(encoding="utf-8")
        assert_true(
            u1.get("fully_applied") is False
            and (dest_p2 / "AGENTS.md").read_text(encoding="utf-8") == user_agents_edit
            and (dest_p2 / "AGENTS.md.template-new").is_file()
            and any(c.get("path") == "AGENTS.md" for c in (u1.get("conflicted_files") or []))
            and "deploy/new-compose.yml" in (u1.get("pending_managed_paths") or [])
            and not (dest_p2 / "deploy" / "new-compose.yml").exists()
            and lock_p2_mid.get("template_version") == "1.0.0"
            and "alpine:3.21" in compose_p2_v2
            and "DB: mariadb" in compose_p2_v2
            and "LLM: cloud" in compose_p2_v2,
            f"TL-06/07/08 first upgrade assertion failed: u1={u1} lock={lock_p2_mid} compose={compose_p2_v2!r}",
        )

        # Second upgrade accepting AGENTS.md conflict & deploy/new-compose.yml opt-in -> fully_applied=True & advances lock to 2.0.0!
        upg_p2_2 = self.bridge.dispatch(
            dest_p2,
            {
                "command": "template_upgrade",
                "params": {
                    "template_path": str(pkg_p2_v2),
                    "accept_conflicts": ["AGENTS.md"],
                    "accept_new_managed_paths": ["deploy/new-compose.yml"],
                    "wizard_answers": {},
                },
            },
        )
        assert_true(upg_p2_2.get("ok") is True, f"TL-08 second upgrade failed: {upg_p2_2}")
        u2 = upg_p2_2.get("data") or {}
        lock_p2_done = json.loads((dest_p2 / ".template-lock.json").read_text(encoding="utf-8"))
        agents_p2_v2 = (dest_p2 / "AGENTS.md").read_text(encoding="utf-8")
        assert_true(
            u2.get("fully_applied") is True
            and not (u2.get("conflicted_files") or [])
            and not (u2.get("pending_managed_paths") or [])
            and not (dest_p2 / "AGENTS.md.template-new").exists()
            and (dest_p2 / "deploy" / "new-compose.yml").is_file()
            and "Rule v2" in agents_p2_v2
            and "db=mariadb" in agents_p2_v2
            and "llm=cloud" in agents_p2_v2
            and lock_p2_done.get("template_version") == "2.0.0",
            f"TL-06/07/08 second upgrade assertion failed: u2={u2} lock={lock_p2_done} agents={agents_p2_v2!r}",
        )
        self.mark_pass(
            "TL-06..09+SIGNER",
            "Verified clean_skeleton stripping & parameterization, persistent signer_public_key_b64 continuity, wizard_answers persistence across upgrade, deploy/* opt-in pending_managed_paths & .template-new conflict resolution",
        )

    # ------------------------------------------------------------------
    # Section 2 & 3: Dual-MCP Trust, Spec Freeze, Brief, Issues, Preview Proxy & Redaction
    # ------------------------------------------------------------------
    def test_02_and_03_dual_mcp_board_spec_issues_proxy_redaction(self) -> None:
        log("\n[Section 2 & 3/6] Dual-MCP Acceptance Trust, Spec Freeze, Brief, Issues, Preview Proxy & Redaction (P1–P7, P9, F1–F3, F6, F9)")

        proj_dir = self.tmp_root / "dual-mcp-proj"
        inst = self.bridge.dispatch(
            None,
            {
                "command": "template_instantiate_official",
                "params": {
                    "template_id": "official-web-vite-api",
                    "dest_dir": str(proj_dir),
                    "project_name": "Dual MCP Beginner App",
                    "overwrite": False,
                },
            },
        )
        assert_true(inst.get("ok") is True, f"Dual-MCP project setup failed: {inst}")
        project_id = str(inst["data"]["project"]["project_id"])

        # Add a simple cross-platform Python run target for F9/N-04 secret redaction & N-23 injection verification
        (proj_dir / "emit_secrets.py").write_text(
            "print('postgres://admin:SuperSecretDb99@db.local:5432/app "
            "DATABASE_URL=postgres://u:DbPass77@h/db "
            '{"password":"JsonSecretValue42"} '
            "sk_live_9876543210abcdef')\n"
            "print('password=\"QuotedDouble99\" WP_DB_PASS=\\'QuotedSingle88\\' API_TOKEN=\"Space Secret 77\"')\n",
            encoding="utf-8",
        )
        py_cmd = f'"{sys.executable}" emit_secrets.py' if os.name == "nt" else f"{shlex.quote(sys.executable)} emit_secrets.py"
        (proj_dir / "run.json").write_text(
            json.dumps(
                {
                    "schema_version": "1.0",
                    "targets": [
                        {
                            "id": "leak-test",
                            "label": "Redaction Smoke Target",
                            "command": py_cmd,
                            "inputs": [],
                        },
                        {
                            "id": "echo-param",
                            "label": "Parameterized Echo Target",
                            "command": "echo {{msg}}",
                            "inputs": [
                                {
                                    "name": "msg",
                                    "label": "Message",
                                    "type": "string",
                                    "required": True,
                                }
                            ],
                        },
                    ],
                },
                indent=2,
            ),
            encoding="utf-8",
        )

        # Spawn TWO independent live wpmmcc-dev-mcp stdio processes (Agent A & Agent B)
        agent_a = McpStdioClient(self.mcp_bin, self.home_dir, self.profile, proj_dir, "agent-A")
        agent_b = McpStdioClient(self.mcp_bin, self.home_dir, self.profile, proj_dir, "agent-B")
        self.mcp_clients.extend([agent_a, agent_b])
        agent_a.start()
        agent_b.start()

        # P1: Agent submits checklist with passed=true -> stored card MUST force passed=False
        sub_p1 = agent_a.call_tool(
            "submit_for_testing",
            {
                "card_id": "TASK-P1",
                "summary_plain": "Ready for human testing",
                "checklist": [
                    {"step": 1, "action": "Open page", "expected": "Works", "passed": True},
                    {"step": 2, "action": "Verify footer", "expected": "Footer renders", "passed": True},
                ],
            },
        )
        assert_true(sub_p1.get("ok") is True, f"P1 submit_for_testing failed: {sub_p1}")
        p1_disk = json.loads((proj_dir / "board" / "TASK-P1.json").read_text(encoding="utf-8"))
        assert_true(
            all(item["passed"] is False for item in sub_p1["data"]["checklist"])
            and all(item["passed"] is False for item in p1_disk["checklist"]),
            f"P1 Agent-supplied passed=true MUST be stripped to False! resp={sub_p1} disk={p1_disk}",
        )
        self.mark_pass("P1", "submit_for_testing ignored Agent-supplied passed=true and persisted passed=False")

        # P2: Duplicate checklist step number MUST be rejected
        sub_p2 = agent_a.call_tool(
            "submit_for_testing",
            {
                "card_id": "TASK-P2",
                "summary_plain": "Duplicate steps test",
                "checklist": [
                    {"step": 1, "action": "First", "expected": "A", "passed": False},
                    {"step": 1, "action": "Duplicate", "expected": "B", "passed": False},
                ],
            },
        )
        assert_true(
            sub_p2.get("ok") is False and (sub_p2.get("error") or {}).get("code") == "INVALID_PARAMS",
            f"P2 duplicate checklist step=1 MUST be rejected: {sub_p2}",
        )
        self.mark_pass("P2", "submit_for_testing rejected duplicate step=1 with INVALID_PARAMS")

        # P3: Human checks Step 1 via UI Bridge -> Agent re-submitting preserves Step 1 passed=True & empty checklist preserves steps
        chk_step1 = self.bridge.dispatch(
            proj_dir,
            {
                "command": "board_checklist_toggle",
                "params": {"card_id": "TASK-P1", "step": 1, "passed": True},
            },
        )
        assert_true(
            chk_step1.get("ok") is True
            and chk_step1["data"]["checklist"][0]["passed"] is True
            and chk_step1["data"]["checklist"][1]["passed"] is False
            and chk_step1["data"]["updated_by"] == "human-ui",
            f"P3 human UI toggle step 1 failed: {chk_step1}",
        )

        resub_same = agent_a.call_tool(
            "submit_for_testing",
            {
                "card_id": "TASK-P1",
                "summary_plain": "Agent resubmitted after minor tweak",
                "expected_revision": int(chk_step1["data"]["revision"]),
                "checklist": [
                    {"step": 1, "action": "Open page", "expected": "Works", "passed": False},
                    {"step": 2, "action": "Verify footer", "expected": "Footer renders", "passed": False},
                ],
            },
        )
        assert_true(
            resub_same.get("ok") is True
            and resub_same["data"]["checklist"][0]["passed"] is True
            and resub_same["data"]["checklist"][1]["passed"] is False,
            f"P3 resubmitting same checklist MUST preserve Step 1 passed=True and Step 2 False: {resub_same}",
        )

        resub_empty = agent_a.call_tool(
            "submit_for_testing",
            {
                "card_id": "TASK-P1",
                "summary_plain": "Agent resubmitted with empty checklist",
                "expected_revision": int(resub_same["data"]["revision"]),
                "checklist": [],
            },
        )
        assert_true(
            resub_empty.get("ok") is True
            and len(resub_empty["data"]["checklist"]) == 2
            and resub_empty["data"]["checklist"][0]["passed"] is True
            and resub_empty["data"]["checklist"][1]["passed"] is False,
            f"P3 empty checklist resubmit MUST preserve existing steps & passed state: {resub_empty}",
        )
        self.mark_pass("P3", "Resubmitting identical or empty checklist preserved human Step 1 passed=True & Step 2 False")

        # P4: Non-interactive CLI board checklist WITHOUT --ui-nonce/--ui-ticket MUST be blocked; UI Bridge succeeds with updated_by="human-ui"
        rc_p4_blk, env_p4_blk, _ = self.run_cli(
            ["board", "checklist", "--card-id", "TASK-P1", "--step", "2", "--passed", "true"],
            project_dir=proj_dir,
        )
        assert_true(
            rc_p4_blk != 0
            and env_p4_blk.get("ok") is False
            and (env_p4_blk.get("error") or {}).get("code") == "AUTH_HUMAN_APPROVAL_REQUIRED",
            f"P4 non-interactive CLI board checklist MUST be blocked with AUTH_HUMAN_APPROVAL_REQUIRED: rc={rc_p4_blk} env={env_p4_blk}",
        )
        chk_step2 = self.bridge.dispatch(
            proj_dir,
            {
                "command": "board_checklist_toggle",
                "params": {"card_id": "TASK-P1", "step": 2, "passed": True},
            },
        )
        assert_true(
            chk_step2.get("ok") is True
            and chk_step2["data"]["checklist"][1]["passed"] is True
            and chk_step2["data"]["updated_by"] == "human-ui",
            f"P4 HumanUi board_checklist_toggle step 2 failed: {chk_step2}",
        )
        self.mark_pass("P4", "Non-interactive CLI board checklist blocked (AUTH_HUMAN_APPROVAL_REQUIRED); HumanUi succeeded with updated_by=human-ui")

        # N-02 (Done immutability): Complete TASK-P1 via board_complete -> Agent A update_board_card & submit_for_testing MUST be rejected!
        comp_p1 = self.bridge.dispatch(
            proj_dir,
            {"command": "board_complete", "params": {"card_id": "TASK-P1", "force": False}},
        )
        assert_true(
            comp_p1.get("ok") is True and comp_p1["data"]["column"] == "done",
            f"N-02 board_complete on verified TASK-P1 failed: {comp_p1}",
        )
        p1_done_rev = int(comp_p1["data"]["revision"])
        mut_done_p1 = agent_a.call_tool(
            "update_board_card",
            {
                "card_id": "TASK-P1",
                "title": "Rollback Done Card Attempt",
                "column": "doing",
                "expected_revision": p1_done_rev,
            },
        )
        assert_true(
            mut_done_p1.get("ok") is False
            and (mut_done_p1.get("error") or {}).get("code") == "AUTH_HUMAN_APPROVAL_REQUIRED",
            f"N-02 Agent A update_board_card on done TASK-P1 MUST fail with AUTH_HUMAN_APPROVAL_REQUIRED: {mut_done_p1}",
        )
        sub_done_p1 = agent_a.call_tool(
            "submit_for_testing",
            {
                "card_id": "TASK-P1",
                "summary_plain": "Resubmit Done Card Attempt",
                "checklist": [],
                "expected_revision": p1_done_rev,
            },
        )
        assert_true(
            sub_done_p1.get("ok") is False
            and (sub_done_p1.get("error") or {}).get("code") == "AUTH_HUMAN_APPROVAL_REQUIRED",
            f"N-02 Agent A submit_for_testing on done TASK-P1 MUST fail with AUTH_HUMAN_APPROVAL_REQUIRED: {sub_done_p1}",
        )

        # P5 & N-20: board_complete without force fails while Step 2 unchecked; stale expected_revision rejected; exact revision + force=true succeeds!
        sub_p5 = agent_a.call_tool(
            "submit_for_testing",
            {
                "card_id": "TASK-P5",
                "summary_plain": "Partial acceptance force test",
                "checklist": [
                    {"step": 1, "action": "Check A", "expected": "A ok", "passed": False},
                    {"step": 2, "action": "Check B", "expected": "B ok", "passed": False},
                ],
            },
        )
        assert_true(sub_p5.get("ok") is True, f"P5 submit failed: {sub_p5}")
        p5_chk1 = self.bridge.dispatch(
            proj_dir,
            {"command": "board_checklist_toggle", "params": {"card_id": "TASK-P5", "step": 1, "passed": True}},
        )
        assert_true(p5_chk1.get("ok") is True, f"P5 checklist toggle failed: {p5_chk1}")
        p5_rev = int(p5_chk1["data"]["revision"])
        assert_true(p5_rev >= 2, f"N-20 expected TASK-P5 revision >= 2 after toggle, got: {p5_rev}")
        comp_noforce = self.bridge.dispatch(
            proj_dir,
            {"command": "board_complete", "params": {"card_id": "TASK-P5", "force": False}},
        )
        assert_true(
            comp_noforce.get("ok") is False,
            f"P5 board_complete(force=False) MUST fail while Step 2 unchecked: {comp_noforce}",
        )
        comp_stale = self.bridge.dispatch(
            proj_dir,
            {
                "command": "board_complete",
                "params": {"card_id": "TASK-P5", "force": True, "expected_revision": 1},
            },
        )
        assert_true(
            comp_stale.get("ok") is False
            and (comp_stale.get("error") or {}).get("code") == "VERSION_CONFLICT",
            f"N-20 board_complete with stale expected_revision=1 (current={p5_rev}) MUST fail with VERSION_CONFLICT: {comp_stale}",
        )
        comp_force = self.bridge.dispatch(
            proj_dir,
            {
                "command": "board_complete",
                "params": {"card_id": "TASK-P5", "force": True, "expected_revision": p5_rev},
            },
        )
        assert_true(
            comp_force.get("ok") is True
            and comp_force["data"]["column"] == "done"
            and any(w.get("code") == "BOARD_COMPLETE_FORCED" for w in comp_force.get("advisory_warnings", [])),
            f"P5 board_complete(force=True, expected_revision={p5_rev}) expected done + BOARD_COMPLETE_FORCED warning: {comp_force}",
        )
        self.mark_pass("P5", "board_complete blocked unchecked step without force, succeeded with force=true + BOARD_COMPLETE_FORCED warning")
        self.mark_pass("N-20", f"board_complete rejected stale expected_revision=1 (VERSION_CONFLICT) and succeeded with exact revision={p5_rev}")

        # P6: Human freezes spec -> Agent manage_spec(propose) blocked -> Human spec_propose updates both baseline.json & wpmmcc.json
        prop_pre = agent_a.call_tool(
            "manage_spec",
            {
                "action": "propose",
                "title": "V1 Baseline",
                "summary_plain": "Initial beginner spec",
                "acceptance_criteria": ["Homepage opens cleanly"],
            },
        )
        assert_true(prop_pre.get("ok") is True, f"P6 initial spec propose failed: {prop_pre}")

        frz = self.bridge.dispatch(proj_dir, {"command": "spec_freeze"})
        assert_true(frz.get("ok") is True, f"P6 spec_freeze failed: {frz}")
        assert_true(
            json.loads((proj_dir / "wpmmcc.json").read_text(encoding="utf-8"))["spec_frozen"] is True
            and json.loads((proj_dir / "specs" / "baseline.json").read_text(encoding="utf-8"))["frozen"] is True,
            "P6 expected both wpmmcc.json and specs/baseline.json frozen=True after spec_freeze",
        )

        prop_blk = agent_a.call_tool(
            "manage_spec",
            {
                "action": "propose",
                "title": "Agent Hijack Baseline",
                "summary_plain": "Must be blocked while frozen",
                "acceptance_criteria": ["Blocked"],
            },
        )
        assert_true(
            prop_blk.get("ok") is False
            and (prop_blk.get("error") or {}).get("code") == "AUTH_HUMAN_APPROVAL_REQUIRED",
            f"P6 Agent manage_spec(propose) after freeze MUST fail with AUTH_HUMAN_APPROVAL_REQUIRED: {prop_blk}",
        )

        human_prop = self.bridge.dispatch(
            proj_dir,
            {
                "command": "spec_propose",
                "params": {
                    "title": "V2 Human Revised Baseline",
                    "summary_plain": "Human revised spec",
                    "acceptance_criteria": ["Updated criterion"],
                },
            },
        )
        assert_true(
            human_prop.get("ok") is True
            and json.loads((proj_dir / "specs" / "baseline.json").read_text(encoding="utf-8"))["frozen"] is False
            and json.loads((proj_dir / "wpmmcc.json").read_text(encoding="utf-8"))["spec_frozen"] is False,
            f"P6 HumanUi spec_propose must unfreeze both specs/baseline.json & wpmmcc.json consistently: {human_prop}",
        )
        self.mark_pass("P6", "Spec freeze blocked Agent propose (AUTH_HUMAN_APPROVAL_REQUIRED) & HumanUi re-propose synced frozen=false across baseline.json & wpmmcc.json")

        # P7: get_project_brief(include_standards=true) returns constitution_markdown & charter_markdown matching disk
        brief = agent_a.call_tool("get_project_brief", {"include_standards": True, "include_open_issues": True})
        assert_true(brief.get("ok") is True, f"P7 get_project_brief failed: {brief}")
        bdata = brief["data"]
        disk_const = (proj_dir / "standards" / "constitution.md").read_text(encoding="utf-8")
        disk_charter = (proj_dir / "specs" / "charter.md").read_text(encoding="utf-8")
        assert_true(
            bool(bdata.get("constitution_markdown"))
            and bdata["constitution_markdown"] == disk_const[:16384]
            and bool(bdata.get("charter_markdown"))
            and bdata["charter_markdown"] == disk_charter[:16384],
            f"P7 brief constitution_markdown/charter_markdown mismatch! keys={list(bdata.keys())}",
        )
        self.mark_pass("P7", "get_project_brief(include_standards=true) returned full constitution_markdown & charter_markdown matching disk")

        # N-03: get_project_brief symlink escape defense (POSIX) & inline secret redaction
        const_file_n03 = proj_dir / "standards" / "constitution.md"
        try:
            if os.name != "nt":
                outside_secret_env = self.tmp_root / "outside_secret.env"
                outside_secret_env.write_text("OUTSIDE_N03_KEY=OutsideSymlinkSecret99\n", encoding="utf-8")
                const_file_n03.unlink()
                const_file_n03.symlink_to(outside_secret_env)
                brief_sym = agent_a.call_tool("get_project_brief", {"include_standards": True, "include_open_issues": True})
                assert_true(
                    brief_sym.get("ok") is True
                    and (brief_sym.get("data") or {}).get("constitution_markdown") is None
                    and "OutsideSymlinkSecret99" not in json.dumps(brief_sym, ensure_ascii=False),
                    f"N-03 symlinked standards/constitution.md MUST return None and never leak outside secret: {brief_sym}",
                )
                const_file_n03.unlink()

            const_file_n03.write_text(
                disk_const + '\n# Secret redaction check\npassword="InlineBriefSecret99"\n',
                encoding="utf-8",
            )
            brief_red = agent_a.call_tool("get_project_brief", {"include_standards": True, "include_open_issues": True})
            red_const_md = str((brief_red.get("data") or {}).get("constitution_markdown") or "")
            assert_true(
                brief_red.get("ok") is True
                and "***REDACTED***" in red_const_md
                and "InlineBriefSecret99" not in red_const_md,
                f"N-03 brief.get MUST redact inline password in constitution_markdown: {brief_red}",
            )
        finally:
            if const_file_n03.is_symlink() or const_file_n03.exists():
                const_file_n03.unlink()
            const_file_n03.write_text(disk_const, encoding="utf-8")
        self.mark_pass("N-03", "get_project_brief blocked symlink escape (constitution_markdown=None) & redacted inline secret to ***REDACTED***")

        # P9, N-02 & N-21: board_upsert mandatory revision, session lease, Done error accuracy & immutability
        up1 = agent_a.call_tool(
            "update_board_card",
            {"card_id": "TASK-P9", "title": "Optimistic Lock Card", "column": "todo", "note": "v1"},
        )
        assert_true(up1.get("ok") is True and up1["data"].get("revision") == 1, f"P9 create expected revision=1: {up1}")
        up2 = agent_a.call_tool(
            "update_board_card",
            {
                "card_id": "TASK-P9",
                "title": "Optimistic Lock Card",
                "column": "doing",
                "note": "v2",
                "expected_revision": 1,
            },
        )
        assert_true(up2.get("ok") is True and up2["data"].get("revision") == 2, f"P9 update expected revision=2: {up2}")
        up_stale = agent_b.call_tool(
            "update_board_card",
            {
                "card_id": "TASK-P9",
                "title": "Stale Overwrite Attempt",
                "column": "doing",
                "note": "stale",
                "expected_revision": 1,
            },
        )
        assert_true(
            up_stale.get("ok") is False and (up_stale.get("error") or {}).get("code") == "VERSION_CONFLICT",
            f"P9 stale expected_revision=1 MUST be rejected with VERSION_CONFLICT: {up_stale}",
        )
        self.mark_pass("P9", "board_upsert incremented revision (1 -> 2) and rejected stale expected_revision=1")

        # N-02: Missing expected_revision on existing TASK-P9 MUST fail for BOTH Agent B and Agent A;
        # matching revision from wrong session Agent B within active lease MUST fail with LEASE_CONFLICT!
        for label_n02, client_n02 in (("Agent B", agent_b), ("Agent A", agent_a)):
            up_norev = client_n02.call_tool(
                "update_board_card",
                {
                    "card_id": "TASK-P9",
                    "title": f"{label_n02} Missing Revision Attempt",
                    "column": "doing",
                    "note": "no-rev",
                },
            )
            assert_true(
                up_norev.get("ok") is False
                and (up_norev.get("error") or {}).get("code") == "VERSION_CONFLICT",
                f"N-02 {label_n02} update_board_card without expected_revision MUST fail with VERSION_CONFLICT: {up_norev}",
            )
        up_cross_sess = agent_b.call_tool(
            "update_board_card",
            {
                "card_id": "TASK-P9",
                "title": "Agent B Lease Hijack Attempt",
                "column": "doing",
                "note": "hijack",
                "expected_revision": 2,
            },
        )
        assert_true(
            up_cross_sess.get("ok") is False
            and (up_cross_sess.get("error") or {}).get("code") == "LEASE_CONFLICT",
            f"N-02 Agent B update_board_card with matching expected_revision=2 MUST fail with LEASE_CONFLICT: {up_cross_sess}",
        )

        # N-21: update_board_card(column="done") returns accurate human-acceptance message (not generic MCP exposure error)
        up_done_n21 = agent_a.call_tool(
            "update_board_card",
            {"card_id": "TASK-N21", "title": "Direct Done Attempt", "column": "done"},
        )
        n21_err = up_done_n21.get("error") or {}
        n21_msg = str(n21_err.get("message", ""))
        assert_true(
            up_done_n21.get("ok") is False
            and n21_err.get("code") == "AUTH_HUMAN_APPROVAL_REQUIRED"
            and "只有人类验收确认后" in n21_msg
            and "禁止通过 MCP 协议暴露或调用" not in n21_msg,
            f"N-21 update_board_card(column=done) error mismatch: {up_done_n21}",
        )
        self.mark_pass("N-02+N-21", "board_upsert enforced mandatory expected_revision, active owner lease, Done immutability & accurate N-21 human-acceptance error")

        # F1, F3 & N-01: Dual-MCP distinct implicit session_id -> Agent A claims -> Agent B claim/resolve (with & without spoofing sess_a) BLOCKED -> ReadyForRetest lock
        cr_f1 = agent_a.call_tool(
            "manage_issues",
            {"action": "create", "title": "Dual-session claim lock bug", "description": "Created by Agent A"},
        )
        assert_true(cr_f1.get("ok") is True, f"F1 create issue failed: {cr_f1}")
        iss_f1 = cr_f1["data"]["issue_id"]

        claim_a = agent_a.call_tool("manage_issues", {"action": "claim", "issue_id": iss_f1})
        assert_true(
            claim_a.get("ok") is True and bool(claim_a["data"].get("claimed_by")),
            f"F1/F3 Agent A claim without explicit agent_id failed: {claim_a}",
        )
        sess_a = str(claim_a["data"]["claimed_by"])

        claim_b = agent_b.call_tool("manage_issues", {"action": "claim", "issue_id": iss_f1})
        assert_true(
            claim_b.get("ok") is False and (claim_b.get("error") or {}).get("code") == "LEASE_CONFLICT",
            f"F1/F3 Agent B claim MUST be blocked with LEASE_CONFLICT: {claim_b}",
        )
        claim_b_spoof = agent_b.call_tool(
            "manage_issues",
            {"action": "claim", "issue_id": iss_f1, "agent_id": sess_a},
        )
        assert_true(
            claim_b_spoof.get("ok") is False
            and (claim_b_spoof.get("error") or {}).get("code") == "LEASE_CONFLICT",
            f"N-01 Agent B spoofed claim (agent_id={sess_a}) MUST fail with LEASE_CONFLICT: {claim_b_spoof}",
        )

        resolve_b = agent_b.call_tool(
            "manage_issues",
            {"action": "resolve", "issue_id": iss_f1, "fix_summary_plain": "Agent B hijack resolve"},
        )
        assert_true(
            resolve_b.get("ok") is False
            and (resolve_b.get("error") or {}).get("code") == "LEASE_CONFLICT",
            f"F1/F3 Agent B resolve MUST be blocked with LEASE_CONFLICT: {resolve_b}",
        )
        resolve_b_spoof = agent_b.call_tool(
            "manage_issues",
            {
                "action": "resolve",
                "issue_id": iss_f1,
                "fix_summary_plain": "Agent B spoofed resolve",
                "agent_id": sess_a,
            },
        )
        assert_true(
            resolve_b_spoof.get("ok") is False
            and (resolve_b_spoof.get("error") or {}).get("code") == "LEASE_CONFLICT",
            f"N-01 Agent B spoofed resolve (agent_id={sess_a}) MUST fail with LEASE_CONFLICT: {resolve_b_spoof}",
        )

        resolve_a = agent_a.call_tool(
            "manage_issues",
            {"action": "resolve", "issue_id": iss_f1, "fix_summary_plain": "Fixed by owning session A"},
        )
        assert_true(
            resolve_a.get("ok") is True and resolve_a["data"]["status"] == "ready_for_retest",
            f"F1/F3 Agent A resolve failed: {resolve_a}",
        )

        # N-01: ReadyForRetest MUST stay locked against Agent B claim & resolve (both with and without agent_id=sess_a)!
        for spoof_val in (None, sess_a):
            c_args: dict[str, Any] = {"action": "claim", "issue_id": iss_f1}
            r_args: dict[str, Any] = {
                "action": "resolve",
                "issue_id": iss_f1,
                "fix_summary_plain": "Hijack ready_for_retest",
            }
            if spoof_val is not None:
                c_args["agent_id"] = spoof_val
                r_args["agent_id"] = spoof_val
            c_retest = agent_b.call_tool("manage_issues", c_args)
            assert_true(
                c_retest.get("ok") is False
                and (c_retest.get("error") or {}).get("code") == "LEASE_CONFLICT",
                f"N-01 Agent B claim on ready_for_retest (agent_id={spoof_val!r}) MUST fail with LEASE_CONFLICT: {c_retest}",
            )
            r_retest = agent_b.call_tool("manage_issues", r_args)
            assert_true(
                r_retest.get("ok") is False
                and (r_retest.get("error") or {}).get("code") == "LEASE_CONFLICT",
                f"N-01 Agent B resolve on ready_for_retest (agent_id={spoof_val!r}) MUST fail with LEASE_CONFLICT: {r_retest}",
            )

        aud_env = self.bridge.dispatch(proj_dir, {"command": "audit_log_list", "params": {"limit": 100}})
        assert_true(aud_env.get("ok") is True, f"F3 audit_log_list failed: {aud_env}")
        mcp_callers = {
            str(entry.get("caller_id", ""))
            for entry in (aud_env.get("data") or {}).get("logs", [])
            if entry.get("caller_kind") == "agent_mcp"
        }
        assert_true(
            len(mcp_callers) >= 2 and f"{sess_a}@{project_id}" in mcp_callers,
            f"F3 audit log MUST record distinct caller_ids including `{sess_a}@{project_id}`, got: {mcp_callers}",
        )
        self.mark_pass("F1+F3", f"Dual-MCP implicit session_ids blocked cross-session claim/resolve (LEASE_CONFLICT) & audited distinct callers ({len(mcp_callers)})")
        self.mark_pass("N-01", "Blocked agent_id spoofing on claim/resolve & enforced ReadyForRetest lock against cross-session claim/resolve")

        # F2: issue_verify(approved=true) on brand-new Open issue BLOCKED; approving ReadyForRetest -> Closed; resolve on Closed BLOCKED!
        cr_f2 = agent_a.call_tool(
            "manage_issues",
            {"action": "create", "title": "Unfixed open issue", "description": "Must not close directly"},
        )
        assert_true(cr_f2.get("ok") is True, f"F2 create open issue failed: {cr_f2}")
        iss_f2 = cr_f2["data"]["issue_id"]

        ver_open = self.bridge.dispatch(
            proj_dir,
            {"command": "issue_verify", "params": {"issue_id": iss_f2, "approved": True}},
        )
        assert_true(
            ver_open.get("ok") is False and (ver_open.get("error") or {}).get("code") == "INVALID_PARAMS",
            f"F2 issue_verify(approved=True) on Open issue MUST fail: {ver_open}",
        )

        ver_close = self.bridge.dispatch(
            proj_dir,
            {"command": "issue_verify", "params": {"issue_id": iss_f1, "approved": True}},
        )
        assert_true(
            ver_close.get("ok") is True and ver_close["data"]["status"] == "closed",
            f"F2 approving ReadyForRetest issue failed: {ver_close}",
        )

        res_closed = agent_a.call_tool(
            "manage_issues",
            {"action": "resolve", "issue_id": iss_f1, "fix_summary_plain": "Reopen attempt on closed issue"},
        )
        assert_true(
            res_closed.get("ok") is False and (res_closed.get("error") or {}).get("code") == "INVALID_PARAMS",
            f"F2 Agent resolve on Closed issue MUST fail: {res_closed}",
        )
        self.mark_pass("F2", "Issue state machine blocked approving Open issue & blocked Agent resolving Closed issue")

        # Section 3 MCP env exec bypass hardening (incl. N-24 uv global flags & tool run bypass):
        for bad_cmd in (
            "uv run --with pytest sh -c id",
            "npx cowsay hi",
            "uv --offline run bash -c id",
            "uv -q tool run cowsay hi",
            "uv run --cache-dir /tmp sh -c id",
        ):
            ex_res = agent_a.call_tool(
                "env_control",
                {"target_service": "web", "action": "exec", "command": bad_cmd},
            )
            assert_true(
                ex_res.get("ok") is False
                and (ex_res.get("error") or {}).get("code") == "AUTH_HUMAN_APPROVAL_REQUIRED",
                f"MCP env_control(exec) bypass `{bad_cmd}` MUST fail with AUTH_HUMAN_APPROVAL_REQUIRED, got: {ex_res}",
            )
        self.mark_pass("MCP-EXEC", "MCP env_control(exec) blocked `uv run --with pytest sh -c id`, `npx cowsay hi` & N-24 uv global/tool bypasses (AUTH_HUMAN_APPROVAL_REQUIRED)")
        self.mark_pass("N-24", "MCP env_control(exec) blocked `uv --offline run bash -c id`, `uv -q tool run cowsay hi`, and `uv run --cache-dir /tmp sh -c id`")

        # F6 & N-17: Live preview proxy forwards POST JSON/Cookie/Authorization, preserves 302+Set-Cookie with relative Location, and rewrites Origin
        captured_echo: dict[str, Any] = {}

        class EchoHandler(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, fmt: str, *a: Any) -> None:
                pass

            def do_GET(self) -> None:
                if self.path == "/login":
                    self.send_response(302)
                    self.send_header("Location", f"http://127.0.0.1:{echo_port}/dashboard")
                    self.send_header("Set-Cookie", "session=n17_cookie; HttpOnly")
                    self.send_header("Content-Length", "0")
                    self.send_header("Connection", "close")
                    self.end_headers()
                    return
                if self.path == "/check-origin":
                    out = json.dumps({"origin": self.headers.get("Origin", "")}).encode("utf-8")
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(out)))
                    self.send_header("Connection", "close")
                    self.end_headers()
                    self.wfile.write(out)
                    return
                self.send_response(404)
                self.send_header("Content-Length", "0")
                self.send_header("Connection", "close")
                self.end_headers()

            def do_POST(self) -> None:
                length = int(self.headers.get("Content-Length", "0") or "0")
                raw = self.rfile.read(length) if length > 0 else b""
                parsed_body = json.loads(raw.decode("utf-8")) if raw else None
                resp_obj = {
                    "path": self.path,
                    "cookie": self.headers.get("Cookie", ""),
                    "authorization": self.headers.get("Authorization", ""),
                    "content_type": self.headers.get("Content-Type", ""),
                    "body": parsed_body,
                }
                captured_echo.update(resp_obj)
                out = json.dumps(resp_obj).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(out)))
                self.send_header("Connection", "close")
                self.end_headers()
                self.wfile.write(out)

        echo_port = reserve_port()
        echo_srv = FastLoopbackHTTPServer(("127.0.0.1", echo_port), EchoHandler)
        self.servers.append(echo_srv)
        threading.Thread(target=echo_srv.serve_forever, daemon=True).start()

        px_info = self.bridge.preview_start("echo-f6", f"http://127.0.0.1:{echo_port}")
        proxy_url = str(px_info["proxy_url"]).rstrip("/")
        try:
            st_px, px_resp = http_json(
                f"{proxy_url}/echo",
                method="POST",
                json_body={"hello": "world"},
                headers={
                    "Content-Type": "application/json",
                    "Cookie": "sid=abc",
                    "Authorization": "Bearer tok123",
                },
            )
            assert_true(
                st_px == 200
                and px_resp.get("body") == {"hello": "world"}
                and px_resp.get("cookie") == "sid=abc"
                and px_resp.get("authorization") == "Bearer tok123"
                and "application/json" in str(px_resp.get("content_type", "")),
                f"F6 preview proxy dropped POST body or Cookie/Authorization headers: st={st_px} resp={px_resp}",
            )
            assert_true(
                captured_echo.get("body") == {"hello": "world"}
                and captured_echo.get("cookie") == "sid=abc"
                and captured_echo.get("authorization") == "Bearer tok123",
                f"F6 upstream echo mismatch: {captured_echo}",
            )

            # N-17: 302 Found passthrough with rewritten Location & preserved Set-Cookie, plus Origin rewrite
            class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
                def redirect_request(self, req: Any, fp: Any, code: int, msg: str, headers: Any, newurl: str) -> None:
                    return None

            no_redir_opener = urllib.request.build_opener(
                urllib.request.ProxyHandler({}),
                _NoRedirectHandler(),
            )
            try:
                with no_redir_opener.open(
                    urllib.request.Request(f"{proxy_url}/login", method="GET"),
                    timeout=15.0,
                ) as resp_login:
                    login_status = resp_login.status
                    login_headers = resp_login.headers
            except urllib.error.HTTPError as err_login:
                login_status = err_login.code
                login_headers = err_login.headers
            login_loc = login_headers.get("Location")
            login_cookies = login_headers.get_all("Set-Cookie") or []
            assert_true(
                login_status == 302
                and login_loc == "/dashboard"
                and any("session=n17_cookie" in c for c in login_cookies),
                f"N-17 preview proxy 302/Location/Set-Cookie mismatch: status={login_status} loc={login_loc!r} cookies={login_cookies!r}",
            )

            st_orig, orig_resp = http_json(
                f"{proxy_url}/check-origin",
                method="GET",
                headers={"Origin": proxy_url},
            )
            assert_true(
                st_orig == 200 and orig_resp.get("origin") == f"http://127.0.0.1:{echo_port}",
                f"N-17 preview proxy Origin rewrite failed: st={st_orig} resp={orig_resp} expected=http://127.0.0.1:{echo_port}",
            )
        finally:
            self.bridge.preview_stop("echo-f6")
        self.mark_pass("F6", "Preview proxy forwarded POST JSON body, Cookie & Authorization headers intact to upstream")
        self.mark_pass("N-17", "Preview proxy preserved 302 + Set-Cookie, rewrote Location to /dashboard & rewrote Origin to upstream")

        # F9 & N-04: Log & audit redaction scrubs postgres://, DATABASE_URL=, JSON password, sk_live_, AND single/double-quoted values
        tr = self.bridge.dispatch(
            proj_dir,
            {"command": "test_run", "params": {"target_id": "leak-test", "inputs": {}}},
        )
        assert_true(tr.get("ok") is True, f"F9 test_run failed: {tr}")
        tr_out = str((tr.get("data") or {}).get("stdout_excerpt", ""))
        for forbidden in (
            "SuperSecretDb99",
            "DbPass77",
            "JsonSecretValue42",
            "sk_live_9876543210abcdef",
            "QuotedDouble99",
            "QuotedSingle88",
            "Space Secret 77",
        ):
            assert_true(
                forbidden not in tr_out,
                f"F9/N-04 unredacted secret `{forbidden}` leaked in test_run stdout_excerpt: {tr_out!r}",
            )
        assert_true("***REDACTED***" in tr_out, f"F9 expected ***REDACTED*** markers in stdout_excerpt: {tr_out!r}")
        self.mark_pass("F9", "Log redaction scrubbed postgres:// credentials, DATABASE_URL=, JSON password & Stripe sk_live_ key")
        self.mark_pass("N-04", "Log redaction scrubbed double-quoted, single-quoted & space-containing quoted secrets")

        # N-23: test_run rejects single `&` shell injection in parameterized target input
        tr_n23 = self.bridge.dispatch(
            proj_dir,
            {
                "command": "test_run",
                "params": {"target_id": "echo-param", "inputs": {"msg": "ok & touch pwned_n23"}},
            },
        )
        assert_true(
            tr_n23.get("ok") is False and not (proj_dir / "pwned_n23").exists(),
            f"N-23 test_run single `&` injection MUST be blocked without executing: {tr_n23}",
        )
        self.mark_pass("N-23", "test_run rejected single `&` shell injection (`ok & touch pwned_n23`) and did not create pwned_n23")

        # SA-06: MCP `manage_spec` / `update_board_card` unknown action returns canonical CommandEnvelope (`ok=False, error.code="INVALID_PARAMS"`)
        for tool_name, bad_args in (
            ("manage_spec", {"action": "unknown_sa06_action"}),
            ("update_board_card", {"action": "unknown_sa06_action"}),
        ):
            bad_env = agent_a.call_tool(tool_name, bad_args)
            assert_true(
                bad_env.get("ok") is False
                and bad_env.get("protocol_version") == "2.0"
                and isinstance(bad_env.get("error"), dict)
                and bad_env["error"].get("code") == "INVALID_PARAMS"
                and isinstance(bad_env.get("meta"), dict),
                f"SA-06 {tool_name} unknown action did not return canonical CommandEnvelope: {bad_env}",
            )
        self.mark_pass("SA-06", "MCP manage_spec & update_board_card unknown actions returned canonical CommandEnvelope (ok=False, error.code=INVALID_PARAMS)")

        # R4-11: Human card edit MUST NOT extend Agent `lease_expires_at`, and `board_release_lease` clears `owner_session_id`
        # so another Agent session (`agent_b`) can claim/edit immediately!
        r411_create = agent_a.call_tool(
            "update_board_card",
            {"action": "upsert", "card_id": "TASK-R411", "title": "Lease Check", "column": "doing"},
        )
        assert_true(r411_create.get("ok") is True, f"R4-11 agent_a card create failed: {r411_create}")
        r411_d1 = r411_create["data"]
        r411_owner_a = r411_d1.get("owner_session_id")
        r411_orig_lease = r411_d1.get("lease_expires_at")
        r411_rev1 = int(r411_d1["revision"])
        assert_true(
            bool(r411_owner_a) and bool(r411_orig_lease),
            f"R4-11 agent_a upsert must set owner_session_id & lease_expires_at: {r411_d1}",
        )

        time.sleep(0.05)
        r411_human = self.bridge.dispatch(
            proj_dir,
            {
                "command": "board_upsert",
                "params": {
                    "card_id": "TASK-R411",
                    "title": "Lease Check (human note)",
                    "column": "testing",
                    "note": "Human inspected without extending lease",
                    "expected_revision": r411_rev1,
                },
            },
        )
        assert_true(r411_human.get("ok") is True, f"R4-11 human edit failed: {r411_human}")
        r411_d2 = r411_human["data"]
        assert_true(
            r411_d2.get("lease_expires_at") == r411_orig_lease
            and r411_d2.get("owner_session_id") == r411_owner_a,
            f"R4-11 human edit extended or mutated Agent lease: before={r411_orig_lease!r} after={r411_d2.get('lease_expires_at')!r}",
        )

        r411_blk = agent_b.call_tool(
            "update_board_card",
            {
                "action": "upsert",
                "card_id": "TASK-R411",
                "title": "Agent B Blocked",
                "column": "doing",
                "expected_revision": int(r411_d2["revision"]),
            },
        )
        assert_true(
            r411_blk.get("ok") is False and (r411_blk.get("error") or {}).get("code") == "LEASE_CONFLICT",
            f"R4-11 agent_b should be blocked while lease active: {r411_blk}",
        )

        r411_rel = self.bridge.dispatch(
            proj_dir,
            {"command": "board_release_lease", "params": {"card_id": "TASK-R411"}},
        )
        assert_true(r411_rel.get("ok") is True, f"R4-11 board_release_lease failed: {r411_rel}")
        r411_d3 = r411_rel["data"]
        assert_true(
            r411_d3.get("owner_session_id") is None and r411_d3.get("lease_expires_at") is None,
            f"R4-11 board_release_lease did not clear owner_session_id / lease_expires_at: {r411_d3}",
        )

        r411_take = agent_b.call_tool(
            "update_board_card",
            {
                "action": "upsert",
                "card_id": "TASK-R411",
                "title": "Taken Over By Agent B",
                "column": "doing",
                "expected_revision": int(r411_d3["revision"]),
            },
        )
        assert_true(
            r411_take.get("ok") is True
            and bool(r411_take["data"].get("owner_session_id"))
            and r411_take["data"].get("owner_session_id") != r411_owner_a,
            f"R4-11 agent_b failed to claim/edit after board_release_lease: {r411_take}",
        )
        self.mark_pass("R4-11", "Human card edit preserved Agent lease_expires_at without extension & board_release_lease let Agent B claim immediately")

        # Shut down MCP clients cleanly
        agent_a.stop()
        agent_b.stop()

        # R4-07: Pre-existing older dirty file in Git repo MUST NOT be attached to new card's changed_files
        # (counted in unattributed_dirty_count), while newly edited file IS attached!
        r407_dir = self.tmp_root / "r407-git-attr"
        rc_r407, env_r407, _ = self.run_cli(["init", "--dir", str(r407_dir), "--name", "R407 Git Attr", "--project-type", "script"])
        assert_true(rc_r407 == 0 and env_r407.get("ok") is True, f"R4-07 init failed: {env_r407}")
        for git_args in (
            ["init"],
            ["config", "user.email", "r407@beginner.test"],
            ["config", "user.name", "R407 Bot"],
            ["add", "."],
            ["commit", "-m", "initial"],
        ):
            subprocess.run(["git", "-C", str(r407_dir), *git_args], check=True, capture_output=True)

        old_dirty = r407_dir / "preexisting_dirty.txt"
        old_dirty.write_text("stale uncommitted change\n", encoding="utf-8")
        old_ts = time.time() - 120.0
        os.utime(old_dirty, (old_ts, old_ts))

        r407_c1 = self.bridge.dispatch(
            r407_dir,
            {
                "command": "board_upsert",
                "params": {
                    "card_id": "TASK-R407",
                    "title": "Attribution Check",
                    "column": "doing",
                    "note": None,
                    "expected_revision": None,
                    "claimed_by": None,
                },
            },
        )
        assert_true(r407_c1.get("ok") is True, f"R4-07 board_upsert failed: {r407_c1}")
        r407_d1 = r407_c1["data"]
        assert_true(
            "preexisting_dirty.txt" not in (r407_d1.get("changed_files") or [])
            and int(r407_d1.get("unattributed_dirty_count", 0)) >= 1,
            f"R4-07 pre-existing dirty file leaked into changed_files or unattributed_dirty_count missing: {r407_d1}",
        )

        (r407_dir / "fresh_fix.py").write_text("print('fresh fix')\n", encoding="utf-8")
        r407_sub = self.bridge.dispatch(
            r407_dir,
            {
                "command": "test_submit",
                "params": {
                    "card_id": "TASK-R407",
                    "summary_plain": "Submitted fresh fix",
                    "checklist": [],
                    "expected_revision": int(r407_d1["revision"]),
                },
            },
        )
        assert_true(r407_sub.get("ok") is True, f"R4-07 test_submit failed: {r407_sub}")
        r407_d2 = r407_sub["data"]
        assert_true(
            "fresh_fix.py" in (r407_d2.get("changed_files") or [])
            and "preexisting_dirty.txt" not in (r407_d2.get("changed_files") or [])
            and int(r407_d2.get("unattributed_dirty_count", 0)) >= 1,
            f"R4-07 newly edited file missing or pre-existing dirty file wrongly attached: {r407_d2}",
        )
        self.mark_pass("R4-07", "Pre-existing dirty file excluded from card changed_files (counted in unattributed_dirty_count) while newly edited file was attributed")

        # IL-01, IL-02, IL-03, IL-04, IL-05, SA-02, SA-04 & TL-02:
        # 2-service env_control fail-closed typo + true "all", combined stdout/stderr full_log_path,
        # env_control(exec) stdout.full_log_path, JSON token redaction, 70KB diagnostics tail + manifest,
        # workspace.toml strict schema/provider validation, and run.json workdir + unknown service_id fail-closed!
        il_dir = self.tmp_root / "il-env-diag-proj"
        rc_il, env_il, _ = self.run_cli(["init", "--dir", str(il_dir), "--name", "IL Env Diag", "--project-type", "web"])
        assert_true(rc_il == 0 and env_il.get("ok") is True, f"IL-01 init failed: {env_il}")

        py_exe_q = f'"{sys.executable}"' if os.name == "nt" else shlex.quote(sys.executable)
        svc_sleep_cmd = f"{py_exe_q} -u -c \"import time; print('SVC_UP_OK', flush=True); time.sleep(30)\""
        (il_dir / "workspace.toml").write_text(
            'schema_version = "1.0"\n'
            'profile = "web"\n\n'
            "[[services]]\n"
            'id = "svc_a"\n'
            'label = "Service A"\n'
            'provider = "local-process"\n'
            'workdir = "."\n'
            f"start_cmd = {json.dumps(svc_sleep_cmd)}\n\n"
            "[[services]]\n"
            'id = "svc_b"\n'
            'label = "Service B"\n'
            'provider = "local-process"\n'
            'workdir = "."\n'
            f"start_cmd = {json.dumps(svc_sleep_cmd)}\n",
            encoding="utf-8",
        )

        # IL-01: unknown service "typo" MUST fail closed for both up & down (no fallback to first service)
        for act in ("up", "down"):
            typo_res = self.bridge.dispatch(
                il_dir,
                {"command": "env_control", "params": {"target_service": "typo", "action": act, "command": None}},
            )
            assert_true(
                typo_res.get("ok") is False,
                f"IL-01 env_control({act}, 'typo') MUST fail closed, got: {typo_res}",
            )

        up_all = self.bridge.dispatch(
            il_dir,
            {"command": "env_control", "params": {"target_service": "all", "action": "up", "command": None}},
        )
        try:
            u_all_d = up_all.get("data") or {}
            started_ids = {s.get("service_id") for s in (u_all_d.get("services") or [])}
            assert_true(
                up_all.get("ok") is True
                and u_all_d.get("target") == "all"
                and u_all_d.get("all_succeeded") is True
                and started_ids == {"svc_a", "svc_b"},
                f"IL-01 env_control(up, 'all') did not start both services: {up_all}",
            )
        finally:
            down_all = self.bridge.dispatch(
                il_dir,
                {"command": "env_control", "params": {"target_service": "all", "action": "down", "command": None}},
            )
        assert_true(
            down_all.get("ok") is True and (down_all.get("data") or {}).get("all_succeeded") is True,
            f"IL-01 env_control(down, 'all') failed: {down_all}",
        )
        self.mark_pass("IL-01", "env_control rejected unknown service `typo` (up & down) and started/stopped both services on `all`")

        # IL-02, IL-03, IL-04 & SA-04: test_run combined stdout/stderr full_log_path, env_control(exec) stdout.full_log_path,
        # JSON {"token":"FAKE_SECRET_123"} redaction, run.json workdir & unknown service_id fail-closed!
        (il_dir / "sub_wd").mkdir(parents=True, exist_ok=True)
        (il_dir / "emit_both.py").write_text(
            "import sys\n"
            "print('STDOUT_MARKER_IL02 {\"token\":\"FAKE_SECRET_123\"}')\n"
            "print('STDERR_MARKER_IL02 {\"token\":\"FAKE_SECRET_123\"}', file=sys.stderr)\n",
            encoding="utf-8",
        )
        (il_dir / "print_cwd.py").write_text("import os; print(os.getcwd())\n", encoding="utf-8")
        (il_dir / "run.json").write_text(
            json.dumps(
                {
                    "schema_version": "1.0",
                    "targets": [
                        {
                            "id": "both-streams",
                            "label": "Stdout + Stderr Redaction Target",
                            "command": f"{py_exe_q} emit_both.py",
                            "inputs": [],
                        },
                        {
                            "id": "subdir-target",
                            "label": "Workdir Subdir Target",
                            "workdir": "sub_wd",
                            "command": f"{py_exe_q} ../print_cwd.py",
                            "inputs": [],
                        },
                        {
                            "id": "bad-svc-target",
                            "label": "Unknown Service Target",
                            "service_id": "unknown_service_sa04",
                            "command": "echo should_not_run",
                            "inputs": [],
                        },
                    ],
                },
                indent=2,
            ),
            encoding="utf-8",
        )

        tr_both = self.bridge.dispatch(
            il_dir,
            {"command": "test_run", "params": {"target_id": "both-streams", "inputs": {}}},
        )
        assert_true(tr_both.get("ok") is True, f"IL-02 test_run(both-streams) failed: {tr_both}")
        flp = (tr_both.get("data") or {}).get("full_log_path")
        assert_true(bool(flp) and Path(str(flp)).is_file(), f"IL-02 full_log_path missing: {tr_both}")
        flp_txt = Path(str(flp)).read_text(encoding="utf-8")
        assert_true(
            "STDOUT_MARKER_IL02" in flp_txt
            and "STDERR_MARKER_IL02" in flp_txt
            and "FAKE_SECRET_123" not in flp_txt
            and "***REDACTED***" in flp_txt,
            f"IL-02/IL-04 full_log_path missing stdout/stderr markers or leaked JSON token: {flp_txt!r}",
        )

        (il_dir / "emit_exec.py").write_text(
            "import sys\n"
            "print('EXEC_OUT_IL03 {\"token\":\"FAKE_SECRET_123\"}')\n"
            "print('EXEC_ERR_IL03', file=sys.stderr)\n",
            encoding="utf-8",
        )
        exec_cmd = f"{py_exe_q} emit_exec.py"
        ex_il03 = self.bridge.dispatch(
            il_dir,
            {"command": "env_control", "params": {"target_service": "svc_a", "action": "exec", "command": exec_cmd}},
        )
        assert_true(ex_il03.get("ok") is True, f"IL-03 env_control(exec) failed: {ex_il03}")
        ex_stdout_obj = (ex_il03.get("data") or {}).get("stdout") or {}
        ex_flp = ex_stdout_obj.get("full_log_path")
        assert_true(bool(ex_flp) and Path(str(ex_flp)).is_file(), f"IL-03 env_control(exec) stdout.full_log_path missing: {ex_il03}")
        ex_flp_txt = Path(str(ex_flp)).read_text(encoding="utf-8")
        assert_true(
            "EXEC_OUT_IL03" in ex_flp_txt
            and "FAKE_SECRET_123" not in ex_flp_txt
            and "***REDACTED***" in ex_flp_txt,
            f"IL-03/IL-04 env_control(exec) log content mismatch or secret leak: {ex_flp_txt!r}",
        )
        self.mark_pass("IL-02..04", "test_run full_log_path captured stdout+stderr, env_control(exec) returned stdout.full_log_path & JSON token secret was redacted")

        # IL-05: diagnostics_export captures tail error marker of a 70 KB log + newer log + logs-manifest.json
        diag_logs = il_dir / ".wpmmcc-dev" / "logs"
        diag_logs.mkdir(parents=True, exist_ok=True)
        old_log_ts = time.time() - 600.0
        for i in range(8):
            noise_p = diag_logs / f"aaa-old-noise-{i}.log"
            noise_p.write_text(f"noise-file-{i}\n" * 1400, encoding="utf-8")
            os.utime(noise_p, (old_log_ts + i, old_log_ts + i))
        crash_p = diag_logs / "run-crash.log"
        crash_body = (
            "HEAD_START_MARKER: 开始运行测试任务\n"
            + ("中文日志填充内容_OK_\n" * 2500)
            + "Authorization: Bearer sk-diag-secret-999999999999\n"
            + "FATAL: TAIL_CRASH_MARKER_70KB panic at main.rs:42\n"
        )
        assert_true(len(crash_body.encode("utf-8")) > 65 * 1024, "Expected crash log > 65KB")
        crash_p.write_text(crash_body, encoding="utf-8")
        # Ensure deterministic newest mtime across coarse NTFS/FAT filesystem timestamp ticks
        newest_ts = time.time() + 10.0
        os.utime(crash_p, (newest_ts, newest_ts))

        diag_tar = self.tmp_root / "il05-diagnostics.tar.gz"
        diag_res = self.bridge.dispatch(
            il_dir,
            {"command": "diagnostics_export", "params": {"output_path": str(diag_tar)}},
        )
        assert_true(diag_res.get("ok") is True and diag_tar.is_file(), f"IL-05 diagnostics_export failed: {diag_res}")
        with tarfile.open(diag_tar, "r:gz") as tf:
            tf_map = {m.name.lstrip("./"): m for m in tf.getmembers()}
            assert_true(
                "project/project-logs.txt" in tf_map and "logs-manifest.json" in tf_map,
                f"IL-05 missing project-logs.txt or logs-manifest.json: {sorted(tf_map)}",
            )
            plog_txt = tf.extractfile(tf_map["project/project-logs.txt"]).read().decode("utf-8")
            lman_obj = json.loads(tf.extractfile(tf_map["logs-manifest.json"]).read().decode("utf-8"))
        assert_true(
            plog_txt.startswith("=== run-crash.log ===\n")
            and "HEAD_START_MARKER" in plog_txt
            and "TAIL_CRASH_MARKER_70KB" in plog_txt
            and "sk-diag-secret-999999999999" not in plog_txt
            and "***REDACTED***" in plog_txt
            and any(e.get("file") == "run-crash.log" and e.get("truncated") is True for e in (lman_obj.get("included") or []))
            and bool(lman_obj.get("omitted")),
            f"IL-05 diagnostics bundle missing 70KB tail/manifest/redaction: manifest={lman_obj}",
        )
        self.mark_pass("IL-05", "diagnostics_export prioritized newest 70KB crash log, preserved head+tail markers, redacted secret & wrote logs-manifest.json")

        # SA-02, SA-04 & TL-02: run.json workdir executes in subdir, unknown service_id fails closed,
        # and workspace.toml rejects schema_version="99.0" or provider="devcontainer"/"pixi"!
        tr_wd = self.bridge.dispatch(
            il_dir,
            {"command": "test_run", "params": {"target_id": "subdir-target", "inputs": {}}},
        )
        assert_true(
            tr_wd.get("ok") is True and "sub_wd" in str((tr_wd.get("data") or {}).get("stdout_excerpt", "")),
            f"SA-04 run.json workdir did not execute inside sub_wd: {tr_wd}",
        )
        tr_bad_svc = self.bridge.dispatch(
            il_dir,
            {"command": "test_run", "params": {"target_id": "bad-svc-target", "inputs": {}}},
        )
        assert_true(
            tr_bad_svc.get("ok") is False,
            f"SA-04 run.json unknown service_id MUST fail closed: {tr_bad_svc}",
        )

        sa02_dir = self.tmp_root / "sa02-invalid-workspace"
        rc_s2, env_s2, _ = self.run_cli(["init", "--dir", str(sa02_dir), "--name", "SA02 Bad Recipe", "--project-type", "web"])
        assert_true(rc_s2 == 0 and env_s2.get("ok") is True, f"SA-02 init failed: {env_s2}")
        for case_lbl, bad_ws in (
            ("schema_version=99.0", 'schema_version = "99.0"\nprofile = "web"\n'),
            (
                "provider=devcontainer",
                'schema_version = "1.0"\nprofile = "web"\n\n[[services]]\nid = "app"\nlabel = "X"\nprovider = "devcontainer"\n',
            ),
            (
                "provider=pixi",
                'schema_version = "1.0"\nprofile = "web"\n\n[[services]]\nid = "app"\nlabel = "X"\nprovider = "pixi"\n',
            ),
        ):
            (sa02_dir / "workspace.toml").write_text(bad_ws, encoding="utf-8")
            bad_env_st = self.bridge.dispatch(
                sa02_dir,
                {"command": "env_control", "params": {"target_service": None, "action": "status", "command": None}},
            )
            assert_true(
                bad_env_st.get("ok") is False,
                f"SA-02/TL-02 invalid workspace.toml ({case_lbl}) MUST be rejected: {bad_env_st}",
            )
        self.mark_pass("SA-02+SA-04+TL-02", "Verified run.json workdir subdir execution, unknown service_id fail-closed & workspace.toml strict schema_version/provider rejection")

    # ------------------------------------------------------------------
    # Section 4: Pure Offline Delivery Bundle Quality, Multi-Stack Plan & Optional Containers
    # ------------------------------------------------------------------
    def test_04_delivery_bundle_security_and_containers(self) -> None:
        log("\n[Section 4/6] Pure Offline Delivery Bundle, Multi-Stack Plan, Secret Bootstrap & Containers (D1–D3, D9–D10, N-07, N-11–N-14, N-18–N-19, N-25, N-28, N-30, R4-01..05, R4-09, R4-12–13)")

        vite_dir = self.tmp_root / "d-vite-api"
        wp_dir = self.tmp_root / "d-wp-cms"
        mono_dir = self.tmp_root / "d-monorepo-fullstack"
        zh_dir = self.tmp_root / "d-pure-zh"

        for tpl_id, dest, pname in (
            ("official-web-vite-api", vite_dir, "Delivery Vite Fullstack"),
            ("official-web-wordpress-cms", wp_dir, "Delivery WP Site"),
            ("official-monorepo-fullstack", mono_dir, "Delivery Monorepo Fullstack"),
            ("official-web-vite-api", zh_dir, "纯中文测试项目"),
        ):
            r = self.bridge.dispatch(
                None,
                {
                    "command": "template_instantiate_official",
                    "params": {
                        "template_id": tpl_id,
                        "dest_dir": str(dest),
                        "project_name": pname,
                        "overwrite": False,
                    },
                },
            )
            assert_true(r.get("ok") is True, f"D1/D2/N-11/N-13 instantiate {tpl_id} failed: {r}")

        # Seed PM directories in BOTH projects so D9 proves they are excluded from delivery app/
        for dest in (vite_dir, wp_dir):
            (dest / "issues" / "ISS-D9.json").write_text('{"issue_id":"ISS-D9","status":"closed"}\n', encoding="utf-8")
            (dest / "board" / "TASK-D9.json").write_text('{"card_id":"TASK-D9","column":"done"}\n', encoding="utf-8")
            (dest / "knowledge" / "kb-d9.md").write_text("# Internal Knowledge\n", encoding="utf-8")

        # N-18 & N-25: Add nested business code under `src/board/kanban.js` AND (on POSIX) external symlink `outside_link.txt`
        (vite_dir / "src" / "board").mkdir(parents=True, exist_ok=True)
        (vite_dir / "src" / "board" / "kanban.js").write_text(
            "export const kanbanBoard = 'N18_KEEP_NESTED_SRC_BOARD';\n",
            encoding="utf-8",
        )
        if os.name != "nt":
            outside_n25 = self.tmp_root / "outside_n25_secret.txt"
            outside_n25.write_text("N25_EXTERNAL_SYMLINK_DO_NOT_BUNDLE\n", encoding="utf-8")
            (vite_dir / "outside_link.txt").symlink_to(outside_n25)

        non_root_user_re = re.compile(r"^\s*USER\s+(?!root\b)\S+", re.M)

        # Package official-web-vite-api
        prep_v = self.bridge.dispatch(vite_dir, {"command": "release_prepare", "params": {"version": "1.0.0"}})
        assert_true(prep_v.get("ok") is True, f"D1/D3 vite release_prepare failed: {prep_v}")
        exp_v = self.bridge.dispatch(vite_dir, {"command": "release_export", "params": {"version": "1.0.0"}})
        assert_true(exp_v.get("ok") is True, f"D1/D3 vite release_export failed: {exp_v}")
        vite_archive = Path(exp_v["data"]["archive_path"])
        assert_true(vite_archive.is_file(), f"Vite delivery archive missing: {vite_archive}")

        vite_rel = vite_dir / "releases" / "v1.0.0"
        vite_compose = (vite_rel / "deploy" / "docker-compose.prod.yml").read_text(encoding="utf-8")
        vite_env_ex = (vite_rel / ".env.prod.example").read_text(encoding="utf-8")
        assert_true(
            any(line.startswith("name:") for line in vite_compose.splitlines())
            and ":1.0.0" in vite_compose
            and "image:" in vite_compose
            and "../.env" in vite_compose,
            f"D1/D3/D10 vite docker-compose.prod.yml missing name:, versioned image:, or ../.env:\n{vite_compose}",
        )
        assert_true(
            not any(ln.strip() == "PORT=" for ln in vite_env_ex.splitlines()),
            f"N-19 vite .env.prod.example must not contain empty PORT= line:\n{vite_env_ex}",
        )
        vite_web_df = (vite_rel / "deploy" / "Dockerfile.web").read_text(encoding="utf-8")
        vite_api_df_path = (
            vite_rel / "deploy" / "Dockerfile.api"
            if (vite_rel / "deploy" / "Dockerfile.api").is_file()
            else vite_rel / "deploy" / "Dockerfile"
        )
        assert_true(vite_api_df_path.is_file(), f"N-30 vite API Dockerfile missing in {vite_rel / 'deploy'}")
        vite_api_df = vite_api_df_path.read_text(encoding="utf-8")
        assert_true(
            bool(non_root_user_re.search(vite_web_df)) and bool(non_root_user_re.search(vite_api_df)),
            f"N-30 vite Dockerfiles MUST drop root privileges via non-root USER!\nweb:\n{vite_web_df}\napi:\n{vite_api_df}",
        )

        # N-14: Place a custom file `releases/v1.0.0/keep-note.txt` and re-run release_prepare("1.0.0") -> survives + backup created
        keep_note_path = vite_rel / "keep-note.txt"
        keep_note_body = "N14_CUSTOM_RELEASE_NOTE_MUST_SURVIVE\n"
        keep_note_path.write_text(keep_note_body, encoding="utf-8")
        reprep_v = self.bridge.dispatch(vite_dir, {"command": "release_prepare", "params": {"version": "1.0.0"}})
        assert_true(reprep_v.get("ok") is True, f"N-14 same-version release_prepare failed: {reprep_v}")
        assert_true(
            keep_note_path.is_file() and keep_note_path.read_text(encoding="utf-8") == keep_note_body,
            f"N-14 custom file releases/v1.0.0/keep-note.txt did not survive re-prepare!",
        )
        backup_root = vite_dir / ".wpmmcc-dev" / "artifacts" / "release-backups"
        backup_dirs = [p for p in backup_root.iterdir() if p.is_dir()] if backup_root.is_dir() else []
        assert_true(
            bool(backup_dirs) and any((d / "backup-manifest.json").is_file() for d in backup_dirs),
            f"N-14 missing backup snapshot under {backup_root}: {backup_dirs}",
        )

        # Package official-web-wordpress-cms (N-12 & N-19)
        prep_w = self.bridge.dispatch(wp_dir, {"command": "release_prepare", "params": {"version": "1.0.0"}})
        assert_true(prep_w.get("ok") is True, f"D2 wordpress release_prepare failed: {prep_w}")
        exp_w = self.bridge.dispatch(wp_dir, {"command": "release_export", "params": {"version": "1.0.0"}})
        assert_true(exp_w.get("ok") is True, f"D2 wordpress release_export failed: {exp_w}")
        wp_archive = Path(exp_w["data"]["archive_path"])
        assert_true(wp_archive.is_file(), f"WordPress delivery archive missing: {wp_archive}")

        wp_compose = (wp_dir / "releases" / "v1.0.0" / "deploy" / "docker-compose.prod.yml").read_text(encoding="utf-8")
        wp_env_ex = (wp_dir / "releases" / "v1.0.0" / ".env.prod.example").read_text(encoding="utf-8")
        assert_true(
            any(line.startswith("name:") for line in wp_compose.splitlines())
            and "../app/wp-content/" in wp_compose,
            f"D1/D2 wordpress docker-compose.prod.yml missing name: or ../app/wp-content/ bind mount:\n{wp_compose}",
        )
        assert_true(
            "env_file:" not in wp_compose and "../.env" not in wp_compose,
            f"N-12 wordpress docker-compose.prod.yml MUST NOT blanket-inject env_file: ../.env:\n{wp_compose}",
        )
        assert_true(
            "WP_DB_PASS" in wp_env_ex
            and "WP_DB_ROOT_PASS" in wp_env_ex
            and not any(ln.strip() == "PORT=" for ln in wp_env_ex.splitlines()),
            f"D2/N-19 wordpress .env.prod.example missing WP_DB_PASS/WP_DB_ROOT_PASS or emitted empty PORT=:\n{wp_env_ex}",
        )

        # D9, N-18 & N-25: Verify exported app/ tree keeps src/board/kanban.js, excludes symlinks & root PM dirs
        with tarfile.open(vite_archive, "r:gz") as tf:
            vite_names = [m.lstrip("./") for m in tf.getnames()]
        assert_true(
            "app/src/board/kanban.js" in vite_names,
            f"N-18 nested app/src/board/kanban.js missing from vite delivery archive! sample={vite_names[:40]}",
        )
        if os.name != "nt":
            assert_true(
                "app/outside_link.txt" not in vite_names,
                f"N-25 external symlink app/outside_link.txt MUST NOT be bundled into vite delivery archive!",
            )
        for label, arch in (("vite-api", vite_archive), ("wordpress-cms", wp_archive)):
            with tarfile.open(arch, "r:gz") as tf:
                names = [m.lstrip("./") for m in tf.getnames()]
            leaked = [
                n
                for n in names
                if n.startswith(("app/issues/", "app/board/", "app/specs/", "app/knowledge/"))
                or n in ("app/issues", "app/board", "app/specs", "app/knowledge", "app/wpmmcc.json")
            ]
            assert_true(not leaked, f"D9 {label} delivery archive leaked governance paths into app/: {leaked}")

        # N-13: official-monorepo-fullstack generates complete 3-service (postgres, api, web) bundle with non-root Dockerfiles
        prep_m = self.bridge.dispatch(mono_dir, {"command": "release_prepare", "params": {"version": "1.0.0"}})
        assert_true(prep_m.get("ok") is True, f"N-13 monorepo release_prepare failed: {prep_m}")
        exp_m = self.bridge.dispatch(mono_dir, {"command": "release_export", "params": {"version": "1.0.0"}})
        assert_true(exp_m.get("ok") is True, f"N-13 monorepo release_export failed: {exp_m}")
        mono_archive = Path(exp_m["data"]["archive_path"])
        assert_true(mono_archive.is_file(), f"N-13 monorepo delivery archive missing: {mono_archive}")
        mono_rel = mono_dir / "releases" / "v1.0.0"
        mono_compose = (mono_rel / "deploy" / "docker-compose.prod.yml").read_text(encoding="utf-8")
        mono_api_df = (mono_rel / "deploy" / "Dockerfile.api").read_text(encoding="utf-8")
        mono_web_df = (mono_rel / "deploy" / "Dockerfile.web").read_text(encoding="utf-8")
        mono_env_ex = (mono_rel / ".env.prod.example").read_text(encoding="utf-8")
        assert_true(
            any(line.startswith("name:") for line in mono_compose.splitlines())
            and "  postgres:" in mono_compose
            and "  api:" in mono_compose
            and "  web:" in mono_compose
            and "env_file:" not in mono_compose,
            f"N-13 monorepo docker-compose.prod.yml missing postgres/api/web services or injected env_file:\n{mono_compose}",
        )
        assert_true(
            bool(non_root_user_re.search(mono_api_df)) and bool(non_root_user_re.search(mono_web_df)),
            f"N-13/N-30 monorepo Dockerfiles must drop root via USER:\napi:\n{mono_api_df}\nweb:\n{mono_web_df}",
        )
        assert_true(
            not any(ln.strip() == "PORT=" for ln in mono_env_ex.splitlines()),
            f"N-19 monorepo .env.prod.example must not contain empty PORT= line:\n{mono_env_ex}",
        )

        # N-11: Pure-Chinese project name derives unique Compose `name:` (NOT bare `wpmmcc-project`)
        prep_zh = self.bridge.dispatch(zh_dir, {"command": "release_prepare", "params": {"version": "1.0.0"}})
        assert_true(prep_zh.get("ok") is True, f"N-11 pure-Chinese release_prepare failed: {prep_zh}")
        zh_compose = (zh_dir / "releases" / "v1.0.0" / "deploy" / "docker-compose.prod.yml").read_text(encoding="utf-8")
        zh_name_lines = [ln.strip() for ln in zh_compose.splitlines() if ln.startswith("name:")]
        assert_true(len(zh_name_lines) == 1, f"N-11 expected single name: line in compose:\n{zh_compose}")
        zh_compose_name = zh_name_lines[0].split(":", 1)[1].strip()
        assert_true(
            bool(zh_compose_name) and zh_compose_name != "wpmmcc-project",
            f"N-11 pure-Chinese project Compose name MUST NOT be bare wpmmcc-project, got: {zh_compose_name!r}",
        )

        # N-28: Custom docker-compose.yml `build:` / `context:` rewritten to `../app/...` with versioned `image:` tags
        n28_dir = self.tmp_root / "d-n28-build-rewrite"
        rc_n28, env_n28, _ = self.run_cli(["init", "--dir", str(n28_dir), "--name", "N28 Build App", "--project-type", "web"])
        assert_true(rc_n28 == 0 and env_n28.get("ok") is True, f"N-28 init failed: {env_n28}")
        (n28_dir / "docker-compose.yml").write_text(
            "services:\n"
            "  api:\n"
            "    build: ./api\n"
            "  web:\n"
            "    build:\n"
            "      context: ./web\n"
            "      dockerfile: Dockerfile\n",
            encoding="utf-8",
        )
        prep_n28 = self.bridge.dispatch(n28_dir, {"command": "release_prepare", "params": {"version": "2.1.0"}})
        assert_true(prep_n28.get("ok") is True, f"N-28 release_prepare failed: {prep_n28}")
        n28_compose = (n28_dir / "releases" / "v2.1.0" / "deploy" / "docker-compose.prod.yml").read_text(encoding="utf-8")
        assert_true(
            "build: ../app/api" in n28_compose
            and "context: ../app/web" in n28_compose
            and "-api:2.1.0" in n28_compose
            and "-web:2.1.0" in n28_compose,
            f"N-28 compose build/context rewrite or versioned image missing:\n{n28_compose}",
        )

        self.mark_pass("D1-D3+D9-D10", "Vite & WordPress delivery bundles have top-level name:, versioned images, rewritten WP bind mount, WP_DB_PASS/ROOT_PASS & clean app/ exclusion")
        self.mark_pass(
            "N-11..N-14+N-18-19+N-25+N-28+N-30",
            f"Verified unique Chinese Compose name ({zh_compose_name}), WP zero env_file injection, 3-service monorepo bundle, same-version backup + keep-note survival, nested src/board/kanban.js preservation, symlink exclusion, zero empty PORT=, build/context rewrite & non-root USER Dockerfiles",
        )

        # Zero-server-connection boundary: `release_trigger` command is physically removed from protocol & CLI!
        st_rt, body_rt = self.bridge.dispatch_raw(
            vite_dir,
            {
                "command": "release_trigger",
                "params": {
                    "target": "1panel",
                    "version": "1.0.0",
                    "endpoint": "http://127.0.0.1:9/hook",
                    "token": "never-sent",
                    "dry_run": True,
                },
            },
        )
        assert_true(
            st_rt != 200 or body_rt.get("ok") is False,
            f"Removed release_trigger MUST be rejected cleanly by UI Bridge: st={st_rt} body={body_rt}",
        )
        trig_cli_proc = subprocess.run(
            [
                str(self.cli_bin),
                "--json",
                "--profile",
                self.profile,
                "--project-dir",
                str(vite_dir),
                "release",
                "trigger",
                "--target",
                "ssh",
                "--version",
                "1.0.0",
            ],
            env=clean_env(self.home_dir),
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=20,
        )
        assert_true(
            trig_cli_proc.returncode != 0,
            f"Removed `wpmmcc-dev release trigger` MUST exit non-zero: rc={trig_cli_proc.returncode} stdout={trig_cli_proc.stdout}",
        )
        self.mark_pass("ZERO-SERVER-CONN", "Removed release_trigger rejected cleanly via UI Bridge & CLI (zero remote server connection)")

        # R4-01, R4-05 & R4-09: Pure-Chinese, long >64-char, and colliding `"Shop"` vs `"shop"` projects
        # produce distinct, collision-free `<= 64`-char `<slug>-<tail8>` archive names & Compose `name:`!
        exp_zh = self.bridge.dispatch(zh_dir, {"command": "release_export", "params": {"version": "1.0.0"}})
        assert_true(exp_zh.get("ok") is True, f"R4-01 zh_dir release_export failed: {exp_zh}")

        long_dir = self.tmp_root / "r401-long-name"
        shop_upper_dir = self.tmp_root / "r405-shop-upper"
        shop_lower_dir = self.tmp_root / "r405-shop-lower"
        for d, nm in (
            (long_dir, "Extremely Long Project Name " + ("x" * 70)),
            (shop_upper_dir, "Shop"),
            (shop_lower_dir, "shop"),
        ):
            rc_i, env_i, _ = self.run_cli(["init", "--dir", str(d), "--name", nm, "--project-type", "web"])
            assert_true(rc_i == 0 and env_i.get("ok") is True, f"R4-01/05/09 init `{nm}` failed: {env_i}")
            (d / "index.html").write_text("<h1>OK</h1>\n", encoding="utf-8")

        # Ensure colliding slugs `"Shop"` vs `"shop"` are explicitly exercised
        for d, slug_val in ((shop_upper_dir, "Shop"), (shop_lower_dir, "shop")):
            mp = d / "wpmmcc.json"
            mo = json.loads(mp.read_text(encoding="utf-8"))
            mo["slug"] = slug_val
            mp.write_text(json.dumps(mo, indent=2) + "\n", encoding="utf-8")

        exported_names: dict[str, tuple[str, str]] = {}
        for lbl, d, pre_exp in (
            ("zh", zh_dir, exp_zh),
            ("long", long_dir, None),
            ("shop_upper", shop_upper_dir, None),
            ("shop_lower", shop_lower_dir, None),
        ):
            exp_r = pre_exp
            if exp_r is None:
                exp_r = self.bridge.dispatch(d, {"command": "release_export", "params": {"version": "1.0.0"}})
                assert_true(exp_r.get("ok") is True, f"R4-01/05/09 release_export ({lbl}) failed: {exp_r}")
            ed = exp_r["data"]
            pm = json.loads((d / "wpmmcc.json").read_text(encoding="utf-8"))
            alnum_id = re.sub(r"[^a-z0-9]", "", str(pm["project_id"]).lower())
            t8 = alnum_id[-8:] if len(alnum_id) >= 8 else alnum_id
            cname = str(ed["compose_project_name"])
            aname = Path(ed["archive_path"]).name
            comp_txt = (d / "releases" / "v1.0.0" / "deploy" / "docker-compose.prod.yml").read_text(encoding="utf-8")
            assert_true(
                len(cname) <= 64
                and cname == cname.lower()
                and cname.endswith(f"-{t8}")
                and aname == f"{cname}-v1.0.0-delivery.tar.gz"
                and f"name: {cname}" in comp_txt,
                f"R4-01/05/09 invalid naming for {lbl}: cname={cname!r} aname={aname!r} tail8={t8!r}",
            )
            exported_names[lbl] = (cname, aname)

        assert_true(
            exported_names["shop_upper"][0] != exported_names["shop_lower"][0]
            and exported_names["shop_upper"][1] != exported_names["shop_lower"][1],
            f"R4-05 colliding `Shop` vs `shop` produced identical names: {exported_names}",
        )
        self.mark_pass(
            "R4-01+R4-05+R4-09",
            f"Chinese, >64-char & colliding Shop/shop projects derived distinct <=64-char <slug>-<tail8> archive names & Compose name: ({exported_names['shop_upper'][0]} vs {exported_names['shop_lower'][0]})",
        )

        # R4-02 & R4-03: `deploy/docker-compose.yml` with `build: ./api` rewrites to `../app/deploy/api`,
        # and uppercase service `MyApi` produces strictly lowercase, collision-free `image:` tags!
        r402_dir = self.tmp_root / "r402-deploy-compose"
        rc_402, env_402, _ = self.run_cli(["init", "--dir", str(r402_dir), "--name", "R402 Compose", "--project-type", "web"])
        assert_true(rc_402 == 0 and env_402.get("ok") is True, f"R4-02 init failed: {env_402}")
        (r402_dir / "deploy" / "api").mkdir(parents=True, exist_ok=True)
        (r402_dir / "deploy" / "api" / "Dockerfile").write_text("FROM alpine:3.20\n", encoding="utf-8")
        (r402_dir / "deploy" / "docker-compose.yml").write_text(
            "services:\n"
            "  MyApi:\n"
            "    build: ./api\n"
            "  myapi:\n"
            "    build: ./api\n",
            encoding="utf-8",
        )
        prep_402 = self.bridge.dispatch(r402_dir, {"command": "release_prepare", "params": {"version": "1.0.0"}})
        assert_true(prep_402.get("ok") is True, f"R4-02/03 release_prepare failed: {prep_402}")
        prod_402 = (r402_dir / "releases" / "v1.0.0" / "deploy" / "docker-compose.prod.yml").read_text(encoding="utf-8")
        imgs_402 = [
            ln.strip().split(":", 1)[1].strip()
            for ln in prod_402.splitlines()
            if ln.strip().startswith("image:")
        ]
        assert_true(
            "build: ../app/deploy/api" in prod_402
            and len(imgs_402) == 2
            and len(set(imgs_402)) == 2
            and all(im == im.lower() for im in imgs_402),
            f"R4-02/03 build rewrite or lowercase image tag mismatch: imgs={imgs_402}\n{prod_402}",
        )
        self.mark_pass("R4-02+R4-03", f"deploy/docker-compose.yml `build: ./api` rewritten to `../app/deploy/api` & uppercase `MyApi` produced distinct lowercase images {imgs_402}")

        # R4-04: Node/TS Monorepo (`services/api/package.json`) produces `node:20-alpine` non-root API Dockerfile
        # (NOT `python3 services/api/server.py`), and unsupported empty `services/api` fails cleanly!
        db_comp = (
            "services:\n"
            "  postgres:\n"
            "    image: postgres:16-alpine\n"
            "    environment:\n"
            "      POSTGRES_PASSWORD: ${PG_PASS:?missing}\n"
        )
        r404_node = self.tmp_root / "r404-node-monorepo"
        rc_4n, env_4n, _ = self.run_cli(["init", "--dir", str(r404_node), "--name", "R404 Node Mono", "--project-type", "monorepo"])
        assert_true(rc_4n == 0 and env_4n.get("ok") is True, f"R4-04 node mono init failed: {env_4n}")
        (r404_node / "apps" / "web").mkdir(parents=True, exist_ok=True)
        (r404_node / "services" / "api").mkdir(parents=True, exist_ok=True)
        (r404_node / "deploy").mkdir(parents=True, exist_ok=True)
        (r404_node / "apps" / "web" / "index.html").write_text("<h1>Node Mono Web</h1>\n", encoding="utf-8")
        (r404_node / "deploy" / "docker-compose.yml").write_text(db_comp, encoding="utf-8")
        (r404_node / "services" / "api" / "package.json").write_text(
            '{"name":"api","scripts":{"build":"tsc","start":"node dist/index.js"}}\n',
            encoding="utf-8",
        )
        prep_4n = self.bridge.dispatch(r404_node, {"command": "release_prepare", "params": {"version": "1.0.0"}})
        assert_true(prep_4n.get("ok") is True, f"R4-04 node monorepo release_prepare failed: {prep_4n}")
        df_4n = (r404_node / "releases" / "v1.0.0" / "deploy" / "Dockerfile.api").read_text(encoding="utf-8")
        assert_true(
            "FROM node:20-alpine" in df_4n
            and bool(non_root_user_re.search(df_4n))
            and "python3 services/api/server.py" not in df_4n,
            f"R4-04 Node/TS monorepo API Dockerfile invalid:\n{df_4n}",
        )

        r404_empty = self.tmp_root / "r404-empty-monorepo"
        rc_4e, env_4e, _ = self.run_cli(["init", "--dir", str(r404_empty), "--name", "R404 Empty Mono", "--project-type", "monorepo"])
        assert_true(rc_4e == 0 and env_4e.get("ok") is True, f"R4-04 empty mono init failed: {env_4e}")
        (r404_empty / "apps" / "web").mkdir(parents=True, exist_ok=True)
        (r404_empty / "services" / "api").mkdir(parents=True, exist_ok=True)
        (r404_empty / "deploy").mkdir(parents=True, exist_ok=True)
        (r404_empty / "apps" / "web" / "index.html").write_text("<h1>Empty Mono Web</h1>\n", encoding="utf-8")
        (r404_empty / "deploy" / "docker-compose.yml").write_text(db_comp, encoding="utf-8")
        (r404_empty / "services" / "api" / "README.md").write_text("# Unsupported empty api dir\n", encoding="utf-8")
        prep_4e = self.bridge.dispatch(r404_empty, {"command": "release_prepare", "params": {"version": "1.0.0"}})
        assert_true(
            prep_4e.get("ok") is False,
            f"R4-04 unsupported empty services/api MUST fail cleanly instead of faking python3 server.py: {prep_4e}",
        )
        self.mark_pass("R4-04", "Node/TS monorepo generated node:20-alpine non-root API Dockerfile & unsupported empty services/api failed cleanly")

        # N-07, R4-12 & R4-13: Offline `deploy/init-env.sh` generates strong `.env` passwords from `.env.prod.example`,
        # `releases/vendor-tools` is excluded from `existing_versions`, and corrupt `export-history.json` is backed up with warning!
        n07_work = self.tmp_root / "n07-init-env-run"
        shutil.copytree(vite_dir / "releases" / "v1.0.0", n07_work)
        n07_ex = n07_work / ".env.prod.example"
        n07_ex.write_text(
            n07_ex.read_text(encoding="utf-8") + "\nPG_PASS=\nJWT_SECRET=\nTHIRD_PARTY_KEY=\n",
            encoding="utf-8",
        )
        n07_sh = n07_work / "deploy" / "init-env.sh"
        assert_true(n07_sh.is_file(), f"N-07 deploy/init-env.sh missing in {n07_work}")
        if os.name == "posix":
            assert_true((n07_sh.stat().st_mode & 0o111) != 0, "N-07 deploy/init-env.sh not executable")
            n07_proc = subprocess.run(["sh", str(n07_sh)], cwd=n07_work, capture_output=True, text=True, timeout=20)
            assert_true(
                n07_proc.returncode == 0,
                f"N-07 sh deploy/init-env.sh failed: rc={n07_proc.returncode} err={n07_proc.stderr}",
            )
            n07_env_path = n07_work / ".env"
            assert_true(
                n07_env_path.is_file() and (n07_env_path.stat().st_mode & 0o777) == 0o600,
                "N-07 .env missing or not chmod 0600",
            )
            n07_kv: dict[str, str] = {}
            for ln in n07_env_path.read_text(encoding="utf-8").splitlines():
                if "=" in ln and not ln.lstrip().startswith("#"):
                    k, v = ln.split("=", 1)
                    n07_kv[k.strip()] = v.strip()
            assert_true(
                len(n07_kv.get("PG_PASS", "")) >= 16
                and len(n07_kv.get("JWT_SECRET", "")) >= 16
                and n07_kv.get("THIRD_PARTY_KEY", "") == "",
                f"N-07 init-env.sh generated unexpected .env values: {n07_kv}",
            )

        (vite_dir / "releases" / "vendor-tools").mkdir(parents=True, exist_ok=True)
        hist_ok = self.bridge.dispatch(vite_dir, {"command": "deploy_history_list"})
        assert_true(hist_ok.get("ok") is True, f"R4-13 deploy_history_list failed: {hist_ok}")
        hd_ok = hist_ok.get("data") or {}
        assert_true(
            "1.0.0" in (hd_ok.get("existing_versions") or [])
            and all("vendor" not in str(v) for v in (hd_ok.get("existing_versions") or []))
            and bool(hd_ok.get("history"))
            and hd_ok.get("suggested_next_version") == "1.0.1",
            f"R4-13 deploy_history_list mismatch or leaked vendor-tools: {hd_ok}",
        )

        hist_json_path = vite_dir / ".wpmmcc-dev" / "export-history.json"
        hist_json_path.write_text("{corrupt-r412-json", encoding="utf-8")
        hist_rec = self.bridge.dispatch(vite_dir, {"command": "deploy_history_list"})
        assert_true(hist_rec.get("ok") is True, f"R4-12 deploy_history_list corrupt recovery failed: {hist_rec}")
        hd_rec = hist_rec.get("data") or {}
        corrupt_baks = list((vite_dir / ".wpmmcc-dev").glob("export-history.corrupt-*.bak"))
        assert_true(
            bool(hd_rec.get("corrupt_backup_warning"))
            and len(corrupt_baks) >= 1
            and any("{corrupt-r412-json" in b.read_text(encoding="utf-8") for b in corrupt_baks),
            f"R4-12 corrupt export-history.json was not backed up with warning: {hd_rec} baks={corrupt_baks}",
        )
        self.mark_pass(
            "N-07+R4-12+R4-13",
            "Verified offline deploy/init-env.sh 0600 secret bootstrap, strict SemVer filter excluding releases/vendor-tools & corrupt export-history.json backup recovery",
        )

        # Real Container Delivery Startup Check (auto-detected or forced via --with-containers)
        if self.container_mode == "skip":
            self.mark_skip("D-CONTAINER", "Skipped live container delivery startup (--no-containers)")
            return

        detected = self.detect_container_engine()
        if detected is None:
            if self.container_mode == "force":
                raise AssertionError("--with-containers specified, but neither Docker nor Podman compose daemon is reachable")
            self.mark_skip("D-CONTAINER", "No reachable Docker/Podman compose daemon on this runner; static & CLI delivery checks passed")
            return

        eng_name, compose_cmd = detected
        log(f"  [INFO] Live container engine detected ({eng_name}); booting BOTH official-web-vite-api & official-monorepo-fullstack delivery bundles...")

        def _boot_and_verify_bundle(
            bundle_label: str,
            archive_path: Path,
            unpack_name: str,
            expected_html_marker: str,
            extra_env: dict[str, str] | None = None,
            wait_secs: float = 90.0,
        ) -> int:
            unpack_dir = self.tmp_root / unpack_name
            unpack_dir.mkdir(parents=True, exist_ok=True)
            with tarfile.open(archive_path, "r:gz") as tf:
                tf.extractall(unpack_dir)

            live_port = reserve_port()
            env_example_txt = (unpack_dir / ".env.prod.example").read_text(encoding="utf-8")
            override_keys = {"APP_PORT", *(extra_env or {}).keys()}
            env_lines = [
                ln
                for ln in env_example_txt.splitlines()
                if not any(ln.strip().startswith(f"{k}=") for k in override_keys)
            ]
            env_lines.append(f"APP_PORT={live_port}")
            for k, v in (extra_env or {}).items():
                env_lines.append(f"{k}={v}")
            (unpack_dir / ".env").write_text("\n".join(env_lines) + "\n", encoding="utf-8")

            compose_file = str(unpack_dir / "deploy" / "docker-compose.prod.yml")
            env_file = str(unpack_dir / ".env")
            proj_slug_arg = f"beg-e2e-{unpack_name}-{live_port}"
            base_compose = [*compose_cmd, "-p", proj_slug_arg, "--env-file", env_file, "-f", compose_file]

            try:
                up_res = subprocess.run(
                    [*base_compose, "up", "-d", "--build"],
                    cwd=str(unpack_dir),
                    capture_output=True,
                    text=True,
                    timeout=300,
                )
                assert_true(
                    up_res.returncode == 0,
                    f"D-CONTAINER[{bundle_label}] `{eng_name} compose up -d --build` failed (rc={up_res.returncode}):\nSTDOUT:\n{up_res.stdout}\nSTDERR:\n{up_res.stderr}",
                )

                deadline = time.monotonic() + wait_secs
                root_ok = False
                health_ok = False
                last_diag = ""
                while time.monotonic() < deadline:
                    try:
                        st_root, _, raw_root = http_req(f"http://127.0.0.1:{live_port}/", timeout=5.0)
                        html = raw_root.decode("utf-8", errors="replace")
                        if st_root == 200 and expected_html_marker in html:
                            root_ok = True
                        st_hlth, hlth_json = http_json(f"http://127.0.0.1:{live_port}/health", timeout=5.0)
                        if st_hlth == 200 and hlth_json.get("ok") is True:
                            health_ok = True
                        last_diag = f"root={st_root}(len={len(html)}) health={st_hlth}({hlth_json})"
                        if root_ok and health_ok:
                            break
                    except Exception as exc:
                        last_diag = str(exc)
                    time.sleep(1.5)

                assert_true(
                    root_ok and health_ok,
                    f"D-CONTAINER[{bundle_label}] exported delivery bundle did not serve HTML `/` + JSON `/health` within {int(wait_secs)}s: {last_diag}",
                )
                return live_port
            finally:
                subprocess.run(
                    [*base_compose, "down", "-v", "--rmi", "local"],
                    cwd=str(unpack_dir),
                    capture_output=True,
                    text=True,
                    timeout=120,
                )

        vite_live_port = _boot_and_verify_bundle(
            "official-web-vite-api",
            vite_archive,
            "vite-live",
            "Delivery Vite Fullstack",
            wait_secs=90.0,
        )
        mono_live_port = _boot_and_verify_bundle(
            "official-monorepo-fullstack",
            mono_archive,
            "mono-live",
            "Delivery Monorepo Fullstack",
            extra_env={"PG_PASS": "monorepo_e2e_pg_pass_2026"},
            wait_secs=120.0,
        )
        self.mark_pass(
            "D-CONTAINER",
            f"Live `{eng_name} compose up -d --build` verified BOTH non-root official-web-vite-api (:{vite_live_port}) & 3-service official-monorepo-fullstack (:{mono_live_port}) serving HTTP 200 `/` & `/health`",
        )

    # ------------------------------------------------------------------
    # Section 5: External Agent Adapters (A1–A4)
    # ------------------------------------------------------------------
    def test_05_external_agent_adapters(self) -> None:
        log("\n[Section 5/6] External Agent Adapters (A1–A4)")

        proj_dir = self.tmp_root / "adapters-proj"
        rc_i, env_i, _ = self.run_cli(["init", "--dir", str(proj_dir), "--name", "Adapter E2E App", "--project-type", "web"])
        assert_true(rc_i == 0 and env_i.get("ok") is True, f"Adapter project init failed: {env_i}")

        # A1: Antigravity surgical uninstall preserves pre-existing custom `user_mcp` server
        agy_cfg = proj_dir / ".agents" / "plugins" / "wpmmcc-dev" / "mcp_config.json"
        agy_cfg.parent.mkdir(parents=True, exist_ok=True)
        agy_cfg.write_text(
            json.dumps({"mcpServers": {"user_mcp": {"command": "echo", "args": ["preserve-me"]}}}, indent=2),
            encoding="utf-8",
        )
        agy_in = self.bridge.dispatch(
            proj_dir,
            {"command": "agent_install", "params": {"agent_id": "antigravity", "scope": "project"}},
        )
        assert_true(agy_in.get("ok") is True, f"A1 antigravity install failed: {agy_in}")
        after_in = json.loads(agy_cfg.read_text(encoding="utf-8"))
        assert_true(
            "user_mcp" in after_in.get("mcpServers", {}) and "wpmmcc-dev" in after_in.get("mcpServers", {}),
            f"A1 expected both user_mcp and wpmmcc-dev after install: {after_in}",
        )

        agy_un = self.bridge.dispatch(
            proj_dir,
            {"command": "agent_uninstall", "params": {"agent_id": "antigravity", "scope": "project"}},
        )
        assert_true(agy_un.get("ok") is True, f"A1 antigravity uninstall failed: {agy_un}")
        assert_true(agy_cfg.is_file(), "A1 antigravity uninstall deleted mcp_config.json containing user_mcp!")
        after_un = json.loads(agy_cfg.read_text(encoding="utf-8"))
        assert_true(
            after_un.get("mcpServers", {}).get("user_mcp", {}).get("command") == "echo"
            and "wpmmcc-dev" not in after_un.get("mcpServers", {}),
            f"A1 antigravity uninstall failed to preserve user_mcp or remove wpmmcc-dev: {after_un}",
        )
        self.mark_pass("A1", "Antigravity project uninstall surgically removed wpmmcc-dev while preserving custom user_mcp intact")

        # A2: Shared SKILL.md survives when another project adapter (Cursor) remains; VS Code survives Copilot uninstall!
        cc_in = self.bridge.dispatch(
            proj_dir,
            {"command": "agent_install", "params": {"agent_id": "claude-code", "scope": "project"}},
        )
        cur_in = self.bridge.dispatch(
            proj_dir,
            {"command": "agent_install", "params": {"agent_id": "cursor", "scope": "project"}},
        )
        assert_true(cc_in.get("ok") is True and cur_in.get("ok") is True, f"A2 claude-code/cursor install failed: {cc_in} {cur_in}")
        shared_skill = proj_dir / ".agents" / "skills" / "wpmmcc-dev" / "SKILL.md"
        assert_true(shared_skill.is_file(), "A2 shared SKILL.md missing after install")

        cc_un = self.bridge.dispatch(
            proj_dir,
            {"command": "agent_uninstall", "params": {"agent_id": "claude-code", "scope": "project"}},
        )
        assert_true(cc_un.get("ok") is True, f"A2 claude-code uninstall failed: {cc_un}")
        assert_true(
            shared_skill.is_file(),
            "A2 uninstalling claude-code MUST preserve shared .agents/skills/wpmmcc-dev/SKILL.md while cursor is active!",
        )

        vsc_in = self.bridge.dispatch(
            proj_dir,
            {"command": "agent_install", "params": {"agent_id": "vscode", "scope": "project"}},
        )
        cop_in = self.bridge.dispatch(
            proj_dir,
            {"command": "agent_install", "params": {"agent_id": "github-copilot", "scope": "project"}},
        )
        assert_true(vsc_in.get("ok") is True and cop_in.get("ok") is True, f"A2 vscode/copilot install failed: {vsc_in} {cop_in}")
        vsc_mcp_path = proj_dir / ".vscode" / "mcp.json"
        vsc_both = json.loads(vsc_mcp_path.read_text(encoding="utf-8"))
        assert_true(
            "wpmmcc-dev" in vsc_both.get("servers", {}) and "wpmmcc-dev-copilot" in vsc_both.get("servers", {}),
            f"A2 expected separate vscode & copilot keys in .vscode/mcp.json: {vsc_both}",
        )

        cop_un = self.bridge.dispatch(
            proj_dir,
            {"command": "agent_uninstall", "params": {"agent_id": "github-copilot", "scope": "project"}},
        )
        assert_true(cop_un.get("ok") is True, f"A2 github-copilot uninstall failed: {cop_un}")
        vsc_after = json.loads(vsc_mcp_path.read_text(encoding="utf-8"))
        assert_true(
            "wpmmcc-dev" in vsc_after.get("servers", {}) and "wpmmcc-dev-copilot" not in vsc_after.get("servers", {}),
            f"A2 uninstalling github-copilot clobbered vscode entry in .vscode/mcp.json: {vsc_after}",
        )
        self.mark_pass("A2", "Shared SKILL.md survived claude-code uninstall (cursor active) & VS Code entry survived github-copilot uninstall")

        # A3: Project-scope install of `windsurf` (global_only) MUST be rejected!
        ws_proj = self.bridge.dispatch(
            proj_dir,
            {"command": "agent_install", "params": {"agent_id": "windsurf", "scope": "project"}},
        )
        assert_true(
            ws_proj.get("ok") is False,
            f"A3 project-scope install of global_only windsurf MUST be rejected: {ws_proj}",
        )
        self.mark_pass("A3", "Project-scope install of global_only `windsurf` rejected cleanly")

        # A4: Installing claude-code with pre-existing CLAUDE.md backs it up under
        # membership-scoped `memberships/<key>/backups/claude-code/` (not legacy profile/backups)
        # and appends the marker block.
        claude_md = proj_dir / "CLAUDE.md"
        orig_claude_txt = "# User Existing CLAUDE Guide\nKeep this custom section untouched.\n"
        claude_md.write_text(orig_claude_txt, encoding="utf-8")

        assert self.profile_data_dir is not None
        memberships_root = self.profile_data_dir / "memberships"
        # Prefer active membership backup dir; fall back to `local` then any u_* key.
        candidate_backup_dirs = [
            memberships_root / "local" / "backups" / "claude-code",
        ]
        if memberships_root.is_dir():
            for child in sorted(memberships_root.iterdir()):
                if child.is_dir() and child.name.startswith("u_"):
                    candidate_backup_dirs.append(child / "backups" / "claude-code")
        # Legacy fallback (pre-membership isolation)
        candidate_backup_dirs.append(self.profile_data_dir / "backups" / "claude-code")

        def _snapshot_backups() -> dict[Path, set[str]]:
            snap: dict[Path, set[str]] = {}
            for d in candidate_backup_dirs:
                snap[d] = set(p.name for p in d.iterdir()) if d.is_dir() else set()
            return snap

        before_backups = _snapshot_backups()

        cc_re = self.bridge.dispatch(
            proj_dir,
            {"command": "agent_install", "params": {"agent_id": "claude-code", "scope": "project"}},
        )
        assert_true(cc_re.get("ok") is True, f"A4 claude-code install with existing CLAUDE.md failed: {cc_re}")
        updated_claude = claude_md.read_text(encoding="utf-8")
        assert_true(
            "Keep this custom section untouched." in updated_claude
            and "<!-- wpmmcc-dev:begin -->" in updated_claude
            and "<!-- wpmmcc-dev:end -->" in updated_claude,
            f"A4 CLAUDE.md missing original content or wpmmcc-dev marker block:\n{updated_claude}",
        )
        backup_dir = next((d for d in candidate_backup_dirs if d.is_dir()), None)
        assert_true(
            backup_dir is not None,
            f"A4 backup directory missing under memberships/*/backups/claude-code or legacy backups/claude-code (tried {candidate_backup_dirs})",
        )
        assert backup_dir is not None
        before_names = before_backups.get(backup_dir, set())
        new_backups = [p for p in backup_dir.iterdir() if p.is_file() and p.name not in before_names]
        # Also accept new files in any candidate dir created during install
        if not new_backups:
            for d in candidate_backup_dirs:
                if not d.is_dir():
                    continue
                prev = before_backups.get(d, set())
                found = [p for p in d.iterdir() if p.is_file() and p.name not in prev]
                if found:
                    backup_dir = d
                    new_backups = found
                    break
        assert_true(
            any("Keep this custom section untouched." in p.read_text(encoding="utf-8", errors="replace") for p in new_backups),
            f"A4 backup of existing CLAUDE.md not found under {backup_dir} (new_backups={[p.name for p in new_backups]})",
        )
        self.mark_pass("A4", f"Installing claude-code backed up existing CLAUDE.md to {backup_dir} & appended wpmmcc-dev marker block cleanly")

        # N-37: Global shared SKILL.md survives when factory-droid is uninstalled globally while cursor remains installed globally!
        fd_in = self.bridge.dispatch(
            None,
            {"command": "agent_install", "params": {"agent_id": "factory-droid", "scope": "global"}},
        )
        assert_true(fd_in.get("ok") is True, f"N-37 global factory-droid install failed: {fd_in}")
        effective_home = (
            Path(str((fd_in.get("data") or {}).get("config_path"))).parent.parent
            if (fd_in.get("data") or {}).get("config_path")
            else self.home_dir
        )
        cur_glob_in = self.bridge.dispatch(
            None,
            {"command": "agent_install", "params": {"agent_id": "cursor", "scope": "global"}},
        )
        assert_true(cur_glob_in.get("ok") is True, f"N-37 global cursor install failed: {cur_glob_in}")
        global_skill = effective_home / ".agents" / "skills" / "wpmmcc-dev" / "SKILL.md"
        try:
            assert_true(global_skill.is_file(), f"N-37 shared global SKILL.md missing at {global_skill}")
            fd_un = self.bridge.dispatch(
                None,
                {"command": "agent_uninstall", "params": {"agent_id": "factory-droid", "scope": "global"}},
            )
            assert_true(fd_un.get("ok") is True, f"N-37 global factory-droid uninstall failed: {fd_un}")
            assert_true(
                global_skill.is_file(),
                f"N-37 uninstalling factory-droid globally deleted shared {global_skill} while cursor remained active!",
            )
        finally:
            # Keep host profile spotless (especially on Windows where dirs::home_dir() resolves user profile)
            self.bridge.dispatch(
                None,
                {"command": "agent_uninstall", "params": {"agent_id": "cursor", "scope": "global"}},
            )
        self.mark_pass("N-37", "Global uninstall of factory-droid preserved shared ~/.agents/skills/wpmmcc-dev/SKILL.md while cursor remained installed")

        # N-38: claude-code & codebuddy share `.mcp.json` via distinct server keys (`wpmmcc-dev` vs `wpmmcc-dev-codebuddy`)
        n38_dir = self.tmp_root / "n38-codebuddy-proj"
        rc_n38, env_n38, _ = self.run_cli(["init", "--dir", str(n38_dir), "--name", "N38 Shared MCP App", "--project-type", "web"])
        assert_true(rc_n38 == 0 and env_n38.get("ok") is True, f"N-38 init failed: {env_n38}")
        cc_n38 = self.bridge.dispatch(
            n38_dir,
            {"command": "agent_install", "params": {"agent_id": "claude-code", "scope": "project"}},
        )
        cb_n38 = self.bridge.dispatch(
            n38_dir,
            {"command": "agent_install", "params": {"agent_id": "codebuddy", "scope": "project"}},
        )
        assert_true(cc_n38.get("ok") is True and cb_n38.get("ok") is True, f"N-38 install claude-code/codebuddy failed: {cc_n38} {cb_n38}")
        mcp_json_path = n38_dir / ".mcp.json"
        mcp_both = json.loads(mcp_json_path.read_text(encoding="utf-8"))
        assert_true(
            "wpmmcc-dev" in mcp_both.get("mcpServers", {})
            and "wpmmcc-dev-codebuddy" in mcp_both.get("mcpServers", {}),
            f"N-38 expected both wpmmcc-dev and wpmmcc-dev-codebuddy in .mcp.json: {mcp_both}",
        )
        cc_n38_un = self.bridge.dispatch(
            n38_dir,
            {"command": "agent_uninstall", "params": {"agent_id": "claude-code", "scope": "project"}},
        )
        assert_true(cc_n38_un.get("ok") is True, f"N-38 uninstall claude-code failed: {cc_n38_un}")
        mcp_after = json.loads(mcp_json_path.read_text(encoding="utf-8"))
        assert_true(
            "wpmmcc-dev" not in mcp_after.get("mcpServers", {})
            and "wpmmcc-dev-codebuddy" in mcp_after.get("mcpServers", {}),
            f"N-38 uninstalling claude-code clobbered wpmmcc-dev-codebuddy in .mcp.json: {mcp_after}",
        )
        self.mark_pass("N-38", "Shared .mcp.json isolated claude-code (`wpmmcc-dev`) & codebuddy (`wpmmcc-dev-codebuddy`) across install/uninstall")

        # N-39: Global install of project-only `vscode` MUST be rejected and NEVER create `.vscode/mcp.json` in CWD!
        cwd_vsc_existed = (Path.cwd() / ".vscode" / "mcp.json").exists()
        n39_dir = self.tmp_root / "n39-vscode-global"
        n39_dir.mkdir(parents=True, exist_ok=True)
        for target_pdir in (None, n39_dir):
            vsc_glob = self.bridge.dispatch(
                target_pdir,
                {"command": "agent_install", "params": {"agent_id": "vscode", "scope": "global"}},
            )
            assert_true(
                vsc_glob.get("ok") is False,
                f"N-39 global install of project-only vscode MUST be rejected: {vsc_glob}",
            )
        assert_true(not (n39_dir / ".vscode" / "mcp.json").exists(), "N-39 wrongly created .vscode/mcp.json in project dir")
        if not cwd_vsc_existed:
            assert_true(
                not (Path.cwd() / ".vscode" / "mcp.json").exists(),
                "N-39 global vscode install leaked .vscode/mcp.json into CWD!",
            )
        self.mark_pass("N-39", "Global install of project-only `vscode` rejected cleanly with zero .vscode/mcp.json created in CWD")

    # ------------------------------------------------------------------
    # Section 6: Cloud API Billing, Refund Hardening, Strict Template Scan & Account Deletion (R-10 + 0008/R4-16, R-11, R4-15, IL-06, S1–S3, N-40, N-42)
    # ------------------------------------------------------------------
    def test_06_cloud_api_billing_and_account_deletion(self) -> None:
        log("\n[Section 6/6] Cloud API Billing, Refund Hardening, Strict Template Scan & Account Deletion (R-10 + 0008/R4-16, R-11, R4-15, IL-06, S1–S3, N-40, N-42)")

        # Tiny mock Stripe Checkout Sessions + Refunds API server so checkout & N-42 admin refund retries run live
        stripe_refund_state: dict[str, Any] = {"mode": 0, "idem_keys": []}

        class MockStripeHandler(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, fmt: str, *a: Any) -> None:
                pass

            def do_POST(self) -> None:
                length = int(self.headers.get("Content-Length", "0") or "0")
                if length > 0:
                    self.rfile.read(length)
                if self.path == "/v1/checkout/sessions":
                    sid = f"cs_test_{secrets.token_hex(6)}"
                    out = json.dumps({"id": sid, "url": f"http://127.0.0.1/mock-checkout/{sid}"}).encode("utf-8")
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(out)))
                    self.send_header("Connection", "close")
                    self.end_headers()
                    self.wfile.write(out)
                    return
                if self.path == "/v1/refunds":
                    stripe_refund_state["idem_keys"].append(self.headers.get("Idempotency-Key", ""))
                    mode = int(stripe_refund_state["mode"])
                    if mode == 0:
                        out = json.dumps({"id": "re_n42_sync_fail_1", "status": "failed"}).encode("utf-8")
                        self.send_response(200)
                    elif mode == 1:
                        out = json.dumps({"id": "re_n42_pend_2", "status": "pending"}).encode("utf-8")
                        self.send_response(200)
                    else:
                        out = json.dumps({"id": "re_n42_ok_3", "status": "succeeded"}).encode("utf-8")
                        self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(out)))
                    self.send_header("Connection", "close")
                    self.end_headers()
                    self.wfile.write(out)
                    return
                self.send_response(404)
                self.send_header("Content-Length", "2")
                self.send_header("Connection", "close")
                self.end_headers()
                self.wfile.write(b"{}")

        stripe_port = reserve_port()
        stripe_srv = FastLoopbackHTTPServer(("127.0.0.1", stripe_port), MockStripeHandler)
        self.servers.append(stripe_srv)
        threading.Thread(target=stripe_srv.serve_forever, daemon=True).start()

        cloud_port = reserve_port()
        cloud_url = f"http://127.0.0.1:{cloud_port}"
        cloud_data = self.tmp_root / "cloud-e2e-data"
        cloud_data.mkdir(parents=True, exist_ok=True)

        cloud_proc = subprocess.Popen(
            [
                str(self.cloud_bin),
                "--listen", f"127.0.0.1:{cloud_port}",
                "--data-dir", str(cloud_data),
                "--billing-hmac-secret", BILLING_SECRET,
                "--internal-hmac-secret", INTERNAL_SECRET,
                "--cdn-hmac-secret", CDN_SECRET,
                "--admin-secret", ADMIN_SECRET,
            ],
            env=clean_env(
                self.home_dir,
                {
                    "WPMMCC_RATE_LIMIT_PER_MIN": "1200",
                    "WPMMCC_STRIPE_SECRET_KEY": STRIPE_SECRET_KEY,
                    "WPMMCC_STRIPE_API_BASE": f"http://127.0.0.1:{stripe_port}",
                    "WPMMCC_STRIPE_WEBHOOK_SECRET": STRIPE_WEBHOOK_SECRET,
                },
            ),
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        self.procs.append(cloud_proc)
        for stream in (cloud_proc.stdout, cloud_proc.stderr):
            if stream is not None:
                threading.Thread(target=lambda s=stream: s.read(), daemon=True).start()

        deadline = time.monotonic() + 20.0
        while time.monotonic() < deadline:
            if cloud_proc.poll() is not None:
                raise RuntimeError(f"wpmmcc-cloud-api exited early (rc={cloud_proc.returncode})")
            try:
                st_h, _ = http_json(f"{cloud_url}/health", timeout=2.0)
                if st_h == 200:
                    break
            except Exception:
                pass
            time.sleep(0.2)
        else:
            raise TimeoutError(f"wpmmcc-cloud-api failed to become healthy at {cloud_url}")

        def _register_and_pay(email: str, password: str = "Passw0rd!2026") -> tuple[str, str, str, str]:
            st_r, reg = http_json(
                f"{cloud_url}/v1/auth/register",
                method="POST",
                json_body={"email": email, "password": password, "device_id": f"dev-{email.split('@')[0]}"},
            )
            assert_true(st_r == 200 and reg.get("ok"), f"register {email} failed: {st_r} {reg}")
            uid = str(reg["user_id"])
            tok = str(reg["access_token"])
            st_c, chk = http_json(
                f"{cloud_url}/v1/billing/checkout",
                method="POST",
                token=tok,
                json_body={"sku": "membership_annual_15usd", "provider": "stripe"},
            )
            assert_true(st_c == 200 and chk.get("order_id"), f"checkout {email} failed: {st_c} {chk}")
            oid = str(chk["order_id"])
            pi = f"pi_beg_{oid}"
            ev_body = json.dumps(
                {
                    "id": f"evt_paid_{oid}",
                    "type": "checkout.session.completed",
                    "data": {
                        "object": {
                            "id": f"cs_test_{oid}",
                            "payment_intent": pi,
                            "payment_status": "paid",
                            "amount_total": 1500,
                            "currency": "usd",
                            "client_reference_id": oid,
                            "metadata": {"order_id": oid},
                        }
                    },
                }
            ).encode("utf-8")
            st_w, wh = http_json(
                f"{cloud_url}/v1/billing/webhook/stripe",
                method="POST",
                raw_body=ev_body,
                headers=stripe_sign_hdr(STRIPE_WEBHOOK_SECRET, int(time.time()), ev_body),
            )
            assert_true(st_w == 200 and wh.get("activated") is True, f"Stripe settle {oid} failed: {st_w} {wh}")
            return uid, tok, oid, pi

        # S1: Owner deletes account -> shared project key_epoch increments & owner's public_key_b64 disappears
        owner_uid, owner_tok, _, _ = _register_and_pay("s1-owner@beginner.test")
        collab_uid, collab_tok, _, _ = _register_and_pay("s1-collab@beginner.test")

        st_sp, sp = http_json(
            f"{cloud_url}/v1/shared-projects",
            method="POST",
            token=owner_tok,
            json_body={"name": "S1 Beginner Shared Space"},
        )
        assert_true(st_sp == 200 and sp.get("key_epoch") == 1, f"S1 create shared project failed: {st_sp} {sp}")
        sp_id = str(sp["shared_project_id"])

        # K29: Direct POST /members MUST return 410 Gone; use invitation + invitee acceptance flow
        st_gone, _ = http_json(
            f"{cloud_url}/v1/shared-projects/{sp_id}/members",
            method="POST",
            token=owner_tok,
            json_body={"email_or_id": "s1-collab@beginner.test"},
        )
        assert_true(st_gone == 410, f"S1 K29 expected 410 Gone for direct POST /members, got {st_gone}")
        st_inv, inv_r = http_json(
            f"{cloud_url}/v1/shared-projects/{sp_id}/invitations",
            method="POST",
            token=owner_tok,
            json_body={"email_or_id": "s1-collab@beginner.test"},
        )
        assert_true(st_inv == 200 and inv_r.get("ok"), f"S1 invite member B failed: {st_inv} {inv_r}")
        st_in, inbox = http_json(f"{cloud_url}/v1/shared-projects/invitations", token=collab_tok)
        assert_true(st_in == 200, f"S1 list collab invitations failed: {st_in} {inbox}")
        inv_s1 = next(
            (i for i in inbox.get("invitations", []) if i.get("shared_project_id") == sp_id and i.get("status") == "pending"),
            None,
        )
        assert_true(inv_s1 is not None, f"S1 pending invitation missing for {sp_id}: {inbox}")
        st_add, add_r = http_json(
            f"{cloud_url}/v1/shared-projects/invitations/{inv_s1['invitation_id']}/accept",
            method="POST",
            token=collab_tok,
        )
        assert_true(st_add == 200 and add_r.get("ok"), f"S1 accept member B invitation failed: {st_add} {add_r}")

        owner_pub = "OWNER_ED25519_PUBKEY_S1_E2E=="
        collab_pub = "COLLAB_ED25519_PUBKEY_S1_E2E=="
        for tok, nid, pub in (
            (owner_tok, "node-owner-s1", owner_pub),
            (collab_tok, "node-collab-s1", collab_pub),
        ):
            st_rdz, _ = http_json(
                f"{cloud_url}/v1/shared-projects/{sp_id}/rendezvous",
                method="POST",
                token=tok,
                json_body={"node_id": nid, "direct_addrs": ["192.168.10.2:9000"], "public_key_b64": pub},
            )
            assert_true(st_rdz == 200, f"S1 rendezvous failed for {nid}: {st_rdz}")

        st_mb1, mb1 = http_json(f"{cloud_url}/v1/shared-projects/{sp_id}/members", token=collab_tok)
        assert_true(
            st_mb1 == 200
            and mb1.get("key_epoch") == 1
            and any(m.get("public_key_b64") == owner_pub for m in mb1.get("members", [])),
            f"S1 pre-delete member list unexpected: {mb1}",
        )

        st_del, del_r = http_json(
            f"{cloud_url}/v1/account",
            method="DELETE",
            token=owner_tok,
            json_body={"password": "Passw0rd!2026", "confirm": "DELETE"},
        )
        assert_true(st_del == 200 and del_r.get("ok") is True, f"S1 owner account deletion failed: {st_del} {del_r}")

        st_mb2, mb2 = http_json(f"{cloud_url}/v1/shared-projects/{sp_id}/members", token=collab_tok)
        members_after = mb2.get("members", [])
        assert_true(
            st_mb2 == 200
            and mb2.get("key_epoch") == 2
            and len(members_after) == 1
            and members_after[0].get("user_id") == collab_uid
            and not any(m.get("user_id") == owner_uid or m.get("public_key_b64") == owner_pub for m in members_after),
            f"S1 after owner delete expected key_epoch=2 & owner pubkey removed: {mb2}",
        )
        self.mark_pass("S1", "Owner account deletion incremented shared project key_epoch (1 -> 2) & revoked owner's public_key_b64")

        # S2: Late paid Stripe webhook for deleted user MUST NOT reactivate membership
        s2_uid, s2_tok, _, _ = _register_and_pay("s2-deleted@beginner.test")
        st_c2, chk2 = http_json(
            f"{cloud_url}/v1/billing/checkout",
            method="POST",
            token=s2_tok,
            json_body={"sku": "membership_annual_15usd", "provider": "stripe"},
        )
        assert_true(st_c2 == 200 and chk2.get("order_id"), f"S2 pending checkout failed: {st_c2} {chk2}")
        s2_ord = str(chk2["order_id"])

        st_d2, _ = http_json(
            f"{cloud_url}/v1/account",
            method="DELETE",
            token=s2_tok,
            json_body={"password": "Passw0rd!2026", "confirm": "DELETE"},
        )
        assert_true(st_d2 == 200, f"S2 account deletion failed: {st_d2}")

        late_ev = json.dumps(
            {
                "id": f"evt_s2_late_{s2_ord}",
                "type": "checkout.session.completed",
                "data": {
                    "object": {
                        "id": f"cs_s2_late_{s2_ord}",
                        "payment_intent": f"pi_s2_late_{s2_ord}",
                        "payment_status": "paid",
                        "amount_total": 1500,
                        "currency": "usd",
                        "metadata": {"order_id": s2_ord},
                    }
                },
            }
        ).encode("utf-8")
        st_l2, l2 = http_json(
            f"{cloud_url}/v1/billing/webhook/stripe",
            method="POST",
            raw_body=late_ev,
            headers=stripe_sign_hdr(STRIPE_WEBHOOK_SECRET, int(time.time()), late_ev),
        )
        assert_true(st_l2 == 200 and l2.get("activated") is False, f"S2 late webhook MUST not reactivate deleted user: {st_l2} {l2}")
        con_s2 = sqlite3.connect(str(cloud_data / "cloud.sqlite"))
        active_grants = con_s2.execute(
            "SELECT COUNT(*) FROM membership_grants WHERE user_id = ? AND status = 'active'",
            (s2_uid,),
        ).fetchone()[0]
        con_s2.close()
        assert_true(active_grants == 0, f"S2 deleted user wrongly received active membership_grants={active_grants}")
        self.mark_pass("S2", "Late paid Stripe webhook for deleted account reconciled order without reactivating membership (activated=false)")

        # S3: Paid order marked `refund_pending` receives Stripe signed `refund.updated` (`status="failed"`) -> reverts to `paid`!
        _, s3_tok, s3_ord, s3_pi = _register_and_pay("s3-refund@beginner.test")
        con_s3 = sqlite3.connect(str(cloud_data / "cloud.sqlite"))
        con_s3.execute(
            "UPDATE billing_orders SET status = 'refund_pending', refund_channel_status = 'pending', refund_provider_id = 're_s3_fail_1' WHERE order_id = ?",
            (s3_ord,),
        )
        con_s3.commit()
        con_s3.close()

        fail_ev = json.dumps(
            {
                "id": f"evt_s3_fail_{s3_ord}",
                "type": "refund.updated",
                "data": {
                    "object": {
                        "id": "re_s3_fail_1",
                        "status": "failed",
                        "amount": 1500,
                        "payment_intent": s3_pi,
                    }
                },
            }
        ).encode("utf-8")
        st_f3, f3 = http_json(
            f"{cloud_url}/v1/billing/webhook/stripe",
            method="POST",
            raw_body=fail_ev,
            headers=stripe_sign_hdr(STRIPE_WEBHOOK_SECRET, int(time.time()), fail_ev),
        )
        assert_true(
            st_f3 == 200
            and f3.get("action") == "refund_failed_reverted"
            and f3.get("reverted") is True
            and f3.get("order_id") == s3_ord,
            f"S3 refund.updated(failed) unexpected response: {st_f3} {f3}",
        )
        con_chk = sqlite3.connect(str(cloud_data / "cloud.sqlite"))
        ord_row = con_chk.execute(
            "SELECT status, refund_channel_status FROM billing_orders WHERE order_id = ?",
            (s3_ord,),
        ).fetchone()
        con_chk.close()
        assert_true(ord_row == ("paid", "failed"), f"S3 order did not revert to status='paid': {ord_row}")
        st_me3, me3 = http_json(f"{cloud_url}/v1/me", token=s3_tok)
        assert_true(st_me3 == 200 and me3.get("is_paid_member") is True, f"S3 membership should remain active: {me3}")
        self.mark_pass("S3", "Stripe refund.updated(status=failed) cleanly reverted refund_pending -> paid while keeping membership active")

        # N-40: Stale Stripe `refund.updated(status='failed', id='re_old_1')` MUST NOT revert active `refund_pending` order bound to `re_new_2`!
        _, _, n40_ord, n40_pi = _register_and_pay("n40-stale-refund@beginner.test")
        con_n40 = sqlite3.connect(str(cloud_data / "cloud.sqlite"))
        con_n40.execute(
            "UPDATE billing_orders SET status = 'refund_pending', refund_channel_status = 'pending', refund_provider_id = 're_new_2' WHERE order_id = ?",
            (n40_ord,),
        )
        con_n40.commit()
        con_n40.close()

        stale_fail_ev = json.dumps(
            {
                "id": f"evt_n40_stale_{n40_ord}",
                "type": "refund.updated",
                "data": {
                    "object": {
                        "id": "re_old_1",
                        "status": "failed",
                        "amount": 1500,
                        "payment_intent": n40_pi,
                    }
                },
            }
        ).encode("utf-8")
        st_n40, r_n40 = http_json(
            f"{cloud_url}/v1/billing/webhook/stripe",
            method="POST",
            raw_body=stale_fail_ev,
            headers=stripe_sign_hdr(STRIPE_WEBHOOK_SECRET, int(time.time()), stale_fail_ev),
        )
        assert_true(
            st_n40 == 200
            and r_n40.get("action") == "refund_failed_reverted"
            and r_n40.get("reverted") is False,
            f"N-40 stale refund.updated(id=re_old_1) MUST NOT revert order bound to re_new_2: {st_n40} {r_n40}",
        )
        con_n40_chk = sqlite3.connect(str(cloud_data / "cloud.sqlite"))
        n40_row = con_n40_chk.execute(
            "SELECT status, refund_channel_status, refund_provider_id FROM billing_orders WHERE order_id = ?",
            (n40_ord,),
        ).fetchone()
        con_n40_chk.close()
        assert_true(
            n40_row == ("refund_pending", "pending", "re_new_2"),
            f"N-40 order row was wrongly mutated by stale refund failure: {n40_row}",
        )
        self.mark_pass("N-40", "Stale Stripe refund.updated(id=re_old_1, status=failed) returned reverted=False and kept order refund_pending with re_new_2")

        # R4-15: While Attempt R2 is in `refund_pending` with `refund_provider_id = NULL` and `refund_attempt_id = 'ratt_r2'`,
        # a first-time late Stripe `refund.updated(id='re_old_first', status='failed')` WITHOUT R2's `refund_attempt_id`
        # MUST return `reverted=False` and leave R2 safely in `refund_pending`!
        _, _, r415_ord, r415_pi = _register_and_pay("r415-attempt-corr@beginner.test")
        con_r415 = sqlite3.connect(str(cloud_data / "cloud.sqlite"))
        con_r415.execute(
            "UPDATE billing_orders SET status = 'refund_pending', refund_channel_status = 'pending', "
            "refund_provider_id = NULL, refund_attempt_id = 'ratt_r2' WHERE order_id = ?",
            (r415_ord,),
        )
        con_r415.commit()
        con_r415.close()

        r415_old_ev = json.dumps(
            {
                "id": f"evt_r415_old_first_{r415_ord}",
                "type": "refund.updated",
                "data": {
                    "object": {
                        "id": "re_old_first",
                        "status": "failed",
                        "amount": 1500,
                        "payment_intent": r415_pi,
                    }
                },
            }
        ).encode("utf-8")
        st_415, res_415 = http_json(
            f"{cloud_url}/v1/billing/webhook/stripe",
            method="POST",
            raw_body=r415_old_ev,
            headers=stripe_sign_hdr(STRIPE_WEBHOOK_SECRET, int(time.time()), r415_old_ev),
        )
        assert_true(
            st_415 == 200
            and res_415.get("action") == "refund_failed_reverted"
            and res_415.get("reverted") is False,
            f"R4-15 first-time late refund.updated(id=re_old_first) without R2 refund_attempt_id MUST return reverted=False: {st_415} {res_415}",
        )
        con_r415_chk = sqlite3.connect(str(cloud_data / "cloud.sqlite"))
        r415_row = con_r415_chk.execute(
            "SELECT status, refund_provider_id, refund_attempt_id FROM billing_orders WHERE order_id = ?",
            (r415_ord,),
        ).fetchone()
        con_r415_chk.close()
        assert_true(
            r415_row == ("refund_pending", None, "ratt_r2"),
            f"R4-15 R2 order row mutated unexpectedly: {r415_row}",
        )
        self.mark_pass("R4-15", "Late Stripe refund.updated(id=re_old_first, status=failed) without R2 refund_attempt_id returned reverted=False and kept R2 in refund_pending")

        # IL-06: Cloud template upload rejects raw non-ZSTD bytes AND rejects `.tplpkg` with invalid `workspace.toml` (400 Bad Request)
        st_raw_up, resp_raw_up = http_json(
            f"{cloud_url}/v1/templates/upload",
            method="POST",
            token=s3_tok,
            raw_body=b"PLAIN_NON_ZSTD_BYTES_IL06",
            headers={
                "Content-Type": "application/octet-stream",
                "X-Template-Slug": "il06-raw-bytes",
                "X-Template-Name": "IL06 Raw Bytes",
                "X-Template-Profile": "web",
                "X-Template-Visibility": "free_public",
                "X-Template-Version": "1.0.0",
            },
        )
        assert_true(
            st_raw_up == 400,
            f"IL-06 raw non-ZSTD upload expected 400 Bad Request, got {st_raw_up}: {resp_raw_up}",
        )

        il06_bad_ws_pkg = build_tplpkg_bytes(
            manifest={"profile": "web", "template_id": "il06-bad-ws", "version": "1.0.0"},
            scaffold_files={
                "wpmmcc.json": '{"schema_version":"1.0","profile":"web"}',
                "workspace.toml": "THIS IS NOT VALID TOML = = =\n",
                "AGENTS.md": "# AGENTS\n",
                "standards/constitution.md": "# Constitution\n",
            },
        )
        st_bad_ws, resp_bad_ws = http_json(
            f"{cloud_url}/v1/templates/upload",
            method="POST",
            token=s3_tok,
            raw_body=il06_bad_ws_pkg,
            headers={
                "Content-Type": "application/octet-stream",
                "X-Template-Slug": "il06-bad-ws",
                "X-Template-Name": "IL06 Bad Workspace",
                "X-Template-Profile": "web",
                "X-Template-Visibility": "free_public",
                "X-Template-Version": "1.0.0",
            },
        )
        assert_true(
            st_bad_ws == 400,
            f"IL-06 .tplpkg with invalid workspace.toml expected 400 Bad Request, got {st_bad_ws}: {resp_bad_ws}",
        )
        self.mark_pass("IL-06", "Cloud /v1/templates/upload rejected raw non-ZSTD bytes & .tplpkg with invalid workspace.toml (400 Bad Request)")

        # N-42: Admin refund retry after failure/cancel MUST rotate Idempotency-Key across attempts
        _, _, n42_ord, n42_pi = _register_and_pay("n42-retry-idem@beginner.test")
        stripe_refund_state["mode"] = 0
        stripe_refund_state["idem_keys"].clear()
        st_a1, a1 = http_json(
            f"{cloud_url}/v1/admin/orders/{n42_ord}/refund",
            method="POST",
            json_body={"reason": "n42 attempt 1"},
            headers={"X-Admin-Secret": ADMIN_SECRET},
        )
        assert_true(
            st_a1 == 502 and a1.get("refund_request_id") == f"ref_{n42_ord}",
            f"N-42 attempt 1 expected 502 with ref_{n42_ord}: {st_a1} {a1}",
        )
        key1 = str(a1["refund_request_id"])

        stripe_refund_state["mode"] = 1
        st_a2, a2 = http_json(
            f"{cloud_url}/v1/admin/orders/{n42_ord}/refund",
            method="POST",
            json_body={"reason": "n42 attempt 2"},
            headers={"X-Admin-Secret": ADMIN_SECRET},
        )
        key2 = str(a2.get("refund_request_id", ""))
        assert_true(
            st_a2 == 202 and bool(key2) and key2 != key1,
            f"N-42 attempt 2 after failure MUST rotate refund_request_id != {key1}: {st_a2} {a2}",
        )

        # Async cancel reverts `re_n42_pend_2` -> next attempt must rotate again and succeed!
        n42_cancel_ev = json.dumps(
            {
                "id": f"evt_n42_cancel_{n42_ord}",
                "type": "refund.updated",
                "data": {
                    "object": {
                        "id": "re_n42_pend_2",
                        "status": "canceled",
                        "amount": 1500,
                        "payment_intent": n42_pi,
                    }
                },
            }
        ).encode("utf-8")
        st_nc, r_nc = http_json(
            f"{cloud_url}/v1/billing/webhook/stripe",
            method="POST",
            raw_body=n42_cancel_ev,
            headers=stripe_sign_hdr(STRIPE_WEBHOOK_SECRET, int(time.time()), n42_cancel_ev),
        )
        assert_true(st_nc == 200 and r_nc.get("reverted") is True, f"N-42 cancel webhook failed: {st_nc} {r_nc}")

        stripe_refund_state["mode"] = 2
        st_a3, a3 = http_json(
            f"{cloud_url}/v1/admin/orders/{n42_ord}/refund",
            method="POST",
            json_body={"reason": "n42 attempt 3"},
            headers={"X-Admin-Secret": ADMIN_SECRET},
        )
        key3 = str(a3.get("refund_request_id", ""))
        assert_true(
            st_a3 == 200
            and bool(key3)
            and len({key1, key2, key3}) == 3
            and len(set(stripe_refund_state["idem_keys"])) == 3,
            f"N-42 attempt 3 after async cancel MUST rotate Idempotency-Key again: st={st_a3} a3={a3} keys={stripe_refund_state['idem_keys']}",
        )
        self.mark_pass("N-42", "Admin refund retries after failure & async cancel rotated distinct Stripe Idempotency-Keys cleanly")

        # R-11: Legacy unprefixed cumulative refund key (`stripe_evt:*`) + itemized `refund.updated` MUST NOT double-count!
        _, r11_tok, r11_ord, r11_pi = _register_and_pay("r11-mixed@beginner.test")
        con_r11 = sqlite3.connect(str(cloud_data / "cloud.sqlite"))
        now_iso = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        con_r11.execute(
            "INSERT INTO billing_refund_events (refund_key, order_id, amount_cents, created_at) VALUES (?, ?, ?, ?)",
            (f"stripe_evt:legacy_{r11_ord}", r11_ord, 800, now_iso),
        )
        con_r11.commit()
        con_r11.close()

        ref_800 = json.dumps(
            {
                "id": f"evt_r11_item1_{r11_ord}",
                "type": "refund.updated",
                "data": {
                    "object": {
                        "id": f"re_r11_1_{r11_ord}",
                        "status": "succeeded",
                        "amount": 800,
                        "payment_intent": r11_pi,
                    }
                },
            }
        ).encode("utf-8")
        st_r1, r1 = http_json(
            f"{cloud_url}/v1/billing/webhook/stripe",
            method="POST",
            raw_body=ref_800,
            headers=stripe_sign_hdr(STRIPE_WEBHOOK_SECRET, int(time.time()), ref_800),
        )
        assert_true(
            st_r1 == 200 and r1.get("action") == "partially_refunded",
            f"R-11 legacy cumulative + 800c itemized refund wrongly double-counted: {st_r1} {r1}",
        )
        st_me_r1, me_r1 = http_json(f"{cloud_url}/v1/me", token=r11_tok)
        assert_true(st_me_r1 == 200 and me_r1.get("is_paid_member") is True, f"R-11 partial refund wrongly revoked membership: {me_r1}")

        ref_700 = json.dumps(
            {
                "id": f"evt_r11_item2_{r11_ord}",
                "type": "refund.updated",
                "data": {
                    "object": {
                        "id": f"re_r11_2_{r11_ord}",
                        "status": "succeeded",
                        "amount": 700,
                        "payment_intent": r11_pi,
                    }
                },
            }
        ).encode("utf-8")
        st_r2, r2 = http_json(
            f"{cloud_url}/v1/billing/webhook/stripe",
            method="POST",
            raw_body=ref_700,
            headers=stripe_sign_hdr(STRIPE_WEBHOOK_SECRET, int(time.time()), ref_700),
        )
        assert_true(st_r2 == 200 and r2.get("action") == "refunded", f"R-11 second 700c refund failed to complete full refund: {st_r2} {r2}")
        st_me_r2, me_r2 = http_json(f"{cloud_url}/v1/me", token=r11_tok)
        assert_true(st_me_r2 == 200 and me_r2.get("is_paid_member") is False, f"R-11 full refund failed to revoke membership: {me_r2}")
        self.mark_pass("R-11", "Legacy unprefixed stripe_evt:* cumulative refund + itemized refund.updated did not double-count (800->partial, +700->refunded)")

        # R-10: Multi-order legacy backfill user (2 annual orders, 730d combined) — refunding 1 order deducts 365d & preserves remaining membership!
        r10_uid, r10_tok, r10_ord1, r10_pi1 = _register_and_pay("r10-multi@beginner.test")
        st_c_r10, chk_r10 = http_json(
            f"{cloud_url}/v1/billing/checkout",
            method="POST",
            token=r10_tok,
            json_body={"sku": "membership_annual_15usd", "provider": "stripe"},
        )
        assert_true(st_c_r10 == 200 and chk_r10.get("order_id"), f"R-10 second checkout failed: {st_c_r10} {chk_r10}")
        r10_ord2 = str(chk_r10["order_id"])
        r10_pi2 = f"pi_beg_{r10_ord2}"
        ev_r10_2 = json.dumps(
            {
                "id": f"evt_paid_{r10_ord2}",
                "type": "checkout.session.completed",
                "data": {
                    "object": {
                        "id": f"cs_test_{r10_ord2}",
                        "payment_intent": r10_pi2,
                        "payment_status": "paid",
                        "amount_total": 1500,
                        "currency": "usd",
                        "client_reference_id": r10_ord2,
                        "metadata": {"order_id": r10_ord2},
                    }
                },
            }
        ).encode("utf-8")
        st_w10, w10 = http_json(
            f"{cloud_url}/v1/billing/webhook/stripe",
            method="POST",
            raw_body=ev_r10_2,
            headers=stripe_sign_hdr(STRIPE_WEBHOOK_SECRET, int(time.time()), ev_r10_2),
        )
        assert_true(st_w10 == 200 and w10.get("activated") is True, f"R-10 settle second order failed: {st_w10} {w10}")

        # R-10 historical repair (0008 parity): Seed a second user with 2 legacy annual orders (`ord_1`='paid', `ord_2`='refunded')
        # and a pre-bug `mgr_legacy_<uid>` still active with days=730, included_bytes=2TB -> verify startup reconciliation!
        hist_uid, hist_tok, hist_ord1, _ = _register_and_pay("r10-hist-repair@beginner.test")
        st_hc, hchk = http_json(
            f"{cloud_url}/v1/billing/checkout",
            method="POST",
            token=hist_tok,
            json_body={"sku": "membership_annual_15usd", "provider": "stripe"},
        )
        assert_true(st_hc == 200 and hchk.get("order_id"), f"R-10-HIST second checkout failed: {st_hc} {hchk}")
        hist_ord2 = str(hchk["order_id"])
        ev_hist2 = json.dumps(
            {
                "id": f"evt_paid_{hist_ord2}",
                "type": "checkout.session.completed",
                "data": {
                    "object": {
                        "id": f"cs_test_{hist_ord2}",
                        "payment_intent": f"pi_beg_{hist_ord2}",
                        "payment_status": "paid",
                        "amount_total": 1500,
                        "currency": "usd",
                        "client_reference_id": hist_ord2,
                        "metadata": {"order_id": hist_ord2},
                    }
                },
            }
        ).encode("utf-8")
        st_hw, hw = http_json(
            f"{cloud_url}/v1/billing/webhook/stripe",
            method="POST",
            raw_body=ev_hist2,
            headers=stripe_sign_hdr(STRIPE_WEBHOOK_SECRET, int(time.time()), ev_hist2),
        )
        assert_true(st_hw == 200 and hw.get("activated") is True, f"R-10-HIST settle second order failed: {st_hw} {hw}")

        # Convert r10_uid's grants into a pre-0006/0007 over-bound single legacy grant (730d linked to ord2)
        # AND convert hist_uid into a pre-0008 historically corrupted legacy grant (ord_1=paid, ord_2=refunded, still 730d / 2TB active),
        # AND seed R4-16 edge cases (35d remaining, naturally expired 10d, consumed revoked topup) after clearing the one-shot 0008 migration marker!
        stop_proc(cloud_proc)
        one_tb = 1_099_511_627_776
        half_tb = one_tb // 2
        consumed_1_5tb = one_tb + half_tb
        now_dt = datetime.now(timezone.utc)
        now_rfc = now_dt.strftime("%Y-%m-%dT%H:%M:%SZ")
        earlier_rfc = (now_dt - timedelta(days=15)).strftime("%Y-%m-%dT%H:%M:%SZ")
        granted_30d_ago_rfc = (now_dt - timedelta(days=30)).strftime("%Y-%m-%dT%H:%M:%SZ")
        exp_35_rfc = (now_dt + timedelta(days=35)).strftime("%Y-%m-%dT%H:%M:%SZ")
        exp_past_rfc = (now_dt - timedelta(days=20)).strftime("%Y-%m-%dT%H:%M:%SZ")

        con_r10 = sqlite3.connect(str(cloud_data / "cloud.sqlite"))
        con_r10.execute("DELETE FROM membership_grants WHERE user_id = ?", (r10_uid,))
        con_r10.execute(
            "INSERT INTO membership_grants (grant_id, user_id, order_id, days, included_bytes, included_remaining_bytes, status, granted_at, revoked_at) "
            "VALUES (?, ?, ?, 730, ?, ?, 'active', ?, NULL)",
            (f"mgr_legacy_{r10_uid}", r10_uid, r10_ord2, 2 * one_tb, 2 * one_tb, now_iso),
        )
        con_r10.execute("UPDATE billing_orders SET status = 'refunded' WHERE order_id = ?", (hist_ord2,))
        con_r10.execute("DELETE FROM membership_grants WHERE user_id = ?", (hist_uid,))
        con_r10.execute(
            "INSERT INTO membership_grants (grant_id, user_id, order_id, days, included_bytes, included_remaining_bytes, status, granted_at, revoked_at) "
            "VALUES (?, ?, NULL, 730, ?, ?, 'active', ?, NULL)",
            (f"mgr_legacy_{hist_uid}", hist_uid, 2 * one_tb, 2 * one_tb, now_iso),
        )

        # R4-16 edge-case fixtures
        for uid_r, em_r in (
            ("usr_r416_35d", "r416-35d@beginner.test"),
            ("usr_r416_exp", "r416-exp@beginner.test"),
            ("usr_r416_top0", "r416-top0@beginner.test"),
        ):
            con_r10.execute(
                "INSERT INTO users (id, email, password_hash, email_verified, status, role, created_at) "
                "VALUES (?, ?, 'dummy_hash', 1, 'active', 'user', ?)",
                (uid_r, em_r, earlier_rfc),
            )
        # 1) Legitimate 35d remaining legacy grant -> MUST stay 35d
        con_r10.execute(
            "INSERT INTO memberships (user_id, status, expires_at, updated_at) VALUES ('usr_r416_35d', 'active', ?, ?)",
            (exp_35_rfc, now_rfc),
        )
        con_r10.execute(
            "INSERT INTO relay_quotas (user_id, included_remaining_bytes, topup_remaining_bytes, total_used_bytes, updated_at) "
            "VALUES ('usr_r416_35d', ?, 0, 0, ?)",
            (half_tb, now_rfc),
        )
        con_r10.execute(
            "INSERT INTO billing_orders (order_id, user_id, sku, amount_cents, currency, refunded_amount_cents, status, provider, created_at, paid_at) "
            "VALUES ('ord_r416_35_1', 'usr_r416_35d', 'membership_annual_15usd', 1500, 'USD', 0, 'paid', 'sandbox', ?, ?)",
            (earlier_rfc, earlier_rfc),
        )
        con_r10.execute(
            "INSERT INTO billing_orders (order_id, user_id, sku, amount_cents, currency, refunded_amount_cents, status, provider, created_at, paid_at, refunded_at) "
            "VALUES ('ord_r416_35_2', 'usr_r416_35d', 'membership_annual_15usd', 1500, 'USD', 1500, 'refunded', 'sandbox', ?, ?, ?)",
            (now_rfc, now_rfc, now_rfc),
        )
        con_r10.execute(
            "INSERT INTO membership_grants (grant_id, user_id, order_id, days, included_bytes, included_remaining_bytes, status, granted_at, revoked_at) "
            "VALUES ('mgr_legacy_usr_r416_35d', 'usr_r416_35d', NULL, 35, ?, ?, 'active', ?, NULL)",
            (one_tb, half_tb, now_rfc),
        )
        # 2) Naturally expired 10d legacy grant -> MUST stay expired (NOT revived to 365d)
        con_r10.execute(
            "INSERT INTO memberships (user_id, status, expires_at, updated_at) VALUES ('usr_r416_exp', 'expired', ?, ?)",
            (exp_past_rfc, now_rfc),
        )
        con_r10.execute(
            "INSERT INTO billing_orders (order_id, user_id, sku, amount_cents, currency, refunded_amount_cents, status, provider, created_at, paid_at) "
            "VALUES ('ord_r416_exp_1', 'usr_r416_exp', 'membership_annual_15usd', 1500, 'USD', 0, 'paid', 'sandbox', ?, ?)",
            (granted_30d_ago_rfc, granted_30d_ago_rfc),
        )
        con_r10.execute(
            "INSERT INTO billing_orders (order_id, user_id, sku, amount_cents, currency, refunded_amount_cents, status, provider, created_at, paid_at, refunded_at) "
            "VALUES ('ord_r416_exp_2', 'usr_r416_exp', 'membership_annual_15usd', 1500, 'USD', 1500, 'refunded', 'sandbox', ?, ?, ?)",
            (now_rfc, now_rfc, now_rfc),
        )
        con_r10.execute(
            "INSERT INTO membership_grants (grant_id, user_id, order_id, days, included_bytes, included_remaining_bytes, status, granted_at, revoked_at) "
            "VALUES ('mgr_legacy_usr_r416_exp', 'usr_r416_exp', NULL, 10, ?, 0, 'active', ?, NULL)",
            (one_tb, granted_30d_ago_rfc),
        )
        # 3) Consumed revoked topup batch (2TB initial, 1.5TB consumed, 1TB refunded) -> MUST stay revoked & 0 bytes!
        con_r10.execute(
            "INSERT INTO relay_quotas (user_id, included_remaining_bytes, topup_remaining_bytes, total_used_bytes, updated_at) "
            "VALUES ('usr_r416_top0', 0, 0, ?, ?)",
            (consumed_1_5tb, now_rfc),
        )
        con_r10.execute(
            "INSERT INTO billing_orders (order_id, user_id, sku, amount_cents, currency, refunded_amount_cents, status, provider, created_at, paid_at) "
            "VALUES ('ord_r416_top_1', 'usr_r416_top0', 'relay_topup_1tb_3usd', 300, 'USD', 0, 'paid', 'sandbox', ?, ?)",
            (earlier_rfc, earlier_rfc),
        )
        con_r10.execute(
            "INSERT INTO billing_orders (order_id, user_id, sku, amount_cents, currency, refunded_amount_cents, status, provider, created_at, paid_at, refunded_at) "
            "VALUES ('ord_r416_top_2', 'usr_r416_top0', 'relay_topup_1tb_3usd', 300, 'USD', 300, 'refunded', 'sandbox', ?, ?, ?)",
            (now_rfc, now_rfc, now_rfc),
        )
        con_r10.execute(
            "INSERT INTO quota_topup_batches (batch_id, user_id, order_id, initial_bytes, remaining_bytes, consumed_bytes, status, created_at, revoked_at) "
            "VALUES ('bat_legacy_usr_r416_top0', 'usr_r416_top0', NULL, ?, 0, ?, 'revoked', ?, ?)",
            (2 * one_tb, consumed_1_5tb, now_rfc, now_rfc),
        )
        # Clear one-shot 0008 migration marker so restarting `wpmmcc-cloud-api` simulates pre-0008 upgrade!
        con_r10.execute(
            "DELETE FROM cloud_schema_migrations WHERE migration_id = '0008_reconcile_legacy_refund_grants_v2'"
        )
        con_r10.commit()
        con_r10.close()

        cloud_port2 = reserve_port()
        cloud_url2 = f"http://127.0.0.1:{cloud_port2}"
        cloud_proc2 = subprocess.Popen(
            [
                str(self.cloud_bin),
                "--listen", f"127.0.0.1:{cloud_port2}",
                "--data-dir", str(cloud_data),
                "--billing-hmac-secret", BILLING_SECRET,
                "--internal-hmac-secret", INTERNAL_SECRET,
                "--cdn-hmac-secret", CDN_SECRET,
                "--admin-secret", ADMIN_SECRET,
            ],
            env=clean_env(
                self.home_dir,
                {
                    "WPMMCC_RATE_LIMIT_PER_MIN": "1200",
                    "WPMMCC_STRIPE_SECRET_KEY": STRIPE_SECRET_KEY,
                    "WPMMCC_STRIPE_API_BASE": f"http://127.0.0.1:{stripe_port}",
                    "WPMMCC_STRIPE_WEBHOOK_SECRET": STRIPE_WEBHOOK_SECRET,
                },
            ),
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        self.procs.append(cloud_proc2)
        for stream in (cloud_proc2.stdout, cloud_proc2.stderr):
            if stream is not None:
                threading.Thread(target=lambda s=stream: s.read(), daemon=True).start()
        dl2 = time.monotonic() + 20.0
        while time.monotonic() < dl2:
            if cloud_proc2.poll() is not None:
                raise RuntimeError(f"wpmmcc-cloud-api restart for R-10 exited early (rc={cloud_proc2.returncode})")
            try:
                st_h2, _ = http_json(f"{cloud_url2}/health", timeout=2.0)
                if st_h2 == 200:
                    break
            except Exception:
                pass
            time.sleep(0.2)
        else:
            raise TimeoutError("wpmmcc-cloud-api restart for R-10 did not become healthy")

        # Assert R-10 historical repair reconciled `mgr_legacy_<hist_uid>` on startup to days=365, included_bytes=1TB, status='active'
        con_hist_chk = sqlite3.connect(str(cloud_data / "cloud.sqlite"))
        hist_row = con_hist_chk.execute(
            "SELECT status, days, included_bytes, included_remaining_bytes, order_id FROM membership_grants WHERE grant_id = ?",
            (f"mgr_legacy_{hist_uid}",),
        ).fetchone()
        con_hist_chk.close()
        assert_true(
            hist_row == ("active", 365, one_tb, one_tb, hist_ord1),
            f"R-10 historical repair failed to reconcile mgr_legacy_{hist_uid} on startup: got={hist_row} expected=('active', 365, {one_tb}, {one_tb}, {hist_ord1!r})",
        )
        st_hme, hme = http_json(f"{cloud_url2}/v1/me", token=hist_tok)
        assert_true(
            st_hme == 200 and hme.get("is_paid_member") is True and float(hme.get("relay_remaining_gb", 0)) <= 1025.0,
            f"R-10 historical repair /v1/me unexpected after startup reconciliation: {hme}",
        )
        self.mark_pass(
            "R-10-HISTORICAL",
            f"Startup 0008 reconciliation repaired corrupted mgr_legacy_{hist_uid} (730d/2TB -> 365d/1TB active bound to {hist_ord1})",
        )

        # Refund order #2 -> MUST deduct only 365d (order #1's remaining 365d stays active!)
        ref_r10_2 = json.dumps(
            {
                "id": f"evt_r10_ref2_{r10_ord2}",
                "type": "charge.refunded",
                "data": {
                    "object": {
                        "id": f"ch_{r10_ord2}",
                        "payment_intent": r10_pi2,
                        "amount": 1500,
                        "amount_refunded": 1500,
                        "currency": "usd",
                        "refunded": True,
                        "metadata": {"order_id": r10_ord2},
                    }
                },
            }
        ).encode("utf-8")
        st_ref2, ref2 = http_json(
            f"{cloud_url2}/v1/billing/webhook/stripe",
            method="POST",
            raw_body=ref_r10_2,
            headers=stripe_sign_hdr(STRIPE_WEBHOOK_SECRET, int(time.time()), ref_r10_2),
        )
        assert_true(st_ref2 == 200 and ref2.get("action") == "refunded", f"R-10 refund order #2 failed: {st_ref2} {ref2}")
        st_me_mid, me_mid = http_json(f"{cloud_url2}/v1/me", token=r10_tok)
        assert_true(
            st_me_mid == 200 and me_mid.get("is_paid_member") is True,
            f"R-10 refunding 1 of 2 legacy orders wrongly revoked ALL membership: {me_mid}",
        )

        # Refund order #1 -> remaining 365d revoked -> is_paid_member becomes False!
        ref_r10_1 = json.dumps(
            {
                "id": f"evt_r10_ref1_{r10_ord1}",
                "type": "charge.refunded",
                "data": {
                    "object": {
                        "id": f"ch_{r10_ord1}",
                        "payment_intent": r10_pi1,
                        "amount": 1500,
                        "amount_refunded": 1500,
                        "currency": "usd",
                        "refunded": True,
                        "metadata": {"order_id": r10_ord1},
                    }
                },
            }
        ).encode("utf-8")
        st_ref1, ref1 = http_json(
            f"{cloud_url2}/v1/billing/webhook/stripe",
            method="POST",
            raw_body=ref_r10_1,
            headers=stripe_sign_hdr(STRIPE_WEBHOOK_SECRET, int(time.time()), ref_r10_1),
        )
        assert_true(st_ref1 == 200 and ref1.get("action") == "refunded", f"R-10 refund order #1 failed: {st_ref1} {ref1}")
        st_me_end, me_end = http_json(f"{cloud_url2}/v1/me", token=r10_tok)
        assert_true(
            st_me_end == 200 and me_end.get("is_paid_member") is False,
            f"R-10 refunding both legacy orders did not revoke membership: {me_end}",
        )
        self.mark_pass("R-10", "Multi-order legacy backfill refund deducted strictly 365d per order (1st refund preserved membership; 2nd revoked)")

        # R4-16: Verify safe non-destructive 0008 reconciliation preserved 35d grant, kept expired 10d expired,
        # kept consumed revoked topup at 0 bytes, AND verify re-restarting `wpmmcc-cloud-api` does NOT re-run 0008!
        con_416 = sqlite3.connect(str(cloud_data / "cloud.sqlite"))
        mig_cnt = con_416.execute(
            "SELECT COUNT(*) FROM cloud_schema_migrations WHERE migration_id = '0008_reconcile_legacy_refund_grants_v2'"
        ).fetchone()[0]
        row_35 = con_416.execute(
            "SELECT status, days, included_remaining_bytes FROM membership_grants WHERE grant_id = 'mgr_legacy_usr_r416_35d'"
        ).fetchone()
        row_exp_m = con_416.execute(
            "SELECT status FROM memberships WHERE user_id = 'usr_r416_exp'"
        ).fetchone()
        row_exp_g = con_416.execute(
            "SELECT days FROM membership_grants WHERE grant_id = 'mgr_legacy_usr_r416_exp'"
        ).fetchone()
        row_top0 = con_416.execute(
            "SELECT status, remaining_bytes FROM quota_topup_batches WHERE batch_id = 'bat_legacy_usr_r416_top0'"
        ).fetchone()
        assert_true(mig_cnt == 1, f"R4-16 0008 migration marker missing after restart: count={mig_cnt}")
        assert_true(
            row_35 == ("active", 35, half_tb),
            f"R4-16 legitimate 35d grant was inflated or altered: {row_35}",
        )
        assert_true(
            row_exp_m == ("expired",) and row_exp_g == (10,),
            f"R4-16 naturally expired 10d grant was wrongly revived: mem={row_exp_m} grant={row_exp_g}",
        )
        assert_true(
            row_top0 == ("revoked", 0),
            f"R4-16 consumed revoked topup batch was wrongly revived: {row_top0}",
        )

        con_416.close()

        # Insert a canary legacy grant WITHOUT clearing `cloud_schema_migrations`, then restart wpmmcc-cloud-api ->
        # 0008 MUST NOT re-run, leaving the canary untouched at 730d!
        stop_proc(cloud_proc2)
        con_416_c = sqlite3.connect(str(cloud_data / "cloud.sqlite"))
        con_416_c.execute(
            "INSERT INTO users (id, email, password_hash, email_verified, status, role, created_at) "
            "VALUES ('usr_r416_canary', 'r416-canary@beginner.test', 'dummy_hash', 1, 'active', 'user', ?)",
            (earlier_rfc,),
        )
        con_416_c.execute(
            "INSERT INTO billing_orders (order_id, user_id, sku, amount_cents, currency, refunded_amount_cents, status, provider, created_at, paid_at) "
            "VALUES ('ord_r416_can_1', 'usr_r416_canary', 'membership_annual_15usd', 1500, 'USD', 0, 'paid', 'sandbox', ?, ?)",
            (earlier_rfc, earlier_rfc),
        )
        con_416_c.execute(
            "INSERT INTO billing_orders (order_id, user_id, sku, amount_cents, currency, refunded_amount_cents, status, provider, created_at, paid_at, refunded_at) "
            "VALUES ('ord_r416_can_2', 'usr_r416_canary', 'membership_annual_15usd', 1500, 'USD', 1500, 'refunded', 'sandbox', ?, ?, ?)",
            (now_rfc, now_rfc, now_rfc),
        )
        con_416_c.execute(
            "INSERT INTO membership_grants (grant_id, user_id, order_id, days, included_bytes, included_remaining_bytes, status, granted_at, revoked_at) "
            "VALUES ('mgr_legacy_usr_r416_canary', 'usr_r416_canary', NULL, 730, ?, ?, 'active', ?, NULL)",
            (2 * one_tb, 2 * one_tb, now_rfc),
        )
        con_416_c.commit()
        con_416_c.close()

        cloud_port3 = reserve_port()
        cloud_url3 = f"http://127.0.0.1:{cloud_port3}"
        cloud_proc3 = subprocess.Popen(
            [
                str(self.cloud_bin),
                "--listen", f"127.0.0.1:{cloud_port3}",
                "--data-dir", str(cloud_data),
                "--billing-hmac-secret", BILLING_SECRET,
                "--internal-hmac-secret", INTERNAL_SECRET,
                "--cdn-hmac-secret", CDN_SECRET,
                "--admin-secret", ADMIN_SECRET,
            ],
            env=clean_env(
                self.home_dir,
                {
                    "WPMMCC_RATE_LIMIT_PER_MIN": "1200",
                    "WPMMCC_STRIPE_SECRET_KEY": STRIPE_SECRET_KEY,
                    "WPMMCC_STRIPE_API_BASE": f"http://127.0.0.1:{stripe_port}",
                    "WPMMCC_STRIPE_WEBHOOK_SECRET": STRIPE_WEBHOOK_SECRET,
                },
            ),
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        self.procs.append(cloud_proc3)
        for stream in (cloud_proc3.stdout, cloud_proc3.stderr):
            if stream is not None:
                threading.Thread(target=lambda s=stream: s.read(), daemon=True).start()
        dl3 = time.monotonic() + 20.0
        while time.monotonic() < dl3:
            if cloud_proc3.poll() is not None:
                raise RuntimeError(f"wpmmcc-cloud-api second restart for R4-16 exited early (rc={cloud_proc3.returncode})")
            try:
                st_h3, _ = http_json(f"{cloud_url3}/health", timeout=2.0)
                if st_h3 == 200:
                    break
            except Exception:
                pass
            time.sleep(0.2)
        else:
            raise TimeoutError("wpmmcc-cloud-api second restart for R4-16 did not become healthy")

        con_416_after = sqlite3.connect(str(cloud_data / "cloud.sqlite"))
        canary_days = con_416_after.execute(
            "SELECT days FROM membership_grants WHERE grant_id = 'mgr_legacy_usr_r416_canary'"
        ).fetchone()
        con_416_after.close()
        assert_true(
            canary_days == (730,),
            f"R4-16 0008 reconciliation re-ran on subsequent restart! canary_days={canary_days}",
        )
        self.mark_pass(
            "R4-16",
            "One-shot 0008 reconciliation preserved 35d grant, kept expired 10d expired, kept consumed revoked topup at 0 bytes & did not re-run on second restart",
        )

    def run_all(self) -> dict[str, Any]:
        for req_bin in (self.cli_bin, self.mcp_bin, self.desktop_bin, self.cloud_bin):
            assert_true(req_bin.is_file(), f"Required binary missing: {req_bin}")

        log(f"[INFO] Binaries dir : {self.bin_dir}")
        log(f"[INFO] Isolated HOME: {self.home_dir}")
        log(f"[INFO] Profile      : {self.profile}")

        self.bridge.start()
        pinfo = self.bridge.profile_info()
        self.profile_data_dir = Path(str(pinfo["data_dir"]))
        log(f"[INFO] UI Bridge    : {self.bridge.base_url} (data_dir={self.profile_data_dir})")

        self.test_01_templates_and_project_init()
        self.test_02_and_03_dual_mcp_board_spec_issues_proxy_redaction()
        self.test_04_delivery_bundle_security_and_containers()
        self.test_05_external_agent_adapters()
        self.test_06_cloud_api_billing_and_account_deletion()

        return {
            "ok": True,
            "profile": self.profile,
            "passed_count": len(self.passed),
            "skipped_count": len(self.skipped),
            "passed": self.passed,
            "skipped": self.skipped,
        }

    def cleanup(self) -> None:
        for mcp in self.mcp_clients:
            mcp.stop()
        self.mcp_clients.clear()

        self.bridge.stop()

        for proc in self.procs:
            stop_proc(proc)
        self.procs.clear()

        for srv in self.servers:
            try:
                srv.shutdown()
                srv.server_close()
            except Exception:
                pass
        self.servers.clear()

        if not self.keep_temp:
            # On Windows, dirs::home_dir() resolves FOLDERID_Profile rather than HOME env, so clean that profile dir too
            if self.profile_data_dir is not None and self.profile_data_dir.exists():
                if self.profile in self.profile_data_dir.name:
                    shutil.rmtree(self.profile_data_dir, ignore_errors=True)
            shutil.rmtree(self.tmp_root, ignore_errors=True)
        else:
            log(f"[INFO] --keep-temp active; preserved temp directory at {self.tmp_root}")


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="End-to-End Beginner Workflow & Hardening Verification Suite (wpmmcc-dev)"
    )
    parser.add_argument(
        "--bin-dir",
        "--target-dir",
        dest="bin_dir",
        type=Path,
        default=None,
        help="Directory containing compiled binaries (default: auto-discover target/debug or target/release)",
    )
    parser.add_argument(
        "--profile",
        default=DEFAULT_PROFILE,
        help=f"Isolated wpmmcc profile name (default: {DEFAULT_PROFILE})",
    )
    grp = parser.add_mutually_exclusive_group()
    grp.add_argument(
        "--with-containers",
        action="store_true",
        help="Require live Docker/Podman container delivery startup check (fail if daemon unavailable)",
    )
    grp.add_argument(
        "--no-containers",
        action="store_true",
        help="Skip live Docker/Podman container startup check even when daemon is available",
    )
    parser.add_argument("--keep-temp", action="store_true", help="Keep isolated temporary workspace after run")
    parser.add_argument("--json", action="store_true", help="Print final JSON summary line")
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    bin_dir = auto_discover_bin_dir(args.bin_dir)
    container_mode = "force" if args.with_containers else ("skip" if args.no_containers else "auto")

    runner = BeginnerWorkflowE2ERunner(
        bin_dir=bin_dir,
        profile=args.profile,
        container_mode=container_mode,
        keep_temp=args.keep_temp,
    )
    try:
        summary = runner.run_all()
        log(
            f"\n[SUCCESS] Beginner Workflow E2E PASSED "
            f"({summary['passed_count']} passed, {summary['skipped_count']} skipped)"
        )
        if args.json:
            print(json.dumps(summary, ensure_ascii=False, indent=2))
        return 0
    except Exception as exc:
        log(f"\n[FAILED] Beginner Workflow E2E failed: {exc}")
        return 1
    finally:
        runner.cleanup()


if __name__ == "__main__":
    sys.exit(main())
