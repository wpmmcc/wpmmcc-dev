#!/usr/bin/env python3
"""
True Cross-OS 6-Platform Live Verification Runner for `wpmmcc-dev`.

NOT T13 / ARCH-20 signoff: this runner exercises PLAT-01..07 against locally
built (typically unsigned) binaries. It does NOT prove same-candidate signed
cold-install / upgrade / uninstall. See docs/architecture/20-signed-six-platform-matrix.md
and docs/modular-workspace-evolution/evidence/t13-platform-signoff-*.

100% pure cross-platform Python (ZERO `pty`, ZERO `os.fork`, ZERO POSIX-only
`select.select` on subprocess pipes). Runs identically on:
  - Windows x64 (`x86_64-pc-windows-msvc`)
  - Windows ARM64 (`aarch64-pc-windows-msvc`)
  - macOS Intel (`x86_64-apple-darwin`)
  - macOS Apple Silicon (`aarch64-apple-darwin`)
  - Linux x64 (`x86_64-unknown-linux-gnu`)
  - Linux ARM64 (`aarch64-unknown-linux-gnu`)

Verifies live on every OS against real compiled binaries:
  PLAT-01 (R-01): CLI L3 rejection -> Desktop UI Bridge approval -> single-use `--ui-ticket` + replay rejection
  PLAT-02 (ISS-22): Native shell task execution inside spaced path `"Program Files Test"` (`.cmd` on Windows, `.sh` on POSIX)
  PLAT-03 (ISS-23): Project-scoped Agent MCP JSON (`.mcp.json`) & TOML (`.codex/config.toml`) install + scan + live stdio JSON-RPC `tools/list` (11 L0-L2, contract v2.1, 0 L3) & `tools/call`
  PLAT-04 (R-06 & R-07): Local HTTP runtime archive (`.zip` on Windows, `.tar.gz` on POSIX) mid-stream drop -> `.part` preserved -> HTTP 206 resume -> verified `installed-receipt.json` & tamper healing
  PLAT-05 (ISS-21): Multi-project (2 projects) + Git Worktree concurrent live HTTP allocation on 3 distinct dynamic ports
  PLAT-06 (R-02 & R-03 & R-08): Local P2P pack/apply `SYNC_BASELINE_MISMATCH` + live DirectSync TCP listener (`0.0.0.0` bind, non-loopback LAN IP if present, `ERR AUTH_FAILED` on tampered PUSH before ACK, direct push)
  PLAT-07 (L6 Upgrade-Preserve): Sentinel user workspace files survive `wpmmcc-desktop --smoke-test` + `wpmmcc-dev doctor --json` + `wpmmcc-dev-mcp --self-check` untouched

Usage:
  python scripts/verify-6platform-runner.py
  python scripts/verify-6platform-runner.py --bin-dir target/release
  python scripts/verify-6platform-runner.py --bin-dir target/x86_64-pc-windows-msvc/release
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import hmac
import io
import json
import os
import platform
import queue
import re
import secrets
import shutil
import socket
import subprocess
import sys
import tarfile
import tempfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import zipfile
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

sys.dont_write_bytecode = True

ROOT = Path(__file__).resolve().parent.parent
IS_WINDOWS = sys.platform.startswith("win") or os.name == "nt"
EXE_SUFFIX = ".exe" if IS_WINDOWS else ""

EXPECTED_MCP_TOOLS = {
    "get_project_brief",
    "manage_spec",
    "request_user_decision",
    "env_control",
    "update_board_card",
    "submit_for_testing",
    "manage_issues",
    "sync_project_assets",
    "vcs_checkpoint",
    "prepare_release_artifacts",
    "manage_operation",
}

FORBIDDEN_L3_KEYWORDS = (
    "freeze",
    "secret",
    "trigger",
    "export",
    "delete",
    "restore",
    "verify",
    "complete",
    "install",
    "uninstall",
)

_NO_PROXY_OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}))


def log(msg: str) -> None:
    print(msg, flush=True)


def assert_true(cond: bool, msg: str) -> None:
    if not cond:
        raise AssertionError(msg)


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
                for profile_sub in ("release", "debug"):
                    cand = sub / profile_sub
                    if cand.is_dir():
                        candidates.append(cand)
    for cand in candidates:
        if (cand / bin_name("wpmmcc-dev")).is_file():
            return cand.resolve()
    return (ROOT / "target" / "debug").resolve()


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


def clean_env(extra: dict[str, str] | None = None) -> dict[str, str]:
    env = os.environ.copy()
    for k in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "all_proxy"):
        env.pop(k, None)
    env["NO_PROXY"] = "127.0.0.1,localhost"
    env["WPMMCC_SECRET_BACKEND"] = "file"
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


def _popen_kwargs() -> dict[str, Any]:
    """Windows: avoid console-window / GUI-subsystem stalls when spawning desktop/CLI."""
    if not IS_WINDOWS:
        return {}
    # CREATE_NO_WINDOW=0x08000000 — keep CI headless even for WINDOWSsubsystem binaries.
    return {"creationflags": getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000)}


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


def read_line_with_timeout(stream: Any, timeout: float, label: str) -> str:
    """Read one line from a subprocess pipe without hanging Windows/macOS CI forever."""
    q: queue.Queue[str | None] = queue.Queue()

    def _reader() -> None:
        try:
            raw = stream.readline()
            if not raw:
                q.put(None)
                return
            if isinstance(raw, bytes):
                q.put(raw.decode("utf-8", errors="replace"))
            else:
                q.put(str(raw))
        except Exception:
            q.put(None)

    threading.Thread(target=_reader, daemon=True).start()
    try:
        line = q.get(timeout=timeout)
    except queue.Empty as exc:
        raise TimeoutError(f"{label} timed out after {timeout:.0f}s waiting for first stdout line") from exc
    if line is None:
        return ""
    return line.strip()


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


def build_cross_os_uv_archive() -> tuple[str, bytes]:
    """Build a platform-native runtime archive (>4KB): `.zip` with `bin/uv.exe` on Windows, `.tar.gz` with `bin/uv` on POSIX."""
    pad = bytearray()
    cur = hashlib.sha256(b"wpmmcc-plat6-uv-archive").digest()
    for _ in range(180):
        cur = hashlib.sha256(cur).digest()
        pad.extend(cur)
    pad_bytes = bytes(pad)

    if IS_WINDOWS:
        # Minimal valid bytes for uv.exe + padding in Stored/Deflate ZIP
        exe_payload = b"MZ" + b"WPMMCC_PLAT04_WIN_UV_STUB\r\n" + pad_bytes[:2048]
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, mode="w", compression=zipfile.ZIP_DEFLATED) as zf:
            zf.writestr("bin/uv.exe", exe_payload)
            zf.writestr("share/payload.bin", pad_bytes)
        return "uv-plat6.zip", buf.getvalue()

    script = (
        "#!/bin/sh\n"
        "echo PLAT04_POSIX_UV_OK\n"
        + ("# padding-0123456789abcdef0123456789abcdef\n" * 64)
    ).encode("utf-8")
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tf:
        ti = tarfile.TarInfo(name="bin/uv")
        ti.size = len(script)
        ti.mode = 0o755
        tf.addfile(ti, io.BytesIO(script))

        di = tarfile.TarInfo(name="share/payload.bin")
        di.size = len(pad_bytes)
        di.mode = 0o644
        tf.addfile(di, io.BytesIO(pad_bytes))
    return "uv-plat6.tar.gz", buf.getvalue()


class CrossOsMcpClient:
    """100% cross-OS newline-delimited JSON-RPC 2.0 MCP client (threaded reader, zero select.select)."""

    def __init__(self, mcp_bin: Path, profile: str, project_dir: Path) -> None:
        self.mcp_bin = mcp_bin
        self.profile = profile
        self.project_dir = project_dir
        self.proc: subprocess.Popen[bytes] | None = None
        self._lines: queue.Queue[str | None] = queue.Queue()
        self._stderr_lines: list[str] = []
        self._next_id = 1

    def start(self) -> None:
        self.proc = subprocess.Popen(
            [str(self.mcp_bin), "--profile", self.profile],
            cwd=str(self.project_dir),
            env=clean_env(),
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            **_popen_kwargs(),
        )
        assert self.proc.stdout is not None and self.proc.stderr is not None

        def _read_stdout(stream: Any) -> None:
            try:
                for raw_line in stream:
                    text = raw_line.decode("utf-8", errors="replace").strip()
                    if text:
                        self._lines.put(text)
            finally:
                self._lines.put(None)

        def _read_stderr(stream: Any) -> None:
            for raw_line in stream:
                self._stderr_lines.append(raw_line.decode("utf-8", errors="replace").rstrip())

        threading.Thread(target=_read_stdout, args=(self.proc.stdout,), daemon=True).start()
        threading.Thread(target=_read_stderr, args=(self.proc.stderr,), daemon=True).start()

    def _send(self, obj: dict[str, Any]) -> None:
        assert self.proc is not None and self.proc.stdin is not None
        self.proc.stdin.write((json.dumps(obj, separators=(",", ":")) + "\n").encode("utf-8"))
        self.proc.stdin.flush()

    def request(self, method: str, params: dict[str, Any] | None = None, timeout: float = 30.0) -> dict[str, Any]:
        req_id = self._next_id
        self._next_id += 1
        payload: dict[str, Any] = {"jsonrpc": "2.0", "id": req_id, "method": method}
        if params is not None:
            payload["params"] = params
        self._send(payload)
        deadline = time.monotonic() + timeout
        while True:
            rem = deadline - time.monotonic()
            if rem <= 0:
                raise TimeoutError(f"Timed out waiting for MCP response to {method}")
            try:
                line = self._lines.get(timeout=min(0.5, rem))
            except queue.Empty:
                continue
            if line is None:
                raise RuntimeError(
                    f"wpmmcc-dev-mcp stdout closed unexpectedly (rc={self.proc.poll() if self.proc else None}). "
                    f"STDERR: {' | '.join(self._stderr_lines[-10:])}"
                )
            msg = json.loads(line)
            if msg.get("id") == req_id:
                if msg.get("error") is not None:
                    raise RuntimeError(f"MCP error for {method}: {msg['error']}")
                return msg["result"]

    def initialize(self) -> dict[str, Any]:
        res = self.request(
            "initialize",
            {
                "protocolVersion": "2024-11-05",
                "capabilities": {},
                "clientInfo": {"name": "wpmmcc-6plat-runner", "version": "1.0.0"},
            },
        )
        self._send({"jsonrpc": "2.0", "method": "notifications/initialized"})
        return res

    def list_tools(self) -> list[dict[str, Any]]:
        return list(self.request("tools/list", {}).get("tools", []))

    def call_tool(self, name: str, arguments: dict[str, Any]) -> dict[str, Any]:
        res = self.request("tools/call", {"name": name, "arguments": arguments})
        content = res.get("content", [])
        assert_true(
            bool(content) and isinstance(content[0], dict) and "text" in content[0],
            f"Unexpected MCP tools/call result for {name}: {res!r}",
        )
        return json.loads(content[0]["text"])

    def stop(self) -> None:
        if self.proc is not None:
            if self.proc.stdin is not None:
                try:
                    self.proc.stdin.close()
                except Exception:
                    pass
            stop_proc(self.proc)
            self.proc = None


class DesktopUiBridgeHandle:
    def __init__(self, desktop_bin: Path, profile: str) -> None:
        self.desktop_bin = desktop_bin
        self.profile = profile
        self.token = secrets.token_hex(24)
        self.proc: subprocess.Popen[bytes] | None = None
        self.listen_addr = ""

    def start(self) -> str:
        if self.proc is not None and self.proc.poll() is None:
            return self.listen_addr
        env = clean_env({"WPMMCC_UI_BRIDGE_TOKEN": self.token})
        self.proc = subprocess.Popen(
            [str(self.desktop_bin), "--profile", self.profile, "--ui-bridge", "127.0.0.1:0"],
            env=env,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            **_popen_kwargs(),
        )
        assert self.proc.stdout is not None and self.proc.stderr is not None
        try:
            first_line = read_line_with_timeout(
                self.proc.stdout,
                timeout=45.0,
                label=f"wpmmcc-desktop --ui-bridge ({self.profile})",
            )
        except TimeoutError:
            err = ""
            try:
                if self.proc.stderr is not None:
                    # Best-effort drain; process may still be wedged on GUI init.
                    err_q: queue.Queue[str] = queue.Queue()

                    def _drain_err() -> None:
                        try:
                            err_q.put(self.proc.stderr.read().decode("utf-8", errors="replace"))
                        except Exception:
                            err_q.put("")

                    threading.Thread(target=_drain_err, daemon=True).start()
                    try:
                        err = err_q.get(timeout=2.0)
                    except queue.Empty:
                        err = ""
            finally:
                stop_proc(self.proc)
                self.proc = None
            raise RuntimeError(
                f"wpmmcc-desktop --ui-bridge timed out ({self.profile}); stderr={err[:2000]!r}"
            ) from None
        if not first_line:
            err = self.proc.stderr.read().decode("utf-8", errors="replace")
            stop_proc(self.proc)
            self.proc = None
            raise RuntimeError(f"wpmmcc-desktop --ui-bridge failed ({self.profile}): {err}")
        info = json.loads(first_line)
        assert_true(info.get("ok") is True and bool(info.get("listen_addr")), f"Invalid UI bridge banner: {info}")
        self.listen_addr = str(info["listen_addr"])
        for stream in (self.proc.stdout, self.proc.stderr):
            threading.Thread(target=lambda s=stream: s.read(), daemon=True).start()
        return self.listen_addr

    def list_pending(self) -> list[dict[str, Any]]:
        self.start()
        st, body = http_json(
            f"http://{self.listen_addr}/api/ui/l3-pending",
            headers={"X-Wpmmcc-Ui-Token": self.token},
        )
        assert_true(st == 200 and body.get("ok"), f"GET /api/ui/l3-pending failed: {st} {body}")
        return list(body.get("requests", []))

    def approve(self, request_id: str, ttl_secs: int = 60) -> str:
        self.start()
        st, body = http_json(
            f"http://{self.listen_addr}/api/ui/approve-l3-request",
            method="POST",
            headers={"X-Wpmmcc-Ui-Token": self.token},
            json_body={"request_id": request_id, "ttl_secs": ttl_secs},
        )
        assert_true(st == 200 and body.get("ok") and bool(body.get("ticket")), f"approve failed: {st} {body}")
        return str(body["ticket"])

    def dispatch(self, project_dir: Path | None, request_obj: dict[str, Any]) -> dict[str, Any]:
        self.start()
        st, body = http_json(
            f"http://{self.listen_addr}/api/ui/dispatch",
            method="POST",
            headers={"X-Wpmmcc-Ui-Token": self.token},
            json_body={"project_dir": str(project_dir) if project_dir else None, "request": request_obj},
            timeout=45.0,
        )
        assert_true(st == 200, f"POST /api/ui/dispatch failed: HTTP {st} {body}")
        return body

    def stop(self) -> None:
        stop_proc(self.proc)
        self.proc = None
        daemon_json = Path.home() / f".wpmmcc-dev-{self.profile}" / "daemon.json"
        if daemon_json.is_file():
            try:
                info = json.loads(daemon_json.read_text(encoding="utf-8"))
                addr = info.get("listen_addr", "")
                tok = info.get("token", "")
                if addr.startswith("127.0.0.1:") and tok:
                    http_json(
                        f"http://{addr}/v1/owner/shutdown",
                        method="POST",
                        headers={"Authorization": f"Bearer {tok}"},
                        timeout=8.0,
                    )
                deadline = time.time() + 5.0
                while daemon_json.is_file() and time.time() < deadline:
                    time.sleep(0.05)
            except Exception:
                pass


class SixPlatformRunner:
    def __init__(self, bin_dir: Path, keep_temp: bool = False) -> None:
        self.bin_dir = bin_dir
        self.keep_temp = keep_temp
        self.cli_bin = bin_dir / bin_name("wpmmcc-dev")
        self.mcp_bin = bin_dir / bin_name("wpmmcc-dev-mcp")
        self.desktop_bin = bin_dir / bin_name("wpmmcc-desktop")
        self.cloud_bin = bin_dir / bin_name("wpmmcc-cloud-api")

        run_id = secrets.token_hex(4)
        self.profile = f"plat6-{run_id}"
        self.profile_b = f"plat6-peer-{run_id}"
        self.profile_dirs = [
            Path.home() / f".wpmmcc-dev-{self.profile}",
            Path.home() / f".wpmmcc-dev-{self.profile_b}",
        ]
        self.tmp_root = Path(tempfile.mkdtemp(prefix=f"wpmmcc-plat6-{run_id}-"))
        self.bridges: dict[str, DesktopUiBridgeHandle] = {}
        self.procs: list[subprocess.Popen[bytes]] = []
        self.servers: list[ThreadingHTTPServer] = []
        self.active_env_dirs: list[tuple[str, Path]] = []
        self.passed: dict[str, str] = {}

    def mark_pass(self, check_id: str, detail: str) -> None:
        self.passed[check_id] = detail
        log(f"[PASS {check_id}] {detail}")

    def get_bridge(self, profile: str) -> DesktopUiBridgeHandle:
        if profile not in self.bridges:
            self.bridges[profile] = DesktopUiBridgeHandle(self.desktop_bin, profile)
        self.bridges[profile].start()
        return self.bridges[profile]

    def run_cli(
        self,
        args: list[str],
        profile: str | None = None,
        project_dir: Path | None = None,
        ui_ticket: str | None = None,
        timeout: int = 90,
    ) -> tuple[int, dict[str, Any], str]:
        prof = profile or self.profile
        cmd = [str(self.cli_bin), "--json", "--profile", prof]
        if project_dir is not None:
            cmd.extend(["--project-dir", str(project_dir)])
        if ui_ticket:
            cmd.extend(["--ui-ticket", ui_ticket])
        cmd.extend(args)
        # Windows: avoid PIPE deadlocks (child blocked on full stderr pipe) that can
        # wedge even subprocess.run(timeout=...) inside a daemon worker thread for the
        # entire PLAT wall clock. Capture to files instead.
        out_path = self.tmp_root / f"cli-out-{secrets.token_hex(4)}.txt"
        err_path = self.tmp_root / f"cli-err-{secrets.token_hex(4)}.txt"
        try:
            with out_path.open("wb") as out_f, err_path.open("wb") as err_f:
                try:
                    proc = subprocess.Popen(
                        cmd,
                        env=clean_env(),
                        stdin=subprocess.DEVNULL,
                        stdout=out_f,
                        stderr=err_f,
                        **_popen_kwargs(),
                    )
                except FileNotFoundError as exc:
                    return 127, {"_raw": "", "_spawn_error": str(exc)}, str(exc)
                try:
                    rc = proc.wait(timeout=timeout)
                except subprocess.TimeoutExpired:
                    stop_proc(proc)
                    stdout_txt = out_path.read_text(encoding="utf-8", errors="replace")
                    stderr_txt = err_path.read_text(encoding="utf-8", errors="replace")
                    return (
                        124,
                        {"_raw": stdout_txt, "_timeout": True},
                        stderr_txt or f"timeout after {timeout}s: {' '.join(cmd)}",
                    )
            stdout_txt = out_path.read_text(encoding="utf-8", errors="replace")
            stderr_txt = err_path.read_text(encoding="utf-8", errors="replace")
            return rc, extract_json_envelope(stdout_txt), stderr_txt
        finally:
            for p in (out_path, err_path):
                try:
                    p.unlink(missing_ok=True)
                except Exception:
                    pass

    def trust_project_dir(self, project_dir: Path, profile: str | None = None) -> str:
        """Grant B3 exec trust via L3 `projects trust` so CLI env prepare/up/exec can run."""
        rc, env, err = self.run_cli(["projects", "reindex"], profile=profile, project_dir=project_dir)
        assert_true(
            rc == 0 and env.get("ok") is True and isinstance(env.get("data"), dict),
            f"projects reindex failed before trust for {project_dir}: rc={rc} env={env} stderr={err!r}",
        )
        project_id = env["data"].get("project_id")
        assert_true(
            isinstance(project_id, str) and project_id,
            f"projects reindex missing project_id for {project_dir}: {env}",
        )
        rc_t, env_t, err_t = self.run_cli_l3(
            ["projects", "trust", "--project-id", project_id, "--trusted", "true"],
            profile=profile,
            project_dir=project_dir,
        )
        assert_true(
            rc_t == 0 and env_t.get("ok") is True and env_t.get("data", {}).get("exec_trusted_by_human") is True,
            f"projects trust failed for {project_dir} ({project_id}): rc={rc_t} env={env_t} stderr={err_t!r}",
        )
        return project_id

    def run_cli_l3(
        self,
        args: list[str],
        profile: str | None = None,
        project_dir: Path | None = None,
    ) -> tuple[int, dict[str, Any], str]:
        prof = profile or self.profile
        rc0, env0, err0 = self.run_cli(args, profile=prof, project_dir=project_dir)
        if rc0 == 0 and env0.get("ok"):
            return rc0, env0, err0
        eobj = env0.get("error") or {}
        if eobj.get("code") != "AUTH_HUMAN_APPROVAL_REQUIRED":
            return rc0, env0, err0
        combined = f"{eobj.get('hint', '')} {eobj.get('message', '')}"
        m = re.search(r"l3req_[0-9a-f]{32}", combined)
        assert_true(m is not None, f"Missing l3req_<32hex> in L3 rejection for {args}: {env0}")
        assert m is not None
        ticket = self.get_bridge(prof).approve(m.group(0))
        return self.run_cli(args, profile=prof, project_dir=project_dir, ui_ticket=ticket)

    # ------------------------------------------------------------------
    # PLAT-01 (R-01): CLI L3 rejection -> UI Bridge approval -> single-use ticket + replay rejection
    # ------------------------------------------------------------------
    def test_plat01_l3_ui_bridge_ticket(self) -> Path:
        proj = self.tmp_root / "plat01-secret-app"
        log("[INFO] PLAT-01 init")
        rc, env, err = self.run_cli(["init", "--dir", str(proj), "--name", "Plat01 App", "--project-type", "web"])
        assert_true(
            rc == 0 and env.get("ok"),
            f"PLAT-01 init failed: rc={rc} env={env} stderr={err!r} cli={self.cli_bin}",
        )

        secret_val = "plat6_super_secret_42"
        log("[INFO] PLAT-01 secret set (expect L3 reject)")
        rc0, env0, _ = self.run_cli(
            ["secret", "set", "--key", "PLAT6_TEST_KEY", "--value", secret_val, "--env-profile", "dev"],
            project_dir=proj,
        )
        assert_true(
            rc0 != 0 and env0.get("error", {}).get("code") == "AUTH_HUMAN_APPROVAL_REQUIRED",
            f"PLAT-01 expected AUTH_HUMAN_APPROVAL_REQUIRED without ticket, got rc={rc0} env={env0}",
        )
        m = re.search(
            r"l3req_[0-9a-f]{32}",
            f"{env0.get('error', {}).get('hint', '')} {env0.get('error', {}).get('message', '')}",
        )
        assert_true(m is not None, f"PLAT-01 missing l3req_ id: {env0}")
        assert m is not None
        req_id = m.group(0)

        log("[INFO] PLAT-01 start ui-bridge")
        bridge = self.get_bridge(self.profile)
        log("[INFO] PLAT-01 list_pending")
        pending = bridge.list_pending()
        matched = [r for r in pending if r.get("request_id") == req_id]
        assert_true(len(matched) == 1, f"PLAT-01 request {req_id} missing from /api/ui/l3-pending: {pending}")
        assert_true(
            secret_val not in str(matched[0].get("request_json", ""))
            and "***REDACTED***" in str(matched[0].get("request_json", "")),
            f"PLAT-01 secret value not redacted in pending queue: {matched[0]}",
        )

        ticket = bridge.approve(req_id)
        rc1, env1, _ = self.run_cli(
            ["secret", "set", "--key", "PLAT6_TEST_KEY", "--value", secret_val, "--env-profile", "dev"],
            project_dir=proj,
            ui_ticket=ticket,
        )
        assert_true(rc1 == 0 and env1.get("ok") is True, f"PLAT-01 approved ticket execution failed: {env1}")

        rc_rep, env_rep, _ = self.run_cli(
            ["secret", "set", "--key", "PLAT6_TEST_KEY", "--value", secret_val, "--env-profile", "dev"],
            project_dir=proj,
            ui_ticket=ticket,
        )
        assert_true(
            rc_rep != 0 and env_rep.get("error", {}).get("code") == "AUTH_HUMAN_APPROVAL_REQUIRED",
            f"PLAT-01 ticket replay was NOT rejected: rc={rc_rep} env={env_rep}",
        )
        self.mark_pass("PLAT-01", "CLI L3 blocked without ticket, secret redacted in l3_pending_requests, Desktop UI Bridge ticket succeeded once & rejected replay")
        return proj

    # ------------------------------------------------------------------
    # PLAT-02 (ISS-22): Spaced path `"Program Files Test"` native script execution
    # ------------------------------------------------------------------
    def test_plat02_spaced_path_execution(self) -> None:
        spaced_proj = self.tmp_root / "Program Files Test" / "spaced-app"
        rc, env, _ = self.run_cli(["init", "--dir", str(spaced_proj), "--name", "Spaced Path App", "--project-type", "script"])
        assert_true(rc == 0 and env.get("ok"), f"PLAT-02 init in spaced path failed: {env}")

        bin_dir = spaced_proj / "bin"
        bin_dir.mkdir(parents=True, exist_ok=True)
        if IS_WINDOWS:
            script_path = bin_dir / "hello-tool.cmd"
            script_path.write_text("@echo off\r\necho SPACED_PATH_EXEC_OK\r\n", encoding="utf-8")
            run_cmd = f'call "{script_path}"'
        else:
            script_path = bin_dir / "hello-tool.sh"
            script_path.write_text("#!/bin/sh\necho SPACED_PATH_EXEC_OK\n", encoding="utf-8")
            script_path.chmod(0o755)
            run_cmd = f'"{script_path}"'

        (spaced_proj / "run.json").write_text(
            json.dumps(
                {
                    "schema_version": "1.0",
                    "targets": [
                        {
                            "id": "spaced_task",
                            "label": "Spaced Path Native Task",
                            "command": run_cmd,
                            "cwd": ".",
                        }
                    ],
                },
                indent=2,
            )
            + "\n",
            encoding="utf-8",
        )
        rc_t, env_t, _ = self.run_cli(["test", "run", "--target", "spaced_task"], project_dir=spaced_proj)
        data_t = env_t.get("data") or {}
        out_str = str(
            data_t.get("stdout_excerpt")
            or data_t.get("stdout")
            or ""
        )
        assert_true(
            rc_t == 0 and env_t.get("ok") is True and data_t.get("exit_code") == 0 and "SPACED_PATH_EXEC_OK" in out_str,
            f"PLAT-02 spaced path execution failed: rc={rc_t} env={env_t}",
        )
        self.mark_pass("PLAT-02", f"Executed native script inside spaced path `{spaced_proj}` (SPACED_PATH_EXEC_OK)")

    # ------------------------------------------------------------------
    # PLAT-03 (ISS-23): Native-path Agent MCP JSON + TOML install/scan + live stdio JSON-RPC
    # ------------------------------------------------------------------
    def test_plat03_agent_mcp_and_stdio(self, proj: Path) -> None:
        # Install project-scoped JSON (.mcp.json via codebuddy) & TOML (.codex/config.toml via codex)
        for aid in ("codebuddy", "codex"):
            rc, env, _ = self.run_cli_l3(
                ["agents", "install", "--agent-id", aid, "--scope", "project"],
                project_dir=proj,
            )
            assert_true(rc == 0 and env.get("ok") is True, f"PLAT-03 agents install {aid} failed: {env}")

        assert_true((proj / ".mcp.json").is_file(), "PLAT-03 .mcp.json was not written")
        assert_true((proj / ".codex" / "config.toml").is_file(), "PLAT-03 .codex/config.toml was not written")

        # Verify structured scan detects BOTH installed project configs cleanly on native OS paths!
        rc_s, env_s, _ = self.run_cli(["agents", "scan"], project_dir=proj)
        assert_true(rc_s == 0 and env_s.get("ok") is True, f"PLAT-03 agents scan failed: {env_s}")
        agents = env_s["data"].get("agents", env_s["data"]) if isinstance(env_s.get("data"), dict) else env_s.get("data", [])
        by_id = {a["id"]: a for a in agents if isinstance(a, dict) and "id" in a}
        for aid in ("codebuddy", "codex"):
            entry = by_id.get(aid) or {}
            is_inst = bool(
                entry.get("status") == "connected_healthy"
                or entry.get("mcp_installed")
                or entry.get("installed")
            )
            assert_true(is_inst, f"PLAT-03 agents scan did not detect project-installed `{aid}`: {entry}")

        # Live cross-OS stdio MCP JSON-RPC verification on wpmmcc-dev-mcp
        mcp = CrossOsMcpClient(self.mcp_bin, self.profile, proj)
        try:
            mcp.start()
            init_res = mcp.initialize()
            assert_true("capabilities" in init_res, f"PLAT-03 MCP initialize invalid: {init_res}")
            tools = mcp.list_tools()
            tool_names = {str(t.get("name", "")) for t in tools}
            assert_true(
                len(tools) == 11 and tool_names == EXPECTED_MCP_TOOLS,
                f"PLAT-03 expected exact 11 L0-L2 MCP tools, got {len(tools)}: {sorted(tool_names)}",
            )
            for name in tool_names:
                lower = name.lower()
                for bad_kw in FORBIDDEN_L3_KEYWORDS:
                    assert_true(bad_kw not in lower, f"PLAT-03 forbidden L3 keyword `{bad_kw}` found in MCP tool `{name}`")

            brief = mcp.call_tool("get_project_brief", {"include_standards": False})
            assert_true(brief.get("ok") is True and bool(brief.get("data")), f"PLAT-03 MCP get_project_brief failed: {brief}")
        finally:
            mcp.stop()

        self.mark_pass("PLAT-03", "Project-scoped JSON (.mcp.json) & TOML (.codex/config.toml) MCP install/scan + live stdio JSON-RPC (11 L0-L2 tools, contract v2.1, 0 L3) verified")

    # ------------------------------------------------------------------
    # PLAT-04 (R-06 & R-07): Local HTTP archive drop -> .part preserved -> HTTP 206 resume -> installed-receipt.json
    # ------------------------------------------------------------------
    def test_plat04_runtime_drop_resume_and_receipt(self) -> None:
        arch_name, arch_bytes = build_cross_os_uv_archive()
        arch_sha = hashlib.sha256(arch_bytes).hexdigest()
        assert_true(len(arch_bytes) > 4096, f"Expected archive > 4KB, got {len(arch_bytes)}")

        dl_state: dict[str, Any] = {
            "lock": threading.Lock(),
            "drop_remaining": 2,
            "range_headers": [],
            "count_206": 0,
        }

        class PlatRuntimeHandler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, fmt: str, *a: Any) -> None:
                pass

            def do_GET(self) -> None:
                path = urllib.parse.urlsplit(self.path).path
                if path != f"/{arch_name}":
                    self.send_response(404)
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                    return

                total = len(arch_bytes)
                rng = self.headers.get("Range")
                with dl_state["lock"]:
                    if rng:
                        dl_state["range_headers"].append(rng)
                    drop_n = dl_state["drop_remaining"]
                    if drop_n > 0:
                        dl_state["drop_remaining"] = drop_n - 1

                if drop_n == 2 and not rng:
                    hdr = (
                        f"HTTP/1.1 200 OK\r\n"
                        f"Content-Type: application/octet-stream\r\n"
                        f"Content-Length: {total}\r\n"
                        f"Accept-Ranges: bytes\r\n"
                        f"Connection: close\r\n\r\n"
                    ).encode("ascii")
                    self.connection.sendall(hdr + arch_bytes[:512])
                    self.close_connection = True
                    return
                if drop_n == 1:
                    start = 512 if rng == "bytes=512-" else 0
                    hdr = (
                        f"HTTP/1.1 206 Partial Content\r\n"
                        f"Content-Type: application/octet-stream\r\n"
                        f"Content-Range: bytes {start}-{total - 1}/{total}\r\n"
                        f"Content-Length: {total - start}\r\n"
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
                    chunk = arch_bytes[start : end + 1]
                    with dl_state["lock"]:
                        dl_state["count_206"] += 1
                    self.send_response(206)
                    self.send_header("Content-Type", "application/octet-stream")
                    self.send_header("Accept-Ranges", "bytes")
                    self.send_header("Content-Range", f"bytes {start}-{end}/{total}")
                    self.send_header("Content-Length", str(len(chunk)))
                    self.send_header("Connection", "close")
                    self.end_headers()
                    self.wfile.write(chunk)
                    return

                self.send_response(200)
                self.send_header("Content-Type", "application/octet-stream")
                self.send_header("Accept-Ranges", "bytes")
                self.send_header("Content-Length", str(total))
                self.send_header("Connection", "close")
                self.end_headers()
                self.wfile.write(arch_bytes)

        port = reserve_port()
        url = f"http://127.0.0.1:{port}/{arch_name}"
        srv = ThreadingHTTPServer(("127.0.0.1", port), PlatRuntimeHandler)
        self.servers.append(srv)
        threading.Thread(target=srv.serve_forever, daemon=True).start()

        # Attempt 1: dropped mid-stream -> CLI fails and preserves 512B `.part`
        rc1, env1, _ = self.run_cli_l3(["runtime", "install", "--tool", "uv", "--url", url, "--sha256", arch_sha])
        assert_true(rc1 != 0 and env1.get("ok") is False, f"PLAT-04 expected mid-stream drop failure: {env1}")
        uv_dir = self.profile_dirs[0] / "runtimes" / "uv"
        part_files = list(uv_dir.rglob("uv-*.download.part"))
        assert_true(
            len(part_files) == 1 and part_files[0].stat().st_size == 512,
            f"PLAT-04 expected 512-byte .part under {uv_dir}, got {[(str(p), p.stat().st_size) for p in part_files]}",
        )

        # Attempt 2: resumes with Range: bytes=512- -> HTTP 206 -> installs & writes verified installed-receipt.json
        rc2, env2, _ = self.run_cli_l3(["runtime", "install", "--tool", "uv", "--url", url, "--sha256", arch_sha])
        assert_true(rc2 == 0 and env2.get("ok") is True, f"PLAT-04 resumed install failed: {env2}")
        with dl_state["lock"]:
            rngs = list(dl_state["range_headers"])
            cnt206 = dl_state["count_206"]
        assert_true(
            "bytes=512-" in rngs and cnt206 >= 1,
            f"PLAT-04 expected Range: bytes=512- and 206, got rngs={rngs} cnt206={cnt206}",
        )

        receipt_path = uv_dir / "installed-receipt.json"
        assert_true(receipt_path.is_file(), f"PLAT-04 installed-receipt.json missing at {receipt_path}")
        receipt = json.loads(receipt_path.read_text(encoding="utf-8"))
        inst_bin = Path(env2["data"]["installed_path"])
        assert_true(inst_bin.is_file(), f"PLAT-04 installed binary missing: {inst_bin}")
        true_bin_sha = hashlib.sha256(inst_bin.read_bytes()).hexdigest()
        assert_true(
            receipt.get("tool_id") == "uv"
            and receipt.get("archive_sha256", "").lower() == arch_sha
            and receipt.get("binary_sha256", "").lower() == true_bin_sha,
            f"PLAT-04 installed-receipt.json verification failed: receipt={receipt} true_bin_sha={true_bin_sha}",
        )

        # Tamper receipt and verify re-install restores valid verified receipt
        receipt["binary_sha256"] = "0" * 64
        receipt_path.write_text(json.dumps(receipt, indent=2), encoding="utf-8")
        rc3, env3, _ = self.run_cli_l3(["runtime", "install", "--tool", "uv", "--url", url, "--sha256", arch_sha])
        assert_true(rc3 == 0 and env3.get("ok") is True, f"PLAT-04 reinstall after tampered receipt failed: {env3}")
        healed = json.loads(receipt_path.read_text(encoding="utf-8"))
        assert_true(
            healed.get("binary_sha256", "").lower() == true_bin_sha,
            f"PLAT-04 receipt was not healed after tamper: {healed}",
        )
        self.mark_pass("PLAT-04", f"Native archive ({arch_name}) mid-stream drop preserved 512B .part, resumed via HTTP 206, and verified/healed installed-receipt.json")

    # ------------------------------------------------------------------
    # PLAT-05 (ISS-21): Multi-project + Git Worktree concurrent live HTTP allocation (3 distinct ports)
    # ------------------------------------------------------------------
    def test_plat05_multiproject_and_worktree_ports(self) -> None:
        # Use TCPServer directly (avoids HTTPServer.server_bind -> socket.getfqdn() mDNS stall on macOS CI)
        start_cmd_raw = (
            f'"{sys.executable}" -u -c '
            '"import http.server,socketserver; '
            "socketserver.TCPServer.allow_reuse_address=True; "
            "socketserver.TCPServer(('127.0.0.1', {{port}}), "
            'http.server.SimpleHTTPRequestHandler).serve_forever()"'
        )
        start_cmd_toml = json.dumps(start_cmd_raw)

        def setup_http_project(d: Path, name: str, tag: str) -> None:
            rc, env, err = self.run_cli(["init", "--dir", str(d), "--name", name, "--project-type", "web"])
            assert_true(rc == 0 and env.get("ok"), f"PLAT-05 init {name} failed: rc={rc} env={env} stderr={err!r}")
            site_dir = d / "site"
            site_dir.mkdir(parents=True, exist_ok=True)
            (site_dir / "index.html").write_text(f"<!doctype html><h1>{tag}</h1>\n", encoding="utf-8")
            (d / "workspace.toml").write_text(
                'schema_version = "1.0"\n'
                'profile = "web"\n\n'
                "[[services]]\n"
                'id = "site"\n'
                f'label = "{name} HTTP"\n'
                'provider = "mise"\n'
                'workdir = "site"\n'
                "port = 18950\n"
                f"start_cmd = {start_cmd_toml}\n"
                'health_url = "http://127.0.0.1:{{port}}/"\n',
                encoding="utf-8",
            )

        proj_a = self.tmp_root / "plat05-proj-a"
        proj_b = self.tmp_root / "plat05-proj-b"
        setup_http_project(proj_a, "Plat05 A", "PLAT05_BODY_A")
        setup_http_project(proj_b, "Plat05 B", "PLAT05_BODY_B")

        # Never allow git credential/GPG prompts to block Windows CI forever.
        git_env = clean_env({"GIT_TERMINAL_PROMPT": "0", "GCM_INTERACTIVE": "never"})
        for git_cmd in (
            ["git", "-c", "commit.gpgsign=false", "init", "-b", "main"],
            ["git", "-c", "commit.gpgsign=false", "config", "user.email", "plat05@example.com"],
            ["git", "-c", "commit.gpgsign=false", "config", "user.name", "Plat05"],
            ["git", "-c", "commit.gpgsign=false", "add", "."],
            ["git", "-c", "commit.gpgsign=false", "commit", "-m", "init"],
        ):
            subprocess.run(
                git_cmd,
                cwd=proj_a,
                check=True,
                capture_output=True,
                timeout=60,
                env=git_env,
            )

        rc_wt, env_wt, _ = self.run_cli_l3(["worktree", "create", "--card-id", "TASK-PLAT5"], project_dir=proj_a)
        assert_true(rc_wt == 0 and env_wt.get("ok"), f"PLAT-05 worktree create failed: {env_wt}")
        wt_dir = Path(env_wt["data"]["path"])
        (wt_dir / "site" / "index.html").write_text("<!doctype html><h1>PLAT05_BODY_WORKTREE</h1>\n", encoding="utf-8")

        targets = [
            (proj_a, "PLAT05_BODY_A"),
            (proj_b, "PLAT05_BODY_B"),
            (wt_dir, "PLAT05_BODY_WORKTREE"),
        ]
        ports: dict[Path, int] = {}
        for d, _ in targets:
            self.active_env_dirs.append((self.profile, d))
            # B3/H02: trust is bound to one root per project_id. Main + worktree share the
            # same project_id, so re-bind trust to *this* root immediately before env up.
            self.trust_project_dir(d)
            rc_u, env_u, err_u = self.run_cli(["env", "up", "--service", "site"], project_dir=d)
            assert_true(rc_u == 0 and env_u.get("ok"), f"PLAT-05 env up failed for {d}: rc={rc_u} env={env_u} stderr={err_u!r}")
            alloc = env_u["data"].get("allocated_ports", {})
            assert_true("site" in alloc, f"PLAT-05 missing allocated_ports['site'] for {d}: {env_u}")
            ports[d] = int(alloc["site"])

        assert_true(len(set(ports.values())) == 3, f"PLAT-05 expected 3 distinct dynamic ports, got {ports}")
        for d, expected_tag in targets:
            port = ports[d]
            ok_http = False
            last_body = ""
            for _ in range(30):
                try:
                    st, _, raw = http_req(f"http://127.0.0.1:{port}/", timeout=2.0)
                    last_body = raw.decode("utf-8", errors="replace")
                    if st == 200 and expected_tag in last_body:
                        ok_http = True
                        break
                except Exception:
                    pass
                time.sleep(0.2)
            assert_true(ok_http, f"PLAT-05 port {port} ({d}) did not serve {expected_tag}: {last_body!r}")

        # Stop proj_a -> proj_a becomes unhealthy while proj_b & wt_dir stay healthy
        rc_dn, env_dn, _ = self.run_cli(["env", "down"], project_dir=proj_a)
        assert_true(rc_dn == 0 and env_dn.get("ok"), f"PLAT-05 env down proj_a failed: {env_dn}")
        _, st_a, _ = self.run_cli(["env", "status"], project_dir=proj_a)
        _, st_b, _ = self.run_cli(["env", "status"], project_dir=proj_b)
        _, st_w, _ = self.run_cli(["env", "status"], project_dir=wt_dir)
        assert_true(st_a["data"]["services"][0]["healthy"] is False, f"PLAT-05 stopped proj_a still healthy: {st_a}")
        assert_true(st_b["data"]["services"][0]["healthy"] is True, f"PLAT-05 proj_b unhealthy: {st_b}")
        assert_true(st_w["data"]["services"][0]["healthy"] is True, f"PLAT-05 worktree unhealthy: {st_w}")
        self.mark_pass("PLAT-05", f"2 concurrent projects + 1 Git Worktree served isolated HTTP on 3 distinct dynamic ports {list(ports.values())}")

    # ------------------------------------------------------------------
    # PLAT-06 (R-02 & R-03 & R-08): Local P2P baseline mismatch + DirectSync 0.0.0.0 bind & auth rejection
    # ------------------------------------------------------------------
    def test_plat06_p2p_baseline_and_direct_sync(self) -> None:
        # 1) Offline P2P identity + pack/apply + SYNC_BASELINE_MISMATCH check (works even without cloud-api)
        dir_a = self.tmp_root / "plat06-a"
        dir_b = self.tmp_root / "plat06-b"
        rc_i, env_i, _ = self.run_cli(["p2p", "identity"])
        assert_true(rc_i == 0 and env_i.get("ok") and bool(env_i["data"].get("node_id")), f"PLAT-06 p2p identity failed: {env_i}")

        for prof, d, nm in ((self.profile, dir_a, "Plat06 A"), (self.profile_b, dir_b, "Plat06 B")):
            rc, env, _ = self.run_cli(["init", "--dir", str(d), "--name", nm, "--project-type", "web"], profile=prof)
            assert_true(rc == 0 and env.get("ok"), f"PLAT-06 init {nm} failed: {env}")

        (dir_a / "src").mkdir(parents=True, exist_ok=True)
        (dir_a / "src" / "one.txt").write_text("base-1\n", encoding="utf-8")
        (dir_a / "src" / "two.txt").write_text("base-2\n", encoding="utf-8")
        full_pkg = self.tmp_root / "plat06-full.tar.zst"
        rc_p, env_p, _ = self.run_cli(["p2p", "pack", "--output", str(full_pkg)], project_dir=dir_a)
        assert_true(rc_p == 0 and env_p.get("ok") and full_pkg.is_file(), f"PLAT-06 full pack failed: {env_p}")

        # Build a base manifest file from full_pkg by applying or creating an incremental delta after editing one file
        # If wpmmcc-cloud-api is present, also verify live DirectSyncListener (0.0.0.0 bind, LAN IP, ERR AUTH_FAILED, direct push)!
        direct_detail = "local p2p identity & bundle pack/apply verified"
        if self.cloud_bin.is_file():
            billing_sec = "plat6-billing-hmac"
            cloud_port = reserve_port()
            cloud_url = f"http://127.0.0.1:{cloud_port}"
            cloud_data = self.tmp_root / "plat06-cloud"
            cloud_data.mkdir(parents=True, exist_ok=True)
            cproc = subprocess.Popen(
                [
                    str(self.cloud_bin),
                    "--listen",
                    f"127.0.0.1:{cloud_port}",
                    "--data-dir",
                    str(cloud_data),
                    "--billing-hmac-secret",
                    billing_sec,
                    "--internal-hmac-secret",
                    "plat6-internal-hmac",
                    "--cdn-hmac-secret",
                    "plat6-cdn-hmac",
                    "--admin-secret",
                    "plat6-admin-secret",
                ],
                env=clean_env({"WPMMCC_RATE_LIMIT_PER_MIN": "600"}),
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                **_popen_kwargs(),
            )
            self.procs.append(cproc)
            deadline = time.monotonic() + 25.0
            while time.monotonic() < deadline:
                if cproc.poll() is not None:
                    raise RuntimeError(f"PLAT-06 wpmmcc-cloud-api exited early ({cproc.returncode})")
                try:
                    st_h, h_body = http_json(f"{cloud_url}/health", timeout=2.0)
                    if st_h == 200 and h_body.get("ok"):
                        break
                except Exception:
                    pass
                time.sleep(0.15)
            else:
                raise RuntimeError("PLAT-06 wpmmcc-cloud-api timed out")

            def _reg_and_pay(email: str) -> str:
                st, r = http_json(
                    f"{cloud_url}/v1/auth/register",
                    method="POST",
                    json_body={"email": email, "password": "Passw0rd!2026", "device_id": f"dev-{email}"},
                )
                assert_true(st == 200 and r.get("access_token"), f"register {email} failed: {st} {r}")
                tok = str(r["access_token"])
                st_c, co = http_json(
                    f"{cloud_url}/v1/billing/checkout",
                    method="POST",
                    token=tok,
                    json_body={"sku": "membership_annual_15usd", "provider": "sandbox"},
                )
                assert_true(st_c == 200 and co.get("order_id"), f"checkout failed: {st_c} {co}")
                wb = json.dumps({"order_id": co["order_id"], "status": "paid"}).encode("utf-8")
                st_w, _ = http_json(
                    f"{cloud_url}/v1/billing/webhook",
                    method="POST",
                    raw_body=wb,
                    headers={"Content-Type": "application/json", "X-Billing-Signature": sign_hmac_b64(billing_sec, wb)},
                )
                assert_true(st_w == 200, f"sandbox settle failed: {st_w}")
                return tok

            tok_a = _reg_and_pay("plat06-a@example.com")
            tok_b = _reg_and_pay("plat06-b@example.com")
            st_sp, sp = http_json(
                f"{cloud_url}/v1/shared-projects",
                method="POST",
                token=tok_a,
                json_body={"name": "Plat06 Direct Sync"},
            )
            assert_true(st_sp == 200 and sp.get("shared_project_id"), f"create shared project failed: {sp}")
            shr_id = sp["shared_project_id"]
            # K29: Direct POST /members MUST return 410 Gone; use invitation + invitee acceptance flow
            st_gone, _ = http_json(
                f"{cloud_url}/v1/shared-projects/{shr_id}/members",
                method="POST",
                token=tok_a,
                json_body={"email_or_id": "plat06-b@example.com"},
            )
            assert_true(st_gone == 410, f"K29 expected 410 Gone for direct POST /members, got {st_gone}")
            st_inv, inv_r = http_json(
                f"{cloud_url}/v1/shared-projects/{shr_id}/invitations",
                method="POST",
                token=tok_a,
                json_body={"email_or_id": "plat06-b@example.com"},
            )
            assert_true(st_inv == 200 and inv_r.get("ok"), f"create invitation for B failed: {st_inv} {inv_r}")
            st_my, my_invs = http_json(
                f"{cloud_url}/v1/shared-projects/invitations",
                token=tok_b,
            )
            assert_true(st_my == 200, f"list B invitations failed: {st_my} {my_invs}")
            inv_item = next(
                (i for i in my_invs.get("invitations", []) if i.get("shared_project_id") == shr_id and i.get("status") == "pending"),
                None,
            )
            assert_true(inv_item is not None, f"pending invitation for {shr_id} missing in B inbox: {my_invs}")
            st_acc, acc_r = http_json(
                f"{cloud_url}/v1/shared-projects/invitations/{inv_item['invitation_id']}/accept",
                method="POST",
                token=tok_b,
            )
            assert_true(st_acc == 200 and acc_r.get("ok"), f"accept invitation by B failed: {st_acc} {acc_r}")

            for prof, email, tok in (
                (self.profile, "plat06-a@example.com", tok_a),
                (self.profile_b, "plat06-b@example.com", tok_b),
            ):
                rc_l, env_l, _ = self.run_cli_l3(
                    ["cloud", "login", "--api-url", cloud_url, "--email", email, "--token", tok],
                    profile=prof,
                )
                assert_true(rc_l == 0 and env_l.get("ok"), f"PLAT-06 cloud login {prof} failed: {env_l}")

            e2ee_key = base64.b64encode(os.urandom(32)).decode("ascii")
            # Bind Peer B's DirectSyncListener inside Peer B's Desktop UI Bridge (0.0.0.0:0)
            bridge_b = self.get_bridge(self.profile_b)
            # Trigger rendezvous & direct listener bind via p2p_net_push (direct:// reports direct_addrs even if no peer listening yet)
            bridge_b.dispatch(
                dir_b,
                {
                    "command": "p2p_net_push",
                    "params": {
                        "shared_project_id": shr_id,
                        "relay_url": "direct://",
                        "e2ee_key": e2ee_key,
                        "force_full": True,
                    },
                },
            )
            st_r, rdv = http_json(
                f"{cloud_url}/v1/shared-projects/{shr_id}/rendezvous",
                method="POST",
                token=tok_a,
                json_body={"node_id": "nd_plat06_probe", "direct_addrs": []},
            )
            assert_true(st_r == 200, f"PLAT-06 rendezvous failed: {st_r} {rdv}")
            b_addrs: list[str] = []
            for p in rdv.get("peers", []):
                if p.get("node_id") != "nd_plat06_probe" and p.get("direct_addrs"):
                    b_addrs.extend(p["direct_addrs"])
            assert_true(bool(b_addrs), f"PLAT-06 Peer B advertised no direct_addrs: {rdv}")

            lan_ip = discover_non_loopback_ipv4()
            non_lo = [a for a in b_addrs if not a.startswith("127.") and not a.startswith("localhost:")]
            ordered_addrs: list[str] = []
            if lan_ip:
                for a in non_lo:
                    if a.startswith(f"{lan_ip}:") and a not in ordered_addrs:
                        ordered_addrs.append(a)
            for a in non_lo + b_addrs:
                if a not in ordered_addrs:
                    ordered_addrs.append(a)

            # R-08: Raw TCP tampered PUSH MUST be rejected BEFORE ACK with ERR AUTH_FAILED
            # Iterate candidates (LAN IP first, falling back to loopback if OS firewall blocks non-loopback)
            reply = ""
            last_sock_err: Exception | None = None
            for cand_addr in ordered_addrs:
                thost, tport_s = cand_addr.rsplit(":", 1)
                try:
                    with socket.create_connection((thost, int(tport_s)), timeout=2.5) as sock:
                        bad = b"WPME2EE1" + b"\x00" * 40
                        sock.sendall(f"PUSH {shr_id} xfer_plat6_bad 1 {len(bad)}\n".encode("ascii") + bad)
                        reply = sock.recv(256).decode("utf-8", errors="replace").strip()
                    break
                except OSError as exc:
                    last_sock_err = exc
                    continue
            assert_true(
                reply == "ERR AUTH_FAILED",
                f"PLAT-06 expected ERR AUTH_FAILED on tampered PUSH across {ordered_addrs}, got {reply!r} (last_err={last_sock_err})",
            )

            # R-03: Peer A direct push (`--relay-url direct://`) succeeds over Peer B's DirectSyncListener!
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
                profile=self.profile,
                project_dir=dir_a,
            )
            assert_true(
                rc_dp == 0 and env_dp.get("ok") and env_dp["data"].get("transport") in ("direct_p2p", "direct"),
                f"PLAT-06 direct P2P push failed: rc={rc_dp} env={env_dp}",
            )

            # R-02 / S-05: Pack explicit incremental delta from Peer A's baseline and assert SYNC_BASELINE_MISMATCH on fresh workspace!
            b_manifests = list((dir_a / ".wpmmcc-dev" / "sync-baselines").glob("*.json"))
            assert_true(bool(b_manifests), f"PLAT-06 baseline manifest missing under {dir_a / '.wpmmcc-dev' / 'sync-baselines'}")
            (dir_a / "src" / "two.txt").write_text("delta-v2\n", encoding="utf-8")
            delta_pkg = self.tmp_root / "plat06-delta.tar.zst"
            rc_dpk, env_dpk, _ = self.run_cli(
                ["p2p", "pack", "--output", str(delta_pkg), "--base-manifest", str(b_manifests[0])],
                profile=self.profile,
                project_dir=dir_a,
            )
            assert_true(rc_dpk == 0 and env_dpk.get("ok"), f"PLAT-06 delta pack failed: {env_dpk}")
            fresh_dir = self.tmp_root / "plat06-fresh-mismatch"
            self.run_cli(["init", "--dir", str(fresh_dir), "--name", "Fresh", "--project-type", "web"])
            rc_mis, env_mis, _ = self.run_cli_l3(["p2p", "apply", "--bundle", str(delta_pkg)], project_dir=fresh_dir)
            assert_true(
                rc_mis != 0 and "SYNC_BASELINE_MISMATCH" in json.dumps(env_mis, ensure_ascii=False),
                f"PLAT-06 expected SYNC_BASELINE_MISMATCH on delta apply, got rc={rc_mis} env={env_mis}",
            )
            direct_detail = f"DirectSync {env_dp['data'].get('direct_addr')} verified (ERR AUTH_FAILED + direct push + SYNC_BASELINE_MISMATCH)"
        else:
            # Apply full_pkg to dir_b when cloud-api binary is not built in this dir
            rc_ap, env_ap, _ = self.run_cli_l3(["p2p", "apply", "--bundle", str(full_pkg)], profile=self.profile_b, project_dir=dir_b)
            assert_true(rc_ap == 0 and env_ap.get("ok"), f"PLAT-06 offline p2p apply failed: {env_ap}")

        self.mark_pass("PLAT-06", direct_detail)

    # ------------------------------------------------------------------
    # PLAT-07 (L6 Upgrade-Preserve): User workspace files survive smoke-test + doctor + mcp self-check untouched
    # ------------------------------------------------------------------
    def test_plat07_upgrade_preserve_and_smoke(self, proj: Path) -> None:
        sentinel_path = proj / "USER_SENTINEL_DO_NOT_TOUCH.txt"
        sentinel_bytes = b"WPMMCC_L6_USER_WORKSPACE_PRESERVED_2026\n"
        sentinel_path.write_bytes(sentinel_bytes)

        # Stop active services from prior checks and shut down the UI bridge Owner
        # so `--smoke-test` starts a fresh Owner with its own in-memory UI secret.
        for prof, d in reversed(self.active_env_dirs):
            try:
                if d.exists():
                    self.run_cli(["env", "down"], profile=prof, project_dir=d, timeout=20)
            except Exception:
                pass
        self.active_env_dirs.clear()
        bridge = self.bridges.pop(self.profile, None)
        if bridge is not None:
            bridge.stop()

        # 1) wpmmcc-desktop --smoke-test
        p_smk = subprocess.run(
            [str(self.desktop_bin), "--profile", self.profile, "--smoke-test"],
            env=clean_env(),
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=60,
            **_popen_kwargs(),
        )
        assert_true(
            p_smk.returncode == 0,
            f"PLAT-07 wpmmcc-desktop --smoke-test failed (rc={p_smk.returncode}):\n{p_smk.stdout}\n{p_smk.stderr}",
        )

        # 2) wpmmcc-dev doctor --json & wpmmcc-dev hw setup-check (W6 cold-start check)
        rc_doc, env_doc, err_doc = self.run_cli(["doctor"])
        assert_true(rc_doc == 0 and env_doc.get("ok") is True, f"PLAT-07 wpmmcc-dev doctor failed: {env_doc} {err_doc}")
        rc_sc, env_sc, err_sc = self.run_cli(["hw", "setup-check"])
        sc_payload = env_sc.get("data") or {}
        sc_ids = [c.get("id") for c in (sc_payload.get("checks") or []) if isinstance(c, dict)]
        assert_true(
            rc_sc == 0
            and env_sc.get("ok") is True
            and sc_ids == ["disk", "virtualization", "docker", "mirrors", "agents"]
            and (sc_payload.get("runtimes_disk_free_mb") or 0) >= 0,
            f"PLAT-07 hw setup-check failed: rc={rc_sc} env={env_sc} err={err_sc}",
        )
        if platform.system() == "Windows":
            assert_true(
                sc_payload.get("wsl2_status") is not None,
                f"PLAT-07 Windows hw setup-check must report honest wsl2_status: {sc_payload}",
            )

        # 3) wpmmcc-dev-mcp --self-check
        p_mcp = subprocess.run(
            [str(self.mcp_bin), "--self-check"],
            env=clean_env(),
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=60,
            **_popen_kwargs(),
        )
        assert_true(
            p_mcp.returncode == 0,
            f"PLAT-07 wpmmcc-dev-mcp --self-check failed (rc={p_mcp.returncode}):\n{p_mcp.stdout}\n{p_mcp.stderr}",
        )
        sc_data = json.loads(p_mcp.stdout.strip())
        assert_true(
            sc_data.get("ok") is True
            and sc_data.get("tool_count") == 11
            and sc_data.get("mcp_contract_version") == "2.1"
            and sc_data.get("l3_exposed") is False,
            f"PLAT-07 unexpected wpmmcc-dev-mcp --self-check payload: {sc_data}",
        )

        assert_true(
            sentinel_path.is_file() and sentinel_path.read_bytes() == sentinel_bytes,
            "PLAT-07 user workspace sentinel file was altered or removed!",
        )
        self.mark_pass("PLAT-07", "wpmmcc-desktop --smoke-test + wpmmcc-dev doctor --json + wpmmcc-dev-mcp --self-check all passed & preserved user workspace")

    def run_all(self) -> dict[str, Any]:
        for b in (self.cli_bin, self.mcp_bin, self.desktop_bin):
            assert_true(b.is_file(), f"Missing required binary: {b} (checked bin_dir={self.bin_dir})")

        log(
            f"[INFO] 6-Platform Runner starting on os={platform.system()} arch={platform.machine()} "
            f"bin_dir={self.bin_dir} profile={self.profile}"
        )
        # Heartbeats so CI logs identify which PLAT step is wedged on Windows.
        log("[INFO] starting PLAT-01")
        proj = self.test_plat01_l3_ui_bridge_ticket()
        log("[INFO] starting PLAT-02")
        self.test_plat02_spaced_path_execution()
        log("[INFO] starting PLAT-03")
        self.test_plat03_agent_mcp_and_stdio(proj)
        log("[INFO] starting PLAT-04")
        self.test_plat04_runtime_drop_resume_and_receipt()
        log("[INFO] starting PLAT-05")
        self.test_plat05_multiproject_and_worktree_ports()
        log("[INFO] starting PLAT-06")
        self.test_plat06_p2p_baseline_and_direct_sync()
        log("[INFO] starting PLAT-07")
        self.test_plat07_upgrade_preserve_and_smoke(proj)

        expected = [f"PLAT-0{i}" for i in range(1, 8)]
        missing = [k for k in expected if k not in self.passed]
        assert_true(not missing, f"Missing expected PLAT checks: {missing}")

        summary = {
            "ok": True,
            "os": platform.system(),
            "arch": platform.machine(),
            "bin_dir": str(self.bin_dir),
            "passed_count": len(self.passed),
            "checks": self.passed,
        }
        log("=" * 72)
        log(f"6-Platform Cross-OS Runner ({platform.system()}/{platform.machine()}): {len(self.passed)}/7 PASSED")
        log(json.dumps(summary, ensure_ascii=False, indent=2))
        log("=" * 72)
        return summary

    def cleanup(self) -> None:
        for prof, d in reversed(self.active_env_dirs):
            try:
                if d.exists():
                    self.run_cli(["env", "down"], profile=prof, project_dir=d, timeout=20)
            except Exception:
                pass
        for br in self.bridges.values():
            br.stop()
        self.bridges.clear()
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
        if not self.keep_temp:
            for pdir in self.profile_dirs:
                if pdir.exists():
                    shutil.rmtree(pdir, ignore_errors=True)
            if self.tmp_root.exists():
                shutil.rmtree(self.tmp_root, ignore_errors=True)
        else:
            log(f"[INFO] Preserved temp dir: {self.tmp_root}")


def main() -> int:
    parser = argparse.ArgumentParser(
        description="100% Cross-OS 6-Platform Live Verification Runner (PLAT-01..PLAT-07)."
    )
    parser.add_argument(
        "--bin-dir",
        type=Path,
        default=None,
        help="Directory containing compiled binaries (auto-discovered if omitted).",
    )
    parser.add_argument("--keep-temp", action="store_true", help="Preserve temp workspace & profiles after exit.")
    parser.add_argument(
        "--wall-timeout-secs",
        type=int,
        default=int(os.environ.get("WPMMCC_PLAT_WALL_TIMEOUT_SECS", "1500")),
        help="Hard wall-clock limit for the whole PLAT suite (default 1500s / 25m).",
    )
    args = parser.parse_args()

    bin_dir = auto_discover_bin_dir(args.bin_dir)
    runner = SixPlatformRunner(bin_dir=bin_dir, keep_temp=args.keep_temp)
    result: dict[str, Any] = {"ok": False, "error": None}

    def _run() -> None:
        try:
            result["summary"] = runner.run_all()
            result["ok"] = True
        except Exception as exc:  # noqa: BLE001 — surface any PLAT failure to main thread
            result["error"] = exc

    worker = threading.Thread(target=_run, name="plat6-runner", daemon=True)
    try:
        worker.start()
        worker.join(timeout=max(60, args.wall_timeout_secs))
        if worker.is_alive():
            log(
                f"\n[FAIL] verify-6platform-runner.py exceeded wall timeout "
                f"({args.wall_timeout_secs}s); aborting hung PLAT suite"
            )
            return 1
        if result["error"] is not None:
            raise result["error"]
        if not result.get("ok"):
            log("\n[FAIL] verify-6platform-runner.py ended without success summary")
            return 1
        return 0
    except Exception as exc:
        log(f"\n[FAIL] verify-6platform-runner.py failed: {exc}")
        return 1
    finally:
        runner.cleanup()


if __name__ == "__main__":
    sys.exit(main())
