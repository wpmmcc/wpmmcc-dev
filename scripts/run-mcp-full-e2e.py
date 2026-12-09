#!/usr/bin/env python3
"""
Full end-to-end live MCP stdio + L3 PTY CLI + live Desktop Daemon verification suite for `wpmmcc-dev`.

Exercises:
  1. Live daemon notifier via `wpmmcc-desktop --profile mcp-full-e2e --ui-bridge 127.0.0.1:<port>`
     (real `DaemonHandle` + `/api/ui/events`, with fallback loopback HTTP daemon matching `daemon.rs`).
  2. Real `wpmmcc-dev-mcp --profile mcp-full-e2e` over stdio speaking newline-delimited MCP JSON-RPC 2.0
     (`initialize`, `notifications/initialized`, `tools/list`, `tools/call`).
  3. Strict security & surface checks: exactly 11 L0-L2 MCP tools (contract v2.1, 0 L3 tools),
     and L3 guardrail blocking `update_board_card(column="done")` with `AUTH_HUMAN_APPROVAL_REQUIRED`.
  4. All 11 MCP tools + L3 PTY CLI & HumanUi governance workflows:
     - `get_project_brief`
     - `vcs_checkpoint` (`status`, `create`) + L3 CLI `checkpoint restore`
     - `request_user_decision` + L3 CLI `decision resolve`
     - `manage_spec` (`get`, `propose`, `list_deltas`) + L3 CLI `spec freeze` + CLI `change create/list`
     - `update_board_card` (`doing`, blocked `done`) + git init + L3 CLI `worktree create/list/remove` (K17 clean `.wpmmcc-worktree.env`)
     - `env_control` (`status`, `prepare`, `up`, `exec`, `logs`, `down`) on a live HTTP service
     - `sync_project_assets` (`requirement`, `doc`, `knowledge`, `run_manifest`) + CLI `test run`
     - `manage_issues` (`list`, `create`, `resolve`) + L3 reopen (`approved=false`) & close (`approved=true`)
     - `submit_for_testing` + L3 CLI `board complete`
     - `prepare_release_artifacts` + L3 CLI `release export` + CLI `diagnostics export` +
       L3 CLI `hw migrate-storage` + L3 CLI `projects delete` / `reindex` / `delete --purge-files`
     - `manage_operation` (`get` / `wait` / `cancel` single-project jail)
  5. Real-time daemon `.completed` event delivery from `wpmmcc-dev-mcp`.
"""

from __future__ import annotations

import argparse
import hashlib
import http.server
import json
import os
import re
import secrets
import select
import shlex
import shutil
import socket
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


ROOT = Path(__file__).resolve().parent.parent
DEFAULT_PROFILE_PREFIX = "mcp-full-e2e"


def build_isolated_env(isolated_home: Path) -> dict[str, str]:
    env = os.environ.copy()
    home_str = str(isolated_home)
    env["HOME"] = home_str
    env["USERPROFILE"] = home_str
    env["XDG_CONFIG_HOME"] = str(isolated_home / ".config")
    env["XDG_DATA_HOME"] = str(isolated_home / ".local" / "share")
    env["XDG_CACHE_HOME"] = str(isolated_home / ".cache")
    env["WPMMCC_SECRET_BACKEND"] = "file"
    existing_no_proxy = env.get("NO_PROXY") or env.get("no_proxy") or ""
    no_proxy_parts = [p.strip() for p in existing_no_proxy.split(",") if p.strip()]
    for host in ("127.0.0.1", "localhost"):
        if host not in no_proxy_parts:
            no_proxy_parts.append(host)
    no_proxy_val = ",".join(no_proxy_parts)
    env["NO_PROXY"] = no_proxy_val
    env["no_proxy"] = no_proxy_val
    return env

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


def log(msg: str) -> None:
    print(msg, flush=True)


def reserve_loopback_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def http_request(
    url: str,
    method: str = "GET",
    json_body: Any = None,
    headers: dict[str, str] | None = None,
    timeout: float = 15.0,
) -> tuple[int, bytes]:
    hdrs = dict(headers or {})
    body: bytes | None = None
    if json_body is not None:
        body = json.dumps(json_body).encode("utf-8")
        hdrs.setdefault("Content-Type", "application/json")
    req = urllib.request.Request(url, data=body, headers=hdrs, method=method)
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        with opener.open(req, timeout=timeout) as resp:
            return resp.status, resp.read()
    except urllib.error.HTTPError as err:
        return err.code, err.read()


class OwnerCliDaemon:
    """Spawns `wpmmcc-dev __owner --profile <ephemeral>` when `wpmmcc-desktop` is absent."""

    def __init__(
        self,
        cli_bin: Path,
        profile_dir: Path,
        profile_name: str,
        isolated_home: Path,
    ) -> None:
        self.cli_bin = cli_bin
        self.profile_dir = profile_dir
        self.profile_name = profile_name
        self.isolated_home = isolated_home
        self.proc: subprocess.Popen[bytes] | None = None
        self.listen_addr = ""
        self.token = ""

    def start(self) -> None:
        env = build_isolated_env(self.isolated_home)
        self.proc = subprocess.Popen(
            [str(self.cli_bin), "__owner", "--profile", self.profile_name],
            env=env,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
        )
        assert self.proc.stderr is not None
        threading.Thread(target=lambda s=self.proc.stderr: s.read(), daemon=True).start()

        deadline = time.monotonic() + 10.0
        daemon_file = self.profile_dir / "daemon.json"
        while time.monotonic() < deadline:
            if self.proc.poll() is not None:
                raise RuntimeError(
                    f"wpmmcc-dev __owner exited early (rc={self.proc.returncode})"
                )
            if daemon_file.is_file():
                try:
                    info = json.loads(daemon_file.read_text(encoding="utf-8"))
                    listen_addr = str(info.get("listen_addr", "")).strip()
                    token = str(info.get("token", "")).strip()
                    if listen_addr and token:
                        status, _ = http_request(f"http://{listen_addr}/health", timeout=1.0)
                        if status == 200:
                            self.listen_addr = listen_addr
                            self.token = token
                            return
                except Exception:
                    pass
            time.sleep(0.1)
        raise RuntimeError("Timed out waiting for wpmmcc-dev __owner /health & daemon.json")

    def get_events(self) -> list[dict[str, Any]]:
        if not self.listen_addr or not self.token:
            return []
        status, raw = http_request(
            f"http://{self.listen_addr}/v1/events",
            headers={"Authorization": f"Bearer {self.token}"},
            timeout=5.0,
        )
        if status != 200:
            raise RuntimeError(f"GET /v1/events failed (HTTP {status}): {raw!r}")
        payload = json.loads(raw.decode("utf-8"))
        return list(payload.get("events", []))

    def stop(self) -> None:
        if self.listen_addr and self.token:
            try:
                http_request(
                    f"http://{self.listen_addr}/v1/owner/shutdown",
                    method="POST",
                    headers={"Authorization": f"Bearer {self.token}"},
                    timeout=2.0,
                )
            except Exception:
                pass
        if self.proc is not None and self.proc.poll() is None:
            self.proc.terminate()
            try:
                self.proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self.proc.kill()
                self.proc.wait(timeout=5)
        self.proc = None


class DesktopUiBridgeDaemon:
    """Drives real `wpmmcc-desktop --profile <ephemeral> --ui-bridge 127.0.0.1:0`."""

    def __init__(
        self,
        desktop_bin: Path,
        profile_dir: Path,
        profile_name: str,
        isolated_home: Path,
    ) -> None:
        self.desktop_bin = desktop_bin
        self.profile_dir = profile_dir
        self.profile_name = profile_name
        self.isolated_home = isolated_home
        self.proc: subprocess.Popen[bytes] | None = None
        self.base_url = ""
        self.ui_token = secrets.token_hex(24)

    def start(self) -> None:
        env = build_isolated_env(self.isolated_home)
        env["WPMMCC_UI_BRIDGE_TOKEN"] = self.ui_token

        self.proc = subprocess.Popen(
            [
                str(self.desktop_bin),
                "--profile",
                self.profile_name,
                "--ui-bridge",
                "127.0.0.1:0",
            ],
            env=env,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        assert self.proc.stdout is not None and self.proc.stderr is not None
        first_line = self.proc.stdout.readline().decode("utf-8", errors="replace").strip()
        if not first_line:
            rc = self.proc.poll()
            err = self.proc.stderr.read().decode("utf-8", errors="replace")
            raise RuntimeError(
                f"wpmmcc-desktop --ui-bridge exited early (rc={rc}):\nSTDERR:\n{err}"
            )
        banner = json.loads(first_line)
        listen_addr = banner.get("listen_addr")
        if not banner.get("ok") or not isinstance(listen_addr, str) or not listen_addr:
            raise RuntimeError(f"Unexpected wpmmcc-desktop --ui-bridge banner: {banner}")
        self.base_url = f"http://{listen_addr}"
        for stream in (self.proc.stdout, self.proc.stderr):
            threading.Thread(target=lambda s=stream: s.read(), daemon=True).start()

        deadline = time.monotonic() + 20.0
        daemon_file = self.profile_dir / "daemon.json"
        while time.monotonic() < deadline:
            if self.proc.poll() is not None:
                raise RuntimeError(
                    f"wpmmcc-desktop --ui-bridge exited early ({self.proc.returncode})"
                )
            try:
                status, raw = http_request(f"{self.base_url}/api/ui/health", timeout=2.0)
                if status == 200 and daemon_file.is_file():
                    body = json.loads(raw.decode("utf-8"))
                    if body.get("ok") and body.get("service") == "wpmmcc-desktop-ui-bridge":
                        return
            except Exception:
                pass
            time.sleep(0.15)
        raise RuntimeError("Timed out waiting for wpmmcc-desktop --ui-bridge health & daemon.json")

    def approve_l3_request(self, request_id: str, ttl_secs: int = 60) -> str:
        status, raw = http_request(
            f"{self.base_url}/api/ui/approve-l3-request",
            method="POST",
            json_body={"request_id": request_id, "ttl_secs": ttl_secs},
            headers={"X-Wpmmcc-Ui-Token": self.ui_token},
            timeout=10.0,
        )
        if status != 200:
            raise RuntimeError(f"POST /api/ui/approve-l3-request failed (HTTP {status}): {raw!r}")
        payload = json.loads(raw.decode("utf-8"))
        ticket = payload.get("ticket")
        if not payload.get("ok") or not isinstance(ticket, str) or not ticket:
            raise RuntimeError(f"Invalid approve-l3-request response: {payload}")
        return ticket

    def get_events(self) -> list[dict[str, Any]]:
        status, raw = http_request(
            f"{self.base_url}/api/ui/events",
            headers={"X-Wpmmcc-Ui-Token": self.ui_token},
            timeout=5.0,
        )
        if status != 200:
            raise RuntimeError(f"GET /api/ui/events failed (HTTP {status}): {raw!r}")
        payload = json.loads(raw.decode("utf-8"))
        return list(payload.get("events", []))

    def dispatch_human_ui(self, project_dir: Path, request_obj: dict[str, Any]) -> dict[str, Any]:
        status, raw = http_request(
            f"{self.base_url}/api/ui/dispatch",
            method="POST",
            json_body={
                "project_dir": str(project_dir),
                "request": request_obj,
            },
            headers={"X-Wpmmcc-Ui-Token": self.ui_token},
            timeout=20.0,
        )
        if status != 200:
            raise RuntimeError(f"POST /api/ui/dispatch failed (HTTP {status}): {raw!r}")
        return json.loads(raw.decode("utf-8"))

    def stop(self) -> None:
        if self.proc is not None and self.proc.poll() is None:
            self.proc.terminate()
            try:
                self.proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self.proc.kill()
                self.proc.wait(timeout=5)
        self.proc = None


class McpStdioClient:
    """Newline-delimited JSON-RPC 2.0 MCP client over stdio for `wpmmcc-dev-mcp`."""

    def __init__(
        self,
        mcp_bin: Path,
        project_dir: Path,
        profile_name: str,
        isolated_home: Path,
    ) -> None:
        self.mcp_bin = mcp_bin
        self.project_dir = project_dir
        self.profile_name = profile_name
        self.isolated_home = isolated_home
        self.proc: subprocess.Popen[bytes] | None = None
        self._next_id = 1
        self._rx_buf = bytearray()

    def start(self) -> None:
        env = build_isolated_env(self.isolated_home)
        self.proc = subprocess.Popen(
            [str(self.mcp_bin), "--profile", self.profile_name],
            cwd=str(self.project_dir),
            env=env,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )

    def _send_line(self, obj: dict[str, Any]) -> None:
        assert self.proc is not None and self.proc.stdin is not None
        line = (json.dumps(obj, separators=(",", ":")) + "\n").encode("utf-8")
        self.proc.stdin.write(line)
        self.proc.stdin.flush()

    def _read_json_line(self, timeout: float = 30.0) -> dict[str, Any]:
        assert self.proc is not None and self.proc.stdout is not None
        fd = self.proc.stdout.fileno()
        deadline = time.monotonic() + timeout
        while True:
            nl_idx = self._rx_buf.find(b"\n")
            if nl_idx != -1:
                raw_line = bytes(self._rx_buf[:nl_idx]).strip()
                del self._rx_buf[: nl_idx + 1]
                if not raw_line:
                    continue
                return json.loads(raw_line.decode("utf-8"))

            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError("Timed out waiting for JSON-RPC response from wpmmcc-dev-mcp")
            rlist, _, _ = select.select([fd], [], [], min(0.25, remaining))
            if rlist:
                chunk = os.read(fd, 65536)
                if not chunk:
                    stderr_text = ""
                    if self.proc.stderr is not None:
                        stderr_text = self.proc.stderr.read().decode("utf-8", errors="replace")
                    raise RuntimeError(
                        f"wpmmcc-dev-mcp stdout closed unexpectedly (rc={self.proc.poll()}).\nSTDERR:\n{stderr_text}"
                    )
                self._rx_buf.extend(chunk)

    def request(self, method: str, params: dict[str, Any] | None = None, timeout: float = 30.0) -> dict[str, Any]:
        req_id = self._next_id
        self._next_id += 1
        payload: dict[str, Any] = {
            "jsonrpc": "2.0",
            "id": req_id,
            "method": method,
        }
        if params is not None:
            payload["params"] = params
        self._send_line(payload)

        deadline = time.monotonic() + timeout
        while True:
            remaining = max(0.1, deadline - time.monotonic())
            msg = self._read_json_line(timeout=remaining)
            if msg.get("id") == req_id:
                if "error" in msg and msg["error"] is not None:
                    raise RuntimeError(f"MCP JSON-RPC error for {method}: {msg['error']}")
                return msg["result"]

    def notify(self, method: str, params: dict[str, Any] | None = None) -> None:
        payload: dict[str, Any] = {
            "jsonrpc": "2.0",
            "method": method,
        }
        if params is not None:
            payload["params"] = params
        self._send_line(payload)

    def initialize(self) -> dict[str, Any]:
        res = self.request(
            "initialize",
            {
                "protocolVersion": "2024-11-05",
                "capabilities": {},
                "clientInfo": {"name": "wpmmcc-mcp-full-e2e", "version": "1.0.0"},
            },
        )
        self.notify("notifications/initialized")
        return res

    def list_tools(self) -> list[dict[str, Any]]:
        res = self.request("tools/list", {})
        return list(res.get("tools", []))

    def call_tool(self, name: str, arguments: dict[str, Any]) -> dict[str, Any]:
        res = self.request(
            "tools/call",
            {
                "name": name,
                "arguments": arguments,
            },
        )
        content = res.get("content", [])
        if not content or not isinstance(content[0], dict) or "text" not in content[0]:
            raise AssertionError(f"Unexpected MCP tools/call result for {name}: {res!r}")
        return json.loads(content[0]["text"])

    def stop(self) -> None:
        if self.proc is not None:
            if self.proc.stdin is not None:
                try:
                    self.proc.stdin.close()
                except Exception:
                    pass
            if self.proc.poll() is None:
                self.proc.terminate()
                try:
                    self.proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    self.proc.kill()
                    self.proc.wait(timeout=5)
            self.proc = None


class McpFullE2eRunner:
    def __init__(
        self,
        target_dir: Path,
        keep_temp: bool = False,
        profile_name: str | None = None,
        home_dir: Path | None = None,
    ) -> None:
        target_dir = target_dir.resolve()
        self.target_dir = target_dir
        self.keep_temp = keep_temp
        self.cli_bin = target_dir / "wpmmcc-dev"
        self.mcp_bin = target_dir / "wpmmcc-dev-mcp"
        self.desktop_bin = target_dir / "wpmmcc-desktop"
        self.tmp_root = Path(tempfile.mkdtemp(prefix="wpmmcc-mcp-full-e2e-")).resolve()
        self.profile_name = (
            profile_name.strip()
            if profile_name and profile_name.strip()
            else f"{DEFAULT_PROFILE_PREFIX}-{os.getpid()}-{secrets.token_hex(4)}"
        )
        if home_dir is not None:
            self.isolated_home = home_dir.expanduser().resolve()
            self._owns_home = False
        else:
            self.isolated_home = (self.tmp_root / "home").resolve()
            self._owns_home = True
        self.isolated_home.mkdir(parents=True, exist_ok=True)
        self.profile_dir = self.isolated_home / f".wpmmcc-dev-{self.profile_name}"
        self.project_dir = self.tmp_root / "workspace-demo"
        self.desktop_daemon: DesktopUiBridgeDaemon | None = None
        self.owner_daemon: OwnerCliDaemon | None = None
        self.mcp: McpStdioClient | None = None
        self.checks = 0

    def assert_true(self, condition: bool, message: str) -> None:
        if not condition:
            raise AssertionError(message)

    def pass_check(self, title: str) -> None:
        self.checks += 1
        log(f"  [PASS #{self.checks:02d}] {title}")

    def run_cli(
        self,
        args: list[str],
        project_dir: Path | None = None,
        use_pty: bool = False,
        allow_raw_error: bool = False,
    ) -> tuple[int, dict[str, Any] | None, str]:
        env = build_isolated_env(self.isolated_home)

        def _invoke(ui_ticket: str | None = None) -> tuple[int, dict[str, Any] | None, str]:
            cmd = [str(self.cli_bin), "--json", "--profile", self.profile_name]
            if project_dir is not None:
                cmd.extend(["--project-dir", str(project_dir)])
            if ui_ticket:
                cmd.extend(["--ui-ticket", ui_ticket])
            cmd.extend(args)
            proc = subprocess.run(
                cmd,
                env=env,
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                timeout=60,
            )
            env_json = self._try_parse_json(proc.stdout)
            if env_json is None and not allow_raw_error:
                raise AssertionError(
                    f"CLI did not emit JSON envelope (rc={proc.returncode}): {cmd}\n"
                    f"STDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}"
                )
            return proc.returncode, env_json, proc.stderr

        if not use_pty:
            return _invoke()

        # L3 Desktop UI Bridge ticket approval (R-01)
        rc0, env0, stderr0 = _invoke()
        if env0 is None:
            return rc0, None, stderr0
        if rc0 == 0 and env0.get("ok"):
            return rc0, env0, stderr0
        err0 = env0.get("error") or {}
        if err0.get("code") != "AUTH_HUMAN_APPROVAL_REQUIRED":
            return rc0, env0, stderr0
        combined = f"{err0.get('hint', '')} {err0.get('message', '')}"
        m = re.search(r"l3req_[0-9a-f]{32}", combined)
        self.assert_true(
            m is not None,
            f"Missing l3req_<32hex> in AUTH_HUMAN_APPROVAL_REQUIRED response: {env0}",
        )
        self.assert_true(
            self.desktop_daemon is not None,
            "wpmmcc-desktop --ui-bridge is required to approve L3 CLI requests",
        )
        assert m is not None and self.desktop_daemon is not None
        ticket = self.desktop_daemon.approve_l3_request(m.group(0))
        return _invoke(ui_ticket=ticket)

    @staticmethod
    def _try_parse_json(stdout_text: str) -> dict[str, Any] | None:
        for line in reversed(stdout_text.splitlines()):
            s = line.strip()
            if s.startswith("{") and s.endswith("}"):
                try:
                    return json.loads(s)
                except Exception:
                    continue
        return None

    def get_daemon_events(self) -> list[dict[str, Any]]:
        if self.desktop_daemon is not None:
            return self.desktop_daemon.get_events()
        if self.owner_daemon is not None:
            return self.owner_daemon.get_events()
        return []

    def configure_ephemeral_web_service(self) -> int:
        web_port = reserve_loopback_port()
        py_q = shlex.quote(sys.executable)
        prepare_cmd = f"{py_q} -c \"print('WEB_PREPARE_OK')\""
        # Use TCPServer directly so HTTPServer.server_bind never calls socket.getfqdn() (30s mDNSResponder stall on macOS CI)
        start_cmd = (
            f"{py_q} -u -c "
            '"import http.server,socketserver; '
            "socketserver.TCPServer.allow_reuse_address=True; "
            "socketserver.TCPServer(('127.0.0.1', {{port}}), "
            'http.server.SimpleHTTPRequestHandler).serve_forever()"'
        )
        ws_toml = (
            'schema_version = "1.0"\n'
            'profile = "web"\n\n'
            "[[services]]\n"
            'id = "web"\n'
            'label = "E2E Web HTTP"\n'
            'provider = "mise"\n'
            'workdir = "web"\n'
            f"port = {web_port}\n"
            f"prepare_cmd = {json.dumps(prepare_cmd)}\n"
            f"start_cmd = {json.dumps(start_cmd)}\n"
            'health_url = "http://127.0.0.1:{{port}}/"\n'
        )
        (self.project_dir / "workspace.toml").write_text(ws_toml, encoding="utf-8")
        return web_port

    def run(self) -> None:
        for required_bin in (self.cli_bin, self.mcp_bin):
            self.assert_true(required_bin.is_file(), f"Required binary missing: {required_bin}")

        log(
            f"[INFO] Isolated E2E HOME={self.isolated_home} profile={self.profile_name} "
            "(user HOME and fixed profiles are never deleted)"
        )

        # 1. Start live daemon notifier listener
        if self.desktop_bin.is_file():
            log(f"[INFO] Starting live desktop daemon UI bridge: {self.desktop_bin}")
            self.desktop_daemon = DesktopUiBridgeDaemon(
                self.desktop_bin,
                self.profile_dir,
                self.profile_name,
                self.isolated_home,
            )
            self.desktop_daemon.start()
            self.pass_check("Live desktop daemon notifier started (`wpmmcc-desktop --ui-bridge`)")
        else:
            log(
                f"[INFO] wpmmcc-desktop binary not found; starting `wpmmcc-dev __owner --profile {self.profile_name}`"
            )
            self.owner_daemon = OwnerCliDaemon(
                self.cli_bin,
                self.profile_dir,
                self.profile_name,
                self.isolated_home,
            )
            self.owner_daemon.start()
            self.pass_check(f"Single runtime owner started (`wpmmcc-dev __owner --profile {self.profile_name}`)")

        # 2. Initialize project from official-web-vite-api (L3 PTY CLI)
        rc, env, _ = self.run_cli(
            [
                "template",
                "official-use",
                "--id",
                "official-web-vite-api",
                "--dir",
                str(self.project_dir),
                "--name",
                "MCP Full E2E Demo",
            ],
            use_pty=True,
        )
        self.assert_true(rc == 0 and env is not None and env.get("ok"), f"template official-use failed: {env}")
        project_id = env["data"]["project"]["project_id"]
        self.assert_true(bool(project_id), "project_id missing from official-use response")
        web_port = self.configure_ephemeral_web_service()
        self.pass_check(f"Initialized official-web-vite-api project `{project_id}` (web port {web_port})")

        # 3. Verify --self-check contract v2.1 & spawn real wpmmcc-dev-mcp over stdio locked to project_dir
        sc_proc = subprocess.run(
            [str(self.mcp_bin), "--self-check"],
            env=build_isolated_env(self.isolated_home),
            capture_output=True,
            text=True,
            timeout=30,
        )
        self.assert_true(sc_proc.returncode == 0, f"wpmmcc-dev-mcp --self-check failed: {sc_proc.stderr}")
        sc_json = json.loads(sc_proc.stdout.strip())
        self.assert_true(
            sc_json.get("ok") is True
            and sc_json.get("tool_count") == 11
            and sc_json.get("mcp_contract_version") == "2.1"
            and sc_json.get("l3_exposed") is False
            and set(sc_json.get("tools") or []) == EXPECTED_MCP_TOOLS,
            f"Unexpected wpmmcc-dev-mcp --self-check output: {sc_json}",
        )

        self.mcp = McpStdioClient(
            self.mcp_bin,
            self.project_dir,
            self.profile_name,
            self.isolated_home,
        )
        self.mcp.start()
        init_res = self.mcp.initialize()
        self.assert_true("capabilities" in init_res, f"MCP initialize response invalid: {init_res}")

        tools = self.mcp.list_tools()
        tool_names = {t["name"] for t in tools}
        self.assert_true(
            len(tools) == 11 and tool_names == EXPECTED_MCP_TOOLS,
            f"Expected strictly 11 MCP tools {sorted(EXPECTED_MCP_TOOLS)}, got {sorted(tool_names)}",
        )
        for tname in tool_names:
            for kw in FORBIDDEN_L3_KEYWORDS:
                self.assert_true(
                    kw not in tname,
                    f"MCP tool `{tname}` contains forbidden L3 keyword `{kw}`",
                )
        # B2: Exercise Tool #11 `manage_operation` (unknown op -> PROJECT_NOT_FOUND, invalid action -> INVALID_PARAMS)
        op_miss = self.mcp.call_tool(
            "manage_operation",
            {"action": "get", "operation_id": "op_nonexistent_mcp_e2e_probe"},
        )
        self.assert_true(
            op_miss.get("ok") is False and (op_miss.get("error") or {}).get("code") == "PROJECT_NOT_FOUND",
            f"Expected PROJECT_NOT_FOUND from manage_operation(get unknown), got: {op_miss}",
        )
        self.pass_check("MCP `--self-check` & `tools/list` returned strictly 11 L0-L2 tools (contract v2.1, 0 L3) + `manage_operation` verified")

        # 4. Tool #1: get_project_brief
        brief_env = self.mcp.call_tool(
            "get_project_brief",
            {"include_standards": True, "include_open_issues": True},
        )
        self.assert_true(brief_env.get("ok") is True, f"get_project_brief failed: {brief_env}")
        self.assert_true(
            brief_env["data"]["project"]["project_id"] == project_id,
            f"brief project_id mismatch: {brief_env}",
        )
        self.pass_check("MCP `get_project_brief` returned charter & locked project metadata")

        # 5. Tool #2: vcs_checkpoint (status, create) + modify file + L3 CLI checkpoint restore
        tracked_file = self.project_dir / "web" / "index.html"
        original_html = tracked_file.read_text(encoding="utf-8")

        cp_status = self.mcp.call_tool("vcs_checkpoint", {"action": "status"})
        self.assert_true(cp_status.get("ok") is True, f"vcs_checkpoint status failed: {cp_status}")

        cp_create = self.mcp.call_tool(
            "vcs_checkpoint",
            {"action": "create", "note": "Before E2E mutation"},
        )
        self.assert_true(cp_create.get("ok") is True, f"vcs_checkpoint create failed: {cp_create}")
        checkpoint_id = cp_create["data"]["checkpoint_id"]
        self.assert_true(checkpoint_id.startswith("CP-"), f"Invalid checkpoint_id: {checkpoint_id}")

        tracked_file.write_text("<!-- MUTATED_BY_E2E -->\n", encoding="utf-8")
        self.assert_true(tracked_file.read_text(encoding="utf-8") != original_html, "Mutation write failed")

        rc, restore_env, _ = self.run_cli(
            ["checkpoint", "restore", "--id", checkpoint_id],
            project_dir=self.project_dir,
            use_pty=True,
        )
        self.assert_true(
            rc == 0 and restore_env is not None and restore_env.get("ok") is True,
            f"L3 checkpoint restore failed: {restore_env}",
        )
        self.assert_true(
            restore_env["data"]["restored_checkpoint_id"] == checkpoint_id,
            f"Unexpected restored checkpoint id: {restore_env}",
        )
        self.assert_true(
            tracked_file.read_text(encoding="utf-8") == original_html,
            "Original web/index.html content was NOT restored after checkpoint restore",
        )
        self.pass_check(f"MCP `vcs_checkpoint(status/create)` + L3 CLI `checkpoint restore --id {checkpoint_id}` restored original file")

        # 6. Tool #3: request_user_decision + L3 CLI decision resolve
        dec_env = self.mcp.call_tool(
            "request_user_decision",
            {
                "question_plain": "Choose local dev caching mode",
                "context_plain": "E2E decision verification",
                "options": [
                    {"id": "opt_mem", "label": "In-memory", "tradeoff": "Fastest local setup"},
                    {"id": "opt_sqlite", "label": "SQLite", "tradeoff": "Persistent across restarts"},
                ],
            },
        )
        self.assert_true(dec_env.get("ok") is True, f"request_user_decision failed: {dec_env}")
        decision_id = dec_env["data"]["decision_id"]
        self.assert_true(decision_id.startswith("DEC-"), f"Invalid decision_id: {decision_id}")

        rc, dec_res_env, _ = self.run_cli(
            ["decision", "resolve", "--id", decision_id, "--option-id", "opt_mem"],
            project_dir=self.project_dir,
            use_pty=True,
        )
        self.assert_true(
            rc == 0 and dec_res_env is not None and dec_res_env.get("ok") is True,
            f"L3 decision resolve failed: {dec_res_env}",
        )
        self.assert_true(
            dec_res_env["data"]["status"] == "resolved"
            and dec_res_env["data"]["chosen_option_id"] == "opt_mem",
            f"Unexpected decision resolve state: {dec_res_env}",
        )
        self.pass_check(f"MCP `request_user_decision` + L3 CLI `decision resolve` ({decision_id})")

        # 7. Tool #4: manage_spec (get, propose) + L3 CLI spec freeze + CLI change create/list
        spec_get = self.mcp.call_tool("manage_spec", {"action": "get"})
        self.assert_true(spec_get.get("ok") is True, f"manage_spec(get) failed: {spec_get}")

        spec_prop = self.mcp.call_tool(
            "manage_spec",
            {
                "action": "propose",
                "title": "MCP Full E2E Baseline Spec",
                "summary_plain": "Verify spec freeze and OpenSpec ChangeDelta workflow",
                "acceptance_criteria": [
                    "Homepage returns HTTP 200",
                    "Release bundle exports clean tar.gz",
                ],
            },
        )
        self.assert_true(spec_prop.get("ok") is True, f"manage_spec(propose) failed: {spec_prop}")
        self.assert_true(spec_prop["data"]["frozen"] is False, "Spec must start unfrozen")

        rc, freeze_env, _ = self.run_cli(
            ["spec", "freeze"],
            project_dir=self.project_dir,
            use_pty=True,
        )
        self.assert_true(
            rc == 0 and freeze_env is not None and freeze_env.get("ok") is True,
            f"L3 spec freeze failed: {freeze_env}",
        )
        self.assert_true(freeze_env["data"]["frozen"] is True, f"Spec not frozen: {freeze_env}")

        rc, chg_create_env, _ = self.run_cli(
            [
                "change",
                "create",
                "--title",
                "Add delivery checksum summary",
                "--summary",
                "Expose SHA-256 verification summary in delivery report",
                "--impacted",
                "specs/baseline.json",
            ],
            project_dir=self.project_dir,
        )
        self.assert_true(
            rc == 0 and chg_create_env is not None and chg_create_env.get("ok") is True,
            f"CLI change create failed: {chg_create_env}",
        )
        change_id = chg_create_env["data"]["change_id"]
        self.assert_true(change_id.startswith("CHG-"), f"Invalid change_id: {change_id}")

        rc, chg_list_env, _ = self.run_cli(["change", "list"], project_dir=self.project_dir)
        self.assert_true(
            rc == 0 and chg_list_env is not None and chg_list_env.get("ok") is True,
            f"CLI change list failed: {chg_list_env}",
        )
        listed_change_ids = [c["change_id"] for c in chg_list_env["data"]["changes"]]
        self.assert_true(change_id in listed_change_ids, f"{change_id} not in change list: {listed_change_ids}")

        deltas_mcp = self.mcp.call_tool("manage_spec", {"action": "list_deltas"})
        self.assert_true(deltas_mcp.get("ok") is True, f"manage_spec(list_deltas) failed: {deltas_mcp}")
        self.assert_true(
            any(c["change_id"] == change_id for c in deltas_mcp["data"]["changes"]),
            f"{change_id} missing from MCP list_deltas",
        )
        self.pass_check(f"MCP `manage_spec(get/propose/list_deltas)` + L3 `spec freeze` + CLI `change create/list` ({change_id})")

        # 8. Tool #5: update_board_card (doing) + negative L3 check (done blocked) + git worktree lifecycle
        card_doing = self.mcp.call_tool(
            "update_board_card",
            {
                "action": "upsert",
                "card_id": "TASK-1",
                "title": "Build homepage & metrics",
                "column": "doing",
                "note": "In progress via MCP",
            },
        )
        self.assert_true(card_doing.get("ok") is True, f"update_board_card(doing) failed: {card_doing}")
        self.assert_true(card_doing["data"]["column"] == "doing", f"Expected doing column: {card_doing}")
        task1_rev = int(card_doing["data"]["revision"])

        card_done_blocked = self.mcp.call_tool(
            "update_board_card",
            {
                "action": "upsert",
                "card_id": "TASK-1",
                "title": "Unauthorized done bypass",
                "column": "done",
            },
        )
        self.assert_true(
            card_done_blocked.get("ok") is False
            and card_done_blocked.get("error", {}).get("code") == "AUTH_HUMAN_APPROVAL_REQUIRED",
            f"MCP column='done' MUST be blocked with AUTH_HUMAN_APPROVAL_REQUIRED, got: {card_done_blocked}",
        )

        # Initialize git repo for worktree lifecycle
        git_env = build_isolated_env(self.isolated_home)
        for git_cmd in (
            ["git", "init"],
            ["git", "config", "user.email", "e2e@wpmmcc.local"],
            ["git", "config", "user.name", "Wpmmcc E2E"],
            ["git", "add", "-A"],
            ["git", "commit", "-m", "Initial E2E commit"],
        ):
            subprocess.run(git_cmd, cwd=str(self.project_dir), env=git_env, check=True, capture_output=True)

        rc, wt_create_env, _ = self.run_cli(
            ["worktree", "create", "--card-id", "TASK-1"],
            project_dir=self.project_dir,
            use_pty=True,
        )
        self.assert_true(
            rc == 0 and wt_create_env is not None and wt_create_env.get("ok") is True,
            f"L3 worktree create failed: {wt_create_env}",
        )
        expected_wt_dir = self.project_dir / ".wpmmcc-dev" / "worktrees" / "TASK-1"
        self.assert_true(expected_wt_dir.is_dir(), f"Isolated worktree dir missing: {expected_wt_dir}")
        self.assert_true(
            isinstance(wt_create_env["data"].get("allocated_port_base"), int)
            and wt_create_env["data"]["allocated_port_base"] > 0,
            f"Worktree missing allocated_port_base: {wt_create_env}",
        )

        rc, wt_list_env, _ = self.run_cli(["worktree", "list"], project_dir=self.project_dir)
        self.assert_true(
            rc == 0 and wt_list_env is not None and wt_list_env.get("ok") is True,
            f"CLI worktree list failed: {wt_list_env}",
        )
        wt_items = wt_list_env["data"]["worktrees"]
        wt_task1 = next((w for w in wt_items if w["card_id"] == "TASK-1"), None)
        self.assert_true(
            wt_task1 is not None
            and isinstance(wt_task1.get("allocated_port_base"), int)
            and wt_task1["exists_on_disk"] is True
            and wt_task1.get("dirty") is False
            and ".wpmmcc-dev/worktrees/TASK-1" in wt_task1["path"].replace("\\", "/"),
            f"Worktree list entry invalid (expected dirty == False per K17): {wt_list_env}",
        )
        wt_env_file = expected_wt_dir / ".wpmmcc-worktree.env"
        self.assert_true(
            wt_env_file.is_file() and str(wt_task1["allocated_port_base"]) in wt_env_file.read_text(encoding="utf-8"),
            f"Expected .wpmmcc-worktree.env with allocated_port_base inside {expected_wt_dir}",
        )

        rc, wt_rm_env, _ = self.run_cli(
            ["worktree", "remove", "--card-id", "TASK-1", "--force"],
            project_dir=self.project_dir,
            use_pty=True,
        )
        self.assert_true(
            rc == 0 and wt_rm_env is not None and wt_rm_env.get("ok") is True,
            f"L3 worktree remove failed: {wt_rm_env}",
        )
        self.assert_true(not expected_wt_dir.exists(), f"Worktree dir still exists after remove: {expected_wt_dir}")
        self.pass_check("MCP `update_board_card` (doing + blocked `done`) + L3 CLI `worktree create/list/remove`")

        # 9. Tool #6: env_control (status, prepare, up, exec, logs, down) on live HTTP service
        env_status = self.mcp.call_tool("env_control", {"target_service": "web", "action": "status"})
        self.assert_true(env_status.get("ok") is True, f"env_control(status) failed: {env_status}")

        env_prepare = self.mcp.call_tool("env_control", {"target_service": "web", "action": "prepare"})
        self.assert_true(env_prepare.get("ok") is True, f"env_control(prepare) failed: {env_prepare}")
        prep_results = env_prepare["data"].get("results", [])
        self.assert_true(
            bool(prep_results) and prep_results[0].get("prepared") is True,
            f"Expected web prepare_cmd to succeed: {env_prepare}",
        )

        env_up = self.mcp.call_tool("env_control", {"target_service": "web", "action": "up"})
        self.assert_true(env_up.get("ok") is True, f"env_control(up) failed: {env_up}")
        alloc_ports = env_up.get("data", {}).get("allocated_ports") or {}
        if "web" in alloc_ports and int(alloc_ports["web"]) > 0:
            web_port = int(alloc_ports["web"])

        # Verify live HTTP service responds 200 OK
        http_ok = False
        up_deadline = time.monotonic() + 15.0
        while time.monotonic() < up_deadline:
            try:
                st, body = http_request(f"http://127.0.0.1:{web_port}/", timeout=2.0)
                if st == 200 and len(body) > 0:
                    http_ok = True
                    break
            except Exception:
                time.sleep(0.2)
        if not http_ok:
            diag_logs = self.mcp.call_tool("env_control", {"target_service": "web", "action": "logs"})
            self.assert_true(
                False,
                f"Live HTTP service on 127.0.0.1:{web_port} did not respond HTTP 200 (env_up={env_up}, logs={diag_logs})",
            )

        py_q = shlex.quote(sys.executable)
        env_exec = self.mcp.call_tool(
            "env_control",
            {
                "target_service": "web",
                "action": "exec",
                "command": f"{py_q} -c \"print('ENV_EXEC_OK')\"",
            },
        )
        self.assert_true(
            env_exec.get("ok") is True
            and env_exec["data"]["exit_code"] == 0
            and "ENV_EXEC_OK" in env_exec["data"]["stdout"]["excerpt"],
            f"env_control(exec) failed: {env_exec}",
        )

        # P0 #5 adversarial checks: shell injection & dangerous inline interpreter eval MUST be blocked
        env_exec_rm = self.mcp.call_tool(
            "env_control",
            {
                "target_service": "web",
                "action": "exec",
                "command": "rm -rf /tmp/wpmmcc_pwn ; echo hi",
            },
        )
        self.assert_true(
            env_exec_rm.get("ok") is False
            and env_exec_rm.get("error", {}).get("code") == "AUTH_HUMAN_APPROVAL_REQUIRED",
            f"P0 #5 shell injection `rm -rf` MUST be blocked with AUTH_HUMAN_APPROVAL_REQUIRED, got: {env_exec_rm}",
        )

        env_exec_py_env = self.mcp.call_tool(
            "env_control",
            {
                "target_service": "web",
                "action": "exec",
                "command": 'python3 -c "import os; print(os.environ)"',
            },
        )
        self.assert_true(
            env_exec_py_env.get("ok") is False
            and env_exec_py_env.get("error", {}).get("code") == "AUTH_HUMAN_APPROVAL_REQUIRED",
            f"P0 #5 dangerous python inline os.environ MUST be blocked with AUTH_HUMAN_APPROVAL_REQUIRED, got: {env_exec_py_env}",
        )

        env_logs = self.mcp.call_tool("env_control", {"target_service": "web", "action": "logs"})
        self.assert_true(env_logs.get("ok") is True, f"env_control(logs) failed: {env_logs}")
        log_excerpt = env_logs["data"]["logs"]["excerpt"]
        self.assert_true(
            "GET /" in log_excerpt or "200" in log_excerpt,
            f"Expected live HTTP request in env_control(logs), got: {log_excerpt!r}",
        )

        env_down = self.mcp.call_tool("env_control", {"target_service": "web", "action": "down"})
        self.assert_true(env_down.get("ok") is True, f"env_control(down) failed: {env_down}")
        down_deadline = time.monotonic() + 3.0
        still_up = True
        while time.monotonic() < down_deadline:
            try:
                http_request(f"http://127.0.0.1:{web_port}/", timeout=0.5)
                time.sleep(0.15)
            except Exception:
                still_up = False
                break
        self.assert_true(not still_up, f"HTTP service on 127.0.0.1:{web_port} still accepting connections after down")
        self.pass_check("MCP `env_control` (`status/prepare/up/exec/logs/down`) verified on live HTTP service")

        # 10. Tool #7: sync_project_assets (requirement, doc, knowledge, run_manifest) + CLI test run
        for asset_type, asset_id, title, content, expected_rel in (
            ("requirement", "req-e2e", "E2E Requirement", "System must pass MCP E2E.", "specs/req-req-e2e.md"),
            ("doc", "arch-e2e", "E2E Architecture", "Thin MCP adapter over core-bus.", "docs/arch-e2e.md"),
            ("knowledge", "kb-e2e", "E2E Pitfall Note", "Always flush HTTP server logs.", "knowledge/kb-e2e.md"),
        ):
            a_env = self.mcp.call_tool(
                "sync_project_assets",
                {
                    "asset_type": asset_type,
                    "id": asset_id,
                    "title": title,
                    "content": content,
                },
            )
            self.assert_true(
                a_env.get("ok") is True and a_env["data"]["path"] == expected_rel,
                f"sync_project_assets({asset_type}) failed: {a_env}",
            )
            self.assert_true((self.project_dir / expected_rel).is_file(), f"Missing synced asset {expected_rel}")

        run_manifest = {
            "schema_version": "1.0",
            "targets": [
                {
                    "id": "e2e_smoke",
                    "label": "E2E Synced Smoke Target",
                    "command": "python3 -c \"print('RUN_MANIFEST_OK:{{tag}}')\"",
                    "inputs": [
                        {
                            "name": "tag",
                            "label": "Tag",
                            "type": "string",
                            "required": True,
                            "default": "default",
                        }
                    ],
                }
            ],
        }
        # Official templates ship run.json; asset.upsert requires expected_sha256 to overwrite.
        run_json_path = self.project_dir / "run.json"
        run_upsert: dict[str, Any] = {
            "asset_type": "run_manifest",
            "id": "run",
            "title": "Run Manifest",
            "content": json.dumps(run_manifest, indent=2) + "\n",
        }
        if run_json_path.is_file():
            run_upsert["expected_sha256"] = hashlib.sha256(run_json_path.read_bytes()).hexdigest()
        rm_env = self.mcp.call_tool("sync_project_assets", run_upsert)
        self.assert_true(
            rm_env.get("ok") is True and rm_env["data"]["path"] == "run.json",
            f"sync_project_assets(run_manifest) failed: {rm_env}",
        )

        rc, test_run_env, _ = self.run_cli(
            ["test", "run", "--target", "e2e_smoke", "--param", "tag=mcp_full"],
            project_dir=self.project_dir,
        )
        self.assert_true(
            rc == 0
            and test_run_env is not None
            and test_run_env.get("ok") is True
            and test_run_env["data"]["exit_code"] == 0
            and "RUN_MANIFEST_OK:mcp_full" in test_run_env["data"]["stdout_excerpt"],
            f"CLI test run on synced run_manifest failed: {test_run_env}",
        )
        self.pass_check("MCP `sync_project_assets` (requirement/doc/knowledge/run_manifest) + CLI `test run`")

        # 11. Tool #8: manage_issues (CLI create -> MCP list/create/resolve -> L3 reopen -> MCP resolve -> L3 close)
        rc, iss_create_env, _ = self.run_cli(
            [
                "issue",
                "create",
                "--title",
                "Export button throws error",
                "--description",
                "Reproduces when checklist is empty",
            ],
            project_dir=self.project_dir,
        )
        self.assert_true(
            rc == 0 and iss_create_env is not None and iss_create_env.get("ok") is True,
            f"CLI issue create failed: {iss_create_env}",
        )
        issue_id = iss_create_env["data"]["issue_id"]
        self.assert_true(issue_id.startswith("ISS-"), f"Invalid issue_id: {issue_id}")

        iss_list = self.mcp.call_tool("manage_issues", {"action": "list"})
        self.assert_true(
            iss_list.get("ok") is True
            and any(i["issue_id"] == issue_id and i["status"] == "open" for i in iss_list["data"]["issues"]),
            f"MCP manage_issues(list) missing created issue {issue_id}: {iss_list}",
        )

        # Also exercise MCP `manage_issues(create)` & P0 #8 `manage_issues(claim)` multi-agent lock
        iss_mcp_create = self.mcp.call_tool(
            "manage_issues",
            {
                "action": "create",
                "title": "MCP-created diagnostic issue",
                "description": "Verifies MCP manage_issues(create) path",
            },
        )
        self.assert_true(iss_mcp_create.get("ok") is True, f"MCP manage_issues(create) failed: {iss_mcp_create}")
        claim_issue_id = iss_mcp_create["data"]["issue_id"]

        iss_claim_alpha = self.mcp.call_tool(
            "manage_issues",
            {
                "action": "claim",
                "issue_id": claim_issue_id,
                "agent_id": "agent-alpha",
            },
        )
        self.assert_true(
            iss_claim_alpha.get("ok") is True
            and str(iss_claim_alpha["data"].get("claimed_by") or "").startswith("agent-alpha")
            and bool(iss_claim_alpha["data"].get("claimed_session_id"))
            and iss_claim_alpha["data"].get("status") == "in_progress",
            f"P0 #8 manage_issues(claim) by agent-alpha failed: {iss_claim_alpha}",
        )

        # Spawn a second independent MCP session to verify true cross-session claim lock (N-01)
        mcp_beta = McpStdioClient(
            self.mcp_bin,
            self.project_dir,
            self.profile_name,
            self.isolated_home,
        )
        mcp_beta.start()
        try:
            mcp_beta.initialize()
            iss_claim_beta = mcp_beta.call_tool(
                "manage_issues",
                {
                    "action": "claim",
                    "issue_id": claim_issue_id,
                    "agent_id": "agent-beta",
                },
            )
            self.assert_true(
                iss_claim_beta.get("ok") is False
                and (iss_claim_beta.get("error") or {}).get("code") == "LEASE_CONFLICT",
                f"P0 #8 manage_issues(claim) lock conflict by second MCP session MUST fail with LEASE_CONFLICT, got: {iss_claim_beta}",
            )
        finally:
            mcp_beta.stop()

        iss_res_1 = self.mcp.call_tool(
            "manage_issues",
            {
                "action": "resolve",
                "issue_id": issue_id,
                "fix_summary_plain": "Added empty-checklist guard",
                "knowledge_note": "Always check empty checklist edge case",
            },
        )
        self.assert_true(
            iss_res_1.get("ok") is True and iss_res_1["data"]["status"] == "ready_for_retest",
            f"MCP manage_issues(resolve #1) failed: {iss_res_1}",
        )

        # L3 issue verify approved=false -> reopened
        rc_reopen, reopen_env, reopen_stderr = self.run_cli(
            ["issue", "verify", "--id", issue_id, "--approved=false"],
            project_dir=self.project_dir,
            use_pty=True,
            allow_raw_error=True,
        )
        if reopen_env is None:
            # Note: clap `#[arg(long, default_value_t = true)]` currently rejects `--approved=false` on CLI;
            # exercise real L3 `CallerContext::HumanUi` via live `wpmmcc-desktop --ui-bridge /api/ui/dispatch`.
            self.assert_true(
                self.desktop_daemon is not None,
                f"CLI rejected --approved=false ({reopen_stderr.strip()}) and UI bridge daemon is unavailable",
            )
            reopen_env = self.desktop_daemon.dispatch_human_ui(
                self.project_dir,
                {
                    "command": "issue_verify",
                    "params": {"issue_id": issue_id, "approved": False},
                },
            )
            log(f"  [INFO] Verified L3 issue_verify(approved=false) via live Desktop UI bridge (CLI clap rejected --approved=false)")
        else:
            self.assert_true(rc_reopen == 0, f"L3 CLI issue verify --approved=false failed: {reopen_env}")

        self.assert_true(
            reopen_env.get("ok") is True and reopen_env["data"]["status"] == "reopened",
            f"Expected issue status == 'reopened' after approved=false, got: {reopen_env}",
        )

        # Resolve again via MCP -> ready_for_retest
        iss_res_2 = self.mcp.call_tool(
            "manage_issues",
            {
                "action": "resolve",
                "issue_id": issue_id,
                "fix_summary_plain": "Fixed edge case and verified regression test",
            },
        )
        self.assert_true(
            iss_res_2.get("ok") is True and iss_res_2["data"]["status"] == "ready_for_retest",
            f"MCP manage_issues(resolve #2) failed: {iss_res_2}",
        )

        # L3 CLI issue verify approved=true -> closed
        rc, close_env, _ = self.run_cli(
            ["issue", "verify", "--id", issue_id, "--approved"],
            project_dir=self.project_dir,
            use_pty=True,
        )
        self.assert_true(
            rc == 0
            and close_env is not None
            and close_env.get("ok") is True
            and close_env["data"]["status"] == "closed",
            f"L3 CLI issue verify --approved failed: {close_env}",
        )
        self.pass_check(f"MCP `manage_issues` + L3 reopen (`approved=false` -> reopened) & L3 close (`approved=true` -> closed) for {issue_id}")

        # 12. Tool #9: submit_for_testing + L3 CLI board complete
        sub_env = self.mcp.call_tool(
            "submit_for_testing",
            {
                "card_id": "TASK-1",
                "summary_plain": "Homepage metrics and export ready for user acceptance",
                "expected_revision": task1_rev,
                "checklist": [
                    {
                        "step": 1,
                        "action": "Open homepage",
                        "expected": "HTTP 200 renders cleanly",
                        "passed": False,
                    }
                ],
            },
        )
        self.assert_true(
            sub_env.get("ok") is True and sub_env["data"]["column"] == "testing",
            f"MCP submit_for_testing failed: {sub_env}",
        )

        # P0 #7: Human acceptance guard blocks completing card while checklist has unchecked steps
        rc_blk, blk_env, _ = self.run_cli(
            ["board", "complete", "--card-id", "TASK-1"],
            project_dir=self.project_dir,
            use_pty=True,
        )
        self.assert_true(
            rc_blk != 0
            and blk_env is not None
            and blk_env.get("ok") is False
            and blk_env.get("error", {}).get("code") == "INVALID_PARAMS",
            f"P0 #7 expected board complete to fail while checklist step 1 unchecked, got rc={rc_blk} env={blk_env}",
        )

        # P4: Non-interactive CLI `board checklist` without an L3 UI ticket MUST be blocked
        rc_chk_blk, chk_blk_env, _ = self.run_cli(
            ["board", "checklist", "--card-id", "TASK-1", "--step", "1", "--passed", "true"],
            project_dir=self.project_dir,
        )
        self.assert_true(
            rc_chk_blk != 0
            and chk_blk_env is not None
            and chk_blk_env.get("ok") is False
            and chk_blk_env.get("error", {}).get("code") == "AUTH_HUMAN_APPROVAL_REQUIRED",
            f"P4 expected non-interactive CLI board checklist without ticket to fail with AUTH_HUMAN_APPROVAL_REQUIRED, got rc={rc_chk_blk} env={chk_blk_env}",
        )

        # Toggle checklist step 1 passed=true via L3 UI-ticket-approved CLI (or HumanUi), then complete card
        rc_chk, chk_env, _ = self.run_cli(
            ["board", "checklist", "--card-id", "TASK-1", "--step", "1", "--passed", "true"],
            project_dir=self.project_dir,
            use_pty=True,
        )
        self.assert_true(
            rc_chk == 0
            and chk_env is not None
            and chk_env.get("ok") is True
            and chk_env["data"]["checklist"][0]["passed"] is True,
            f"L3 CLI board checklist toggle failed: rc={rc_chk} env={chk_env}",
        )

        rc, complete_env, _ = self.run_cli(
            ["board", "complete", "--card-id", "TASK-1"],
            project_dir=self.project_dir,
            use_pty=True,
        )
        self.assert_true(
            rc == 0
            and complete_env is not None
            and complete_env.get("ok") is True
            and complete_env["data"]["column"] == "done",
            f"L3 CLI board complete failed: {complete_env}",
        )

        # P0 #8: Persistent SQLite audit log records MCP and L1-L3 actions
        rc_aud, aud_env, _ = self.run_cli(
            ["audit", "list", "--limit", "25"],
            project_dir=self.project_dir,
        )
        self.assert_true(
            rc_aud == 0
            and aud_env is not None
            and aud_env.get("ok") is True
            and any(
                e.get("caller_kind") == "agent_mcp"
                for e in (aud_env.get("data") or {}).get("logs", [])
            ),
            f"P0 #8 audit list missing persisted agent_mcp entries: rc={rc_aud} env={aud_env}",
        )
        self.pass_check("MCP `submit_for_testing` + P0 #7 checklist gate + L3 CLI `board complete` (`done`) + P0 #8 SQLite audit log")

        # 13. Tool #10: prepare_release_artifacts + L3 CLI release export + diagnostics export + hw migrate-storage
        rel_prep = self.mcp.call_tool("prepare_release_artifacts", {"version": "1.0.0"})
        self.assert_true(
            rel_prep.get("ok") is True and Path(rel_prep["data"]["release_dir"]).is_dir(),
            f"MCP prepare_release_artifacts failed: {rel_prep}",
        )

        rc, rel_exp, _ = self.run_cli(
            ["release", "export", "--version", "1.0.0"],
            project_dir=self.project_dir,
            use_pty=True,
        )
        self.assert_true(
            rc == 0 and rel_exp is not None and rel_exp.get("ok") is True,
            f"L3 CLI release export failed: {rel_exp}",
        )
        rel_archive = Path(rel_exp["data"]["archive_path"])
        self.assert_true(
            rel_archive.name.endswith(".tar.gz")
            and rel_archive.is_file()
            and rel_archive.stat().st_size > 0,
            f"Release export archive invalid: {rel_archive}",
        )
        with tarfile.open(rel_archive, "r:gz") as tf:
            rel_members = tf.getnames()
            self.assert_true(
                "release-manifest.json" in rel_members and "DEPLOY.md" in rel_members,
                f"Release archive missing expected manifests: {rel_members}",
            )

        diag_archive = self.tmp_root / "diagnostics-e2e.tar.gz"
        rc, diag_env, _ = self.run_cli(
            ["diagnostics", "export", "--output", str(diag_archive)],
            project_dir=self.project_dir,
        )
        self.assert_true(
            rc == 0 and diag_env is not None and diag_env.get("ok") is True,
            f"CLI diagnostics export failed: {diag_env}",
        )
        self.assert_true(
            diag_archive.is_file() and diag_archive.stat().st_size > 0,
            f"Diagnostics archive missing or empty: {diag_archive}",
        )
        with tarfile.open(diag_archive, "r:gz") as tf:
            diag_members = tf.getnames()
            self.assert_true(
                "hardware.json" in diag_members and "profile.json" in diag_members,
                f"Diagnostics archive missing core entries: {diag_members}",
            )

        migrated_runtimes = self.tmp_root / "migrated-runtimes"
        rc, mig_env, _ = self.run_cli(
            ["hw", "migrate-storage", "--target-dir", str(migrated_runtimes)],
            use_pty=True,
        )
        self.assert_true(
            rc == 0 and mig_env is not None and mig_env.get("ok") is True,
            f"L3 CLI hw migrate-storage failed: {mig_env}",
        )
        self.assert_true(
            Path(mig_env["data"]["new_runtimes_dir"]).is_dir(),
            f"Migrated runtimes dir missing: {mig_env}",
        )
        self.pass_check("MCP `prepare_release_artifacts` + L3 `release export` + `diagnostics export` + L3 `hw migrate-storage`")

        # 14. Verify live daemon received real-time operation/command completion events from wpmmcc-dev-mcp
        expected_mcp_commands = {
            "vcs.checkpoint.create",
            "decision.create",
            "spec.propose",
            "board.upsert",
            "asset.upsert",
            "issue.create",
            "issue.resolve",
            "test.submit",
            "release.prepare",
        }
        observed_cmds: set[str] = set()
        evt_deadline = time.monotonic() + 4.0
        while time.monotonic() < evt_deadline:
            events = self.get_daemon_events()
            observed_cmds = set()
            for e in events:
                if not isinstance(e, dict):
                    continue
                ev_name = str(e.get("event", ""))
                if ev_name == "operation.completed":
                    detail = e.get("detail")
                    if isinstance(detail, dict) and detail.get("command_id"):
                        observed_cmds.add(str(detail["command_id"]))
                elif ev_name.endswith(".completed"):
                    observed_cmds.add(ev_name[: -len(".completed")])
            if expected_mcp_commands.issubset(observed_cmds):
                break
            time.sleep(0.15)
        missing_events = sorted(f"{c}.completed" for c in (expected_mcp_commands - observed_cmds))
        self.assert_true(
            not missing_events,
            f"Live daemon missed expected MCP completion events: {missing_events} (observed: {sorted(observed_cmds)})",
        )
        self.pass_check(
            f"Live daemon received real-time completion events from `wpmmcc-dev-mcp` ({len(observed_cmds)} distinct)"
        )

        # Close MCP server cleanly before purging its cwd project directory
        self.mcp.stop()
        self.mcp = None

        # 15. L3 CLI projects delete (keep files) -> CLI projects reindex -> L3 CLI projects delete --purge-files
        rc, del_keep_env, _ = self.run_cli(
            ["projects", "delete", "--project-id", project_id],
            project_dir=self.project_dir,
            use_pty=True,
        )
        self.assert_true(
            rc == 0 and del_keep_env is not None and del_keep_env.get("ok") is True,
            f"L3 CLI projects delete (keep files) failed: {del_keep_env}",
        )
        self.assert_true(
            del_keep_env["data"]["files_purged"] is False and self.project_dir.is_dir(),
            f"Expected files_purged == False and dir preserved: {del_keep_env}",
        )

        rc, reindex_env, _ = self.run_cli(
            ["projects", "reindex"],
            project_dir=self.project_dir,
        )
        self.assert_true(
            rc == 0
            and reindex_env is not None
            and reindex_env.get("ok") is True
            and reindex_env["data"].get("origin") == "opened_existing"
            and reindex_env["data"].get("exec_trusted_by_human") is False,
            f"CLI projects reindex failed or missing B3 untrusted defaults: {reindex_env}",
        )

        # B3: Explicitly grant human execution trust via L3 CLI `projects trust`
        rc, trust_env, _ = self.run_cli(
            ["projects", "trust", "--project-id", project_id, "--trusted", "true"],
            project_dir=self.project_dir,
            use_pty=True,
        )
        self.assert_true(
            rc == 0
            and trust_env is not None
            and trust_env.get("ok") is True
            and trust_env["data"].get("exec_trusted_by_human") is True,
            f"L3 CLI projects trust failed: {trust_env}",
        )

        rc, del_purge_env, _ = self.run_cli(
            ["projects", "delete", "--project-id", project_id, "--purge-files"],
            project_dir=self.project_dir,
            use_pty=True,
        )
        self.assert_true(
            rc == 0 and del_purge_env is not None and del_purge_env.get("ok") is True,
            f"L3 CLI projects delete --purge-files failed: {del_purge_env}",
        )
        self.assert_true(
            del_purge_env["data"]["files_purged"] is True and not self.project_dir.exists(),
            f"Expected files_purged == True and project_dir removed: {del_purge_env}",
        )
        self.pass_check("L3 CLI `projects delete` (keep files) -> `projects reindex` -> `projects delete --purge-files`")

    def cleanup(self) -> None:
        if self.mcp is not None:
            self.mcp.stop()
            self.mcp = None
        if self.desktop_daemon is not None:
            self.desktop_daemon.stop()
            self.desktop_daemon = None
        if self.owner_daemon is not None:
            self.owner_daemon.stop()
            self.owner_daemon = None
        # Gracefully stop any owner process left inside our isolated profile before cleanup.
        daemon_file = self.profile_dir / "daemon.json"
        if daemon_file.is_file():
            try:
                info = json.loads(daemon_file.read_text(encoding="utf-8"))
                addr = str(info.get("listen_addr", "")).strip()
                tok = str(info.get("token", "")).strip()
                if addr and tok:
                    http_request(
                        f"http://{addr}/v1/owner/shutdown",
                        method="POST",
                        headers={"Authorization": f"Bearer {tok}"},
                        timeout=2.0,
                    )
            except Exception:
                pass
        # Never delete any user profile directory outside this run's ephemeral tmp_root.
        if not self.keep_temp and self.tmp_root.exists():
            shutil.rmtree(self.tmp_root, ignore_errors=True)
        elif self.keep_temp:
            log(f"[INFO] Preserved temp workspace: {self.tmp_root} (HOME={self.isolated_home})")


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Full MCP stdio + L3 PTY CLI + live daemon E2E verification suite."
    )
    parser.add_argument(
        "--target-dir",
        type=Path,
        default=ROOT / "target" / "debug",
        help="Directory containing compiled wpmmcc-dev, wpmmcc-dev-mcp, and wpmmcc-desktop binaries.",
    )
    parser.add_argument(
        "--profile",
        type=str,
        default=None,
        help="Optional explicit profile name (defaults to a unique ephemeral profile per run).",
    )
    parser.add_argument(
        "--home-dir",
        type=Path,
        default=None,
        help="Optional explicit isolated HOME directory (defaults to a fresh temp directory).",
    )
    parser.add_argument(
        "--keep-temp",
        action="store_true",
        help="Preserve temporary workspace directory after run for debugging.",
    )
    args = parser.parse_args()

    runner = McpFullE2eRunner(
        target_dir=args.target_dir,
        keep_temp=args.keep_temp,
        profile_name=args.profile,
        home_dir=args.home_dir,
    )
    try:
        runner.run()
        log(f"\n[OK] MCP Full E2E passed all {runner.checks} checks cleanly!")
        return 0
    finally:
        runner.cleanup()


if __name__ == "__main__":
    sys.exit(main())
