#!/usr/bin/env python3
"""
End-to-end verification suite for ARCH-18 Remote Deployment & Agent Secret Broker:
  1. Target + Vault Credential Registration via Desktop UI Bridge (zero plaintext in files/CLI/brief)
  2. Agent CLI `remote plan propose` (L1) -> un-ticketed `remote plan apply` (blocked) -> L3 ticket approve -> apply
  3. L0 `remote probe` against live Mock 1Panel v2 (MD5 1Panel-Token signature verification)
  4. Staging Timed Lease via Human UI (`remote_staging_lease_grant`) -> un-ticketed Agent deploy + redacted logs
  5. Strict Production isolation (lease rejected on production; un-ticketed CLI blocked; BT whitelist classification)
  6. Lease revocation immediately restores fail-closed L3 block
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import secrets
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

from validation_attestation_fixture import isolated_fixture_env, stop_fixture_owners

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parent))
from mock_fault_modes import FaultConfig, apply_before_handle  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
SECRET_1PANEL = "MOCK_1PANEL_API_KEY_E2E_987"
SECRET_BAOTA = "MOCK_BAOTA_API_KEY_E2E_654"
NO_PROXY_OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}))


def log(msg: str) -> None:
    print(msg, flush=True)


def http_json(
    url: str,
    method: str = "GET",
    headers: dict[str, str] | None = None,
    json_body: Any = None,
) -> tuple[int, dict[str, Any]]:
    data = None if json_body is None else json.dumps(json_body).encode("utf-8")
    req_hdrs = {"Accept": "application/json"}
    if data is not None:
        req_hdrs["Content-Type"] = "application/json"
    if headers:
        req_hdrs.update(headers)
    req = urllib.request.Request(url, data=data, method=method, headers=req_hdrs)
    try:
        with NO_PROXY_OPENER.open(req, timeout=20) as resp:
            raw = resp.read().decode("utf-8", errors="replace")
            return resp.status, (json.loads(raw) if raw.strip() else {})
    except urllib.error.HTTPError as err:
        raw = err.read().decode("utf-8", errors="replace")
        try:
            body = json.loads(raw) if raw.strip() else {}
        except json.JSONDecodeError:
            body = {"raw": raw}
        return err.code, body


class MockPanelState:
    def __init__(self) -> None:
        self.lock = threading.Lock()
        self.onepanel_deploys = 0
        self.onepanel_probes = 0
        self.baota_probes = 0


def start_mock_panel_server(state: MockPanelState) -> tuple[ThreadingHTTPServer, int]:
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, fmt: str, *args: Any) -> None:
            return

        def _send_json(self, code: int, obj: Any) -> None:
            body = json.dumps(obj).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def _apply_fault_switch(self) -> bool:
            """Q02: WPMMCC_MOCK_FAULT short-circuit before panel auth/business logic."""
            cfg = FaultConfig.from_env()
            if not cfg.modes and cfg.delay_ms <= 0:
                return False
            action = apply_before_handle(cfg)
            if action.short_circuit is None:
                return False
            code, body, headers = action.short_circuit
            self.send_response(code)
            for k, v in headers.items():
                self.send_header(k, v)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Connection", "close")
            self.end_headers()
            if body and self.command != "HEAD":
                self.wfile.write(body)
            return True

        def _verify_1panel(self) -> bool:
            tok = self.headers.get("1Panel-Token", "")
            ts = self.headers.get("1Panel-Timestamp", "")
            expected = hashlib.md5(f"1panel{SECRET_1PANEL}{ts}".encode("utf-8")).hexdigest()
            return bool(tok and ts and tok == expected)

        def do_GET(self) -> None:
            if self._apply_fault_switch():
                return
            if self.path == "/api/v2/dashboard/base/os":
                if not self._verify_1panel():
                    self._send_json(401, {"error": "invalid 1Panel-Token"})
                    return
                with state.lock:
                    state.onepanel_probes += 1
                self._send_json(200, {"data": {"version": "v2.0.99-e2e"}})
                return
            self._send_json(404, {"error": f"Unhandled GET {self.path}"})

        def do_POST(self) -> None:
            if self._apply_fault_switch():
                return
            length = int(self.headers.get("Content-Length", "0") or "0")
            raw = self.rfile.read(length) if length > 0 else b"{}"
            if self.path == "/api/v2/containers/compose":
                if not self._verify_1panel():
                    self._send_json(401, {"error": "invalid 1Panel-Token"})
                    return
                with state.lock:
                    state.onepanel_deploys += 1
                self._send_json(200, {"code": 200, "data": {"status": "running"}})
                return
            if self.path in ("/api/v2/containers/compose/logs", "/api/v2/containers/logs"):
                if not self._verify_1panel():
                    self._send_json(401, {"error": "invalid 1Panel-Token"})
                    return
                self._send_json(
                    200,
                    {
                        "data": f"boot ok\nWARNING debug auth={SECRET_1PANEL}\nlistening :8080\n"
                    },
                )
                return
            if self.path.startswith("/system?action=GetSystemTotal"):
                with state.lock:
                    state.baota_probes += 1
                self._send_json(403, {"status": False, "msg": "当前出口 IP 不在白名单"})
                return
            self._send_json(404, {"error": f"Unhandled POST {self.path}", "len": len(raw)})

    srv = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    port = int(srv.server_address[1])
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv, port


class BrokerE2E:
    def __init__(self, target_dir: Path, keep_temp: bool = False) -> None:
        self.target_dir = target_dir
        self.keep_temp = keep_temp
        self.tmp_root = Path(tempfile.mkdtemp(prefix="wpmmcc-remote-broker-e2e-"))
        self.home_dir = self.tmp_root / "home"
        self.home_dir.mkdir(parents=True, exist_ok=True)
        self.cli_bin = target_dir / "wpmmcc-dev"
        self.desktop_bin = target_dir / "wpmmcc-desktop"
        self.profile = "remote-e2e"
        self.ui_token = secrets.token_hex(24)
        self.ui_proc: subprocess.Popen[bytes] | None = None
        self.ui_addr = ""
        self.panel_srv: ThreadingHTTPServer | None = None
        self.panel_state = MockPanelState()
        self.panel_port = 0
        self.passed = 0

    def _pass(self, label: str) -> None:
        self.passed += 1
        log(f"  [PASS #{self.passed:02d}] {label}")

    def _env(self) -> dict[str, str]:
        env = isolated_fixture_env(self.home_dir)
        return env

    def _run_cli(
        self,
        args: list[str],
        project_dir: Path | None = None,
        ui_ticket: str | None = None,
        expect_ok: bool = True,
    ) -> dict[str, Any]:
        cmd = [str(self.cli_bin), "--json", "--profile", self.profile]
        if project_dir is not None:
            cmd.extend(["--project-dir", str(project_dir)])
        if ui_ticket:
            cmd.extend(["--ui-ticket", ui_ticket])
        cmd.extend(args)
        proc = subprocess.run(
            cmd,
            env=self._env(),
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=45,
        )
        parsed: dict[str, Any] | None = None
        for line in reversed(proc.stdout.splitlines()):
            s = line.strip()
            if s.startswith("{") and s.endswith("}"):
                parsed = json.loads(s)
                break
        if parsed is None:
            raise AssertionError(
                f"Non-JSON CLI output (rc={proc.returncode}): {proc.stdout}\nERR: {proc.stderr}"
            )
        if expect_ok and (proc.returncode != 0 or not parsed.get("ok")):
            raise AssertionError(f"Expected ok=true for {args}: {parsed}\nSTDERR: {proc.stderr}")
        if not expect_ok and (proc.returncode == 0 and parsed.get("ok")):
            raise AssertionError(f"Expected failure for {args}, got success: {parsed}")
        return parsed

    def _ui_dispatch(self, project_dir: Path | None, request: dict[str, Any]) -> dict[str, Any]:
        st, body = http_json(
            f"http://{self.ui_addr}/api/ui/dispatch",
            method="POST",
            headers={"X-Wpmmcc-Ui-Token": self.ui_token},
            json_body={
                "project_dir": str(project_dir) if project_dir is not None else None,
                "request": request,
            },
        )
        if st != 200 or not body.get("ok"):
            raise AssertionError(f"UI dispatch failed (HTTP {st}) for {request}: {body}")
        return body

    def _ui_dispatch_raw(self, project_dir: Path | None, request: dict[str, Any]) -> tuple[int, dict[str, Any]]:
        return http_json(
            f"http://{self.ui_addr}/api/ui/dispatch",
            method="POST",
            headers={"X-Wpmmcc-Ui-Token": self.ui_token},
            json_body={
                "project_dir": str(project_dir) if project_dir is not None else None,
                "request": request,
            },
        )

    def _ui_approve_l3(self, req_id: str) -> str:
        st, body = http_json(
            f"http://{self.ui_addr}/api/ui/approve-l3-request",
            method="POST",
            headers={"X-Wpmmcc-Ui-Token": self.ui_token},
            json_body={"request_id": req_id, "ttl_secs": 90},
        )
        if st != 200 or not body.get("ok") or not body.get("ticket"):
            raise AssertionError(f"L3 approve failed (HTTP {st}): {body}")
        return str(body["ticket"])

    def start(self) -> None:
        for b in (self.cli_bin, self.desktop_bin):
            if not b.is_file():
                raise FileNotFoundError(f"Missing binary: {b} (run `cargo build --bins`)")

        self.panel_srv, self.panel_port = start_mock_panel_server(self.panel_state)
        env = self._env()
        env["WPMMCC_UI_BRIDGE_TOKEN"] = self.ui_token
        self.ui_proc = subprocess.Popen(
            [str(self.desktop_bin), "--profile", self.profile, "--ui-bridge", "127.0.0.1:0"],
            env=env,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        assert self.ui_proc.stdout is not None
        banner = self.ui_proc.stdout.readline().decode("utf-8", errors="replace").strip()
        info = json.loads(banner)
        assert info.get("ok") and info.get("listen_addr"), f"Bad UI bridge banner: {info}"
        self.ui_addr = str(info["listen_addr"])
        for s in (self.ui_proc.stdout, self.ui_proc.stderr):
            if s is not None:
                threading.Thread(target=lambda st=s: st.read(), daemon=True).start()
        log(f"[setup] mock panel=127.0.0.1:{self.panel_port}, ui_bridge={self.ui_addr}")

    def run(self) -> None:
        proj = self.tmp_root / "demo-proj"
        self._run_cli(["init", "--dir", str(proj), "--name", "Remote E2E Demo", "--profile", "web"])
        (proj / "deploy").mkdir(parents=True, exist_ok=True)
        (proj / "deploy" / "docker-compose.yml").write_text(
            "services:\n  web:\n    image: nginx:1.27-alpine\n    ports:\n      - \"8080:80\"\n",
            encoding="utf-8",
        )
        (proj / "index.html").write_text("<h1>Remote E2E</h1>\n", encoding="utf-8")
        self._pass("Project initialized cleanly")

        panel_base = f"http://127.0.0.1:{self.panel_port}"
        # 1. Human UI registers staging (1Panel) & production (Baota) with Vault secrets
        self._ui_dispatch(
            None,
            {
                "command": "remote_target_upsert",
                "params": {
                    "target_id": "stg-1panel",
                    "display_name": "Staging 1Panel",
                    "env_tier": "staging",
                    "connection_kind": "panel_1panel_v2",
                    "host": "127.0.0.1",
                    "mesh_ip": "100.64.0.11",
                    "port": self.panel_port,
                    "os": "linux",
                    "arch": "amd64",
                    "panel_api_base": panel_base,
                    "panel_tls_insecure": True,
                    "panel_api_token": SECRET_1PANEL,
                },
            },
        )
        self._ui_dispatch(
            None,
            {
                "command": "remote_target_upsert",
                "params": {
                    "target_id": "prd-baota",
                    "display_name": "Prod Baota",
                    "env_tier": "production",
                    "connection_kind": "panel_bt_aapanel",
                    "host": "127.0.0.1",
                    "port": self.panel_port,
                    "os": "linux",
                    "arch": "amd64",
                    "panel_api_base": panel_base,
                    "panel_tls_insecure": True,
                    "panel_api_token": SECRET_BAOTA,
                },
            },
        )

        # Verify zero plaintext leaks in target list or remote-targets.json
        listed = self._run_cli(["remote", "target", "list"])
        assert len(listed["data"]["targets"]) == 2, f"Expected 2 targets: {listed}"
        listed_raw = json.dumps(listed)
        assert SECRET_1PANEL not in listed_raw and SECRET_BAOTA not in listed_raw
        targets_json = (self.home_dir / f".wpmmcc-dev-{self.profile}" / "remote-targets.json").read_text(
            encoding="utf-8"
        )
        assert SECRET_1PANEL not in targets_json and SECRET_BAOTA not in targets_json
        self._pass("Vault stores target API tokens cleanly with zero plaintext leakage on disk or CLI")

        # 2. Agent CLI proposes L1 plan edit -> L3 approval ticket -> apply
        prop = self._run_cli(
            [
                "remote",
                "plan",
                "propose",
                "--expected-revision",
                "1",
                "--summary",
                "Bind web service to stg-1panel for E2E",
                "--plan-profile",
                "stg",
                "--env-tier",
                "staging",
                "--strategy",
                "panel_connector",
                "--service-id",
                "web",
                "--target-id",
                "stg-1panel",
                "--runtime-mode",
                "panel_managed",
            ],
            project_dir=proj,
        )
        prop_id = prop["data"]["proposal_id"]

        denied = self._run_cli(
            ["remote", "plan", "apply", "--proposal-id", prop_id, "--expected-revision", "1", "--activate-profile", "stg"],
            project_dir=proj,
            expect_ok=False,
        )
        assert denied["error"]["code"] == "AUTH_HUMAN_APPROVAL_REQUIRED"
        m = re.search(r"l3req_[0-9a-f]{32}", denied["error"]["message"] + " " + denied["error"]["hint"])
        assert m is not None, f"Missing l3req ID in {denied}"
        tkt = self._ui_approve_l3(m.group(0))
        applied = self._run_cli(
            ["remote", "plan", "apply", "--proposal-id", prop_id, "--expected-revision", "1", "--activate-profile", "stg"],
            project_dir=proj,
            ui_ticket=tkt,
        )
        assert applied["data"]["revision"] == 2
        self._pass("Agent L1 proposal queued -> human L3 ticket approved -> plan applied atomically")

        # 3. L0 probe via 1Panel MD5 signed auth
        probe = self._run_cli(["remote", "probe", "--plan-profile", "stg"], project_dir=proj)
        assert probe["data"]["healthy"] is True and self.panel_state.onepanel_probes >= 1
        assert probe["data"]["nodes"][0]["panel_version"] == "v2.0.99-e2e"
        self._pass("L0 remote probe authenticated via 1Panel MD5 signature & returned version")

        # 4. Un-leased CLI deploy must block; UI grants Staging Lease -> Agent deploys & reads redacted logs
        dep_denied = self._run_cli(["remote", "deploy", "--plan-profile", "stg"], project_dir=proj, expect_ok=False)
        assert dep_denied["error"]["code"] == "AUTH_HUMAN_APPROVAL_REQUIRED"

        self._ui_dispatch(
            proj,
            {"command": "remote_staging_lease_grant", "params": {"profile_name": "stg", "ttl_minutes": 60}},
        )
        brief = self._run_cli(["brief"], project_dir=proj)
        assert brief["data"]["remote_deploy_summary"]["has_active_staging_lease"] is True

        dep_ok = self._run_cli(["remote", "deploy", "--plan-profile", "stg", "--version", "1.0.0"], project_dir=proj)
        assert dep_ok["data"]["ok"] is True and self.panel_state.onepanel_deploys >= 1
        logs_res = self._run_cli(["remote", "logs", "--plan-profile", "stg", "--service-id", "web"], project_dir=proj)
        logs_raw = json.dumps(logs_res)
        assert SECRET_1PANEL not in logs_raw and "***REDACTED***" in logs_raw
        self._pass("Staging timed lease allows Agent CLI deploy & redacts secrets from remote logs")

        # 5. Production isolation & BT whitelist error classification
        self._ui_dispatch(
            proj,
            {
                "command": "remote_plan_apply",
                "params": {
                    "expected_revision": 2,
                    "plan_profile": {
                        "profile_name": "prd",
                        "env_tier": "production",
                        "strategy": "panel_connector",
                        "domain": "prd.example.com",
                        "bindings": [
                            {
                                "service_id": "web",
                                "target_id": "prd-baota",
                                "runtime_mode": "panel_managed",
                                "expose_policy": "public_tls",
                            }
                        ],
                    },
                },
            },
        )
        st_prd_lease, body_prd_lease = self._ui_dispatch_raw(
            proj,
            {"command": "remote_staging_lease_grant", "params": {"profile_name": "prd", "ttl_minutes": 30}},
        )
        assert st_prd_lease != 200 or not body_prd_lease.get("ok"), "Production lease grant MUST reject"

        prd_dep_denied = self._run_cli(["remote", "deploy", "--plan-profile", "prd"], project_dir=proj, expect_ok=False)
        assert prd_dep_denied["error"]["code"] == "AUTH_HUMAN_APPROVAL_REQUIRED"

        bt_probe = self._run_cli(["remote", "probe", "--plan-profile", "prd"], project_dir=proj)
        assert bt_probe["data"]["healthy"] is False
        assert bt_probe["data"]["nodes"][0]["error_code"] == "PANEL_IP_WHITELIST_BLOCKED", f"got={bt_probe}"
        self._pass("Production rejects staging lease, blocks CLI deploys, & classifies BT IP whitelist")

        # 6. Revoke staging lease -> immediate block
        self._ui_dispatch(proj, {"command": "remote_staging_lease_revoke", "params": {"lease_id": None}})
        post_revoke = self._run_cli(["remote", "deploy", "--plan-profile", "stg"], project_dir=proj, expect_ok=False)
        assert post_revoke["error"]["code"] == "AUTH_HUMAN_APPROVAL_REQUIRED"
        self._pass("Revoking staging lease immediately restores L3 fail-closed block")

    def cleanup(self) -> None:
        if self.panel_srv is not None:
            try:
                self.panel_srv.shutdown()
                self.panel_srv.server_close()
            except Exception:
                pass
        if self.ui_proc is not None and self.ui_proc.poll() is None:
            self.ui_proc.terminate()
            try:
                self.ui_proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self.ui_proc.kill()
        try:
            stop_fixture_owners(self.home_dir)
        except Exception:
            pass
        if not self.keep_temp:
            shutil.rmtree(self.tmp_root, ignore_errors=True)


def main() -> int:
    parser = argparse.ArgumentParser(description="Run remote-deploy Agent broker E2E tests.")
    parser.add_argument("--target-dir", default=str(ROOT / "target" / "debug"))
    parser.add_argument("--keep-temp", action="store_true")
    args = parser.parse_args()

    harness = BrokerE2E(Path(args.target_dir), keep_temp=args.keep_temp)
    try:
        harness.start()
        harness.run()
        log(f"[OK] Remote Agent Broker E2E completed ({harness.passed} passed checks)")
        return 0
    finally:
        harness.cleanup()


if __name__ == "__main__":
    raise SystemExit(main())
