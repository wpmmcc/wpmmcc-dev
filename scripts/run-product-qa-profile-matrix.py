#!/usr/bin/env python3
"""Product QA: create one official project per ProjectProfile and smoke env status.

Uses release CLI + desktop --ui-bridge for L3. Records PASS/FAIL per profile.
Does not focus on admin template publish.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import secrets
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
L3REQ_RE = re.compile(r"l3req_[0-9a-f]{32}")

# One representative official template per client-supported ProjectProfile
PROFILE_TEMPLATES: list[tuple[str, str, str]] = [
    ("web", "official-web-vite-api", "QA Web Vite"),
    ("script", "official-script-python-uv", "QA Script UV"),
    ("ai-llm", "official-ai-mcp-agent", "QA AI MCP"),
    ("monorepo", "official-monorepo-fullstack", "QA Monorepo"),
    ("app", "official-app-tauri-desktop", "QA App Tauri"),
    ("hardware", "official-hardware-iot-telemetry", "QA Hardware IoT"),
]


def http_json(url: str, *, method: str = "GET", headers: dict | None = None, body: dict | None = None, timeout: float = 60):
    data = None
    hdrs = dict(headers or {})
    if body is not None:
        data = json.dumps(body).encode()
        hdrs.setdefault("Content-Type", "application/json")
    req = urllib.request.Request(url, data=data, headers=hdrs, method=method)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read()
            return resp.status, (json.loads(raw.decode()) if raw else {})
    except urllib.error.HTTPError as e:
        raw = e.read()
        try:
            return e.code, json.loads(raw.decode())
        except Exception:
            return e.code, {"raw": raw.decode("utf-8", "replace")}


def build_env(home: Path) -> dict[str, str]:
    env = os.environ.copy()
    env["HOME"] = str(home)
    env["USERPROFILE"] = str(home)
    env["XDG_CONFIG_HOME"] = str(home / ".config")
    env["XDG_DATA_HOME"] = str(home / ".local" / "share")
    env["XDG_CACHE_HOME"] = str(home / ".cache")
    env["WPMMCC_SECRET_BACKEND"] = "file"
    env["WPMMCC_ALLOW_LOCAL_API_URL"] = "1"
    env["RUST_LOG"] = env.get("RUST_LOG", "warn")
    # Keep host toolchain (uv/mise/docker) discoverable under isolated HOME.
    extra = [
        str(Path.home() / ".local" / "bin"),
        "/opt/homebrew/bin",
        "/usr/local/bin",
    ]
    env["PATH"] = os.pathsep.join([*extra, env.get("PATH", "")])
    return env


def parse_json(stdout: str) -> dict | None:
    for line in reversed(stdout.splitlines()):
        s = line.strip()
        if s.startswith("{") and s.endswith("}"):
            try:
                return json.loads(s)
            except json.JSONDecodeError:
                continue
    return None


class Bridge:
    def __init__(self, desktop: Path, profile: str, home: Path):
        self.desktop = desktop
        self.profile = profile
        self.home = home
        self.token = secrets.token_hex(24)
        self.proc = None
        self.base = ""
        self.profile_dir = home / f".wpmmcc-dev-{profile}"

    def start(self):
        env = build_env(self.home)
        env["WPMMCC_UI_BRIDGE_TOKEN"] = self.token
        self.proc = subprocess.Popen(
            [str(self.desktop), "--profile", self.profile, "--ui-bridge", "127.0.0.1:0"],
            env=env,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        assert self.proc.stdout and self.proc.stderr
        first = self.proc.stdout.readline().decode().strip()
        banner = json.loads(first)
        self.base = f"http://{banner['listen_addr']}"
        for s in (self.proc.stdout, self.proc.stderr):
            threading.Thread(target=lambda stream=s: stream.read(), daemon=True).start()
        deadline = time.time() + 25
        while time.time() < deadline:
            st, body = http_json(f"{self.base}/api/ui/health", timeout=2)
            if st == 200 and body.get("ok"):
                return
            time.sleep(0.15)
        raise RuntimeError("ui-bridge health timeout")

    def stop(self):
        if self.proc and self.proc.poll() is None:
            self.proc.terminate()
            try:
                self.proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self.proc.kill()

    def approve(self, req_id: str) -> str:
        st, body = http_json(
            f"{self.base}/api/ui/approve-l3-request",
            method="POST",
            headers={"X-Wpmmcc-Ui-Token": self.token, "Content-Type": "application/json"},
            body={"request_id": req_id, "ttl_secs": 120},
        )
        if st != 200 or not body.get("ticket"):
            raise RuntimeError(f"approve failed: {body}")
        return body["ticket"]

    def dispatch(self, request: dict, project_dir: Path | None = None) -> dict:
        st, body = http_json(
            f"{self.base}/api/ui/dispatch",
            method="POST",
            headers={"X-Wpmmcc-Ui-Token": self.token, "Content-Type": "application/json"},
            body={"project_dir": str(project_dir) if project_dir else None, "request": request},
            timeout=180,
        )
        if st != 200:
            raise RuntimeError(f"dispatch http {st}: {body}")
        return body


def run_cli(cli: Path, args: list[str], *, env: dict, profile: str, bridge: Bridge, cwd: Path | None = None):
    def _once(ticket: str | None = None):
        cmd = [str(cli), "--json", "--profile", profile, *args]
        if ticket:
            cmd.extend(["--ui-ticket", ticket])
        p = subprocess.run(cmd, cwd=str(cwd or ROOT), env=env, capture_output=True, text=True, timeout=240)
        return p.returncode, parse_json(p.stdout or ""), (p.stdout or "") + (p.stderr or "")

    rc, envj, out = _once()
    if envj and envj.get("ok"):
        return rc, envj, out
    err = (envj or {}).get("error") or {}
    if err.get("code") != "AUTH_HUMAN_APPROVAL_REQUIRED":
        return rc, envj, out
    m = L3REQ_RE.search(f"{err.get('hint','')} {err.get('message','')} {out}")
    if not m:
        return rc, envj, out
    return _once(bridge.approve(m.group(0)))


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--cli", default=str(ROOT / "target/release/wpmmcc-dev"))
    ap.add_argument("--desktop", default=str(ROOT / "target/release/wpmmcc-desktop"))
    ap.add_argument("--keep", action="store_true")
    ap.add_argument("--with-env-up", action="store_true", help="Also run env prepare/up/down per profile")
    args = ap.parse_args()
    cli = Path(args.cli).resolve()
    desktop = Path(args.desktop).resolve()
    assert cli.is_file() and desktop.is_file(), (cli, desktop)

    tmp = Path(tempfile.mkdtemp(prefix="wpmmcc-product-qa-matrix-"))
    home = tmp / "home"
    home.mkdir()
    profile = f"product-qa-{secrets.token_hex(3)}"
    env = build_env(home)
    bridge = Bridge(desktop, profile, home)
    results: list[dict[str, Any]] = []

    try:
        bridge.start()
        print(f"[OK] ui-bridge {bridge.base} profile={profile}")
        projects_root = tmp / "projects"
        projects_root.mkdir()

        for prof, tpl_id, name in PROFILE_TEMPLATES:
            row: dict[str, Any] = {"profile": prof, "template": tpl_id, "name": name}
            dest = projects_root / f"{prof}-{secrets.token_hex(2)}"
            print(f"\n=== {prof} / {tpl_id} ===")
            try:
                rc, envj, out = run_cli(
                    cli,
                    [
                        "template",
                        "official-use",
                        "--id",
                        tpl_id,
                        "--dir",
                        str(dest),
                        "--name",
                        name,
                    ],
                    env=env,
                    profile=profile,
                    bridge=bridge,
                )
                ok_create = rc == 0 and bool(envj and envj.get("ok")) and dest.is_dir()
                row["create"] = "PASS" if ok_create else "FAIL"
                row["create_detail"] = (envj or {}).get("error") or out[-400:]
                if not ok_create:
                    print(f"[FAIL] create: {row['create_detail']}")
                    results.append(row)
                    continue
                print(f"[OK] created {dest}")

                # UI-bridge HumanUi smoke: env status
                st = bridge.dispatch(
                    {
                        "command": "env_control",
                        "params": {"action": "status", "target_service": None},
                    },
                    project_dir=dest,
                )
                row["env_status"] = "PASS" if st.get("ok") else "FAIL"
                row["env_status_detail"] = st.get("error") or "ok"
                print(f"[{row['env_status']}] env_status")

                if args.with_env_up:
                    for action in ("prepare", "up"):
                        res = bridge.dispatch(
                            {
                                "command": "env_control",
                                "params": {"action": action, "target_service": "all"},
                            },
                            project_dir=dest,
                        )
                        key = f"env_{action}"
                        row[key] = "PASS" if res.get("ok") else "FAIL"
                        row[f"{key}_detail"] = res.get("error") or "ok"
                        print(f"[{row[key]}] env {action}")
                        if row[key] == "FAIL":
                            break
                    else:
                        down = bridge.dispatch(
                            {
                                "command": "env_control",
                                "params": {"action": "down", "target_service": "all"},
                            },
                            project_dir=dest,
                        )
                        row["env_down"] = "PASS" if down.get("ok") else "FAIL"
                        print(f"[{row['env_down']}] env down")

                # Navigation-ish: ensure wpmmcc.json exists (wizard/official-use artifact)
                row["wpmmcc_json"] = "PASS" if (dest / "wpmmcc.json").is_file() else "FAIL"
                print(f"[{row['wpmmcc_json']}] wpmmcc.json")
            except Exception as e:  # noqa: BLE001
                row["create"] = "FAIL"
                row["error"] = str(e)
                print(f"[FAIL] exception: {e}")
            results.append(row)

        report = tmp / "profile-matrix-report.json"
        report.write_text(json.dumps(results, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        # also copy under docs for the results book
        dest_report = ROOT / "docs" / "local-product-qa-profile-matrix.json"
        shutil.copyfile(report, dest_report)
        fails = [r for r in results if r.get("create") != "PASS" or r.get("env_status") == "FAIL" or r.get("wpmmcc_json") == "FAIL"]
        print(f"\n[SUMMARY] {len(results) - len(fails)}/{len(results)} profiles create+status ok")
        print(f"[INFO] report -> {dest_report}")
        return 1 if fails else 0
    finally:
        bridge.stop()
        if args.keep:
            print(f"[INFO] keeping {tmp}")
        else:
            shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    raise SystemExit(main())
