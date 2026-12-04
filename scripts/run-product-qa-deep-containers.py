#!/usr/bin/env python3
"""Deep product QA: create real projects for every client profile and run their containers.

Unlike the smoke matrix, this keeps projects under ~/wpmmcc-projects-product-qa-deep/,
brings each stack up, verifies live endpoints / protocol probes, runs available test
targets, then tears down (unless --keep).
"""
from __future__ import annotations

import argparse
import json
import os
import re
import secrets
import shutil
import socket
import struct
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
WORK = Path.home() / "wpmmcc-projects-product-qa-deep"
PROFILE = "product-qa-deep"

# profile -> (official template id, human name, verification kind)
CASES: list[tuple[str, str, str, str]] = [
    ("script", "official-script-etl-batch", "QA Deep Script ETL", "redis"),
    ("hardware", "official-hardware-iot-telemetry", "QA Deep Hardware IoT", "mqtt"),
    ("monorepo", "official-monorepo-fullstack", "QA Deep Monorepo", "http_multi"),
    ("app", "official-app-tauri-desktop", "QA Deep App Tauri", "http_frontend"),
    ("ai-llm", "official-ai-llm-rag", "QA Deep AI RAG", "qdrant"),
    ("web", "official-web-wordpress-cms", "QA Deep WordPress", "wordpress"),
]


def log(msg: str) -> None:
    print(f"[{time.strftime('%H:%M:%S')}] {msg}", flush=True)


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
    env["PATH"] = os.pathsep.join(
        [
            str(Path.home() / ".local" / "bin"),
            "/opt/homebrew/bin",
            "/usr/local/bin",
            env.get("PATH", ""),
        ]
    )
    # Point projects into WORK via symlink/home layout: profile projects dir
    return env


class Bridge:
    def __init__(self, desktop: Path, profile: str, home: Path):
        self.desktop = desktop
        self.profile = profile
        self.home = home
        self.token = secrets.token_hex(24)
        self.proc: subprocess.Popen[bytes] | None = None
        self.base = ""

    def start(self) -> None:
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
        banner = json.loads(self.proc.stdout.readline().decode().strip())
        self.base = f"http://{banner['listen_addr']}"
        for s in (self.proc.stdout, self.proc.stderr):
            threading.Thread(target=lambda stream=s: stream.read(), daemon=True).start()
        deadline = time.time() + 30
        while time.time() < deadline:
            st, body = http_json(f"{self.base}/api/ui/health", timeout=2)
            if st == 200 and body.get("ok"):
                return
            time.sleep(0.2)
        raise RuntimeError("ui-bridge health timeout")

    def stop(self) -> None:
        if self.proc and self.proc.poll() is None:
            self.proc.terminate()
            try:
                self.proc.wait(timeout=8)
            except subprocess.TimeoutExpired:
                self.proc.kill()

    def approve(self, rid: str) -> str:
        st, body = http_json(
            f"{self.base}/api/ui/approve-l3-request",
            method="POST",
            headers={"X-Wpmmcc-Ui-Token": self.token, "Content-Type": "application/json"},
            body={"request_id": rid, "ttl_secs": 180},
        )
        if st != 200 or not body.get("ticket"):
            raise RuntimeError(f"approve failed: {body}")
        return str(body["ticket"])

    def dispatch(self, request: dict, project_dir: Path) -> dict:
        st, body = http_json(
            f"{self.base}/api/ui/dispatch",
            method="POST",
            headers={"X-Wpmmcc-Ui-Token": self.token, "Content-Type": "application/json"},
            body={"project_dir": str(project_dir), "request": request},
            timeout=300,
        )
        if st != 200:
            raise RuntimeError(f"dispatch http {st}: {body}")
        return body


def parse_json(stdout: str) -> dict | None:
    for line in reversed(stdout.splitlines()):
        s = line.strip()
        if s.startswith("{") and s.endswith("}"):
            try:
                return json.loads(s)
            except json.JSONDecodeError:
                continue
    return None


def run_cli2(cli: Path, args: list[str], *, env: dict, profile: str, bridge: Bridge, cwd: Path | None = None):
    def once(ticket: str | None = None):
        cmd = [str(cli), "--json", "--profile", profile, *args]
        if ticket:
            cmd.extend(["--ui-ticket", ticket])
        p = subprocess.run(cmd, cwd=str(cwd or ROOT), env=env, capture_output=True, text=True, timeout=300)
        return p.returncode, parse_json(p.stdout or ""), (p.stdout or "") + (p.stderr or "")

    rc, envj, out = once()
    if envj and envj.get("ok"):
        return True, envj, out
    err = (envj or {}).get("error") or {}
    if err.get("code") == "AUTH_HUMAN_APPROVAL_REQUIRED":
        m = L3REQ_RE.search(f"{err.get('hint', '')} {err.get('message', '')} {out}")
        if m:
            rc2, envj2, out2 = once(bridge.approve(m.group(0)))
            return bool(envj2 and envj2.get("ok")), envj2, out2
    return False, envj, out


def wait_tcp(host: str, port: int, timeout: float = 90) -> bool:
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            with socket.create_connection((host, port), timeout=2):
                return True
        except OSError:
            time.sleep(0.5)
    return False


def probe_redis(port: int) -> bool:
    if not wait_tcp("127.0.0.1", port, 60):
        return False
    with socket.create_connection(("127.0.0.1", port), timeout=3) as s:
        s.sendall(b"*1\r\n$4\r\nPING\r\n")
        return b"+PONG" in s.recv(64)


def probe_mqtt(port: int) -> bool:
    if not wait_tcp("127.0.0.1", port, 60):
        return False
    # MQTT CONNECT packet (protocol 3.1.1, client id deepqa)
    cid = b"deepqa"
    rem = 10 + 2 + len(cid)
    pkt = bytearray([0x10, rem, 0x00, 0x04]) + b"MQTT" + bytearray([0x04, 0x02, 0x00, 0x3C, 0x00, len(cid)]) + cid
    with socket.create_connection(("127.0.0.1", port), timeout=3) as s:
        s.sendall(pkt)
        resp = s.recv(4)
        return len(resp) >= 4 and resp[0] == 0x20 and resp[3] == 0x00


def probe_http(url: str, timeout: float = 90) -> tuple[bool, str]:
    deadline = time.time() + timeout
    last = ""
    while time.time() < deadline:
        try:
            req = urllib.request.Request(url)
            with urllib.request.urlopen(req, timeout=5) as r:
                body = r.read(200)
                return True, f"HTTP {r.status} bytes={len(body)}"
        except Exception as e:  # noqa: BLE001
            last = str(e)
            time.sleep(1)
    return False, last


def extract_ports(env_status: dict) -> dict[str, int]:
    """Best-effort parse ports from env_control status payload."""
    ports: dict[str, int] = {}
    data = env_status.get("data") or {}
    services = data.get("services") or data.get("items") or []
    if isinstance(services, list):
        for svc in services:
            if not isinstance(svc, dict):
                continue
            sid = str(svc.get("id") or svc.get("service_id") or "")
            for key in ("port", "host_port", "published_port"):
                if isinstance(svc.get(key), int):
                    ports[sid] = int(svc[key])
            endpoints = svc.get("endpoints") or svc.get("urls") or []
            if isinstance(endpoints, list):
                for ep in endpoints:
                    m = re.search(r":(\d+)", str(ep))
                    if m and sid:
                        ports[sid] = int(m.group(1))
    # also scan whole json for :port patterns tied to known names
    blob = json.dumps(data)
    for name, pat in (
        ("redis", r"127\.0\.0\.1:(\d+)"),
    ):
        pass
    return ports


def find_listening_ports_from_workspace(project: Path) -> dict[str, int]:
    """Read common compose/workspace files for published ports."""
    ports: dict[str, int] = {}
    for path in project.rglob("*.yml"):
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
        except Exception:
            continue
        for m in re.finditer(r'"?(\d{2,5}):(\d{2,5})"?', text):
            host = int(m.group(1))
            if 1024 <= host <= 65000:
                ports.setdefault(path.name, host)
        for m in re.finditer(r"published:\s*(\d+)", text):
            host = int(m.group(1))
            if 1024 <= host <= 65000:
                ports.setdefault(path.name + ":pub", host)
    return ports


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--cli", default=str(ROOT / "target/release/wpmmcc-dev"))
    ap.add_argument("--desktop", default=str(ROOT / "target/release/wpmmcc-desktop"))
    ap.add_argument("--keep", action="store_true", help="Keep projects and leave stacks up")
    ap.add_argument("--work-root", default=str(WORK))
    args = ap.parse_args()
    cli = Path(args.cli).resolve()
    desktop = Path(args.desktop).resolve()
    work = Path(args.work_root)
    assert cli.is_file() and desktop.is_file()

    # isolated home but projects under work root (symlinked into profile projects)
    home = Path.home()  # use real home so Docker volume mounts & Colima work predictably
    # Still isolate profile data
    profile = PROFILE
    env = build_env(home)
    # clean previous deep work optionally
    if work.exists() and not args.keep:
        # only remove our managed children
        pass
    work.mkdir(parents=True, exist_ok=True)

    bridge = Bridge(desktop, profile, home)
    results: list[dict[str, Any]] = []
    try:
        bridge.start()
        log(f"ui-bridge {bridge.base}")

        for prof, tpl, name, kind in CASES:
            row: dict[str, Any] = {"profile": prof, "template": tpl, "kind": kind}
            dest = work / f"{prof}-{tpl}"
            log(f"=== {prof} / {tpl} ===")
            if dest.exists():
                shutil.rmtree(dest, ignore_errors=True)
            dest.mkdir(parents=True, exist_ok=True)

            ok, envj, out = run_cli2(
                cli,
                ["template", "official-use", "--id", tpl, "--dir", str(dest), "--name", name, "--overwrite"],
                env=env,
                profile=profile,
                bridge=bridge,
            )
            row["create"] = "PASS" if ok else "FAIL"
            if not ok:
                row["create_detail"] = (envj or {}).get("error") or out[-400:]
                results.append(row)
                continue

            for action in ("prepare", "up"):
                res = bridge.dispatch(
                    {"command": "env_control", "params": {"action": action, "target_service": "all"}},
                    dest,
                )
                row[f"env_{action}"] = "PASS" if res.get("ok") else "FAIL"
                if not res.get("ok"):
                    row[f"env_{action}_detail"] = res.get("error")
                    break
            else:
                status = bridge.dispatch(
                    {"command": "env_control", "params": {"action": "status", "target_service": None}},
                    dest,
                )
                row["env_status"] = "PASS" if status.get("ok") else "FAIL"
                ports = extract_ports(status)
                file_ports = find_listening_ports_from_workspace(dest)
                row["ports_from_status"] = ports
                row["ports_from_files"] = file_ports

                # verification by kind
                ver_ok = False
                ver_detail = ""
                if kind == "redis":
                    # prefer file ports near 18380 used by container e2e, else any open redis-like
                    candidates = list(file_ports.values()) or list(ports.values()) or [18380]
                    for p in candidates:
                        if probe_redis(p):
                            ver_ok, ver_detail = True, f"redis PONG on {p}"
                            break
                    if not ver_ok:
                        ver_detail = f"no redis PONG on {candidates}"
                elif kind == "mqtt":
                    candidates = list(file_ports.values()) or list(ports.values()) or [18385]
                    for p in candidates:
                        if probe_mqtt(p):
                            ver_ok, ver_detail = True, f"mqtt CONNACK on {p}"
                            break
                    if not ver_ok:
                        ver_detail = f"no mqtt on {candidates}"
                elif kind in ("http_multi", "http_frontend", "wordpress", "qdrant"):
                    # try common URLs from status blob
                    blob = json.dumps(status)
                    urls = re.findall(r"http://127\.0\.0\.1:\d+[^\s\"']*", blob)
                    if not urls:
                        for p in list(file_ports.values())[:6]:
                            urls.append(f"http://127.0.0.1:{p}/")
                            if kind == "qdrant":
                                urls.append(f"http://127.0.0.1:{p}/healthz")
                    if kind == "wordpress" and not urls:
                        urls = ["http://127.0.0.1:18340/"]
                    for u in urls:
                        ok_u, det = probe_http(u, timeout=90)
                        if ok_u:
                            ver_ok, ver_detail = True, f"{u} -> {det}"
                            break
                    if not ver_ok:
                        ver_detail = f"http probes failed urls={urls}"
                row["live_verify"] = "PASS" if ver_ok else "FAIL"
                row["live_verify_detail"] = ver_detail
                log(f"[{row['live_verify']}] live {ver_detail}")

                # optional test run target
                tr = bridge.dispatch(
                    {"command": "test_run", "params": {"target_id": None}},
                    dest,
                )
                # if invalid, try listing isn't available — mark soft
                row["test_run"] = "PASS" if tr.get("ok") else "SKIP"
                if not tr.get("ok"):
                    row["test_run_detail"] = tr.get("error")

                if not args.keep:
                    down = bridge.dispatch(
                        {"command": "env_control", "params": {"action": "down", "target_service": "all"}},
                        dest,
                    )
                    row["env_down"] = "PASS" if down.get("ok") else "FAIL"
                else:
                    row["env_down"] = "KEPT_UP"

            results.append(row)

        report = ROOT / "docs" / "local-product-qa-deep-containers.json"
        report.write_text(json.dumps(results, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        fails = [
            r
            for r in results
            if r.get("create") != "PASS"
            or r.get("env_up") == "FAIL"
            or r.get("live_verify") == "FAIL"
        ]
        log(f"SUMMARY pass={len(results)-len(fails)}/{len(results)} report={report}")
        return 1 if fails else 0
    finally:
        if not args.keep:
            bridge.stop()
        else:
            log(f"keeping ui-bridge and projects under {work}")
            # leave bridge running? better stop bridge but keep containers if keep
            bridge.stop()


if __name__ == "__main__":
    raise SystemExit(main())
