#!/usr/bin/env python3
"""Create-only smoke for batch-2 official templates (NO containers / env up).

Uses desktop --ui-bridge to auto-approve L3 `template.instantiate.official`.
Does not run env prepare/up.
"""
from __future__ import annotations

import json
import os
import re
import secrets
import shutil
import subprocess
import sys
import threading
import time
import urllib.request
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
# Prefer release bins (debug Owner can hang under long create-only loops on macOS).
CLI = REPO / "target/release/wpmmcc-dev"
DESKTOP = REPO / "target/release/wpmmcc-desktop"
if not CLI.is_file():
    CLI = REPO / "target/debug/wpmmcc-dev"
if not DESKTOP.is_file():
    DESKTOP = REPO / "target/debug/wpmmcc-desktop"

PROFILE = "batch2-create-only"
WORK = Path.home() / "wpmmcc-projects-batch2-create-only"
L3REQ_RE = re.compile(r"l3req_[0-9a-f]{32}")
NO_PROXY = urllib.request.build_opener(urllib.request.ProxyHandler({}))

BATCH2_IDS = [
    "official-web-ghost-cms",
    "official-web-drupal-cms",
    "official-web-wikijs",
    "official-web-bookstack",
    "official-web-nocodb",
    "official-script-minio-objects",
    "official-script-postgres-jobs",
    "official-script-rabbitmq-worker",
    "official-script-meilisearch-index",
    "official-script-n8n-workflows",
    "official-ai-chromadb",
    "official-ai-weaviate",
    "official-ai-typesense",
    "official-ai-redis-stack",
    "official-ai-flowise",
    "official-monorepo-umami",
    "official-monorepo-listmonk",
    "official-monorepo-metabase",
    "official-monorepo-appsmith",
    "official-monorepo-grafana-loki",
    "official-app-pocketbase",
    "official-app-supabase-lite",
    "official-app-hasura",
    "official-app-postgrest",
    "official-app-surrealdb",
    "official-hardware-nodered",
    "official-hardware-zigbee2mqtt",
    "official-hardware-influx-telegraf",
    "official-hardware-homeassistant",
    "official-hardware-mosquitto-grafana",
]


def log(msg: str) -> None:
    print(f"[{time.strftime('%H:%M:%S')}] {msg}", flush=True)


def parse_envelope(stdout: str, stderr: str, rc: int, cmd: list[str]) -> dict:
    cleaned = (stdout or "").strip()
    if not cleaned:
        raise RuntimeError(f"empty CLI output rc={rc} cmd={cmd} stderr={stderr[-500:]}")
    try:
        return json.loads(cleaned)
    except json.JSONDecodeError:
        idx = cleaned.find("{")
        if idx >= 0:
            return json.loads(cleaned[idx:])
        raise RuntimeError(f"bad JSON rc={rc} cmd={cmd} out={cleaned[-500:]}")


class Bridge:
    def __init__(self) -> None:
        self.token = secrets.token_hex(24)
        self.proc: subprocess.Popen[bytes] | None = None
        self.addr = ""

    def start(self) -> None:
        env = dict(os.environ)
        env["WPMMCC_SECRET_BACKEND"] = "file"
        env["WPMMCC_UI_BRIDGE_TOKEN"] = self.token
        self.proc = subprocess.Popen(
            [str(DESKTOP), "--profile", PROFILE, "--ui-bridge", "127.0.0.1:0"],
            env=env,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        assert self.proc.stdout and self.proc.stderr
        banner_line = self.proc.stdout.readline().decode("utf-8", "replace").strip()
        if not banner_line:
            err = self.proc.stderr.read().decode("utf-8", "replace")
            raise RuntimeError(f"ui-bridge exited early: {err}")
        banner = json.loads(banner_line)
        self.addr = str(banner["listen_addr"])
        for stream in (self.proc.stdout, self.proc.stderr):
            threading.Thread(target=lambda s=stream: s.read(), daemon=True).start()
        log(f"ui-bridge http://{self.addr}")

    def stop(self) -> None:
        if not self.proc:
            return
        try:
            self.proc.terminate()
            self.proc.wait(timeout=5)
        except Exception:
            try:
                self.proc.kill()
            except Exception:
                pass
        self.proc = None

    def approve(self, request_id: str) -> str:
        payload = json.dumps({"request_id": request_id, "ttl_secs": 120}).encode()
        req = urllib.request.Request(
            f"http://{self.addr}/api/ui/approve-l3-request",
            data=payload,
            headers={
                "Content-Type": "application/json",
                "X-Wpmmcc-Ui-Token": self.token,
            },
            method="POST",
        )
        with NO_PROXY.open(req, timeout=15) as resp:
            data = json.loads(resp.read().decode())
        if not data.get("ok") or not data.get("ticket"):
            raise RuntimeError(f"approve failed: {data}")
        return str(data["ticket"])


def run_cli(bridge: Bridge, args: list[str], *, timeout: int = 120) -> dict:
    env = dict(os.environ)
    env["WPMMCC_SECRET_BACKEND"] = "file"

    def invoke(ticket: str | None = None) -> tuple[int, dict]:
        cmd = [str(CLI), "--json", "--profile", PROFILE]
        if ticket:
            cmd.extend(["--ui-ticket", ticket])
        cmd.extend(args)
        proc = subprocess.run(cmd, capture_output=True, text=True, env=env, timeout=timeout)
        return proc.returncode, parse_envelope(proc.stdout, proc.stderr, proc.returncode, cmd)

    rc, envelope = invoke()
    if envelope.get("ok"):
        return envelope
    err = envelope.get("error") or {}
    if err.get("code") == "AUTH_HUMAN_APPROVAL_REQUIRED":
        blob = f"{err.get('hint', '')} {err.get('message', '')}"
        m = L3REQ_RE.search(blob)
        if not m:
            raise RuntimeError(f"missing l3req in {envelope}")
        ticket = bridge.approve(m.group(0))
        _, envelope = invoke(ticket)
    return envelope


def validate_project(dest: Path, template_id: str) -> None:
    for rel in (
        "wpmmcc.json",
        "workspace.toml",
        "run.json",
        ".env.prod.example",
        "deploy/docker-compose.yml",
        "scripts/check_stack.py",
        "README.md",
        ".template-lock.json",
    ):
        if not (dest / rel).is_file():
            raise AssertionError(f"missing {rel}")
    ws = (dest / "workspace.toml").read_text(encoding="utf-8")
    if 'provider = "podman-compose"' not in ws and 'provider = "docker-compose"' not in ws:
        raise AssertionError("workspace.toml lacks compose provider (docker-compose / podman-compose)")
    if 'compose_file = "deploy/docker-compose.yml"' not in ws:
        raise AssertionError("workspace.toml lacks compose_file")
    compose = (dest / "deploy/docker-compose.yml").read_text(encoding="utf-8")
    if "services:" not in compose:
        raise AssertionError("compose missing services")
    chk = subprocess.run(
        [sys.executable, str(dest / "scripts/check_stack.py"), "--port", "0"],
        cwd=str(dest),
        capture_output=True,
        text=True,
        timeout=30,
    )
    if chk.returncode != 0:
        raise RuntimeError(f"check_stack failed: {chk.stdout} {chk.stderr}")
    payload = json.loads(chk.stdout.strip().splitlines()[-1])
    if not payload.get("ok"):
        raise RuntimeError(f"check_stack ok=false: {payload}")


def ensure_bins() -> None:
    need = []
    if not CLI.is_file():
        need.extend(["-p", "wpmmcc-app-cli", "--bin", "wpmmcc-dev"])
    if not DESKTOP.is_file():
        need.extend(["-p", "wpmmcc-desktop", "--bin", "wpmmcc-desktop"])
    if need:
        log(f"building missing bins: {need}")
        subprocess.run(["cargo", "build", *need], cwd=str(REPO), check=True)
    assert CLI.is_file() and DESKTOP.is_file()


def main() -> int:
    ensure_bins()
    WORK.mkdir(parents=True, exist_ok=True)
    bridge = Bridge()
    bridge.start()
    results = []
    failed = 0
    try:
        cat = run_cli(bridge, ["template", "official-list"])
        templates = ((cat.get("data") or {}).get("templates")) or []
        ids = {t.get("template_id") for t in templates if isinstance(t, dict)}
        log(f"catalog={len(ids)}")
        missing = [i for i in BATCH2_IDS if i not in ids]
        if missing:
            raise RuntimeError(f"catalog missing batch2 ids: {missing}")

        for tid in BATCH2_IDS:
            dest = WORK / tid
            row = {"template_id": tid, "dest": str(dest)}
            try:
                log(f"CREATE {tid}")
                if dest.exists():
                    shutil.rmtree(dest)
                envelope = run_cli(
                    bridge,
                    [
                        "template",
                        "official-use",
                        "--id",
                        tid,
                        "--dir",
                        str(dest),
                        "--name",
                        f"Batch2 {tid}",
                        "--overwrite",
                    ],
                )
                if not envelope.get("ok"):
                    raise RuntimeError(envelope)
                validate_project(dest, tid)
                row["status"] = "PASS"
                log(f"  PASS {tid}")
            except Exception as exc:  # noqa: BLE001
                failed += 1
                row["status"] = "FAIL"
                row["error"] = str(exc)[:800]
                log(f"  FAIL {tid}: {exc}")
            results.append(row)
    finally:
        bridge.stop()

    out = WORK / "create-only-results.json"
    out.write_text(
        json.dumps({"failed": failed, "total": len(BATCH2_IDS), "results": results}, ensure_ascii=False, indent=2),
        encoding="utf-8",
    )
    log(f"done failed={failed}/{len(BATCH2_IDS)} report={out}")
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
