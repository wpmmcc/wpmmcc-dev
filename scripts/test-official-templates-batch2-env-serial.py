#!/usr/bin/env python3
"""Serial env/container smoke for batch-2 templates (ONE stack at a time).

Prereq: projects already created under ~/wpmmcc-projects-batch2-create-only/
(from test-official-templates-batch2-create-only.py).

For each template:
  1) docker compose config (with dummy secrets) — template/rule check
  2) write .env with smoke secrets
  3) env prepare + env up stack (via CLI + L3 ui-bridge)
  4) poll health_url briefly
  5) env down (always) before next template

Never starts more than one batch2 stack concurrently.
"""
from __future__ import annotations

import json
import os
import re
import secrets
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
CLI = REPO / "target/debug/wpmmcc-dev"
DESKTOP = REPO / "target/debug/wpmmcc-desktop"
if not CLI.is_file():
    CLI = REPO / "target/release/wpmmcc-dev"
if not DESKTOP.is_file():
    DESKTOP = REPO / "target/release/wpmmcc-desktop"

PROFILE = "batch2-env-serial"
WORK = Path.home() / "wpmmcc-projects-batch2-create-only"
REPORT = WORK / "env-serial-results.json"
L3REQ_RE = re.compile(r"l3req_[0-9a-f]{32}")
NO_PROXY = urllib.request.build_opener(urllib.request.ProxyHandler({}))

# Keep order light→heavy-ish within each profile to reduce OOM risk early.
BATCH2_IDS = [
    "official-script-meilisearch-index",
    "official-ai-chromadb",
    "official-ai-typesense",
    "official-hardware-nodered",
    "official-app-pocketbase",
    "official-ai-redis-stack",
    "official-script-minio-objects",
    "official-script-rabbitmq-worker",
    "official-hardware-mosquitto-grafana",
    "official-script-n8n-workflows",
    "official-ai-flowise",
    "official-app-surrealdb",
    "official-script-postgres-jobs",
    "official-app-postgrest",
    "official-app-hasura",
    "official-app-supabase-lite",
    "official-ai-weaviate",
    "official-web-ghost-cms",
    "official-web-wikijs",
    "official-web-bookstack",
    "official-web-nocodb",
    "official-web-drupal-cms",
    "official-monorepo-umami",
    "official-monorepo-listmonk",
    "official-monorepo-grafana-loki",
    "official-hardware-influx-telegraf",
    "official-hardware-zigbee2mqtt",
    "official-monorepo-metabase",
    "official-monorepo-appsmith",
    "official-hardware-homeassistant",
]

SMOKE_SECRET = "Batch2SmokePass_ChangeMe_9f3a"


def log(msg: str) -> None:
    print(f"[{time.strftime('%H:%M:%S')}] {msg}", flush=True)


def free_pages() -> int:
    try:
        out = subprocess.check_output(["vm_stat"], text=True)
    except Exception:
        return 999999
    for line in out.splitlines():
        if "Pages free" in line:
            return int(line.split(":")[1].strip().rstrip("."))
    return 999999


def parse_envelope(stdout: str, stderr: str, rc: int, cmd: list[str]) -> dict:
    cleaned = (stdout or "").strip()
    if not cleaned:
        raise RuntimeError(f"empty CLI output rc={rc} cmd={cmd} stderr={stderr[-700:]}")
    try:
        return json.loads(cleaned)
    except json.JSONDecodeError:
        idx = cleaned.find("{")
        if idx >= 0:
            return json.loads(cleaned[idx:])
        raise RuntimeError(f"bad JSON rc={rc} out={cleaned[-700:]}")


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
        banner = json.loads(self.proc.stdout.readline().decode().strip())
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
        payload = json.dumps({"request_id": request_id, "ttl_secs": 180}).encode()
        req = urllib.request.Request(
            f"http://{self.addr}/api/ui/approve-l3-request",
            data=payload,
            headers={
                "Content-Type": "application/json",
                "X-Wpmmcc-Ui-Token": self.token,
            },
            method="POST",
        )
        with NO_PROXY.open(req, timeout=20) as resp:
            data = json.loads(resp.read().decode())
        if not data.get("ok") or not data.get("ticket"):
            raise RuntimeError(f"approve failed: {data}")
        return str(data["ticket"])


def run_cli(bridge: Bridge, args: list[str], *, project_dir: Path | None = None, timeout: int = 300) -> dict:
    env = dict(os.environ)
    env["WPMMCC_SECRET_BACKEND"] = "file"

    def invoke(ticket: str | None = None) -> tuple[int, dict]:
        cmd = [str(CLI), "--json", "--profile", PROFILE]
        if project_dir is not None:
            cmd.extend(["--project-dir", str(project_dir)])
        if ticket:
            cmd.extend(["--ui-ticket", ticket])
        cmd.extend(args)
        proc = subprocess.run(cmd, capture_output=True, text=True, env=env, timeout=timeout)
        return proc.returncode, parse_envelope(proc.stdout, proc.stderr, proc.returncode, cmd)

    _, envelope = invoke()
    if envelope.get("ok"):
        return envelope
    err = envelope.get("error") or {}
    if err.get("code") == "AUTH_HUMAN_APPROVAL_REQUIRED":
        blob = f"{err.get('hint', '')} {err.get('message', '')}"
        m = L3REQ_RE.search(blob)
        if not m:
            raise RuntimeError(f"missing l3req: {envelope}")
        ticket = bridge.approve(m.group(0))
        _, envelope = invoke(ticket)
    return envelope


def dummy_env_for(example: Path) -> dict[str, str]:
    """Build smoke .env from .env.prod.example keys + common compose required vars."""
    vals: dict[str, str] = {
        "APP_ENV": "development",
        "GHOST_DB_PASS": SMOKE_SECRET,
        "GHOST_DB_ROOT_PASS": SMOKE_SECRET,
        "STRAPI_DB_PASS": SMOKE_SECRET,
        "STRAPI_APP_KEYS": "a,b,c,d",
        "STRAPI_API_TOKEN_SALT": "salt1",
        "STRAPI_ADMIN_JWT": "jwtadmin1",
        "STRAPI_JWT": "jwt1",
        "WIKI_DB_PASS": SMOKE_SECRET,
        "BOOKSTACK_DB_PASS": SMOKE_SECRET,
        "BOOKSTACK_DB_ROOT_PASS": SMOKE_SECRET,
        # Laravel/BookStack requires base64-encoded 32-byte key (not arbitrary text).
        "BOOKSTACK_APP_KEY": "base64:MDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDA=",
        "NOCODB_DB_PASS": SMOKE_SECRET,
        "NOCODB_JWT": "nocodbjwt-smoke-0123456789",
        "MINIO_ROOT_USER": "minioadmin",
        "MINIO_ROOT_PASSWORD": SMOKE_SECRET,
        "JOBS_DB_PASS": SMOKE_SECRET,
        "JOBS_DATABASE_URL": f"postgres://jobs:{SMOKE_SECRET}@db:5432/jobs?sslmode=disable",
        "RABBITMQ_USER": "wpmmcc",
        "RABBITMQ_PASS": SMOKE_SECRET,
        "MEILI_MASTER_KEY": "meili_master_key_smoke_0123456789",
        "TYPESENSE_API_KEY": "typesense_smoke_key_0123456789",
        "FLOWISE_USER": "admin",
        "FLOWISE_PASS": SMOKE_SECRET,
        "UMAMI_DB_PASS": SMOKE_SECRET,
        "UMAMI_DATABASE_URL": f"postgresql://umami:{SMOKE_SECRET}@db:5432/umami",
        "UMAMI_APP_SECRET": "umami_app_secret_smoke_0123456789",
        "LISTMONK_DB_PASS": SMOKE_SECRET,
        "METABASE_DB_PASS": SMOKE_SECRET,
        "APPSMITH_ENCRYPTION_PASSWORD": SMOKE_SECRET,
        "APPSMITH_ENCRYPTION_SALT": "appsmith_salt_smoke",
        "GRAFANA_ADMIN_PASS": SMOKE_SECRET,
        "SUPABASE_DB_PASS": SMOKE_SECRET,
        "SUPABASE_DB_URI": f"postgres://authenticator:{SMOKE_SECRET}@db:5432/app",
        "HASURA_DB_PASS": SMOKE_SECRET,
        "HASURA_DATABASE_URL": f"postgres://hasura:{SMOKE_SECRET}@db:5432/hasura",
        "HASURA_ADMIN_SECRET": "hasura_admin_smoke",
        "PGRST_DB_PASS": SMOKE_SECRET,
        "PGRST_DB_URI": f"postgres://authenticator:{SMOKE_SECRET}@db:5432/app",
        "SURREAL_PASS": SMOKE_SECRET,
        "INFLUX_USER": "admin",
        "INFLUX_PASS": SMOKE_SECRET,
        "INFLUX_TOKEN": "influx_token_smoke_0123456789abcdef",
    }
    if example.is_file():
        for line in example.read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            key = line.split("=", 1)[0].strip()
            if key and key not in vals and key != "PUBLIC_URL":
                vals[key] = SMOKE_SECRET
    return vals


def write_dotenv(dest: Path) -> dict[str, str]:
    vals = dummy_env_for(dest / ".env.prod.example")
    lines = [f"{k}={v}" for k, v in vals.items()]
    (dest / ".env").write_text("\n".join(lines) + "\n", encoding="utf-8")
    return vals


def direct_compose_fixture_env(dest: Path, env_vals: dict[str, str]) -> dict[str, str]:
    env = dict(os.environ)
    env.update(env_vals)
    # Raw Compose does not have the Owner's per-service port lease.
    if (port := workspace_stack_port(dest)) is not None:
        env["PUBLIC_URL"] = f"http://127.0.0.1:{port}"
    return env


def compose_config_ok(dest: Path, env_vals: dict[str, str]) -> tuple[bool, str]:
    proc = subprocess.run(
        ["docker", "compose", "-f", "deploy/docker-compose.yml", "config", "--quiet"],
        cwd=str(dest),
        env=direct_compose_fixture_env(dest, env_vals),
        capture_output=True,
        text=True,
        timeout=60,
    )
    if proc.returncode == 0:
        return True, "ok"
    return False, (proc.stderr or proc.stdout)[-600:]


def workspace_stack_port(dest: Path) -> int | None:
    for line in (dest / "workspace.toml").read_text(encoding="utf-8").splitlines():
        if line.strip().startswith("port =") and "offline" not in line:
            # first port under stack service is fine enough; parse all and take stack block
            pass
    text = (dest / "workspace.toml").read_text(encoding="utf-8")
    # crude: find [[services]] id = "stack" then next port =
    parts = text.split("[[services]]")
    for part in parts:
        if 'id = "stack"' in part:
            for line in part.splitlines():
                if line.strip().startswith("port ="):
                    try:
                        return int(line.split("=", 1)[1].strip())
                    except ValueError:
                        return None
    return None


def workspace_health_url(dest: Path, port: int) -> str | None:
    text = (dest / "workspace.toml").read_text(encoding="utf-8")
    parts = text.split("[[services]]")
    for part in parts:
        if 'id = "stack"' in part:
            for line in part.splitlines():
                if "health_url" in line and "=" in line:
                    url = line.split("=", 1)[1].strip().strip('"')
                    return url.replace("{{port}}", str(port)).replace("{{port:stack}}", str(port))
    return None


def http_ok(url: str, timeout: float = 5.0) -> tuple[bool, str]:
    try:
        req = urllib.request.Request(url, method="GET")
        with NO_PROXY.open(req, timeout=timeout) as resp:
            code = resp.status
            return 200 <= code < 500, f"HTTP {code}"
    except Exception as exc:  # noqa: BLE001
        return False, str(exc)[:200]


def force_compose_down(dest: Path, env_vals: dict[str, str], *, wipe_volumes: bool = False) -> None:
    cmd = ["docker", "compose", "-f", "deploy/docker-compose.yml", "down", "--remove-orphans"]
    # Wipe named volumes so SQL init / first-boot fixes are not masked by stale data.
    if wipe_volumes:
        cmd.append("-v")
    subprocess.run(
        cmd,
        cwd=str(dest),
        env=direct_compose_fixture_env(dest, env_vals),
        capture_output=True,
        text=True,
        timeout=180,
    )


def smoke_one(bridge: Bridge, tid: str) -> dict:
    dest = WORK / tid
    row: dict = {"template_id": tid, "dest": str(dest)}
    if not dest.is_dir():
        row.update(status="FAIL", stage="missing_project", detail="run create-only first")
        return row

    pages = free_pages()
    # Wait briefly for macOS to reclaim inactive pages after previous stack down.
    deadline = time.time() + 45
    while pages < 8000 and time.time() < deadline:
        time.sleep(3)
        pages = free_pages()
    row["free_pages_before"] = pages
    if pages < 5000:
        row.update(status="SKIP", stage="memory", detail=f"free_pages={pages} too low")
        return row

    env_vals = write_dotenv(dest)
    ok, detail = compose_config_ok(dest, env_vals)
    row["compose_config"] = "PASS" if ok else "FAIL"
    if not ok:
        row.update(status="FAIL", stage="compose_config", detail=detail)
        return row

    # prepare
    prep = run_cli(bridge, ["env", "prepare"], project_dir=dest, timeout=180)
    row["env_prepare"] = "PASS" if prep.get("ok") else "FAIL"
    if not prep.get("ok"):
        row.update(status="FAIL", stage="env_prepare", detail=str(prep.get("error"))[:500])
        return row

    # Ensure previous compose leftovers + stale DB volumes are gone before up.
    force_compose_down(dest, env_vals, wipe_volumes=True)

    # up stack only (retry RESOURCE_BUSY — leftover async env.control)
    up = None
    for attempt in range(1, 4):
        try:
            up = run_cli(
                bridge,
                ["env", "up", "--service", "stack"],
                project_dir=dest,
                timeout=600,
            )
        except Exception as exc:  # noqa: BLE001
            force_compose_down(dest, env_vals)
            row.update(status="FAIL", stage="env_up_exception", detail=str(exc)[:500])
            return row
        err = (up.get("error") or {}) if isinstance(up, dict) else {}
        if up.get("ok") or err.get("code") != "RESOURCE_BUSY":
            break
        log(f"  RESOURCE_BUSY on {tid} attempt={attempt}; waiting 45s")
        time.sleep(45)
        force_compose_down(dest, env_vals)

    row["env_up"] = "PASS" if up and up.get("ok") else "FAIL"
    if not up or not up.get("ok"):
        force_compose_down(dest, env_vals)
        row.update(status="FAIL", stage="env_up", detail=str((up or {}).get("error"))[:500])
        row["advisory"] = (up or {}).get("advisory_warnings")
        return row

    port = workspace_stack_port(dest)
    # prefer runtime port from up data if present
    data = up.get("data") or {}
    if isinstance(data, dict) and data.get("port"):
        try:
            port = int(data["port"])
        except Exception:
            pass
    health = workspace_health_url(dest, port or 0) if port else None
    row["port"] = port
    row["health_url"] = health

    healthy = False
    health_detail = "no-health-url"
    if health:
        # First-boot + image warm-up can exceed 3m on Colima; allow 5m for API readiness.
        deadline = time.time() + 300
        while time.time() < deadline:
            healthy, health_detail = http_ok(health)
            if healthy:
                break
            time.sleep(5)
    row["health"] = "PASS" if healthy else "FAIL"
    row["health_detail"] = health_detail

    # always down before next
    down = run_cli(bridge, ["env", "down", "--service", "stack"], project_dir=dest, timeout=180)
    row["env_down"] = "PASS" if down.get("ok") else "FAIL"
    if not down.get("ok"):
        force_compose_down(dest, env_vals)
        row["env_down_fallback"] = "compose_down"

    if row["env_up"] == "PASS" and row["health"] == "PASS" and row["env_down"] in ("PASS",):
        row["status"] = "PASS"
    elif row["env_up"] == "PASS":
        row["status"] = "PARTIAL"
    else:
        row["status"] = "FAIL"
    return row


def main() -> int:
    assert CLI.is_file() and DESKTOP.is_file(), "build wpmmcc-dev + desktop first"
    assert WORK.is_dir(), f"missing create-only work dir {WORK}"

    prior: dict[str, dict] = {}
    if REPORT.is_file():
        try:
            prior = {
                r["template_id"]: r
                for r in json.loads(REPORT.read_text(encoding="utf-8")).get("results", [])
                if isinstance(r, dict) and r.get("template_id")
            }
        except Exception:
            prior = {}

    bridge = Bridge()
    bridge.start()
    results = []
    try:
        for tid in BATCH2_IDS:
            prev = prior.get(tid)
            if prev and prev.get("status") == "PASS":
                log(f"=== ENV {tid} resume-skip (already PASS) ===")
                results.append(prev)
                continue
            log(f"=== ENV {tid} (serial) free_pages={free_pages()} ===")
            row = smoke_one(bridge, tid)
            results.append(row)
            log(
                f"  -> {row.get('status')} stage={row.get('stage')} health={row.get('health')} "
                f"detail={row.get('detail') or row.get('health_detail')}"
            )
            # cool down between stacks so Docker/macOS can reclaim
            time.sleep(8)
            force_pages = free_pages()
            log(f"  cooldown free_pages={force_pages}")
            REPORT.write_text(
                json.dumps({"results": results}, ensure_ascii=False, indent=2),
                encoding="utf-8",
            )
    finally:
        bridge.stop()

    summary = {
        "PASS": sum(1 for r in results if r.get("status") == "PASS"),
        "PARTIAL": sum(1 for r in results if r.get("status") == "PARTIAL"),
        "FAIL": sum(1 for r in results if r.get("status") == "FAIL"),
        "SKIP": sum(1 for r in results if r.get("status") == "SKIP"),
        "total": len(results),
    }
    REPORT.write_text(
        json.dumps({"summary": summary, "results": results}, ensure_ascii=False, indent=2),
        encoding="utf-8",
    )
    log(f"summary {summary} report={REPORT}")
    # exit 0 even with PARTIAL/FAIL so we keep the report; non-zero only if nothing ran
    return 0 if results else 1


if __name__ == "__main__":
    raise SystemExit(main())
