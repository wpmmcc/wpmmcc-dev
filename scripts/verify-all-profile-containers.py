#!/usr/bin/env python3
"""Live end-to-end container verification across all 6 wpmmcc-dev project profiles.

Exercises real OCI containers via `wpmmcc-dev --profile container-e2e` for:
  1. script   (official-script-etl-batch      -> Redis 7)
  2. hardware (official-hardware-iot-telemetry -> Mosquitto 2 MQTT)
  3. monorepo (official-monorepo-fullstack    -> PostgreSQL 16 + Web + API)
  4. app      (official-app-tauri-desktop     -> PostgreSQL 16 + Frontend)
  5. ai-llm   (official-ai-llm-rag            -> Qdrant v1.12.1)
  6. web      (official-web-wordpress-cms     -> WordPress PHP 8.3 + MariaDB 11,
               plus official-web-headless-cms compose config check)
"""

from __future__ import annotations

import json
import os
from pathlib import Path
import re
import secrets
import shutil
import socket
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request

REPO_ROOT = Path(__file__).resolve().parent.parent
PROFILE_NAME = "container-e2e"
WORK_ROOT = Path.home() / "wpmmcc-projects-container-e2e"
PROFILE_DIR = Path.home() / f".wpmmcc-dev-{PROFILE_NAME}"
CLI_BIN = REPO_ROOT / "target" / "release" / "wpmmcc-dev"
DESKTOP_BIN = REPO_ROOT / "target" / "release" / "wpmmcc-desktop"
if not CLI_BIN.is_file():
    CLI_BIN = REPO_ROOT / "target" / "debug" / "wpmmcc-dev"
if not DESKTOP_BIN.is_file():
    DESKTOP_BIN = REPO_ROOT / "target" / "debug" / "wpmmcc-desktop"
CREATED_PROJECT_IDS: list[str] = []
UI_BRIDGE_PROC: subprocess.Popen[bytes] | None = None
UI_BRIDGE_ADDR: str = ""
UI_BRIDGE_TOKEN: str = ""
KEEP_PROJECTS = False

NO_PROXY_OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}))


def log(msg: str) -> None:
    ts = time.strftime("%H:%M:%S")
    print(f"[{ts}] {msg}", flush=True)


def run_cmd(
    args: list[str],
    *,
    cwd: Path | None = None,
    env: dict[str, str] | None = None,
    timeout: int = 300,
    check: bool = True,
) -> subprocess.CompletedProcess[str]:
    merged_env = dict(os.environ)
    # Ensure host uv/mise/docker remain discoverable.
    extra_path = os.pathsep.join(
        [
            str(Path.home() / ".local" / "bin"),
            "/opt/homebrew/bin",
            "/usr/local/bin",
            merged_env.get("PATH", ""),
        ]
    )
    merged_env["PATH"] = extra_path
    if env:
        merged_env.update(env)
        if "PATH" in env:
            merged_env["PATH"] = env["PATH"]
        else:
            merged_env["PATH"] = extra_path
    proc = subprocess.run(
        args,
        cwd=str(cwd) if cwd else None,
        env=merged_env,
        capture_output=True,
        text=True,
        timeout=timeout,
    )
    if check and proc.returncode != 0:
        raise RuntimeError(
            f"Command failed (exit {proc.returncode}): {' '.join(args)}\n"
            f"STDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}"
        )
    return proc


def ensure_cli_binary() -> Path:
    if CLI_BIN.is_file() and DESKTOP_BIN.is_file():
        return CLI_BIN
    log("Building release wpmmcc-dev and wpmmcc-desktop binaries ...")
    run_cmd(
        [
            "cargo",
            "build",
            "--release",
            "-p",
            "wpmmcc-app-cli",
            "--bin",
            "wpmmcc-dev",
            "-p",
            "wpmmcc-desktop",
            "--bin",
            "wpmmcc-desktop",
        ],
        cwd=REPO_ROOT,
        timeout=900,
    )
    if not CLI_BIN.is_file():
        raise RuntimeError(f"Expected CLI binary not found after build: {CLI_BIN}")
    if not DESKTOP_BIN.is_file():
        raise RuntimeError(f"Expected desktop binary not found after build: {DESKTOP_BIN}")
    return CLI_BIN


def start_ui_bridge() -> None:
    global UI_BRIDGE_PROC, UI_BRIDGE_ADDR, UI_BRIDGE_TOKEN
    UI_BRIDGE_TOKEN = secrets.token_hex(24)
    env = os.environ.copy()
    env["WPMMCC_SECRET_BACKEND"] = "file"
    env["WPMMCC_UI_BRIDGE_TOKEN"] = UI_BRIDGE_TOKEN
    proc = subprocess.Popen(
        [str(DESKTOP_BIN), "--profile", PROFILE_NAME, "--ui-bridge", "127.0.0.1:0"],
        env=env,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    assert proc.stdout is not None and proc.stderr is not None
    first_line = proc.stdout.readline().decode("utf-8", errors="replace").strip()
    if not first_line:
        err = proc.stderr.read().decode("utf-8", errors="replace")
        raise RuntimeError(f"wpmmcc-desktop --ui-bridge exited early: {err}")
    banner = json.loads(first_line)
    if not banner.get("ok") or not banner.get("listen_addr"):
        raise RuntimeError(f"Unexpected --ui-bridge banner: {banner}")
    UI_BRIDGE_PROC = proc
    UI_BRIDGE_ADDR = str(banner["listen_addr"])
    for stream in (proc.stdout, proc.stderr):
        threading.Thread(target=lambda s=stream: s.read(), daemon=True).start()
    log(f"Started wpmmcc-desktop --ui-bridge on http://{UI_BRIDGE_ADDR} (profile={PROFILE_NAME})")


def stop_ui_bridge() -> None:
    global UI_BRIDGE_PROC, UI_BRIDGE_ADDR, UI_BRIDGE_TOKEN
    if UI_BRIDGE_PROC is not None:
        try:
            UI_BRIDGE_PROC.terminate()
            UI_BRIDGE_PROC.wait(timeout=5)
        except Exception:
            try:
                UI_BRIDGE_PROC.kill()
                UI_BRIDGE_PROC.wait(timeout=3)
            except Exception:
                pass
        UI_BRIDGE_PROC = None
    UI_BRIDGE_ADDR = ""
    UI_BRIDGE_TOKEN = ""


def approve_l3_request(request_id: str) -> str:
    if not UI_BRIDGE_ADDR:
        raise RuntimeError("UI bridge is not running")
    payload = json.dumps({"request_id": request_id, "ttl_secs": 60}).encode("utf-8")
    req = urllib.request.Request(
        f"http://{UI_BRIDGE_ADDR}/api/ui/approve-l3-request",
        data=payload,
        headers={
            "Content-Type": "application/json",
            "X-Wpmmcc-Ui-Token": UI_BRIDGE_TOKEN,
        },
        method="POST",
    )
    with NO_PROXY_OPENER.open(req, timeout=10) as resp:
        data = json.loads(resp.read().decode("utf-8"))
    if not data.get("ok") or not data.get("ticket"):
        raise RuntimeError(f"approve-l3-request failed: {data}")
    return str(data["ticket"])


def ensure_docker_daemon() -> bool:
    """Return True if this script started Colima (so caller stops it in finally)."""
    info = run_cmd(["docker", "info"], check=False, timeout=15)
    if info.returncode == 0:
        log("Docker daemon is already active.")
        return False

    colima_bin = shutil.which("colima")
    if not colima_bin:
        raise RuntimeError(
            "Docker daemon is not active and `colima` was not found in PATH. "
            "Start Docker/Podman/Colima before running this verification script."
        )

    log("Docker daemon inactive; starting Colima ...")
    run_cmd([colima_bin, "start"], timeout=300)
    for _ in range(30):
        probe = run_cmd(["docker", "info"], check=False, timeout=15)
        if probe.returncode == 0:
            log("Colima Docker daemon is ready.")
            return True
        time.sleep(2)
    raise RuntimeError("Colima started but `docker info` did not become ready in time.")


def _parse_json_envelope(raw: str, stderr_text: str, rc: int, cmd: list[str]) -> dict:
    cleaned = raw.strip()
    if not cleaned:
        raise RuntimeError(
            f"Empty JSON output from CLI (exit {rc}): {' '.join(cmd)}\nSTDERR:\n{stderr_text}"
        )
    try:
        return json.loads(cleaned)
    except json.JSONDecodeError:
        idx = cleaned.find("{")
        if idx >= 0:
            return json.loads(cleaned[idx:])
        raise RuntimeError(
            f"Failed to parse CLI JSON (exit {rc}): {' '.join(cmd)}\nSTDOUT:\n{cleaned}\nSTDERR:\n{stderr_text}"
        )


def run_cli(
    sub_args: list[str],
    *,
    project_dir: Path | None = None,
    timeout: int = 300,
    expect_ok: bool = True,
    use_pty: bool = False,
) -> dict:
    def _invoke(ui_ticket: str | None = None) -> tuple[int, dict]:
        cmd = [str(CLI_BIN), "--json", "--profile", PROFILE_NAME]
        if project_dir is not None:
            cmd.extend(["--project-dir", str(project_dir)])
        if ui_ticket:
            cmd.extend(["--ui-ticket", ui_ticket])
        cmd.extend(sub_args)
        proc = run_cmd(
            cmd,
            env={"WPMMCC_SECRET_BACKEND": "file"},
            timeout=timeout,
            check=False,
        )
        return proc.returncode, _parse_json_envelope(proc.stdout, proc.stderr, proc.returncode, cmd)

    if not use_pty:
        _, envelope = _invoke()
    else:
        rc0, env0 = _invoke()
        if rc0 == 0 and env0.get("ok"):
            envelope = env0
        else:
            err0 = env0.get("error") or {}
            if err0.get("code") == "AUTH_HUMAN_APPROVAL_REQUIRED":
                combined = f"{err0.get('hint', '')} {err0.get('message', '')}"
                m = re.search(r"l3req_[0-9a-f]{32}", combined)
                if not m:
                    raise RuntimeError(f"Missing l3req_<32hex> in L3 rejection: {env0}")
                ticket = approve_l3_request(m.group(0))
                _, envelope = _invoke(ui_ticket=ticket)
            else:
                envelope = env0

    if expect_ok and not envelope.get("ok"):
        raise RuntimeError(
            f"CLI command returned ok=false: {' '.join(sub_args)}\n"
            f"Envelope: {json.dumps(envelope, ensure_ascii=False, indent=2)}"
        )
    return envelope


def instantiate_template(template_id: str, folder_name: str, project_name: str) -> Path:
    dest = WORK_ROOT / folder_name
    if dest.exists():
        shutil.rmtree(dest)
    log(f"Instantiating {template_id} -> {dest}")
    env = run_cli(
        [
            "template",
            "official-use",
            "--id",
            template_id,
            "--dir",
            str(dest),
            "--name",
            project_name,
        ],
        use_pty=True,
    )
    pid = env.get("project_id")
    if isinstance(pid, str) and pid:
        CREATED_PROJECT_IDS.append(pid)
    # When testing container orchestration on hosts without uv/mise, align declared Python minor
    # version to host python3 so R-17 strict version enforcement does not block container E2E.
    wt_toml = dest / "workspace.toml"
    if wt_toml.is_file() and not shutil.which("uv") and not shutil.which("mise"):
        host_py_mm = f"{sys.version_info.major}.{sys.version_info.minor}"
        wt_toml.write_text(
            wt_toml.read_text(encoding="utf-8").replace('python = "3.12"', f'python = "{host_py_mm}"'),
            encoding="utf-8",
        )
    return dest


def get_service_status_map(project_dir: Path) -> dict[str, dict]:
    env = run_cli(["env", "status"], project_dir=project_dir, timeout=30)
    services = env["data"]["services"]
    return {svc["service_id"]: svc for svc in services}


def wait_for_services_health(
    project_dir: Path,
    service_ids: list[str],
    *,
    expect_healthy: bool = True,
    timeout_secs: int = 90,
    poll_interval: float = 2.0,
) -> dict[str, dict]:
    deadline = time.monotonic() + timeout_secs
    last_map: dict[str, dict] = {}
    while time.monotonic() < deadline:
        last_map = get_service_status_map(project_dir)
        all_match = True
        for sid in service_ids:
            entry = last_map.get(sid)
            if entry is None or bool(entry.get("healthy")) != expect_healthy:
                all_match = False
                break
        if all_match:
            return last_map
        summary = ", ".join(
            f"{sid}={last_map.get(sid, {}).get('healthy')}({last_map.get(sid, {}).get('detail', '?')})"
            for sid in service_ids
        )
        log(f"  waiting ({'healthy' if expect_healthy else 'stopped'}): {summary}")
        time.sleep(poll_interval)

    raise AssertionError(
        f"Timed out after {timeout_secs}s waiting for {service_ids} "
        f"healthy=={expect_healthy} in {project_dir}. Last status: {json.dumps(last_map, ensure_ascii=False)}"
    )


def assert_auto_provisioned_warning(envelope: dict, expected_keys: list[str]) -> None:
    warnings = envelope.get("advisory_warnings") or []
    matches = [w for w in warnings if w.get("code") == "ENV_DEV_SECRET_AUTO_PROVISIONED"]
    assert matches, (
        f"Expected ENV_DEV_SECRET_AUTO_PROVISIONED warning for {expected_keys}, "
        f"got advisory_warnings={warnings}"
    )
    msg = matches[0].get("message", "")
    for key in expected_keys:
        assert key in msg, f"Expected key {key!r} in warning message: {msg!r}"
    log(f"  verified auto-provisioned dev secrets warning: {msg}")


def assert_compose_logs(project_dir: Path, service_id: str) -> None:
    env = run_cli(["env", "logs", "--service", service_id], project_dir=project_dir, timeout=30)
    logs_obj = env["data"]["logs"]
    assert isinstance(logs_obj.get("excerpt"), str), f"Missing excerpt in logs: {logs_obj}"
    full_path = logs_obj.get("full_log_path")
    assert full_path and Path(full_path).is_file(), f"Expected saved log file for {service_id}: {logs_obj}"
    log(f"  verified logs for `{service_id}` ({len(logs_obj['excerpt'])} chars excerpt)")


def http_request(
    method: str,
    url: str,
    *,
    body: bytes | None = None,
    headers: dict[str, str] | None = None,
    timeout: int = 15,
) -> tuple[int, str, str]:
    req = urllib.request.Request(url, data=body, headers=headers or {}, method=method)
    try:
        with NO_PROXY_OPENER.open(req, timeout=timeout) as resp:
            text = resp.read().decode("utf-8", errors="replace")
            return resp.status, resp.geturl(), text
    except urllib.error.HTTPError as err:
        text = err.read().decode("utf-8", errors="replace")
        return err.code, err.geturl(), text


def probe_redis_ping(host: str, port: int) -> None:
    with socket.create_connection((host, port), timeout=5) as sock:
        sock.settimeout(5)
        sock.sendall(b"PING\r\n")
        resp = sock.recv(64)
    assert b"+PONG" in resp, f"Expected +PONG from Redis at {host}:{port}, got {resp!r}"
    log(f"  verified Redis RESP PING -> +PONG on {host}:{port}")


def probe_mqtt_connect(host: str, port: int) -> None:
    connect_pkt = b"\x10\x10\x00\x04MQTT\x04\x02\x00\x3c\x00\x04test"
    with socket.create_connection((host, port), timeout=5) as sock:
        sock.settimeout(5)
        sock.sendall(connect_pkt)
        chunks = bytearray()
        while len(chunks) < 4:
            data = sock.recv(4 - len(chunks))
            if not data:
                break
            chunks.extend(data)
    assert bytes(chunks) == b"\x20\x02\x00\x00", (
        f"Expected MQTT CONNACK b'\\x20\\x02\\x00\\x00' from {host}:{port}, got {bytes(chunks)!r}"
    )
    log(f"  verified MQTT v3.1.1 CONNECT -> CONNACK on {host}:{port}")


def verify_all(active_services: list[tuple[Path, str]]) -> None:
    def start_svc(proj: Path, sid: str) -> dict:
        env = run_cli(["env", "up", "--service", sid], project_dir=proj, timeout=300)
        active_services.append((proj, sid))
        return env

    def stop_svc(proj: Path, sid: str) -> dict:
        env = run_cli(["env", "down", "--service", sid], project_dir=proj, timeout=90)
        if (proj, sid) in active_services:
            active_services.remove((proj, sid))
        return env

    # 1. Script (official-script-etl-batch -> Redis 7)
    log("=== [1/6] Script profile: official-script-etl-batch (Redis) ===")
    p_script = instantiate_template("official-script-etl-batch", "01-script-etl", "E2E Script ETL")
    up_redis = start_svc(p_script, "cache-queue")
    assert up_redis["data"]["port"] == 18380
    wait_for_services_health(p_script, ["cache-queue"], expect_healthy=True, timeout_secs=90)
    probe_redis_ping("127.0.0.1", 18380)
    assert_compose_logs(p_script, "cache-queue")
    etl_run = run_cli(
        ["test", "run", "--target", "run_etl", "--param", "format=summary"],
        project_dir=p_script,
        timeout=60,
    )
    assert etl_run["data"]["exit_code"] == 0, f"run_etl failed: {etl_run}"
    log("  verified `test run --target run_etl` exit_code=0")
    stop_svc(p_script, "cache-queue")
    wait_for_services_health(p_script, ["cache-queue"], expect_healthy=False, timeout_secs=30)

    # 2. Hardware (official-hardware-iot-telemetry -> Mosquitto 2 MQTT)
    log("=== [2/6] Hardware profile: official-hardware-iot-telemetry (Mosquitto MQTT) ===")
    p_hw = instantiate_template("official-hardware-iot-telemetry", "02-hardware-iot", "E2E IoT MQTT")
    up_mqtt = start_svc(p_hw, "mqtt-broker")
    assert up_mqtt["data"]["port"] == 18385
    wait_for_services_health(p_hw, ["mqtt-broker"], expect_healthy=True, timeout_secs=90)
    probe_mqtt_connect("127.0.0.1", 18385)
    assert_compose_logs(p_hw, "mqtt-broker")
    stop_svc(p_hw, "mqtt-broker")
    wait_for_services_health(p_hw, ["mqtt-broker"], expect_healthy=False, timeout_secs=30)

    # 3. Monorepo (official-monorepo-fullstack -> Postgres 16 + Web + API)
    log("=== [3/6] Monorepo profile: official-monorepo-fullstack (PostgreSQL + Web + API) ===")
    p_mono = instantiate_template("official-monorepo-fullstack", "03-monorepo-fullstack", "E2E Monorepo")
    up_db = start_svc(p_mono, "db")
    assert up_db["data"]["port"] == 18332
    assert_auto_provisioned_warning(up_db, ["PG_PASS"])
    start_svc(p_mono, "web")
    start_svc(p_mono, "api")
    wait_for_services_health(p_mono, ["db", "web", "api"], expect_healthy=True, timeout_secs=90)
    web_code, _, web_body = http_request("GET", "http://127.0.0.1:18330/")
    assert web_code == 200 and "Monorepo Web" in web_body, f"Unexpected web response: {web_code}"
    api_code, _, api_body = http_request("GET", "http://127.0.0.1:18331/health")
    assert api_code == 200 and '"ok": true' in api_body.lower(), f"Unexpected api response: {api_code} {api_body}"
    log("  verified HTTP 200 on web (18330) and api (18331)")
    assert_compose_logs(p_mono, "db")
    stop_svc(p_mono, "api")
    stop_svc(p_mono, "web")
    stop_svc(p_mono, "db")
    wait_for_services_health(p_mono, ["db"], expect_healthy=False, timeout_secs=30)

    # 4. App (official-app-tauri-desktop -> Postgres 16 + Frontend)
    log("=== [4/6] App profile: official-app-tauri-desktop (PostgreSQL + Frontend) ===")
    p_app = instantiate_template("official-app-tauri-desktop", "04-app-tauri", "E2E Tauri App")
    up_app_db = start_svc(p_app, "app-db")
    assert up_app_db["data"]["port"] == 18372
    assert_auto_provisioned_warning(up_app_db, ["PG_PASS"])
    start_svc(p_app, "frontend")
    wait_for_services_health(p_app, ["app-db", "frontend"], expect_healthy=True, timeout_secs=90)
    fe_code, _, fe_body = http_request("GET", "http://127.0.0.1:18370/")
    assert fe_code == 200 and "Tauri 2 Desktop" in fe_body, f"Unexpected frontend response: {fe_code}"
    log("  verified HTTP 200 on frontend (18370)")
    assert_compose_logs(p_app, "app-db")
    stop_svc(p_app, "frontend")
    stop_svc(p_app, "app-db")
    wait_for_services_health(p_app, ["app-db"], expect_healthy=False, timeout_secs=30)

    # 5. AI / LLM (official-ai-llm-rag -> Qdrant)
    log("=== [5/6] AI/LLM profile: official-ai-llm-rag (Qdrant) ===")
    p_ai = instantiate_template("official-ai-llm-rag", "05-ai-llm-rag", "E2E AI RAG")
    up_qdrant = start_svc(p_ai, "vector-db")
    assert up_qdrant["data"]["port"] == 18382
    wait_for_services_health(p_ai, ["vector-db"], expect_healthy=True, timeout_secs=90)
    hz_code, _, _ = http_request("GET", "http://127.0.0.1:18382/healthz")
    assert hz_code == 200, f"Qdrant /healthz returned {hz_code}"
    put_code, _, put_body = http_request(
        "PUT",
        "http://127.0.0.1:18382/collections/smoke_rag",
        body=json.dumps({"vectors": {"size": 4, "distance": "Cosine"}}).encode("utf-8"),
        headers={"Content-Type": "application/json"},
    )
    assert put_code == 200, f"Qdrant create collection returned {put_code}: {put_body}"
    log("  verified Qdrant GET /healthz (200) and PUT /collections/smoke_rag (200)")
    assert_compose_logs(p_ai, "vector-db")
    stop_svc(p_ai, "vector-db")
    wait_for_services_health(p_ai, ["vector-db"], expect_healthy=False, timeout_secs=30)

    # 6. Web (official-web-wordpress-cms -> WordPress + MariaDB; plus headless-cms compose validation)
    log("=== [6/6] Web profile: official-web-wordpress-cms (WordPress + MariaDB) + headless-cms ===")
    p_wp = instantiate_template("official-web-wordpress-cms", "06-web-wordpress", "E2E WordPress CMS")
    up_cms = start_svc(p_wp, "cms")
    assert up_cms["data"]["port"] == 18340
    assert_auto_provisioned_warning(up_cms, ["WP_DB_PASS", "WP_DB_ROOT_PASS"])
    wait_for_services_health(p_wp, ["cms"], expect_healthy=True, timeout_secs=180, poll_interval=3.0)
    wp_code, wp_url, wp_html = http_request("GET", "http://127.0.0.1:18340/", timeout=20)
    assert wp_code == 200, f"WordPress returned HTTP {wp_code} (url={wp_url})"
    assert "WordPress" in wp_html, f"Expected 'WordPress' in HTML (url={wp_url})"
    log(f"  verified WordPress HTTP 200 (final url={wp_url}, {len(wp_html)} bytes HTML)")
    assert_compose_logs(p_wp, "cms")
    stop_svc(p_wp, "cms")
    wait_for_services_health(p_wp, ["cms"], expect_healthy=False, timeout_secs=45)

    p_headless = instantiate_template(
        "official-web-headless-cms", "06b-web-headless-cms", "E2E Headless CMS"
    )
    run_cmd(
        ["docker", "compose", "-f", "deploy/docker-compose.yml", "config", "--quiet"],
        cwd=p_headless,
        env={
            "DIRECTUS_KEY": "__dummy_directus_key__",
            "DIRECTUS_ADMIN_PASS": "__dummy_admin_pass__",
            "PG_PASS": "__dummy_pg_pass__",
        },
        timeout=30,
    )
    log("  verified official-web-headless-cms `docker compose config --quiet`")

    # 7. Smart Container Rules Synthesis (project smart-init + docker compose config --quiet + p2p env-check)
    log("=== [7/7] Smart Container Rules Synthesis: hardware.iot-cloud (smart-init + p2p env-check) ===")
    p_smart = WORK_ROOT / "07-smart-iot-cloud"
    env_smart = run_cli(
        [
            "project",
            "smart-init",
            "--dir",
            str(p_smart),
            "--name",
            "Smart Telemetry Lab",
            "--project-type",
            "hardware",
            "--archetype",
            "hardware.iot-cloud",
            "--capability",
            "iot.mqtt",
            "--capability",
            "iot.dashboard",
        ]
    )
    smart_pid = ((env_smart.get("data") or {}).get("project") or {}).get("project_id")
    if smart_pid:
        CREATED_PROJECT_IDS.append(smart_pid)
    run_cmd(
        ["docker", "compose", "-f", "deploy/docker-compose.yml", "config", "--quiet"],
        cwd=p_smart,
        env={"GRAFANA_ADMIN_PASS": "__dummy_grafana_pass__"},
        timeout=30,
    )
    env_p2p = run_cli(["p2p", "env-check"], project_dir=p_smart)
    p2p_data = env_p2p.get("data") or {}
    req_imgs = p2p_data.get("required_compose_images") or []
    assert any("eclipse-mosquitto:" in img for img in req_imgs), f"Unexpected smart-init images: {req_imgs}"
    log(f"  verified smart-init compose config + p2p env-check images={req_imgs}")


def cleanup_stray_containers() -> None:
    for pid in CREATED_PROJECT_IDS:
        res = run_cmd(
            ["docker", "ps", "-aq", "--no-trunc", "--filter", f"label=com.docker.compose.project=wpmmcc-{pid}"],
            check=False,
            timeout=20,
        )
        if res.returncode == 0:
            ids = [line.strip() for line in res.stdout.splitlines() if line.strip()]
            if ids and all(re.fullmatch(r"[0-9a-f]{64}", cid) for cid in ids):
                log(f"Cleaning up stray wpmmcc containers for {pid}: {ids}")
                run_cmd(["docker", "rm", "-f", *ids], check=False, timeout=30)


def main() -> int:
    global WORK_ROOT, PROFILE_DIR, PROFILE_NAME, KEEP_PROJECTS, CLI_BIN, DESKTOP_BIN
    import argparse

    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument(
        "--keep",
        action="store_true",
        help="Keep instantiated projects on disk after verification (still stops containers)",
    )
    ap.add_argument(
        "--work-root",
        default=str(WORK_ROOT),
        help="Directory for real project checkouts",
    )
    ap.add_argument(
        "--profile",
        default=PROFILE_NAME,
        help="Isolated wpmmcc profile name",
    )
    ap.add_argument("--cli", default=str(CLI_BIN))
    ap.add_argument("--desktop", default=str(DESKTOP_BIN))
    ap.add_argument("--report", type=Path, help="Write the result to a new file instead of the repository report")
    args = ap.parse_args()
    KEEP_PROJECTS = bool(args.keep)
    WORK_ROOT = Path(args.work_root).expanduser().absolute()
    PROFILE_NAME = args.profile
    if not re.fullmatch(r"[A-Za-z0-9_-]+", PROFILE_NAME) or PROFILE_NAME == "default":
        ap.error("--profile must be a non-default profile name containing only letters, digits, hyphens or underscores")
    PROFILE_DIR = Path.home() / f".wpmmcc-dev-{PROFILE_NAME}"
    CLI_BIN = Path(args.cli).expanduser().resolve()
    DESKTOP_BIN = Path(args.desktop).expanduser().resolve()
    out = args.report.expanduser().absolute() if args.report else REPO_ROOT / "docs" / "local-product-qa-deep-containers.json"
    if args.report and (out.exists() or out.is_symlink()):
        ap.error("--report must name a new file")

    for path in (WORK_ROOT, PROFILE_DIR):
        if path.exists() or path.is_symlink():
            ap.error(f"refusing to reuse existing directory: {path}; choose a new --work-root and --profile")

    started_colima = False
    active_services: list[tuple[Path, str]] = []
    owned_dirs: list[Path] = []
    try:
        for path in (WORK_ROOT, PROFILE_DIR):
            path.mkdir(mode=0o700, parents=True)
            owned_dirs.append(path)
        ensure_cli_binary()
        started_colima = ensure_docker_daemon()
        start_ui_bridge()

        verify_all(active_services)
        log("ALL 6 PROFILES PASSED LIVE CONTAINER VERIFICATION!")
        report = {
            "ok": True,
            "work_root": str(WORK_ROOT),
            "profile": PROFILE_NAME,
            "kept": KEEP_PROJECTS,
            "project_ids": list(CREATED_PROJECT_IDS),
            "projects": sorted(str(p) for p in WORK_ROOT.iterdir()) if WORK_ROOT.exists() else [],
        }
        with out.open("x" if args.report else "w", encoding="utf-8") as f:
            f.write(json.dumps(report, indent=2, ensure_ascii=False) + "\n")
        log(f"Wrote report {out}")
        return 0
    finally:
        log("Running cleanup ...")
        for proj_dir, svc_id in reversed(list(active_services)):
            try:
                if proj_dir.exists():
                    run_cli(
                        ["env", "down", "--service", svc_id],
                        project_dir=proj_dir,
                        timeout=60,
                        expect_ok=False,
                    )
            except Exception as exc:
                log(f"  cleanup warning for {svc_id} in {proj_dir}: {exc}")

        stop_ui_bridge()

        try:
            cleanup_stray_containers()
        except Exception as exc:
            log(f"  stray container cleanup warning: {exc}")

        if KEEP_PROJECTS:
            log(f"  keeping projects at {WORK_ROOT}")
            if PROFILE_DIR.exists():
                log(f"  keeping profile data at {PROFILE_DIR}")
        else:
            for path in reversed(owned_dirs):
                if path.exists():
                    shutil.rmtree(path, ignore_errors=True)
                    log(f"  removed {path}")

        if started_colima:
            colima_bin = shutil.which("colima")
            if colima_bin:
                log("Stopping Colima (started by this script) ...")
                run_cmd([colima_bin, "stop"], check=False, timeout=120)


if __name__ == "__main__":
    sys.exit(main())
