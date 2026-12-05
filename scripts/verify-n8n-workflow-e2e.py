#!/usr/bin/env python3
"""Import, execute and restart a local workflow using the official n8n project."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import runpy
import subprocess
import tempfile
import time
from uuid import uuid4

ROOT = Path(__file__).resolve().parents[1]
IMAGE = "docker.io/n8nio/n8n:1.72.1"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--report", type=Path, help="New output JSON file")
    args = parser.parse_args()
    if args.report and (args.report.exists() or args.report.is_symlink() or not args.report.parent.is_dir()):
        parser.error("--report must name a new file in an existing directory")
    started_at = time.monotonic()
    host = os.environ.get("DOCKER_HOST", "")
    if not host.startswith("unix:///") or not Path(host[7:]).is_socket():
        raise SystemExit("Set DOCKER_HOST to the local Docker Unix socket")
    clean = {k: os.environ[k] for k in ("PATH", "LANG", "LC_ALL", "TMPDIR") if k in os.environ}
    os.environ.clear()
    os.environ.update(clean, DOCKER_HOST=host)
    helpers = runpy.run_path(str(ROOT / "scripts/verify-beginner-workflow-e2e.py"))
    git_checks = runpy.run_path(str(ROOT / "scripts/verify-git-import-e2e.py"))
    cli = ROOT / "target/debug/wpmmcc-dev"
    desktop = ROOT / "target/debug/wpmmcc-desktop"

    with tempfile.TemporaryDirectory(prefix="wpmmcc-n8n-e2e-") as tmp:
        scratch = Path(tmp)
        home = scratch / "home"
        home.mkdir(mode=0o700)
        profile = "n8n-workflow-e2e"
        project = scratch / "workflow"
        env = helpers["clean_env"](home)
        base = [str(cli), "--json", "--profile", profile]

        def docker(*args, timeout=25):
            proc = subprocess.run(["docker", *args], env=env, capture_output=True, text=True, timeout=timeout)
            if proc.returncode:
                detail = "\n".join((proc.stdout[-1500:], proc.stderr[-1500:])).strip()
                raise RuntimeError(f"Docker {args[0]} failed (exit {proc.returncode}): {detail}")
            return proc.stdout.strip()

        image_id = docker("image", "inspect", "--format", "{{.Id}}", IMAGE)
        result = None
        owner = subprocess.Popen([*base, "__owner"], env=env, stdout=subprocess.DEVNULL)
        bridge = helpers["DesktopUiBridge"](desktop, home, profile)
        compose_name = None
        scoped = [*base, "--project-dir", str(project)]

        def env_call(action):
            result = subprocess.run([*scoped, "env", action, "--service", "stack"],
                                    env=env, capture_output=True, text=True, timeout=90)
            body = json.loads(result.stdout)
            assert result.returncode == 0 and body["ok"], (action, body.get("error"))
            return body["data"]

        def compose_resources(kind, *filters):
            return docker(kind, "ls", "-q", "--filter",
                          f"label=com.docker.compose.project={compose_name}", *filters).split()

        def start():
            port = env_call("up")["port"]
            git_checks["ready"](f"http://127.0.0.1:{port}/healthz", b'"status":"ok"', timeout=55)
            container, = compose_resources("container")
            assert docker("port", container, "5678/tcp") == f"127.0.0.1:{port}"
            return port, container

        try:
            git_checks["wait_owner"](home, profile, owner)
            bridge.start()
            init = bridge.dispatch(None, {"command": "template_instantiate_official", "params": {
                "template_id": "official-script-n8n-workflows", "dest_dir": str(project),
                "project_name": "n8n local workflow E2E", "overwrite": False,
            }})
            assert init["ok"], init.get("error")
            project_id = json.loads((project / "wpmmcc.json").read_text())["project_id"]
            assert project_id.startswith("proj_") and project_id[5:].isalnum()
            compose_name = f"wpmmcc-{project_id}"
            compose = project / "deploy/docker-compose.yml"
            raw = compose.read_text()
            assert f"image: {IMAGE}" in raw and ':5678"' in raw
            compose.write_text(raw.replace(
                f"    image: {IMAGE}\n", f"    image: {IMAGE}\n    pull_policy: never\n",
            ).replace(
                '"${WPMMCC_PORT_STACK:-18470}:5678"', '"127.0.0.1:${WPMMCC_PORT_STACK:-18470}:5678"',
            ).replace("    environment:\n", '    environment:\n      N8N_DIAGNOSTICS_ENABLED: "false"\n'
                      '      N8N_VERSION_NOTIFICATIONS_ENABLED: "false"\n      N8N_TEMPLATES_ENABLED: "false"\n'
                      '      N8N_ENFORCE_SETTINGS_FILE_PERMISSIONS: "true"\n'))

            port, container = start()
            marker = f"workflow-accepted-{uuid4().hex}"
            fixture_id = "WpmmccFixture001"
            fixture = scratch / "workflow.json"
            fixture.write_text(json.dumps([{
                "id": fixture_id, "name": "Local marker workflow", "active": False,
                "settings": {"executionOrder": "v1"},
                "nodes": [
                    {"id": str(uuid4()), "name": "Start", "type": "n8n-nodes-base.manualTrigger",
                     "typeVersion": 1, "position": [0, 0], "parameters": {}},
                    {"id": str(uuid4()), "name": "Marker", "type": "n8n-nodes-base.set",
                     "typeVersion": 3.4, "position": [180, 0],
                     "parameters": {"mode": "raw", "jsonOutput": json.dumps({"marker": marker})}},
                ],
                "connections": {"Start": {"main": [[{"node": "Marker", "type": "main", "index": 0}]]}},
            }]))
            docker("cp", str(fixture), f"{container}:/tmp/wpmmcc-workflow.json")
            docker("exec", container, "n8n", "import:workflow", "--input=/tmp/wpmmcc-workflow.json", timeout=50)
            assert marker in docker("exec", container, "n8n", "execute", f"--id={fixture_id}", timeout=50)
            print("PASS official n8n template: local API ready, workflow imported and produced expected data", flush=True)

            env_call("down")
            assert not compose_resources("container", "-a")
            restarted_port, replacement = start()
            assert restarted_port == port and replacement != container
            assert marker in docker("exec", replacement, "n8n", "execute", f"--id={fixture_id}", timeout=50)
            print("PASS n8n workflow and expected output survive container recreation", flush=True)
            result = {
                "ok": True,
                "template_id": "official-script-n8n-workflows",
                "image": IMAGE,
                "image_id": image_id,
                "pull_policy": "never",
                "loopback_only": True,
                "workflow_probe": "Manual Trigger -> Set produced the expected marker",
                "workflow_survived_container_recreation": True,
                "initial_port": port,
                "restart_reused_port": restarted_port == port,
                "replacement_container": replacement != container,
                "remaining_containers": 0,
                "persistent_volume_removed_after_fixture": True,
                "scope": "local official template only; no public webhook or production claim",
            }
        finally:
            try:
                if compose_name:
                    env_call("down")
                    assert not compose_resources("container", "-a")
                    volumes = compose_resources("volume")
                    expected = f"{compose_name}_n8n_data"
                    assert set(volumes) <= {expected}, volumes
                    if volumes:
                        docker("volume", "rm", expected)
                    assert not compose_resources("volume")
            finally:
                bridge.stop()
                helpers["stop_proc"](owner)
    if result is not None:
        result["cli_sha256"] = hashlib.sha256(cli.read_bytes()).hexdigest()
        result["elapsed_seconds"] = round(time.monotonic() - started_at, 3)
        if args.report:
            with args.report.open("x", encoding="utf-8") as report:
                json.dump(result, report, indent=2, ensure_ascii=False)
                report.write("\n")
        print("RESULT " + json.dumps(result, ensure_ascii=False), flush=True)


if __name__ == "__main__":
    main()
