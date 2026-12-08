#!/usr/bin/env python3
"""Exercise Git import using the real Owner and a throwaway Git HTTP repository."""

import argparse
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import re
import runpy
import shutil
import sqlite3
import subprocess
import tempfile
import threading
import time
from urllib.parse import urlsplit
from urllib.request import ProxyHandler, build_opener


ROOT = Path(__file__).resolve().parents[1]


def git_fixture(root):
    source = root / "fixture.git"
    subprocess.run(["git", "init", "-q", "-b", "main", str(source)], check=True)
    app = source / "apps" / "web"
    app.mkdir(parents=True)
    (app / "site").mkdir()
    (app / "site" / "index.html").write_text("Git Import E2E\n")
    (app / "Dockerfile").write_text("FROM nginx:1.27-alpine\nEXPOSE 80\n")
    (app / ".env.example").write_text("PUBLIC_MODE=test\n")
    (app / "compose.yaml").write_text("""services:
  web:
    image: nginx:1.27-alpine
    cpus: 0.25
    mem_limit: 64m
    mem_reservation: 32m
    environment:
      PUBLIC_URL: ${PUBLIC_URL:?configure PUBLIC_URL}
    ports:
      - "127.0.0.1:${WPMMCC_PORT:?port lease required}:80"
    volumes:
      - ./site:/usr/share/nginx/html:ro
      - data:/e2e-data
volumes:
  data:
""")
    subprocess.run(["git", "-C", str(source), "add", "."], check=True)
    # Runner images often have no git identity; pin local -c so commit never needs global config.
    subprocess.run(
        [
            "git",
            "-C",
            str(source),
            "-c",
            "user.email=git-import-e2e@wpmmcc.local",
            "-c",
            "user.name=Git Import E2E",
            "-c",
            "commit.gpgsign=false",
            "commit",
            "-qm",
            "Git import fixture",
            "-m",
            "Co-authored-by: factory-droid[bot] <138933559+factory-droid[bot]@users.noreply.github.com>",
        ],
        check=True,
    )
    return source


@contextmanager
def git_http(root):
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_GET(self):
            self.respond()

        def do_POST(self):
            self.respond()

        def respond(self):
            address = urlsplit(self.path)
            if address.path not in ("/fixture.git/info/refs", "/fixture.git/git-upload-pack"):
                self.send_error(404)
                return
            size = int(self.headers.get("Content-Length", "0"))
            if size > 1024 * 1024:
                self.send_error(413)
                return
            env = dict(os.environ, GIT_PROJECT_ROOT=str(root), GIT_HTTP_EXPORT_ALL="1",
                       PATH_INFO=address.path, QUERY_STRING=address.query,
                       REQUEST_METHOD=self.command, CONTENT_LENGTH=str(size),
                       CONTENT_TYPE=self.headers.get("Content-Type", ""),
                       HTTP_GIT_PROTOCOL=self.headers.get("Git-Protocol", ""))
            result = subprocess.run(["git", "http-backend"], env=env, check=True,
                                    input=self.rfile.read(size), capture_output=True, timeout=15)
            headers, body = result.stdout.split(b"\r\n\r\n", 1)
            fields = dict(line.decode().split(": ", 1) for line in headers.splitlines())
            self.send_response(int(fields.pop("Status", "200").split()[0]))
            for k, v in fields.items():
                self.send_header(k, v)
            self.end_headers()
            self.wfile.write(body)

    with ThreadingHTTPServer(("127.0.0.1", 0), Handler) as server:
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            yield f"http://127.0.0.1:{server.server_port}/fixture.git"
        finally:
            server.shutdown()
            thread.join()


def ready(url, content, timeout=15):
    opener = build_opener(ProxyHandler({}))
    deadline = time.monotonic() + timeout
    error = None
    while time.monotonic() < deadline:
        try:
            with opener.open(url, timeout=1) as response:
                if content in response.read():
                    return
        except OSError as exc:
            error = exc
        time.sleep(0.15)
    raise AssertionError(f"HTTP probe failed at {url}: {error}")


def wait_owner(home, profile, owner):
    ready_file = home / f".wpmmcc-dev-{profile}" / "daemon.json"
    deadline = time.monotonic() + 12
    while time.monotonic() < deadline and owner.poll() is None:
        if ready_file.is_file():
            return
        time.sleep(0.08)
    raise RuntimeError(f"Owner did not become ready (process exit: {owner.poll()})")


def check_mcp(mcp_bin, dest, profile, home, project_id):
    client = runpy.run_path(str(ROOT / "scripts/run-mcp-full-e2e.py"))["McpStdioClient"]
    client = client(mcp_bin, dest / "apps/web", profile, home)
    client.start()
    try:
        client.initialize()
        tools = {tool["name"] for tool in client.list_tools()}
        assert len(tools) == 11 and "github_soft_scan" not in tools
        brief = client.call_tool("get_project_brief", {"include_standards": False})
        assert brief["ok"] and brief["data"]["project"]["project_id"] == project_id
        assert brief["data"]["github_detection"]["compose_file"] == "apps/web/compose.yaml"
        for action in ("prepare", "up", "exec"):
            args = {"action": action, "target_service": "stack"}
            if action == "exec":
                args["command"] = "cargo --version"
            result = client.call_tool("env_control", args)
            assert not result["ok"] and result["error"]["code"] == "UNTRUSTED_PROJECT", result
    finally:
        client.stop()
    print("PASS real MCP from nested cwd sees the imported Brief; prepare/up/exec blocked before trust", flush=True)
    return tools


def check_cursor(cursor, mcp, dest, profile, home, expected_tools):
    # Use the actual client, but never use the user's global settings or credentials.
    cursor_dir = dest / ".cursor"
    cursor_dir.mkdir()
    (cursor_dir / "mcp.json").write_text(json.dumps({"mcpServers": {"wpmmcc-dev": {
        "command": str(mcp),
        "args": ["--profile", profile, "--project-dir", str(dest / "apps/web")],
    }}}))
    clean_env = {
        "HOME": str(home), "USERPROFILE": str(home), "PATH": os.defpath,
        "XDG_CONFIG_HOME": str(home / ".config"), "XDG_CACHE_HOME": str(home / ".cache"),
        "XDG_DATA_HOME": str(home / ".local/share"), "AGENT_CLI_CREDENTIAL_STORE": "file",
        "NODE_DISABLE_COMPILE_CACHE": "1", "DO_NOT_TRACK": "1", "WPMMCC_SECRET_BACKEND": "file",
        "NO_COLOR": "1",
    }
    def mcp_command(*args):
        completed = subprocess.run([str(cursor), "--workspace", str(dest), "mcp", *args],
                                   cwd=dest / "apps/web", env=clean_env, text=True,
                                   capture_output=True, timeout=30)
        assert completed.returncode == 0, (args, completed.stdout, completed.stderr)
        return completed.stdout

    mcp_command("enable", "wpmmcc-dev")
    output = mcp_command("list-tools", "wpmmcc-dev")
    assert all(re.search(rf"\b{re.escape(name)}\b", output) for name in expected_tools), output
    assert not re.search(r"\b(project_delete|github_soft_scan|release_export)\b", output), output
    print("PASS real Cursor Agent cold-started the scoped stdio MCP and discovered all 11 tools", flush=True)


def verify_browser_delete(bridge, addresses, project):
    session = subprocess.check_output(
        ["agent-browser", "session", "id", "--scope", "worktree", "--prefix", "compose-runtime"],
        cwd=ROOT, text=True, timeout=15,
    ).strip()
    session = os.environ.get("AGENT_BROWSER_SESSION") or session
    def browser(*args):
        return subprocess.check_output(["agent-browser", "--session", session, *args],
                                       cwd=ROOT, text=True, timeout=35)
    try:
        browser("open", bridge.base_url)
        browser("find", "testid", "activity-btn-machine", "click")
        selector = '[data-testid="running-services-panel"]'
        browser("wait", selector)
        browser("wait", "--fn", f'document.querySelector({json.dumps(selector)})?.innerText.includes("健康检查未通过")')
        output = browser("get", "text", selector)
        assert "docker · 运行中，未验证就绪" in output and "docker · 健康检查未通过" in output, output
        assert all(f"127.0.0.1:{urlsplit(address).port} → 80/tcp" in output for address in addresses), output
        print("PASS rendered Machine view shows Docker address, readiness unverified, and unhealthy", flush=True)

        browser("find", "testid", "activity-btn-home", "click")
        browser("find", "text", project, "click", "--exact")
        browser("find", "testid", "project-nav-environment", "click")
        row = '[data-testid="env-service-row-stack"]'
        browser("wait", row)
        output = browser("get", "text", row)
        assert "docker" in output and "运行中，未验证就绪" in output, output
        assert f"127.0.0.1:{urlsplit(addresses[0]).port} → 80/tcp" in output, output
        # The Environment tab also starts an async health read. Wait until Owner releases
        # the project drain lock for that request before attempting exclusive removal.
        browser("wait", '[data-testid="env-health-row-stack"]')

        browser("find", "testid", "project-delete-btn", "click")
        browser("wait", '[data-testid="project-delete-modal"]')
        assert browser("eval", "document.querySelectorAll('[data-testid^=project-delete-][type=checkbox]:checked').length").strip() == "0"
        browser("find", "testid", "project-delete-confirm-btn", "click")
        try:
            browser("wait", "--fn", "!document.querySelector('[data-testid=project-delete-modal]')")
        except subprocess.CalledProcessError as err:
            dialog = browser("get", "text", '[data-testid="project-delete-modal"]')
            raise AssertionError(f"Deletion dialog did not close:\n{dialog}") from err
        errors = json.loads(browser("errors", "--json"))
        assert not errors["data"]["errors"], errors
        print("PASS rendered project Environment and the default keep-files/keep-volumes dialog", flush=True)
    finally:
        browser("close")


def run(root, cli, with_containers, mcp, desktop, browser, cursor):
    home = root / "home"
    home.mkdir()
    env = dict(os.environ, HOME=str(home), USERPROFILE=str(home),
               XDG_CONFIG_HOME=str(home / ".config"), XDG_DATA_HOME=str(home / ".local/share"),
               WPMMCC_SECRET_BACKEND="file", NO_PROXY="127.0.0.1,localhost")
    if with_containers:
        host = (env.get("DOCKER_HOST") if not env.get("DOCKER_CONTEXT") else None) or subprocess.check_output(
            ["docker", "context", "inspect", "--format", "{{.Endpoints.docker.Host}}"],
            text=True, timeout=10).strip()
        if not host.startswith(("unix://", "npipe://")):
            raise RuntimeError("The container fixture requires a local Docker socket, not a remote context")
        env.update(DOCKER_HOST=host)
        env.pop("DOCKER_CONTEXT", None)
    profile = "git-import-e2e"
    data_dir = home / f".wpmmcc-dev-{profile}"
    base = [str(cli), "--json", "--profile", profile]
    owner = subprocess.Popen([*base, "__owner"], env=env, stdout=subprocess.DEVNULL)
    active_projects = []
    compose_names = set()
    bridge = None

    def call(*args, project=None, ok=True, error_code=None):
        scoped = ["--project-dir", str(project)] if project is not None else []
        result = subprocess.run([*base, *scoped, *map(str, args)], env=env, capture_output=True,
                                text=True, timeout=85)
        response = json.loads(result.stdout)
        assert response["ok"] is ok, (args, response.get("error"))
        if error_code:
            assert response["error"]["code"] == error_code, (args, response.get("error"))
        return response["data"]

    def docker(*args):
        return subprocess.check_output(["docker", *args], env=env, text=True, timeout=40).strip()

    def containers(name):
        return docker("container", "ls", "-aq", "--filter", f"label=com.docker.compose.project={name}")

    def volumes(name):
        return docker("volume", "ls", "-q", "--filter", f"label=com.docker.compose.project={name}")

    try:
        wait_owner(home, profile, owner)
        git_fixture(root)
        with git_http(root) as url:
            scan = ("github", "soft-scan", "--url", url, "--base-dir", "apps/web")
            preview = call(*scan)
            assert preview["detection"]["compose_file"] == "apps/web/compose.yaml", preview
            assert preview["detection"]["suggested_port"] == 80, preview
            assert preview["detection"]["env_templates"] == ["apps/web/.env.example"], preview
            assert call("projects", "list")["projects"] == []
            dests = [root / "one", root / "two"]
            dests[1].mkdir()  # specifically exercise the folder-picker's existing empty directory
            for dest in dests:
                data = call(*scan, "--dest-dir", dest, "--ensure-governance", "--project-name",
                            dest.name, "--project-profile", "web")
                assert data["detection"]["clone_ok"] and data["detection"]["scan_ok"], data
                brief = call("brief", project=dest)
                assert brief["project"]["code_baseline"]["source"] == "github_import"
                assert brief["github_detection"]["compose_file"] == "apps/web/compose.yaml"
                assert call("projects", "git-remote-get", project=dest)["url"] == url
                if mcp and dest == dests[0]:
                    tools = check_mcp(mcp, dest, profile, home, brief["project"]["project_id"])
                    if cursor:
                        check_cursor(cursor, mcp, dest, profile, home, tools)
            entries = call("projects", "list")["projects"]
            assert len(entries) == 2 and len({p["project_id"] for p in entries}) == 2
            assert all(p["origin"] == "opened_existing" and not p["exec_trusted_by_human"]
                       for p in entries), entries
            assert not call("env", "running")["services"]
            call(*scan, "--dest-dir", dests[0], "--ensure-governance", ok=False)
            assert (dests[0] / "apps/web/site/index.html").read_text() == "Git Import E2E\n"
            print("PASS preview-only, two distinct indexed imports, untrusted, no auto-start, no overwrite", flush=True)

            pending = root / "pending"
            data = call(*scan, "--branch", "missing-branch", "--dest-dir", pending,
                        "--ensure-governance", "--project-profile", "script")
            assert not data["detection"]["clone_ok"] and data["detection"]["errors"]
            assert call("brief", project=pending)["project"]["profile"] == "script"
            assert call("env", "status", project=pending)["services"] == []
            assert call("projects", "git-remote-get", project=pending)["url"] == url
            print("PASS invalid branch leaves a usable untrusted project with remote, report, empty recipe", flush=True)

            legacy = root / "existing"
            legacy.mkdir()
            (legacy / "Dockerfile").write_text("FROM nginx:1.27-alpine\nEXPOSE 80\n")
            data = call("github", "soft-scan", "--local-path", legacy, "--ensure-governance")
            assert data["detection"]["dockerfile"] == "Dockerfile"
            assert call("brief", project=legacy)["project"]["code_baseline"]
            assert call("env", "status", project=legacy)["services"] == []
            print("PASS local bootstrap now opens a Brief; Dockerfile alone does not imply a runnable recipe", flush=True)

            if with_containers:
                ids = {Path(p["root_path"]).resolve(): p["project_id"] for p in entries}
                one, two = (ids[dest.resolve()] for dest in dests)
                one_compose, two_compose = f"wpmmcc-{one}", f"wpmmcc-{two}"
                compose_names.update((one_compose, two_compose))
                policy = data_dir / "host-admission.json"
                policy.write_text(json.dumps({"schema_version": "1.0",
                                              "min_available_memory_mib": 1_000_000}))
                call("env", "up", "--service", "stack", project=dests[0], ok=False,
                     error_code="RESOURCE_BUSY")
                assert not containers(one_compose) and not volumes(one_compose)
                policy.unlink()
                print("PASS real Owner rejects an over-budget start before creating containers or volumes", flush=True)
                fixture_two = dests[1] / "apps/web/compose.yaml"
                fixture_two.write_text(fixture_two.read_text().replace(
                    "    ports:\n", '    healthcheck:\n      test: ["CMD", "false"]\n'
                    '      interval: 1s\n      retries: 1\n    ports:\n').replace(
                        "${WPMMCC_PORT:?port lease required}", ""))
                addresses = []
                for dest in dests:
                    active_projects.append(dest)
                    if dest == dests[1]:
                        normal = fixture_two.read_text()
                        first_volume = volumes(one_compose)
                        assert first_volume == f"{one_compose}_data", first_volume
                        unsafe_recipes = {
                            "shared name": f"{normal}    name: {first_volume}\n",
                            "external volume": f"{normal}    name: {first_volume}\n    external: true\n",
                            "shared network": f"{normal}networks:\n  default:\n    name: {one_compose}_default\n",
                            "host network": normal.replace("    ports:\n      - \"127.0.0.1::80\"\n",
                                                           "    network_mode: host\n"),
                            "peer bind": normal.replace("./site:", f"{dests[0] / 'apps/web/site'}:"),
                            "symlink bind": normal.replace("./site:", "./peer-site:"),
                        }
                        (fixture_two.parent / "peer-site").symlink_to(dests[0] / "apps/web/site", target_is_directory=True)
                        try:
                            for label, unsafe_recipe in unsafe_recipes.items():
                                assert unsafe_recipe != normal, label
                                fixture_two.write_text(unsafe_recipe)
                                call("env", "up", "--service", "stack", project=dest, ok=False,
                                     error_code="INVALID_PARAMS")
                                assert not containers(two_compose) and not volumes(two_compose), label
                                assert volumes(one_compose) == first_volume, label
                                ready(addresses[0], b"Project one")
                        finally:
                            fixture_two.write_text(normal)
                        print("PASS Docker rejects shared and external volumes, a shared network, host networking, and peer bind mounts", flush=True)
                    data = call("env", "up", "--service", "stack", project=dest)
                    container = containers(one_compose if dest == dests[0] else two_compose)
                    effective = docker("container", "inspect", "--format",
                                       "{{.HostConfig.Memory}} {{.HostConfig.MemoryReservation}} {{.HostConfig.NanoCpus}}",
                                       container)
                    assert tuple(map(int, effective.split())) == (64 * 1024**2, 32 * 1024**2, 250000000), effective
                    preview_env = docker("container", "inspect", "--format",
                                         '{{range .Config.Env}}{{if eq (index (split . "=") 0) "PUBLIC_URL"}}{{.}}{{end}}{{end}}',
                                         container)
                    assert preview_env == f"PUBLIC_URL=http://127.0.0.1:{data['port']}", preview_env
                    if dest == dests[1]:
                        published = docker("port", containers(two_compose), "80/tcp")
                        assert published.startswith("127.0.0.1:") and urlsplit(f"//{published}").port != data["port"]
                    else:
                        published = f"127.0.0.1:{data['port']}"
                    address = f"http://{published}/"
                    file = dest / "apps/web/site/index.html"
                    file.write_text(f"Project {dest.name}\n")
                    try:
                        ready(address, file.read_bytes())
                    except AssertionError as error:
                        raise AssertionError((str(error), data, call("env", "status", project=dest))) from error
                    addresses.append(address)
                assert addresses[0] != addresses[1]
                ready(addresses[0], b"Project one")
                ready(addresses[1], b"Project two")
                running = call("env", "running")["services"]
                assert {item["port"] for item in running} == {
                    urlsplit(address).port for address in addresses
                }, running
                assert all(item["compose"]["engine"] == "docker" and
                           {"host": "127.0.0.1", "host_port": item["port"], "container_port": 80,
                            "protocol": "tcp"} in item["compose"]["published_ports"] for item in running)
                assert next(item for item in running if item["project_id"] == one)["compose"]["state"] == "running"
                deadline = time.monotonic() + 10
                while time.monotonic() < deadline:
                    running = call("env", "running")["services"]
                    state = next(item for item in running if item["project_id"] == two)["compose"]["state"]
                    if state == "unhealthy":
                        break
                    time.sleep(0.15)
                assert state == "unhealthy", running
                print("PASS Docker inventory shows actual published bindings, unverified and unhealthy states", flush=True)
                print("PASS Compose receives the required PUBLIC_URL from each project's leased port", flush=True)
                print("PASS Docker applies a 64 MiB memory limit, 32 MiB soft reservation, and 0.25 CPU per fixture container", flush=True)

                if desktop:
                    # Keep all UI actions in the same throwaway profile as the CLI and Owner.
                    os.environ["DOCKER_HOST"] = host
                    os.environ.pop("DOCKER_CONTEXT", None)
                    bridge_class = runpy.run_path(str(ROOT / "scripts/verify-beginner-workflow-e2e.py"))["DesktopUiBridge"]
                    bridge = bridge_class(desktop, home, profile)
                    bridge.start()

                    created = bridge.dispatch(dests[0], {"command": "worktree_create",
                        "params": {"card_id": "e2e-delete", "branch_name": None}})
                    assert created["ok"], created.get("error")
                    worktree = Path(created["data"]["path"])
                    # Imported governance is untracked; use the same generated identities in the worktree.
                    for name in ("wpmmcc.json", "workspace.toml"):
                        shutil.copy2(dests[0] / name, worktree / name)
                    (worktree / "apps/web/site/index.html").write_text("Worktree one\n")
                    active_projects.append(worktree)
                    child = call("env", "up", "--service", "stack", project=worktree)
                    child_address = f"http://127.0.0.1:{child['port']}/"
                    ready(child_address, b"Worktree one")
                    running = call("env", "running")["services"]
                    assert any(item["project_id"] == one and item["worktree_id"] == "e2e-delete" and
                               item["port"] == child["port"] for item in running), running
                    child_compose = call("env", "status", project=worktree)["compose_project_name"]
                    compose_names.add(child_compose)
                    assert len({one_compose, two_compose, child_compose}) == 3
                    docker("exec", containers(one_compose), "sh", "-c", "echo retained > /e2e-data/sentinel")
                    delete = {"command": "project_delete", "params": {"project_id": one,
                              "purge_files": False, "delete_volumes": False}}
                    # An unreadable PID record is a real preflight failure and must not
                    # become a successful unindex or erase the target's leases.
                    corrupt = worktree / ".wpmmcc-dev/pids/unverified.json"
                    corrupt.parent.mkdir(parents=True, exist_ok=True)
                    corrupt.write_text("{")
                    def target_runtime_state():
                        with sqlite3.connect(f"{(data_dir / 'control.sqlite').as_uri()}?mode=ro", uri=True) as db:
                            leases = db.execute("SELECT project_id, service_id, port FROM port_leases "
                                                "WHERE project_id IN (?, ?) ORDER BY project_id, service_id",
                                                (one, f"{one}::wt::e2e-delete")).fetchall()
                            bindings = db.execute("SELECT env_project_id FROM environment_instances "
                                                  "WHERE project_id = ? ORDER BY env_project_id", (one,)).fetchall()
                            return leases, bindings
                    before = target_runtime_state()
                    denied = bridge.dispatch(None, delete)
                    assert not denied["ok"] and before[0] and len(before[1]) == 2, denied
                    assert before == target_runtime_state(), target_runtime_state()
                    assert any(p["project_id"] == one for p in call("projects", "list")["projects"])
                    assert (dests[0] / "wpmmcc.json").is_file() and volumes(one_compose)
                    ready(addresses[0], b"Project one")
                    ready(child_address, b"Worktree one")
                    corrupt.unlink()
                    print("PASS unconfirmed PID state rejects deletion without losing index, source, leases, volumes, or live services", flush=True)

                    if browser:
                        verify_browser_delete(bridge, addresses, dests[0].name)
                    else:
                        response = bridge.dispatch(None, delete)
                        assert response["ok"], response.get("error")
                    active_projects.remove(dests[0])
                    active_projects.remove(worktree)
                    assert not containers(one_compose) and not containers(child_compose)
                    assert volumes(one_compose) and volumes(child_compose) and volumes(two_compose)
                    assert (dests[0] / "wpmmcc.json").is_file() and worktree.is_dir()
                    assert not any(p["project_id"] == one for p in call("projects", "list")["projects"])
                    after_delete = target_runtime_state()
                    assert after_delete == ([], []), after_delete
                    for retained in (dests[0], worktree):
                        status = call("env", "status", project=retained)
                        assert not status["allocated_ports"], status["allocated_ports"]
                        assert call("env", "logs", "--service", "stack", project=retained)["service_id"] == "stack"
                    after_reads = target_runtime_state()
                    assert after_reads == ([], []), after_reads
                    assert not any(p["project_id"] == one for p in call("projects", "list")["projects"])
                    print("PASS late status/logs on retained main and worktree do not recreate leases, bindings, or index", flush=True)
                    ready(addresses[1], b"Project two")

                    call("projects", "reindex", project=dests[0])
                    active_projects.append(dests[0])
                    call("env", "up", "--service", "stack", project=dests[0])
                    assert docker("exec", containers(one_compose), "cat", "/e2e-data/sentinel") == "retained"
                    # A later config edit must not hide the old stack from project deletion.
                    original_recipe = (dests[0] / "workspace.toml").read_text()
                    (dests[0] / "workspace.toml").write_text((pending / "workspace.toml").read_text())
                    delete["params"]["delete_volumes"] = True
                    response = bridge.dispatch(None, delete)
                    assert response["ok"], response.get("error")
                    active_projects.remove(dests[0])
                    (dests[0] / "workspace.toml").write_text(original_recipe)
                    assert not volumes(one_compose) and volumes(two_compose)
                    assert (dests[0] / "apps/web/site/index.html").read_text() == "Project one\n"
                    print("PASS real Desktop delete stops only target main/worktree; retains and remounts data by default; explicit scoped volume deletion", flush=True)
                else:
                    call("env", "down", "--service", "stack", project=dests[0])
                    active_projects.remove(dests[0])
                    ready(addresses[1], b"Project two")
                    print("PASS two real stacks; stopping one preserves the other and host code", flush=True)
    finally:
        try:
            for dest in active_projects:
                try:
                    call("env", "down", "--service", "stack", project=dest)
                except (AssertionError, subprocess.SubprocessError):
                    pass
            for name in compose_names:
                remaining = containers(name).splitlines()
                if remaining:
                    docker("container", "rm", "-f", *remaining)
                remaining_volumes = volumes(name).splitlines()
                if remaining_volumes:
                    docker("volume", "rm", *remaining_volumes)
        finally:
            if bridge:
                bridge.stop()
            owner.terminate()
            owner.wait(timeout=15)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cli", type=Path, default=ROOT / "target/debug/wpmmcc-dev")
    parser.add_argument("--with-containers", action="store_true")
    parser.add_argument("--mcp", type=Path, help="Also check trust using this real MCP binary (POSIX harness)")
    parser.add_argument("--desktop", type=Path, help="Also exercise project deletion via the real Desktop UI Bridge")
    parser.add_argument("--browser", action="store_true", help="Check the rendered Machine view with agent-browser")
    parser.add_argument("--cursor", type=Path, help="Discover the scoped tools using a real Cursor Agent CLI")
    options = parser.parse_args()
    if (options.desktop and not options.with_containers) or (options.browser and not options.desktop):
        parser.error("--desktop requires --with-containers; --browser requires --desktop")
    if options.cursor and not options.mcp:
        parser.error("--cursor requires --mcp")
    # Colima does not mount macOS's default system temporary directory.
    with tempfile.TemporaryDirectory(prefix=".wpmmcc-git-e2e-", dir=Path.home()) as directory:
        run(Path(directory), options.cli.resolve(strict=True), options.with_containers,
            options.mcp.resolve(strict=True) if options.mcp else None,
            options.desktop.resolve(strict=True) if options.desktop else None, options.browser,
            options.cursor.absolute() if options.cursor else None)
