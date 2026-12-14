#!/usr/bin/env python3
"""Live Owner regression: two project-scoped PostgreSQL instances and stop-all."""

import argparse
import json
import os
from pathlib import Path
import shlex
import socket
import subprocess
import tempfile
import time


PROFILE = "compose-inventory-e2e"
COMPOSE = """\
services:
  postgres:
    image: postgres:16
    environment:
      POSTGRES_DB: acceptance
      POSTGRES_USER: acceptance
      POSTGRES_PASSWORD: ${PG_PASS:?required for fixture}
    ports:
      - "127.0.0.1:${WPMMCC_PORT_DB:-19332}:5432"
    volumes:
      - data:/var/lib/postgresql/data
    healthcheck:
      test: ["CMD-SHELL", "test ! -e /tmp/qa-unhealthy && pg_isready -U acceptance"]
      interval: 1s
      timeout: 2s
      retries: 2
volumes:
  data:
"""
RECIPE = """\
schema_version = "1.0"
profile = "monorepo"
[[services]]
id = "db"
label = "PostgreSQL"
provider = "docker-compose"
workdir = "."
compose_file = "compose.qa.yml"
compose_service = "postgres"
port = 19332
"""


def run(argv, env=None, timeout=150):
    return subprocess.run(argv, env=env, capture_output=True, text=True, timeout=timeout)


def wait_for(check, label, seconds=35):
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        if check():
            return
        time.sleep(0.25)
    raise AssertionError(f"Timed out: {label}")


def verify(cli, root, env):
    active = []

    def call(*args, directory=None):
        cmd = [str(cli), "--json", "--profile", PROFILE]
        if directory is not None:
            cmd.extend(["--project-dir", str(directory)])
        result = run([*cmd, *args], env)
        response = json.loads(result.stdout)
        assert result.returncode == 0 and response["ok"], (args[:2], response.get("error"))
        return response

    def docker(*args):
        result = run(["docker", *args], env)
        assert result.returncode == 0, f"docker {args[0]} failed: {result.stderr.strip()}"
        return result.stdout.strip()

    def status(path):
        return call("env", "status", directory=path)["data"]

    def healthy(path):
        return next(service["healthy"] for service in status(path)["services"] if service["service_id"] == "db")

    def containers(name, all_states=False):
        return docker(
            "ps", *(["-a"] if all_states else []), "--format", "{{.ID}}",
            "--filter", f"label=com.docker.compose.project={name}",
        ).splitlines()

    def sql(path, statement, attempts=8):
        cmd = "psql -X -v ON_ERROR_STOP=1 -U acceptance -d acceptance -qAt -c " + shlex.quote(statement)
        last = None
        for attempt in range(attempts):
            data = call("env", "exec", "--service", "db", "--cmd", cmd, directory=path)["data"]
            last = data
            if data.get("exit_code") == 0:
                return data["stdout"]["excerpt"].strip()
            # pg_isready can race ahead of accepting SQL; brief backoff then retry.
            time.sleep(0.35 * (attempt + 1))
        raise AssertionError(
            f"project-scoped SELECT/write failed after {attempts} attempts: {last}"
        )

    def running():
        data = call("env", "running")["data"]
        return {(row["project_id"], row["service_id"]): row for row in data["services"]}

    try:
        projects = []
        for marker in ("alpha", "beta"):
            path = root / marker
            call("init", "--dir", str(path), "--name", f"QA {marker}", "--project-type", "monorepo")
            (path / "workspace.toml").write_text(RECIPE, encoding="utf-8")
            (path / "compose.qa.yml").write_text(COMPOSE, encoding="utf-8")
            (path / "source.txt").write_text(marker, encoding="utf-8")
            state = status(path)
            name = state["compose_project_name"]
            assert name == "wpmmcc-" + state["project_id"]
            active.append((path, name))
            up = call("env", "up", "--service", "db", directory=path)
            assert any("PG_PASS" in w["message"] for w in up["advisory_warnings"])
            wait_for(lambda: healthy(path), f"{marker} healthy")
            port = up["data"]["port"]
            (container,) = containers(name)
            assert docker("port", container, "5432/tcp") == f"127.0.0.1:{port}"
            assert call("env", "logs", "--service", "db", directory=path)["data"]["logs"]["excerpt"].strip()
            volume, network = docker(
                "inspect", "--format",
                "{{(index .Mounts 0).Name}} {{range $name, $_ := .NetworkSettings.Networks}}{{$name}}{{end}}",
                container,
            ).split()
            sql(path, "CREATE TABLE qa_marker (value text); " + f"INSERT INTO qa_marker VALUES ('{marker}');")
            projects.append((path, name, state["project_id"], port, volume, network))

        a, b = projects
        for index in (3, 4, 5):
            assert a[index] != b[index], "projects unexpectedly share a port, volume, or network"
        expected = {(id_, "db") for _, _, id_, *_ in projects}
        current = running()
        assert current.keys() == expected, f"expected two Compose services, got {len(current)}"
        for path, _, id_, port, *_ in projects:
            row = current[(id_, "db")]
            assert row["port"] == port and row["pid"] is None and row.get("worktree_id") is None
            with socket.create_connection(("127.0.0.1", port), timeout=5):
                pass
            assert sql(path, "SELECT value FROM qa_marker;") == path.name

        call("env", "down", "--service", "db", directory=a[0])
        assert not containers(a[1]) and healthy(b[0]) and sql(b[0], "SELECT value FROM qa_marker;") == "beta"
        assert set(running()) == {(b[2], "db")}
        call("env", "up", "--service", "db", directory=a[0])
        wait_for(lambda: healthy(a[0]), "alpha restarted")
        assert sql(a[0], "SELECT value FROM qa_marker;") == "alpha"

        (beta_container,) = containers(b[1])
        docker("exec", beta_container, "touch", "/tmp/qa-unhealthy")
        wait_for(lambda: not healthy(b[0]), "beta running but unhealthy")
        assert set(running()) == expected, "an unhealthy container still needs to be listed and stoppable"
        result = call("env", "stop-all")["data"]
        assert result["stopped_count"] == 2
        assert {(row["project_id"], row["service_id"]) for row in result["stopped_services"]} == expected
        assert not running()
        assert call("env", "stop-all")["data"]["stopped_count"] == 0
        for path, name, _, _, volume, _ in projects:
            assert not containers(name, all_states=True)
            assert docker("volume", "inspect", "--format", "{{.Name}}", volume) == volume
            assert (path / "source.txt").read_text(encoding="utf-8") == path.name
            assert (path / "workspace.toml").read_text(encoding="utf-8") == RECIPE
        print("PASS: two isolated PostgreSQL projects appear in the Owner inventory; stop-all verified both stopped, including the unhealthy service, and preserved source/config/volumes.")
    finally:
        for path, name in reversed(active):
            # Only remove resources belonging to the newly created fixture project IDs.
            result = run(
                ["docker", "compose", "-p", name, "-f", str(path / "compose.qa.yml"), "down", "--volumes"],
                {**env, "PG_PASS": "fixture-cleanup"},
            )
            if result.returncode:
                print(f"Cleanup failed for fixture {name}: {result.stderr.strip()}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cli", type=Path, required=True)
    cli = parser.parse_args().cli.resolve(strict=True)
    host = os.environ.get("DOCKER_HOST") or run(
        ["docker", "context", "inspect", "--format", "{{.Endpoints.docker.Host}}"]
    ).stdout.strip()
    assert host.startswith("unix://"), "a local Unix Docker socket is required"
    with tempfile.TemporaryDirectory(prefix="wpmmcc-compose-inventory-") as tmp:
        root = Path(tmp)
        home = root / "home"
        home.mkdir()
        env = {k: v for k, v in os.environ.items() if not k.startswith("WPMMCC_")}
        env.update(HOME=str(home), DOCKER_HOST=host, WPMMCC_SECRET_BACKEND="file")
        for name in ("PG_PASS", "DOCKER_CONTEXT", "COMPOSE_FILE", "COMPOSE_PROJECT_NAME"):
            env.pop(name, None)
        proc = subprocess.Popen(
            [str(cli), "__owner", "--profile", PROFILE], env=env, stdout=subprocess.DEVNULL,
        )
        try:
            daemon = home / f".wpmmcc-dev-{PROFILE}" / "daemon.json"
            wait_for(lambda: daemon.is_file(), "isolated Owner ready", seconds=10)
            verify(cli, root, env)
        finally:
            if proc.poll() is None:
                proc.terminate()
                proc.wait(timeout=15)


if __name__ == "__main__":
    main()
