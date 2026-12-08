#!/usr/bin/env python3
"""Exercise opt-in Docker residency with two real Owners on one local engine."""

import argparse
import json
import os
import shutil
import subprocess
import tempfile
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
IMAGE = "redis:7-alpine"


def run(cli, docker, endpoint, scratch):
    home = scratch / "home"
    policy = home / ".wpmmcc-host/docker-residency.json"
    policy.parent.mkdir(parents=True, mode=0o700)
    settings = {"schema_version": "1.0", "memory_mib": 64, "cpu_millis": 250}
    policy.write_text(json.dumps(settings))
    env = {"HOME": str(home), "USERPROFILE": str(home),
           "PATH": os.pathsep.join([str(docker.parent), os.defpath]),
           "DOCKER_HOST": f"unix://{endpoint}", "WPMMCC_SECRET_BACKEND": "file"}
    profiles = ("budget-a", "budget-b")
    paths = {name: scratch / name for name in profiles}
    owners, projects = {}, {}

    def command(*args, check=True, timeout=40):
        return subprocess.run(args, env=env, cwd=scratch, check=check,
                              capture_output=True, text=True, timeout=timeout)

    def docker_cmd(*args):
        return command(str(docker), *args).stdout.strip()

    def invoke(name, *args, scoped=True, error=None):
        scope = ["--project-dir", str(paths[name])] if scoped else []
        result = command(str(cli), "--json", "--profile", name, *scope, *args, check=False)
        reply = json.loads(result.stdout)
        if error:
            assert result.returncode != 0 and not reply["ok"], reply
            assert reply["error"]["code"] == error, reply["error"]
            return reply["error"]
        if result.returncode != 0 or not reply["ok"]:
            raise RuntimeError(reply.get("error"))
        return reply["data"]

    def resources(name, kind):
        flags = ["--all", "--no-trunc"] if kind == "container" else []
        return docker_cmd(kind, "ls", *flags, "--quiet",
                          "--filter", f"label=com.docker.compose.project={projects[name]}").splitlines()

    def up(name, error=None):
        return invoke(name, "env", "up", "--service", "cache", error=error)

    def down(name):
        invoke(name, "env", "down", "--service", "cache")
        assert not resources(name, "container")

    def one(name):
        only, = resources(name, "container")
        return only

    def redis(name, *args):
        return docker_cmd("exec", one(name), "redis-cli", *args)

    # Clean runners may not have the fixture image cached; pull once then assert.
    if command(str(docker), "image", "inspect", "--format", "{{.Id}}", IMAGE, check=False).returncode != 0:
        command(str(docker), "pull", IMAGE, timeout=300)
    docker_cmd("image", "inspect", "--format", "{{.Id}}", IMAGE)
    other_running = set(docker_cmd("container", "ls", "--no-trunc", "-q").splitlines())
    try:
        for name in profiles:
            owners[name] = subprocess.Popen(
                [str(cli), "--profile", name, "__owner"], env=env, cwd=scratch,
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            )
            deadline = time.monotonic() + 12
            while not (home / f".wpmmcc-dev-{name}/daemon.json").is_file():
                assert owners[name].poll() is None and time.monotonic() < deadline
                time.sleep(0.05)
            path = paths[name]
            invoke(name, "init", "--dir", str(path), "--name", name, "--project-type", "web", scoped=False)
            projects[name] = f"wpmmcc-{invoke(name, 'brief')['project']['project_id']}"
            (path / "workspace.toml").write_text(
                'schema_version = "1.0"\nprofile = "web"\n[[services]]\n'
                'id = "cache"\nlabel = "Fixture cache"\nprovider = "docker-compose"\n'
                'compose_file = "compose.yaml"\n',
            )
            (path / "fixture.env").write_text("FIXTURE_MARK='actual$fixture'\n")
            (path / "compose.yaml").write_text(
                'services:\n  redis:\n'
                f'    image: {IMAGE}\n'
                '    pull_policy: never\n    cpus: 0.25\n    mem_limit: 64m\n'
                '    memswap_limit: 64m\n    env_file: fixture.env\n'
                '    volumes: ["data:/data"]\nvolumes:\n  data: {}\n',
            )

        # Both Owners reach admission together. A blocked start must not create any resources.
        gate = threading.Barrier(2)

        def contender(name):
            gate.wait(timeout=5)
            return command(
                str(cli), "--json", "--profile", name, "--project-dir", str(paths[name]),
                "env", "up", "--service", "cache", check=False,
            )

        with ThreadPoolExecutor(2) as pool:
            results = list(pool.map(contender, profiles))
        winners = [name for name, result in zip(profiles, results) if result.returncode == 0]
        assert len(winners) == 1, [json.loads(r.stdout).get("error") for r in results]
        first, = winners
        second, = set(profiles) - {first}
        for name, result in zip(profiles, results):
            if name == second:
                assert json.loads(result.stdout)["error"]["code"] == "RESOURCE_BUSY"
        initial = one(first)
        assert docker_cmd("inspect", "--format", "{{.HostConfig.Memory}} {{.HostConfig.NanoCpus}}",
                          initial) == "67108864 250000000"
        assert docker_cmd("exec", initial, "printenv", "FIXTURE_MARK") == "actual$fixture"
        assert redis(first, "PING") == "PONG"
        assert redis(first, "SET", "fixture", "kept") == "OK"
        assert redis(first, "SAVE") == "OK"
        assert up(second, "RESOURCE_BUSY")["retryable"]
        for kind in ("container", "volume", "network"):
            assert not resources(second, kind)
        up(first)
        assert one(first) == initial and redis(first, "GET", "fixture") == "kept"
        print("PASS competing Owners admit exactly one; retry refuses new work without touching the running project",
              flush=True)

        # Invalid policy must fail closed on up but still permit down.
        policy.write_text('{"schema_version":"9.0"}')
        up(second, "INVALID_PARAMS")
        down(first)
        assert len(resources(first, "volume")) == 1
        policy.write_text(json.dumps(settings))
        up(second)
        assert redis(second, "PING") == "PONG" and redis(second, "GET", "fixture") == ""
        down(second)
        up(first)
        assert redis(first, "GET", "fixture") == "kept"
        print("PASS stopping the first project frees budget and preserves its independent named volume", flush=True)

        # A replica increase cannot exceed the cap or replace the existing container.
        path = paths[first] / "compose.yaml"
        original = path.read_text()
        before = one(first)
        path.write_text(original.replace("cpus: 0.25", "scale: 2\n    cpus: 0.25"))
        try:
            up(first, "RESOURCE_BUSY")
            assert one(first) == before and redis(first, "GET", "fixture") == "kept"
        finally:
            path.write_text(original)
        pending, = [p.with_suffix(".pending") for p in policy.parent.glob("docker-residency-*.lock")]
        pending.touch(exist_ok=False)
        try:
            assert "未能确认结束" in up(second, "RESOURCE_BUSY")["message"]
            down(first)
        finally:
            pending.unlink()
        up(second)
        down(second)
        assert other_running <= set(docker_cmd("container", "ls", "--no-trunc", "-q").splitlines())
        print("PASS over-budget scaling and uncertain prior starts refuse new work; stop still works", flush=True)
    finally:
        try:
            for name, project in reversed(list(projects.items())):
                if (file := paths[name] / "compose.yaml").is_file():
                    docker_cmd("compose", "-f", str(file), "-p", project, "down", "-v", "--remove-orphans")
                assert all(not resources(name, kind) for kind in ("container", "volume", "network"))
        finally:
            for process in owners.values():
                if process.poll() is None:
                    process.terminate()
                process.wait(timeout=10)
    print("PASS fixture Docker resources removed; unrelated running containers retained", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cli", type=Path, default=ROOT / "target/debug/wpmmcc-dev")
    parser.add_argument("--docker-socket", type=Path, required=True)
    args = parser.parse_args()
    docker = shutil.which("docker")
    if not __debug__ or not docker or not args.cli.is_file():
        parser.error("requires Python assertions, Docker and a built wpmmcc-dev CLI")
    if not args.docker_socket.is_absolute() or not args.docker_socket.is_socket():
        parser.error("--docker-socket must name a local Unix socket")
    with tempfile.TemporaryDirectory(prefix="wpmmcc-budget-e2e-") as temp:
        run(args.cli.resolve(), Path(docker).absolute(), args.docker_socket, Path(temp).resolve())


if __name__ == "__main__":
    main()
