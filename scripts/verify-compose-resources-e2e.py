#!/usr/bin/env python3
"""Measure cgroup v2 limits, explicit replica changes, or local project density."""

import argparse
import json
import os
import shutil
import subprocess
import tempfile
import time
from pathlib import Path
from urllib.request import ProxyHandler, build_opener

ROOT = Path(__file__).resolve().parents[1]
MIB = 1024**2
PROFILE = "compose-resource-e2e"
HTTP = build_opener(ProxyHandler({}))


def compose(replicas):
    return f"""services:
  web:
    image: nginx:1.27-alpine
    pull_policy: never
    scale: {replicas}
    ports: ["127.0.0.1::80"]
    cpus: 0.25
    mem_limit: 64m
    mem_reservation: 32m
    memswap_limit: 64m
    stop_grace_period: 2s
"""


REDIS = """services:
  redis:
    image: redis:7-alpine
    pull_policy: never
    cpus: 0.25
    mem_limit: 64m
    mem_reservation: 32m
    memswap_limit: 64m
    stop_grace_period: 2s
"""

DENSITY_REDIS = REDIS + """\
    volumes:
      - data:/data
volumes:
  data: {}
"""


def measure_density(scratch, projects, add_project, call, dock, containers, cgroup, assert_limits):
    """Exercise a bounded cohort, not a production scheduler or saturation benchmark."""
    max_mib, max_cpus = 512, 2
    instances = {}
    ports = {}
    up_latencies = []

    def ensure_budget(count):
        if 64 * count > max_mib or count * 0.25 > max_cpus:
            raise ValueError("fixture residency budget exceeded")

    def check_site(container):
        binding = dock("port", container, "80/tcp")
        assert binding.startswith("127.0.0.1:"), binding
        with HTTP.open(f"http://{binding}/", timeout=2) as response:
            assert response.status == 200 and b"Welcome to nginx" in response.read(8192)
        return binding

    def check_db(container, value):
        assert dock("exec", container, "redis-cli", "GET", "density") == value

    def start(index):
        ensure_budget(len(instances) + 1)
        is_web = index % 4 < 2
        name = f"{'web' if is_web else 'db'}-{index + 1}"
        path = scratch / name
        add_project(path, compose(1) if is_web else DENSITY_REDIS)
        start_time = time.monotonic()
        call("env", "up", "--service", "stack", project=path)
        deadline = start_time + 100
        while True:
            ids = containers(projects[path])
            if len(ids) == 1:
                container = ids[0]
                try:
                    if is_web:
                        binding = check_site(container)
                        assert binding not in ports.values(), binding
                        ports[path] = binding
                    elif dock("exec", container, "redis-cli", "PING") != "PONG":
                        raise RuntimeError("Redis has not reached readiness")
                    break
                except (OSError, RuntimeError):
                    if time.monotonic() >= deadline:
                        raise
            if time.monotonic() >= deadline:
                raise RuntimeError(f"{name} did not become ready")
            time.sleep(0.15)
        up_latencies.append(time.monotonic() - start_time)
        if not is_web:
            assert dock("exec", container, "redis-cli", "SET", "density", name) == "OK"
            assert dock("exec", container, "redis-cli", "SAVE") == "OK"
        instances[path] = container

    def inspect_cohort():
        for path, container in instances.items():
            assert containers(projects[path]) == [container], path.name
            if path in ports:
                assert check_site(container) == ports[path]
            else:
                check_db(container, path.name)

    def usage_sample():
        return (
            sum(int(cgroup(c, "memory.current")) for c in instances.values()),
            sum(int(dict(row.split() for row in cgroup(c, "cpu.stat").splitlines())["usage_usec"])
                for c in instances.values()),
        )

    other_running = len(dock("container", "ls", "-q").splitlines())
    print(f"Measured fixture budget: {max_mib} MiB hard caps / {max_cpus} CPU quotas; "
          f"other Docker containers running at baseline: {other_running}", flush=True)
    for count in (1, 2, 4, 8):
        stage_start = time.monotonic()
        for index in range(len(instances), count):
            start(index)
        inspect_cohort()
        elapsed = time.monotonic() - stage_start
        sample_start = time.monotonic()
        samples = [usage_sample()]
        for _ in range(4):
            time.sleep(1)
            samples.append(usage_sample())
        sample_window = time.monotonic() - sample_start
        inspect_cohort()
        assert_limits(list(instances.values()))
        cpu = (samples[-1][1] - samples[0][1]) / (1_000_000 * sample_window)
        writable = [dock("inspect", "--size", "--format", "{{.SizeRw}}", c) for c in instances.values()]
        db_sizes = [int(dock("exec", c, "du", "-sk", "/data").split()[0])
                    for p, c in instances.items() if p not in ports]
        meminfo = dock("exec", instances[next(iter(ports))], "cat", "/proc/meminfo")
        available_kib = next(int(line.split()[1]) for line in meminfo.splitlines()
                             if line.startswith("MemAvailable:"))
        print(f"PASS cohort={count} ready in {elapsed:.2f}s; idle samples={len(samples)} over "
              f"{sample_window:.2f}s, sampled max={max(m for m, _ in samples) / MIB:.1f} MiB, "
              f"avg={cpu:.4f} CPU, writable layers={sum(map(int, writable))} B, "
              f"Redis volume data={sum(db_sizes)} KiB, "
              f"Linux engine MemAvailable={available_kib // 1024} MiB", flush=True)

    try:
        start(8)
    except ValueError as exc:
        assert str(exc) == "fixture residency budget exceeded"
    else:
        raise AssertionError("the harness did not enforce its cohort limit")
    assert len(projects) == len(instances) == 8 and not (scratch / "web-9").exists()
    inspect_cohort()
    print("PASS the harness held at eight running projects before attempting a ninth", flush=True)

    db = next(p for p in instances if p not in ports)
    original = instances.pop(db)
    call("env", "down", "--service", "stack", project=db)
    assert not containers(projects[db]), db.name
    inspect_cohort()
    call("env", "up", "--service", "stack", project=db)
    (replacement,) = containers(projects[db])
    assert replacement != original
    instances[db] = replacement
    inspect_cohort()
    print(f"PASS one Redis stop/restart retained its own data; seven neighbors stayed ready; "
          f"slowest cached project up-to-ready={max(up_latencies):.2f}s", flush=True)

    down_latencies = []
    for path in reversed(instances):
        started = time.monotonic()
        call("env", "down", "--service", "stack", project=path)
        assert not containers(projects[path]), path.name
        down_latencies.append(time.monotonic() - started)
    print(f"PASS all eight stopped through Owner; slowest stop={max(down_latencies):.2f}s", flush=True)


def run(cli, docker, socket, scratch, project_scale=False):
    home = scratch / "home"
    home.mkdir(mode=0o700)
    env = {
        "PATH": os.pathsep.join([str(docker.parent), os.defpath]),
        "HOME": str(home), "USERPROFILE": str(home),
        "XDG_CONFIG_HOME": str(home / ".config"),
        "XDG_DATA_HOME": str(home / ".local/share"),
        "WPMMCC_SECRET_BACKEND": "file", "DOCKER_HOST": f"unix://{socket}",
    }
    base = [str(cli), "--json", "--profile", PROFILE]

    def cmd(*args, check=True, timeout=25):
        # The only recipes and process arguments used here are test-owned.
        result = subprocess.run(args, env=env, capture_output=True, text=True, timeout=timeout)
        if check and result.returncode != 0:
            raise RuntimeError(f"{args[0]} {args[1]} failed: {result.stderr.strip()}")
        return result

    def call(*args, project=None):
        scoped = ("--project-dir", str(project)) if project else ()
        result = cmd(*base, *scoped, *map(str, args), check=False, timeout=95)
        response = json.loads(result.stdout)
        assert result.returncode == 0 and response["ok"], (args[:2], response.get("error"))
        return response["data"]

    def dock(*args):
        return cmd(str(docker), *args).stdout.strip()

    def resources(project, command):
        return dock(*command, "--filter", f"label=com.docker.compose.project={project}").splitlines()

    def containers(project):
        return resources(project, ("container", "ls", "-aq"))

    def cgroup(container, name):
        return dock("exec", container, "cat", f"/sys/fs/cgroup/{name}")

    def counter(container, file, field):
        return int(dict(row.split() for row in cgroup(container, file).splitlines())[field])

    def assert_limits(ids):
        usage = 0
        for container in ids:
            quota, period = map(int, cgroup(container, "cpu.max").split())
            assert quota * 4 == period, (quota, period)
            for name, size in (("memory.max", 64), ("memory.low", 32), ("memory.swap.max", 0)):
                actual = int(cgroup(container, name))
                assert actual == size * MIB, (name, actual)
            usage += int(cgroup(container, "memory.current"))
        total_mib = len(ids) * 64
        assert 0 < usage <= total_mib * MIB <= available_mib * MIB
        assert len(ids) * 0.25 <= info["NCPU"]
        print(f"PASS {len(ids)} running cgroups: {usage / MIB:.1f} MiB sampled, "
              f"{total_mib} MiB hard caps, {len(ids) * 0.25:.2f} CPU quotas", flush=True)

    info = json.loads(dock("info", "--format", "{{json .}}"))
    available_mib = info["MemTotal"] // MIB
    assert info["CgroupVersion"] == "2", "requires a local cgroup v2 Docker engine"
    assert available_mib >= 2048 and info["NCPU"] >= 2, "fixture requires >=2 GiB and >=2 Docker CPUs"
    if project_scale:
        assert available_mib >= 4096 and info["NCPU"] >= 4, "density fixture requires >=4 GiB and >=4 Docker CPUs"
    for image in ("nginx:1.27-alpine", "redis:7-alpine"):
        if cmd(str(docker), "image", "inspect", "--format", "{{.Id}}", image, check=False).returncode != 0:
            cmd(str(docker), "pull", image, timeout=300)
        dock("image", "inspect", "--format", "{{.Id}}", image)
    print(f"Docker {info['ServerVersion']}: {available_mib} MiB, {info['NCPU']} CPUs, cgroup v2", flush=True)
    owner = subprocess.Popen([*base, "__owner"], env=env, stdout=subprocess.DEVNULL)
    projects = {}

    def add_project(path, contents):
        call("init", "--dir", path, "--name", path.name, "--project-type", "web")
        project_id = call("brief", project=path)["project"]["project_id"]
        (path / "workspace.toml").write_text(
            'schema_version = "1.0"\nprofile = "web"\n[[services]]\n'
            'id = "stack"\nlabel = "Resource fixture"\nprovider = "docker-compose"\n'
            'compose_file = "compose.yaml"\n', encoding="utf-8",
        )
        (path / "compose.yaml").write_text(contents, encoding="utf-8")
        projects[path] = f"wpmmcc-{project_id}"

    try:
        deadline = time.monotonic() + 12
        daemon = home / f".wpmmcc-dev-{PROFILE}" / "daemon.json"
        while not daemon.is_file():
            assert owner.poll() is None and time.monotonic() < deadline, "Isolated Owner did not start"
            time.sleep(0.05)

        if project_scale:
            measure_density(scratch, projects, add_project, call, dock, containers, cgroup, assert_limits)
        else:
            verify_limits_and_replicas(scratch, projects, add_project, call, dock, containers,
                                       counter, assert_limits, cmd, docker)
    finally:
        try:
            failures = []
            for path, project in reversed(list(projects.items())):
                try:
                    dock("compose", "-f", str(path / "compose.yaml"), "-p", project,
                         "down", "-v", "--remove-orphans")
                    assert not containers(project), project
                    for resource in ("network", "volume"):
                        assert not resources(project, (resource, "ls", "-q")), (project, resource)
                except (AssertionError, RuntimeError, subprocess.TimeoutExpired) as exc:
                    failures.append(str(exc))
            if failures:
                raise RuntimeError(f"Fixture cleanup failed: {failures}")
        finally:
            owner.terminate()
            try:
                owner.wait(timeout=10)
            except subprocess.TimeoutExpired:
                owner.kill()
                owner.wait(timeout=5)
    print("PASS only the temporary Compose projects were removed", flush=True)


def verify_limits_and_replicas(scratch, projects, add_project, call, dock, containers,
                               counter, assert_limits, cmd, docker):
    web, redis = scratch / "web", scratch / "redis"
    for path, contents in ((web, compose(1)), (redis, REDIS)):
        add_project(path, contents)
        call("env", "up", "--service", "stack", project=path)

    (db,) = containers(projects[redis])
    assert dock("exec", db, "redis-cli", "SET", "resource-e2e", "still-alive") == "OK"
    for count in (1, 3, 1):
        (web / "compose.yaml").write_text(compose(count), encoding="utf-8")
        call("env", "up", "--service", "stack", project=web)
        ids = containers(projects[web])
        assert len(ids) == count, ids
        assert containers(projects[redis]) == [db]
        assert dock("exec", db, "redis-cli", "GET", "resource-e2e") == "still-alive"
        ports = set()
        for container in ids:
            binding = dock("port", container, "80/tcp")
            assert binding.startswith("127.0.0.1:"), binding
            ports.add(binding)
            with HTTP.open(f"http://{binding}/", timeout=4) as response:
                assert response.status == 200 and b"Welcome to nginx" in response.read(8192)
        assert len(ports) == count
        assert_limits([*ids, db])

    (worker,) = containers(projects[web])
    before = counter(worker, "cpu.stat", "nr_throttled")
    burn = cmd(str(docker), "exec", worker, "timeout", "3s", "sh", "-c", "while :; do :; done",
               check=False, timeout=8)
    assert burn.returncode in (124, 143), burn.stderr
    after = counter(worker, "cpu.stat", "nr_throttled")
    assert after > before, (before, after)
    print(f"PASS CPU quota actually throttled the worker ({after - before} periods)", flush=True)

    before = counter(worker, "memory.events", "oom_kill")
    allocation = cmd(str(docker), "exec", worker, "awk",
                     'BEGIN { s=sprintf("%1048576s", "x"); for (i=0;i<96;i++) a[i]=s i }',
                     check=False, timeout=10)
    after = counter(worker, "memory.events", "oom_kill")
    assert allocation.returncode == 137 and after > before, (allocation.returncode, before, after)
    assert dock("exec", db, "redis-cli", "GET", "resource-e2e") == "still-alive"
    print("PASS 96 MiB allocation hit the 64 MiB hard cap; Redis project retained its data", flush=True)
    print("PASS explicit Owner-driven scale 1 → 3 → 1 with separate loopback endpoints", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--docker-socket", type=Path, required=True)
    parser.add_argument("--cli", type=Path, default=ROOT / "target/debug/wpmmcc-dev")
    parser.add_argument("--project-scale", action="store_true", help="Measure 1, 2, 4 and 8 resident projects")
    args = parser.parse_args()
    docker = shutil.which("docker")
    if (not docker or not args.docker_socket.is_absolute() or not args.docker_socket.is_socket()
            or not args.cli.is_file() or not os.access(args.cli, os.X_OK)):
        parser.error("requires an absolute, local Docker socket and executable Docker and wpmmcc-dev CLIs")
    with tempfile.TemporaryDirectory(prefix="wpmmcc-compose-resources-") as tmp:
        run(args.cli.resolve(), Path(docker), args.docker_socket, Path(tmp), args.project_scale)


if __name__ == "__main__":
    main()
