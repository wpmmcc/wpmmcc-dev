#!/usr/bin/env python3
"""Measure a bounded mixed Docker and native CPU cohort through the real Owner."""

import argparse
import hashlib
import json
import os
import platform
import secrets
import shutil
import socket
import subprocess
import sys
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from urllib.request import HTTPRedirectHandler, ProxyHandler, Request, build_opener

ROOT = Path(__file__).resolve().parents[1]
MODEL = "wpmmcc-stories260k:latest"
# ggml-org/tiny-llamas at def3e2dd70df35ecbf6403ea347de4c5977220c1.
GGUF_SIZE = 1185376
GGUF_SHA256 = "047bf46455a544931cff6fef14d7910154c56afbc23ab1c5e56a72e69912c04b"
MIB = 1024**2
PROFILE = "mixed-resource-e2e"


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


HTTP = build_opener(ProxyHandler({}), NoRedirect())

# Image name, hard RAM MiB, CPU in hundredths of one core.
SERVICES = {
    "web": ("wordpress:php8.3-apache", 320, 50),
    "db": ("mariadb:11", 512, 75),
    "mqtt": ("eclipse-mosquitto:2", 48, 25),
    "redis": ("redis:7-alpine", 96, 25),
    "candidate": ("nginx:1.27-alpine", 64, 25),
}
BUDGET = (976, 175)


def service(name, config):
    image, mib, cpu = SERVICES[name]
    return (
        f"  {name}:\n    image: {image}\n    pull_policy: never\n"
        f"    cpus: {cpu / 100}\n    mem_limit: {mib}m\n    memswap_limit: {mib}m\n"
        f"    stop_grace_period: 8s\n{config}"
    )


def http(port, route, data=None):
    req = Request(f"http://127.0.0.1:{port}{route}",
                  data=None if data is None else json.dumps(data).encode(),
                  headers={"Content-Type": "application/json"})
    with HTTP.open(req, timeout=8) as response:
        assert response.status == 200
        return response.read(512 * 1024)


def tree_usage(owner_pid):
    """RSS and cumulative CPU for the native Ollama server and its descendants."""
    lines = subprocess.check_output(
        ["/bin/ps", "-axo", "pid=,ppid=,rss=,time=,comm="], text=True, timeout=4,
    )
    rows = {}
    for line in lines.splitlines():
        fields = line.split(maxsplit=4)
        if len(fields) == 5 and all(field.isdigit() for field in fields[:3]):
            pid, parent, rss = map(int, fields[:3])
            rows[pid] = (parent, rss, fields[3], fields[4])
    def descendants(roots):
        pids = roots.copy()
        while True:
            children = {pid for pid, (parent, *_) in rows.items() if parent in pids} - pids
            if not children:
                return pids
            pids.update(children)

    roots = {pid for pid in descendants({owner_pid}) - {owner_pid}
             if Path(rows[pid][3]).name == "ollama" and Path(rows[rows[pid][0]][3]).name != "ollama"}
    assert len(roots) <= 1, "Expected at most one fixture Ollama process"
    return {
        pid: (rows[pid][1] * 1024,
              sum(float(part) * 60**i for i, part in enumerate(reversed(rows[pid][2].split(":")))))
        for pid in descendants(roots)
    }


def run(cli, docker, docker_socket, ollama, gguf, scratch):
    with gguf.open("rb") as source:
        data = source.read(GGUF_SIZE + 1)
    if len(data) != GGUF_SIZE or hashlib.sha256(data).hexdigest() != GGUF_SHA256:
        raise ValueError("GGUF does not match the pinned stories260K fixture")
    (scratch / "fixture.gguf").write_bytes(data)
    (scratch / "Modelfile").write_text("FROM ./fixture.gguf\n", encoding="utf-8")
    home = scratch / "home"
    home.mkdir(mode=0o700)
    env = {
        "PATH": os.pathsep.join([str(ollama.parent), str(docker.parent), os.defpath]),
        "HOME": str(home), "USERPROFILE": str(home), "XDG_CONFIG_HOME": str(home / ".config"),
        "XDG_DATA_HOME": str(home / ".local/share"), "WPMMCC_SECRET_BACKEND": "file",
        "DOCKER_HOST": f"unix://{docker_socket}", "NO_PROXY": "127.0.0.1,localhost",
    }
    base = [str(cli), "--json", "--profile", PROFILE]

    def cmd(*args, extra_env=None, timeout=20):
        return subprocess.run(
            args, env={**env, **(extra_env or {})}, cwd=scratch,
            capture_output=True, text=True, timeout=timeout,
        )

    def call(*args, project=None, timeout=90):
        scope = ("--project-dir", str(project)) if project is not None else ()
        result = cmd(*base, *scope, *args, timeout=timeout)
        try:
            output = json.loads(result.stdout)
        except json.JSONDecodeError:
            raise RuntimeError(f"Owner {args[:2]} did not return JSON (exit {result.returncode})") from None
        if result.returncode or not output["ok"]:
            error = output.get("error") or {}
            raise RuntimeError(f"Owner {args[:2]} failed: {error.get('code')}")
        return output["data"]

    def dock(*args, timeout=20):
        result = cmd(str(docker), *args, timeout=timeout)
        if result.returncode:
            raise RuntimeError(f"Docker {args[0]} failed (exit {result.returncode})")
        return result.stdout.strip()

    info = json.loads(dock("info", "--format", "{{json .}}"))
    vm_mib = info["MemTotal"] // MIB
    if info["CgroupVersion"] != "2" or vm_mib < 4096 or info["NCPU"] < 4:
        raise RuntimeError("The fixture needs local Docker cgroup v2 with >=4 GiB and >=4 CPUs")
    images = {image: dock("image", "inspect", "--format", "{{.Id}}", image)
              for image, _, _ in SERVICES.values()}
    background = set(dock("container", "ls", "--no-trunc", "-q").splitlines())
    print(f"Docker {info['ServerVersion']}, VM {vm_mib} MiB / {info['NCPU']} CPUs; "
          f"{len(background)} non-fixture containers at baseline", flush=True)

    db_pass, root_pass = secrets.token_hex(16), secrets.token_hex(16)
    configs = {
        "web-db": service("web", f"""\
    depends_on: [db]
    ports: ["127.0.0.1::80"]
    environment:
      WORDPRESS_DB_HOST: db
      WORDPRESS_DB_USER: fixture
      WORDPRESS_DB_PASSWORD: {db_pass}
      WORDPRESS_DB_NAME: fixture
      WORDPRESS_CONFIG_EXTRA: "define('WP_HTTP_BLOCK_EXTERNAL', true); define('AUTOMATIC_UPDATER_DISABLED', true);"
    volumes: ["webdata:/var/www/html"]
""") + service("db", f"""\
    environment:
      MARIADB_USER: fixture
      MARIADB_PASSWORD: {db_pass}
      MARIADB_ROOT_PASSWORD: {root_pass}
      MARIADB_DATABASE: fixture
    volumes: ["dbdata:/var/lib/mysql"]
""") + "volumes:\n  webdata: {}\n  dbdata: {}\n",
        "mqtt": service("mqtt", """\
    ports: ["127.0.0.1::1883"]
    entrypoint:
      - /bin/sh
      - -ec
      - |
        printf '%s\\n' 'listener 1883' 'allow_anonymous true' > /tmp/fixture.conf
        exec mosquitto -c /tmp/fixture.conf
    volumes: ["brokerdata:/mosquitto/data", "brokerlog:/mosquitto/log"]
""") + "volumes:\n  brokerdata: {}\n  brokerlog: {}\n",
        "etl": service("redis", '    volumes: ["data:/data"]\nvolumes:\n  data: {}\n'),
        "next-web": service("candidate", '    ports: ["127.0.0.1::80"]\n'),
    }
    groups = {"web-db": ("web", "db"), "mqtt": ("mqtt",), "etl": ("redis",),
              "next-web": ("candidate",)}
    fixture_paths = {name: scratch / name for name in (*groups, "model")}
    labels, running, ports = {}, {}, {}
    model = fixture_paths["model"]
    model_store = model / ".wpmmcc-dev/artifacts/ollama/llm/models"
    model_attempt = False
    model_pids = set()
    owner = subprocess.Popen([*base, "__owner"], env=env, cwd=scratch, stdout=subprocess.DEVNULL)

    def resources(name, *command):
        return dock(*command, "--filter", f"label=com.docker.compose.project={labels[name]}").splitlines()

    def container_ids(name):
        return resources(name, "container", "ls", "-aq", "--no-trunc")

    def port(container, target):
        binding = dock("port", container, f"{target}/tcp")
        address, value = binding.rsplit(":", 1)
        assert address == "127.0.0.1", "Fixture must publish only to IPv4 loopback"
        value = int(value)
        assert 0 < value < 65536 and value not in ports.values()
        return value

    def wait_for(probe, timeout=60):
        deadline = time.monotonic() + timeout
        while True:
            try:
                return probe()
            except (AssertionError, OSError, RuntimeError):
                if time.monotonic() >= deadline:
                    raise
                time.sleep(0.3)

    def check_web():
        assert b"weblog_title" in http(ports["web"], "/wp-admin/install.php")

    def sql(statement):
        return dock(
            "exec", running["db"], "sh", "-ec",
            'MYSQL_PWD="$MARIADB_PASSWORD" mariadb -h 127.0.0.1 -u "$MARIADB_USER" '
            '"$MARIADB_DATABASE" -Nse "$1"', "fixture", statement,
        )

    def mqtt(message):
        cid = running["mqtt"]
        with socket.create_connection(("127.0.0.1", ports["mqtt"]), timeout=3):
            pass
        dock("exec", cid, "mosquitto_pub", "-h", "127.0.0.1", "-t", "wpmmcc/fixture",
             "-q", "1", "-r", "-m", message)
        assert dock("exec", cid, "mosquitto_sub", "-h", "127.0.0.1", "-t", "wpmmcc/fixture",
                    "-C", "1", "-W", "4") == message

    def redis(*args):
        return dock("exec", running["redis"], "redis-cli", *args)

    def etl(batch):
        rows = [(str(row), str((batch * 100 + row) * 9 // 5 + 32)) for row in range(100)]
        redis("HSET", "temperatures", *(value for row in rows for value in row))
        assert redis("HLEN", "temperatures") == "100"
        assert redis("HGET", "temperatures", rows[-1][0]) == rows[-1][1]

    def generate():
        result = json.loads(http(ports["model"], "/api/generate", {
            "model": MODEL, "prompt": "Once upon a time", "raw": True, "stream": False,
            "keep_alive": "5m", "options": {
                "num_predict": 24, "num_ctx": 512, "num_thread": 2, "num_gpu": 0,
                "seed": 42, "temperature": 0,
            },
        }))
        assert result["done"] and result["eval_count"] > 0 and result["response"].strip()
        return result["eval_count"]

    def limits():
        names = running.keys()
        return tuple(sum(SERVICES[name][i] for name in names) for i in (1, 2))

    def start(name, probe):
        demand = tuple(sum(SERVICES[s][i] for s in groups[name]) for i in (1, 2))
        if any(used + new > cap for used, new, cap in zip(limits(), demand, BUDGET)):
            return None
        begun = time.monotonic()
        call("env", "up", "--service", "stack", project=fixture_paths[name])
        owned_volumes = set(resources(name, "volume", "ls", "-q"))
        for cid in container_ids(name):
            label = dock("inspect", "--format", '{{index .Config.Labels "com.docker.compose.service"}}', cid)
            assert label in groups[name] and label not in running
            running[label] = cid
            mounts = json.loads(dock("inspect", "--format", "{{json .Mounts}}", cid))
            assert all(m["Name"] in owned_volumes for m in mounts or [] if m["Type"] == "volume")
            _, mib, cpu = SERVICES[label]
            memory, swap, quota_period = dock(
                "exec", cid, "cat", "/sys/fs/cgroup/memory.max",
                "/sys/fs/cgroup/memory.swap.max", "/sys/fs/cgroup/cpu.max",
            ).splitlines()
            quota, period = map(int, quota_period.split())
            assert int(memory) == mib * MIB and swap == "0" and quota * 100 == period * cpu
        assert all(label in running for label in groups[name])
        if name == "web-db":
            ports["web"] = port(running["web"], 80)
        elif name == "mqtt":
            ports["mqtt"] = port(running["mqtt"], 1883)
        elif name == "next-web":
            ports["candidate"] = port(running["candidate"], 80)
        wait_for(probe)
        return round(time.monotonic() - begun, 3)

    def stop(name):
        begun = time.monotonic()
        call("env", "down", "--service", "stack", project=fixture_paths[name])
        assert not container_ids(name)
        for label in groups[name]:
            running.pop(label)
            ports.pop(label, None)
        return round(time.monotonic() - begun, 3)

    def sample():
        groups_sample = {}
        for name, cid in running.items():
            started = time.monotonic()
            current, peak, *cpu_rows = dock(
                "exec", cid, "cat", "/sys/fs/cgroup/memory.current", "/sys/fs/cgroup/memory.peak",
                "/sys/fs/cgroup/cpu.stat",
            ).splitlines()
            counts = dict(row.split() for row in cpu_rows)
            groups_sample[name] = (
                (started + time.monotonic()) / 2, int(current), int(peak),
                int(counts["usage_usec"]), int(counts["nr_throttled"]), int(counts["nr_periods"]),
            )
        meminfo = dock("exec", running["db"], "cat", "/proc/meminfo")
        vm_avail = next(int(row.split()[1]) for row in meminfo.splitlines()
                        if row.startswith("MemAvailable:")) * 1024
        native = tree_usage(owner.pid)
        model_pids.update(native)
        return groups_sample, time.monotonic(), native, vm_avail

    def measure(seconds):
        samples = [sample()]
        begun = samples[0][1]
        while time.monotonic() - begun < seconds:
            time.sleep(0.5)
            samples.append(sample())
        first, last = samples[0], samples[-1]
        native_pids = first[2].keys()
        assert len(native_pids) >= 2 and all(row[2].keys() == native_pids for row in samples)

        def docker_cpu(start, end, name):
            a, b = start[0][name], end[0][name]
            return (b[3] - a[3]) / (1e6 * (b[0] - a[0]))

        def native_cpu(start, end):
            return sum(end[2][pid][1] - start[2][pid][1] for pid in native_pids) / (end[1] - start[1])

        windows = list(zip(samples, samples[1:]))
        return {
            "window_s": round(last[1] - first[1], 3), "samples": len(samples),
            "docker_cgroup_sampled_max_mib": round(max(
                sum(r[1] for r in row[0].values()) for row in samples) / MIB, 3),
            "docker_cpu_cores_avg": round(sum(docker_cpu(first, last, name) for name in running), 4),
            "docker_cpu_cores_interval_max": round(max(
                sum(docker_cpu(a, b, name) for name in running) for a, b in windows), 4),
            "docker_by_service": {name: {
                "cgroup_high_water_mib_since_start": round(last[0][name][2] / MIB, 3),
                "cpu_cores_avg": round(docker_cpu(first, last, name), 4),
                "cpu_throttled_periods": last[0][name][4] - first[0][name][4],
                "cpu_total_periods": last[0][name][5] - first[0][name][5],
            } for name in running},
            "native_sampled_max_ollama_rss_mib": round(max(
                sum(r[0] for r in row[2].values()) for row in samples) / MIB, 3),
            "native_cpu_cores_avg": round(native_cpu(first, last), 4),
            "native_cpu_cores_interval_max": round(max(native_cpu(a, b) for a, b in windows), 4),
            "vm_mem_available_min_mib": min(row[3] for row in samples) // MIB,
        }

    try:
        daemon = home / f".wpmmcc-dev-{PROFILE}" / "daemon.json"
        deadline = time.monotonic() + 12
        while not daemon.is_file():
            assert owner.poll() is None and time.monotonic() < deadline, "Isolated Owner did not start"
            time.sleep(0.05)

        for name, path in fixture_paths.items():
            project_type = "ai-llm" if path == model else "web"
            call("init", "--dir", str(path), "--name", name, "--project-type", project_type)
            if path == model:
                recipe = 'id = "llm"\nlabel = "CPU model"\nprovider = "ollama"\n'
            else:
                project_id = call("brief", project=path)["project"]["project_id"]
                labels[name] = f"wpmmcc-{project_id}"
                recipe = ('id = "stack"\nlabel = "Mixed resource fixture"\nprovider = "docker-compose"\n'
                          'compose_file = "compose.yaml"\n')
                (path / "compose.yaml").write_text("services:\n" + configs[name], encoding="utf-8")
            (path / "workspace.toml").write_text(
                f'schema_version = "1.0"\nprofile = "{project_type}"\n[[services]]\n' + recipe, encoding="utf-8",
            )

        def check_web_db():
            assert sql("SELECT 101") == "101"
            check_web()

        startup_s = {
            "web-db": start("web-db", check_web_db),
            "mqtt": start("mqtt", lambda: mqtt("initial")),
            "etl": start("etl", lambda: etl(0)),
        }
        assert None not in startup_s.values() and limits() == BUDGET
        sql("CREATE TABLE pressure (id INT PRIMARY KEY, v INT); INSERT INTO pressure VALUES (1,0)")
        started = time.monotonic()
        model_attempt = True
        ports["model"] = call("env", "up", "--service", "llm", project=model)["port"]
        assert ports["model"] not in {ports["web"], ports["mqtt"]}
        version = json.loads(http(ports["model"], "/api/version"))["version"]
        imported = cmd(str(ollama), "create", MODEL, "-f", str(scratch / "Modelfile"),
                       timeout=60, extra_env={"OLLAMA_HOST": f"http://127.0.0.1:{ports['model']}"})
        assert imported.returncode == 0, "Offline fixture import failed"
        warm_tokens = generate()
        startup_s["ollama_import_and_generate"] = round(time.monotonic() - started, 3)
        model_entry, = json.loads(http(ports["model"], "/api/ps"))["models"]
        assert model_entry["name"] == MODEL and model_entry["size_vram"] == 0
        print(f"PASS all four projects ready; native Ollama {version} generated {warm_tokens} CPU tokens",
              flush=True)

        idle = measure(5)

        def web_work(n):
            sql(f"UPDATE pressure SET v={n} WHERE id=1")
            assert sql("SELECT v FROM pressure WHERE id=1") == str(n)
            check_web()

        duration = 15
        load_start = time.monotonic()

        def load(probe):
            count = total = 0
            while time.monotonic() < load_start + duration:
                started = time.monotonic()
                count += 1
                total += probe(count) or 0
                time.sleep(max(0, min(1 - (time.monotonic() - started),
                                      load_start + duration - time.monotonic())))
            assert count >= 3, "Too few successful operations during mixed load"
            return count, total

        probes = {"web_db": web_work, "mqtt": lambda n: mqtt(f"sample-{n}"),
                  "etl": etl, "inference": lambda _: generate()}
        with ThreadPoolExecutor(max_workers=len(probes)) as pool:
            jobs = {name: pool.submit(load, probe) for name, probe in probes.items()}
            active = measure(duration)
            load_counts = {name: job.result() for name, job in jobs.items()}
        assert load_counts["inference"][1] >= load_counts["inference"][0]
        assert load_counts["web_db"][0] == int(sql("SELECT v FROM pressure WHERE id=1"))
        assert redis("SAVE") == "OK"
        retained = redis("HGET", "temperatures", "99")
        assert retained == str((load_counts["etl"][0] * 100 + 99) * 9 // 5 + 32)

        writable = {name: int(dock("inspect", "--size", "--format", "{{.SizeRw}}", cid))
                    for name, cid in running.items()}
        volume_kib = {
            name: sum(int(row.split()[0]) for row in dock("exec", running[name], "du", "-sk", *paths).splitlines())
            for name, paths in {"web": ["/var/www/html"], "db": ["/var/lib/mysql"], "redis": ["/data"],
                                "mqtt": ["/mosquitto/data", "/mosquitto/log"]}.items()
        }
        blob_path = model_store / "blobs" / f"sha256-{GGUF_SHA256}"
        assert hashlib.sha256(blob_path.read_bytes()).hexdigest() == GGUF_SHA256
        model_allocated = sum(p.stat().st_blocks * 512 for p in model_store.rglob("*") if p.is_file())

        def neighbors():
            check_web_db()
            mqtt("neighbor")
            generate()

        def check_candidate():
            assert b"Welcome to nginx" in http(ports["candidate"], "/")

        def reload_etl():
            assert redis("HGET", "temperatures", "99") == retained

        assert start("next-web", check_candidate) is None
        assert not container_ids("next-web") and not resources("next-web", "volume", "ls", "-q")
        assert not resources("next-web", "network", "ls", "-q")
        reload_etl()
        neighbors()
        stopped_s = {"etl": stop("etl")}
        assert len(resources("etl", "volume", "ls", "-q")) == 1
        assert (fixture_paths["etl"] / "compose.yaml").read_text() == "services:\n" + configs["etl"]
        neighbors()
        retry_s = start("next-web", check_candidate)
        assert retry_s is not None
        neighbors()
        stopped_s["next-web"] = stop("next-web")
        assert start("etl", reload_etl) is not None
        neighbors()
        print("PASS fixture rejected new Docker demand, then admitted it after ETL stop; "
              "neighbors stayed healthy and restarted ETL kept data", flush=True)

        stopped_s["etl_final"] = stop("etl")
        stopped_s["mqtt"] = stop("mqtt")
        stopped_s["web-db"] = stop("web-db")
        started = time.monotonic()
        call("env", "down", "--service", "llm", project=model)
        wait_for(lambda: assert_native_stopped(owner.pid, ports["model"], model_pids), timeout=8)
        assert hashlib.sha256(blob_path.read_bytes()).hexdigest() == GGUF_SHA256
        model_attempt = False
        stopped_s["model"] = round(time.monotonic() - started, 3)
        assert background <= set(dock("container", "ls", "--no-trunc", "-q").splitlines())
        evidence = {
            "host_arch": platform.machine(), "host_logical_cpus": os.cpu_count(),
            "host_mib": int(subprocess.check_output(["/usr/sbin/sysctl", "-n", "hw.memsize"], timeout=4)) // MIB,
            "docker": info["ServerVersion"], "vm_mib": vm_mib, "vm_cpus": info["NCPU"],
            "initial_non_fixture_containers": len(background), "image_ids": images,
            "ollama": version, "ollama_size_vram": model_entry["size_vram"],
            "startup_s": startup_s, "idle": idle, "active": active,
            "active_operations_and_generated_tokens": load_counts,
            "writable_layer_bytes": writable, "fixture_volume_kib": volume_kib,
            "ollama_model_allocated_bytes": model_allocated, "stop_s": stopped_s,
            "fixture_vm_budget_mib_and_cpu_hundredths": BUDGET,
            "candidate_retry_to_ready_s": retry_s,
        }
    finally:
        cleanup = []
        try:
            if model_attempt:
                try:
                    call("env", "down", "--service", "llm", project=model, timeout=20)
                    if "model" in ports:
                        wait_for(lambda: assert_native_stopped(owner.pid, ports["model"], model_pids), timeout=8)
                    else:
                        assert not tree_usage(owner.pid)
                except (AssertionError, OSError, RuntimeError, subprocess.TimeoutExpired):
                    cleanup.append("native Ollama")
            for name in reversed(labels):
                try:
                    dock("compose", "-f", str(fixture_paths[name] / "compose.yaml"), "-p", labels[name],
                         "down", "-v", "--remove-orphans", timeout=30)
                    assert not container_ids(name)
                    assert all(not resources(name, kind, "ls", "-q") for kind in ("volume", "network"))
                except (AssertionError, OSError, RuntimeError, subprocess.TimeoutExpired):
                    cleanup.append(name)
        finally:
            if owner.poll() is None:
                owner.terminate()
            try:
                owner.wait(timeout=10)
            except subprocess.TimeoutExpired:
                owner.kill()
                owner.wait(timeout=5)
        if cleanup:
            raise RuntimeError(f"Fixture cleanup failed: {', '.join(cleanup)}")
    print("PASS native listener and processes stopped; only fixture Docker resources cleaned", flush=True)
    return evidence


def assert_native_stopped(owner_pid, port, pids):
    assert not tree_usage(owner_pid), "Ollama server still present under the Owner"
    for pid in pids:
        try:
            os.kill(pid, 0)
        except ProcessLookupError:
            continue
        raise AssertionError("A sampled Ollama process is still present")
    with socket.socket() as probe:
        probe.settimeout(0.5)
        assert probe.connect_ex(("127.0.0.1", port)) != 0, "Ollama listener still reachable"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cli", type=Path, default=ROOT / "target/debug/wpmmcc-dev")
    parser.add_argument("--docker-socket", required=True, type=Path)
    parser.add_argument("--ollama", required=True, type=Path, help="Verified native executable named ollama")
    parser.add_argument("--gguf", required=True, type=Path, help="Pinned local stories260K.gguf")
    parser.add_argument("--report", type=Path, help="Save results after cleanup, without overwriting a file")
    args = parser.parse_args()
    docker = shutil.which("docker")
    if sys.platform != "darwin" or not docker or not __debug__:
        parser.error("requires macOS native process sampling, Docker and Python assertions")
    if not args.docker_socket.is_absolute() or not args.docker_socket.is_socket():
        parser.error("--docker-socket must be an absolute local Unix socket path")
    cli, ollama = args.cli.resolve(), args.ollama.absolute()
    if ollama.name != "ollama" or not all(p.is_file() and os.access(p, os.X_OK) for p in (cli, ollama)):
        parser.error("requires native Ollama and wpmmcc-dev executables")
    if not args.gguf.is_file():
        parser.error("--gguf must be a local fixture file")
    if args.report and (args.report.exists() or not args.report.parent.is_dir()):
        parser.error("--report must name a new file in an existing directory")
    with tempfile.TemporaryDirectory(prefix="wpmmcc-mixed-resources-") as tmp:
        evidence = run(cli, Path(docker).absolute(), args.docker_socket, ollama, args.gguf, Path(tmp).resolve())
    if args.report:
        with args.report.open("x", encoding="utf-8") as report:
            json.dump(evidence, report, ensure_ascii=False, indent=2, sort_keys=True)
            report.write("\n")
    print("RESULT " + json.dumps(evidence, ensure_ascii=False, sort_keys=True), flush=True)


if __name__ == "__main__":
    main()
