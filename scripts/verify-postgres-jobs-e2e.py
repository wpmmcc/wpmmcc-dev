#!/usr/bin/env python3
"""Run the official PostgreSQL Jobs template with real SQL and persistence probes."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import runpy
import subprocess
import tempfile
import time
import urllib.error
import urllib.request
from uuid import uuid4

ROOT = Path(__file__).resolve().parents[1]
POSTGRES = "docker.io/library/postgres:16-alpine"
PGWEB = "docker.io/sosedoff/pgweb:0.16.2"
NO_PROXY = urllib.request.build_opener(urllib.request.ProxyHandler({}))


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

    # Colima shares the host home; resolved /private/var/folders aliases are not bind-visible.
    with tempfile.TemporaryDirectory(prefix="wpmmcc-postgres-jobs-e2e-", dir=Path.home()) as tmp:
        scratch = Path(tmp).resolve()
        home = scratch / "home"
        home.mkdir(mode=0o700)
        profile = "postgres-jobs-official-e2e"
        project = scratch / "jobs"
        env = helpers["clean_env"](home)
        base = [str(cli), "--json", "--profile", profile]

        def docker(*argv, timeout=30):
            proc = subprocess.run(["docker", *argv], env=env, capture_output=True, text=True, timeout=timeout)
            if proc.returncode:
                detail = "\n".join((proc.stdout[-1500:], proc.stderr[-1500:])).strip()
                raise RuntimeError(f"Docker {argv[0]} failed (exit {proc.returncode}): {detail}")
            return proc.stdout.strip()

        image_ids = {image: docker("image", "inspect", "--format", "{{.Id}}", image)
                     for image in (POSTGRES, PGWEB)}
        repo_digests = {image: json.loads(docker(
            "image", "inspect", "--format", "{{json .RepoDigests}}", image,
        )) for image in (POSTGRES, PGWEB)}
        result = None
        owner = subprocess.Popen([*base, "__owner"], env=env, stdout=subprocess.DEVNULL)
        bridge = helpers["DesktopUiBridge"](desktop, home, profile)
        compose_name = None
        scoped = [*base, "--project-dir", str(project)]

        def env_call(action):
            proc = subprocess.run([*scoped, "env", action, "--service", "stack"],
                                  env=env, capture_output=True, text=True, timeout=120)
            body = json.loads(proc.stdout)
            assert proc.returncode == 0 and body["ok"], (action, body.get("error"))
            return body

        def compose_resources(kind, *filters, all_containers=False):
            argv = [kind, "ls", "-q"]
            if all_containers:
                argv.append("-a")
            argv.extend(["--filter", f"label=com.docker.compose.project={compose_name}", *filters])
            return docker(*argv).split()

        def service_container(service):
            rows = compose_resources("container", "--filter", f"label=com.docker.compose.service={service}")
            assert len(rows) == 1, (service, rows)
            return rows[0]

        def pgweb_ready(port):
            deadline = time.monotonic() + 60
            latest = None
            while time.monotonic() < deadline:
                try:
                    with NO_PROXY.open(f"http://127.0.0.1:{port}/", timeout=3) as response:
                        body = response.read().decode("utf-8", errors="replace")
                        if response.status == 200 and "pgweb" in body.lower():
                            return len(body)
                        latest = (response.status, body[:100])
                except (OSError, urllib.error.HTTPError) as error:
                    latest = str(error)
                time.sleep(0.25)
            raise AssertionError(f"pgweb did not become ready: {latest}")

        def sql(container, statement):
            return docker("exec", container, "psql", "-U", "jobs", "-d", "jobs",
                          "-v", "ON_ERROR_STOP=1", "--tuples-only", "--no-align", "-c", statement)

        def wait_jobs_table(container):
            deadline = time.monotonic() + 30
            latest = None
            while time.monotonic() < deadline:
                try:
                    if sql(container, "SELECT to_regclass('public.jobs');") == "jobs":
                        return
                except RuntimeError as error:
                    latest = str(error)
                time.sleep(0.25)
            mounts = docker("inspect", "--format", "{{json .Mounts}}", container)
            init_sql = docker("exec", container, "ls", "-ld", "/docker-entrypoint-initdb.d/init.sql")
            logs = docker("logs", "--tail", "120", container)
            raise AssertionError(
                f"jobs table did not initialize: {latest}\nMounts: {mounts}\n"
                f"Container init.sql: {init_sql!r}\nLogs: {logs}"
            )

        def start(expect_generated):
            up = env_call("up")
            port = up["data"]["port"]
            warnings = up.get("advisory_warnings") or []
            generated = [w for w in warnings if w.get("code") == "ENV_DEV_SECRET_AUTO_PROVISIONED"]
            if expect_generated:
                assert generated, warnings
                message = generated[0].get("message", "")
                assert "JOBS_DB_PASS" in message and "JOBS_DATABASE_URL" in message
            else:
                assert not generated, warnings
            pgweb_ready(port)
            db = service_container("db")
            web = service_container("pgweb")
            assert docker("port", web, "8081/tcp") == f"127.0.0.1:{port}"
            db_ports = json.loads(docker("inspect", "--format", "{{json .NetworkSettings.Ports}}", db))
            assert not db_ports.get("5432/tcp"), db_ports
            return port, db, web

        try:
            git_checks["wait_owner"](home, profile, owner)
            bridge.start()
            init = bridge.dispatch(None, {"command": "template_instantiate_official", "params": {
                "template_id": "official-script-postgres-jobs", "dest_dir": str(project),
                "project_name": "PostgreSQL jobs local E2E", "overwrite": False,
            }})
            assert init["ok"], init.get("error")
            project_id = json.loads((project / "wpmmcc.json").read_text())["project_id"]
            compose_name = f"wpmmcc-{project_id}"
            compose = project / "deploy/docker-compose.yml"
            assert "CREATE TABLE IF NOT EXISTS jobs" in (project / "sql/init.sql").read_text()
            raw = compose.read_text()
            assert f"image: {POSTGRES}" in raw and f"image: {PGWEB}" in raw
            patched = raw.replace(
                f"    image: {POSTGRES}\n", f"    image: {POSTGRES}\n    pull_policy: never\n",
            ).replace(
                f"    image: {PGWEB}\n", f"    image: {PGWEB}\n    pull_policy: never\n",
            ).replace(
                '"${WPMMCC_PORT_STACK:-18455}:8081"',
                '"127.0.0.1:${WPMMCC_PORT_STACK:-18455}:8081"',
            )
            assert patched != raw and '127.0.0.1:${WPMMCC_PORT_STACK' in patched
            compose.write_text(patched)

            port, db, web = start(expect_generated=True)
            wait_jobs_table(db)
            marker = f"job-{uuid4().hex}"
            inserted = sql(db, "INSERT INTO jobs(payload) VALUES "
                                f"(jsonb_build_object('marker', '{marker}')) RETURNING id;").splitlines()
            assert inserted and inserted[0].isdigit(), inserted
            job_id = inserted[0]
            assert sql(db, f"SELECT payload->>'marker' FROM jobs WHERE id={job_id};") == marker
            assert sql(db, f"SELECT status FROM jobs WHERE id={job_id};") == "pending"
            print("PASS official PostgreSQL Jobs: pgweb ready, init SQL mounted, real row inserted and read", flush=True)

            env_call("down")
            assert not compose_resources("container", all_containers=True)
            restarted_port, new_db, new_web = start(expect_generated=False)
            assert restarted_port == port and new_db != db and new_web != web
            wait_jobs_table(new_db)
            assert sql(new_db, f"SELECT payload->>'marker' FROM jobs WHERE id={job_id};") == marker
            print("PASS PostgreSQL Jobs row survives container recreation; pgweb remains loopback-only", flush=True)
            result = {
                "ok": True,
                "template_id": "official-script-postgres-jobs",
                "images": {POSTGRES: image_ids[POSTGRES], PGWEB: image_ids[PGWEB]},
                "repo_digests": repo_digests,
                "pull_policy": "never at runtime; missing pgweb was pulled explicitly before fixture",
                "loopback_only_pgweb": True,
                "database_published_to_host": False,
                "init_sql_mount_verified_by_jobs_table": True,
                "vm_visible_workspace": "independent temporary directory under the host home",
                "business_probe": "INSERT JSONB job, read marker and default pending status",
                "row_survived_container_recreation": True,
                "restart_reused_port": True,
                "remaining_containers": 0,
                "remaining_networks": 0,
                "persistent_volume_removed_after_fixture": True,
                "source_and_config_preserved_until_fixture_cleanup": True,
                "scope": "local official template only; not a production scheduler or managed database claim",
            }
        finally:
            try:
                if compose_name:
                    env_call("down")
                    assert not compose_resources("container", all_containers=True)
                    assert not compose_resources("network")
                    volumes = compose_resources("volume")
                    expected = f"{compose_name}_jobs_pg"
                    assert set(volumes) <= {expected}, volumes
                    if volumes:
                        docker("volume", "rm", expected)
                    assert not compose_resources("volume")
                    assert (project / "sql/init.sql").is_file()
                    assert (project / "workspace.toml").is_file()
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
