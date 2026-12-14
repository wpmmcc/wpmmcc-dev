#!/usr/bin/env python3
"""Restore two PostgreSQL + S3 template checkpoints on disposable local services."""

import argparse
from contextlib import contextmanager
from datetime import datetime, timezone
import hashlib
import hmac
import json
import os
from pathlib import Path
import re
import runpy
import secrets
import subprocess
import tempfile
import time
from urllib.error import HTTPError, URLError
from urllib.parse import urlsplit
from urllib.request import ProxyHandler, Request, build_opener
from xml.etree import ElementTree

from validation_attestation_fixture import (
    generate_keypair,
    isolated_fixture_env,
    local_docker_host,
    public_key_b64,
    stop_fixture_owners,
    validate_package,
    validation_header,
    write_live_probe,
)


ROOT = Path(__file__).resolve().parents[1]
PG_IMAGE = "docker.io/library/postgres:16-alpine"
# https://github.com/seaweedfs/seaweedfs/releases/tag/4.56
S3_IMAGE = "docker.io/chrislusf/seaweedfs@sha256:01e431db4f26c46be5c9a038e52931e7a067066b4d1fa3cbf08f720481f8466d"
BUCKET = "template-recovery"
TEMPLATE_SLUG = "template-restore-e2e"
READER_EMAIL = "reader@restore.test"
VERSIONS = ("1.0.0", "1.1.0")


def require(condition: bool, message: str) -> None:
    if not condition:
        raise AssertionError(message)


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def aws_sigv4_headers(
    method: str,
    url: str,
    access_key: str,
    secret_key: str,
    payload: bytes = b"",
    region: str = "us-east-1",
    service: str = "s3",
) -> dict[str, str]:
    """Sign a path-style S3 request. Avoids Ubuntu 22.04 curl 7.81 SignatureDoesNotMatch."""
    parsed = urlsplit(url)
    host = parsed.hostname or ""
    if parsed.port:
        host = f"{host}:{parsed.port}"
    canonical_uri = parsed.path or "/"
    query_parts: list[tuple[str, str]] = []
    if parsed.query:
        for part in parsed.query.split("&"):
            key, _, value = part.partition("=")
            query_parts.append((key, value))
        query_parts.sort()
    canonical_query = "&".join(f"{key}={value}" for key, value in query_parts)
    now = datetime.now(timezone.utc)
    amz_date = now.strftime("%Y%m%dT%H%M%SZ")
    datestamp = now.strftime("%Y%m%d")
    payload_hash = hashlib.sha256(payload).hexdigest()
    headers = {
        "host": host,
        "x-amz-content-sha256": payload_hash,
        "x-amz-date": amz_date,
    }
    signed_headers = ";".join(sorted(headers))
    canonical_headers = "".join(f"{key}:{headers[key]}\n" for key in sorted(headers))
    canonical_request = "\n".join(
        [method, canonical_uri, canonical_query, canonical_headers, signed_headers, payload_hash]
    )
    credential_scope = f"{datestamp}/{region}/{service}/aws4_request"
    string_to_sign = "\n".join(
        [
            "AWS4-HMAC-SHA256",
            amz_date,
            credential_scope,
            hashlib.sha256(canonical_request.encode()).hexdigest(),
        ]
    )

    def _sign(key: bytes, msg: str) -> bytes:
        return hmac.new(key, msg.encode(), hashlib.sha256).digest()

    signing_key = _sign(
        _sign(
            _sign(_sign(("AWS4" + secret_key).encode(), datestamp), region),
            service,
        ),
        "aws4_request",
    )
    signature = hmac.new(signing_key, string_to_sign.encode(), hashlib.sha256).hexdigest()
    headers["Authorization"] = (
        f"AWS4-HMAC-SHA256 Credential={access_key}/{credential_scope}, "
        f"SignedHeaders={signed_headers}, Signature={signature}"
    )
    return headers


class Drill:
    def __init__(self, root: Path, bin_dir: Path, docker_host: str) -> None:
        self.root = root
        self.bin_dir = bin_dir
        self.nonce = secrets.token_hex(6)
        self.pg_password = secrets.token_hex(24)
        self.admin_secret = secrets.token_hex(32)
        self.access_key = secrets.token_hex(12)
        self.secret_key = secrets.token_hex(24)
        self.keypair = generate_keypair()
        self.docker_env = isolated_fixture_env(root / "docker-home")
        self.docker_env["DOCKER_HOST"] = docker_host
        self.pg = runpy.run_path(str(ROOT / "scripts/run-postgres-prod-e2e.py"))

    def run(self, cmd: list[str], name: str, *, env: dict | None = None,
            data: bytes | None = None, timeout: int = 60, check: bool = True) -> subprocess.CompletedProcess:
        # Do not echo command arguments, stdout or stderr: they may contain fixture credentials.
        try:
            result = subprocess.run(
                cmd, cwd=self.root, env=self.docker_env if env is None else env,
                input=data, capture_output=True, timeout=timeout,
            )
        except subprocess.TimeoutExpired:
            raise RuntimeError(f"{name} timed out after {timeout}s") from None
        if check and result.returncode != 0:
            raise RuntimeError(f"{name} failed (exit {result.returncode})")
        return result

    def docker(self, *args: str, check: bool = True) -> subprocess.CompletedProcess:
        return self.run(["docker", *args], f"Docker {args[0]}", check=check)

    @contextmanager
    def container(self, label: str, port: int, image: str, options: list[str], command: list[str]):
        name = f"wpmmcc-joint-restore-{self.nonce}-{label}"
        cidfile = self.root / f"{label}.cid"
        volumes = []
        try:
            self.docker("run", "--detach", "--pull", "never", "--cidfile", str(cidfile),
                        "--name", name, "--label", f"wpmmcc.joint-restore={self.nonce}",
                        "--publish", f"127.0.0.1::{port}", *options, image, *command)
            cid = cidfile.read_text(encoding="ascii").strip()
            mounts = json.loads(self.docker("inspect", "--format", "{{json .Mounts}}", cid).stdout)
            volumes = [mount["Name"] for mount in mounts if mount["Type"] == "volume"]
            binding = self.docker("port", cid, f"{port}/tcp").stdout.decode().strip()
            match = re.fullmatch(r"127\.0\.0\.1:(\d+)", binding)
            require(match is not None, f"{label} did not publish a single loopback port")
            yield cid, int(match[1])
        finally:
            if cidfile.is_file():
                cid = cidfile.read_text(encoding="ascii").strip()
                require(re.fullmatch(r"[a-f0-9]{64}", cid) is not None, "Invalid fixture container ID")
                self.docker("rm", "-fv", cid)
                for volume in volumes:
                    require(self.docker("volume", "inspect", volume, check=False).returncode != 0,
                            f"{label} leaked a fixture volume")

    def postgres(self, label: str):
        return self.container(label, 5432, PG_IMAGE, [
            "-e", "POSTGRES_USER=drill", "-e", f"POSTGRES_PASSWORD={self.pg_password}",
            "-e", "POSTGRES_DB=drill",
        ], [])

    def sql(self, cid: str, db: str, sql: str) -> str:
        return self.docker("exec", cid, "psql", "-XAt", "-v", "ON_ERROR_STOP=1",
                           "-U", "drill", "-d", db, "-c", sql).stdout.decode().strip()

    def ready_pg(self, cid: str) -> None:
        deadline = time.monotonic() + 40
        while time.monotonic() < deadline:
            if self.docker("exec", cid, "pg_isready", "-h", "127.0.0.1",
                           "-U", "drill", "-d", "drill", check=False).returncode == 0:
                require(self.sql(cid, "drill", "SHOW server_version_num").startswith("16"),
                        "The drill requires a PostgreSQL 16 server")
                return
            time.sleep(0.3)
        raise RuntimeError("PostgreSQL did not become ready")

    def db_url(self, port: int, db: str = "drill") -> str:
        return f"postgres://drill:{self.pg_password}@127.0.0.1:{port}/{db}"

    @contextmanager
    def storage(self, label: str):
        with self.container(label, 8333, S3_IMAGE, [
            "-e", f"AWS_ACCESS_KEY_ID={self.access_key}", "-e", f"AWS_SECRET_ACCESS_KEY={self.secret_key}",
        ], ["mini", "-dir=/data", f"-bucket={BUCKET}",
            "-admin.allowInsecureBind=false", "-webdav.allowInsecureBind=false"]) as (_, port):
            endpoint = f"http://127.0.0.1:{port}"
            deadline = time.monotonic() + 50
            status = 0
            while time.monotonic() < deadline:
                status, body = self.s3("GET", endpoint, query="?list-type=2", probe=True)
                if status == 200:
                    require(not ElementTree.fromstring(body).findall("{*}Contents"),
                            "Expected a new empty fixture bucket")
                    status, _ = self.s3("GET", endpoint, signed=False)
                    require(status == 403, "Fixture S3 bucket allowed unauthenticated access")
                    break
                time.sleep(0.4)
            else:
                raise RuntimeError(f"Authenticated S3 bucket did not become ready (last HTTP {status})")
            yield endpoint

    def s3(self, method: str, endpoint: str, key: str = "", *, package: Path | None = None,
           query: str = "", signed: bool = True, probe: bool = False) -> tuple[int, bytes]:
        url = f"{endpoint}/{BUCKET}" + (f"/{key}" if key else "") + query
        return self.http(method, url, package=package, signed=signed, probe=probe)

    def http(self, method: str, url: str, *, package: Path | None = None,
             signed: bool = False, probe: bool = False) -> tuple[int, bytes]:
        parsed = urlsplit(url)
        require(parsed.scheme == "http" and parsed.hostname == "127.0.0.1"
                and parsed.port is not None and not parsed.username and not parsed.fragment,
                "Refusing an object request outside the local fixture")
        body = package.read_bytes() if package is not None else b""
        headers: dict[str, str] = {}
        if signed:
            headers = aws_sigv4_headers(method, url, self.access_key, self.secret_key, body)
        elif body:
            headers["Content-Length"] = str(len(body))
        request = Request(url, data=body if body or method in {"PUT", "POST"} else None,
                          headers=headers, method=method)
        opener = build_opener(ProxyHandler({}))
        try:
            with opener.open(request, timeout=12) as response:
                payload = response.read(64 * 1024 * 1024)
                return int(response.status), payload
        except HTTPError as err:
            payload = err.read(64 * 1024 * 1024)
            return int(err.code), payload
        except (URLError, TimeoutError, OSError) as err:
            if probe:
                return 0, b""
            raise RuntimeError(f"S3 {method} failed: {err}") from err

    @contextmanager
    def cloud(self, label: str, db_url: str, endpoint: str):
        port = self.pg["reserve_loopback_port"]()
        base = f"http://127.0.0.1:{port}"
        env = isolated_fixture_env(self.root / f"{label}-home")
        env.update({
            "WPMMCC_S3_ENDPOINT": endpoint,
            "WPMMCC_S3_BUCKET": BUCKET,
            "WPMMCC_S3_ACCESS_KEY": self.access_key,
            "WPMMCC_S3_SECRET_KEY": self.secret_key,
            "WPMMCC_TEMPLATE_VALIDATION_PUBLIC_KEYS_B64": public_key_b64(self.keypair[2]),
        })
        with subprocess.Popen(
            [str(self.bin_dir / "wpmmcc-cloud-api"), "--listen", f"127.0.0.1:{port}",
             "--data-dir", str(self.root / f"{label}-cloud"), "--database-url", db_url,
             "--admin-secret", self.admin_secret],
            cwd=self.root, env=env, stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        ) as proc:
            try:
                deadline = time.monotonic() + 25
                while time.monotonic() < deadline:
                    require(proc.poll() is None, f"{label} Cloud exited before readiness")
                    try:
                        status, health = self.api(base, "/health", method="GET")
                    except OSError:
                        time.sleep(0.15)
                        continue
                    if status == 200 and health.get("ok") is True:
                        require(health.get("storage_backend") == "postgres", "Cloud did not select PostgreSQL")
                        break
                    time.sleep(0.15)
                else:
                    raise RuntimeError(f"{label} Cloud did not become ready")
                yield base
            finally:
                if proc.poll() is None:
                    proc.terminate()
                    try:
                        proc.wait(timeout=8)
                    except subprocess.TimeoutExpired:
                        proc.kill()
                        proc.wait(timeout=5)

    def api(self, base: str, path: str, *, method: str = "POST", **kwargs) -> tuple[int, dict]:
        return self.pg["http_json"](f"{base}{path}", method=method, **kwargs)

    def ok(self, base: str, path: str, **kwargs) -> dict:
        status, result = self.api(base, path, **kwargs)
        if status != 200 or result.get("ok") is not True:
            raise AssertionError(f"Cloud {path} did not succeed (HTTP {status}, code {result.get('code')})")
        return result

    def register_members(self, base: str) -> tuple[str, str, str]:
        tokens = []
        for email in ("publisher@restore.test", READER_EMAIL, "ungranted@restore.test"):
            reg = self.ok(base, "/v1/auth/register", json_body={
                "email": email, "password": secrets.token_urlsafe(24), "device_id": "joint-restore-fixture",
            })
            self.ok(base, f"/v1/admin/users/{reg['user_id']}/membership-grant",
                    headers={"X-Admin-Secret": self.admin_secret},
                    json_body={"days": 7, "reason": "Isolated recovery test"})
            tokens.append(reg["access_token"])
        return tuple(tokens)

    def pack(self, project: Path, version: str) -> tuple[bytes, dict]:
        cli = self.bin_dir / "wpmmcc-dev"
        env = isolated_fixture_env(self.root / "packer-home")
        base = [str(cli), "--json", "--profile", "m1-packer"]
        if not project.exists():
            self.run([*base, "init", "--dir", str(project), "--name", "Restore fixture",
                      "--project-type", "web"], "CLI init", env=env)
            write_live_probe(project, "web")
        (project / "restore-marker.txt").write_text(f"version {version}\n", encoding="utf-8")
        package = self.root / f"source-{version}.tplpkg"
        self.run([*base, "--project-dir", str(project), "template", "pack", "--output", str(package),
                  "--id", TEMPLATE_SLUG, "--name", "Restore fixture", "--version", version],
                 "CLI pack", env=env)
        evidence = validate_package(cli, package, "env_live", self.keypair)
        return package.read_bytes(), {
            **validation_header(evidence), "Content-Type": "application/octet-stream",
            "X-Template-Version": version,
        }

    def versions(self, cid: str, db: str, template_id: str, latest: str) -> list[dict]:
        require(re.fullmatch(r"tpl_[a-f0-9]+", template_id) is not None, "Unexpected fixture template ID")
        current = json.loads(self.sql(cid, db, f"""
            SELECT json_build_object('version', latest_version, 'sha256', package_sha256, 'ref', file_path)
            FROM templates WHERE id = '{template_id}';
        """))
        rows = json.loads(self.sql(cid, db, f"""
            SELECT json_agg(json_build_object('version', version, 'sha256', package_sha256, 'ref', file_path)
                            ORDER BY version)
            FROM template_versions WHERE template_id = '{template_id}';
        """))
        require(rows is not None and current == rows[-1] and current["version"] == latest,
                "Catalog latest row and template version metadata are inconsistent")
        for row in rows:
            match = re.fullmatch(
                rf"s3://{BUCKET}/(templates/{template_id}/[A-Za-z0-9_.-]+\.tplpkg)", row["ref"],
            )
            require(match is not None, "Template version does not reference an immutable fixture S3 key")
            row["key"] = match[1]
        require(len({row["key"] for row in rows}) == len(rows), "Template versions share an object key")
        return rows

    def backup(self, cid: str, port: int, endpoint: str, template_id: str,
               version: str, originals: dict[str, str]) -> Path:
        started = time.monotonic()
        dest = self.root / f"checkpoint-{version}"
        dest.mkdir(mode=0o700)
        rows = self.versions(cid, "drill", template_id, version)
        require([r["version"] for r in rows] == list(originals), "Source checkpoint lost a template version")
        for row in rows:
            status, body = self.s3("GET", endpoint, row["key"])
            require(status == 200 and sha256(body) == row["sha256"] == originals[row["version"]],
                    f"Source object is missing or differs from package {row['version']}")
            (dest / f"{row['version']}.tplpkg").write_bytes(body)
        output = self.run(
            ["bash", str(ROOT / "scripts/backup-postgres.sh"), self.db_url(port), str(dest)],
            "SQL backup", env={**self.docker_env, "POSTGRES_IMAGE": PG_IMAGE},
        ).stdout.decode()
        files = dict(re.findall(r"^(BACKUP_FILE|CHECKSUM_FILE)=(.+)$", output, flags=re.M))
        require(set(files) == {"BACKUP_FILE", "CHECKSUM_FILE"} and "BACKUP_OK" in output,
                "SQL backup did not produce dump and checksum")
        require(all(Path(p).parent == dest and Path(p).is_file() for p in files.values()),
                "SQL backup files escaped the disposable checkpoint")
        manifest = {"files": {k: Path(p).name for k, p in files.items()}, "versions": rows}
        (dest / "manifest.json").write_text(json.dumps(manifest), encoding="utf-8")
        print(f"[PASS] Checkpoint {version}: SQL + {len(rows)} verified object(s), "
              f"{time.monotonic() - started:.2f}s", flush=True)
        return dest

    def download(self, base: str, endpoint: str, template_id: str, token: str, row: dict) -> tuple[int, bytes]:
        result = self.ok(base, f"/v1/templates/{template_id}/acquire", token=token)
        expected_path = f"/{BUCKET}/{row['key']}"
        url = result["download_url"]
        parsed = urlsplit(url)
        require(result["version"] == row["version"] and result["package_sha256"] == row["sha256"]
                and f"{parsed.scheme}://{parsed.netloc}" == endpoint and parsed.path == expected_path
                and "X-Amz-Signature=" in parsed.query and bool(result.get("package_signature_b64")),
                "Acquire did not return the restored version, digest and scoped S3 URL")
        return self.http("GET", url)

    def client_checks(self, base: str, endpoint: str, template_id: str, token: str,
                      rows: list[dict], checkpoint: Path) -> None:
        harness_class = runpy.run_path(str(ROOT / "scripts/verify-fix-review-r01-17.py"))["ReviewHarness"]
        client = harness_class(self.bin_dir, keep_temp=False, keep_colima=True, skip_pg=True)
        profile = "m1-object-recovery"
        latest = rows[-1]
        try:
            rc, login, _ = client.run_cli_l3(
                ["cloud", "login", "--api-url", base, "--email", READER_EMAIL, "--token", token], profile,
            )
            require(rc == 0 and login.get("ok") is True, "Restored reader could not sign into the CLI fixture")
            tpk = self.ok(base, "/v1/meta/template-public-key", method="GET")
            tpl_pub = str(tpk["public_key_b64"])
            official_pub = str(tpk.get("official_public_key_b64") or tpl_pub)
            community_pub = str(tpk.get("community_public_key_b64") or tpl_pub)
            pin_keys = [community_pub]
            if official_pub not in pin_keys:
                pin_keys.append(official_pub)
            profile_dir = client.home_dir / f".wpmmcc-dev-{profile}"
            (profile_dir / "trusted-template-registries.json").write_text(
                json.dumps({base: pin_keys}) + "\n", encoding="utf-8",
            )

            def install(label: str) -> tuple[int, dict, Path]:
                dest = self.root / f"install-{label}"
                rc, payload, _ = client.run_cli_l3(
                    ["cloud", "install-template", "--api-base-url", base, "--template-id", template_id,
                     "--dest", str(dest), "--name", f"Joint recovery {label}"], profile,
                )
                return rc, payload, dest

            rc, payload, dest = install("intact")
            require(rc == 0 and payload.get("ok") and (dest / "restore-marker.txt").read_text() == "version 1.1.0\n",
                    "Pinned CLI did not install the restored latest package")

            status, _ = self.s3("DELETE", endpoint, latest["key"])
            require(status == 204, f"Could not remove the disposable target object (HTTP {status})")
            status, body = self.download(base, endpoint, template_id, token, latest)
            require(status == 404 and ElementTree.fromstring(body).findtext("{*}Code") == "NoSuchKey",
                    "Missing restored object did not return S3 404 NoSuchKey")
            rc, payload, dest = install("missing")
            error = payload.get("error") or {}
            message = error.get("message", "")
            require(rc != 0 and error.get("code") == "INVALID_PARAMS" and "404 Not Found" in message
                    and "NoSuchKey" in message and not dest.exists(),
                    f"CLI did not report missing storage object before import ({error.get('code')})")
            print("[PASS] Missing object: S3 and CLI report 404 NoSuchKey; no import", flush=True)

            status, _ = self.s3("PUT", endpoint, latest["key"], package=checkpoint / "1.0.0.tplpkg")
            require(status == 200, f"Could not seed the version mismatch in the disposable bucket (HTTP {status})")
            status, body = self.download(base, endpoint, template_id, token, latest)
            require(status == 200 and sha256(body) == rows[0]["sha256"] != latest["sha256"],
                    "Fixture did not serve version 1.0.0 bytes under the 1.1.0 key")
            rc, payload, dest = install("mismatch")
            error = payload.get("error") or {}
            require(rc != 0 and error.get("code") == "AUTH_SCOPE_VIOLATION"
                    and "SHA-256" in error.get("message", "") and not dest.exists(),
                    "CLI did not report a SHA-256 mismatch before importing the wrong version")
            print("[PASS] Wrong version bytes: CLI SHA-256 mismatch, no import", flush=True)
        finally:
            client.cleanup()

    def restore(self, cid: str, port: int, template_id: str, reader: str,
                ungranted: str, version: str, checkpoint: Path) -> None:
        started = time.monotonic()
        db = f"joint_{version.replace('.', '_')}"
        manifest = json.loads((checkpoint / "manifest.json").read_text(encoding="utf-8"))
        rows = manifest["versions"]
        drill_env = {**self.docker_env, "POSTGRES_IMAGE": PG_IMAGE, "DATABASE_URL": self.db_url(port),
                     "DRILL_DB_NAME": db, "KEEP_DRILL_DB": "1", "MIN_USERS": "3"}
        result = self.run(
            ["bash", str(ROOT / "scripts/restore-drill.sh"),
             str(checkpoint / manifest["files"]["BACKUP_FILE"]), str(checkpoint / manifest["files"]["CHECKSUM_FILE"])],
            "SQL restore", env=drill_env,
        )
        require(b"RESTORE_DRILL_OK" in result.stdout and self.versions(cid, db, template_id, version) == rows,
                "Recovered SQL rows differ from the checkpoint")
        with self.storage(f"target-s3-{version}") as endpoint:
            for row in rows:
                artifact = checkpoint / f"{row['version']}.tplpkg"
                expected = artifact.read_bytes()
                require(sha256(expected) == row["sha256"], "Backed-up template archive checksum mismatch")
                status, _ = self.s3("PUT", endpoint, row["key"], package=artifact)
                require(status == 200, f"Could not restore object {row['version']} (HTTP {status})")
                status, body = self.s3("GET", endpoint, row["key"])
                require(status == 200 and body == expected, f"Restored object {row['version']} differs from backup")

            with self.cloud(f"target-{version}", self.db_url(port, db), endpoint) as base:
                status, body = self.download(base, endpoint, template_id, reader, rows[-1])
                require(status == 200 and body == (checkpoint / f"{version}.tplpkg").read_bytes()
                        and sha256(body) == rows[-1]["sha256"], "Authorized restored download mismatch")
                for token, expected in ((None, 401), (ungranted, 403)):
                    status, result = self.api(base, f"/v1/templates/{template_id}/acquire", token=token)
                    require(status == expected and "download_url" not in result,
                            f"Unauthorized account received a URL or wrong status ({status}, expected {expected})")
                print(f"[PASS] Restore {version}: {len(rows)} object(s), fresh authorized download byte/hash match, "
                      f"anonymous 401 and ungranted paid 403, {time.monotonic() - started:.2f}s", flush=True)
                if version == "1.1.0":
                    self.client_checks(base, endpoint, template_id, reader, rows, checkpoint)

    def verify(self) -> None:
        for image in (PG_IMAGE, S3_IMAGE, "nginx:1.27-alpine"):
            if self.docker("image", "inspect", image, check=False).returncode != 0:
                self.run(["docker", "pull", image], f"pull {image}", timeout=300)
            self.docker("image", "inspect", image)
        originals = {}
        checkpoints = {}
        with self.postgres("source-pg") as (cid, port), self.storage("source-s3") as endpoint:
            self.ready_pg(cid)
            for ver in VERSIONS:
                payload, headers = self.pack(self.root / "project", ver)
                originals[ver] = sha256(payload)
                with self.cloud("source", self.db_url(port), endpoint) as base:
                    if ver == "1.0.0":
                        publisher, reader, ungranted = self.register_members(base)
                        template_id = self.ok(base, "/v1/templates/upload", token=publisher, raw_body=payload, headers={
                            **headers, "X-Template-Slug": TEMPLATE_SLUG, "X-Template-Name": "Restore fixture",
                            "X-Template-Profile": "web", "X-Template-Visibility": "designated_paid",
                        })["template_id"]
                        self.ok(base, f"/v1/templates/{template_id}/grants/csv", token=publisher,
                                json_body={"csv_text": f"email\n{READER_EMAIL}\n"})
                    else:
                        # PUB-07: designated_paid defaults to gray; restore drill needs full promote.
                        reply = self.ok(
                            base,
                            f"/v1/templates/{template_id}/versions",
                            token=publisher,
                            raw_body=payload,
                            headers={**headers, "X-Wpmmcc-Version-Rollout": "full"},
                        )
                        require(reply.get("latest_version") == ver, "Version publish did not update the catalog")
                # No Cloud writers during capture. Save archive bytes from S3, not the packer.
                checkpoints[ver] = self.backup(cid, port, endpoint, template_id, ver, originals)
        with self.postgres("target-pg") as (cid, port):
            self.ready_pg(cid)
            for ver in VERSIONS:
                self.restore(cid, port, template_id, reader, ungranted, ver, checkpoints[ver])
        remaining = self.docker("ps", "-aq", "--filter", f"label=wpmmcc.joint-restore={self.nonce}")
        require(not remaining.stdout.strip(), "Joint restore fixture container leaked")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bin-dir", type=Path, default=ROOT / "target/debug")
    args = parser.parse_args()
    for name in ("wpmmcc-dev", "wpmmcc-cloud-api", "wpmmcc-desktop"):
        if not (args.bin_dir / name).is_file():
            parser.error(f"Build the debug binary {name} first")
    host = local_docker_host()
    # Pin the same local engine for L-C validation and its subprocesses.
    os.environ.pop("DOCKER_CONTEXT", None)
    os.environ["DOCKER_HOST"] = host
    started = time.monotonic()
    with tempfile.TemporaryDirectory(prefix="wpmmcc-joint-restore-") as temp:
        root = Path(temp)
        try:
            Drill(root, args.bin_dir.resolve(), host).verify()
        finally:
            stop_fixture_owners(root / "packer-home")
    print(f"LOCAL POSTGRESQL + S3 RESTORE PASSED ({time.monotonic() - started:.2f}s; not production RTO/RPO)")
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (AssertionError, RuntimeError) as exc:
        raise SystemExit(f"[FAIL] {exc}") from None
