#!/usr/bin/env python3
"""Exercise L-C target binding with a real Owner and a local Docker daemon."""

import json
import os
from pathlib import Path
import runpy
import socket
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]
ATTESTATION = runpy.run_path(str(ROOT / "scripts/validation_attestation_fixture.py"))


def main():
    host = os.environ.get("DOCKER_HOST", "")
    if not host.startswith("unix:///") or not Path(host[7:]).is_socket():
        raise SystemExit("Set DOCKER_HOST to a local Docker Unix socket")
    cli = ROOT / "target/debug/wpmmcc-dev"
    wait_owner = runpy.run_path(str(ROOT / "scripts/verify-git-import-e2e.py"))["wait_owner"]
    with tempfile.TemporaryDirectory(prefix="wpmmcc-lc-runtime-") as temp:
        scratch = Path(temp)
        home = scratch / "home"
        home.mkdir(mode=0o700)
        env = {
            k: os.environ[k] for k in ("PATH", "LANG", "LC_ALL", "TMPDIR") if k in os.environ
        }
        _, validation_pkcs8, validation_public = ATTESTATION["generate_keypair"]()
        env.update(HOME=str(home), USERPROFILE=str(home), DOCKER_HOST=host,
                   WPMMCC_SECRET_BACKEND="file", WPMMCC_VALIDATE_LC_SMOKE="1")
        profile = "lc-runtime-e2e"
        base = [str(cli), "--json", "--profile", profile]

        def run(*args, timeout=110):
            proc = subprocess.run(args, env=env, text=True, capture_output=True, timeout=timeout)
            assert proc.returncode == 0, (args[:3], proc.stderr[-1200:], proc.stdout[-1200:])
            return proc.stdout.strip()

        def call(*args):
            response = json.loads(run(*base, *args))
            assert response["ok"], response.get("error")
            return response["data"]

        expected = run("docker", "image", "inspect", "--format", "{{.Id}}", "nginx:1.27-alpine")
        run("docker", "image", "inspect", "--format", "{{.Id}}", "redis:7-alpine")
        owner = subprocess.Popen(
            [*base, "__owner"],
            env={**env, "WPMMCC_TEMPLATE_VALIDATION_SIGNING_KEY_PKCS8_B64": validation_pkcs8,
                 "WPMMCC_LC_FIXTURE_INTERNAL": "fixture"},
            stdout=subprocess.DEVNULL,
        )
        try:
            wait_owner(home, profile, owner)
            project = scratch / "project"
            call("init", "--dir", str(project), "--name", "Target smoke", "--project-type", "web")
            with socket.socket() as a, socket.socket() as b:
                for server in (a, b):
                    server.bind(("127.0.0.1", 0))
                port, wrong = [s.getsockname()[1] for s in (a, b)]
            (project / "compose.yaml").write_text(
                "services:\n  first:\n    image: redis:7-alpine\n"
                "  selected:\n    image: nginx:1.27-alpine\n"
                "    depends_on:\n      - first\n    ports:\n"
                f'      - "127.0.0.1:{port}:80"\n'
            )

            def assert_no_lc_resources():
                for args in (
                    ("ps", "--all", "--quiet", "--filter", "name=wpmmcc-lc-"),
                    ("volume", "ls", "--quiet", "--filter", "name=wpmmcc-lc-"),
                    ("network", "ls", "--quiet", "--filter", "name=wpmmcc-lc-"),
                ):
                    assert run("docker", *args) == "", args

            def validate(name, health, selected_config=""):
                (project / "compose.yaml").write_text(
                    "services:\n  first:\n    image: redis:7-alpine\n"
                    "  selected:\n    image: nginx:1.27-alpine\n"
                    "    depends_on:\n      - first\n    ports:\n"
                    f'      - "127.0.0.1:{port}:80"\n{selected_config}'
                )
                (project / "workspace.toml").write_text(
                    'schema_version = "1.0"\nprofile = "web"\n'
                    '[[services]]\nid = "web"\nlabel = "Selected service"\nprovider = "docker-compose"\n'
                    'compose_file = "compose.yaml"\ncompose_service = "selected"\n'
                    f'port = {port}\n{health}'
                )
                archive = scratch / f"{name}.tplpkg"
                call("--project-dir", str(project), "template", "pack", "--output", str(archive),
                     "--id", name, "--name", name, "--version", "1.0.0")
                report = call("template", "validate", "--file", str(archive), "--level", "env_live")
                assert_no_lc_resources()
                return report

            positive = validate("selected-image", 'health_url = "http://127.0.0.1:{{port}}/"\n')
            assert positive["passed"], positive["errors"]
            assert positive["bundle"]["parser_contract_version"] == "1.1"
            assert all(positive["bundle"]["host"].get(k) for k in ("os", "arch", "engine", "engine_version"))
            assert ATTESTATION["verify_bundle"](positive["bundle"], validation_public), "invalid L-C attestation"
            row, = positive["bundle"]["smoke_results"]
            assert row["image_ref"] == "nginx:1.27-alpine" and row["image_digest"] == expected, row
            assert row["readiness"] == "loopback_http+actual_publish", row
            assert [c["compose_service"] for c in row["containers"]] == ["first", "selected"], row
            assert all(len(c["container_id"]) == 64 for c in row["containers"]), row
            assert row["containers"][0]["image_ref"] == "redis:7-alpine", row
            assert row["containers"][1]["image_digest"] == expected, row
            print("PASS L-C target and dependency evidence, loopback readiness, and cleanup", flush=True)

            healthy = validate(
                "container-health",
                "",
                '    environment:\n'
                '      LC_INTERNAL: "${WPMMCC_LC_FIXTURE_INTERNAL:-absent}"\n'
                f'      LC_PORT: "${{WPMMCC_PORT:-missing}}"\n'
                '    healthcheck:\n'
                '      test: ["CMD-SHELL", \'[ "$$LC_INTERNAL" = absent ] && '
                f'[ "$$LC_PORT" = {port} ] && wget -q -O /dev/null http://127.0.0.1/\']\n'
                '      interval: 1s\n      timeout: 1s\n      retries: 2\n',
            )
            assert healthy["passed"], healthy["errors"]
            assert healthy["bundle"]["smoke_results"][0]["readiness"] == "docker_container_healthy"
            print("PASS L-C Docker healthcheck confirms Owner internals are stripped and scoped port is retained", flush=True)

            for name, health in (
                ("wrong-port", f'health_url = "http://127.0.0.1:{wrong}/"\n'),
                ("not-loopback", f'health_url = "http://192.0.2.1:{port}/"\n'),
                ("no-readiness", ""),
            ):
                report = validate(name, health)
                assert not report["passed"], name
                assert not any(row["passed"] for row in report["bundle"]["smoke_results"]), name
                assert "signed=false" in report["bundle"]["client_attestation"], name
            print("PASS L-C refuses unbound or non-loopback probe and a bare running container", flush=True)
        finally:
            owner.terminate()
            try:
                owner.wait(timeout=10)
            except subprocess.TimeoutExpired:
                owner.kill()
                owner.wait(timeout=5)


if __name__ == "__main__":
    main()
