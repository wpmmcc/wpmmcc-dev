#!/usr/bin/env python3
"""Verify that two local Profile Owners share opt-in heavy-start admission."""

import argparse
import json
import os
import shlex
import socket
import subprocess
import tempfile
import time
from pathlib import Path
from urllib.request import ProxyHandler, build_opener

ROOT = Path(__file__).resolve().parents[1]
HTTP = build_opener(ProxyHandler({}))


def wait_for_file(path, process, timeout):
    deadline = time.monotonic() + timeout
    while not path.is_file():
        if process.poll() is not None or time.monotonic() >= deadline:
            raise RuntimeError(f"{path.name} did not appear")
        time.sleep(0.05)


def free_ports():
    with socket.socket() as a, socket.socket() as b:
        for conn in (a, b):
            conn.bind(("127.0.0.1", 0))
        return [conn.getsockname()[1] for conn in (a, b)]


def run(cli, ollama, scratch):
    home = scratch / "home"
    home.mkdir(mode=0o700)
    shared = home / ".wpmmcc-host"
    shared.mkdir(mode=0o700)
    policy = shared / "admission.json"

    def set_floor(path, floor):
        path.write_text(json.dumps({"schema_version": "1.0", "min_available_memory_mib": floor}))

    set_floor(policy, 1)
    marker, release = scratch / "serve-entered", scratch / "serve-release"
    shim = scratch / "shim" / "ollama"
    shim.parent.mkdir()
    shim.write_text(
        "#!/bin/sh\n"
        f'if [ "$1" = serve ] && [ ! -f {shlex.quote(str(release))} ]; then\n'
        f"  : > {shlex.quote(str(marker))}\n"
        "  i=0\n"
        f"  while [ ! -f {shlex.quote(str(release))} ] && [ \"$i\" -lt 65 ]; do\n"
        "    sleep 0.1; i=$((i + 1))\n"
        "  done\nfi\n"
        f'exec {shlex.quote(str(ollama))} "$@"\n'
    )
    shim.chmod(0o700)
    env = {
        key: os.environ[key] for key in ("LANG", "LC_ALL", "TMPDIR") if key in os.environ
    }
    env.update(
        HOME=str(home), USERPROFILE=str(home), NO_PROXY="127.0.0.1,localhost",
        XDG_CONFIG_HOME=str(home / ".config"), XDG_DATA_HOME=str(home / ".local/share"),
        WPMMCC_SECRET_BACKEND="file",
    )
    profiles = ("admission-a", "admission-b")
    projects = {name: scratch / name for name in profiles}

    def argv(profile, *args, project=True):
        scoped = ["--project-dir", str(projects[profile])] if project else []
        return [str(cli), "--json", "--profile", profile, *scoped, *args]

    def decode(code, stdout, expected=None):
        response = json.loads(stdout)
        if expected is not None:
            assert code and response.get("error", {}).get("code") == expected, response
            return response["error"]
        assert code == 0 and response["ok"], response
        return response["data"]

    def call(profile, *args, expected=None, project=True):
        proc = subprocess.run(
            argv(profile, *args, project=project), env=env, capture_output=True, text=True, timeout=18,
        )
        return decode(proc.returncode, proc.stdout, expected)

    owners, initialized = [], []
    pending = None
    a, b = profiles
    try:
        for profile, port in zip(profiles, free_ports()):
            runtime = shim if profile == a else ollama
            owner = subprocess.Popen(
                argv(profile, "__owner", project=False),
                env={**env, "PATH": os.pathsep.join([str(runtime.parent), os.defpath])},
                stdout=subprocess.DEVNULL,
            )
            owners.append(owner)
            wait_for_file(home / f".wpmmcc-dev-{profile}" / "daemon.json", owner, 12)
            call(profile, "init", "--dir", str(projects[profile]), "--name", profile,
                 "--project-type", "ai-llm", project=False)
            initialized.append(profile)
            (projects[profile] / "workspace.toml").write_text(
                'schema_version = "1.0"\nprofile = "ai-llm"\n'
                '[[services]]\nid = "llm"\nlabel = "Ollama admission"\nprovider = "ollama"\n'
                f"port = {port}\n"
            )
        up = ("env", "up", "--service", "llm")
        pending = subprocess.Popen(argv(a, *up), env=env, stdout=subprocess.PIPE, text=True)
        wait_for_file(marker, pending, 8)
        error = call(b, *up, expected="RESOURCE_BUSY")
        assert error["retryable"] and not release.exists()
        assert pending.poll() is None, "First start was no longer in progress"
        assert not (projects[b] / ".wpmmcc-dev/artifacts/ollama").exists()
        print("PASS other Profile denied while native startup is in progress, without runtime artifacts")

        release.touch()
        stdout, _ = pending.communicate(timeout=18)
        first = decode(pending.returncode, stdout)["port"]
        second = call(b, *up)["port"]
        assert first != second
        for port in (first, second):
            with HTTP.open(f"http://127.0.0.1:{port}/api/tags", timeout=3) as response:
                assert json.load(response)["models"] == []
        print("PASS completed startup releases shared slot; both native APIs are now reachable")

        local = home / f".wpmmcc-dev-{b}" / "host-admission.json"
        set_floor(local, 4294967295)
        assert "4294967295" in call(b, *up, expected="RESOURCE_BUSY")["message"]
        local.unlink()
        set_floor(policy, 4294967295)
        assert "4294967295" in call(a, *up, expected="RESOURCE_BUSY")["message"]
        policy.write_text("{}")
        call(b, *up, expected="VALIDATION_FAILED")
        for profile in profiles:
            call(profile, "env", "down", "--service", "llm")
        for port in (first, second):
            with socket.socket() as conn:
                conn.settimeout(2)
                assert conn.connect_ex(("127.0.0.1", port)) != 0
        print("PASS stricter Profile or shared floor and invalid policy block startup, not shutdown")
    finally:
        release.touch()
        if pending is not None:
            try:
                pending.communicate(timeout=18)
            except subprocess.TimeoutExpired:
                pending.kill()
                pending.communicate(timeout=5)
        try:
            for profile in reversed(initialized):
                call(profile, "env", "down", "--service", "llm")
        finally:
            for owner in owners:
                if owner.poll() is None:
                    owner.terminate()
                    try:
                        owner.wait(timeout=8)
                    except subprocess.TimeoutExpired:
                        owner.kill()
                        owner.wait(timeout=5)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cli", type=Path, default=ROOT / "target/debug/wpmmcc-dev")
    parser.add_argument("--ollama", type=Path, required=True, help="Verified native Ollama executable")
    args = parser.parse_args()
    cli, ollama = args.cli.resolve(), args.ollama.absolute()
    if os.name != "posix" or ollama.name != "ollama" or not all(
        path.is_file() and os.access(path, os.X_OK) for path in (cli, ollama)
    ):
        parser.error("requires POSIX, an executable wpmmcc-dev, and an executable named ollama")
    with tempfile.TemporaryDirectory(prefix="wpmmcc-admission-e2e-") as tmp:
        run(cli, ollama, Path(tmp))


if __name__ == "__main__":
    main()
