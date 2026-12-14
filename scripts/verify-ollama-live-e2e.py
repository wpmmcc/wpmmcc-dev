#!/usr/bin/env python3
"""Run native Ollama through a real Owner with two isolated local projects."""

import argparse
import hashlib
import json
import os
import socket
import subprocess
import tempfile
import time
from pathlib import Path
from urllib.request import ProxyHandler, Request, build_opener

ROOT = Path(__file__).resolve().parents[1]
MODEL = "smollm2:135m"
OFFLINE_MODEL = "wpmmcc-stories260k:latest"
# ggml-org/tiny-llamas at def3e2dd70df35ecbf6403ea347de4c5977220c1.
GGUF_SIZE = 1185376
GGUF_SHA256 = "047bf46455a544931cff6fef14d7910154c56afbc23ab1c5e56a72e69912c04b"
PROFILE = "ollama-live-e2e"
HTTP = build_opener(ProxyHandler({}))


def api(port, path, data=None, timeout=5):
    body = None if data is None else json.dumps(data).encode("utf-8")
    request = Request(
        f"http://127.0.0.1:{port}{path}", data=body, headers={"Content-Type": "application/json"}
    )
    with HTTP.open(request, timeout=timeout) as response:
        return json.load(response)


def write_recipe(project, with_model):
    model_field = f'models = ["{MODEL}"]\n' if with_model else ""
    (project / "workspace.toml").write_text(
        'schema_version = "1.0"\nprofile = "ai-llm"\n'
        '[[services]]\nid = "llm"\nlabel = "Ollama E2E"\nprovider = "ollama"\n' + model_field,
        encoding="utf-8",
    )


def model_entry(port, name):
    rows = [row for row in api(port, "/api/tags")["models"] if row["name"] == name]
    assert len(rows) == 1 and len(rows[0]["digest"]) == 64, "Expected locally installed model digest"
    return rows[0]


def model_manifest(store, digest):
    files = [
        p for name in ("manifests-v2", "manifests")
        for p in (store / name).rglob("*") if p.is_file()
    ]
    matches = [p for p in files if hashlib.sha256(p.read_bytes()).hexdigest() == digest]
    assert len(matches) == 1, f"Model digest did not identify a unique on-disk manifest ({len(files)} files)"
    return matches[0]


def assert_stopped(port):
    deadline = time.monotonic() + 8
    while time.monotonic() < deadline:
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.25):
                pass
        except ConnectionRefusedError:
            return
        time.sleep(0.15)
    raise AssertionError(f"Project Ollama listener 127.0.0.1:{port} did not stop")


def run(cli, ollama, scratch, runtime_only, gguf):
    if gguf:
        with gguf.open("rb") as source:
            data = source.read(GGUF_SIZE + 1)
        if len(data) != GGUF_SIZE or hashlib.sha256(data).hexdigest() != GGUF_SHA256:
            raise ValueError("GGUF does not match the pinned ggml-org stories260K fixture")
        (scratch / "fixture.gguf").write_bytes(data)
        (scratch / "Modelfile").write_text("FROM ./fixture.gguf\n", encoding="utf-8")

    home = scratch / "home"
    home.mkdir(mode=0o700)
    env = {
        key: os.environ[key] for key in ("LANG", "LC_ALL", "TMPDIR") if key in os.environ
    }
    env.update(
        PATH=os.pathsep.join([str(ollama.parent), os.environ.get("PATH", os.defpath)]),
        HOME=str(home), USERPROFILE=str(home), NO_PROXY="127.0.0.1,localhost",
        XDG_CONFIG_HOME=str(home / ".config"), XDG_DATA_HOME=str(home / ".local/share"),
        WPMMCC_SECRET_BACKEND="file",
    )
    base = [str(cli), "--json", "--profile", PROFILE]
    model_name = OFFLINE_MODEL if gguf else MODEL

    def import_fixture(port):
        proc = subprocess.run(
            [str(ollama), "create", OFFLINE_MODEL, "-f", str(scratch / "Modelfile")],
            cwd=scratch, env={**env, "OLLAMA_HOST": f"http://127.0.0.1:{port}"},
            capture_output=True, text=True, timeout=60,
        )
        if proc.returncode:
            raise RuntimeError(f"Local GGUF import failed (exit {proc.returncode}): {proc.stderr[-1200:]}")

    def generate(port):
        options = {"num_predict": 8, "num_ctx": 1024, "num_thread": 2}
        if gguf:
            options.update(num_gpu=0, num_ctx=512, seed=42, temperature=0)
        result = api(port, "/api/generate", {
            "model": model_name, "prompt": "Once upon a time" if gguf else "Continue counting: 1, 2, 3,",
            "raw": bool(gguf), "stream": False, "keep_alive": "30s", "options": options,
        }, timeout=75)
        assert result["done"] and result["eval_count"] > 0 and result["response"].strip()
        active = next(row for row in api(port, "/api/ps")["models"] if row["name"] == model_name)
        if gguf:
            assert active["size_vram"] == 0
        print(f"PASS local generation: {result['eval_count']} tokens, size_vram={active['size_vram']}", flush=True)

    def call(*args, project=None, timeout=35):
        scoped = ["--project-dir", str(project)] if project is not None else []
        proc = subprocess.run(
            [*base, *scoped, *args], env=env, capture_output=True, text=True, timeout=timeout,
        )
        response = json.loads(proc.stdout)
        if proc.returncode or not response["ok"]:
            raise RuntimeError(f"{' '.join(args[:2])}: {response.get('error')}")
        return response["data"]

    owner = subprocess.Popen([*base, "__owner"], env=env, stdout=subprocess.DEVNULL)
    projects = []
    try:
        deadline = time.monotonic() + 12
        while not (home / f".wpmmcc-dev-{PROFILE}" / "daemon.json").is_file():
            if owner.poll() is not None or time.monotonic() > deadline:
                raise RuntimeError("Isolated Owner did not start")
            time.sleep(0.08)

        first, second = scratch / "project-a", scratch / "project-b"
        for project in (first, second):
            call("init", "--dir", str(project), "--name", project.name, "--project-type", "ai-llm")
            projects.append(project)
            write_recipe(project, with_model=(project == first and not runtime_only and not gguf))

        def up(project):
            try:
                return call("env", "up", "--service", "llm", project=project, timeout=300)["port"]
            except Exception:
                try:
                    data = call("env", "logs", "--service", "llm", project=project)
                    excerpt = data["logs"]["excerpt"]
                    if "redirect target not allowed" in excerpt and "resolves to non-public" in excerpt:
                        print("Ollama refused the model CDN redirect: DNS resolved it to a non-public address.", flush=True)
                except Exception as exc:
                    print(f"Could not collect fixture logs: {exc}", flush=True)
                raise

        def down(project):
            call("env", "down", "--service", "llm", project=project)

        p1, p2 = up(first), up(second)
        assert p1 != p2
        version = api(p1, "/api/version")["version"]
        assert api(p2, "/api/version")["version"] == version
        assert api(p2, "/api/tags")["models"] == [], "Second project inherited the first model store"
        print(f"PASS real Ollama {version}: two loopback API instances, separate model lists", flush=True)

        stores = [p / ".wpmmcc-dev/artifacts/ollama/llm/models" for p in (first, second)]
        assert all(store.is_dir() for store in stores) and not stores[0].samefile(stores[1])
        if runtime_only:
            assert api(p1, "/api/tags")["models"] == []
            print("NOT RUN: model download and generation (--runtime-only)", flush=True)
        else:
            if gguf:
                import_fixture(p1)
                assert api(p2, "/api/tags")["models"] == []
                import_fixture(p2)
                blobs = [p / "blobs" / f"sha256-{GGUF_SHA256}" for p in stores]
                assert all(path.is_file() for path in blobs) and not blobs[0].samefile(blobs[1])
                print("PASS verified offline GGUF imported into separate project stores; no Ollama registry pull", flush=True)
            model = model_entry(p1, model_name)
            generate(p1)
            if gguf:
                generate(p2)
            else:
                write_recipe(second, with_model=True)
                assert up(second) == p2
            assert model_entry(p2, model_name)["digest"] == model["digest"]
            manifests = [model_manifest(p, model["digest"]) for p in stores]
            assert not manifests[0].samefile(manifests[1])
            before = hashlib.sha256(manifests[0].read_bytes()).hexdigest()
            assert before == model["digest"]

        down(first)
        assert_stopped(p1)
        assert api(p2, "/api/version")["version"] == version
        assert up(first) == p1 and api(p1, "/api/version")["version"] == version
        if not runtime_only:
            assert model_entry(p2, model_name)["digest"] == model["digest"]
            assert model_entry(p1, model_name)["digest"] == before
            assert hashlib.sha256(manifests[0].read_bytes()).hexdigest() == before
            if gguf:
                generate(p1)
                assert all(hashlib.sha256(blob.read_bytes()).hexdigest() == GGUF_SHA256 for blob in blobs)
            print(f"PASS per-project model files survive restart; digest={before}", flush=True)
        down(first)
        down(second)
        for port in (p1, p2):
            assert_stopped(port)
        print("PASS private model directories, independent stop, retained port on restart, and full stop", flush=True)
    finally:
        try:
            failures = []
            for project in reversed(projects):
                try:
                    call("env", "down", "--service", "llm", project=project, timeout=20)
                except Exception as exc:
                    failures.append(str(exc))
            if failures:
                raise RuntimeError(f"Fixture teardown failed: {failures}")
        finally:
            owner.terminate()
            try:
                owner.wait(timeout=10)
            except subprocess.TimeoutExpired:
                owner.kill()
                owner.wait(timeout=5)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cli", type=Path, default=ROOT / "target/debug/wpmmcc-dev")
    parser.add_argument("--ollama", type=Path, required=True, help="Path to a verified native Ollama executable")
    modes = parser.add_mutually_exclusive_group()
    modes.add_argument("--runtime-only", action="store_true", help="Verify lifecycle only, without downloading a model")
    modes.add_argument("--gguf", type=Path, help="Verify offline CPU generation using the pinned stories260K.gguf")
    args = parser.parse_args()
    cli, ollama = args.cli.resolve(), args.ollama.absolute()
    if os.name != "posix" or ollama.name != "ollama" or not all(
        p.is_file() and os.access(p, os.X_OK) for p in (cli, ollama)
    ):
        parser.error("requires POSIX, an executable wpmmcc-dev, and an executable named ollama")
    if args.gguf and not args.gguf.is_file():
        parser.error("--gguf must point to the pinned local GGUF fixture")
    with tempfile.TemporaryDirectory(prefix="wpmmcc-ollama-live-") as tmp:
        run(cli, ollama, Path(tmp), args.runtime_only, args.gguf)


if __name__ == "__main__":
    main()
