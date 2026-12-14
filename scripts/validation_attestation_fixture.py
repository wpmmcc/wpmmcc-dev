#!/usr/bin/env python3
"""Disposable Ed25519 helpers for local validation-attestation E2E fixtures only."""

import base64
import hashlib
import json
import os
from pathlib import Path
import runpy
import subprocess
import tempfile
import time
import urllib.parse
import urllib.request

ROOT = Path(__file__).resolve().parents[1]
_CRYPTO = runpy.run_path(str(ROOT / "scripts/verify-release-signing.py"))
ALGORITHM = "wpmmcc-validation-ed25519-v1"
DOMAIN = b"wpmmcc-template-validation-ed25519-v1\npassed=true\n"


def generate_keypair() -> tuple[bytes, str, bytes]:
    """Return an in-memory seed, ring-compatible PKCS#8 v2 Base64, and raw public key."""
    seed = os.urandom(32)
    public = _CRYPTO["ed25519_public_key_from_seed"](seed)
    # RFC 8410 OneAsymmetricKey v2: private OCTET STRING plus explicit [1] public BIT STRING.
    pkcs8 = bytes.fromhex("3051020101300506032b657004220420") + seed + bytes.fromhex("812100") + public
    return seed, base64.b64encode(pkcs8).decode("ascii"), public


def canonical_message(bundle: dict) -> bytes:
    unsigned = dict(bundle)
    unsigned.pop("client_attestation", None)
    encoded = json.dumps(unsigned, ensure_ascii=False, separators=(",", ":"), sort_keys=True).encode("utf-8")
    return DOMAIN + encoded


def sign_bundle(bundle: dict, seed: bytes) -> str:
    signature, public = _CRYPTO["ed25519_sign"](seed, canonical_message(bundle))
    key_id = hashlib.sha256(public).hexdigest()
    encoded = base64.b64encode(signature).decode("ascii")
    return f"{ALGORITHM};key_id={key_id};signature={encoded}"


def public_key_b64(public: bytes) -> str:
    return base64.b64encode(public).decode("ascii")


def verify_bundle(bundle: dict, public: bytes) -> bool:
    try:
        algorithm, key, signature = bundle["client_attestation"].split(";")
        if algorithm != ALGORITHM or key != f"key_id={hashlib.sha256(public).hexdigest()}":
            return False
        if not key.startswith("key_id=") or not signature.startswith("signature="):
            return False
        raw_signature = base64.b64decode(signature.removeprefix("signature="), validate=True)
        return _CRYPTO["ed25519_verify"](public, canonical_message(bundle), raw_signature)
    except (KeyError, TypeError, ValueError):
        return False


def write_live_probe(project: Path, profile: str) -> None:
    """Replace the recipe of a disposable test project with a known local probe."""
    (project / "validation-probe.yaml").write_text(
        "services:\n  probe:\n    image: nginx:1.27-alpine\n"
        "    healthcheck:\n      test: [CMD, wget, -qO-, 'http://127.0.0.1/']\n"
        "      interval: 1s\n      timeout: 2s\n      retries: 10\n",
        encoding="utf-8",
    )
    (project / "run.json").write_text('{"schema_version":"1.0","targets":[]}\n', encoding="utf-8")
    (project / "workspace.toml").write_text(
        f'schema_version = "1.0"\nprofile = "{profile}"\n'
        '[[services]]\nid = "probe"\nlabel = "Validation probe"\n'
        'provider = "docker-compose"\ncompose_file = "validation-probe.yaml"\n'
        'compose_service = "probe"\n',
        encoding="utf-8",
    )


def isolated_fixture_env(home: Path) -> dict[str, str]:
    """Run test processes without inherited app, provider or proxy configuration."""
    env = {k: os.environ[k] for k in (
        "PATH", "SYSTEMROOT", "WINDIR", "TEMP", "TMP", "TMPDIR", "PATHEXT",
    ) if k in os.environ}
    env.update(HOME=str(home), USERPROFILE=str(home), WPMMCC_SECRET_BACKEND="file",
               NO_PROXY="127.0.0.1,localhost", no_proxy="127.0.0.1,localhost")
    for suffix, directory in (("CONFIG", ".config"), ("DATA", ".local/share"), ("CACHE", ".cache")):
        env[f"XDG_{suffix}_HOME"] = str(home / directory)
    return env


def stop_fixture_owners(home: Path) -> None:
    """Shut down only Owners belonging to this run's disposable HOME."""
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    for daemon in home.glob(".wpmmcc-dev-*/daemon.json"):
        info = json.loads(daemon.read_text(encoding="utf-8"))
        host, _, port = info["listen_addr"].rpartition(":")
        if host != "127.0.0.1" or not port.isdecimal():
            raise RuntimeError("Refusing to shut down an Owner outside the local fixture")
        req = urllib.request.Request(
            f"http://{host}:{port}/v1/owner/shutdown", method="POST",
            headers={"Authorization": f"Bearer {info['token']}"},
        )
        with opener.open(req, timeout=10) as resp:
            if not json.load(resp).get("shutting_down"):
                raise RuntimeError(f"Fixture Owner did not shut down: {daemon.parent.name}")


def local_docker_host() -> str:
    """Resolve the selected engine without probing remote daemons."""
    host = None if os.environ.get("DOCKER_CONTEXT") else os.environ.get("DOCKER_HOST")
    host = host or subprocess.check_output(
        ["docker", "context", "inspect", "--format", "{{.Endpoints.docker.Host}}"],
        text=True, timeout=12,
    ).strip()
    if not host.startswith(("unix://", "npipe://")):
        raise RuntimeError("The test fixture requires a local Docker engine")
    return host


def validate_package(cli: Path, package: Path, level: str, keypair: tuple | None = None) -> dict:
    """Obtain real CLI/Owner evidence without giving another process the signing key."""
    live = level == "env_live"
    if live and keypair is None:
        raise ValueError("Live fixture validation requires a disposable signing key")
    host = local_docker_host() if live else None
    with tempfile.TemporaryDirectory(prefix="wpmmcc-validation-fixture-") as tmp:
        root = Path(tmp)
        env = isolated_fixture_env(root)
        if host:
            env.update(DOCKER_HOST=host, WPMMCC_VALIDATE_LC_SMOKE="1")
        base = [str(cli.resolve()), "--json", "--profile", "evidence-fixture"]
        owner_env = env.copy()
        if live and keypair is not None:
            owner_env["WPMMCC_TEMPLATE_VALIDATION_SIGNING_KEY_PKCS8_B64"] = keypair[1]
        owner = subprocess.Popen([*base, "__owner"], env=owner_env, stdout=subprocess.DEVNULL)
        try:
            deadline = time.monotonic() + 12
            while not (root / ".wpmmcc-dev-evidence-fixture/daemon.json").is_file():
                if owner.poll() is not None or time.monotonic() >= deadline:
                    raise RuntimeError("The isolated validation Owner did not start")
                time.sleep(0.08)
            evidence = root / "evidence.json"
            result = subprocess.run(
                [*base, "template", "validate", "--file", str(package.resolve()),
                 "--level", level, "--bundle-out", str(evidence)],
                env=env, text=True, capture_output=True, timeout=110,
            )
            response = json.loads(result.stdout)
            report = response.get("data") or {}
            if result.returncode or not response["ok"] or not report.get("passed"):
                raise RuntimeError(f"{level} fixture validation failed: {report.get('errors') or response.get('error')}")
            bundle = json.loads(evidence.read_text(encoding="utf-8"))
            assert bundle["level"] == level
            assert bundle["package_sha256"] == hashlib.sha256(package.read_bytes()).hexdigest()
            if live and keypair is not None:
                assert verify_bundle(bundle, keypair[2]), "Invalid Owner signature on fixture validation"
            return bundle
        finally:
            owner.terminate()
            try:
                owner.wait(timeout=12)
            except subprocess.TimeoutExpired:
                owner.kill()
                owner.wait(timeout=5)


def validation_header(bundle: dict) -> dict[str, str]:
    return {"X-Validation-Bundle": urllib.parse.quote(
        json.dumps(bundle, ensure_ascii=False, separators=(",", ":")), safe="",
    )}
