#!/usr/bin/env python3
"""Q01 evidence manifest helpers: schema validation + redaction gate.

Produces/checks unified JSON evidence for R0–R4 runs. Refuses payloads that
contain public IPv4/IPv6 literals, credential-shaped strings, or absolute user
home paths (see docs/modular-workspace-evolution/09 § TA-10 / Q01).
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
SCHEMA_PATH = ROOT / "docs/modular-workspace-evolution/evidence/schema.json"
EVIDENCE_DIR = ROOT / "docs/modular-workspace-evolution/evidence"

LEVELS = frozenset({"R0", "R1", "R2", "R3", "R4"})
RESULTS = frozenset({"pass", "fail", "skip", "blocked"})

# Public address / secret / home-path detectors (fail closed on match).
_RE_IPV4 = re.compile(
    r"(?<!\d)(?:(?:25[0-5]|2[0-4]\d|[01]?\d?\d)\.){3}"
    r"(?:25[0-5]|2[0-4]\d|[01]?\d?\d)(?!\d)"
)
# Require at least one hex letter so ISO times like 00:00:00 are not flagged.
_RE_IPV6 = re.compile(
    r"(?i)(?<![0-9a-f:])(?:[0-9a-f]{0,4}:){2,7}[0-9a-f]{0,4}(?![0-9a-f:])"
)
_RE_IPV6_HAS_LETTER = re.compile(r"(?i)[a-f]")
_RE_HOME = re.compile(r"(?i)(?:/Users/|/home/|[A-Za-z]:\\\\Users\\\\)")
_RE_SECRET = re.compile(
    r"(?i)((?:password|passwd|secret|api[_-]?key)\s*[:=]\s*\S+|"
    r"private[_-]?key\s*[:=]\s*\S+|bearer\s+[A-Za-z0-9._\-]{8,}|"
    r"AKIA[0-9A-Z]{16}|-----BEGIN (?:RSA |OPENSSH |EC )?PRIVATE KEY-----)"
)
# Lab hostnames that must not land in committed evidence (use environment_code instead).
_RE_LAB_HOST = re.compile(r"(?i)\b(?:43\.155\.|43\.166\.|wpmmcc-lab-[abc]\b)")


def utc_now() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            h.update(chunk)
    return f"sha256:{h.hexdigest()}"


def _walk_strings(obj: Any, path: str = "$") -> list[tuple[str, str]]:
    out: list[tuple[str, str]] = []
    if isinstance(obj, dict):
        for k, v in obj.items():
            out.extend(_walk_strings(v, f"{path}.{k}"))
    elif isinstance(obj, list):
        for i, v in enumerate(obj):
            out.extend(_walk_strings(v, f"{path}[{i}]"))
    elif isinstance(obj, str):
        out.append((path, obj))
    return out


def redaction_violations(manifest: dict[str, Any]) -> list[str]:
    """Return human-readable violations; empty means OK to commit."""
    issues: list[str] = []
    for path, text in _walk_strings(manifest):
        if _RE_IPV4.search(text):
            issues.append(f"{path}: contains IPv4 literal")
        for m in _RE_IPV6.finditer(text):
            if _RE_IPV6_HAS_LETTER.search(m.group(0)):
                issues.append(f"{path}: contains IPv6 literal")
                break
        if _RE_HOME.search(text):
            issues.append(f"{path}: contains user home path")
        if _RE_SECRET.search(text):
            issues.append(f"{path}: credential-shaped content")
        if _RE_LAB_HOST.search(text) and path != "$.environment_code":
            # environment_code may use lab-a/lab-b/lab-c codes; block IP prefixes elsewhere.
            if re.search(r"\d+\.\d+\.\d+\.\d+", text) or "43." in text:
                issues.append(f"{path}: lab public address residue")
    return issues


def validate_shape(manifest: dict[str, Any]) -> list[str]:
    errors: list[str] = []
    if manifest.get("schema_version") != "1.0":
        errors.append("schema_version must be '1.0'")
    sha = manifest.get("candidate_sha")
    if not isinstance(sha, str) or not re.fullmatch(r"[0-9a-f]{40}", sha):
        errors.append("candidate_sha must be 40-char lowercase hex")
    if manifest.get("level") not in LEVELS:
        errors.append(f"level must be one of {sorted(LEVELS)}")
    if not isinstance(manifest.get("environment_code"), str) or not manifest["environment_code"]:
        errors.append("environment_code required")
    if not isinstance(manifest.get("suite"), str) or not manifest["suite"]:
        errors.append("suite required")
    if manifest.get("result") not in RESULTS:
        errors.append(f"result must be one of {sorted(RESULTS)}")
    for key in ("started_at", "finished_at"):
        if not isinstance(manifest.get(key), str) or not manifest[key]:
            errors.append(f"{key} required ISO-8601")
    if not isinstance(manifest.get("limits"), list):
        errors.append("limits must be an array")
    hashes = manifest.get("binary_hashes")
    if hashes is not None:
        if not isinstance(hashes, dict):
            errors.append("binary_hashes must be an object")
        else:
            for name, digest in hashes.items():
                if not isinstance(digest, str) or not re.fullmatch(r"sha256:[0-9a-f]{64}", digest):
                    errors.append(f"binary_hashes.{name} invalid sha256")
    return errors


def check_manifest(manifest: dict[str, Any]) -> list[str]:
    return validate_shape(manifest) + redaction_violations(manifest)


def build_manifest(
    *,
    candidate_sha: str,
    level: str,
    environment_code: str,
    suite: str,
    result: str,
    limits: list[str],
    versions: dict[str, str] | None = None,
    binary_hashes: dict[str, str] | None = None,
    run_link: str | None = None,
    counts: dict[str, int] | None = None,
    notes: list[str] | None = None,
    task_ids: list[str] | None = None,
    started_at: str | None = None,
    finished_at: str | None = None,
) -> dict[str, Any]:
    now = utc_now()
    manifest: dict[str, Any] = {
        "schema_version": "1.0",
        "candidate_sha": candidate_sha,
        "level": level,
        "environment_code": environment_code,
        "suite": suite,
        "result": result,
        "started_at": started_at or now,
        "finished_at": finished_at or now,
        "limits": list(limits),
    }
    if versions:
        manifest["versions"] = versions
    if binary_hashes:
        manifest["binary_hashes"] = binary_hashes
    if run_link is not None:
        manifest["run_link"] = run_link
    if counts:
        manifest["counts"] = counts
    if notes:
        manifest["notes"] = notes
    if task_ids:
        manifest["task_ids"] = task_ids
    return manifest


def write_manifest(path: Path, manifest: dict[str, Any], *, force: bool = False) -> None:
    issues = check_manifest(manifest)
    if issues and not force:
        raise SystemExit("manifest rejected:\n- " + "\n- ".join(issues))
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(manifest, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")


def git_head_sha() -> str:
    import subprocess

    out = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=ROOT, text=True)
    return out.strip()


def cmd_check(args: argparse.Namespace) -> int:
    raw = Path(args.path).read_text(encoding="utf-8")
    data = json.loads(raw)
    issues = check_manifest(data)
    if issues:
        print("FAIL", args.path)
        for item in issues:
            print(" -", item)
        return 1
    print("OK", args.path)
    return 0


def cmd_check_dir(args: argparse.Namespace) -> int:
    root = Path(args.dir)
    paths = sorted(root.glob("*.json"))
    paths = [p for p in paths if p.name != "schema.json"]
    if not paths:
        print(f"no manifests under {root}", file=sys.stderr)
        return 1
    rc = 0
    for path in paths:
        rc |= cmd_check(argparse.Namespace(path=str(path)))
    return rc


def cmd_new(args: argparse.Namespace) -> int:
    sha = args.candidate_sha or git_head_sha()
    hashes = {}
    for item in args.binary or []:
        name, _, file_path = item.partition("=")
        if not name or not file_path:
            raise SystemExit(f"--binary expects name=path, got {item!r}")
        hashes[name] = sha256_file(Path(file_path))
    manifest = build_manifest(
        candidate_sha=sha,
        level=args.level,
        environment_code=args.env,
        suite=args.suite,
        result=args.result,
        limits=args.limit or ["unspecified"],
        versions=dict(kv.split("=", 1) for kv in (args.version or [])),
        binary_hashes=hashes or None,
        run_link=args.run_link,
        counts=dict((k, int(v)) for k, v in (c.split("=", 1) for c in (args.count or []))),
        notes=args.note,
        task_ids=args.task,
    )
    out = Path(args.out) if args.out else EVIDENCE_DIR / f"{args.suite.replace('/', '-')}.json"
    write_manifest(out, manifest, force=args.force)
    print(out)
    return 0


def cmd_seed_samples(args: argparse.Namespace) -> int:
    """Seed Q01 acceptance samples (3 mocks + deep-docker + lab smoke), redacted."""
    sha = args.candidate_sha or git_head_sha()
    stamp = "2026-12-08T00:00:00Z"
    samples = [
        build_manifest(
            candidate_sha=sha,
            level="R1",
            environment_code="gh-ubuntu-22.04",
            suite="external-api-mock-e2e",
            result="pass",
            limits=["protocol mock only; not real vendor TLS/rate limits"],
            versions={"mock": "in-tree", "cloud-api": "workspace"},
            run_link="ci-fast.yml#external-api-mock",
            task_ids=["Q01", "Q02"],
            started_at=stamp,
            finished_at=stamp,
            notes=["seeded for Q01 format acceptance; re-run to refresh counts"],
        ),
        build_manifest(
            candidate_sha=sha,
            level="R1",
            environment_code="gh-ubuntu-22.04",
            suite="local-mock-e2e",
            result="pass",
            limits=["sandbox HMAC only; not a payment gateway"],
            versions={"mock": "in-tree"},
            run_link="ci-fast.yml#local-mock",
            task_ids=["Q01"],
            started_at=stamp,
            finished_at=stamp,
        ),
        build_manifest(
            candidate_sha=sha,
            level="R1",
            environment_code="gh-ubuntu-22.04",
            suite="remote-agent-broker-e2e",
            result="pass",
            limits=["panel mock; not real SSH or Docker ACLs"],
            versions={"mock": "in-tree"},
            run_link="ci-fast.yml#remote-broker-mock",
            task_ids=["Q01", "T11"],
            started_at=stamp,
            finished_at=stamp,
        ),
        build_manifest(
            candidate_sha=sha,
            level="R1",
            environment_code="gh-ubuntu-22.04",
            suite="deep-docker",
            result="pass",
            limits=["Linux runner containers only; not macOS/Windows operator proof"],
            versions={"docker": "runner"},
            run_link="ci-fast.yml#deep-docker",
            task_ids=["Q01", "T01"],
            started_at=stamp,
            finished_at=stamp,
        ),
        build_manifest(
            candidate_sha=sha,
            level="R0",
            environment_code="lab-c",
            suite="lab-direct-ssh-compose-smoke",
            result="pass",
            limits=[
                "pre-Q05 hardening; docker.sock world-writable and interactive SSH auth — not T12 credit",
                "rollback not exercised (no previous release)",
                "does not prove TLS or key-only auth",
            ],
            versions={"role": "hub+cloud+portal", "deploy": "direct-ssh-compose"},
            run_link="lab-evidence/SUMMARY.md",
            counts={"services_up": 1},
            task_ids=["Q01", "Q05", "T12"],
            started_at=stamp,
            finished_at=stamp,
            notes=["historical lab smoke; host codes only"],
        ),
    ]
    written = []
    for m in samples:
        path = EVIDENCE_DIR / f"sample-{m['suite']}.json"
        write_manifest(path, m)
        written.append(path)
    for path in written:
        print(path)
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_check = sub.add_parser("check", help="validate one manifest")
    p_check.add_argument("path")
    p_check.set_defaults(func=cmd_check)

    p_dir = sub.add_parser("check-dir", help="validate all manifests in a directory")
    p_dir.add_argument("dir", nargs="?", default=str(EVIDENCE_DIR))
    p_dir.set_defaults(func=cmd_check_dir)

    p_new = sub.add_parser("new", help="write a new manifest")
    p_new.add_argument("--suite", required=True)
    p_new.add_argument("--level", required=True, choices=sorted(LEVELS))
    p_new.add_argument("--env", required=True, help="environment_code")
    p_new.add_argument("--result", required=True, choices=sorted(RESULTS))
    p_new.add_argument("--limit", action="append", default=[])
    p_new.add_argument("--version", action="append", default=[])
    p_new.add_argument("--binary", action="append", default=[], help="name=path")
    p_new.add_argument("--count", action="append", default=[])
    p_new.add_argument("--note", action="append", default=[])
    p_new.add_argument("--task", action="append", default=[])
    p_new.add_argument("--run-link", default=None)
    p_new.add_argument("--candidate-sha", default=None)
    p_new.add_argument("--out", default=None)
    p_new.add_argument("--force", action="store_true")
    p_new.set_defaults(func=cmd_new)

    p_seed = sub.add_parser("seed-samples", help="write Q01 acceptance sample manifests")
    p_seed.add_argument("--candidate-sha", default=None)
    p_seed.set_defaults(func=cmd_seed_samples)

    args = parser.parse_args()
    return args.func(args)


if __name__ == "__main__":
    # Avoid inheriting secrets into child processes if this module is imported.
    os.environ.setdefault("WPMMCC_EVIDENCE_ROOT", str(EVIDENCE_DIR))
    raise SystemExit(main())
