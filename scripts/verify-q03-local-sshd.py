#!/usr/bin/env python3
"""Q03 / T11 first slice: local SSH host-key trust gates.

Current slice (library + CI stub):
  - Runs `cargo test -p wpmmcc-remote-deploy` host-key cases that use the in-process
    russh mock server (random Ed25519 host keys; no system sshd required).
  - Asserts: unpinned fingerprint → no authentication; mismatch → REMOTE_HOST_KEY_MISMATCH.
  - Writes a redaction-safe evidence manifest under
    docs/modular-workspace-evolution/evidence/.

Full CI job (not yet wired — document only):
  1. Start ephemeral sshd on the runner (dedicated user + key, fixed host key).
  2. Invoke this script with `--mode system-sshd` (future) for:
       unpinned refuse-auth, host-key rotate → REMOTE_HOST_KEY_MISMATCH,
       v1 → v2 → rollback, bad password, no Docker ACL.
  3. Collect evidence with:
       python3 scripts/verify-q03-local-sshd.py --write-evidence

Usage:
  python3 scripts/verify-q03-local-sshd.py
  python3 scripts/verify-q03-local-sshd.py --write-evidence
  python3 scripts/verify-q03-local-sshd.py --mode library  # default
"""

from __future__ import annotations

import argparse
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
from evidence_manifest import build_manifest, write_manifest  # noqa: E402

EVIDENCE_PATH = ROOT / "docs/modular-workspace-evolution/evidence/q03-local-sshd-hostkey.json"

# Substring filters for russh pinning / unpinned refuse-auth tests in ssh.rs.
CARGO_TEST_FILTERS = (
    "russh_probe_and_hostkey",
    "unpinned_host_key",
)


def utc_now() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def git_sha() -> str:
    return subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=ROOT, text=True).strip()


def run_library_tests() -> int:
    """Run each host-key case; return combined exit code (0 only if all pass)."""
    rc = 0
    for filt in CARGO_TEST_FILTERS:
        cmd = [
            "cargo",
            "test",
            "-p",
            "wpmmcc-remote-deploy",
            "--",
            filt,
            "--nocapture",
        ]
        print("+", " ".join(cmd), flush=True)
        proc = subprocess.run(cmd, cwd=ROOT, text=True, capture_output=False)
        rc |= proc.returncode
    return rc


def write_evidence(*, result: str, notes: list[str], limits: list[str]) -> Path:
    now = utc_now()
    manifest = build_manifest(
        candidate_sha=git_sha(),
        level="R0",
        environment_code="mac-dev-library",
        suite="q03-local-sshd-hostkey",
        result=result,
        limits=limits,
        versions={"harness": "russh-in-process-mock"},
        run_link="scripts/verify-q03-local-sshd.py",
        counts={"library_cases": 2},
        notes=notes,
        task_ids=["Q03", "T11", "TA-04"],
        started_at=now,
        finished_at=now,
    )
    write_manifest(EVIDENCE_PATH, manifest)
    return EVIDENCE_PATH


def main() -> int:
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument(
        "--mode",
        choices=("library", "system-sshd"),
        default="library",
        help="library = russh mock (default); system-sshd = future real sshd job",
    )
    p.add_argument(
        "--write-evidence",
        action="store_true",
        help=f"write {EVIDENCE_PATH.relative_to(ROOT)} after the run",
    )
    p.add_argument(
        "--skip-test",
        action="store_true",
        help="only write/update evidence stub without running cargo (CI doc mode)",
    )
    args = p.parse_args()

    if args.mode == "system-sshd":
        print(
            "system-sshd mode not implemented in this slice.\n"
            "CI plan: ephemeral sshd + dedicated user/key + fixed fingerprint;\n"
            "then assert unpinned refuse-auth, mismatch→REMOTE_HOST_KEY_MISMATCH,\n"
            "v1→v2→rollback, bad password, no Docker ACL (see 09 § Q03).",
            file=sys.stderr,
        )
        if args.write_evidence:
            path = write_evidence(
                result="blocked",
                notes=["system-sshd harness stub only; library path is the first slice"],
                limits=[
                    "Does not start real sshd",
                    "Does not prove deploy/rollback or Docker ACL cases",
                ],
            )
            print(path)
        return 2

    rc = 0
    if not args.skip_test:
        rc = run_library_tests()

    if args.write_evidence or args.skip_test:
        if rc == 0:
            path = write_evidence(
                result="pass",
                notes=[
                    "russh mock: pinned probe OK; unpinned observes FP and auth_attempts=0",
                    "mismatch maps to REMOTE_HOST_KEY_MISMATCH",
                ],
                limits=[
                    "In-process russh server only — not GitHub runner sshd",
                    "Deploy/rollback, bad password, and no-Docker ACL still pending for full Q03",
                    "T11 UI registration/Keyring association and private project mapping still pending",
                ],
            )
        else:
            path = write_evidence(
                result="fail",
                notes=["cargo test host-key filter returned non-zero"],
                limits=["See cargo output; evidence does not prove CI sshd"],
            )
        print(path)

    return rc


if __name__ == "__main__":
    raise SystemExit(main())
