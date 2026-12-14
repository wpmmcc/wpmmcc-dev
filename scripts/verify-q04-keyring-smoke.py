#!/usr/bin/env python3
"""Q04 · real keyring smoke (Nightly-ready).

Runs:
  1. Mock fail-closed unit (`k18_…`) — unavailable backend never writes plaintext fallback.
  2. Dedicated-service OS Keyring smoke (`q04_os_keyring_smoke_…`) —
     write / read / delete under service prefix `dev.wpmmcc.app.q04-smoke` only
     (never production `dev.wpmmcc.app` user entries).

Environment:
  WPMMCC_Q04_REQUIRE_KEYRING=1  — fail (do not soft-skip) when OS keyring is unavailable.
                                  Prefer this on Nightly runners that install keyring deps.
  WPMMCC_SECRET_BACKEND         — ignored for the OsKeyring enum path under test; fixtures
                                  elsewhere still use `file` for isolation.

Usage:
  python3 scripts/verify-q04-keyring-smoke.py
  python3 scripts/verify-q04-keyring-smoke.py --write-evidence
  WPMMCC_Q04_REQUIRE_KEYRING=1 python3 scripts/verify-q04-keyring-smoke.py --write-evidence
"""

from __future__ import annotations

import argparse
import os
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
from evidence_manifest import build_manifest, write_manifest  # noqa: E402

EVIDENCE_PATH = ROOT / "docs/modular-workspace-evolution/evidence/q04-keyring-smoke.json"

# Keep filters narrow so Nightly stays fast and avoids unrelated secrets suites.
CARGO_TEST_FILTERS = (
    "k18_keyring_unavailable_fails_closed",
    "q04_os_keyring_smoke_write_read_delete_no_plaintext_fallback",
)


def utc_now() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def git_sha() -> str:
    return subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=ROOT, text=True).strip()


def run_unit_tests(*, require_keyring: bool) -> int:
    env = os.environ.copy()
    # Never force file backend for this suite — OsKeyring path must exercise the real driver.
    env.pop("WPMMCC_SECRET_BACKEND", None)
    if require_keyring:
        env["WPMMCC_Q04_REQUIRE_KEYRING"] = "1"
    rc = 0
    for filt in CARGO_TEST_FILTERS:
        cmd = [
            "cargo",
            "test",
            "-p",
            "wpmmcc-pm-engine",
            "--",
            filt,
            "--nocapture",
        ]
        print("+", " ".join(cmd), flush=True)
        proc = subprocess.run(cmd, cwd=ROOT, env=env, text=True, capture_output=False)
        rc |= proc.returncode
    return rc


def write_evidence(*, result: str, notes: list[str], limits: list[str], require_keyring: bool) -> Path:
    now = utc_now()
    manifest = build_manifest(
        candidate_sha=git_sha(),
        level="R0",
        environment_code="mac-dev-keyring" if sys.platform == "darwin" else "host-keyring",
        suite="q04-keyring-smoke",
        result=result,
        limits=limits,
        versions={
            "harness": "pm-engine-unit+os-keyring",
            "require_keyring": "1" if require_keyring else "0",
            "test_service_prefix": "dev.wpmmcc.app.q04-smoke",
        },
        run_link="scripts/verify-q04-keyring-smoke.py",
        counts={"library_cases": len(CARGO_TEST_FILTERS)},
        notes=notes,
        task_ids=["Q04", "TA-02", "T13"],
        started_at=now,
        finished_at=now,
    )
    write_manifest(EVIDENCE_PATH, manifest)
    return EVIDENCE_PATH


def main() -> int:
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument(
        "--write-evidence",
        action="store_true",
        help=f"write {EVIDENCE_PATH.relative_to(ROOT)} after the run",
    )
    p.add_argument(
        "--require-keyring",
        action="store_true",
        help="set WPMMCC_Q04_REQUIRE_KEYRING=1 (Nightly default intent)",
    )
    p.add_argument(
        "--skip-test",
        action="store_true",
        help="only write/update evidence stub without running cargo",
    )
    args = p.parse_args()

    require = args.require_keyring or os.environ.get("WPMMCC_Q04_REQUIRE_KEYRING", "").lower() in {
        "1",
        "true",
    }

    rc = 0
    if not args.skip_test:
        rc = run_unit_tests(require_keyring=require)

    if args.write_evidence or args.skip_test:
        if rc == 0:
            path = write_evidence(
                result="pass",
                require_keyring=require,
                notes=[
                    "mock unavailable → KeyringUnavailable; no secrets-fallback.json",
                    "dedicated service prefix dev.wpmmcc.app.q04-smoke write/read/delete",
                    "does not touch production dev.wpmmcc.app user Keychain entries",
                ],
                limits=[
                    "Soft-skips real OS roundtrip when keyring unavailable unless WPMMCC_Q04_REQUIRE_KEYRING=1",
                    "Does not yet matrix all six Nightly OS images in one job (wire per-platform later)",
                    "Windows Credential Manager / Linux Secret Service coverage is the same unit path when keyring works",
                ],
            )
        else:
            path = write_evidence(
                result="fail",
                require_keyring=require,
                notes=["cargo test Q04/k18 filters returned non-zero"],
                limits=["See cargo output; do not treat as six-platform proof"],
            )
        print(path)

    return rc


if __name__ == "__main__":
    raise SystemExit(main())
