#!/usr/bin/env python3
"""Q07 operator matrix recorder (macOS P0 / Windows·ARM P1).

Writes a redaction-safe evidence manifest skeleton for local container demos.
Does not run the demos itself — operators fill timings after a controlled run.

Example:
  python3 scripts/operator-matrix-q07.py init \\
    --machine mac-dev-colima --engine colima+docker-29.5.2 \\
    --suite a02-demo-lightweight --out docs/modular-workspace-evolution/evidence/
"""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
from evidence_manifest import build_manifest, check_manifest, write_manifest  # noqa: E402


def git_sha() -> str:
    return subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=ROOT, text=True).strip()


def cmd_init(args: argparse.Namespace) -> int:
    sha = args.candidate_sha or git_sha()
    now = datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")
    manifest = build_manifest(
        candidate_sha=sha,
        level="R0",
        environment_code=args.machine,
        suite=args.suite,
        result="blocked",
        limits=[
            "Operator matrix stub — fill timings after controlled run",
            "Does not prove CI Runner or signed release",
        ],
        versions={
            "engine": args.engine,
            "os": args.os or "unspecified",
            "arch": args.arch or "unspecified",
        },
        notes=[
            "Record: cold/hot cache, time-to-interactive, failure stage, port/volume ownership",
            "Do not parallel batch2∥beginner on one Mac (Q06)",
        ],
        task_ids=["Q07", "T05", "T06"],
        started_at=now,
        finished_at=now,
        counts={
            "runs_planned": args.runs,
            "runs_completed": 0,
            "failures": 0,
        },
    )
    out = Path(args.out)
    if out.is_dir():
        out = out / f"q07-{args.suite}.json"
    issues = check_manifest(manifest)
    if issues:
        print("rejected:", *issues, sep="\n- ", file=sys.stderr)
        return 1
    write_manifest(out, manifest)
    print(out)
    return 0


def main() -> int:
    p = argparse.ArgumentParser(description=__doc__)
    sub = p.add_subparsers(dest="cmd", required=True)
    init = sub.add_parser("init", help="create a blocked stub manifest for an operator run")
    init.add_argument("--machine", required=True, help="environment_code e.g. mac-dev-colima")
    init.add_argument("--engine", required=True, help="engine label e.g. colima+docker-29.5.2")
    init.add_argument("--suite", required=True, help="suite id e.g. a02-demo-lightweight")
    init.add_argument("--os", default=None)
    init.add_argument("--arch", default=None)
    init.add_argument("--runs", type=int, default=20)
    init.add_argument("--candidate-sha", default=None)
    init.add_argument("--out", default=str(ROOT / "docs/modular-workspace-evolution/evidence"))
    init.set_defaults(func=cmd_init)
    args = p.parse_args()
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
