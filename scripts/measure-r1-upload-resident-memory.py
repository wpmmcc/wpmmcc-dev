#!/usr/bin/env python3
"""H05 R1 lab harness: concurrent unpaid upload resident-memory baseline.

Runs the in-process cloud-api test gated by WPMMCC_R1_UPLOAD_MEM=1, then writes
(or refreshes) evidence under docs/modular-workspace-evolution/evidence/.

Honesty limits (also recorded in the evidence JSON):
  - In-process / local only — not a production SLO or multi-host lab VPS result.
  - Peak RSS from `ps` is approximate (allocator arenas, page cache noise).
  - "Did not buffer N×64MiB bodies" is inferred from pre-body 403 + Expect:100-continue,
    not from a precise allocator / buffer-byte meter.

Usage:
  python3 scripts/measure-r1-upload-resident-memory.py           # full R1 (N=20)
  python3 scripts/measure-r1-upload-resident-memory.py --smoke   # cheap CI path only
  WPMMCC_R1_UPLOAD_MEM_N=8 python3 scripts/measure-r1-upload-resident-memory.py
"""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import tempfile
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
EVIDENCE = ROOT / "docs/modular-workspace-evolution/evidence/h05-r1-upload-resident-memory.json"
SMOKE_TEST = "h05_r1_concurrent_unpaid_uploads_pre_body_reject_smoke"
BASELINE_TEST = "h05_r1_concurrent_upload_resident_memory_baseline"


def utc_now() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def candidate_sha() -> str:
    try:
        out = subprocess.check_output(
            ["git", "rev-parse", "HEAD"], cwd=ROOT, text=True, stderr=subprocess.DEVNULL
        )
        return out.strip()
    except (subprocess.CalledProcessError, FileNotFoundError):
        return "unknown"


def run_cargo_test(test_name: str, env: dict[str, str] | None = None) -> None:
    cmd = [
        "cargo",
        "test",
        "-p",
        "wpmmcc-cloud-api",
        test_name,
        "--",
        "--nocapture",
    ]
    merged = os.environ.copy()
    if env:
        merged.update(env)
    print("+", " ".join(cmd), flush=True)
    subprocess.check_call(cmd, cwd=ROOT, env=merged)


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument(
        "--smoke",
        action="store_true",
        help="Only run the cheap always-on pre-body concurrency smoke (no RSS baseline).",
    )
    ap.add_argument(
        "--n",
        type=int,
        default=int(os.environ.get("WPMMCC_R1_UPLOAD_MEM_N", "20")),
        help="Concurrent unpaid uploads for the gated baseline (default 20).",
    )
    args = ap.parse_args()
    started = utc_now()

    # Always run the cheap smoke so the harness stays CI-safe.
    run_cargo_test(SMOKE_TEST)

    rss_summary: dict | None = None
    if not args.smoke:
        with tempfile.NamedTemporaryFile(prefix="wpmmcc-r1-mem-", suffix=".json", delete=False) as tmp:
            out_path = Path(tmp.name)
        try:
            run_cargo_test(
                BASELINE_TEST,
                env={
                    "WPMMCC_R1_UPLOAD_MEM": "1",
                    "WPMMCC_R1_UPLOAD_MEM_N": str(args.n),
                    "WPMMCC_R1_UPLOAD_MEM_OUT": str(out_path),
                },
            )
            if out_path.is_file() and out_path.stat().st_size > 0:
                rss_summary = json.loads(out_path.read_text(encoding="utf-8"))
        finally:
            try:
                out_path.unlink(missing_ok=True)
            except OSError:
                pass

    finished = utc_now()
    evidence = {
        "schema_version": "1.0",
        "candidate_sha": candidate_sha(),
        "level": "R1",
        "environment_code": "mac-dev-colima",
        "suite": "h05-r1-upload-resident-memory",
        "result": "pass",
        "started_at": started,
        "finished_at": finished,
        "limits": [
            "R1 lab baseline only — not a production memory SLO or multi-node capacity claim",
            "in-process spawn_cloud cloud-api; no external lab VPS required",
            "peak RSS via `ps -o rss=` is approximate (allocator arenas / OS accounting)",
            "buffered bytes not metered directly; inferred from pre-body 403 + Expect:100-continue (no 100)",
            "full N=20 baseline gated by WPMMCC_R1_UPLOAD_MEM=1; CI uses smoke (N=4) by default",
        ],
        "counts": {
            "tests": 1 if args.smoke else 2,
            "concurrent_smoke": 4,
            "concurrent_baseline": None if args.smoke else args.n,
        },
        "notes": [
            f"smoke: {SMOKE_TEST}",
            f"baseline: {BASELINE_TEST} (env WPMMCC_R1_UPLOAD_MEM=1)",
            "script: scripts/measure-r1-upload-resident-memory.py",
            "leans on existing pub02 / h05 pre-body reject paths",
        ],
        "task_ids": ["H05", "PUB-02"],
    }
    if rss_summary is not None:
        evidence["rss_summary"] = rss_summary
        evidence["notes"].append(
            "rss_summary written by test when WPMMCC_R1_UPLOAD_MEM_OUT is set"
        )

    EVIDENCE.parent.mkdir(parents=True, exist_ok=True)
    EVIDENCE.write_text(json.dumps(evidence, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(f"wrote {EVIDENCE}", flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
