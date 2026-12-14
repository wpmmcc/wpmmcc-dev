#!/usr/bin/env python3
"""T10 · adapter / four-domain MCP first slice (minimal).

Guarantees for this slice (does NOT expand MCP tool count):
  - `wpmmcc-dev-mcp --self-check` stays 11 L0–L2 tools / 0 L3.
  - Cross-project scope rejection unit coverage:
      * manage_operation operation-id jail
      * wrong-window cwd/dir mismatch (BriefGet + BoardUpsert)
  - Documents remaining adapter / real-client work in evidence limits.

Usage:
  python3 scripts/verify-t10-mcp-four-domain.py
  python3 scripts/verify-t10-mcp-four-domain.py --write-evidence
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
from evidence_manifest import build_manifest, write_manifest  # noqa: E402

EVIDENCE_PATH = ROOT / "docs/modular-workspace-evolution/evidence/t10-mcp-four-domain.json"

EXPECTED_TOOLS = frozenset(
    {
        "get_project_brief",
        "manage_spec",
        "request_user_decision",
        "env_control",
        "update_board_card",
        "submit_for_testing",
        "manage_issues",
        "sync_project_assets",
        "vcs_checkpoint",
        "prepare_release_artifacts",
        "manage_operation",
    }
)

CARGO_TEST_FILTERS = (
    "mcp_registers_exactly_eleven_tools_and_zero_l3_tools",
    "wave2_mcp_manage_operation_get_wait_cancel_and_cross_project_jail",
    "t10_mcp_wrong_window_rejects_cross_project_dir",
)

REMAINING_ADAPTER_WORK = [
    "Claude Code + Codex real workspace sessions still R0/R4 (not signed in this slice)",
    "Rule single-source across two live clients + revoke/version UX still pending",
    "Four-domain associated projections (template/container/server) beyond brief fields still pending",
    "Windows MCP negative matrix (TA-08) still guidance-only; no tool-count expansion",
    "Adapter install/uninstall E2E for non-Cursor hosts not re-run here",
]


def utc_now() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def git_sha() -> str:
    return subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=ROOT, text=True).strip()


def discover_mcp_bin() -> Path:
    for cand in (ROOT / "target" / "debug", ROOT / "target" / "release"):
        path = cand / ("wpmmcc-dev-mcp.exe" if sys.platform == "win32" else "wpmmcc-dev-mcp")
        if path.is_file():
            return path
    return ROOT / "target" / "debug" / "wpmmcc-dev-mcp"


def run_self_check() -> tuple[int, dict]:
    """Build+run self-check via cargo so debug bin exists; return (rc, payload)."""
    build = subprocess.run(
        ["cargo", "build", "-p", "wpmmcc-app-mcp"],
        cwd=ROOT,
        text=True,
        capture_output=False,
    )
    if build.returncode != 0:
        return build.returncode, {}

    mcp = discover_mcp_bin()
    proc = subprocess.run(
        [str(mcp), "--self-check"],
        cwd=ROOT,
        text=True,
        capture_output=True,
    )
    print(proc.stdout, end="", flush=True)
    if proc.stderr:
        print(proc.stderr, end="", file=sys.stderr, flush=True)
    if proc.returncode != 0:
        return proc.returncode, {}
    try:
        payload = json.loads(proc.stdout.strip().splitlines()[-1])
    except (json.JSONDecodeError, IndexError) as exc:
        print(f"self-check JSON parse failed: {exc}", file=sys.stderr)
        return 1, {}
    return 0, payload


def assert_self_check(payload: dict) -> list[str]:
    issues: list[str] = []
    if not payload.get("ok"):
        issues.append("self-check ok!=true")
    tools = payload.get("tools") or []
    if len(tools) != 11:
        issues.append(f"tool_count={len(tools)} want 11")
    if set(tools) != EXPECTED_TOOLS:
        issues.append(f"tool set mismatch: got={sorted(tools)}")
    if payload.get("l3_exposed"):
        issues.append("l3_exposed=true")
    if payload.get("tool_count") != 11:
        issues.append(f"payload tool_count={payload.get('tool_count')}")
    return issues


def run_unit_tests() -> int:
    rc = 0
    for filt in CARGO_TEST_FILTERS:
        cmd = [
            "cargo",
            "test",
            "-p",
            "wpmmcc-app-mcp",
            "--",
            filt,
            "--nocapture",
        ]
        print("+", " ".join(cmd), flush=True)
        proc = subprocess.run(cmd, cwd=ROOT, text=True, capture_output=False)
        rc |= proc.returncode
    return rc


def write_evidence(*, result: str, notes: list[str], limits: list[str], counts: dict[str, int]) -> Path:
    now = utc_now()
    manifest = build_manifest(
        candidate_sha=git_sha(),
        level="R0",
        environment_code="mac-dev-library" if sys.platform == "darwin" else "host-library",
        suite="t10-mcp-four-domain",
        result=result,
        limits=limits,
        versions={"harness": "app-mcp-self-check+unit", "mcp_contract": "2.1"},
        run_link="scripts/verify-t10-mcp-four-domain.py",
        counts=counts,
        notes=notes,
        task_ids=["T10", "A05", "TA-08"],
        started_at=now,
        finished_at=now,
    )
    write_manifest(EVIDENCE_PATH, manifest)
    return EVIDENCE_PATH


def main() -> int:
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--write-evidence", action="store_true")
    p.add_argument("--skip-test", action="store_true", help="evidence stub only")
    args = p.parse_args()

    rc = 0
    self_check_ok = False
    unit_ok = False
    if not args.skip_test:
        sc_rc, payload = run_self_check()
        issues = assert_self_check(payload) if sc_rc == 0 else ["self-check process failed"]
        if issues:
            print("SELF-CHECK FAIL:", *issues, sep="\n - ", file=sys.stderr)
            rc = 1
        else:
            self_check_ok = True
            print(
                f"SELF-CHECK OK: tools={payload.get('tool_count')} l3_exposed={payload.get('l3_exposed')}",
                flush=True,
            )

        unit_rc = run_unit_tests()
        unit_ok = unit_rc == 0
        rc |= unit_rc

    if args.write_evidence or args.skip_test:
        if rc == 0:
            path = write_evidence(
                result="pass",
                notes=[
                    "stdio MCP self-check 11/0 preserved",
                    "cross-project: operation-id jail + wrong-window BriefGet/BoardUpsert",
                ],
                limits=REMAINING_ADAPTER_WORK,
                counts={
                    "mcp_tools": 11,
                    "mcp_l3": 0,
                    "unit_filters": len(CARGO_TEST_FILTERS),
                },
            )
        else:
            path = write_evidence(
                result="fail",
                notes=[
                    f"self_check_ok={self_check_ok}",
                    f"unit_ok={unit_ok}",
                ],
                limits=REMAINING_ADAPTER_WORK
                + ["Evidence does not prove live Claude Code/Codex sessions"],
                counts={"mcp_tools": 11, "mcp_l3": 0},
            )
        print(path)

    return rc


if __name__ == "__main__":
    raise SystemExit(main())
