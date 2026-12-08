#!/usr/bin/env python3
"""Automated verification for public-release gates EXCLUDING production signing (R04).

Covers engineering assertions for:
  R01/G0  Secret-Broker rules + MCP/tplpkg exclusion markers
  R02     Future SQLite Fail-Closed unit tests
  R03     Portal desktop download panel + manifest honesty
  R05     Cross-profile host port registry unit test
  R06     Issue↔card protocol fields present
  R07     Overwrite import restore-failure messaging
  R09     Ops cold-install runbook + build-portal-release.sh
  R11     asset.upsert expected_sha256 conflict (cargo test when available)
  F01–F06 Source/UI contract markers (QR, refresh semantics, visibility, logout copy)

Exit 0 only when all checks pass. Designed for local mock + CI Fast.
"""

from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


class Gate:
    def __init__(self) -> None:
        self.passed: list[str] = []
        self.failed: list[str] = []

    def ok(self, name: str, detail: str = "") -> None:
        msg = f"PASS  {name}" + (f" — {detail}" if detail else "")
        print(msg)
        self.passed.append(name)

    def fail(self, name: str, detail: str) -> None:
        msg = f"FAIL  {name} — {detail}"
        print(msg, file=sys.stderr)
        self.failed.append(name)

    def check(self, name: str, cond: bool, detail: str = "") -> None:
        if cond:
            self.ok(name, detail)
        else:
            self.fail(name, detail or "condition false")


def read(rel: str) -> str:
    return (ROOT / rel).read_text(encoding="utf-8")


def run_cargo_tests(filter_name: str, package: str) -> tuple[bool, str]:
    cmd = [
        "cargo",
        "test",
        "-p",
        package,
        "--lib",
        "--",
        filter_name,
        "--nocapture",
    ]
    proc = subprocess.run(
        cmd,
        cwd=ROOT,
        capture_output=True,
        text=True,
        timeout=600,
    )
    out = (proc.stdout or "") + "\n" + (proc.stderr or "")
    return proc.returncode == 0, out[-4000:]


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument(
        "--skip-cargo",
        action="store_true",
        help="Skip cargo test invocations (source/contract checks only)",
    )
    args = ap.parse_args()
    g = Gate()

    # --- R01 / G0 ---
    agents = read("AGENTS.md")
    g.check(
        "R01_secret_broker_rules",
        "Secret-Brokered remote deploy is allowed" in agents
        and "russh" in agents
        and "MCP" in agents,
        "AGENTS.md allows Secret-Broker, mentions russh/MCP boundary",
    )
    lib_pm = read("crates/pm-engine/src/lib.rs")
    g.check(
        "G0_tplpkg_excludes_remote_plan",
        "remote-plan.json" in lib_pm and "is_workspace_excluded" in lib_pm,
        "pack exclusion includes remote-plan/targets",
    )
    go_nogo = read("scripts/public-beta-go-nogo.py")
    g.check(
        "G0_go_nogo_remote_mcp_asserts",
        "Remote commands never expose L3 via MCP" in go_nogo
        and "tplpkg pack excludes remote-plan" in go_nogo,
    )

    # --- R02 / R05 cargo ---
    if not args.skip_cargo:
        ok, out = run_cargo_tests("r02_future", "wpmmcc-pm-engine")
        g.check("R02_future_schema_fail_closed", ok, out.splitlines()[-3] if out else "")
        ok, out = run_cargo_tests("r05_cross", "wpmmcc-pm-engine")
        g.check("R05_cross_profile_ports", ok, out.splitlines()[-3] if out else "")
        ok, out = run_cargo_tests("pack_excludes_project_scoped", "wpmmcc-pm-engine")
        g.check("G0_pack_excludes_unit", ok, out.splitlines()[-3] if out else "")
    else:
        g.ok("R02_R05_cargo", "skipped via --skip-cargo")

    # --- R03 / R09 Portal download ---
    panel = read("apps/web-portal/src/components/DesktopDownloadPanel.tsx")
    g.check(
        "R03_desktop_download_panel",
        'data-testid="desktop-download-panel"' in panel
        and "DESKTOP_ARTIFACTS_FALLBACK" in panel
        and "manifest.json" in panel,
    )
    app_tsx = read("apps/web-portal/src/App.tsx")
    g.check("R03_wired_in_app", "DesktopDownloadPanel" in app_tsx)
    manifest = json.loads(read("apps/web-portal/public/releases/manifest.json"))
    arts = manifest.get("artifacts") or []
    g.check(
        "R03_manifest_honest_unavailable",
        isinstance(arts, list)
        and len(arts) == 6
        and all(not a.get("available") for a in arts),
        f"version={manifest.get('version')}",
    )
    runbook = read("docs/ops-dr-runbook.md")
    g.check(
        "R09_cold_install_runbook",
        "空卷冷装" in runbook and "build-portal-release.sh" in runbook,
    )
    g.check(
        "R09_build_portal_script",
        (ROOT / "scripts/build-portal-release.sh").is_file(),
    )

    # --- R06 protocol + behavioral ---
    protocol = read("crates/protocol/src/lib.rs")
    g.check(
        "R06_issue_source_fields",
        "source_card_id" in protocol
        and "source_step" in protocol
        and "fix_baseline_commit" in protocol,
    )
    board = read("apps/desktop/src/components/BoardTab.tsx")
    g.check(
        "R06_board_report_step_issue",
        "handleReportChecklistIssue" in board and "source_card_id" in board,
    )
    cli_main = read("crates/app-cli/src/main.rs")
    g.check(
        "CLI_operation_manage_parity",
        "enum OperationSub" in cli_main
        and "ManageOperation" in cli_main
        and "AgentSub::Runs" in cli_main,
        "CLI must expose operation get/wait/cancel and agents runs",
    )
    if not args.skip_cargo:
        ok, out = run_cargo_tests(
            "r06_issue_resolve_clears_linked_checklist_step_ticks", "wpmmcc-core-bus"
        )
        if "0 filtered" in out and "0 passed" in out and "running 0 tests" in out:
            g.fail(
                "R06_issue_card_clear_unit",
                "missing test r06_issue_resolve_clears_linked_checklist_step_ticks",
            )
        else:
            g.check("R06_issue_card_clear_unit", ok, out.splitlines()[-5] if out else "")

    # --- R07 ---
    template = read("crates/pm-engine/src/template.rs")
    g.check(
        "R07_restore_failure_not_rolled_back",
        ("恢复失败" in template and "非已回滚" in template and "已回滚至安全快照" in template),
        "overwrite import distinguishes restore success vs failure",
    )
    if not args.skip_cargo:
        ok, out = run_cargo_tests("r07_overwrite_commit_failure", "wpmmcc-pm-engine")
        if "0 filtered" in out and "0 passed" in out and "running 0 tests" in out:
            g.fail(
                "R07_overwrite_message_unit",
                "missing r07_overwrite_commit_failure* tests",
            )
        else:
            g.check("R07_overwrite_message_unit", ok, out.splitlines()[-5] if out else "")
        g.check(
            "R07_overwrite_fs_injection",
            "r07_overwrite_commit_failure_fs_rollback_and_injected_restore_failure" in read(
                "crates/pm-engine/src/template.rs"
            ),
            "FS overwrite rollback + injected restore-failure unit must exist",
        )

    # --- R11 ---
    core = read("crates/core-bus/src/lib.rs")
    g.check(
        "R11_asset_expected_sha256",
        "expected_sha256" in core and "文档冲突" in core and "VersionConflict" in core,
    )
    if not args.skip_cargo:
        ok, out = run_cargo_tests("r11_asset_upsert_baseline_conflict", "wpmmcc-core-bus")
        if "0 filtered" in out and "0 passed" in out and "running 0 tests" in out:
            g.fail(
                "R11_asset_conflict_unit",
                "missing test r11_asset_upsert_baseline_conflict — must be added",
            )
        else:
            g.check("R11_asset_conflict_unit", ok, out.splitlines()[-5] if out else "")

    # --- F01–F06 ---
    billing = read("apps/web-portal/src/components/BillingPanel.tsx")
    portal_e2e = read("scripts/run-web-portal-browser-e2e.py")
    g.check("F01_local_qr_encode", 'from "qrcode"' in billing or "QRCode" in billing)
    g.check(
        "F01_portal_e2e_billing_panel",
        "BillingPanel" in portal_e2e and "sandbox" in portal_e2e.lower(),
    )
    g.check(
        "F02_refresh_dual_success",
        "ordersOk && portalOk" in billing and "已同步最新订单状态与账户配额" in billing,
    )
    g.check(
        "F02_portal_e2e_refresh_checkout",
        "refresh" in portal_e2e.lower() and "checkout" in portal_e2e.lower(),
    )
    g.check("F03_modal_order_status", "checkoutOrderStatus" in billing)
    g.check(
        "F03_portal_e2e_checkout_settle",
        "webhook" in portal_e2e.lower() and "order_id" in portal_e2e,
    )
    safety = read("apps/desktop/src/controllers/workspaceSafetyController.ts")
    g.check(
        "F04_validation_bound_to_package",
        "publishValidationAutoBound" in safety
        and "publishValidationBoundSha256" in safety,
    )
    g.check(
        "F04_portal_e2e_validation_fixture",
        "_validation_fixture" in portal_e2e and "validation_bundle" in portal_e2e,
    )
    overview = read("apps/desktop/src/components/OverviewTab.tsx")
    g.check(
        "UI_decision_create_and_assets",
        'command: "decision_create"' in overview and 'command: "asset_upsert"' in overview,
    )
    issues_ui = read("apps/desktop/src/components/IssuesAgentsTab.tsx")
    g.check(
        "UI_issue_claim_resolve",
        'command: "issue_claim"' in issues_ui and 'command: "issue_resolve"' in issues_ui,
    )
    board_ui = read("apps/desktop/src/components/BoardTab.tsx")
    g.check(
        "UI_test_submit",
        'command: "test_submit"' in board_ui,
    )
    remote_ui = read("apps/desktop/src/components/RemoteDeployPanel.tsx")
    g.check(
        "UI_remote_plan_propose",
        'command: "remote_plan_propose"' in remote_ui,
    )
    safety_tab = read("apps/desktop/src/components/WorkspaceSafetyTab.tsx")
    g.check(
        "UI_operations_queue",
        "listOperations" in safety_tab and "cancelOperation" in safety_tab,
    )
    g.check(
        "F05_visibility_designated_paid",
        'publishVisibility: "free_public" | "designated_paid"' in safety,
    )
    tab = read("apps/desktop/src/components/WorkspaceSafetyTab.tsx")
    g.check(
        "F05_ui_option_designated_paid",
        "designated_paid" in tab and 'value="private"' not in tab,
    )
    g.check(
        "F06_logout_copy_split",
        "本机已退出登录" in app_tsx and "已吊销当前官网会话" in app_tsx,
    )

    # --- G5 boundary: must NOT promise paid in free desktop copy ---
    arch21 = ROOT / "docs/architecture/21-paid-collab-separate-signoff.md"
    g.check("G5_separate_signoff_doc", arch21.is_file())

    print()
    print(f"Summary: {len(g.passed)} passed, {len(g.failed)} failed")
    if g.failed:
        print("Failed:", ", ".join(g.failed), file=sys.stderr)
        return 1
    print("RELEASE_GATES_NONSIGN_OK")
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except subprocess.TimeoutExpired as e:
        print(f"FAIL  cargo timeout: {e}", file=sys.stderr)
        raise SystemExit(2)
