#!/usr/bin/env python3
"""Orchestrate product QA by user-flow / business-line dependency order.

See docs/product-qa-business-line-test-map.md and docs/user-operation-business-lines.md.

P1 requires a desktop binary built with `--features ui-e2e` (or debug). Plain
release builds reject `--ui-e2e` with exit 2 after GAP-FLOW-02.

Examples:
  cargo build -p wpmmcc-desktop --release --features ui-e2e
  python3 scripts/run-product-qa-flow.py --list
  python3 scripts/run-product-qa-flow.py --dry-run
  python3 scripts/run-product-qa-flow.py --bin-dir target/release
  python3 scripts/run-product-qa-flow.py --suite free-local --skip-containers
  python3 scripts/run-product-qa-flow.py --from P7 --bin-dir target/release
  python3 scripts/run-product-qa-flow.py --include-safety-net --bin-dir target/release
"""
from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import time
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
REPORT_PATH = ROOT / "docs" / "local-product-qa-flow-report.json"

# Canonical business-line ids covered by this orchestrator (L01–L14).
ALL_LINES = [f"L{i:02d}" for i in range(1, 15)]


@dataclass
class Step:
    id: str
    title: str
    lines: list[str]
    argv: list[str]
    optional: bool = False
    skip_if: str | None = None  # "no_docker" | "no_portal" | "no_api"


@dataclass
class Phase:
    id: str
    title: str
    lines: list[str]
    depends_on: list[str]
    steps: list[Step] = field(default_factory=list)


def log(msg: str) -> None:
    print(f"[{time.strftime('%H:%M:%S')}] {msg}", flush=True)


def http_ok(url: str, timeout: float = 3.0) -> bool:
    try:
        with urllib.request.urlopen(url, timeout=timeout) as resp:
            if resp.status != 200:
                return False
            if url.rstrip("/").endswith("health"):
                body = json.loads(resp.read().decode() or "{}")
                return bool(body.get("ok"))
            return True
    except Exception:
        return False


def docker_ok() -> bool:
    try:
        p = subprocess.run(
            ["docker", "info"],
            capture_output=True,
            timeout=20,
            check=False,
        )
        return p.returncode == 0
    except Exception:
        return False


def build_phases(
    bin_dir: Path,
    keep: bool,
    skip_containers: bool,
    include_safety_net: bool,
) -> list[Phase]:
    cli = str(bin_dir / "wpmmcc-dev")
    desktop = str(bin_dir / "wpmmcc-desktop")
    scripts = ROOT / "scripts"
    work_root = str(Path.home() / "wpmmcc-projects-product-qa-deep")
    keep_flag = ["--keep"] if keep else []

    phases: list[Phase] = [
        Phase(
            id="P0",
            title="预检：本机栈健康",
            lines=[],
            depends_on=[],
            steps=[
                # Built-in probes: always PASS/FAIL (never skip_if) so preflight is honest.
                Step("P0.api", "cloud-api /health", [], []),
                Step("P0.portal", "portal HTTP", [], []),
            ],
        ),
    ]

    if include_safety_net:
        phases.append(
            Phase(
                id="P0b",
                title="可选安全网（旧 B1：6platform）",
                lines=[],
                depends_on=["P0"],
                steps=[
                    Step(
                        "P0b.plat6",
                        "verify-6platform-runner",
                        [],
                        [
                            sys.executable,
                            str(scripts / "verify-6platform-runner.py"),
                            "--bin-dir",
                            str(bin_dir),
                        ],
                        optional=True,
                    ),
                ],
            )
        )

    phases.extend(
        [
            Phase(
                id="P1",
                title="壳层与本机（L14 · L02）",
                lines=["L14", "L02"],
                depends_on=["P0"],
                steps=[
                    Step(
                        "P1.native",
                        "native-window e2e（导航/设置）",
                        ["L14", "L02"],
                    [
                        sys.executable,
                        str(scripts / "run-native-window-e2e.py"),
                        "--binary",
                        desktop,
                        "--profile",
                        "product-qa-flow-native",
                        "--timeout",
                        "120",
                    ],
                    ),
                ],
            ),
            Phase(
                id="P2",
                title="立项开箱（L01 × 六画像）",
                lines=["L01"],
                depends_on=["P1"],
                steps=[
                    Step(
                        "P2.matrix",
                        "profile matrix 创建/status（不含重容器）",
                        ["L01"],
                        [
                            sys.executable,
                            str(scripts / "run-product-qa-profile-matrix.py"),
                            "--cli",
                            cli,
                            "--desktop",
                            desktop,
                            *keep_flag,
                        ],
                    ),
                ],
            ),
            Phase(
                id="P3",
                title="Agent / MCP（L08）",
                lines=["L08"],
                depends_on=["P2"],
                steps=[
                    Step(
                        "P3.mcp",
                        "MCP full e2e",
                        ["L08"],
                        [
                            sys.executable,
                            str(scripts / "run-mcp-full-e2e.py"),
                            "--target-dir",
                            str(bin_dir),
                            "--profile",
                            "product-qa-flow-mcp",
                        ],
                    ),
                    Step(
                        "P3.cursor",
                        "Cursor MCP 冷启动证据（若已有报告）",
                        ["L08"],
                        [],
                        optional=True,
                    ),
                ],
            ),
            Phase(
                id="P4",
                title="规范·看板·缺陷·L3（L04 L05 L07 L09）+ 交付（L10／原 P6 并入）",
                lines=["L04", "L05", "L07", "L09", "L10"],
                depends_on=["P2", "P3"],
                steps=[
                    Step(
                        "P4.beginner",
                        "beginner workflow --no-containers",
                        ["L04", "L05", "L07", "L09", "L10"],
                        [
                            sys.executable,
                            str(scripts / "verify-beginner-workflow-e2e.py"),
                            "--bin-dir",
                            str(bin_dir),
                            "--profile",
                            "product-qa-flow-beginner",
                            "--no-containers",
                            "--json",
                        ],
                    ),
                ],
            ),
            Phase(
                id="P5",
                title="环境·验收（L03 L06 × 六画像）",
                lines=["L03", "L06"],
                depends_on=["P2"],
                steps=[
                    (
                        Step(
                            "P5.matrix-env",
                            "profile matrix --with-env-up（--skip-containers）",
                            ["L03", "L06"],
                            [
                                sys.executable,
                                str(scripts / "run-product-qa-profile-matrix.py"),
                                "--cli",
                                cli,
                                "--desktop",
                                desktop,
                                "--with-env-up",
                                *keep_flag,
                            ],
                        )
                        if skip_containers
                        else Step(
                            "P5.containers",
                            "六画像真实容器深测",
                            ["L03", "L06"],
                            [
                                sys.executable,
                                str(scripts / "verify-all-profile-containers.py"),
                                "--cli",
                                cli,
                                "--desktop",
                                desktop,
                                "--work-root",
                                work_root,
                                "--profile",
                                "product-qa-deep",
                                "--keep",
                            ],
                            skip_if="no_docker",
                        )
                    ),
                ],
            ),
            Phase(
                id="P7",
                title="账号计费（L11：桌面登录态 + 官网表单）",
                lines=["L11"],
                depends_on=["P0"],
                steps=[
                # Optional API/CLI membership probe — not counted as portal form coverage.
                Step(
                    "P7.membership",
                    "membership API/CLI 隔离（非前端表单；frontend-lines 可忽略）",
                    ["L11"],
                    [
                        sys.executable,
                        str(scripts / "run-local-membership-scenario-e2e.py"),
                        "--cloud",
                        str(bin_dir / "wpmmcc-cloud-api"),
                        "--cli",
                        cli,
                        "--desktop",
                        desktop,
                        *keep_flag,
                    ],
                    skip_if="no_docker",
                    optional=True,
                ),
                # Portal CDP self-boots cloud-api; real Chrome form clicks (not API substitutes).
                Step(
                    "P7.portal",
                    "portal Chrome CDP 真表单（Account/Billing/Templates/Shared/Admin/Legal/重置/踢会话/退款）",
                    ["L11", "L01", "L12", "L13", "L14"],
                    [
                        sys.executable,
                        str(scripts / "run-web-portal-browser-e2e.py"),
                        "--target-dir",
                        str(bin_dir),
                        "--dist-dir",
                        str(ROOT / "apps" / "web-portal" / "dist"),
                    ],
                ),
                ],
            ),
            Phase(
                id="P8",
                title="共享协同深测（L12）",
                lines=["L12"],
                depends_on=["P7"],
                steps=[
                    Step(
                        "P8.collab",
                        "collab deep pack/apply/assist/relay",
                        ["L12"],
                        [
                            sys.executable,
                            str(scripts / "run-product-qa-collab-deep.py"),
                            "--cli",
                            cli,
                            "--desktop",
                            desktop,
                            "--relay",
                            str(bin_dir / "wpmmcc-relay-server"),
                            "--cloud",
                            str(bin_dir / "wpmmcc-cloud-api"),
                            *keep_flag,
                        ],
                    ),
                ],
            ),
            Phase(
                id="P9",
                title="运营后台已含于 P7.portal（L13）；此处作显式标记",
                lines=["L13"],
                depends_on=["P7"],
                steps=[
                    Step(
                        "P9.mark",
                        "L13 覆盖声明（portal e2e AdminConsole）",
                        ["L13"],
                        [],
                        optional=True,
                    ),
                ],
            ),
            Phase(
                id="PGaps",
                title="核心产品缺口（Fit / Skills / 黄金 demo / recovery）",
                lines=["L02", "L03", "L08"],
                depends_on=[],
                steps=[
                    Step(
                        "PGaps.core",
                        "verify-core-product-gaps-e2e",
                        ["L02", "L03", "L08"],
                        [
                            sys.executable,
                            str(scripts / "verify-core-product-gaps-e2e.py"),
                            "--bin-dir",
                            str(bin_dir),
                        ],
                    ),
                ],
            ),
        ]
    )
    return phases


# Suite presets. Note: L10 (交付) is folded into P4 — there is no separate P6 phase id.
SUITES: dict[str, list[str]] = {
    "full": ["P0", "P1", "P2", "P3", "P4", "P5", "P7", "P8", "P9"],
    "free-local": ["P0", "P1", "P2", "P3", "P4", "P5"],
    "paid-collab": ["P0", "P7", "P8"],
    "portal-ops": ["P0", "P7", "P9"],
    "containers": ["P0", "P2", "P5"],
    # Frontend-first: shell UI + portal form CDP (skip heavy containers/CLI packs)
    "frontend-lines": ["P0", "P1", "P7", "P9"],
    # CI Fast: orchestrator + Fit/Skills/demo/recovery gaps (no portal preflight / no desktop).
    "ci-smoke": ["PGaps"],
}


def select_phases(
    all_phases: list[Phase],
    suite: str,
    only: str | None,
    from_id: str | None,
    include_safety_net: bool,
) -> list[Phase]:
    by_id = {p.id: p for p in all_phases}
    if only:
        if only not in by_id:
            raise SystemExit(f"unknown phase {only}; known={[p.id for p in all_phases]}")
        return [by_id[only]]
    order = list(SUITES.get(suite) or [])
    if not order:
        raise SystemExit(f"unknown suite {suite}; choose {list(SUITES)}")
    if include_safety_net and "P0b" in by_id and "P0b" not in order:
        # Insert after P0 when present in suite.
        if "P0" in order:
            order.insert(order.index("P0") + 1, "P0b")
        else:
            order.insert(0, "P0b")
    if from_id:
        if from_id not in order:
            raise SystemExit(f"--from {from_id} not in suite {suite} order {order}")
        order = order[order.index(from_id) :]
    return [by_id[i] for i in order if i in by_id]


def aggregate_by_line(phases_rec: list[dict[str, Any]]) -> dict[str, dict[str, Any]]:
    """Map each Lxx across declaring steps.

    Rule: FAIL wins; else any PASS; else any DRY_RUN; else SKIP; else UNCOVERED.
    A gated sibling SKIP must not hide coverage from another step on the same line.
    """
    out: dict[str, dict[str, Any]] = {
        line: {"status": None, "steps": [], "statuses": []} for line in ALL_LINES
    }
    for phase in phases_rec:
        for step in phase.get("steps") or []:
            for line in step.get("lines") or []:
                if line not in out:
                    out[line] = {"status": None, "steps": [], "statuses": []}
                out[line]["steps"].append(step["id"])
                out[line]["statuses"].append(step.get("status") or "SKIP")
    for line, rec in out.items():
        sts = set(rec.pop("statuses"))
        if not sts:
            rec["status"] = "UNCOVERED"
        elif "FAIL" in sts:
            rec["status"] = "FAIL"
        elif "PASS" in sts:
            rec["status"] = "PASS"
        elif "DRY_RUN" in sts:
            rec["status"] = "DRY_RUN"
        elif "SKIP" in sts:
            rec["status"] = "SKIP"
        else:
            rec["status"] = "UNCOVERED"
    return out


def run_step(
    step: Step,
    *,
    dry_run: bool,
    api: str,
    portal: str,
    have_docker: bool,
    have_api: bool,
    have_portal: bool,
) -> dict[str, Any]:
    started = time.time()
    result: dict[str, Any] = {
        "id": step.id,
        "title": step.title,
        "lines": step.lines,
        "optional": step.optional,
        "status": "SKIP",
        "detail": "",
        "duration_sec": 0.0,
        "argv": step.argv,
    }

    if step.skip_if == "no_docker" and not have_docker:
        result["detail"] = "docker unavailable / --skip-containers"
        result["duration_sec"] = round(time.time() - started, 3)
        return result
    if step.skip_if == "no_api" and not have_api:
        result["detail"] = f"API not healthy: {api}"
        result["duration_sec"] = round(time.time() - started, 3)
        return result
    if step.skip_if == "no_portal" and not have_portal:
        result["detail"] = f"portal not reachable: {portal}"
        result["duration_sec"] = round(time.time() - started, 3)
        return result

    # Built-in probes
    if step.id == "P0.api":
        ok = have_api
        result["status"] = "PASS" if ok else "FAIL"
        result["detail"] = api
        result["duration_sec"] = round(time.time() - started, 3)
        return result
    if step.id == "P0.portal":
        ok = have_portal
        result["status"] = "PASS" if ok else "FAIL"
        result["detail"] = portal
        result["duration_sec"] = round(time.time() - started, 3)
        return result
    if step.id == "P3.cursor":
        evidence = ROOT / "docs" / "local-product-qa-cursor-mcp.json"
        if evidence.is_file():
            try:
                data = json.loads(evidence.read_text(encoding="utf-8"))
                ok = bool(data.get("ok"))
                result["status"] = "PASS" if ok else "FAIL"
                result["detail"] = str(evidence)
            except Exception as e:
                result["status"] = "FAIL"
                result["detail"] = str(e)
        else:
            result["status"] = "SKIP"
            result["detail"] = "no cursor MCP evidence yet; run agent mcp coldstart separately"
        result["duration_sec"] = round(time.time() - started, 3)
        return result
    if step.id == "P9.mark":
        result["status"] = "PASS"
        result["detail"] = "covered by P7.portal AdminConsolePanel"
        result["duration_sec"] = round(time.time() - started, 3)
        return result

    if not step.argv:
        result["status"] = "SKIP"
        result["detail"] = "no argv"
        result["duration_sec"] = round(time.time() - started, 3)
        return result

    if dry_run:
        result["status"] = "DRY_RUN"
        result["detail"] = " ".join(step.argv)
        result["duration_sec"] = round(time.time() - started, 3)
        return result

    log(f"RUN {step.id}: {' '.join(step.argv)}")
    env = os.environ.copy()
    env["HOME"] = str(Path.home())
    env["WPMMCC_ALLOW_LOCAL_API_URL"] = "1"
    env["WPMMCC_SECRET_BACKEND"] = env.get("WPMMCC_SECRET_BACKEND", "file")
    for k in ("XDG_CONFIG_HOME", "XDG_DATA_HOME", "XDG_CACHE_HOME"):
        env.pop(k, None)
    try:
        proc = subprocess.run(
            step.argv,
            cwd=str(ROOT),
            env=env,
            capture_output=True,
            text=True,
            timeout=None,
        )
        out = ((proc.stdout or "") + (proc.stderr or ""))[-4000:]
        if proc.returncode == 0:
            result["status"] = "PASS"
            result["detail"] = out[-500:] if out else "exit 0"
        else:
            result["status"] = "FAIL"
            result["detail"] = f"exit={proc.returncode}\n{out[-1500:]}"
    except subprocess.TimeoutExpired as e:
        result["status"] = "FAIL"
        result["detail"] = f"timeout: {e}"
    except Exception as e:
        result["status"] = "FAIL"
        result["detail"] = str(e)

    result["duration_sec"] = round(time.time() - started, 3)
    return result


def print_list(phases: list[Phase]) -> None:
    print("phase\tlines\tdepends\tsteps")
    for p in phases:
        steps = ",".join(s.id for s in p.steps)
        print(f"{p.id}\t{','.join(p.lines) or '-'}\t{','.join(p.depends_on) or '-'}\t{steps}")


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--bin-dir", type=Path, default=ROOT / "target" / "release")
    ap.add_argument("--api", default="http://127.0.0.1:8787")
    ap.add_argument("--portal", default="http://127.0.0.1:5180")
    ap.add_argument("--suite", default="full", choices=sorted(SUITES.keys()))
    ap.add_argument("--from", dest="from_id", default=None, help="Start from phase id, e.g. P7")
    ap.add_argument("--only", default=None, help="Run a single phase id")
    ap.add_argument("--dry-run", action="store_true")
    ap.add_argument("--list", action="store_true", help="Print selected phase plan and exit")
    ap.add_argument("--keep", action="store_true")
    ap.add_argument(
        "--skip-containers",
        action="store_true",
        help="Use matrix --with-env-up instead of live OCI deep verify",
    )
    ap.add_argument(
        "--include-safety-net",
        action="store_true",
        help="Insert optional P0b (verify-6platform-runner) after P0",
    )
    ap.add_argument("--report", type=Path, default=REPORT_PATH)
    args = ap.parse_args()

    bin_dir: Path = args.bin_dir
    if not args.dry_run and not args.list:
        required = ["wpmmcc-dev"]
        # Shell/native + portal suites need the desktop binary; ci-smoke is CLI/MCP only.
        if args.suite != "ci-smoke":
            required.append("wpmmcc-desktop")
        for name in required:
            if not (bin_dir / name).is_file():
                print(f"missing binary: {bin_dir / name}", file=sys.stderr)
                return 2

    os.environ["HOME"] = str(Path.home().resolve())
    have_api = http_ok(f"{args.api.rstrip('/')}/health")
    have_portal = http_ok(args.portal.rstrip("/") + "/")
    have_docker = False if args.skip_containers else docker_ok()

    all_phases = build_phases(
        bin_dir,
        args.keep,
        args.skip_containers,
        args.include_safety_net,
    )
    phases = select_phases(
        all_phases, args.suite, args.only, args.from_id, args.include_safety_net
    )

    if args.list:
        print(
            f"# suite={args.suite} api={'OK' if have_api else 'DOWN'} "
            f"portal={'OK' if have_portal else 'DOWN'} docker={'OK' if have_docker else 'SKIP/DOWN'}"
        )
        print_list(phases)
        return 0

    log(
        f"suite={args.suite} phases={[p.id for p in phases]} "
        f"api={'OK' if have_api else 'DOWN'} portal={'OK' if have_portal else 'DOWN'} "
        f"docker={'OK' if have_docker else 'SKIP/DOWN'} dry_run={args.dry_run}"
    )

    report: dict[str, Any] = {
        "ok": True,
        "suite": args.suite,
        "started_at": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
        "api": args.api,
        "portal": args.portal,
        "bin_dir": str(bin_dir),
        "map_doc": "docs/product-qa-business-line-test-map.md",
        "preflight": {
            "api_ok": have_api,
            "portal_ok": have_portal,
            "docker_ok": have_docker,
        },
        "phases": [],
        "by_line": {},
        "passed": 0,
        "failed": 0,
        "skipped": 0,
    }

    for phase in phases:
        log(f"=== {phase.id} {phase.title} lines={phase.lines} ===")
        phase_rec: dict[str, Any] = {
            "id": phase.id,
            "title": phase.title,
            "lines": phase.lines,
            "depends_on": phase.depends_on,
            "steps": [],
        }
        for step in phase.steps:
            if args.suite == "frontend-lines" and step.id == "P7.membership":
                log(f"  SKIP: {step.id} — frontend-lines 只用 Chrome/桌面表单，跳过 API membership")
                phase_rec["steps"].append(
                    {
                        "id": step.id,
                        "title": step.title,
                        "lines": step.lines,
                        "optional": True,
                        "status": "SKIP",
                        "detail": "frontend-lines skips API membership",
                        "duration_sec": 0.0,
                        "argv": step.argv,
                    }
                )
                report["skipped"] += 1
                continue
            rec = run_step(
                step,
                dry_run=args.dry_run,
                api=args.api,
                portal=args.portal,
                have_docker=have_docker,
                have_api=have_api,
                have_portal=have_portal,
            )
            phase_rec["steps"].append(rec)
            st = rec["status"]
            log(f"  {st}: {step.id} — {step.title} ({rec['duration_sec']}s)")
            if st == "PASS" or st == "DRY_RUN":
                report["passed"] += 1
            elif st == "FAIL":
                report["failed"] += 1
                # Optional steps failing do not tank overall ok unless non-optional.
                if not step.optional:
                    report["ok"] = False
            else:
                report["skipped"] += 1
        report["phases"].append(phase_rec)

    report["by_line"] = aggregate_by_line(report["phases"])
    uncovered = [k for k, v in report["by_line"].items() if v["status"] == "UNCOVERED"]
    report["uncovered_lines"] = uncovered

    report["finished_at"] = time.strftime("%Y-%m-%dT%H:%M:%S%z")
    args.report.parent.mkdir(parents=True, exist_ok=True)
    args.report.write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    log(
        f"Wrote {args.report} ok={report['ok']} "
        f"pass={report['passed']} fail={report['failed']} skip={report['skipped']} "
        f"uncovered={uncovered or 'none'}"
    )
    # Soft tip when stack is down
    if not have_api or not have_portal:
        log(
            "TIP: start local stack (API :8787 + portal :5180) before full/paid/portal suites; "
            "P7.portal and P7.membership start their own API; P7.membership needs local Docker."
        )
    return 0 if report["ok"] or args.dry_run else 1


if __name__ == "__main__":
    raise SystemExit(main())
