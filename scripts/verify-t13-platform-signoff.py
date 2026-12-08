#!/usr/bin/env python3
"""T13 platform/signoff scaffolding (honest blocked until signed packs).

Does NOT claim six-platform signed install/upgrade/uninstall (ARCH-20 R4).
This harness:
  - Confirms H01–H04-gated third-party one-click unit tests pass.
  - Validates machine-checkable matrix: each of 6 platforms has
    cold_install / upgrade / uninstall ∈ {deferred, pass, fail}.
  - Keeps Portal /releases/manifest.json available=false while packs absent.
  - Refuses to write evidence result=pass unless every lifecycle step is
    pass AND matching pack files exist under public/releases (they do not today).
  - Documents: scripts/verify-6platform-runner.py (unsigned) ≠ T13 signoff.

Usage:
  python3 scripts/verify-t13-platform-signoff.py
  python3 scripts/verify-t13-platform-signoff.py --write-evidence
  python3 scripts/verify-t13-platform-signoff.py --skip-cargo
"""

from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
from evidence_manifest import build_manifest, write_manifest  # noqa: E402

EVIDENCE_PATH = ROOT / "docs/modular-workspace-evolution/evidence/t13-platform-signoff.json"
CHECKLIST_PATH = (
    ROOT / "docs/modular-workspace-evolution/evidence/t13-platform-signoff-checklist.md"
)
MATRIX_PATH = (
    ROOT / "docs/modular-workspace-evolution/t13/t13-platform-signoff-matrix.json"
)
MATRIX_SCHEMA_PATH = (
    ROOT
    / "docs/modular-workspace-evolution/t13/t13-platform-signoff-matrix.schema.json"
)
MANIFEST_PATH = ROOT / "apps/web-portal/public/releases/manifest.json"
MANIFEST_EXAMPLE_PATH = ROOT / "apps/web-portal/public/releases/manifest.example.json"
RELEASES_DIR = ROOT / "apps/web-portal/public/releases"
PANEL_PATH = ROOT / "apps/web-portal/src/components/DesktopDownloadPanel.tsx"
CANDIDATE_SHA = "02da5fae51cf666284c8adef53ca4ae936200a8f"

PLATFORM_IDS = (
    "win-x64",
    "win-arm64",
    "darwin-x64",
    "darwin-arm64",
    "linux-x64",
    "linux-arm64",
)

LIFECYCLE_KEYS = ("cold_install", "upgrade", "uninstall")
STATUS_ENUM = frozenset({"deferred", "pass", "fail"})

PACK_SUFFIXES = (".exe", ".dmg", ".deb", ".AppImage", ".msi")

EXPECTED_FILENAMES = {
    "win-x64": "wpmmcc-dev_win-x64.exe",
    "win-arm64": "wpmmcc-dev_win-arm64.exe",
    "darwin-x64": "wpmmcc-dev_darwin-x64.dmg",
    "darwin-arm64": "wpmmcc-dev_darwin-arm64.dmg",
    "linux-x64": "wpmmcc-dev_linux-x64.deb",
    "linux-arm64": "wpmmcc-dev_linux-arm64.deb",
}

CARGO_TEST_FILTERS = (
    "t13_third_party_one_click_disabled_by_default",
    "t13_refuse_community_template_one_click",
    "t13_official_demo_whitelist_still_allowed",
    "t13_third_party_origins_blocked_for_one_click",
    "t13_reject_community_template_one_click_via_demo_run",
)

H0X_EVIDENCE = (
    "h01-cli-trust-gate.json",
    "h02-trust-root-binding.json",
    "h03-compose-security.json",
    "h04-archive-path-normalize.json",
)


def utc_now() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def run_cargo_filters() -> int:
    """Run all T13 unit filters in one cargo invocation (substring match)."""
    cmd = [
        "cargo",
        "test",
        "-p",
        "wpmmcc-pm-engine",
        "--lib",
        "t13_",
        "--",
        "--nocapture",
    ]
    print("+", " ".join(cmd), flush=True)
    proc = subprocess.run(cmd, cwd=ROOT, text=True, capture_output=True)
    sys.stdout.write(proc.stdout or "")
    sys.stderr.write(proc.stderr or "")
    if proc.returncode != 0:
        return 1
    missing = [n for n in CARGO_TEST_FILTERS if f"{n}" not in (proc.stdout or "")]
    if missing:
        print("FAIL: expected tests not reported:", *missing, sep="\n - ", flush=True)
        return 1
    if "0 passed" in (proc.stdout or "") and "filtered out" in (proc.stdout or ""):
        if re.search(r"test result: ok\. 0 passed;", proc.stdout or ""):
            print("FAIL: cargo matched 0 t13_ tests", flush=True)
            return 1
    return 0


def check_checklist() -> list[str]:
    issues: list[str] = []
    if not CHECKLIST_PATH.is_file():
        return [f"missing checklist: {CHECKLIST_PATH.relative_to(ROOT)}"]
    text = CHECKLIST_PATH.read_text(encoding="utf-8")
    if "t13-platform-signoff-matrix.json" not in text:
        issues.append("checklist must reference t13-platform-signoff-matrix.json")
    if "verify-6platform-runner" not in text:
        issues.append("checklist must note verify-6platform-runner ≠ signoff")
    for plat in PLATFORM_IDS:
        if plat not in text:
            issues.append(f"checklist missing platform {plat}")
        row = None
        for line in text.splitlines():
            if f"`{plat}`" in line or f"| `{plat}`" in line or f"| {plat} |" in line:
                row = line
                break
        if row is None:
            issues.append(f"no table row for {plat}")
        elif re.search(r"(?i)deferred", row) is None:
            issues.append(f"{plat} row is not marked deferred (do not fake pass)")
        if row and re.search(r"(?i)\bpass\b|\b通过\b|☑|✅", row):
            issues.append(f"{plat} row looks like a fake pass: {row.strip()}")
    return issues


def _validate_matrix_shape(data: dict[str, Any]) -> list[str]:
    issues: list[str] = []
    if data.get("schema_version") != "1.0":
        issues.append("matrix schema_version must be '1.0'")
    if data.get("candidate_sha") != CANDIDATE_SHA:
        issues.append(
            f"matrix candidate_sha mismatch (want {CANDIDATE_SHA}, got {data.get('candidate_sha')})"
        )
    if data.get("unsigned_runner_not_signoff") is not True:
        issues.append("matrix.unsigned_runner_not_signoff must be true")
    if not isinstance(data.get("arch_ref"), str) or not data["arch_ref"]:
        issues.append("matrix.arch_ref required")
    platforms = data.get("platforms")
    if not isinstance(platforms, dict):
        return issues + ["matrix.platforms must be an object"]
    missing = [p for p in PLATFORM_IDS if p not in platforms]
    if missing:
        issues.append(f"matrix missing platforms: {', '.join(missing)}")
    extra = [p for p in platforms if p not in PLATFORM_IDS]
    if extra:
        issues.append(f"matrix unknown platforms: {', '.join(extra)}")
    for plat in PLATFORM_IDS:
        row = platforms.get(plat)
        if not isinstance(row, dict):
            issues.append(f"{plat}: row must be object")
            continue
        for key in LIFECYCLE_KEYS:
            status = row.get(key)
            if status not in STATUS_ENUM:
                issues.append(
                    f"{plat}.{key} must be deferred|pass|fail (got {status!r})"
                )
        paths = row.get("evidence_paths")
        if not isinstance(paths, dict):
            issues.append(f"{plat}.evidence_paths must be object")
            continue
        for key in LIFECYCLE_KEYS:
            if key not in paths:
                issues.append(f"{plat}.evidence_paths missing {key}")
                continue
            path_val = paths[key]
            status = row.get(key)
            if status == "deferred":
                if path_val is not None:
                    issues.append(
                        f"{plat}.{key}: deferred requires evidence_paths.{key}=null"
                    )
            elif status in ("pass", "fail"):
                if not isinstance(path_val, str) or not path_val.strip():
                    issues.append(
                        f"{plat}.{key}: {status} requires non-empty evidence path"
                    )
                else:
                    evidence_file = ROOT / path_val
                    if not evidence_file.is_file():
                        issues.append(
                            f"{plat}.{key}: evidence path missing: {path_val}"
                        )
    return issues


def check_matrix() -> tuple[list[str], dict[str, Any] | None]:
    issues: list[str] = []
    if not MATRIX_SCHEMA_PATH.is_file():
        issues.append(f"missing matrix schema: {MATRIX_SCHEMA_PATH.relative_to(ROOT)}")
    if not MATRIX_PATH.is_file():
        return [f"missing matrix: {MATRIX_PATH.relative_to(ROOT)}"] + issues, None
    try:
        data = json.loads(MATRIX_PATH.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        return [f"matrix JSON invalid: {exc}"] + issues, None
    if not isinstance(data, dict):
        return ["matrix root must be object"] + issues, None
    issues.extend(_validate_matrix_shape(data))
    return issues, data


def existing_signed_packs() -> dict[str, Path]:
    """Return platform_id -> pack path for packs present under public/releases."""
    found: dict[str, Path] = {}
    for plat, filename in EXPECTED_FILENAMES.items():
        path = RELEASES_DIR / filename
        if path.is_file() and path.stat().st_size > 0:
            found[plat] = path
    return found


def check_portal_unavailable_until_packs() -> list[str]:
    """Portal available must stay false until real packs exist (none expected today)."""
    issues: list[str] = []
    packs = existing_signed_packs()
    for path in (MANIFEST_PATH, MANIFEST_EXAMPLE_PATH):
        if not path.is_file():
            issues.append(f"missing {path.relative_to(ROOT)}")
            continue
        try:
            body = json.loads(path.read_text(encoding="utf-8"))
        except json.JSONDecodeError as exc:
            issues.append(f"{path.name}: invalid JSON ({exc})")
            continue
        arts = body.get("artifacts")
        if not isinstance(arts, list) or len(arts) != 6:
            issues.append(f"{path.name}: expected 6 artifacts")
            continue
        ids = []
        for art in arts:
            if not isinstance(art, dict):
                issues.append(f"{path.name}: artifact not object")
                continue
            plat = art.get("id")
            ids.append(plat)
            available = bool(art.get("available"))
            sha = art.get("sha256") or ""
            if plat not in PLATFORM_IDS:
                issues.append(f"{path.name}: unknown platform id {plat!r}")
                continue
            if plat in packs:
                # Pack present: still require sha256 before available may be true.
                if available and not sha:
                    issues.append(
                        f"{path.name}: {plat} available=true requires non-empty sha256"
                    )
            else:
                if available:
                    issues.append(
                        f"{path.name}: {plat} available must be false until pack "
                        f"{EXPECTED_FILENAMES[plat]} exists under public/releases"
                    )
                if sha:
                    issues.append(
                        f"{path.name}: {plat} sha256 must be empty while pack absent"
                    )
        for plat in PLATFORM_IDS:
            if plat not in ids:
                issues.append(f"{path.name}: missing artifact id {plat}")

    # No surprise installer blobs under releases/ (aside from tracked names).
    if RELEASES_DIR.is_dir():
        for child in RELEASES_DIR.iterdir():
            if child.is_file() and child.suffix in PACK_SUFFIXES:
                if child.name not in EXPECTED_FILENAMES.values():
                    issues.append(
                        f"unexpected pack blob under releases/: {child.name}"
                    )

    if PANEL_PATH.is_file():
        panel = PANEL_PATH.read_text(encoding="utf-8")
        if "available: Boolean(hit.available && hit.sha256)" not in panel:
            # tolerate whitespace variants
            if not re.search(
                r"available:\s*Boolean\(\s*hit\.available\s*&&\s*hit\.sha256\s*\)",
                panel,
            ):
                issues.append(
                    "DesktopDownloadPanel must require available && sha256 before "
                    "marking a row downloadable"
                )
        # Fallback catalog must ship all unavailable.
        if panel.count("available: false") < 6:
            issues.append(
                "DESKTOP_ARTIFACTS_FALLBACK must keep all six platforms available: false"
            )
    else:
        issues.append("missing DesktopDownloadPanel.tsx")
    return issues


def check_h0x_evidence_present() -> list[str]:
    issues: list[str] = []
    evidence_dir = ROOT / "docs/modular-workspace-evolution/evidence"
    for name in H0X_EVIDENCE:
        path = evidence_dir / name
        if not path.is_file():
            issues.append(f"missing H0x evidence: {name}")
            continue
        raw = path.read_text(encoding="utf-8")
        if CANDIDATE_SHA not in raw:
            issues.append(f"{name}: candidate_sha mismatch vs T00 freeze")
    return issues


def matrix_all_lifecycle_pass(matrix: dict[str, Any] | None) -> bool:
    if not matrix:
        return False
    platforms = matrix.get("platforms") or {}
    for plat in PLATFORM_IDS:
        row = platforms.get(plat) or {}
        for key in LIFECYCLE_KEYS:
            if row.get(key) != "pass":
                return False
    return True


def decide_evidence_result(matrix: dict[str, Any] | None) -> str:
    """Honest: blocked unless real signed packs + all lifecycle steps pass."""
    packs = existing_signed_packs()
    if len(packs) == 6 and matrix_all_lifecycle_pass(matrix):
        return "pass"
    return "blocked"


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--write-evidence",
        action="store_true",
        help="write t13-platform-signoff.json (honest blocked unless packs + pass matrix)",
    )
    parser.add_argument(
        "--skip-cargo",
        action="store_true",
        help="only check docs/evidence/portal (no cargo test)",
    )
    args = parser.parse_args()

    matrix_issues, matrix = check_matrix()
    issues = (
        check_checklist()
        + matrix_issues
        + check_portal_unavailable_until_packs()
        + check_h0x_evidence_present()
    )
    cargo_failed = 0 if args.skip_cargo else run_cargo_filters()
    if cargo_failed:
        issues.append(f"{cargo_failed} cargo test filter(s) failed")

    if issues:
        print("FAIL t13 platform-signoff scaffolding", flush=True)
        for item in issues:
            print(" -", item, flush=True)
        return 1

    deferred = 0
    passed = 0
    failed = 0
    if matrix:
        for plat in PLATFORM_IDS:
            row = matrix["platforms"][plat]
            for key in LIFECYCLE_KEYS:
                st = row[key]
                if st == "deferred":
                    deferred += 1
                elif st == "pass":
                    passed += 1
                elif st == "fail":
                    failed += 1

    result = decide_evidence_result(matrix)
    packs = existing_signed_packs()
    print(
        "OK t13 scaffolding: gate tests + matrix deferred|pass|fail + portal unavailable",
        flush=True,
    )
    print(
        f"NOTE: lifecycle counts deferred={deferred} pass={passed} fail={failed}; "
        f"signed packs under public/releases={len(packs)}/6; evidence result→{result}",
        flush=True,
    )
    print(
        "NOTE: scripts/verify-6platform-runner.py is unsigned PLAT smoke — "
        "NOT ARCH-20 / T13 R4 signoff.",
        flush=True,
    )

    if args.write_evidence:
        stamp = utc_now()
        manifest = build_manifest(
            candidate_sha=CANDIDATE_SHA,
            level="R0",
            environment_code="mac-dev-library",
            suite="t13-platform-signoff",
            result=result,
            limits=[
                "Scaffolding only: machine-checkable matrix + portal gate; not ARCH-20 R4",
                "All six platforms cold_install/upgrade/uninstall remain deferred — no signed packs",
                "scripts/verify-6platform-runner.py (unsigned / no updater signature) ≠ T13 signoff",
                "Portal /releases/manifest.json available stays false until packs + sha256 exist",
                "Third-party one-click remains THIRD_PARTY_ONE_CLICK_PUBLIC_ENABLED=false",
            ],
            versions={"harness": "verify-t13-platform-signoff.py"},
            run_link="scripts/verify-t13-platform-signoff.py",
            counts={
                "platforms_total": len(PLATFORM_IDS),
                "lifecycle_deferred": deferred,
                "lifecycle_pass": passed,
                "lifecycle_fail": failed,
                "signed_packs_present": len(packs),
                "unit_filters": len(CARGO_TEST_FILTERS),
            },
            notes=[
                "Checklist: evidence/t13-platform-signoff-checklist.md",
                "Matrix: t13/t13-platform-signoff-matrix.json (+ .schema.json)",
                "H01–H04 evidence present; public third-party one-click still closed",
            ],
            task_ids=["T13", "H01", "H02", "H03", "H04", "Q04"],
            started_at=stamp,
            finished_at=stamp,
        )
        if result != "blocked" and result != "pass":
            print(f"FAIL: unexpected evidence result {result}", flush=True)
            return 1
        if result == "pass" and len(packs) < 6:
            print("FAIL: refusing fake pass without six signed packs", flush=True)
            return 1
        write_manifest(EVIDENCE_PATH, manifest)
        print(EVIDENCE_PATH.relative_to(ROOT), flush=True)

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
