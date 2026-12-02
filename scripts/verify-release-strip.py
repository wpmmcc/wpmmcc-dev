#!/usr/bin/env python3
"""Release Binary IPC & UI-E2E Strip Verifier for `wpmmcc-desktop` (Section 8.4).

Verifies that a release `wpmmcc-desktop` binary has stripped all debug/UI-E2E
CLI flags and Tauri IPC commands (`--ui-e2e`, `finish_ui_e2e`,
`emit_e2e_native_probes`, `build_native_ui_e2e_script`, `write_ui_e2e_report`,
`exit_ui_e2e_with_fallback`), both statically (binary byte scan + `nm`/`objdump`
symbol inspection when available) and dynamically (runtime probes under an
isolated temp HOME and ephemeral `--profile`).

Usage:
  python3 scripts/verify-release-strip.py
  python3 scripts/verify-release-strip.py --binary target/release/wpmmcc-desktop
  python3 scripts/verify-release-strip.py --bin-dir target/x86_64-pc-windows-msvc/release
  python3 scripts/verify-release-strip.py --json
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import pathlib
import secrets
import shutil
import signal
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
from typing import Any

sys.dont_write_bytecode = True

ROOT = pathlib.Path(__file__).resolve().parent.parent

FORBIDDEN_BYTE_TOKENS: tuple[bytes, ...] = (
    b"--ui-e2e",
    b"finish_ui_e2e",
    b"emit_e2e_native_probes",
    b"build_native_ui_e2e_script",
    b"write_ui_e2e_report",
    b"exit_ui_e2e_with_fallback",
)

FORBIDDEN_SYMBOL_TOKENS: tuple[str, ...] = (
    "finish_ui_e2e",
    "emit_e2e_native_probes",
    "build_native_ui_e2e_script",
    "write_ui_e2e_report",
    "exit_ui_e2e_with_fallback",
)

REQUIRED_PRODUCTION_MARKERS: tuple[bytes, ...] = (
    b"dispatch_command",
    b"get_profile_info",
    b"run_hardware_doctor",
)


def _exe_name() -> str:
    return "wpmmcc-desktop.exe" if os.name == "nt" else "wpmmcc-desktop"


def _resolve_binary(binary_arg: pathlib.Path | None, bin_dir_arg: pathlib.Path | None) -> pathlib.Path:
    if binary_arg is not None:
        p = binary_arg.expanduser().resolve()
        if not p.is_file() and os.name == "nt" and p.suffix.lower() != ".exe":
            alt = p.with_suffix(".exe")
            if alt.is_file():
                return alt
        return p

    if bin_dir_arg is not None:
        return (bin_dir_arg.expanduser().resolve() / _exe_name())

    candidates = [
        ROOT / "target" / "release" / _exe_name(),
        ROOT / "apps" / "desktop" / "src-tauri" / "target" / "release" / _exe_name(),
    ]
    for cand in candidates:
        if cand.is_file():
            return cand
    return candidates[0]


def _isolated_env(home_dir: pathlib.Path) -> dict[str, str]:
    env = os.environ.copy()
    home_str = str(home_dir)
    env["HOME"] = home_str
    env["USERPROFILE"] = home_str
    env["XDG_CONFIG_HOME"] = str(home_dir / ".config")
    env["XDG_DATA_HOME"] = str(home_dir / ".local" / "share")
    env["XDG_CACHE_HOME"] = str(home_dir / ".cache")
    env["WPMMCC_SECRET_BACKEND"] = "file"
    existing_no_proxy = env.get("NO_PROXY") or env.get("no_proxy") or ""
    parts = [p.strip() for p in existing_no_proxy.split(",") if p.strip()]
    for host in ("127.0.0.1", "localhost"):
        if host not in parts:
            parts.append(host)
    val = ",".join(parts)
    env["NO_PROXY"] = val
    env["no_proxy"] = val
    return env


def _shutdown_owner_if_present(profile_dir: pathlib.Path) -> None:
    daemon_file = profile_dir / "daemon.json"
    if not daemon_file.is_file():
        return
    try:
        info = json.loads(daemon_file.read_text(encoding="utf-8"))
        addr = str(info.get("listen_addr", "")).strip()
        tok = str(info.get("token", "")).strip()
        pid = info.get("pid")
        if addr and tok:
            req = urllib.request.Request(
                f"http://{addr}/v1/owner/shutdown",
                data=b"{}",
                headers={
                    "Authorization": f"Bearer {tok}",
                    "Content-Type": "application/json",
                },
                method="POST",
            )
            opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
            try:
                with opener.open(req, timeout=2.0):
                    pass
            except Exception:
                pass
        if isinstance(pid, int) and pid > 1 and pid != os.getpid():
            time.sleep(0.15)
            try:
                os.kill(pid, signal.SIGTERM)
            except Exception:
                pass
    except Exception:
        pass


def _inspect_symbol_table(binary_path: pathlib.Path) -> dict[str, Any]:
    tool = shutil.which("nm") or shutil.which("objdump")
    if not tool:
        return {
            "tool": None,
            "checked": False,
            "passed": True,
            "hits": {},
            "detail": "nm/objdump unavailable on host (raw binary byte scan enforced)",
        }

    tool_name = pathlib.Path(tool).name.lower()
    cmd = [tool, str(binary_path)] if "nm" in tool_name else [tool, "-t", str(binary_path)]
    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=60)
    combined = (proc.stdout or "") + "\n" + (proc.stderr or "")
    hits: dict[str, int] = {}
    for sym in FORBIDDEN_SYMBOL_TOKENS:
        count = sum(1 for ln in combined.splitlines() if sym in ln)
        if count > 0:
            hits[sym] = count

    # Note: stripped ELF/Mach-O binaries may cause `nm` to exit non-zero with "no symbols".
    no_syms = proc.returncode != 0 and ("no symbols" in combined.lower() or not proc.stdout.strip())
    return {
        "tool": tool_name,
        "checked": True,
        "passed": len(hits) == 0,
        "hits": hits,
        "detail": (
            f"{tool_name}: stripped (0 symbols)"
            if no_syms and not hits
            else (f"{tool_name}: 0 forbidden symbols" if not hits else f"{tool_name}: leaked symbols {hits}")
        ),
    }


def _run_runtime_probes(binary_path: pathlib.Path, probe_timeout_s: float) -> list[dict[str, Any]]:
    checks: list[dict[str, Any]] = []
    with tempfile.TemporaryDirectory(prefix="wpmmcc-release-strip-") as td:
        tmp_root = pathlib.Path(td).resolve()
        iso_home = tmp_root / "home"
        iso_home.mkdir(parents=True, exist_ok=True)
        env = _isolated_env(iso_home)

        # Probe A: `--smoke-test --ui-e2e <fresh_report>` MUST succeed and NEVER create report
        prof_a = f"strip-smoke-{os.getpid()}-{secrets.token_hex(4)}"
        fresh_report = tmp_root / "should-not-exist.json"
        try:
            proc_a = subprocess.run(
                [
                    str(binary_path),
                    "--profile",
                    prof_a,
                    "--ui-e2e",
                    str(fresh_report),
                    "--smoke-test",
                ],
                env=env,
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                timeout=30,
            )
            parsed_smoke: dict[str, Any] | None = None
            for ln in reversed(proc_a.stdout.splitlines()):
                s = ln.strip()
                if s.startswith("{") and s.endswith("}"):
                    try:
                        parsed_smoke = json.loads(s)
                        break
                    except Exception:
                        continue
            valid_smoke_json = (
                isinstance(parsed_smoke, dict)
                and parsed_smoke.get("command_id") == "hw.doctor"
                and parsed_smoke.get("profile") == prof_a
            )
            owner_unavail_only = (
                proc_a.returncode == 1
                and valid_smoke_json
                and (parsed_smoke.get("error") or {}).get("code") == "OWNER_UNAVAILABLE"
            )
            smoke_ok = (not fresh_report.exists()) and valid_smoke_json and (
                proc_a.returncode == 0 or owner_unavail_only
            )
            if proc_a.returncode == 0 and smoke_ok:
                smoke_detail = f"rc=0, ok={parsed_smoke.get('ok')}, report_created=False"
            elif owner_unavail_only and smoke_ok:
                smoke_detail = (
                    "rc=1 (sibling wpmmcc-dev __owner absent/stale), "
                    "valid hw.doctor JSON emitted, report_created=False"
                )
            else:
                smoke_detail = (
                    f"rc={proc_a.returncode}, report_created={fresh_report.exists()}, "
                    f"stdout={proc_a.stdout.strip()[:240]}, stderr={proc_a.stderr.strip()[:240]}"
                )
            checks.append(
                {
                    "name": "runtime_smoke_ignores_ui_e2e_flag",
                    "passed": smoke_ok,
                    "detail": smoke_detail,
                }
            )
        finally:
            _shutdown_owner_if_present(iso_home / f".wpmmcc-dev-{prof_a}")

        # Probe B: Launching with `--ui-e2e <sentinel>` (without `--smoke-test`) MUST NOT
        # remove or overwrite a pre-existing sentinel file (debug/ui-e2e builds call
        # `std::fs::remove_file(report_path)` immediately at startup before window init!).
        prof_b = f"strip-sentinel-{os.getpid()}-{secrets.token_hex(4)}"
        sentinel_report = tmp_root / "sentinel-ui-e2e.json"
        sentinel_body = json.dumps(
            {"sentinel": "release_build_must_ignore_ui_e2e_flag", "nonce": secrets.token_hex(8)}
        )
        sentinel_report.write_text(sentinel_body, encoding="utf-8")

        proc_b: subprocess.Popen[bytes] | None = None
        try:
            proc_b = subprocess.Popen(
                [
                    str(binary_path),
                    "--profile",
                    prof_b,
                    "--ui-e2e",
                    str(sentinel_report),
                ],
                env=env,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.PIPE,
            )
            deadline = time.monotonic() + probe_timeout_s
            touched_early = False
            while time.monotonic() < deadline:
                if not sentinel_report.is_file() or sentinel_report.read_text(encoding="utf-8") != sentinel_body:
                    touched_early = True
                    break
                if proc_b.poll() is not None:
                    break
                time.sleep(0.1)
        finally:
            if proc_b is not None and proc_b.poll() is None:
                proc_b.terminate()
                try:
                    proc_b.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    proc_b.kill()
                    proc_b.wait(timeout=5)
            _shutdown_owner_if_present(iso_home / f".wpmmcc-dev-{prof_b}")

        still_intact = (
            not touched_early
            and sentinel_report.is_file()
            and sentinel_report.read_text(encoding="utf-8") == sentinel_body
        )
        checks.append(
            {
                "name": "runtime_ui_e2e_sentinel_untouched",
                "passed": still_intact,
                "detail": (
                    f"sentinel file preserved untouched after {probe_timeout_s:.1f}s probe (release ignores --ui-e2e)"
                    if still_intact
                    else "FAIL: binary deleted or overwrote --ui-e2e report path (debug/ui-e2e hook is STILL ACTIVE!)"
                ),
            }
        )

    return checks


def verify_release_strip(
    binary_path: pathlib.Path,
    *,
    skip_runtime: bool = False,
    probe_timeout_s: float = 2.0,
) -> dict[str, Any]:
    checks: list[dict[str, Any]] = []
    if not binary_path.is_file():
        return {
            "ok": False,
            "binary": str(binary_path),
            "error": (
                f"Release desktop binary not found at {binary_path}. "
                "Build it first with: cargo build --release -p wpmmcc-desktop"
            ),
            "checks": [],
        }

    raw_bytes = binary_path.read_bytes()
    sha256 = hashlib.sha256(raw_bytes).hexdigest()

    # 1. Positive production binary sanity check
    missing_prod = [m.decode("ascii") for m in REQUIRED_PRODUCTION_MARKERS if m not in raw_bytes]
    checks.append(
        {
            "name": "positive_production_binary_markers",
            "passed": len(raw_bytes) >= 1_000_000 and len(missing_prod) == 0,
            "detail": (
                f"size={len(raw_bytes)}B, all {len(REQUIRED_PRODUCTION_MARKERS)} production IPC markers present"
                if len(raw_bytes) >= 1_000_000 and not missing_prod
                else f"size={len(raw_bytes)}B, missing_production_markers={missing_prod}"
            ),
        }
    )

    # 2. Cross-OS raw binary literal scan for forbidden UI-E2E hooks
    byte_hits: dict[str, int] = {}
    for tok in FORBIDDEN_BYTE_TOKENS:
        cnt = raw_bytes.count(tok)
        if cnt > 0:
            byte_hits[tok.decode("ascii")] = cnt
    checks.append(
        {
            "name": "raw_binary_zero_ui_e2e_literals",
            "passed": len(byte_hits) == 0,
            "detail": (
                f"0 hits across {len(FORBIDDEN_BYTE_TOKENS)} forbidden debug/UI-E2E tokens"
                if not byte_hits
                else f"FAIL: found unstripped debug/UI-E2E literals in binary: {byte_hits}"
            ),
        }
    )

    # 3. Native symbol table inspection (`nm`/`objdump` when installed)
    sym_res = _inspect_symbol_table(binary_path)
    checks.append(
        {
            "name": "symbol_table_zero_ui_e2e_symbols",
            "passed": bool(sym_res["passed"]),
            "detail": str(sym_res["detail"]),
        }
    )

    # 4. Runtime behavior probes (under isolated temp HOME & ephemeral profile)
    if not skip_runtime:
        checks.extend(_run_runtime_probes(binary_path, probe_timeout_s=probe_timeout_s))

    all_passed = all(c["passed"] for c in checks)
    return {
        "ok": all_passed,
        "binary": str(binary_path),
        "size_bytes": len(raw_bytes),
        "sha256": sha256,
        "checks": checks,
    }


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Verify release wpmmcc-desktop strips --ui-e2e / finish_ui_e2e / emit_e2e_native_probes."
    )
    parser.add_argument(
        "--binary",
        type=pathlib.Path,
        default=None,
        help="Path to release wpmmcc-desktop binary (defaults to target/release/wpmmcc-desktop).",
    )
    parser.add_argument(
        "--bin-dir",
        type=pathlib.Path,
        default=None,
        help="Directory containing release wpmmcc-desktop binary (cross-OS .exe handled automatically).",
    )
    parser.add_argument(
        "--skip-runtime",
        action="store_true",
        help="Skip runtime execution probes (static binary + symbol inspection only).",
    )
    parser.add_argument(
        "--probe-timeout",
        type=float,
        default=2.0,
        help="Seconds to monitor runtime sentinel probe before terminating (default: 2.0).",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Emit machine-readable JSON report.",
    )
    args = parser.parse_args()

    binary_path = _resolve_binary(args.binary, args.bin_dir)
    report = verify_release_strip(
        binary_path,
        skip_runtime=args.skip_runtime,
        probe_timeout_s=args.probe_timeout,
    )

    if args.json:
        print(json.dumps(report, indent=2))
    else:
        if report.get("error"):
            print(f"[FAIL] {report['error']}", file=sys.stderr)
            return 1
        status = "PASS" if report["ok"] else "FAIL"
        print(
            f"VERIFY_RELEASE_STRIP_{status} binary={report['binary']} "
            f"size={report['size_bytes']}B sha256={report['sha256'][:16]}..."
        )
        for chk in report["checks"]:
            mark = "PASS" if chk["passed"] else "FAIL"
            print(f"  [{mark}] {chk['name']}: {chk['detail']}")

    return 0 if report["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
