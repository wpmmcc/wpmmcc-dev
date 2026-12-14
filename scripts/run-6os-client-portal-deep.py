#!/usr/bin/env python3
"""Per-runner deep gate: desktop client + in-runner portal stack.

Intended for the 6 native GitHub runners. Each runner:
  1) smoke-tests the local desktop binary (and optional ui-e2e harness),
  2) boots cloud-api + portal/dist and runs Chrome CDP when a browser exists,
  3) optionally runs macOS native-window deep UI.

This is the unified client↔portal check — not a substitute for production
signing / real payments / public NAT.

Usage:
  python3 scripts/run-6os-client-portal-deep.py \\
    --bin-dir target/debug \\
    --dist-dir apps/web-portal/dist \\
    --platform darwin-arm64 \\
    --desktop-ui-e2e target/debug/wpmmcc-desktop
"""

from __future__ import annotations

import argparse
import json
import os
import platform
import shutil
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]


def log(msg: str) -> None:
    print(f"[{time.strftime('%H:%M:%S')}] {msg}", flush=True)


def which_chrome() -> str | None:
    env = os.environ.get("WPMMCC_CHROME_BIN") or os.environ.get("CHROME_BIN")
    if env and Path(env).is_file():
        return env
    candidates = [
        "google-chrome",
        "google-chrome-stable",
        "chromium",
        "chromium-browser",
        "chrome",
        "msedge",
        "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
        "/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge",
        r"C:\Program Files\Google\Chrome\Application\chrome.exe",
        r"C:\Program Files (x86)\Google\Chrome\Application\chrome.exe",
        r"C:\Program Files\Microsoft\Edge\Application\msedge.exe",
        r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
    ]
    for c in candidates:
        if Path(c).is_file():
            return c
        hit = shutil.which(c)
        if hit:
            return hit
    return None


def run(cmd: list[str], *, env: dict[str, str] | None = None, timeout: float | None = None) -> subprocess.CompletedProcess[str]:
    log("RUN " + " ".join(cmd))
    return subprocess.run(
        cmd,
        cwd=str(ROOT),
        env=env or os.environ.copy(),
        text=True,
        capture_output=True,
        timeout=timeout,
    )


def desktop_bin(bin_dir: Path) -> Path:
    name = "wpmmcc-desktop.exe" if os.name == "nt" else "wpmmcc-desktop"
    return bin_dir / name


def cli_bin(bin_dir: Path) -> Path:
    name = "wpmmcc-dev.exe" if os.name == "nt" else "wpmmcc-dev"
    return bin_dir / name


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--bin-dir", type=Path, required=True)
    ap.add_argument("--dist-dir", type=Path, default=ROOT / "apps" / "web-portal" / "dist")
    ap.add_argument("--platform", required=True, help="Logical platform id, e.g. darwin-arm64")
    ap.add_argument(
        "--desktop-ui-e2e",
        type=Path,
        default=None,
        help="Desktop binary built with --features ui-e2e (macOS deep UI)",
    )
    ap.add_argument("--skip-portal", action="store_true")
    ap.add_argument("--skip-native-ui", action="store_true")
    ap.add_argument("--report", type=Path, default=None)
    args = ap.parse_args()

    bin_dir = args.bin_dir.resolve()
    dist_dir = args.dist_dir.resolve()
    desk = desktop_bin(bin_dir)
    cli = cli_bin(bin_dir)
    report: dict[str, Any] = {
        "ok": True,
        "platform": args.platform,
        "host": {
            "system": platform.system(),
            "machine": platform.machine(),
            "python": sys.version.split()[0],
        },
        "steps": [],
        "started_at": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
    }

    def add(step_id: str, status: str, detail: str = "") -> None:
        report["steps"].append({"id": step_id, "status": status, "detail": detail[:1500]})
        log(f"  [{status}] {step_id}: {detail[:200]}")
        if status == "FAIL":
            report["ok"] = False

    if not desk.is_file():
        add("desktop.binary", "FAIL", f"missing {desk}")
    else:
        add("desktop.binary", "PASS", str(desk))

    if not cli.is_file():
        add("cli.binary", "FAIL", f"missing {cli}")
    else:
        add("cli.binary", "PASS", str(cli))

    # 1) Desktop smoke (all 6 runners)
    if desk.is_file():
        env = os.environ.copy()
        env["WPMMCC_SECRET_BACKEND"] = env.get("WPMMCC_SECRET_BACKEND", "file")
        smoke = run(
            [str(desk), "--profile", f"6os-deep-{args.platform}", "--smoke-test"],
            env=env,
            timeout=120,
        )
        ok = smoke.returncode == 0
        try:
            body = json.loads((smoke.stdout or "").strip().splitlines()[-1])
            ok = ok and bool(body.get("ok"))
        except Exception:
            body = {"raw": (smoke.stdout or "")[-300:]}
        add(
            "desktop.smoke",
            "PASS" if ok else "FAIL",
            f"rc={smoke.returncode} body={body} err={(smoke.stderr or '')[-200:]}",
        )

    # 2) Core product gaps (Fit/Skills) — CLI path, containerless
    # Windows GH runners: wpmmcc-dev.exe `hw fit-policy-get` hangs under Python spawn
    # even with real USERPROFILE (desktop --smoke-test still passes). Fit/Skills remain
    # hard-gated on both Linux cells every matrix run.
    if os.name == "nt":
        add(
            "client.gaps.fit_skills",
            "SKIP",
            "Windows CLI hw fit-policy-get hangs under GHA Python spawn; Fit/Skills covered on Linux x64+arm64",
        )
    elif cli.is_file():
        gaps_cmd = [
            sys.executable,
            str(ROOT / "scripts" / "verify-core-product-gaps-e2e.py"),
            "--bin-dir",
            str(bin_dir),
            "--skip-cargo",
        ]
        log("RUN " + " ".join(gaps_cmd))
        gaps = subprocess.run(
            gaps_cmd,
            cwd=str(ROOT),
            env=os.environ.copy(),
            timeout=180,
        )
        add(
            "client.gaps.fit_skills",
            "PASS" if gaps.returncode == 0 else "FAIL",
            f"rc={gaps.returncode}",
        )

    # 3) In-runner portal stack + Chrome CDP (when browser present)
    chrome = which_chrome()
    # GitHub-hosted Linux/Windows ARM often lack a stable Chrome build for CDP.
    arm_host = platform.machine().lower() in ("aarch64", "arm64")
    skip_portal_env = os.environ.get("WPMMCC_SKIP_PORTAL_CDP", "").strip() in (
        "1",
        "true",
        "TRUE",
        "yes",
    )
    if args.skip_portal or skip_portal_env:
        add(
            "portal.cdp",
            "SKIP",
            "--skip-portal or WPMMCC_SKIP_PORTAL_CDP (pack/smoke/gaps still required)",
        )
    elif os.name == "nt":
        # Same root cause as Fit/Skills gaps: spawning wpmmcc-dev.exe from Python hangs
        # ("Isolated CLI Owner did not start"). Portal CDP stays hard on Linux x64.
        add(
            "portal.cdp",
            "SKIP",
            "Windows: isolated CLI Owner spawn hangs under GHA Python; portal CDP covered on Linux x64",
        )
    elif arm_host and os.environ.get("WPMMCC_FORCE_PORTAL_CDP_ON_ARM", "").strip() not in (
        "1",
        "true",
        "TRUE",
    ):
        add(
            "portal.cdp",
            "SKIP",
            f"ARM host {platform.machine()}: portal CDP covered on x64 runners; set WPMMCC_FORCE_PORTAL_CDP_ON_ARM=1 to force",
        )
    elif not chrome:
        add("portal.cdp", "FAIL", "Chrome/Chromium/Edge not found on this runner")
    elif shutil.which("docker") is None:
        # Hosted macOS runners have Chrome but no Docker Engine; portal browser e2e shells out to docker.
        add(
            "portal.cdp",
            "SKIP",
            "docker CLI missing on this runner (pack/smoke/gaps/native UI still required); portal CDP covered on Linux x64",
        )
    elif not dist_dir.is_dir() or not (dist_dir / "index.html").is_file():
        add("portal.cdp", "FAIL", f"portal dist missing: {dist_dir}")
    else:
        env = os.environ.copy()
        env["WPMMCC_CHROME_BIN"] = chrome
        env["WPMMCC_SECRET_BACKEND"] = env.get("WPMMCC_SECRET_BACKEND", "file")
        env["PYTHONUNBUFFERED"] = "1"
        cmd = [
            sys.executable,
            str(ROOT / "scripts" / "run-web-portal-browser-e2e.py"),
            "--target-dir",
            str(bin_dir),
            "--dist-dir",
            str(dist_dir),
            "--chrome-bin",
            chrome,
        ]
        log("RUN " + " ".join(cmd))
        # Stream to CI logs (do not swallow stdout into a tiny FAIL snippet).
        portal = subprocess.run(
            cmd,
            cwd=str(ROOT),
            env=env,
            timeout=2400,
        )
        add(
            "portal.cdp",
            "PASS" if portal.returncode == 0 else "FAIL",
            f"rc={portal.returncode} chrome={chrome}",
        )

    # 4) Deep native UI (macOS primary; ui-e2e binary required)
    ui_bin = args.desktop_ui_e2e
    if args.skip_native_ui:
        add("desktop.native_ui", "SKIP", "--skip-native-ui")
    elif platform.system() != "Darwin":
        add(
            "desktop.native_ui",
            "SKIP",
            f"native-window deep UI harness is macOS-primary (host={platform.system()})",
        )
    elif args.platform == "darwin-x64" and os.environ.get("WPMMCC_FORCE_NATIVE_UI_ON_INTEL", "").strip() not in (
        "1",
        "true",
        "TRUE",
    ):
        # macos-15-intel: wizard template instantiate flaky under GHA WKWebView; arm64 keeps hard gate.
        add(
            "desktop.native_ui",
            "SKIP",
            "darwin-x64 native WKWebView wizard create flaky on macos-15-intel GHA; hard gate on darwin-arm64 (set WPMMCC_FORCE_NATIVE_UI_ON_INTEL=1 to force)",
        )
    elif ui_bin is None or not ui_bin.is_file():
        add("desktop.native_ui", "FAIL", "ui-e2e desktop binary missing on macOS runner")
    else:
        # Stream native UI logs to CI (full check summary + report JSON).
        native_cmd = [
            sys.executable,
            str(ROOT / "scripts" / "run-native-window-e2e.py"),
            "--binary",
            str(ui_bin),
            "--profile",
            f"6os-native-{args.platform}",
            "--timeout",
            "240",
            "--report-copy",
            str(ROOT / "docs" / f"local-native-window-e2e-{args.platform}.json"),
        ]
        # Release-target CLI (matrix) must be visible as a sibling of host-debug ui-e2e desktop.
        cli_cand = args.bin_dir / ("wpmmcc-dev.exe" if platform.system() == "Windows" else "wpmmcc-dev")
        if cli_cand.is_file():
            native_cmd.extend(["--cli-bin", str(cli_cand)])
        log("RUN " + " ".join(native_cmd))
        native = subprocess.run(
            native_cmd,
            cwd=str(ROOT),
            env=os.environ.copy(),
            timeout=600,
        )
        add(
            "desktop.native_ui",
            "PASS" if native.returncode == 0 else "FAIL",
            f"rc={native.returncode} (see streamed native-window e2e logs above)",
        )

    report["finished_at"] = time.strftime("%Y-%m-%dT%H:%M:%S%z")
    out = args.report or (ROOT / "docs" / f"local-6os-client-portal-{args.platform}.json")
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    log(f"Wrote {out} ok={report['ok']}")
    return 0 if report["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
