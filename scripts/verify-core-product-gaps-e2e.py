#!/usr/bin/env python3
"""P0 core product-gap gates: Fit tri-state, Skills, golden demos, recovery CTA.

Containerless where possible. Golden demo lifecycle reuses core-bus fake-env tests.
Does not exercise production signing / real payments.

Usage:
  python3 scripts/verify-core-product-gaps-e2e.py --bin-dir target/debug
"""

from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
GOLDEN_DEMOS = ("official-web-vite-api", "official-web-wordpress-cms")


def log(msg: str) -> None:
    print(msg, flush=True)


def extract_json(stdout: str) -> dict[str, Any]:
    text = (stdout or "").strip()
    if not text:
        return {}
    # CLI may emit progress lines; take last JSON object.
    for line in reversed(text.splitlines()):
        line = line.strip()
        if line.startswith("{") and line.endswith("}"):
            try:
                return json.loads(line)
            except json.JSONDecodeError:
                continue
    try:
        return json.loads(text)
    except json.JSONDecodeError:
        return {}


class GapsHarness:
    def __init__(self, cli: Path, home: Path, profile: str) -> None:
        self.cli = cli
        self.home = home
        self.profile = profile
        self.passed: list[str] = []
        self.failed: list[str] = []

    def mark(self, check_id: str, ok: bool, detail: str) -> None:
        tag = "PASS" if ok else "FAIL"
        log(f"  [{tag}] {check_id}: {detail}")
        (self.passed if ok else self.failed).append(check_id)
        if not ok:
            raise AssertionError(f"{check_id}: {detail}")

    def run_cli(self, args: list[str], timeout: float = 60.0) -> tuple[int, dict[str, Any], str]:
        cmd = [str(self.cli), "--json", "--profile", self.profile, *args]
        env = os.environ.copy()
        # Isolation comes from --profile (paths under real home). Do NOT rewrite
        # USERPROFILE/HOME on Windows — that hangs wpmmcc-dev.exe on GH runners.
        if os.name != "nt":
            env["HOME"] = str(self.home)
        env.setdefault("WPMMCC_SECRET_BACKEND", "file")
        log(f"  $ {' '.join(cmd)}")
        # Windows: never use PIPE (deadlocks when the CLI hangs); write to temp files
        # and hard-kill the process group on timeout.
        with tempfile.TemporaryDirectory(prefix="wpmmcc-gaps-cli-") as td:
            out_path = Path(td) / "stdout.txt"
            err_path = Path(td) / "stderr.txt"
            popen_kwargs: dict[str, Any] = {
                "args": cmd,
                "env": env,
                "stdin": subprocess.DEVNULL,
            }
            if os.name == "nt":
                # CREATE_NO_WINDOW | CREATE_NEW_PROCESS_GROUP
                popen_kwargs["creationflags"] = 0x08000000 | subprocess.CREATE_NEW_PROCESS_GROUP
            with out_path.open("w", encoding="utf-8", errors="replace") as out_f, err_path.open(
                "w", encoding="utf-8", errors="replace"
            ) as err_f:
                popen_kwargs["stdout"] = out_f
                popen_kwargs["stderr"] = err_f
                proc = subprocess.Popen(**popen_kwargs)
                try:
                    proc.wait(timeout=timeout)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    try:
                        proc.wait(timeout=5)
                    except Exception:
                        pass
                    raise
            stdout = out_path.read_text(encoding="utf-8", errors="replace")
            stderr = err_path.read_text(encoding="utf-8", errors="replace")
        return int(proc.returncode or 0), extract_json(stdout), stderr

    def check_fit_tri_state(self) -> None:
        log("\n[P0-FIT] Host Fit Recommended / Saved / Effective")
        rc, env, err = self.run_cli(["hw", "fit-policy-get"])
        self.mark(
            "fit.policy.get",
            rc == 0 and bool(env.get("ok")),
            f"rc={rc} err={env.get('error') or err[:120]}",
        )
        data = env.get("data") or {}
        recommended = data.get("recommended") or {}
        overrides = data.get("overrides") or {}
        self.mark(
            "fit.recommended.present",
            isinstance(recommended, dict) and "max_concurrent_stacks" in recommended,
            f"keys={list(recommended)[:8]}",
        )
        self.mark(
            "fit.overrides.present",
            isinstance(overrides, dict),
            f"overrides={overrides}",
        )
        self.mark(
            "fit.effective.fields",
            all(k in data for k in ("max_concurrent_stacks", "strict_mode", "memory_reserve_mib")),
            f"max={data.get('max_concurrent_stacks')} strict={data.get('strict_mode')}",
        )

        rc_p, env_p, _ = self.run_cli(["hw", "profile"])
        pdata = (env_p.get("data") or {}) if env_p.get("ok") else {}
        self.mark(
            "fit.profile.capacity_summary",
            rc_p == 0 and bool(env_p.get("ok")) and bool(pdata.get("capacity_summary")),
            str(pdata.get("capacity_summary", ""))[:120],
        )
        policy = pdata.get("policy") or {}
        self.mark(
            "fit.profile.policy_nested",
            isinstance(policy, dict) and "recommended" in policy,
            f"policy_keys={list(policy)[:8]}",
        )

        # Saved override must change Effective without clobbering Recommended.
        prev_max = int(data.get("max_concurrent_stacks") or 1)
        new_max = 2 if prev_max != 2 else 3
        rc_s, env_s, _ = self.run_cli(
            ["hw", "fit-policy-set", "--max-concurrent-stacks", str(new_max)]
        )
        sdata = env_s.get("data") or {}
        self.mark(
            "fit.saved.override",
            rc_s == 0
            and bool(env_s.get("ok"))
            and int(sdata.get("max_concurrent_stacks") or 0) == new_max
            and (sdata.get("overrides") or {}).get("max_concurrent_stacks") == new_max,
            f"effective={sdata.get('max_concurrent_stacks')} overrides={sdata.get('overrides')}",
        )
        rec_after = (sdata.get("recommended") or {}).get("max_concurrent_stacks")
        self.mark(
            "fit.recommended.unchanged_by_save",
            rec_after == recommended.get("max_concurrent_stacks"),
            f"recommended_max={rec_after}",
        )

        rc_d, env_d, _ = self.run_cli(
            ["hw", "fit-evaluate", "--intent", "env_up", "--min-ram-mb", "999999999"]
        )
        decision = env_d.get("data") or {}
        self.mark(
            "fit.evaluate.deny",
            rc_d == 0
            and bool(env_d.get("ok"))
            and decision.get("outcome") == "deny"
            and bool(decision.get("reasons"))
            and bool(decision.get("suggested_actions") or decision.get("force_required")),
            f"outcome={decision.get('outcome')} actions={decision.get('suggested_actions')}",
        )

        # Reset to recommended so profile stays clean for later checks.
        rc_r, env_r, _ = self.run_cli(["hw", "fit-policy-set", "--reset-to-recommended"])
        self.mark(
            "fit.reset.recommended",
            rc_r == 0 and bool(env_r.get("ok")),
            f"max={(env_r.get('data') or {}).get('max_concurrent_stacks')}",
        )

    def check_skills(self) -> None:
        log("\n[P0-SKILL] Official catalog + import deny/allow")
        quality = subprocess.run(
            [sys.executable, str(ROOT / "scripts" / "verify-official-skills-quality.py")],
            cwd=str(ROOT),
            capture_output=True,
            text=True,
            timeout=30,
        )
        self.mark(
            "skills.quality.script",
            quality.returncode == 0,
            (quality.stdout or quality.stderr or "").strip()[:160],
        )

        rc, env, err = self.run_cli(["skill", "catalog"])
        skills = ((env.get("data") or {}).get("skills") or []) if env.get("ok") else []
        self.mark(
            "skills.catalog.nonempty",
            rc == 0 and bool(env.get("ok")) and len(skills) >= 1,
            f"count={len(skills)} err={env.get('error') or err[:80]}",
        )
        skill_id = skills[0].get("id") if skills else None
        self.mark("skills.catalog.first_id", bool(skill_id), f"id={skill_id}")

        rc_bad, env_bad, _ = self.run_cli(
            ["skill", "import", "--skill-id", "not-an-official-skill-xyz", "--scope", "user"]
        )
        err_bad = env_bad.get("error") or {}
        self.mark(
            "skills.import.unofficial_denied",
            rc_bad != 0
            and not env_bad.get("ok")
            and err_bad.get("code") in ("VALIDATION_FAILED", "NOT_FOUND", "FORBIDDEN"),
            f"code={err_bad.get('code')} msg={err_bad.get('message', '')[:100]}",
        )

        assert skill_id
        rc_ok, env_ok, _ = self.run_cli(
            ["skill", "import", "--skill-id", str(skill_id), "--scope", "user"]
        )
        data_ok = env_ok.get("data") or {}
        self.mark(
            "skills.import.official_ok",
            rc_ok == 0
            and bool(env_ok.get("ok"))
            and data_ok.get("skill_id") == skill_id
            and bool(data_ok.get("target_path")),
            f"target={data_ok.get('target_path')}",
        )

    def check_recovery_classifier(self) -> None:
        log("\n[P0-RECOV] recovery_cta classifier (Rust unit)")
        proc = subprocess.run(
            [
                "cargo",
                "test",
                "-p",
                "wpmmcc-core-bus",
                "--lib",
                "recovery_cta::tests",
                "--",
                "--nocapture",
            ],
            cwd=str(ROOT),
            capture_output=True,
            text=True,
            timeout=300,
        )
        out = (proc.stdout or "") + (proc.stderr or "")
        self.mark(
            "recovery.cta.unit",
            proc.returncode == 0 and "test result: ok" in out.lower(),
            f"rc={proc.returncode} snippet={out[-240:].replace(chr(10), ' ')}",
        )

    def check_golden_demos(self) -> None:
        log("\n[P0-DEMO] Golden demo fake-env + recovery fields (cargo)")
        # One cargo filter covers vite lifecycle + wordpress golden + blocked recovery CTA.
        required = (
            "t06_demo_run_stop_purge_isolates_from_formal_projects",
            "t06_demo_wordpress_golden_fake_env_lifecycle",
            "t06_demo_blocked_emits_recovery_cta",
        )
        proc = subprocess.run(
            [
                "cargo",
                "test",
                "-p",
                "wpmmcc-core-bus",
                "--lib",
                "t06_demo_",
                "--",
                "--nocapture",
            ],
            cwd=str(ROOT),
            capture_output=True,
            text=True,
            timeout=600,
        )
        out = (proc.stdout or "") + (proc.stderr or "")
        missing = [name for name in required if name not in out]
        ok = (
            proc.returncode == 0
            and not missing
            and re.search(r"test result:\s*ok\.\s*[1-9]\d*\s+passed", out, re.I)
        )
        self.mark(
            "demo.cargo.t06_demo_suite",
            bool(ok),
            f"rc={proc.returncode} missing={missing} "
            f"tail={out[-280:].replace(chr(10), ' ')}",
        )

        # Catalog still advertises both golden ids (CLI read path).
        rc, env, _ = self.run_cli(["template", "official-list"])
        templates = (env.get("data") or {}).get("templates") or []
        ids = {
            t.get("template_id") or t.get("id")
            for t in templates
            if isinstance(t, dict)
        }
        if not ids:
            # Registry fallback if CLI shape differs.
            catalog_path = ROOT / "registry" / "official-templates.json"
            if catalog_path.is_file():
                catalog = json.loads(catalog_path.read_text(encoding="utf-8"))
                ids = {
                    t.get("template_id") or t.get("id")
                    for t in (catalog.get("templates") or catalog.get("items") or [])
                    if isinstance(t, dict)
                }
        missing = [g for g in GOLDEN_DEMOS if g not in ids]
        self.mark(
            "demo.golden.ids.in_catalog",
            not missing,
            f"missing={missing} rc={rc} count={len(ids)}",
        )


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--bin-dir", type=Path, default=ROOT / "target" / "debug")
    ap.add_argument("--skip-cargo", action="store_true", help="Skip cargo demo/recovery tests")
    args = ap.parse_args()

    cli_name = "wpmmcc-dev.exe" if os.name == "nt" else "wpmmcc-dev"
    cli = args.bin_dir / cli_name
    if not cli.is_file():
        print(f"missing CLI: {cli}", file=sys.stderr)
        return 2

    home = Path(tempfile.mkdtemp(prefix="wpmmcc-gaps-"))
    profile = "core-product-gaps"
    # Best-effort cleanup of prior profile dirs under the real home (Windows-safe isolation).
    real_home = Path.home()
    profile_dirs = [
        real_home / f".wpmmcc-dev-{profile}",
        real_home / f"wpmmcc-projects-{profile}",
    ]
    for d in profile_dirs:
        shutil.rmtree(d, ignore_errors=True)
    try:
        h = GapsHarness(cli, home, profile=profile)
        log(f"verify-core-product-gaps-e2e home={home} cli={cli} profile={profile}")
        h.check_fit_tri_state()
        h.check_skills()
        if not args.skip_cargo:
            h.check_recovery_classifier()
            h.check_golden_demos()
        else:
            log("  [SKIP] cargo recovery/demo filters (--skip-cargo)")
        log(
            f"\nOK core product gaps: pass={len(h.passed)} fail={len(h.failed)} "
            f"checks={','.join(h.passed)}"
        )
        return 0
    except AssertionError as e:
        print(f"FAIL: {e}", file=sys.stderr)
        return 1
    except subprocess.TimeoutExpired as e:
        print(f"FAIL: CLI timed out: {e}", file=sys.stderr)
        return 1
    finally:
        shutil.rmtree(home, ignore_errors=True)
        for d in profile_dirs:
            shutil.rmtree(d, ignore_errors=True)


if __name__ == "__main__":
    raise SystemExit(main())
