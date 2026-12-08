#!/usr/bin/env python3
"""T07 / A07 smoke: pure-human (no Agent / no cloud login) mainline under isolated HOME.

Path asserted:
  doctor → optional set defaults (projects dir + git identity)
  → instantiate official template (L3 via desktop ui-bridge when available; else init L2)
  → env status (preview telemetry if present)
  → issue feedback
  → release prepare + export (export L3 when ui-bridge available)
  → diagnostics export

Guards:
  - changing default projects dir does not relocate existing projects
  - git identity set is local-only (remote_push_attempted=false)

Usage:
  python3 scripts/verify-t07-no-agent-mainline.py
  python3 scripts/verify-t07-no-agent-mainline.py --bin-dir target/debug --json
"""

from __future__ import annotations

import argparse
import json
import os
import re
import secrets
import shutil
import subprocess
import sys
import tempfile
import threading
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
EXE_SUFFIX = ".exe" if os.name == "nt" else ""
DEFAULT_PROFILE = "t07-no-agent"
_NO_PROXY = urllib.request.build_opener(urllib.request.ProxyHandler({}))


def log(msg: str) -> None:
    print(msg, flush=True)


def assert_true(cond: bool, message: str) -> None:
    if not cond:
        raise AssertionError(message)


def bin_name(base: str) -> str:
    return f"{base}{EXE_SUFFIX}"


def auto_discover_bin_dir(explicit: Path | None) -> Path:
    if explicit is not None:
        return explicit.resolve()
    for cand in (ROOT / "target" / "debug", ROOT / "target" / "release"):
        if (cand / bin_name("wpmmcc-dev")).is_file():
            return cand.resolve()
    return (ROOT / "target" / "debug").resolve()


def clean_env(home_dir: Path, extra: dict[str, str] | None = None) -> dict[str, str]:
    env = os.environ.copy()
    for k in (
        "HTTP_PROXY",
        "HTTPS_PROXY",
        "ALL_PROXY",
        "http_proxy",
        "https_proxy",
        "all_proxy",
        "WPMMCC_TEMPLATE_REGISTRY_PUBKEY",
        "WPMMCC_AGENT_ID",
    ):
        env.pop(k, None)
    env["HOME"] = str(home_dir)
    env["USERPROFILE"] = str(home_dir)
    env["XDG_CONFIG_HOME"] = str(home_dir / ".config")
    env["XDG_DATA_HOME"] = str(home_dir / ".local" / "share")
    env["NO_PROXY"] = "127.0.0.1,localhost"
    env["WPMMCC_SECRET_BACKEND"] = "file"
    if extra:
        env.update(extra)
    return env


def extract_json_envelope(stdout: str) -> dict[str, Any]:
    text = (stdout or "").strip()
    if not text:
        return {}
    # Prefer last JSON object line (CLI may emit progress).
    for line in reversed(text.splitlines()):
        line = line.strip()
        if line.startswith("{") and line.endswith("}"):
            try:
                parsed = json.loads(line)
                if isinstance(parsed, dict):
                    return parsed
            except json.JSONDecodeError:
                continue
    try:
        parsed = json.loads(text)
        return parsed if isinstance(parsed, dict) else {"_value": parsed}
    except json.JSONDecodeError:
        return {"_raw": text}


def http_json(
    url: str,
    method: str = "GET",
    json_body: Any = None,
    headers: dict[str, str] | None = None,
    timeout: float = 20.0,
) -> tuple[int, dict[str, Any]]:
    hdrs = dict(headers or {})
    body = None
    if json_body is not None:
        body = json.dumps(json_body).encode("utf-8")
        hdrs.setdefault("Content-Type", "application/json")
    req = urllib.request.Request(url, data=body, headers=hdrs, method=method)
    try:
        with _NO_PROXY.open(req, timeout=timeout) as resp:
            raw = resp.read()
            st = resp.status
    except urllib.error.HTTPError as err:
        st = err.code
        raw = err.read()
    if not raw:
        return st, {}
    try:
        parsed = json.loads(raw.decode("utf-8"))
        return st, parsed if isinstance(parsed, dict) else {"_value": parsed}
    except Exception:
        return st, {"_raw": raw.decode("utf-8", errors="replace")}


class DesktopUiBridge:
    """Optional L3 approver via `wpmmcc-desktop --ui-bridge` (token + JSON banner)."""

    def __init__(self, desktop_bin: Path, home_dir: Path, profile: str) -> None:
        self.desktop_bin = desktop_bin
        self.home_dir = home_dir
        self.profile = profile
        self.token = secrets.token_hex(24)
        self.proc: subprocess.Popen[bytes] | None = None
        self.base_url: str | None = None

    def start(self) -> None:
        env = clean_env(self.home_dir, {"WPMMCC_UI_BRIDGE_TOKEN": self.token})
        self.proc = subprocess.Popen(
            [str(self.desktop_bin), "--profile", self.profile, "--ui-bridge", "127.0.0.1:0"],
            env=env,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        assert self.proc.stdout is not None and self.proc.stderr is not None
        first_line = self.proc.stdout.readline().decode("utf-8", errors="replace").strip()
        if not first_line:
            err = self.proc.stderr.read().decode("utf-8", errors="replace")
            raise RuntimeError(f"wpmmcc-desktop --ui-bridge failed to start: {err}")
        info = json.loads(first_line)
        assert_true(
            info.get("ok") is True and bool(info.get("listen_addr")),
            f"Bad UI bridge banner: {info}",
        )
        self.base_url = f"http://{info['listen_addr']}"
        for stream in (self.proc.stdout, self.proc.stderr):
            threading.Thread(target=lambda s=stream: s.read(), daemon=True).start()

    def stop(self) -> None:
        if self.proc is None:
            return
        if self.proc.poll() is None:
            self.proc.terminate()
            try:
                self.proc.wait(timeout=5)
            except Exception:
                self.proc.kill()
        self.proc = None

    def approve_l3_request(self, request_id: str, ttl_secs: int = 60) -> str:
        assert self.base_url
        st, body = http_json(
            f"{self.base_url}/api/ui/approve-l3-request",
            method="POST",
            headers={"X-Wpmmcc-Ui-Token": self.token},
            json_body={"request_id": request_id, "ttl_secs": ttl_secs},
        )
        assert_true(
            st == 200 and body.get("ok") is True and bool(body.get("ticket")),
            f"approve-l3 failed: {st} {body}",
        )
        return str(body["ticket"])


class Harness:
    def __init__(self, bin_dir: Path, profile: str, keep_temp: bool) -> None:
        self.bin_dir = bin_dir
        self.profile = profile
        self.keep_temp = keep_temp
        self.cli_bin = bin_dir / bin_name("wpmmcc-dev")
        self.desktop_bin = bin_dir / bin_name("wpmmcc-desktop")
        self.tmp_root = Path(tempfile.mkdtemp(prefix="wpmmcc-t07-"))
        self.home_dir = self.tmp_root / "home"
        self.home_dir.mkdir(parents=True, exist_ok=True)
        self.bridge: DesktopUiBridge | None = None
        self.passed: dict[str, str] = {}
        self.skipped: dict[str, str] = {}

    def mark_pass(self, check_id: str, detail: str) -> None:
        self.passed[check_id] = detail
        log(f"  [PASS] {check_id}: {detail}")

    def mark_skip(self, check_id: str, detail: str) -> None:
        self.skipped[check_id] = detail
        log(f"  [SKIP] {check_id}: {detail}")

    def run_cli(
        self,
        args: list[str],
        project_dir: Path | None = None,
        ui_ticket: str | None = None,
        timeout: float = 120.0,
    ) -> tuple[int, dict[str, Any], str]:
        cmd = [str(self.cli_bin), "--json", "--profile", self.profile]
        if project_dir is not None:
            cmd.extend(["--project-dir", str(project_dir)])
        if ui_ticket:
            cmd.extend(["--ui-ticket", ui_ticket])
        cmd.extend(args)
        proc = subprocess.run(
            cmd,
            env=clean_env(self.home_dir),
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=timeout,
        )
        return proc.returncode, extract_json_envelope(proc.stdout), proc.stderr

    def run_cli_l3(
        self,
        args: list[str],
        project_dir: Path | None = None,
        timeout: float = 180.0,
    ) -> tuple[int, dict[str, Any], str]:
        rc0, env0, err0 = self.run_cli(args, project_dir=project_dir, timeout=timeout)
        if rc0 == 0 and env0.get("ok"):
            return rc0, env0, err0
        eobj = env0.get("error") or {}
        if eobj.get("code") != "AUTH_HUMAN_APPROVAL_REQUIRED":
            return rc0, env0, err0
        if self.bridge is None:
            return rc0, env0, err0
        combined = f"{eobj.get('hint', '')} {eobj.get('message', '')}"
        m = re.search(r"l3req_[0-9a-f]{32}", combined)
        assert_true(m is not None, f"Missing l3req in L3 rejection for {args}: {env0}")
        assert m is not None
        ticket = self.bridge.approve_l3_request(m.group(0))
        return self.run_cli(args, project_dir=project_dir, ui_ticket=ticket, timeout=timeout)

    def run(self) -> dict[str, Any]:
        assert_true(self.cli_bin.is_file(), f"missing CLI binary: {self.cli_bin}")
        log(f"[setup] HOME={self.home_dir} profile={self.profile} bin={self.bin_dir}")

        if self.desktop_bin.is_file():
            self.bridge = DesktopUiBridge(self.desktop_bin, self.home_dir, self.profile)
            self.bridge.start()
            log(f"[setup] ui-bridge {self.bridge.base_url}")
        else:
            self.mark_skip("ui-bridge", "wpmmcc-desktop missing; L3 steps will degrade")

        # 1) Doctor (no login / no agent)
        rc, env, err = self.run_cli(["doctor"])
        assert_true(rc == 0 and env.get("ok") is True, f"doctor failed: {env} {err}")
        self.mark_pass("doctor", "hw.doctor ok without cloud/agent")

        # 2) Optional set defaults — projects dir (must not relocate)
        rc, before, _ = self.run_cli(["settings", "projects-dir-get"])
        assert_true(rc == 0 and before.get("ok") is True, f"projects-dir-get failed: {before}")
        old_dir = Path((before.get("data") or {}).get("default_projects_dir") or "")
        assert_true(bool(old_dir), f"missing default_projects_dir: {before}")
        old_dir.mkdir(parents=True, exist_ok=True)
        existing = old_dir / "preexisting-project"
        existing.mkdir(parents=True, exist_ok=True)
        marker = existing / "KEEP.txt"
        marker.write_text("stay-put", encoding="utf-8")

        new_dir = self.tmp_root / "new-default-projects"
        rc, set_env, err = self.run_cli(["settings", "projects-dir-set", "--dir", str(new_dir)])
        assert_true(rc == 0 and set_env.get("ok") is True, f"projects-dir-set failed: {set_env} {err}")
        data = set_env.get("data") or {}
        assert_true(data.get("relocates_existing_projects") is False, f"must not relocate: {data}")
        assert_true(data.get("applies_to") == "new_projects_only", f"applies_to: {data}")
        assert_true(marker.read_text(encoding="utf-8") == "stay-put", "existing project moved/changed")
        assert_true(existing.is_dir(), "existing project directory vanished")
        assert_true(not (new_dir / "preexisting-project").exists(), "project was relocated to new default")
        self.mark_pass("settings-projects-dir", "set default without relocating existing projects")

        # 3) Instantiate demo/official (or init fallback)
        project_dir = new_dir / "t07-official"
        used_official = False
        if self.bridge is not None:
            rc, cat, _ = self.run_cli(["template", "official-list"])
            assert_true(rc == 0 and cat.get("ok") is True, f"official-list failed: {cat}")
            templates = ((cat.get("data") or {}).get("templates")) or []
            tpl_id = "official-web-vite-api"
            ids = [t.get("template_id") for t in templates if isinstance(t, dict)]
            if tpl_id not in ids and ids:
                tpl_id = str(ids[0])
            rc, inst, err = self.run_cli_l3(
                [
                    "template",
                    "official-use",
                    "--id",
                    tpl_id,
                    "--dir",
                    str(project_dir),
                    "--name",
                    "T07 No Agent",
                ],
                timeout=240.0,
            )
            if rc == 0 and inst.get("ok") is True:
                used_official = True
                self.mark_pass("instantiate", f"official-use {tpl_id}")
            else:
                self.mark_skip("instantiate-official", f"official-use failed, falling back to init: {inst}")
        if not used_official:
            rc, init_env, err = self.run_cli(
                ["init", "--dir", str(project_dir), "--name", "T07 No Agent", "--project-type", "web"]
            )
            assert_true(rc == 0 and init_env.get("ok") is True, f"init failed: {init_env} {err}")
            self.mark_pass("instantiate", "project init (L2; no Agent/cloud)")

        # Ensure git repo for identity
        if not (project_dir / ".git").exists():
            subprocess.run(
                ["git", "init"],
                cwd=project_dir,
                env=clean_env(self.home_dir),
                check=True,
                capture_output=True,
            )

        # 4) Git identity (local only, no push)
        rc, gid, err = self.run_cli(
            [
                "projects",
                "git-identity-set",
                "--name",
                "T07 Human",
                "--email",
                "t07-human@wpmmcc.dev",
            ],
            project_dir=project_dir,
        )
        assert_true(rc == 0 and gid.get("ok") is True, f"git-identity-set failed: {gid} {err}")
        gdata = gid.get("data") or {}
        assert_true(gdata.get("scope") == "local", f"scope: {gdata}")
        assert_true(gdata.get("remote_push_attempted") is False, f"must not push: {gdata}")
        name_chk = subprocess.run(
            ["git", "config", "--local", "--get", "user.name"],
            cwd=project_dir,
            env=clean_env(self.home_dir),
            capture_output=True,
            text=True,
            check=True,
        )
        assert_true(name_chk.stdout.strip() == "T07 Human", f"local name={name_chk.stdout!r}")
        self.mark_pass("git-identity", "local identity set; remote_push_attempted=false")

        # 5) Env status / preview telemetry (best-effort; no Agent)
        rc, env_st, err = self.run_cli(["env", "status"], project_dir=project_dir)
        assert_true(rc == 0 and env_st.get("ok") is True, f"env status failed: {env_st} {err}")
        preview_keys = []
        blob = json.dumps(env_st.get("data") or {})
        for key in ("preview", "preview_proxy", "preview_telemetry", "preview_url"):
            if key in blob:
                preview_keys.append(key)
        preview_note = ",".join(preview_keys) if preview_keys else "none (acceptable without up)"
        self.mark_pass("env-status", f"env.status ok; preview fields={preview_note}")

        # 6) Human feedback (issue.create is L1 — no Agent)
        rc, issue, err = self.run_cli(
            [
                "issue",
                "create",
                "--title",
                "T07 manual feedback",
                "--description",
                "Pure-human mainline feedback without Agent or product login.",
            ],
            project_dir=project_dir,
        )
        assert_true(rc == 0 and issue.get("ok") is True, f"issue create failed: {issue} {err}")
        issue_id = ((issue.get("data") or {}).get("issue_id")) or ((issue.get("data") or {}).get("id"))
        assert_true(bool(issue_id), f"missing issue id: {issue}")
        self.mark_pass("issue-feedback", f"created {issue_id}")

        # 7) Offline release prepare (+ export when L3 bridge available)
        rc, prep, err = self.run_cli(
            ["release", "prepare", "--version", "0.0.1-t07"],
            project_dir=project_dir,
            timeout=300.0,
        )
        assert_true(rc == 0 and prep.get("ok") is True, f"release prepare failed: {prep} {err}")
        self.mark_pass("release-prepare", "offline prepare without cloud login")

        if self.bridge is not None:
            rc, exp, err = self.run_cli_l3(
                ["release", "export", "--version", "0.0.1-t07"],
                project_dir=project_dir,
                timeout=300.0,
            )
            assert_true(rc == 0 and exp.get("ok") is True, f"release export failed: {exp} {err}")
            self.mark_pass("release-export", "L3 offline export approved via ui-bridge")
        else:
            self.mark_skip("release-export", "no ui-bridge; prepare-only")

        # 8) Private diagnostics
        diag_out = self.tmp_root / "t07-diagnostics.tar.gz"
        rc, diag, err = self.run_cli(["diagnostics", "export", "--output", str(diag_out)])
        assert_true(rc == 0 and diag.get("ok") is True and diag_out.is_file(), f"diagnostics failed: {diag} {err}")
        self.mark_pass("diagnostics", f"exported {diag_out.name}")

        # 9) Explicit no-Agent / no-cloud assertions
        rc, cloud, _ = self.run_cli(["cloud", "status"])
        assert_true(rc == 0 and cloud.get("ok") is True, f"cloud status failed: {cloud}")
        cdata = cloud.get("data") or {}
        logged_in = cdata.get("logged_in")
        if logged_in is None:
            logged_in = cdata.get("authenticated")
        assert_true(logged_in in (False, None, 0), f"must not require/login: {cdata}")
        self.mark_pass("no-cloud-login", "cloud status shows not logged in")

        # agents scan is fine; we never install
        rc, agents, _ = self.run_cli(["agents", "scan"])
        if rc == 0 and agents.get("ok") is True:
            self.mark_pass("no-agent-install", "agents scan only; no install invoked")
        else:
            self.mark_skip("agents-scan", f"optional scan unavailable: {agents}")

        return {
            "ok": True,
            "passed": self.passed,
            "skipped": self.skipped,
            "home": str(self.home_dir),
            "profile": self.profile,
        }

    def cleanup(self) -> None:
        if self.bridge is not None:
            self.bridge.stop()
        if not self.keep_temp:
            shutil.rmtree(self.tmp_root, ignore_errors=True)


def main() -> int:
    parser = argparse.ArgumentParser(description="T07 no-Agent human mainline smoke")
    parser.add_argument("--bin-dir", type=Path, default=None)
    parser.add_argument("--profile", default=DEFAULT_PROFILE)
    parser.add_argument("--keep-temp", action="store_true")
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args()

    bin_dir = auto_discover_bin_dir(args.bin_dir)
    harness = Harness(bin_dir, args.profile, args.keep_temp)
    try:
        report = harness.run()
    except Exception as exc:
        if args.json:
            print(json.dumps({"ok": False, "error": str(exc)}, ensure_ascii=False))
        else:
            log(f"[FAIL] {exc}")
        harness.cleanup()
        return 1

    harness.cleanup()
    if args.json:
        print(json.dumps(report, ensure_ascii=False, indent=2))
    else:
        log(
            f"\n[DONE] passed={len(report['passed'])} skipped={len(report['skipped'])} "
            f"profile={report['profile']}"
        )
    return 0


if __name__ == "__main__":
    sys.exit(main())
