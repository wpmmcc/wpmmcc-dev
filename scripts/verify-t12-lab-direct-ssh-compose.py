#!/usr/bin/env python3
"""T12 first-credit slice: Direct SSH Compose deploy + rollback on lab-c (post-Q05).

Uses Secret-Broker / CLI remote.* Prefer product path (A04): Human UI Staging lease
grant → CLI deploy/rollback **without** per-op `--ui-ticket`. Falls back to per-op
L3 tickets only if lease grant fails. Prefers SSH key auth via Host wpmmcc-lab-c
IdentityFile; does not rotate Keychain passwords.

When lab-c is unavailable, `--prefer-lease` runs a local mock auth-gate path
(UI lease grant → ticketless CLI no longer AUTH-blocked; revoke restores block;
production lease rejected). That mock is **not** lab Direct SSH volume retention
and **not** production.

Evidence is written only when --write-evidence is passed. Logs/evidence must not contain
public IPs, passwords, or user home paths (Q01 gate).

Usage:
  python3 scripts/verify-t12-lab-direct-ssh-compose.py
  python3 scripts/verify-t12-lab-direct-ssh-compose.py --prefer-lease
  python3 scripts/verify-t12-lab-direct-ssh-compose.py --write-evidence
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
import threading
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
CANDIDATE_SHA = "f3dbb0fa2a6e985812789dd9be717c4c1dde918e"
HOST_ALIAS = "wpmmcc-lab-c"
TARGET_ID = "lab-c-ssh"
PLAN_PROFILE = "stg"
HOST_KEY_SHA256 = "SHA256:9m7bi15BGVO4HILVMIeXdb/+fhD0W2JTf+4FKeM9JF4"
# Unique high port; avoid lab portal/hub/mock listeners.
APP_PORT = "18357"
MARKER = "t12-volume-marker-v1"
MOCK_HOST_KEY = "SHA256:BlpsuJe1znAbtlfREnnF6y3jN6e31i0U46YJQ1fJtok"


def utc_now() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def redact(text: str) -> str:
    text = re.sub(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", "<ip>", text)
    text = re.sub(r"(?i)(/Users/[^/\s]+|/home/[^/\s]+)", "<home>", text)
    text = re.sub(
        r"(?i)(password|passwd|ticket|privkey|token)([\"'\s:=]+)[^\s\"']+",
        r"\1\2***",
        text,
    )
    return text


def log(msg: str) -> None:
    print(redact(msg), flush=True)


def ssh_g(alias: str) -> dict[str, str]:
    out = subprocess.check_output(["ssh", "-G", alias], text=True)
    cfg: dict[str, str] = {}
    for line in out.splitlines():
        if not line.strip():
            continue
        k, _, v = line.partition(" ")
        # first identityfile wins
        if k in cfg and k == "identityfile":
            continue
        cfg[k] = v
    return cfg


def http_json(url: str, method: str = "GET", headers: dict | None = None, body: dict | None = None, timeout: int = 60):
    data = None if body is None else json.dumps(body).encode()
    req = urllib.request.Request(url, data=data, method=method)
    for k, v in (headers or {}).items():
        req.add_header(k, v)
    if data is not None:
        req.add_header("Content-Type", "application/json")
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return r.status, json.loads(r.read().decode())
    except urllib.error.HTTPError as e:
        raw = e.read().decode("utf-8", "replace")
        try:
            return e.code, json.loads(raw)
        except Exception:
            return e.code, {"raw": raw, "err": str(e)}
    except Exception as e:
        return 599, {"err": str(e)}


class Harness:
    def __init__(self, cli: Path, desktop: Path, keep_temp: bool, prefer_lease: bool) -> None:
        self.cli = cli
        self.desktop = desktop
        self.keep_temp = keep_temp
        self.prefer_lease = prefer_lease
        self.profile = f"t12-lab-{int(time.time())}"
        self.tmp = Path(tempfile.mkdtemp(prefix="wpmmcc-t12-"))
        self.home = self.tmp / "home"
        self.home.mkdir()
        self.env = os.environ.copy()
        self.env["HOME"] = str(self.home)
        self.env["WPMMCC_SECRET_BACKEND"] = "file"
        self.env["WPMMCC_UI_BRIDGE_TOKEN"] = "t12-ui-token"
        self.ui_proc: subprocess.Popen | None = None
        self.ui_addr: str | None = None
        self.project: Path | None = None
        self.deploy_slug: str | None = None
        self.steps: list[dict] = []
        self.gaps: list[str] = []
        self.result = "fail"
        self.started = utc_now()
        self.finished = self.started
        self.counts: dict[str, int] = {}
        self.suite = "t12-lab-direct-ssh-compose"
        self.level = "R3"
        self.environment_code = "lab-c"
        self.auth_mode = "per-op-ticket"
        self.versions: dict[str, str] = {
            "role": "direct-ssh-compose",
            "deploy": "secret-broker-cli",
            "auth": "ssh-key",
        }

    def run_cli(self, args: list[str], *, ticket: str | None = None, timeout: int = 300) -> tuple[int, dict | None, str]:
        cmd = [str(self.cli), "--json", "--profile", self.profile]
        if self.project is not None:
            cmd += ["--project-dir", str(self.project)]
        if ticket:
            cmd += ["--ui-ticket", ticket]
        cmd += args
        p = subprocess.run(cmd, env=self.env, capture_output=True, text=True, timeout=timeout)
        parsed = None
        for line in reversed((p.stdout or "").splitlines()):
            s = line.strip()
            if s.startswith("{") and s.endswith("}"):
                try:
                    parsed = json.loads(s)
                    break
                except json.JSONDecodeError:
                    continue
        return p.returncode, parsed, (p.stderr or "")

    def approve_ticket(self, request_id: str, ttl: int = 300) -> str:
        assert self.ui_addr
        st, body = http_json(
            f"http://{self.ui_addr}/api/ui/approve-l3-request",
            method="POST",
            headers={"X-Wpmmcc-Ui-Token": self.env["WPMMCC_UI_BRIDGE_TOKEN"]},
            body={"request_id": request_id, "ttl_secs": ttl},
        )
        if st != 200 or not body.get("ticket"):
            raise RuntimeError(f"approve failed {st} {redact(json.dumps(body))}")
        return str(body["ticket"])

    def ui_dispatch(self, request: dict, *, project: Path | None = None) -> dict:
        assert self.ui_addr
        st, body = http_json(
            f"http://{self.ui_addr}/api/ui/dispatch",
            method="POST",
            headers={"X-Wpmmcc-Ui-Token": self.env["WPMMCC_UI_BRIDGE_TOKEN"]},
            body={
                "project_dir": str(project if project is not None else self.project) if (project or self.project) else None,
                "request": request,
            },
        )
        if st != 200 or not body.get("ok"):
            raise RuntimeError(f"ui dispatch failed {st} {redact(json.dumps(body))} for {request.get('command')}")
        return body

    def grant_staging_lease(self, profile_name: str = PLAN_PROFILE, ttl_minutes: int = 60) -> dict:
        return self.ui_dispatch(
            {
                "command": "remote_staging_lease_grant",
                "params": {"profile_name": profile_name, "ttl_minutes": ttl_minutes},
            }
        )

    def approve_and_retry(self, args: list[str], *, timeout: int = 300) -> dict:
        rc, parsed, err = self.run_cli(args, timeout=timeout)
        if rc == 0 and parsed and parsed.get("ok"):
            return parsed
        combined = json.dumps(parsed or {}) + "\n" + (err or "")
        m = re.search(r"l3req_[0-9a-f]{32}", combined)
        if not m:
            raise RuntimeError(f"no l3req for {args}: {redact(combined)}")
        ticket = self.approve_ticket(m.group(0))
        rc, parsed, err = self.run_cli(args, ticket=ticket, timeout=timeout)
        if rc != 0 or not parsed or not parsed.get("ok"):
            raise RuntimeError(f"retry failed {args}: {redact(json.dumps(parsed))} {redact(err)}")
        return parsed

    def lease_or_ticket(self, args: list[str], *, timeout: int = 300) -> dict:
        """Prefer ticketless under active Staging lease; fall back to per-op ticket."""
        if self.prefer_lease and self.auth_mode == "staging-lease":
            rc, parsed, err = self.run_cli(args, timeout=timeout)
            if rc == 0 and parsed and parsed.get("ok"):
                return parsed
            # Lease may have expired / not covering this command — fall back honestly.
            self.gaps.append(
                f"ticketless under lease failed for {args[0:3]}; falling back to per-op ticket"
            )
            self.auth_mode = "per-op-ticket-fallback"
        return self.approve_and_retry(args, timeout=timeout)

    def start_ui(self) -> None:
        self.ui_proc = subprocess.Popen(
            [str(self.desktop), "--profile", self.profile, "--ui-bridge", "127.0.0.1:0"],
            env=self.env,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        assert self.ui_proc.stdout is not None
        banner = self.ui_proc.stdout.readline().decode().strip()
        info = json.loads(banner)
        if not info.get("ok") or not info.get("listen_addr"):
            raise RuntimeError(f"bad ui bridge banner: {info}")
        self.ui_addr = str(info["listen_addr"])
        threading.Thread(target=lambda: self.ui_proc.stdout.read(), daemon=True).start()
        threading.Thread(target=lambda: self.ui_proc.stderr.read(), daemon=True).start()
        log(f"ui_bridge ready")

    def ssh_lab(self, remote_cmd: str, timeout: int = 120) -> subprocess.CompletedProcess:
        return subprocess.run(
            [
                "ssh",
                "-o",
                "BatchMode=yes",
                "-o",
                "ConnectTimeout=15",
                HOST_ALIAS,
                remote_cmd,
            ],
            capture_output=True,
            text=True,
            timeout=timeout,
        )

    def write_compose(self, version_note: str) -> None:
        assert self.project
        deploy = self.project / "deploy"
        deploy.mkdir(parents=True, exist_ok=True)
        # Explicit host port + named volume for retention proof.
        (deploy / "docker-compose.yml").write_text(
            f"""services:
  web:
    image: nginx:1.27-alpine
    ports:
      - "{APP_PORT}:80"
    volumes:
      - t12_marker_data:/data
    labels:
      wpmmcc.t12.note: "{version_note}"
volumes:
  t12_marker_data:
""",
            encoding="utf-8",
        )
        (self.project / ".env.prod.example").write_text(
            f"APP_PORT={APP_PORT}\nAPP_ENV=staging\n",
            encoding="utf-8",
        )
        (self.project / "index.html").write_text(
            f"<html><body><h1>T12 {version_note}</h1></body></html>\n",
            encoding="utf-8",
        )

    def stack_ns(self) -> str:
        assert self.deploy_slug
        return f"wpmmcc-{self.deploy_slug}"

    def volume_name(self) -> str:
        # Compose names volumes as <project>_<volume>
        return f"{self.stack_ns()}_t12_marker_data"

    def cleanup_remote(self, remove_volumes: bool) -> None:
        if not self.deploy_slug:
            return
        ns = self.stack_ns()
        vol_flag = "-v" if remove_volumes else ""
        cmd = (
            f"docker compose -p {ns} down {vol_flag} 2>/dev/null || true; "
            f"rm -rf /opt/wpmmcc/stacks/{self.deploy_slug} 2>/dev/null || true"
        )
        self.ssh_lab(cmd, timeout=180)

    def lab_available(self) -> tuple[bool, dict[str, str] | None]:
        try:
            cfg = ssh_g(HOST_ALIAS)
        except Exception as e:
            self.gaps.append(f"ssh -G {HOST_ALIAS} failed: {redact(str(e))[:120]}")
            return False, None
        host = cfg.get("hostname")
        ident = cfg.get("identityfile")
        if not host or not ident:
            self.gaps.append("ssh -G missing hostname/identityfile for lab alias")
            return False, None
        ident_path = Path(os.path.expanduser(ident))
        if not ident_path.is_file():
            self.gaps.append("lab SSH identity file missing")
            return False, None
        pre = self.ssh_lab(
            'echo ok; id -nG | tr " " "\\n" | grep -w docker; '
            "systemctl is-active adsos4-ov01-etcd adsos4-ov01-patroni; "
            f"ss -lnt | grep -q ':{APP_PORT} ' && echo PORT_BUSY || echo PORT_FREE"
        )
        log(f"preflight rc={pre.returncode} out={pre.stdout.strip()}")
        if pre.returncode != 0 or "ok" not in pre.stdout or "PORT_BUSY" in pre.stdout:
            self.gaps.append("lab-c preflight failed (key auth / docker / port)")
            return False, None
        if "active" not in pre.stdout:
            self.gaps.append("AdsOS etcd/patroni not both active before test")
        cfg["identityfile"] = str(ident_path)
        cfg["user"] = cfg.get("user") or "ubuntu"
        return True, cfg

    def run_prefer_lease_mock(self) -> int:
        """Local mock: Staging lease auth gate without lab Direct SSH / production."""
        self.suite = "t12-staging-lease-prefer-mock"
        self.level = "R1"
        self.environment_code = "local-mock"
        self.versions = {
            "role": "staging-lease-auth-gate",
            "deploy": "ticketless-auth-only",
            "auth": "ui-lease-grant",
        }
        self.start_ui()

        # Ephemeral key material (never used against a real host).
        key_path = self.tmp / "mock_ed25519"
        subprocess.run(
            ["ssh-keygen", "-t", "ed25519", "-N", "", "-f", str(key_path), "-q"],
            check=True,
            capture_output=True,
        )

        self.project = self.tmp / "proj"
        rc, parsed, err = self.run_cli(
            ["init", "--dir", str(self.project), "--name", "T12 Lease Mock", "--profile", "web"]
        )
        if rc != 0 or not parsed or not parsed.get("ok"):
            raise RuntimeError(f"init failed: {redact(json.dumps(parsed))} {redact(err)}")
        self.write_compose("mock-v1")

        self.approve_and_retry(
            [
                "remote",
                "target",
                "upsert",
                "--id",
                "mock-stg-ssh",
                "--name",
                "Mock Staging SSH",
                "--env-tier",
                "staging",
                "--kind",
                "ssh",
                "--host",
                "127.0.0.1",
                "--port",
                "22",
                "--os",
                "linux",
                "--arch",
                "amd64",
                "--ssh-user",
                "mock",
                "--host-key-sha256",
                MOCK_HOST_KEY,
                "--ssh-privkey-file",
                str(key_path),
            ]
        )
        self.steps.append({"step": "mock_target_upsert", "ok": True})

        prop = self.run_cli(
            [
                "remote",
                "plan",
                "propose",
                "--expected-revision",
                "1",
                "--summary",
                "T12 prefer-lease mock staging binding",
                "--plan-profile",
                PLAN_PROFILE,
                "--env-tier",
                "staging",
                "--strategy",
                "direct_ssh_container",
                "--service-id",
                "web",
                "--target-id",
                "mock-stg-ssh",
                "--runtime-mode",
                "docker_compose",
            ]
        )[1]
        if not prop or not prop.get("ok"):
            raise RuntimeError(f"propose failed: {redact(json.dumps(prop))}")
        self.approve_and_retry(
            [
                "remote",
                "plan",
                "apply",
                "--proposal-id",
                prop["data"]["proposal_id"],
                "--expected-revision",
                "1",
                "--activate-profile",
                PLAN_PROFILE,
            ]
        )
        self.steps.append({"step": "mock_plan_apply", "ok": True})

        # Without lease: deploy must demand human approval.
        rc, denied, _ = self.run_cli(
            ["remote", "deploy", "--plan-profile", PLAN_PROFILE, "--version", "0.0.1"],
            timeout=60,
        )
        code = ((denied or {}).get("error") or {}).get("code")
        if rc == 0 or code != "AUTH_HUMAN_APPROVAL_REQUIRED":
            raise RuntimeError(f"expected AUTH without lease, got {redact(json.dumps(denied))}")
        self.steps.append({"step": "mock_deploy_blocked_without_lease", "ok": True})

        self.grant_staging_lease()
        brief = self.run_cli(["brief"])[1]
        summary = ((brief or {}).get("data") or {}).get("remote_deploy_summary") or {}
        if not summary.get("has_active_staging_lease"):
            raise RuntimeError(f"lease not reflected in brief: {redact(json.dumps(brief))}")
        self.steps.append({"step": "mock_lease_grant", "ok": True})
        self.auth_mode = "staging-lease"

        # Ticketless: must clear AUTH gate (connection/SSH failure is acceptable).
        rc, leased, err = self.run_cli(
            ["remote", "deploy", "--plan-profile", PLAN_PROFILE, "--version", "0.0.1"],
            timeout=90,
        )
        leased_code = ((leased or {}).get("error") or {}).get("code")
        if leased_code == "AUTH_HUMAN_APPROVAL_REQUIRED":
            raise RuntimeError(
                f"lease did not clear AUTH for ticketless deploy: {redact(json.dumps(leased))} {redact(err)}"
            )
        self.steps.append(
            {
                "step": "mock_ticketless_auth_cleared",
                "ok": True,
                "deploy_ok": bool(rc == 0 and leased and leased.get("ok")),
                "error_code": leased_code,
            }
        )

        # Production profile must reject lease grant.
        self.approve_and_retry(
            [
                "remote",
                "target",
                "upsert",
                "--id",
                "mock-prd-ssh",
                "--name",
                "Mock Prod SSH",
                "--env-tier",
                "production",
                "--kind",
                "ssh",
                "--host",
                "127.0.0.1",
                "--port",
                "22",
                "--os",
                "linux",
                "--arch",
                "amd64",
                "--ssh-user",
                "mock",
                "--host-key-sha256",
                MOCK_HOST_KEY,
                "--ssh-privkey-file",
                str(key_path),
            ]
        )
        # Activate a production plan profile via UI dispatch when possible; otherwise
        # attempt grant against a non-staging name and expect failure.
        prd_prop = self.run_cli(
            [
                "remote",
                "plan",
                "propose",
                "--expected-revision",
                "2",
                "--summary",
                "T12 prefer-lease mock prod isolation",
                "--plan-profile",
                "prd",
                "--env-tier",
                "production",
                "--strategy",
                "direct_ssh_container",
                "--service-id",
                "web",
                "--target-id",
                "mock-prd-ssh",
                "--runtime-mode",
                "docker_compose",
            ]
        )[1]
        if prd_prop and prd_prop.get("ok"):
            self.approve_and_retry(
                [
                    "remote",
                    "plan",
                    "apply",
                    "--proposal-id",
                    prd_prop["data"]["proposal_id"],
                    "--expected-revision",
                    "2",
                    "--activate-profile",
                    "prd",
                ]
            )
            try:
                self.grant_staging_lease(profile_name="prd", ttl_minutes=30)
                raise RuntimeError("production lease grant must reject")
            except RuntimeError as e:
                if "production lease grant must reject" in str(e):
                    raise
                self.steps.append({"step": "mock_prod_lease_rejected", "ok": True})
        else:
            self.gaps.append("prod plan propose skipped/failed; prod lease reject asserted via UI grant attempt only")
            try:
                self.grant_staging_lease(profile_name="prd", ttl_minutes=30)
                raise RuntimeError("production lease grant must reject")
            except RuntimeError as e:
                if "production lease grant must reject" in str(e):
                    raise
                self.steps.append({"step": "mock_prod_lease_rejected", "ok": True})

        # Re-activate staging and revoke → AUTH restored.
        stg_prop = self.run_cli(
            [
                "remote",
                "plan",
                "propose",
                "--expected-revision",
                "3",
                "--summary",
                "T12 prefer-lease mock restage",
                "--plan-profile",
                PLAN_PROFILE,
                "--env-tier",
                "staging",
                "--strategy",
                "direct_ssh_container",
                "--service-id",
                "web",
                "--target-id",
                "mock-stg-ssh",
                "--runtime-mode",
                "docker_compose",
            ]
        )[1]
        if stg_prop and stg_prop.get("ok"):
            self.approve_and_retry(
                [
                    "remote",
                    "plan",
                    "apply",
                    "--proposal-id",
                    stg_prop["data"]["proposal_id"],
                    "--expected-revision",
                    "3",
                    "--activate-profile",
                    PLAN_PROFILE,
                ]
            )
        self.grant_staging_lease()
        self.ui_dispatch({"command": "remote_staging_lease_revoke", "params": {"lease_id": None}})
        rc, post, _ = self.run_cli(
            ["remote", "deploy", "--plan-profile", PLAN_PROFILE, "--version", "0.0.2"],
            timeout=60,
        )
        post_code = ((post or {}).get("error") or {}).get("code")
        if rc == 0 or post_code != "AUTH_HUMAN_APPROVAL_REQUIRED":
            raise RuntimeError(f"revoke did not restore AUTH: {redact(json.dumps(post))}")
        self.steps.append({"step": "mock_revoke_restores_auth", "ok": True})

        self.counts = {
            "lease_grants": 2,
            "ticketless_auth_clears": 1,
            "prod_lease_rejects": 1,
            "revokes": 1,
            "deploys": 0,
            "rollbacks": 0,
        }
        self.gaps.extend(
            [
                "lab-c unavailable; --prefer-lease mock auth-gate only",
                "not Direct SSH compose deploy/rollback or volume retention",
                "not production write path; no multi-panel / multi-node",
                "SSH to 127.0.0.1 intentionally unused for retention proof",
            ]
        )
        self.result = "pass"
        return 0

    def run(self) -> int:
        ok, cfg = self.lab_available()
        if not ok:
            if self.prefer_lease:
                log("lab unavailable; running --prefer-lease mock auth-gate")
                return self.run_prefer_lease_mock()
            self.result = "blocked"
            return 2

        assert cfg is not None
        host = cfg["hostname"]
        user = cfg["user"]
        ident_path = Path(cfg["identityfile"])

        self.start_ui()

        # Register target (key auth; password never rotated / not sent)
        self.approve_and_retry(
            [
                "remote",
                "target",
                "upsert",
                "--id",
                TARGET_ID,
                "--name",
                "Lab C Direct SSH",
                "--env-tier",
                "staging",
                "--kind",
                "ssh",
                "--host",
                host,
                "--port",
                "22",
                "--os",
                "linux",
                "--arch",
                "amd64",
                "--ssh-user",
                user,
                "--host-key-sha256",
                HOST_KEY_SHA256,
                "--ssh-privkey-file",
                str(ident_path),
            ]
        )
        self.steps.append({"step": "target_upsert", "auth": "ssh_privkey", "ok": True})

        # Project + compose
        self.project = self.tmp / "proj"
        rc, parsed, err = self.run_cli(
            ["init", "--dir", str(self.project), "--name", "T12 Lab Compose", "--profile", "web"]
        )
        if rc != 0 or not parsed or not parsed.get("ok"):
            raise RuntimeError(f"init failed: {redact(json.dumps(parsed))} {redact(err)}")
        # Prefer reading deploy slug from project meta after first prepare/deploy.
        self.write_compose("v1")

        # Plan propose + apply
        prop = self.run_cli(
            [
                "remote",
                "plan",
                "propose",
                "--expected-revision",
                "1",
                "--summary",
                "T12 direct ssh compose web binding",
                "--plan-profile",
                PLAN_PROFILE,
                "--env-tier",
                "staging",
                "--strategy",
                "direct_ssh_container",
                "--service-id",
                "web",
                "--target-id",
                TARGET_ID,
                "--runtime-mode",
                "docker_compose",
            ]
        )[1]
        if not prop or not prop.get("ok"):
            raise RuntimeError(f"propose failed: {redact(json.dumps(prop))}")
        prop_id = prop["data"]["proposal_id"]
        self.approve_and_retry(
            [
                "remote",
                "plan",
                "apply",
                "--proposal-id",
                prop_id,
                "--expected-revision",
                "1",
                "--activate-profile",
                PLAN_PROFILE,
            ]
        )
        self.steps.append({"step": "plan_apply", "ok": True})

        probe = self.run_cli(["remote", "probe", "--plan-profile", PLAN_PROFILE])[1]
        if not probe or not probe.get("ok") or not probe.get("data", {}).get("healthy"):
            raise RuntimeError(f"probe unhealthy: {redact(json.dumps(probe))}")
        self.steps.append({"step": "probe", "ok": True})

        # Preferred A04 path: UI Staging lease → ticketless deploy/rollback.
        if self.prefer_lease:
            try:
                self.grant_staging_lease()
                brief = self.run_cli(["brief"])[1]
                summary = ((brief or {}).get("data") or {}).get("remote_deploy_summary") or {}
                if not summary.get("has_active_staging_lease"):
                    raise RuntimeError("brief missing active_staging_lease after grant")
                self.auth_mode = "staging-lease"
                self.steps.append({"step": "staging_lease_grant", "ok": True})
                self.versions["auth"] = "staging-lease-ticketless"
            except Exception as e:
                self.gaps.append(f"lease grant failed; using per-op tickets: {redact(str(e))[:160]}")
                self.auth_mode = "per-op-ticket"
                self.steps.append({"step": "staging_lease_grant", "ok": False})

        # Deploy v1
        dep1 = self.lease_or_ticket(
            ["remote", "deploy", "--plan-profile", PLAN_PROFILE, "--version", "1.0.0"],
            timeout=420,
        )
        d1 = dep1.get("data") or {}
        if not d1.get("ok"):
            # Some builds nest ok under steps; accept if a step deployed healthy.
            steps = d1.get("steps") or []
            if not any(s.get("status") == "deployed" and s.get("health_ok") for s in steps):
                raise RuntimeError(f"deploy v1 failed: {redact(json.dumps(dep1))}")
        # Discover slug from remote stack listing / message
        msg = json.dumps(d1)
        mslug = re.search(r"lab-remote-demo-[0-9a-f]+|t12-lab-compose-[0-9a-f]+|wpmmcc-([a-z0-9-]+)", msg)
        # Prefer reading from project id
        wp = json.loads((self.project / "wpmmcc.json").read_text(encoding="utf-8"))
        pid = wp.get("project_id") or ""
        # effective_deploy_slug typically uses project name slug + id suffix
        rem = self.ssh_lab("ls /opt/wpmmcc/stacks")
        candidates = [x for x in rem.stdout.split() if x]
        # Pick newest matching stack created for this run — prefer ones with our port in compose
        chosen = None
        for slug in sorted(candidates, reverse=True):
            chk = self.ssh_lab(
                f"grep -l '{APP_PORT}' /opt/wpmmcc/stacks/{slug}/current/deploy/docker-compose.prod.yml "
                f"/opt/wpmmcc/stacks/{slug}/releases/*/deploy/docker-compose.prod.yml 2>/dev/null | head -1"
            )
            if chk.stdout.strip():
                chosen = slug
                break
        if not chosen:
            # fallback: stack containing project_id fragment
            frag = pid.replace("proj_", "")[-8:]
            for slug in candidates:
                if frag and frag in slug:
                    chosen = slug
                    break
        if not chosen:
            raise RuntimeError(f"could not locate deploy slug; stacks={candidates} pid={pid}")
        self.deploy_slug = chosen
        log(f"deploy_slug={self.deploy_slug}")

        health1 = self.ssh_lab(
            f"curl -fsS -o /dev/null -w '%{{http_code}}' http://127.0.0.1:{APP_PORT}/; "
            f"docker compose -p {self.stack_ns()} ps --status running -q | wc -l"
        )
        log(f"health_v1 {health1.stdout.strip()}")
        if "200" not in health1.stdout:
            raise RuntimeError("v1 health failed")
        self.steps.append({"step": "deploy_v1", "ok": True, "http": 200})

        # Seed volume marker (retained across rollback)
        seed = self.ssh_lab(
            f"cid=$(docker compose -p {self.stack_ns()} ps -q web | head -1); "
            f"docker exec \"$cid\" sh -c 'mkdir -p /data && echo {MARKER} > /data/marker.txt'; "
            f"docker exec \"$cid\" cat /data/marker.txt"
        )
        if MARKER not in seed.stdout:
            raise RuntimeError(f"marker seed failed: {redact(seed.stdout + seed.stderr)}")
        self.steps.append({"step": "volume_marker_seed", "ok": True})

        # Deploy v2 (creates .previous_release)
        self.write_compose("v2")
        dep2 = self.lease_or_ticket(
            ["remote", "deploy", "--plan-profile", PLAN_PROFILE, "--version", "1.0.1"],
            timeout=420,
        )
        d2 = dep2.get("data") or {}
        steps2 = d2.get("steps") or []
        if not (d2.get("ok") or any(s.get("status") == "deployed" for s in steps2)):
            raise RuntimeError(f"deploy v2 failed: {redact(json.dumps(dep2))}")
        prev = self.ssh_lab(f"cat /opt/wpmmcc/stacks/{self.deploy_slug}/.previous_release; echo; cat /opt/wpmmcc/stacks/{self.deploy_slug}/.current_release; echo")
        log(f"releases_after_v2 {prev.stdout.strip()!r}")
        if "v1.0.0" not in prev.stdout or "v1.0.1" not in prev.stdout:
            self.gaps.append("expected .previous_release/.current_release to show v1.0.0 then v1.0.1")
        self.steps.append({"step": "deploy_v2", "ok": True})

        # Rollback to previous (no -v)
        rb = self.lease_or_ticket(
            ["remote", "rollback", "--plan-profile", PLAN_PROFILE],
            timeout=300,
        )
        rb_data = rb.get("data") or {}
        log(f"rollback {redact(json.dumps(rb_data)[:400])}")
        cur = self.ssh_lab(f"cat /opt/wpmmcc/stacks/{self.deploy_slug}/.current_release; echo")
        if "v1.0.0" not in cur.stdout:
            raise RuntimeError(f"rollback did not restore v1.0.0: {cur.stdout!r}")
        health_rb = self.ssh_lab(
            f"curl -fsS -o /dev/null -w '%{{http_code}}' http://127.0.0.1:{APP_PORT}/"
        )
        if "200" not in health_rb.stdout:
            raise RuntimeError("post-rollback health failed")
        marker = self.ssh_lab(
            f"cid=$(docker compose -p {self.stack_ns()} ps -q web | head -1); "
            f"docker exec \"$cid\" cat /data/marker.txt; "
            f"docker volume inspect {self.volume_name()} --format '{{{{.Name}}}}' "
        )
        if MARKER not in marker.stdout:
            raise RuntimeError(f"volume marker lost after rollback: {redact(marker.stdout+marker.stderr)}")
        self.steps.append({"step": "rollback_retain_volumes", "ok": True})
        self.counts = {
            "deploys": 2,
            "rollbacks": 1,
            "services_up": 1,
            "volume_markers_retained": 1,
        }

        # Teardown containers/stack dirs but retain volumes first, then drop volume for hygiene
        self.ssh_lab(
            f"docker compose -p {self.stack_ns()} down; "
            f"docker volume inspect {self.volume_name()} >/dev/null 2>&1 && echo VOL_RETAINED || echo VOL_MISSING"
        )
        retain_check = self.ssh_lab(
            f"docker volume inspect {self.volume_name()} >/dev/null 2>&1 && echo VOL_RETAINED || echo VOL_MISSING"
        )
        if "VOL_RETAINED" not in retain_check.stdout:
            self.gaps.append("compose down without -v did not retain named volume as expected")
        # Final cleanup including volume + release tree (scoped project only)
        self.cleanup_remote(remove_volumes=True)
        adsos = self.ssh_lab("systemctl is-active adsos4-ov01-etcd adsos4-ov01-patroni")
        if adsos.stdout.count("active") < 2:
            self.gaps.append("AdsOS etcd/patroni disturbed")
            self.result = "fail"
            return 1

        # Known product gaps for full A04 (honest)
        self.gaps.extend(
            [
                "remote stack root hardcodes /opt/wpmmcc/stacks (not /tmp); scoped unique slug used",
                f"auth_mode={self.auth_mode}",
                "full A04 still needs human walkthrough + production signoff gate",
                "not production write path; no multi-panel / multi-node",
            ]
        )
        if self.auth_mode.startswith("staging-lease"):
            self.steps.append({"step": "lease_ticketless_path", "ok": True})
        else:
            self.gaps.append("Staging-lease ticketless path not used this run (per-op --ui-ticket)")
        self.result = "pass"
        self.steps.append({"step": "teardown_scoped", "ok": True, "adsos": "active"})
        return 0

    def finish(self, rc: int) -> dict:
        self.finished = utc_now()
        if rc != 0 and self.result == "pass":
            self.result = "fail"
        if self.deploy_slug and rc != 0:
            # best-effort scoped cleanup on failure
            try:
                self.cleanup_remote(remove_volumes=True)
            except Exception:
                pass
        if self.ui_proc and self.ui_proc.poll() is None:
            self.ui_proc.terminate()
            try:
                self.ui_proc.wait(timeout=5)
            except Exception:
                self.ui_proc.kill()
        default_limits = (
            [
                "prefer-lease mock auth-gate only; lab Direct SSH not run",
                "not production write path",
            ]
            if self.suite.endswith("prefer-mock")
            else [
                "first credit slice only; full A04 human walkthrough still open",
                f"auth_mode={self.auth_mode}",
            ]
        )
        manifest = {
            "schema_version": "1.0",
            "candidate_sha": CANDIDATE_SHA,
            "level": self.level,
            "environment_code": self.environment_code,
            "suite": self.suite,
            "result": self.result,
            "started_at": self.started,
            "finished_at": self.finished,
            "limits": self.gaps or default_limits,
            "versions": self.versions,
            "run_link": "t12-lab-direct-ssh-compose-checklist.md",
            "counts": self.counts or {"deploys": 0, "rollbacks": 0},
            "notes": [
                "Q05 pass is prerequisite for lab path; key auth via Host alias + Broker vault privkey",
                "Prefer UI Staging lease → ticketless deploy/rollback; mock gate when lab unavailable + --prefer-lease",
                "Keychain passwords not rotated; AdsOS etcd/Patroni left active on lab path",
                redact(f"steps={json.dumps(self.steps)}"),
            ],
            "task_ids": ["T12", "Q05", "A04"],
        }
        if not self.keep_temp:
            shutil.rmtree(self.tmp, ignore_errors=True)
        return manifest


def write_evidence(manifest: dict) -> Path:
    sys.path.insert(0, str(ROOT / "scripts"))
    import evidence_manifest as em  # type: ignore

    name = (
        "t12-staging-lease-prefer-mock.json"
        if str(manifest.get("suite", "")).endswith("prefer-mock")
        else "t12-lab-direct-ssh-compose.json"
    )
    out = ROOT / "docs/modular-workspace-evolution/evidence" / name
    em.write_manifest(out, manifest)
    return out


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--cli", default=str(ROOT / "target/release/wpmmcc-dev"))
    ap.add_argument("--desktop", default=str(ROOT / "target/release/wpmmcc-desktop"))
    ap.add_argument("--write-evidence", action="store_true")
    ap.add_argument("--keep-temp", action="store_true")
    ap.add_argument(
        "--prefer-lease",
        action=argparse.BooleanOptionalAction,
        default=True,
        help="Prefer UI Staging lease → ticketless deploy; if lab unavailable, run local mock auth-gate (use --no-prefer-lease to force per-op tickets / blocked)",
    )
    args = ap.parse_args()
    prefer_lease = bool(args.prefer_lease)
    cli = Path(args.cli)
    desk = Path(args.desktop)
    if not cli.is_file() or not desk.is_file():
        print("missing release bins; build target/release/wpmmcc-dev and wpmmcc-desktop", file=sys.stderr)
        return 2

    h = Harness(cli, desk, keep_temp=args.keep_temp, prefer_lease=prefer_lease)
    rc = 1
    try:
        rc = h.run()
    except Exception as e:
        log(f"ERROR {e}")
        h.result = "fail" if h.result != "blocked" else h.result
        h.gaps.append(redact(str(e))[:240])
        rc = 1 if h.result != "blocked" else 2
    finally:
        manifest = h.finish(rc)
        log(f"RESULT {manifest['result']} counts={manifest.get('counts')} suite={manifest.get('suite')}")
        if args.write_evidence:
            path = write_evidence(manifest)
            log(f"wrote {path.name}")
        else:
            print(
                json.dumps(
                    {k: manifest[k] for k in ("result", "suite", "counts", "limits", "versions")},
                    ensure_ascii=False,
                    indent=2,
                )
            )
    return 0 if manifest["result"] == "pass" else rc


if __name__ == "__main__":
    raise SystemExit(main())
