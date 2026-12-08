#!/usr/bin/env python3
"""T12 first-credit slice: Direct SSH Compose deploy + rollback on lab-c (post-Q05).

Uses Secret-Broker / CLI remote.* with Human UI L3 tickets (approval-bound).
Prefers SSH key auth via Host wpmmcc-lab-c IdentityFile; does not rotate Keychain passwords.

Preferred product path (A04): Human UI Staging lease grant → CLI deploy/rollback
**without** per-op `--ui-ticket`. This harness does **not** automate that path yet —
it still uses per-op L3 tickets via the UI bridge (`approve_and_retry`). Gap is
documented honestly here and in backlog §3 / evidence limits; do not treat a green
run of this script as “lease → ticketless deploy” e2e.

Evidence is written only when --write-evidence is passed. Logs/evidence must not contain
public IPs, passwords, or user home paths (Q01 gate).

Usage:
  python3 scripts/verify-t12-lab-direct-ssh-compose.py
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
CANDIDATE_SHA = "02da5fae51cf666284c8adef53ca4ae936200a8f"
HOST_ALIAS = "wpmmcc-lab-c"
TARGET_ID = "lab-c-ssh"
PLAN_PROFILE = "stg"
HOST_KEY_SHA256 = "SHA256:9m7bi15BGVO4HILVMIeXdb/+fhD0W2JTf+4FKeM9JF4"
# Unique high port; avoid lab portal/hub/mock listeners.
APP_PORT = "18357"
MARKER = "t12-volume-marker-v1"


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
    def __init__(self, cli: Path, desktop: Path, keep_temp: bool) -> None:
        self.cli = cli
        self.desktop = desktop
        self.keep_temp = keep_temp
        self.profile = f"t12-lab-{int(time.time())}"
        self.tmp = Path(tempfile.mkdtemp(prefix="wpmmcc-t12-"))
        self.home = self.tmp / "home"
        self.home.mkdir()
        self.env = os.environ.copy()
        self.env["HOME"] = str(self.home)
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

    def run(self) -> int:
        cfg = ssh_g(HOST_ALIAS)
        host = cfg.get("hostname")
        user = cfg.get("user") or "ubuntu"
        ident = cfg.get("identityfile")
        if not host or not ident:
            raise RuntimeError("ssh -G missing hostname/identityfile for lab alias")
        ident_path = Path(os.path.expanduser(ident))
        if not ident_path.is_file():
            raise RuntimeError("lab SSH identity file missing")

        # Preflight: key auth + AdsOS untouched
        pre = self.ssh_lab(
            'echo ok; id -nG | tr " " "\\n" | grep -w docker; '
            "systemctl is-active adsos4-ov01-etcd adsos4-ov01-patroni; "
            f"ss -lnt | grep -q ':{APP_PORT} ' && echo PORT_BUSY || echo PORT_FREE"
        )
        log(f"preflight rc={pre.returncode} out={pre.stdout.strip()}")
        if pre.returncode != 0 or "ok" not in pre.stdout or "PORT_BUSY" in pre.stdout:
            self.gaps.append("lab-c preflight failed (key auth / docker / port)")
            self.result = "blocked"
            return 2
        if "active" not in pre.stdout:
            self.gaps.append("AdsOS etcd/patroni not both active before test")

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

        # Deploy v1
        dep1 = self.approve_and_retry(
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
        dep2 = self.approve_and_retry(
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
        rb = self.approve_and_retry(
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
                "full A04 still needs T11 UI registration association polish + production signoff gate",
                "staging lease grant is UI-only; this slice used per-op --ui-ticket approvals",
                "not production write path; no multi-panel / multi-node",
            ]
        )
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
        manifest = {
            "schema_version": "1.0",
            "candidate_sha": CANDIDATE_SHA,
            "level": "R3",
            "environment_code": "lab-c",
            "suite": "t12-lab-direct-ssh-compose",
            "result": self.result,
            "started_at": self.started,
            "finished_at": self.finished,
            "limits": self.gaps
            or [
                "first credit slice only; full A04 UX still open",
                "preferred Staging-lease → ticketless deploy path not automated here (per-op --ui-ticket used)",
            ],
            "versions": {
                "role": "direct-ssh-compose",
                "deploy": "secret-broker-cli",
                "auth": "ssh-key",
            },
            "run_link": "t12-lab-direct-ssh-compose-checklist.md",
            "counts": self.counts or {"deploys": 0, "rollbacks": 0},
            "notes": [
                "Q05 pass is prerequisite; key auth via Host alias + Broker vault privkey",
                "two releases then remote.rollback; named volume marker retained",
                "Keychain passwords not rotated; AdsOS etcd/Patroni left active",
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

    out = ROOT / "docs/modular-workspace-evolution/evidence/t12-lab-direct-ssh-compose.json"
    em.write_manifest(out, manifest)
    return out


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--cli", default=str(ROOT / "target/release/wpmmcc-dev"))
    ap.add_argument("--desktop", default=str(ROOT / "target/release/wpmmcc-desktop"))
    ap.add_argument("--write-evidence", action="store_true")
    ap.add_argument("--keep-temp", action="store_true")
    args = ap.parse_args()
    cli = Path(args.cli)
    desk = Path(args.desktop)
    if not cli.is_file() or not desk.is_file():
        print("missing release bins; build target/release/wpmmcc-dev and wpmmcc-desktop", file=sys.stderr)
        return 2

    h = Harness(cli, desk, keep_temp=args.keep_temp)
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
        log(f"RESULT {manifest['result']} counts={manifest.get('counts')}")
        if args.write_evidence:
            path = write_evidence(manifest)
            log(f"wrote {path.name}")
        else:
            print(json.dumps({k: manifest[k] for k in ("result", "counts", "limits")}, ensure_ascii=False, indent=2))
    return 0 if manifest["result"] == "pass" else rc


if __name__ == "__main__":
    raise SystemExit(main())
