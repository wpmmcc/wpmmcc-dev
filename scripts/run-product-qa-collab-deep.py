#!/usr/bin/env python3
"""Deep Collab QA: real projects + desktop ui-bridge L3 + P2P pack/apply + Live Assist + relay.

Uses release bins and deep-profile monorepo content. Spawns a version-matched release
cloud-api + relay pair for E2EE push/pull (avoids debug:8787 ↔ release-relay ticket skew).
Writes docs/local-product-qa-collab-deep.json.
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import hmac
import json
import os
import re
import secrets
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
L3REQ_RE = re.compile(r"l3req_[0-9a-f]{32}")
WORK = Path.home() / "wpmmcc-projects-product-qa-deep" / "collab"
BILLING_HMAC = "collab-deep-billing-hmac"
INTERNAL_HMAC = "collab-deep-internal-hmac"
CDN_HMAC = "collab-deep-cdn-hmac"
ADMIN_SECRET = "collab-deep-admin-secret"
PROFILE_A = "product-qa-collab-a"
PROFILE_B = "product-qa-collab-b"


def sign_hmac_b64(secret: str, data: bytes) -> str:
    return base64.b64encode(hmac.new(secret.encode("utf-8"), data, hashlib.sha256).digest()).decode("ascii")


def log(msg: str) -> None:
    print(f"[{time.strftime('%H:%M:%S')}] {msg}", flush=True)


def http_json(
    url: str,
    *,
    method: str = "GET",
    headers: dict | None = None,
    body: dict | None = None,
    raw_body: bytes | None = None,
    timeout: float = 60,
) -> tuple[int, dict]:
    data = raw_body
    hdrs = dict(headers or {})
    if body is not None:
        data = json.dumps(body).encode()
        hdrs.setdefault("Content-Type", "application/json")
    req = urllib.request.Request(url, data=data, headers=hdrs, method=method)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read()
            return resp.status, (json.loads(raw.decode()) if raw else {})
    except urllib.error.HTTPError as e:
        raw = e.read()
        try:
            return e.code, json.loads(raw.decode())
        except Exception:
            return e.code, {"raw": raw.decode("utf-8", "replace")}
    except Exception as e:
        return 0, {"error": str(e)}


def reserve_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def parse_json_line(stdout: str) -> dict | None:
    for line in reversed((stdout or "").splitlines()):
        s = line.strip()
        if s.startswith("{") and s.endswith("}"):
            try:
                return json.loads(s)
            except json.JSONDecodeError:
                continue
    return None


class Bridge:
    def __init__(self, desktop: Path, profile: str):
        self.desktop = desktop
        self.profile = profile
        self.token = secrets.token_hex(24)
        self.proc: subprocess.Popen[bytes] | None = None
        self.base = ""

    def start(self) -> None:
        env = os.environ.copy()
        env["HOME"] = str(Path.home())
        env["WPMMCC_SECRET_BACKEND"] = "file"
        env["WPMMCC_UI_BRIDGE_TOKEN"] = self.token
        env["WPMMCC_ALLOW_LOCAL_API_URL"] = "1"
        self.proc = subprocess.Popen(
            [str(self.desktop), "--profile", self.profile, "--ui-bridge", "127.0.0.1:0"],
            env=env,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        assert self.proc.stdout and self.proc.stderr
        first = self.proc.stdout.readline().decode().strip()
        if not first:
            err = self.proc.stderr.read().decode("utf-8", "replace")
            raise RuntimeError(f"ui-bridge exited early ({self.profile}): {err}")
        banner = json.loads(first)
        self.base = f"http://{banner['listen_addr']}"
        for s in (self.proc.stdout, self.proc.stderr):
            threading.Thread(target=lambda stream=s: stream.read(), daemon=True).start()
        deadline = time.time() + 30
        while time.time() < deadline:
            st, body = http_json(f"{self.base}/api/ui/health", timeout=2)
            if st == 200 and body.get("ok"):
                log(f"ui-bridge {self.profile} @ {self.base}")
                return
            time.sleep(0.2)
        raise RuntimeError(f"ui-bridge health timeout ({self.profile})")

    def stop(self) -> None:
        if self.proc and self.proc.poll() is None:
            self.proc.terminate()
            try:
                self.proc.wait(timeout=8)
            except subprocess.TimeoutExpired:
                self.proc.kill()

    def approve(self, rid: str, *, approved: bool = True) -> str:
        # issue ticket for L3; reject path still mints ticket then CLI/dispatch carries approved=false
        st, body = http_json(
            f"{self.base}/api/ui/approve-l3-request",
            method="POST",
            headers={"X-Wpmmcc-Ui-Token": self.token, "Content-Type": "application/json"},
            body={"request_id": rid, "ttl_secs": 180},
        )
        if st != 200 or not body.get("ticket"):
            raise RuntimeError(f"approve-l3-request failed: {body}")
        return str(body["ticket"])

    def dispatch(self, request: dict, project_dir: Path, timeout: float = 300) -> dict:
        st, body = http_json(
            f"{self.base}/api/ui/dispatch",
            method="POST",
            headers={"X-Wpmmcc-Ui-Token": self.token, "Content-Type": "application/json"},
            body={"project_dir": str(project_dir), "request": request},
            timeout=timeout,
        )
        if st != 200:
            raise RuntimeError(f"dispatch http {st}: {body}")
        return body


class Harness:
    def __init__(self, cli: Path, desktop: Path, relay: Path, cloud: Path, keep: bool):
        self.cli = cli
        self.desktop = desktop
        self.relay = relay
        self.cloud = cloud
        self.keep = keep
        self.checks: list[dict[str, Any]] = []
        self.bridge_a: Bridge | None = None
        self.bridge_b: Bridge | None = None
        self.cloud_proc: subprocess.Popen[bytes] | None = None
        self.relay_proc: subprocess.Popen[bytes] | None = None
        self.cloud_url = ""
        self.relay_url = ""
        self.tmp = Path(tempfile.mkdtemp(prefix="wpmmcc-collab-deep-"))
        self.sender = WORK / "sender-monorepo"
        self.receiver = WORK / "receiver-monorepo"

    def record(self, name: str, ok: bool, detail: str = "") -> None:
        status = "PASS" if ok else "FAIL"
        self.checks.append({"name": name, "status": status, "detail": detail})
        log(f"{status}: {name}" + (f" — {detail}" if detail else ""))

    def assert_true(self, cond: bool, name: str, detail: str = "") -> None:
        self.record(name, bool(cond), detail if not cond else detail)

    def run_cli(
        self,
        args: list[str],
        *,
        profile: str,
        project_dir: Path | None = None,
        bridge: Bridge | None = None,
        expect_ok: bool = True,
        timeout: int = 180,
    ) -> tuple[bool, dict | None, str]:
        def once(ticket: str | None = None) -> tuple[int, dict | None, str]:
            cmd = [str(self.cli), "--json", "--profile", profile]
            if project_dir is not None:
                cmd.extend(["--project-dir", str(project_dir)])
            if ticket:
                cmd.extend(["--ui-ticket", ticket])
            cmd.extend(args)
            env = os.environ.copy()
            env["HOME"] = str(Path.home())
            env["WPMMCC_SECRET_BACKEND"] = "file"
            env["WPMMCC_ALLOW_LOCAL_API_URL"] = "1"
            p = subprocess.run(cmd, env=env, capture_output=True, text=True, timeout=timeout)
            out = (p.stdout or "") + (p.stderr or "")
            return p.returncode, parse_json_line(p.stdout or ""), out

        rc, envj, out = once()
        if envj and envj.get("ok"):
            return True, envj, out
        err = (envj or {}).get("error") or {}
        if bridge and err.get("code") == "AUTH_HUMAN_APPROVAL_REQUIRED":
            m = L3REQ_RE.search(f"{err.get('hint', '')} {err.get('message', '')} {out}")
            if m:
                rc2, envj2, out2 = once(bridge.approve(m.group(0)))
                ok = bool(envj2 and envj2.get("ok"))
                if expect_ok and not ok:
                    raise RuntimeError(f"L3 retry failed for {args}: {envj2} {out2}")
                return ok, envj2, out2
        if expect_ok:
            raise RuntimeError(f"CLI failed {args}: rc={rc} env={envj} out={out[:800]}")
        return False, envj, out

    def prepare_projects(self) -> None:
        WORK.mkdir(parents=True, exist_ok=True)
        src = Path.home() / "wpmmcc-projects-product-qa-deep" / "03-monorepo-fullstack"
        if not src.is_dir():
            raise RuntimeError(f"missing deep monorepo project at {src}; run container deep test first")

        # Fresh profiles avoid stale cloud sessions pointing at :8787 or old ticket schemas.
        for prof in (PROFILE_A, PROFILE_B):
            shutil.rmtree(Path.home() / f".wpmmcc-dev-{prof}", ignore_errors=True)

        for dest, prof, name in (
            (self.sender, PROFILE_A, "Collab Deep Sender"),
            (self.receiver, PROFILE_B, "Collab Deep Receiver"),
        ):
            if dest.exists():
                shutil.rmtree(dest)
            ok, envj, _ = self.run_cli(
                ["init", "--dir", str(dest), "--name", name, "--project-type", "monorepo"],
                profile=prof,
            )
            if not ok:
                raise RuntimeError(f"init {name} failed: {envj}")
            # Seed with real monorepo artifacts (package manifests / README / compose) — skip bulky node_modules/.git
            for rel in (
                "README.md",
                "AGENTS.md",
                "docker-compose.yml",
                "compose.yaml",
                "package.json",
                "apps",
                "services",
                "packages",
                "web",
                "api",
            ):
                p = src / rel
                if not p.exists():
                    continue
                target = dest / rel
                if p.is_dir():
                    shutil.copytree(
                        p,
                        target,
                        dirs_exist_ok=True,
                        ignore=shutil.ignore_patterns(
                            "node_modules", ".git", "target", "dist", "build", ".next", "__pycache__"
                        ),
                    )
                else:
                    target.parent.mkdir(parents=True, exist_ok=True)
                    shutil.copy2(p, target)
            # Collab payload markers
            note = dest / "src"
            note.mkdir(parents=True, exist_ok=True)
            if dest == self.sender:
                (note / "collab_note.txt").write_text("deep-collab-e2ee-line1\ndeep-collab-e2ee-line2\n", encoding="utf-8")
                (dest / ".env").write_text("LOCAL_SECRET=sender_only_do_not_leak\n", encoding="utf-8")
            else:
                (dest / ".env").write_text("LOCAL_SECRET=receiver_keep_me\n", encoding="utf-8")
        log(f"prepared sender={self.sender} receiver={self.receiver}")

    def start_cloud_and_relay(self) -> None:
        cloud_port = reserve_port()
        relay_port = reserve_port()
        self.cloud_url = f"http://127.0.0.1:{cloud_port}"
        self.relay_url = f"http://127.0.0.1:{relay_port}"
        cloud_data = self.tmp / "cloud-data"
        relay_data = self.tmp / "relay-data"
        cloud_data.mkdir(parents=True, exist_ok=True)
        relay_data.mkdir(parents=True, exist_ok=True)
        env = os.environ.copy()
        env["WPMMCC_EXPOSE_DEV_TOKENS"] = "1"
        env["WPMMCC_RATE_LIMIT_PER_MIN"] = "600"
        self.cloud_proc = subprocess.Popen(
            [
                str(self.cloud),
                "--listen",
                f"127.0.0.1:{cloud_port}",
                "--data-dir",
                str(cloud_data),
                "--billing-hmac-secret",
                BILLING_HMAC,
                "--internal-hmac-secret",
                INTERNAL_HMAC,
                "--cdn-hmac-secret",
                CDN_HMAC,
                "--admin-secret",
                ADMIN_SECRET,
            ],
            env=env,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        deadline = time.time() + 25
        while time.time() < deadline:
            if self.cloud_proc.poll() is not None:
                err = (self.cloud_proc.stderr.read() if self.cloud_proc.stderr else b"").decode("utf-8", "replace")
                raise RuntimeError(f"cloud-api exited early: {err}")
            st_h, h = http_json(f"{self.cloud_url}/health", timeout=2)
            if st_h == 200 and h.get("ok"):
                break
            time.sleep(0.15)
        else:
            raise RuntimeError("cloud-api health timeout")

        st, pk = http_json(f"{self.cloud_url}/v1/meta/relay-public-key")
        if st != 200 or not pk.get("public_key_b64"):
            raise RuntimeError(f"relay pubkey fetch failed: {st} {pk}")
        self.relay_proc = subprocess.Popen(
            [
                str(self.relay),
                "--listen",
                f"127.0.0.1:{relay_port}",
                "--data-dir",
                str(relay_data),
                "--cloud-pub-b64",
                str(pk["public_key_b64"]),
                "--cloud-api-url",
                self.cloud_url,
                "--internal-hmac-secret",
                INTERNAL_HMAC,
                "--relay-id",
                "relay-default",
            ],
            env=os.environ.copy(),
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        deadline = time.time() + 25
        while time.time() < deadline:
            if self.relay_proc.poll() is not None:
                err = (self.relay_proc.stderr.read() if self.relay_proc.stderr else b"").decode("utf-8", "replace")
                raise RuntimeError(f"relay exited early: {err}")
            st_h, h = http_json(f"{self.relay_url}/health", timeout=2)
            if st_h == 200 and h.get("ok"):
                log(f"paired cloud={self.cloud_url} relay={self.relay_url}")
                return
            time.sleep(0.2)
        raise RuntimeError("relay health timeout")

    def _register_and_pay(self, email: str) -> dict:
        password = "QaTest!23456"
        st, reg = http_json(
            f"{self.cloud_url}/v1/auth/register",
            method="POST",
            body={"email": email, "password": password, "device_id": f"dev-{email}"},
        )
        if st != 200 or not reg.get("access_token"):
            raise RuntimeError(f"register {email} failed: {st} {reg}")
        tok = str(reg["access_token"])
        uid = reg.get("user_id") or (reg.get("user") or {}).get("id")
        st_c, co = http_json(
            f"{self.cloud_url}/v1/billing/checkout",
            method="POST",
            headers={"Authorization": f"Bearer {tok}", "Content-Type": "application/json"},
            body={"sku": "membership_annual_15usd", "provider": "sandbox"},
        )
        if st_c != 200 or not co.get("order_id"):
            raise RuntimeError(f"checkout {email} failed: {st_c} {co}")
        wb = json.dumps({"order_id": co["order_id"], "status": "paid"}).encode()
        st_w, _ = http_json(
            f"{self.cloud_url}/v1/billing/webhook",
            method="POST",
            raw_body=wb,
            headers={"Content-Type": "application/json", "X-Billing-Signature": sign_hmac_b64(BILLING_HMAC, wb)},
        )
        if st_w != 200:
            raise RuntimeError(f"sandbox pay {email} failed: {st_w}")
        return {"email": email, "token": tok, "user_id": uid, "password": password}

    def load_accounts(self) -> tuple[dict, dict]:
        suffix = secrets.token_hex(3)
        pro = self._register_and_pay(f"pro-collab-deep-{suffix}@local.test")
        collab = self._register_and_pay(f"collab-deep-{suffix}@local.test")
        return pro, collab

    def cloud_login(self, profile: str, email: str, token: str) -> None:
        ok, envj, _ = self.run_cli(
            ["cloud", "login", "--api-url", self.cloud_url, "--email", email, "--token", token],
            profile=profile,
            bridge=self.bridge_a if profile == PROFILE_A else self.bridge_b,
        )
        if not ok:
            raise RuntimeError(f"cloud login {email} failed: {envj}")

    def run(self) -> int:
        self.start_cloud_and_relay()
        st, health = http_json(f"{self.cloud_url}/health")
        self.assert_true(st == 200 and health.get("ok"), "paired cloud-api health", str(health))
        if not (st == 200 and health.get("ok")):
            return 1

        # Wipe profiles + seed projects BEFORE ui-bridge so L3 pending queues share the same profile store.
        self.prepare_projects()
        self.bridge_a = Bridge(self.desktop, PROFILE_A)
        self.bridge_b = Bridge(self.desktop, PROFILE_B)
        self.bridge_a.start()
        self.bridge_b.start()

        # --- P2P identity (CLI + desktop dispatch) ---
        ok, envj, _ = self.run_cli(["p2p", "identity"], profile=PROFILE_A, project_dir=self.sender)
        node_a = ((envj or {}).get("data") or {}).get("node_id")
        self.assert_true(ok and bool(node_a), "CLI p2p identity (sender)", str(node_a))

        disp = self.bridge_b.dispatch({"command": "p2p_identity"}, self.receiver)
        node_b = (disp.get("data") or disp.get("result") or {}).get("node_id") if disp.get("ok") else None
        if not node_b and isinstance(disp.get("data"), dict):
            node_b = disp["data"].get("node_id")
        # dispatch envelope shapes vary; accept nested ok/data
        if not node_b:
            inner = disp.get("response") or disp
            data = inner.get("data") if isinstance(inner, dict) else None
            if isinstance(data, dict):
                node_b = data.get("node_id")
            ok_disp = bool(disp.get("ok") or (isinstance(inner, dict) and inner.get("ok")))
        else:
            ok_disp = True
        self.assert_true(ok_disp and bool(node_b or disp.get("ok")), "Desktop dispatch p2p_identity (receiver)", json.dumps(disp)[:400])

        # --- Offline pack / diff / apply on real monorepo content ---
        bundle = WORK / "deep-collab-full.tar.zst"
        if bundle.exists():
            bundle.unlink()
        ok, envj, _ = self.run_cli(
            ["p2p", "pack", "--output", str(bundle), "--full"],
            profile=PROFILE_A,
            project_dir=self.sender,
        )
        packed = ((envj or {}).get("data") or {})
        self.assert_true(
            ok and bundle.is_file() and packed.get("files_packed", packed.get("file_count", 1)) >= 1,
            "P2P pack real monorepo project",
            f"size={bundle.stat().st_size} data={json.dumps(packed)[:240]}",
        )

        ok, envj, _ = self.run_cli(
            ["p2p", "diff", "--bundle", str(bundle)],
            profile=PROFILE_B,
            project_dir=self.receiver,
        )
        diff = ((envj or {}).get("data") or {})
        added = diff.get("added_count")
        if added is None and isinstance(diff.get("diff"), dict):
            added = diff["diff"].get("added_count")
        self.assert_true(ok and (added is None or added >= 1 or bool(diff)), "P2P diff receiver vs pack", json.dumps(diff)[:300])

        # Non-TTY apply must be L3 blocked
        ok_blk, env_blk, _ = self.run_cli(
            ["p2p", "apply", "--bundle", str(bundle)],
            profile=PROFILE_B,
            project_dir=self.receiver,
            expect_ok=False,
        )
        err_code = ((env_blk or {}).get("error") or {}).get("code")
        self.assert_true(
            (not ok_blk) and err_code == "AUTH_HUMAN_APPROVAL_REQUIRED",
            "P2P apply blocked without L3 ticket",
            str(err_code),
        )

        ok, envj, _ = self.run_cli(
            ["p2p", "apply", "--bundle", str(bundle)],
            profile=PROFILE_B,
            project_dir=self.receiver,
            bridge=self.bridge_b,
        )
        note_path = self.receiver / "src" / "collab_note.txt"
        env_ok = (self.receiver / ".env").read_text(encoding="utf-8") == "LOCAL_SECRET=receiver_keep_me\n"
        note_ok = note_path.is_file() and "deep-collab-e2ee-line1" in note_path.read_text(encoding="utf-8")
        self.assert_true(ok and note_ok and env_ok, "P2P apply via desktop L3 ticket (.env shielded)", f"note_ok={note_ok} env_ok={env_ok}")

        # --- Live Assist: propose → reject (desktop HumanUi) → propose → approve (CLI+ticket) ---
        ok, envj, _ = self.run_cli(
            [
                "p2p",
                "assist-propose",
                "--peer",
                "nd_helper_deep",
                "--tier",
                "controlled-assist",
                "--summary",
                "Deep collab reject path",
                "--cmd",
                "echo reject-me",
            ],
            profile=PROFILE_B,
            project_dir=self.receiver,
        )
        req_rej = ((envj or {}).get("data") or {}).get("request_id")
        self.assert_true(ok and bool(req_rej), "Live Assist propose (reject path)", str(req_rej))

        # CLI without ticket must be L3-blocked
        ok_blk, env_blk, out_blk = self.run_cli(
            ["p2p", "assist-approve", "--id", str(req_rej), "--approved"],
            profile=PROFILE_B,
            project_dir=self.receiver,
            expect_ok=False,
        )
        err = (env_blk or {}).get("error") or {}
        self.assert_true(
            (not ok_blk) and err.get("code") == "AUTH_HUMAN_APPROVAL_REQUIRED",
            "Live Assist approve gated by L3",
            str(err.get("code")),
        )

        # Reject via desktop ui-bridge (HumanUi can execute L3 directly with approved=false)
        assert self.bridge_b is not None
        rej_body = self.bridge_b.dispatch(
            {"command": "p2p_assist_approve", "params": {"request_id": req_rej, "approved": False}},
            self.receiver,
        )
        status = None
        data = rej_body.get("data")
        if isinstance(data, dict):
            status = data.get("status")
        assist_file = self.receiver / ".wpmmcc-dev" / "assist" / f"{req_rej}.json"
        if assist_file.is_file():
            status = json.loads(assist_file.read_text(encoding="utf-8")).get("status")
        self.assert_true(
            rej_body.get("ok") is True and status == "rejected_by_human",
            "Live Assist reject via desktop dispatch",
            f"status={status} body={json.dumps(rej_body)[:300]}",
        )

        # Approve path via CLI + desktop-minted ui-ticket
        ok, envj, _ = self.run_cli(
            [
                "p2p",
                "assist-propose",
                "--peer",
                "nd_helper_deep",
                "--tier",
                "controlled-assist",
                "--summary",
                "Deep collab approve path",
                "--cmd",
                "echo approve-me",
            ],
            profile=PROFILE_B,
            project_dir=self.receiver,
        )
        req_ok = ((envj or {}).get("data") or {}).get("request_id")
        ok, envj, _ = self.run_cli(
            ["p2p", "assist-approve", "--id", str(req_ok), "--approved"],
            profile=PROFILE_B,
            project_dir=self.receiver,
            bridge=self.bridge_b,
        )
        st_ap = ((envj or {}).get("data") or {}).get("status")
        self.assert_true(ok and st_ap == "approved_by_human", "Live Assist approve via desktop L3 ticket", str(st_ap))

        # --- Relay E2EE push/pull on real projects with Pro + Collab accounts ---
        pro, collab = self.load_accounts()
        self.cloud_login(PROFILE_A, pro["email"], pro["token"])
        self.cloud_login(PROFILE_B, collab["email"], collab["token"])

        st_sp, sp = http_json(
            f"{self.cloud_url}/v1/shared-projects",
            method="POST",
            headers={"Authorization": f"Bearer {pro['token']}", "Content-Type": "application/json"},
            body={"name": f"qa-collab-deep-{int(time.time())}"},
        )
        self.assert_true(st_sp == 200 and bool(sp.get("shared_project_id")), "Pro create shared project", str(sp)[:200])
        shr_id = sp.get("shared_project_id", "")

        st_inv, inv = http_json(
            f"{self.cloud_url}/v1/shared-projects/{shr_id}/invitations",
            method="POST",
            headers={"Authorization": f"Bearer {pro['token']}", "Content-Type": "application/json"},
            body={"email_or_id": collab["email"]},
        )
        self.assert_true(st_inv == 200 and inv.get("ok"), "Invite collab (opaque)", str(inv)[:200])
        st_in, inbox = http_json(
            f"{self.cloud_url}/v1/shared-projects/invitations",
            headers={"Authorization": f"Bearer {collab['token']}"},
        )
        pending = next(
            (
                i
                for i in (inbox.get("invitations") or [])
                if i.get("shared_project_id") == shr_id and i.get("status") == "pending"
            ),
            None,
        )
        self.assert_true(st_in == 200 and pending is not None, "Collab invitation inbox", json.dumps(inbox)[:240])
        if pending:
            st_acc, acc = http_json(
                f"{self.cloud_url}/v1/shared-projects/invitations/{pending['invitation_id']}/accept",
                method="POST",
                headers={"Authorization": f"Bearer {collab['token']}", "Content-Type": "application/json"},
                body={},
            )
            self.assert_true(st_acc == 200, "Collab accept invitation", str(acc)[:200])

        # New sender-only file avoids conflicts from the earlier offline pack/apply on shared paths.
        marker_rel = Path("src") / "relay_only_marker.txt"
        marker_body = f"relay-push-marker-{shr_id}\n"
        (self.sender / marker_rel).write_text(marker_body, encoding="utf-8")
        e2ee = base64.b64encode(hashlib.sha256(f"collab-deep-{shr_id}".encode()).digest()).decode()
        ok, envj, _ = self.run_cli(
            ["p2p", "push", "--shared-project-id", shr_id, "--relay-url", self.relay_url, "--e2ee-key", e2ee],
            profile=PROFILE_A,
            project_dir=self.sender,
            bridge=self.bridge_a,
            timeout=240,
        )
        push = (envj or {}).get("data") or {}
        self.assert_true(
            ok
            and push.get("e2ee_encrypted") is True
            and push.get("signature_verified") is True
            and bool(push.get("transfer_id")),
            "Relay E2EE p2p push",
            json.dumps(push)[:300],
        )

        if ok and push.get("transfer_id"):
            pull_args = [
                "p2p",
                "pull",
                "--shared-project-id",
                shr_id,
                "--relay-url",
                self.relay_url,
                "--transfer-id",
                str(push["transfer_id"]),
                "--total-chunks",
                str(push.get("chunk_count") or 1),
                "--expected-blake3",
                str(push.get("bundle_blake3") or ""),
                "--e2ee-key",
                e2ee,
                "--apply",
            ]
            ok_p, env_p, _ = self.run_cli(
                pull_args,
                profile=PROFILE_B,
                project_dir=self.receiver,
                bridge=self.bridge_b,
                timeout=240,
            )
            pull = (env_p or {}).get("data") or {}
            arrived = self.receiver / marker_rel
            marker_ok = arrived.is_file() and arrived.read_text(encoding="utf-8") == marker_body
            env_ok = (self.receiver / ".env").read_text(encoding="utf-8") == "LOCAL_SECRET=receiver_keep_me\n"
            self.assert_true(
                ok_p and pull.get("applied") is True and marker_ok and env_ok,
                "Relay E2EE p2p pull --apply via L3",
                f"marker_ok={marker_ok} env_ok={env_ok} pull={json.dumps(pull)[:240]}",
            )

            # sync inbox via desktop
            inbox_disp = self.bridge_b.dispatch(
                {"command": "p2p_sync_inbox", "params": {"shared_project_id": shr_id, "relay_url": self.relay_url}},
                self.receiver,
            )
            self.assert_true(
                bool(inbox_disp.get("ok") or (inbox_disp.get("data") is not None)),
                "Desktop p2p_sync_inbox dispatch",
                json.dumps(inbox_disp)[:300],
            )

            # W8 Collaborator p2p env-check zero-plaintext assertion
            (self.receiver / ".env.prod.example").write_text(
                "APP_PORT=8080\nOPENAI_API_KEY=\nPG_PASS=\n",
                encoding="utf-8",
            )
            ok_chk, env_chk, raw_chk = self.run_cli(
                ["p2p", "env-check"],
                profile=PROFILE_B,
                project_dir=self.receiver,
                bridge=self.bridge_b,
            )
            chk_data = (env_chk or {}).get("data") or {}
            missing_keys = chk_data.get("missing_secret_keys") or []
            self.assert_true(
                ok_chk
                and "OPENAI_API_KEY" in missing_keys
                and "PG_PASS" in missing_keys
                and "APP_PORT" not in missing_keys
                and "receiver_keep_me" not in raw_chk,
                "W8 collaborator p2p env-check reports missing secret keys with zero plaintext",
                f"missing={missing_keys} raw_len={len(raw_chk)}",
            )

        report = {
            "ok": all(c["status"] == "PASS" for c in self.checks),
            "passed": sum(1 for c in self.checks if c["status"] == "PASS"),
            "failed": sum(1 for c in self.checks if c["status"] == "FAIL"),
            "checks": self.checks,
            "sender": str(self.sender),
            "receiver": str(self.receiver),
            "cloud_url": self.cloud_url,
            "relay_url": self.relay_url,
            "shared_project_id": shr_id,
            "bridge_a": self.bridge_a.base if self.bridge_a else "",
            "bridge_b": self.bridge_b.base if self.bridge_b else "",
        }
        out = ROOT / "docs" / "local-product-qa-collab-deep.json"
        out.write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        log(f"Wrote {out} ({report['passed']} pass / {report['failed']} fail)")
        return 0 if report["ok"] else 1

    def cleanup(self) -> None:
        for b in (self.bridge_a, self.bridge_b):
            if b:
                b.stop()
        for proc in (self.relay_proc, self.cloud_proc):
            if proc and proc.poll() is None:
                proc.terminate()
                try:
                    proc.wait(timeout=5)
                except Exception:
                    proc.kill()
        if not self.keep and self.tmp.exists():
            shutil.rmtree(self.tmp, ignore_errors=True)
        elif self.keep:
            log(f"keeping tmp {self.tmp} and projects under {WORK}")


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--cli", type=Path, default=ROOT / "target/release/wpmmcc-dev")
    ap.add_argument("--desktop", type=Path, default=ROOT / "target/release/wpmmcc-desktop")
    ap.add_argument("--relay", type=Path, default=ROOT / "target/release/wpmmcc-relay-server")
    ap.add_argument("--cloud", type=Path, default=ROOT / "target/release/wpmmcc-cloud-api")
    ap.add_argument("--keep", action="store_true")
    args = ap.parse_args()
    for p in (args.cli, args.desktop, args.relay, args.cloud):
        if not p.is_file():
            print(f"missing binary: {p}", file=sys.stderr)
            return 2
    os.environ["HOME"] = str(Path.home().resolve())
    # Avoid polluted XDG from prior QA runs
    for k in ("XDG_CONFIG_HOME", "XDG_DATA_HOME", "XDG_CACHE_HOME"):
        os.environ.pop(k, None)
    h = Harness(args.cli, args.desktop, args.relay, args.cloud, args.keep)
    try:
        return h.run()
    finally:
        h.cleanup()


if __name__ == "__main__":
    raise SystemExit(main())
