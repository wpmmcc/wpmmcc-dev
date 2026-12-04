#!/usr/bin/env python3
"""Local e2e: membership isolation + official templates + create-project + plugin dirs.

Requires running cloud-api (default http://127.0.0.1:8787).
Uses release CLI + `wpmmcc-desktop --ui-bridge` (HumanUi dispatch + L3 ticket approve).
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
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any


ROOT = Path(__file__).resolve().parents[1]
L3REQ_RE = re.compile(r"l3req_[0-9a-f]{32}")
DEFAULT_BILLING_HMAC = "mock-billing-hmac"


def sign_hmac_b64(secret: str, payload: bytes) -> str:
    digest = hmac.new(secret.encode("utf-8"), payload, hashlib.sha256).digest()
    return base64.b64encode(digest).decode("ascii")


def http_json(
    url: str,
    *,
    method: str = "GET",
    headers: dict[str, str] | None = None,
    body: dict | None = None,
    raw: bytes | None = None,
    timeout: float = 60,
) -> tuple[int, Any]:
    data = raw
    hdrs = dict(headers or {})
    if body is not None:
        data = json.dumps(body, ensure_ascii=False).encode("utf-8")
        hdrs.setdefault("Content-Type", "application/json")
    req = urllib.request.Request(url, data=data, headers=hdrs, method=method)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw_body = resp.read()
            if not raw_body:
                return resp.status, {}
            try:
                return resp.status, json.loads(raw_body.decode("utf-8"))
            except json.JSONDecodeError:
                return resp.status, {"raw": raw_body.decode("utf-8", "replace")}
    except urllib.error.HTTPError as e:
        raw_body = e.read()
        try:
            return e.code, json.loads(raw_body.decode("utf-8"))
        except Exception:
            return e.code, {"raw": raw_body.decode("utf-8", "replace")}


def wait_healthy(api: str, timeout: float = 30) -> None:
    deadline = time.time() + timeout
    last: Any = None
    while time.time() < deadline:
        try:
            st, body = http_json(f"{api}/health", timeout=3)
            if st == 200 and body.get("ok"):
                return
            last = (st, body)
        except Exception as e:  # noqa: BLE001
            last = e
        time.sleep(0.4)
    raise RuntimeError(f"cloud-api not healthy at {api}: {last}")


def encode_header(value: str) -> str:
    try:
        value.encode("ascii")
        return value
    except UnicodeEncodeError:
        return urllib.parse.quote(value, safe="")


def build_isolated_env(isolated_home: Path, *, api: str) -> dict[str, str]:
    env = os.environ.copy()
    home_str = str(isolated_home)
    env["HOME"] = home_str
    env["USERPROFILE"] = home_str
    env["XDG_CONFIG_HOME"] = str(isolated_home / ".config")
    env["XDG_DATA_HOME"] = str(isolated_home / ".local" / "share")
    env["XDG_CACHE_HOME"] = str(isolated_home / ".cache")
    env["WPMMCC_SECRET_BACKEND"] = "file"
    env["WPMMCC_CLOUD_API_URL"] = api
    env["WPMMCC_ALLOW_LOCAL_API_URL"] = "1"
    env["RUST_LOG"] = env.get("RUST_LOG", "warn")
    existing = env.get("NO_PROXY") or env.get("no_proxy") or ""
    parts = [p.strip() for p in existing.split(",") if p.strip()]
    for host in ("127.0.0.1", "localhost"):
        if host not in parts:
            parts.append(host)
    env["NO_PROXY"] = ",".join(parts)
    env["no_proxy"] = env["NO_PROXY"]
    return env


def parse_json_line(stdout_text: str) -> dict[str, Any] | None:
    for line in reversed(stdout_text.splitlines()):
        s = line.strip()
        if s.startswith("{") and s.endswith("}"):
            try:
                return json.loads(s)
            except json.JSONDecodeError:
                continue
    return None


class DesktopUiBridge:
    def __init__(self, desktop_bin: Path, profile: str, isolated_home: Path, api: str) -> None:
        self.desktop_bin = desktop_bin
        self.profile = profile
        self.isolated_home = isolated_home
        self.api = api
        self.profile_dir = isolated_home / f".wpmmcc-dev-{profile}"
        self.ui_token = secrets.token_hex(24)
        self.proc: subprocess.Popen[bytes] | None = None
        self.base_url = ""

    def start(self) -> None:
        env = build_isolated_env(self.isolated_home, api=self.api)
        env["WPMMCC_UI_BRIDGE_TOKEN"] = self.ui_token
        self.proc = subprocess.Popen(
            [
                str(self.desktop_bin),
                "--profile",
                self.profile,
                "--ui-bridge",
                "127.0.0.1:0",
            ],
            env=env,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        assert self.proc.stdout is not None and self.proc.stderr is not None
        first = self.proc.stdout.readline().decode("utf-8", "replace").strip()
        if not first:
            err = self.proc.stderr.read().decode("utf-8", "replace")
            raise RuntimeError(f"ui-bridge exited early: {err}")
        banner = json.loads(first)
        listen = banner.get("listen_addr")
        if not banner.get("ok") or not isinstance(listen, str):
            raise RuntimeError(f"bad ui-bridge banner: {banner}")
        self.base_url = f"http://{listen}"
        for stream in (self.proc.stdout, self.proc.stderr):
            threading.Thread(target=lambda s=stream: s.read(), daemon=True).start()
        deadline = time.time() + 25
        while time.time() < deadline:
            if self.proc.poll() is not None:
                raise RuntimeError(f"ui-bridge died rc={self.proc.returncode}")
            try:
                st, body = http_json(f"{self.base_url}/api/ui/health", timeout=2)
                if st == 200 and body.get("ok") and self.profile_dir.joinpath("daemon.json").is_file():
                    return
            except Exception:
                pass
            time.sleep(0.15)
        raise RuntimeError("ui-bridge health timeout")

    def stop(self) -> None:
        if self.proc and self.proc.poll() is None:
            self.proc.terminate()
            try:
                self.proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self.proc.kill()
                self.proc.wait(timeout=5)
        self.proc = None

    def _hdrs(self) -> dict[str, str]:
        return {"X-Wpmmcc-Ui-Token": self.ui_token, "Content-Type": "application/json"}

    def profile_info(self) -> dict[str, Any]:
        st, body = http_json(
            f"{self.base_url}/api/ui/profile-info",
            headers={"X-Wpmmcc-Ui-Token": self.ui_token},
            timeout=10,
        )
        if st != 200:
            raise RuntimeError(f"profile-info {st}: {body}")
        return body

    def dispatch(self, request: dict[str, Any], project_dir: Path | None = None) -> dict[str, Any]:
        st, body = http_json(
            f"{self.base_url}/api/ui/dispatch",
            method="POST",
            headers=self._hdrs(),
            body={
                "project_dir": str(project_dir) if project_dir else None,
                "request": request,
            },
            timeout=120,
        )
        if st != 200:
            raise RuntimeError(f"dispatch http {st}: {body}")
        return body

    def approve_l3(self, request_id: str, ttl_secs: int = 90) -> str:
        st, body = http_json(
            f"{self.base_url}/api/ui/approve-l3-request",
            method="POST",
            headers=self._hdrs(),
            body={"request_id": request_id, "ttl_secs": ttl_secs},
            timeout=15,
        )
        if st != 200 or not body.get("ok") or not body.get("ticket"):
            raise RuntimeError(f"approve-l3 failed: {st} {body}")
        return str(body["ticket"])


def run_cli(
    cli: Path,
    args: list[str],
    *,
    env: dict[str, str],
    profile: str,
    cwd: Path | None = None,
    timeout: float = 180,
    ui_ticket: str | None = None,
) -> tuple[int, dict[str, Any] | None, str]:
    cmd = [str(cli), "--json", "--profile", profile, *args]
    if ui_ticket:
        cmd.extend(["--ui-ticket", ui_ticket])
    proc = subprocess.run(
        cmd,
        cwd=str(cwd or ROOT),
        env=env,
        capture_output=True,
        text=True,
        timeout=timeout,
    )
    combined = (proc.stdout or "") + "\n" + (proc.stderr or "")
    return proc.returncode, parse_json_line(proc.stdout or ""), combined


def run_cli_with_l3(
    cli: Path,
    args: list[str],
    *,
    env: dict[str, str],
    profile: str,
    bridge: DesktopUiBridge,
    cwd: Path | None = None,
    timeout: float = 180,
) -> tuple[int, dict[str, Any] | None, str]:
    rc, envelope, out = run_cli(cli, args, env=env, profile=profile, cwd=cwd, timeout=timeout)
    if envelope and envelope.get("ok"):
        return rc, envelope, out
    err = (envelope or {}).get("error") or {}
    if err.get("code") != "AUTH_HUMAN_APPROVAL_REQUIRED":
        return rc, envelope, out
    combined = f"{err.get('hint', '')} {err.get('message', '')} {out}"
    m = L3REQ_RE.search(combined)
    if not m:
        return rc, envelope, out
    ticket = bridge.approve_l3(m.group(0))
    return run_cli(
        cli, args, env=env, profile=profile, cwd=cwd, timeout=timeout, ui_ticket=ticket
    )


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--api", default=os.environ.get("WPMMCC_CLOUD_API_URL", "http://127.0.0.1:8787"))
    ap.add_argument("--cli", default=str(ROOT / "target/release/wpmmcc-dev"))
    ap.add_argument("--desktop", default=str(ROOT / "target/release/wpmmcc-desktop"))
    ap.add_argument("--keep", action="store_true")
    args = ap.parse_args()

    cli = Path(args.cli).expanduser().resolve()
    desktop = Path(args.desktop).expanduser().resolve()
    if not cli.is_file() or not desktop.is_file():
        print(f"[FAIL] missing binaries cli={cli} desktop={desktop}", file=sys.stderr)
        return 2

    wait_healthy(args.api)
    print(f"[OK] cloud-api healthy at {args.api}")

    st, tpk = http_json(f"{args.api}/v1/meta/template-public-key")
    assert st == 200 and tpk.get("public_key_b64"), tpk
    registry_pubkey = str(tpk["public_key_b64"])
    print(f"[OK] pinned template registry pubkey ({registry_pubkey[:12]}…)")

    tmp = Path(tempfile.mkdtemp(prefix="wpmmcc-membership-e2e-"))
    home = tmp / "home"
    home.mkdir()
    profile = f"memb-e2e-{secrets.token_hex(3)}"
    env = build_isolated_env(home, api=args.api)
    env["WPMMCC_TEMPLATE_REGISTRY_PUBKEY"] = registry_pubkey
    bridge = DesktopUiBridge(desktop, profile, home, args.api)

    try:
        bridge.start()
        print(f"[OK] ui-bridge {bridge.base_url} profile={profile}")

        suffix = secrets.token_hex(4)
        free_email = f"free-{suffix}@scenario.test"
        pro_email = f"pro-{suffix}@scenario.test"
        password = "ScenarioTest!234"

        st, free_reg = http_json(
            f"{args.api}/v1/auth/register",
            method="POST",
            body={"email": free_email, "password": password, "display_name": "Free User"},
        )
        assert st == 200 and free_reg.get("access_token") and free_reg.get("user_id"), free_reg
        free_token = free_reg["access_token"]
        free_uid = free_reg["user_id"]
        print(f"[OK] free user {free_email}")

        st, pro_reg = http_json(
            f"{args.api}/v1/auth/register",
            method="POST",
            body={"email": pro_email, "password": password, "display_name": "Pro User"},
        )
        assert st == 200 and pro_reg.get("access_token") and pro_reg.get("user_id"), pro_reg
        pro_token = pro_reg["access_token"]
        pro_uid = pro_reg["user_id"]
        print(f"[OK] pro user {pro_email}")

        billing_hmac = os.environ.get("WPMMCC_BILLING_HMAC_SECRET", DEFAULT_BILLING_HMAC)
        st, checkout = http_json(
            f"{args.api}/v1/billing/checkout",
            method="POST",
            headers={"Authorization": f"Bearer {pro_token}"},
            body={"sku": "membership_annual_15usd", "provider": "sandbox"},
        )
        assert st == 200 and checkout.get("order_id"), (st, checkout)
        wh_body = json.dumps(
            {"order_id": checkout["order_id"]}, separators=(",", ":")
        ).encode("utf-8")
        st, wh = http_json(
            f"{args.api}/v1/billing/webhook",
            method="POST",
            headers={
                "Content-Type": "application/json",
                "X-Billing-Signature": sign_hmac_b64(billing_hmac, wh_body),
            },
            raw=wh_body,
        )
        assert st == 200 and wh.get("ok"), (st, wh)
        st, me_pro = http_json(
            f"{args.api}/v1/me",
            headers={"Authorization": f"Bearer {pro_token}"},
        )
        assert st == 200 and me_pro.get("is_paid_member") is True, me_pro
        print(f"[OK] pro upgraded via sandbox checkout ({pro_uid})")

        admin_secret = os.environ.get("WPMMCC_ADMIN_SECRET", "dev-admin-secret")
        # Prefer admin secret header path used by local stack; fall back to bootstrap login.
        admin_hdr_base: dict[str, str] = {
            "X-Admin-Secret": admin_secret,
            "X-Admin-Actor": encode_header("local-scenario-admin"),
        }
        admin_token: str | None = None
        admin_user = os.environ.get("WPMMCC_BOOTSTRAP_ADMIN_EMAIL", "admin@local.test")
        admin_pass = os.environ.get("WPMMCC_BOOTSTRAP_ADMIN_PASSWORD", "admin-change-me")
        st, admin_login = http_json(
            f"{args.api}/v1/auth/login",
            method="POST",
            body={"email": admin_user, "password": admin_pass},
        )
        if st == 200 and admin_login.get("access_token"):
            admin_token = admin_login["access_token"]
            print(f"[OK] admin login as {admin_user}")
        else:
            print(f"[INFO] bootstrap admin login unavailable ({st}); using X-Admin-Secret")

        stage = tmp / "stage-official-wp"
        pkg = tmp / "official-scenario-wp.tplpkg"
        rc, env_json, out = run_cli_with_l3(
            cli,
            [
                "template",
                "official-use",
                "--id",
                "official-web-wordpress-cms",
                "--dir",
                str(stage),
                "--name",
                "Scenario Official WP",
            ],
            env=env,
            profile=profile,
            bridge=bridge,
            timeout=180,
        )
        assert rc == 0 and env_json and env_json.get("ok"), out[-800:]
        rc, env_json, out = run_cli_with_l3(
            cli,
            [
                "template",
                "pack",
                "--output",
                str(pkg),
                "--id",
                "official-scenario-wp",
                "--name",
                "官方场景 WordPress 模板",
                "--version",
                "1.0.0",
                "--description",
                "membership scenario official free template",
            ],
            env=env,
            profile=profile,
            bridge=bridge,
            cwd=stage,
            timeout=180,
        )
        assert rc == 0 and pkg.is_file(), out[-800:]
        pkg_bytes = pkg.read_bytes()

        slug = f"official-scenario-wp-{suffix}"
        hdrs = {
            **admin_hdr_base,
            "Content-Type": "application/octet-stream",
            "X-Template-Slug": slug,
            "X-Template-Name": encode_header("官方场景 WordPress 模板"),
            "X-Template-Profile": "web",
            "X-Template-Category": "cms",
            "X-Template-Tags": encode_header("cms,wordpress,scenario"),
            "X-Template-License": "MIT",
            "X-Template-Version": "1.0.0",
            "X-Template-Description": encode_header("membership scenario official free template"),
        }
        if admin_token:
            hdrs["Authorization"] = f"Bearer {admin_token}"
        st, pub = http_json(
            f"{args.api}/v1/admin/templates/upload",
            method="POST",
            headers=hdrs,
            raw=pkg_bytes,
            timeout=120,
        )
        assert st == 200 and pub.get("ok") and pub.get("template_id"), (st, pub)
        template_id = pub["template_id"]
        print(f"[OK] admin published official template {template_id}")

        st, catalog = http_json(
            f"{args.api}/v1/templates",
            headers={"Authorization": f"Bearer {free_token}"},
        )
        assert st == 200, catalog
        items = catalog.get("items") or catalog.get("templates") or []
        assert isinstance(items, list) and len(items) >= 1, catalog
        print(f"[OK] free user catalog has {len(items)} templates")

        # Login free via HumanUi dispatch (L3 allowed)
        login = bridge.dispatch(
            {
                "command": "cloud_login",
                "params": {
                    "api_base_url": args.api,
                    "email": free_email,
                    "access_token": free_token,
                },
            }
        )
        assert login.get("ok"), login
        info = bridge.profile_info()
        assert str(info.get("membership_key", "")).startswith("u_"), info
        membership_dir = Path(info["membership_dir"])
        plugins = Path(info["plugins_dir"])
        backups = membership_dir / "backups"
        assert membership_dir.is_dir() and plugins.is_dir(), (membership_dir, plugins)
        assert "memberships" in str(membership_dir)
        backups.mkdir(parents=True, exist_ok=True)
        print(f"[OK] free membership_dir={membership_dir}")

        (plugins / "marker-free.txt").write_text("free-plugin\n", encoding="utf-8")
        (backups / "marker-free.bak").write_text("free-backup\n", encoding="utf-8")
        # membership-scoped secret via file backend path (access_token already set by login)
        secrets_marker = membership_dir / "scenario-marker.json"
        secrets_marker.write_text(json.dumps({"who": "free", "uid": free_uid}), encoding="utf-8")

        # Persist explicit trust pin under profile (matches production TOFU reset path)
        bridge.profile_dir.mkdir(parents=True, exist_ok=True)
        (bridge.profile_dir / "trusted-template-registries.json").write_text(
            json.dumps({args.api.rstrip("/"): registry_pubkey}, indent=2) + "\n",
            encoding="utf-8",
        )

        proj_a = tmp / "proj-free"
        proj_a.mkdir()
        rc, env_json, out = run_cli_with_l3(
            cli,
            [
                "cloud",
                "install-template",
                "--template-id",
                template_id,
                "--dest",
                str(proj_a),
                "--name",
                "Free From Official",
                "--api-base-url",
                args.api,
            ],
            env=env,
            profile=profile,
            bridge=bridge,
            timeout=180,
        )
        assert rc == 0 and env_json and env_json.get("ok"), out[-800:]
        assert any(proj_a.iterdir()), proj_a
        print(f"[OK] free cloud install-template -> {proj_a}")

        # Switch to pro
        logout = bridge.dispatch({"command": "cloud_logout"})
        assert logout.get("ok"), logout
        login2 = bridge.dispatch(
            {
                "command": "cloud_login",
                "params": {
                    "api_base_url": args.api,
                    "email": pro_email,
                    "access_token": pro_token,
                },
            }
        )
        assert login2.get("ok"), login2
        info2 = bridge.profile_info()
        assert info2.get("membership_key", "").startswith("u_"), info2
        assert info2["membership_key"] != info["membership_key"], (info, info2)
        mh2 = Path(info2["membership_dir"])
        plugins2 = Path(info2["plugins_dir"])
        backups2 = mh2 / "backups"
        backups2.mkdir(parents=True, exist_ok=True)
        assert mh2 != membership_dir
        assert not (plugins2 / "marker-free.txt").exists()
        assert not (backups2 / "marker-free.bak").exists()
        assert not (mh2 / "scenario-marker.json").exists()
        (plugins2 / "marker-pro.txt").write_text("pro-plugin\n", encoding="utf-8")
        print(f"[OK] pro membership isolated dir={mh2}")

        assert (plugins / "marker-free.txt").read_text(encoding="utf-8") == "free-plugin\n"
        assert (backups / "marker-free.bak").read_text(encoding="utf-8") == "free-backup\n"
        assert json.loads(secrets_marker.read_text(encoding="utf-8"))["who"] == "free"
        print("[OK] free markers preserved after account switch")

        proj_b = tmp / "proj-pro"
        proj_b.mkdir()
        rc, env_json, out = run_cli_with_l3(
            cli,
            [
                "cloud",
                "install-template",
                "--template-id",
                template_id,
                "--dest",
                str(proj_b),
                "--name",
                "Pro From Official",
                "--api-base-url",
                args.api,
            ],
            env=env,
            profile=profile,
            bridge=bridge,
            timeout=180,
        )
        assert rc == 0 and env_json and env_json.get("ok"), out[-800:]
        assert any(proj_b.iterdir()), proj_b
        print(f"[OK] pro cloud install-template -> {proj_b}")

        # Second isolated HOME must not inherit membership trees
        home_b = tmp / "home-b"
        home_b.mkdir()
        env_b = build_isolated_env(home_b, api=args.api)
        rc, _, out = run_cli(cli, ["--help"], env=env_b, profile="other-home", timeout=30)
        assert rc == 0, out
        other_profile = home_b / ".wpmmcc-dev-other-home"
        assert not other_profile.exists() or not (other_profile / "memberships").exists() or not any(
            (other_profile / "memberships").glob("u_*")
        )
        print("[OK] separate HOME remains without foreign memberships")

        portal_ok = False
        for port in range(5180, 5220):
            try:
                st, _ = http_json(f"http://127.0.0.1:{port}/", timeout=1)
                if st == 200:
                    portal_ok = True
                    print(f"[OK] web portal reachable on :{port}")
                    break
            except Exception:
                continue
        if not portal_ok:
            print("[WARN] web portal not detected on 5180-5219")

        # Installed Applications bundle sanity
        app = Path("/Applications/wpmmcc-dev.app/Contents/MacOS/wpmmcc-desktop")
        assert app.is_file(), "Applications bundle missing"
        print(f"[OK] installed app present ({app.stat().st_size} bytes)")

        print("\n[PASS] membership scenario e2e")
        return 0
    finally:
        bridge.stop()
        if args.keep:
            print(f"[INFO] keeping temp: {tmp}")
        else:
            shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except AssertionError as e:
        print(f"[FAIL] assertion: {e}", file=sys.stderr)
        raise SystemExit(1)
    except Exception as e:  # noqa: BLE001
        print(f"[FAIL] {e}", file=sys.stderr)
        raise SystemExit(1)
