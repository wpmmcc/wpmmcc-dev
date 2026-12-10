#!/usr/bin/env python3
"""Real Native macOS/Desktop Tauri Window E2E Verification Harness.

Spins up a local mock Tauri v2 updater manifest server, launches the real
`wpmmcc-desktop` native binary in `--ui-e2e <report.json>` mode under an
isolated `--profile native-win-e2e`, verifies real WKWebView DOM interactions,
IPC commands, updater endpoint hits, DeepLink/BusEvent delivery, 3-step project
wizard, i18n toggle, and all 8 project navigation views, then cleans up isolated
profile and temp project directories.

Usage:
  python3 scripts/run-native-window-e2e.py
  python3 scripts/run-native-window-e2e.py --binary /path/to/wpmmcc-desktop

Requires a desktop binary built with the `ui-e2e` Cargo feature (or a debug
build). Plain `cargo build --release -p wpmmcc-desktop` ignores `--ui-e2e` and
used to hang as a normal GUI — rebuild with:
  cargo build -p wpmmcc-desktop --release --features ui-e2e
"""

from __future__ import annotations

import argparse
import base64
import http.server
import json
import os
import pathlib
import shutil
import socketserver
import subprocess
import sys
import tempfile
import threading
from typing import Any

sys.dont_write_bytecode = True

DEFAULT_PROFILE = "native-win-e2e"
MOCK_SIGNATURE = "dW50cnVzdGVkIGNvbW1lbnQ6IG1vY2s="

BUGGY_APP_HTML = """<!doctype html>
<html lang="en">
  <head>
    <meta charset="UTF-8" />
    <title>Buggy Preview Target</title>
  </head>
  <body>
    <h1>Buggy Preview Target</h1>
    <script>
      (function () {
        var sent = false;
        function emitSyntheticTelemetry() {
          if (sent) return;
          sent = true;
          try {
            console.error("E2E synthetic console error from buggy-app");
          } catch (_) {}
          try {
            fetch("/__wpmmcc/telemetry", {
              method: "POST",
              headers: { "Content-Type": "application/json" },
              body: JSON.stringify({
                kind: "window_error",
                message: "E2E synthetic JS error from buggy-app",
                url: window.location.href,
                status: 500
              })
            }).catch(function () {});
          } catch (_) {}
        }
        window.addEventListener("load", function () {
          setTimeout(emitSyntheticTelemetry, 40);
        });
        setTimeout(emitSyntheticTelemetry, 120);
      })();
    </script>
  </body>
</html>
"""


def resolve_openssl_bin() -> str:
    candidates: list[str] = [
        "/opt/homebrew/opt/openssl@3/bin/openssl",
        "/usr/local/opt/openssl@3/bin/openssl",
        "/opt/homebrew/opt/openssl@1.1/bin/openssl",
        "/usr/local/opt/openssl@1.1/bin/openssl",
    ]
    which_bin = shutil.which("openssl")
    if which_bin and which_bin not in candidates:
        candidates.append(which_bin)
    fallback: str | None = None
    for cand in candidates:
        if not cand or not pathlib.Path(cand).is_file():
            continue
        if fallback is None:
            fallback = cand
        try:
            ver = subprocess.run([cand, "version"], capture_output=True, text=True, timeout=5)
            out = (ver.stdout or "") + (ver.stderr or "")
            if "OpenSSL 3." in out or "OpenSSL 1.1.1" in out:
                return cand
        except Exception:
            continue
    if fallback:
        return fallback
    raise RuntimeError("openssl CLI is required for Ed25519 registry signing in E2E tests")


def generate_ed25519_keypair(tmp_dir: pathlib.Path) -> tuple[pathlib.Path, str]:
    openssl_bin = resolve_openssl_bin()
    priv_pem = tmp_dir / "trackb-ed25519.pem"
    pub_der = tmp_dir / "trackb-ed25519.pub.der"
    subprocess.run(
        [openssl_bin, "genpkey", "-algorithm", "ED25519", "-out", str(priv_pem)],
        check=True,
        capture_output=True,
    )
    subprocess.run(
        [
            openssl_bin,
            "pkey",
            "-in",
            str(priv_pem),
            "-pubout",
            "-outform",
            "DER",
            "-out",
            str(pub_der),
        ],
        check=True,
        capture_output=True,
    )
    der_bytes = pub_der.read_bytes()
    if len(der_bytes) < 32:
        raise RuntimeError(f"Unexpected Ed25519 SPKI DER length: {len(der_bytes)}")
    raw_pub_32 = der_bytes[-32:]
    return priv_pem, base64.b64encode(raw_pub_32).decode("ascii")


def sign_ed25519_registry_envelope(
    priv_pem: pathlib.Path,
    tmp_dir: pathlib.Path,
    version: str,
    asset_kind: str,
    payload_json: str,
    sequence: int | None = None,
) -> dict:
    import hashlib
    import time

    openssl_bin = resolve_openssl_bin()
    pub_der = tmp_dir / "registry-sign-pub.der"
    subprocess.run(
        [
            openssl_bin,
            "pkey",
            "-in",
            str(priv_pem),
            "-pubout",
            "-outform",
            "DER",
            "-out",
            str(pub_der),
        ],
        check=True,
        capture_output=True,
    )
    der_bytes = pub_der.read_bytes()
    if len(der_bytes) < 32:
        raise RuntimeError(f"Unexpected Ed25519 SPKI DER length: {len(der_bytes)}")
    key_id = hashlib.sha256(der_bytes[-32:]).hexdigest()
    now = int(time.time())
    issued_at = f"unix:{now}"
    expires_at = f"unix:{now + 30 * 24 * 60 * 60}"
    seq = int(sequence) if sequence is not None else max(1, now)
    if seq <= 0:
        raise ValueError("registry envelope sequence must be > 0")
    schema_version = 2
    # REG-02 / CURRENT_ENVELOPE_SCHEMA_VERSION=2 canonical (issued_at + sequence bound).
    canonical = (
        f"wpmmcc-registry-v2\n{schema_version}\n{version}\n{asset_kind}\n{key_id}\n"
        f"{expires_at}\n{issued_at}\n{seq}\n{payload_json}"
    ).encode("utf-8")
    msg_file = tmp_dir / "registry-sign-msg.bin"
    sig_file = tmp_dir / "registry-sign-sig.bin"
    msg_file.write_bytes(canonical)
    subprocess.run(
        [
            openssl_bin,
            "pkeyutl",
            "-sign",
            "-inkey",
            str(priv_pem),
            "-rawin",
            "-in",
            str(msg_file),
            "-out",
            str(sig_file),
        ],
        check=True,
        capture_output=True,
    )
    sig_bytes = sig_file.read_bytes()
    if len(sig_bytes) != 64:
        raise RuntimeError(f"Unexpected Ed25519 signature length: {len(sig_bytes)}")
    return {
        "version": version,
        "asset_kind": asset_kind,
        "payload_json": payload_json,
        "signature_b64": base64.b64encode(sig_bytes).decode("ascii"),
        "key_id": key_id,
        "expires_at": expires_at,
        "issued_at": issued_at,
        "sequence": seq,
        "schema_version": schema_version,
    }


def format_ephemeral_minisign_updater_pubkey(raw_pub_b64: str) -> str:
    raw_pub_32 = base64.b64decode(raw_pub_b64)
    if len(raw_pub_32) != 32:
        raise RuntimeError(f"Unexpected Ed25519 public key length: {len(raw_pub_32)}")
    seq_id = bytes(range(8))
    key_id = os.urandom(8)
    while key_id == seq_id:
        key_id = os.urandom(8)
    raw_42 = b"Ed" + key_id + raw_pub_32
    inner_b64 = base64.b64encode(raw_42).decode("ascii")
    outer_text = f"untrusted comment: ephemeral native-window-e2e updater pubkey\n{inner_b64}\n".encode("utf-8")
    return base64.b64encode(outer_text).decode("ascii")


def build_mock_helper_server(
    tmp_dir: pathlib.Path,
) -> tuple[socketserver.TCPServer, int, list[str], threading.Thread, str]:
    hits: list[str] = []
    hits_lock = threading.Lock()
    signed_envelope_box: dict[str, Any] = {}

    class MockHelperHandler(http.server.BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:
            return

        def do_GET(self) -> None:
            port = self.server.server_address[1]
            with hits_lock:
                hits.append(self.path)

            if self.path.startswith("/update"):
                manifest = {
                    "version": "9.9.9",
                    "notes": "mock release",
                    "pub_date": "2026-11-29T00:00:00Z",
                    "platforms": {
                        "darwin-x86_64": {
                            "signature": MOCK_SIGNATURE,
                            "url": f"http://127.0.0.1:{port}/mock.tar.gz",
                        },
                        "darwin-aarch64": {
                            "signature": MOCK_SIGNATURE,
                            "url": f"http://127.0.0.1:{port}/mock.tar.gz",
                        },
                        "linux-x86_64": {
                            "signature": MOCK_SIGNATURE,
                            "url": f"http://127.0.0.1:{port}/mock.tar.gz",
                        },
                        "linux-aarch64": {
                            "signature": MOCK_SIGNATURE,
                            "url": f"http://127.0.0.1:{port}/mock.tar.gz",
                        },
                        "windows-x86_64": {
                            "signature": MOCK_SIGNATURE,
                            "url": f"http://127.0.0.1:{port}/mock.tar.gz",
                        },
                    },
                }
                body = json.dumps(manifest).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return

            if self.path == "/mock.tar.gz":
                body = b""
                self.send_response(200)
                self.send_header("Content-Type", "application/gzip")
                self.send_header("Content-Length", "0")
                self.end_headers()
                self.wfile.write(body)
                return

            if (
                self.path == "/buggy-app"
                or self.path.startswith("/buggy-app/")
                or self.path.startswith("/buggy-app?")
            ):
                body = BUGGY_APP_HTML.encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("X-Frame-Options", "DENY")
                self.send_header("Access-Control-Allow-Origin", "*")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return

            if self.path == "/signed-mirrors.json":
                body = json.dumps(signed_envelope_box["envelope"]).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return

            self.send_response(404)
            self.end_headers()

    class ReusableThreadingTCPServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
        daemon_threads = True
        allow_reuse_address = True

    server = ReusableThreadingTCPServer(("127.0.0.1", 0), MockHelperHandler)
    port = int(server.server_address[1])
    helper_base = f"http://127.0.0.1:{port}"

    priv_pem, pubkey_b64 = generate_ed25519_keypair(tmp_dir)
    dummy_valid_sha256 = "a" * 64
    uv_platforms = {
        plat: {
            "url": f"{helper_base}/mirrors/official/uv-0.9.9.tar.gz",
            "cn_mirror": f"{helper_base}/mirrors/cn/uv-0.9.9.tar.gz",
            "archive_format": "tar.gz",
            "sha256": dummy_valid_sha256,
            "executable": "uv.exe" if plat.startswith("windows-") else "uv",
        }
        for plat in (
            "macos-aarch64",
            "macos-x86_64",
            "linux-x86_64",
            "linux-aarch64",
            "windows-x86_64",
            "windows-aarch64",
        )
    }
    mirrors_payload = json.dumps(
        {
            "schema_version": "2.0",
            "layers": {
                "binaries": {
                    "caddy": {
                        "official": f"{helper_base}/mirrors/official/caddy",
                        "cn_mirror": f"{helper_base}/mirrors/cn/caddy",
                    }
                },
                "package_managers": {
                    "cn": {"NPM_CONFIG_REGISTRY": f"{helper_base}/mirrors/cn/npm"},
                    "official": {"NPM_CONFIG_REGISTRY": f"{helper_base}/mirrors/official/npm"},
                },
            },
            "catalog": [
                {
                    "tool_id": "uv",
                    "display_name": "uv (Native Window E2E Signed Mirror)",
                    "version": "0.9.9",
                    "binary_name": "uv",
                    "archive_format": "tar.gz",
                    "install_strategy": "managed_archive",
                    "install_kind": "managed_archive",
                    "official": f"{helper_base}/mirrors/official/uv-0.9.9.tar.gz",
                    "cn_mirror": f"{helper_base}/mirrors/cn/uv-0.9.9.tar.gz",
                    "platforms": uv_platforms,
                }
            ],
        },
        separators=(",", ":"),
    )
    signed_envelope_box["envelope"] = sign_ed25519_registry_envelope(
        priv_pem, tmp_dir, "2026.11.30", "mirrors.json", mirrors_payload
    )

    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, port, hits, thread, pubkey_b64


def safe_cleanup_path(path: pathlib.Path, allowed_markers: tuple[str, ...]) -> None:
    try:
        resolved = path.expanduser().resolve()
    except OSError:
        return
    if not resolved.exists():
        return
    if not any(marker in str(resolved) for marker in allowed_markers):
        return
    shutil.rmtree(resolved, ignore_errors=True)


def main() -> int:
    repo_root = pathlib.Path(__file__).resolve().parent.parent
    default_binary = repo_root / "target" / "debug" / "wpmmcc-desktop"

    parser = argparse.ArgumentParser(description="Run native Tauri window E2E verification.")
    parser.add_argument(
        "--binary",
        type=pathlib.Path,
        default=default_binary,
        help=f"Path to compiled wpmmcc-desktop binary (default: {default_binary})",
    )
    parser.add_argument(
        "--profile",
        default=DEFAULT_PROFILE,
        help=f"Isolated wpmmcc profile name (default: {DEFAULT_PROFILE})",
    )
    parser.add_argument(
        "--timeout",
        type=int,
        default=180,
        help="Process timeout in seconds (default: 180)",
    )
    parser.add_argument(
        "--report-copy",
        type=pathlib.Path,
        default=None,
        help="Optional durable path to copy native-window-e2e-report.json for CI artifacts",
    )
    parser.add_argument(
        "--cli-bin",
        type=pathlib.Path,
        default=None,
        help=(
            "Path to wpmmcc-dev CLI used to spawn Owner. When the ui-e2e desktop binary lives in "
            "target/debug but CLI was only built under target/<triple>/release, stage a sibling "
            "copy next to the desktop binary so Owner can start."
        ),
    )
    args = parser.parse_args()

    binary_path: pathlib.Path = args.binary.expanduser().resolve()
    if not binary_path.is_file():
        print(f"[FAIL] Native desktop binary not found: {binary_path}", file=sys.stderr)
        print(
            "       Build it first with: pnpm --filter wpmmcc-desktop build && "
            "cargo build -p wpmmcc-desktop --features ui-e2e",
            file=sys.stderr,
        )
        return 2

    # Desktop Owner resolves CLI as a sibling of current_exe (or staged profile bin_dir).
    # CI builds release CLI for the matrix target while ui-e2e desktop is host target/debug.
    cli_name = "wpmmcc-dev" + (".exe" if os.name == "nt" else "")
    sibling_cli = binary_path.parent / cli_name
    cli_src: pathlib.Path | None = None
    if args.cli_bin is not None:
        cli_src = args.cli_bin.expanduser().resolve()
    elif os.environ.get("WPMMCC_CLI_BIN"):
        cli_src = pathlib.Path(os.environ["WPMMCC_CLI_BIN"]).expanduser().resolve()
    if cli_src is not None:
        if not cli_src.is_file():
            print(f"[FAIL] CLI binary not found: {cli_src}", file=sys.stderr)
            return 2
        if sibling_cli.resolve() != cli_src.resolve():
            shutil.copy2(cli_src, sibling_cli)
            try:
                sibling_cli.chmod(sibling_cli.stat().st_mode | 0o111)
            except OSError:
                pass
            print(f"[INFO] Staged Owner CLI sibling: {cli_src} -> {sibling_cli}")
    elif not sibling_cli.is_file():
        print(
            f"[WARN] No sibling CLI at {sibling_cli}; Owner spawn may fail "
            "(pass --cli-bin / WPMMCC_CLI_BIN)",
            file=sys.stderr,
        )

    # Fail fast when release binary was built without `--features ui-e2e`
    # (otherwise `--ui-e2e` was historically ignored and the GUI hung forever).
    try:
        strings_proc = subprocess.run(
            ["strings", str(binary_path)],
            capture_output=True,
            text=True,
            timeout=60,
            check=False,
        )
        blob = (strings_proc.stdout or "") + (strings_proc.stderr or "")
        if "finish_ui_e2e" not in blob:
            print(
                f"[FAIL] {binary_path} does not look like a `ui-e2e` build "
                "(missing finish_ui_e2e). Rebuild with:\n"
                "       cargo build -p wpmmcc-desktop --release --features ui-e2e",
                file=sys.stderr,
            )
            return 2
    except FileNotFoundError:
        print("[WARN] `strings` not available; skipping ui-e2e feature preflight", file=sys.stderr)
    except subprocess.TimeoutExpired:
        print("[WARN] `strings` timed out; skipping ui-e2e feature preflight", file=sys.stderr)

    profile_name: str = args.profile
    home_dir = pathlib.Path.home()
    profile_data_dir = home_dir / f".wpmmcc-dev-{profile_name}"
    profile_projects_dir = home_dir / f"wpmmcc-projects-{profile_name}"
    cleanup_markers = (f".wpmmcc-dev-{profile_name}", f"wpmmcc-projects-{profile_name}")

    # Ensure fresh isolated state before launch
    safe_cleanup_path(profile_data_dir, cleanup_markers)
    safe_cleanup_path(profile_projects_dir, cleanup_markers)

    server: socketserver.TCPServer | None = None
    created_project_dir: pathlib.Path | None = None

    try:
        with tempfile.TemporaryDirectory(prefix="wpmmcc-native-win-e2e-") as tmpdir:
            tmp_path = pathlib.Path(tmpdir)
            server, port, helper_hits, _thread, registry_pubkey = build_mock_helper_server(tmp_path)
            helper_url = f"http://127.0.0.1:{port}"
            updater_url = f"{helper_url}/update.json"

            report_path = tmp_path / "native-window-e2e-report.json"
            env = os.environ.copy()
            env["WPMMCC_SECRET_BACKEND"] = "file"
            env["WPMMCC_UPDATER_ENDPOINT"] = updater_url
            env["WPMMCC_UPDATER_PUBKEY"] = format_ephemeral_minisign_updater_pubkey(registry_pubkey)
            env["WPMMCC_E2E_HELPER_URL"] = helper_url
            env["WPMMCC_E2E_REGISTRY_PUBKEY"] = registry_pubkey
            existing_no_proxy = env.get("NO_PROXY") or env.get("no_proxy") or ""
            no_proxy_parts = [p.strip() for p in existing_no_proxy.split(",") if p.strip()]
            for item in ("127.0.0.1", "localhost"):
                if item not in no_proxy_parts:
                    no_proxy_parts.append(item)
            no_proxy_val = ",".join(no_proxy_parts)
            env["NO_PROXY"] = no_proxy_val
            env["no_proxy"] = no_proxy_val

            cmd = [
                str(binary_path),
                "--profile",
                profile_name,
                "--ui-e2e",
                str(report_path),
            ]
            print(f"[INFO] Launching native Tauri window E2E: {' '.join(cmd)}")
            print(f"[INFO] Mock helper base URL: {helper_url}")
            print(f"[INFO] Mock updater endpoint: {updater_url}")

            proc = subprocess.run(
                cmd,
                env=env,
                capture_output=True,
                text=True,
                timeout=args.timeout,
            )

            print(f"[INFO] Process exited with code: {proc.returncode}")
            if proc.stdout.strip():
                print(f"[INFO] stdout:\n{proc.stdout.strip()}")
            if proc.stderr.strip():
                print(f"[INFO] stderr:\n{proc.stderr.strip()}")

            if not report_path.is_file():
                print(f"[FAIL] Report JSON was not created at {report_path}", file=sys.stderr)
                return 1

            report: dict[str, Any] = json.loads(report_path.read_text(encoding="utf-8"))
            print("[INFO] Native WKWebView E2E Report:")
            print(json.dumps(report, indent=2, ensure_ascii=False))
            if args.report_copy is not None:
                copy_to = args.report_copy.expanduser().resolve()
                copy_to.parent.mkdir(parents=True, exist_ok=True)
                copy_to.write_text(
                    json.dumps(report, indent=2, ensure_ascii=False) + "\n",
                    encoding="utf-8",
                )
                print(f"[INFO] Copied report to {copy_to}")

            created_raw = report.get("created_project_dir")
            if isinstance(created_raw, str) and created_raw.strip():
                created_project_dir = pathlib.Path(created_raw.strip())

            exported_tarball_raw = report.get("exported_tarball_path")
            exported_tarball_exists = (
                isinstance(exported_tarball_raw, str)
                and bool(exported_tarball_raw.strip())
                and pathlib.Path(exported_tarball_raw.strip()).is_file()
            )
            # REG-01: custom registry refresh installs under registry/custom/.
            mirrors_cached_path = profile_data_dir / "registry" / "custom" / "mirrors.json"
            mirrors_cached_exists = mirrors_cached_path.is_file()
            project_dir_still_on_disk = (
                created_project_dir is not None
                and created_project_dir.is_dir()
                and (created_project_dir / "wpmmcc.json").is_file()
            )

            native_window = report.get("native_window") or {}
            updater_check = report.get("updater_check") or {}

            checks: list[tuple[str, bool, str]] = [
                ("exit_code == 0", proc.returncode == 0, f"exit_code={proc.returncode}"),
                ("report.ok == True", report.get("ok") is True, f"ok={report.get('ok')}, error={report.get('error')}"),
                (
                    "is_tauri_runtime == True",
                    report.get("is_tauri_runtime") is True,
                    f"is_tauri_runtime={report.get('is_tauri_runtime')}",
                ),
                (
                    "profile_name matches isolated profile",
                    report.get("profile_name") == profile_name,
                    f"profile_name={report.get('profile_name')}",
                ),
                (
                    "hw_doctor_ok == True",
                    report.get("hw_doctor_ok") is True,
                    f"hw_doctor_ok={report.get('hw_doctor_ok')}, hw_os={report.get('hw_os')}",
                ),
                (
                    "native_window.is_visible == True",
                    native_window.get("is_visible") is True,
                    f"native_window={native_window}",
                ),
                (
                    "wizard_project_created == True",
                    report.get("wizard_project_created") is True,
                    f"created_project_dir={created_raw}",
                ),
                (
                    "tabs_verified >= 8",
                    isinstance(report.get("tabs_verified"), int) and report["tabs_verified"] >= 8,
                    f"tabs_verified={report.get('tabs_verified')}",
                ),
                (
                    "i18n_toggled == True",
                    report.get("i18n_toggled") is True,
                    f"i18n_toggled={report.get('i18n_toggled')}",
                ),
                (
                    "deeplink_received == True",
                    report.get("deeplink_received") is True,
                    f"deeplink_received={report.get('deeplink_received')}",
                ),
                (
                    "bus_event_received == True",
                    report.get("bus_event_received") is True,
                    f"bus_event_received={report.get('bus_event_received')}",
                ),
                (
                    "issue_created_from_preview == True",
                    report.get("issue_created_from_preview") is True,
                    f"issue_created_from_preview={report.get('issue_created_from_preview')}, telemetry={report.get('preview_telemetry_count')}",
                ),
                (
                    "l3_cancel_worked == True",
                    report.get("l3_cancel_worked") is True,
                    f"l3_cancel_worked={report.get('l3_cancel_worked')}",
                ),
                (
                    "checkpoint_restored == True",
                    report.get("checkpoint_restored") is True,
                    f"checkpoint_restored={report.get('checkpoint_restored')}",
                ),
                (
                    "tarball_exported == True (and file on disk)",
                    report.get("tarball_exported") is True and exported_tarball_exists,
                    f"tarball_exported={report.get('tarball_exported')}, path={exported_tarball_raw}, exists={exported_tarball_exists}",
                ),
                (
                    "registry_refreshed == True (and mirrors.json cached)",
                    report.get("registry_refreshed") is True and mirrors_cached_exists,
                    f"registry_refreshed={report.get('registry_refreshed')}, cached={mirrors_cached_path}",
                ),
                (
                    "project_reindexed == True",
                    report.get("project_reindexed") is True,
                    f"project_reindexed={report.get('project_reindexed')}",
                ),
                (
                    "project_deleted_safe == True (directory preserved on disk)",
                    report.get("project_deleted_safe") is True and project_dir_still_on_disk,
                    f"project_deleted_safe={report.get('project_deleted_safe')}, dir_on_disk={project_dir_still_on_disk}",
                ),
                (
                    "safety_scope_aligned == True (Git Remote + .tplpkg/adopt inside Safety)",
                    report.get("safety_scope_aligned") is True,
                    f"safety_scope_aligned={report.get('safety_scope_aligned')}",
                ),
                (
                    "machine_ui_aligned == True (Docker mirrors, Orphan Volumes, Offline Runtime & Agent Adapters)",
                    report.get("machine_ui_aligned") is True,
                    f"machine_ui_aligned={report.get('machine_ui_aligned')}",
                ),
                (
                    "templates_global_scoped == True (empty-project hides .tplpkg pack)",
                    report.get("templates_global_scoped") is True,
                    f"templates_global_scoped={report.get('templates_global_scoped')}",
                ),
                (
                    "js_errors == []",
                    report.get("js_errors") == [],
                    f"js_errors={report.get('js_errors')}",
                ),
                (
                    "mock helper served /update.json, /buggy-app, and /signed-mirrors.json",
                    any(h.startswith("/update") for h in helper_hits)
                    and any(h.startswith("/buggy-app") for h in helper_hits)
                    and "/signed-mirrors.json" in helper_hits,
                    f"hits={helper_hits}",
                ),
                (
                    "updater detected mock release v9.9.9",
                    updater_check.get("update_available") is True
                    and updater_check.get("latest_version") == "9.9.9",
                    f"updater_check={updater_check}",
                ),
            ]

            print("\n=== Native macOS Tauri Window E2E Check Summary ===")
            all_passed = True
            for label, passed, detail in checks:
                mark = "PASS" if passed else "FAIL"
                print(f"[{mark}] {label}: {detail}")
                if not passed:
                    all_passed = False

            if not all_passed:
                return 1

            print("\n[PASS] All native macOS Tauri WKWebView E2E checks passed!")
            return 0
    finally:
        if server is not None:
            server.shutdown()
            server.server_close()
        if created_project_dir is not None:
            safe_cleanup_path(created_project_dir, cleanup_markers)
        safe_cleanup_path(profile_data_dir, cleanup_markers)
        safe_cleanup_path(profile_projects_dir, cleanup_markers)
        print(f"[INFO] Cleaned up isolated profile dirs: {profile_data_dir}, {profile_projects_dir}")


if __name__ == "__main__":
    raise SystemExit(main())
