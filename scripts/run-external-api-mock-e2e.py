#!/usr/bin/env python3
"""
End-to-end live local external-API protocol mock verification suite for `wpmmcc-dev`.

Spins up a protocol-accurate local Mock External Providers Server (`ThreadingHTTPServer`),
a live `wpmmcc-cloud-api` instance configured with zero-leak production defaults, and
drives the real `wpmmcc-dev` CLI (isolated `--profile ext-mock-e2e`) across all 8 external
API integrations (both happy paths AND negative auth / signature / tamper / replay checks):

  1. Stripe Checkout Sessions API (`POST /v1/checkout/sessions`), nested Event JSON Webhooks + `/v1/refunds`
  2. Alipay OpenAPI (`alipay.trade.precreate` & `alipay.trade.refund` official RSA2) + form-urlencoded RSA2 Notify
  3. WeChat Pay v3 Native Prepay & Refunds (`WECHATPAY2-SHA256-RSA2048`) + `AEAD_AES_256_GCM` Webhook
  4. Transactional Email REST API (`POST /mail/emails`) in zero-leak mode (`WPMMCC_EXPOSE_DEV_TOKENS=0`)
  5. AWS S3 / R2 SigV4 Object Storage (`PUT` + Presigned `GET` tamper rejection + Desktop UI Bridge L3 `cloud install-template`)
  6. External Issue / Kanban Bidirectional Sync (`GitHub` PR-skip + `Plane` + idempotency + Desktop UI Bridge L3)
  7. Offline Delivery Bundle, Multi-Stack Plan (`R4-01..05`, `R4-09`, `R4-12/13`), `deploy/init-env.sh` & Zero-Server-Connection Guard
  8. Track-B Ed25519 Signed Registry (per-platform 64-hex SHA256) + Mirror Race + HTTP 206 Range Resume
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import hmac
import io
import json
import os
import re
import secrets
import shutil
import socket
import subprocess
import sys
import tarfile
import tempfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

from validation_attestation_fixture import (
    generate_keypair,
    isolated_fixture_env,
    public_key_b64,
    stop_fixture_owners,
    validate_package,
    validation_header,
    write_live_probe,
)
from mock_fault_modes import FaultConfig, apply_before_handle, describe_modes

# Q02: document which vendor API generation this mock targets (contract sample provenance).
VENDOR_API_VERSIONS = {
    "stripe": "Checkout Sessions + PaymentIntents Search (2024-ish test surface)",
    "alipay": "OpenAPI RSA2 precreate/refund + notify",
    "wechat_pay": "APIv3 Native prepay/refund + AEAD webhook",
    "s3": "SigV4 us-east-1 PUT + presigned GET",
}

sys.dont_write_bytecode = True

ROOT = Path(__file__).resolve().parent.parent

BILLING_HMAC_SECRET = "ext-mock-e2e-billing-hmac-secret"
INTERNAL_HMAC_SECRET = "ext-mock-e2e-internal-hmac-secret"
CDN_HMAC_SECRET = "ext-mock-e2e-cdn-hmac-secret"
ADMIN_SECRET = "ext-mock-e2e-admin-secret"

STRIPE_SECRET_KEY = "sk_test_wpmmcc_mock"
STRIPE_WEBHOOK_SECRET = "whsec_wpmmcc_mock_e2e_secret"
ALIPAY_APP_ID = "2026000100000001"
WECHAT_MCH_ID = "1900000109"
WECHAT_APP_ID = "wx8888888888888888"
WECHAT_SERIAL_NO = "SERIAL_E2E_202601"
WECHAT_PLAT_SERIAL_NO = "WX_PLAT_SERIAL_EXT_01"
WECHAT_API_V3_KEY = "0123456789abcdef0123456789abcdef"
MAIL_API_KEY = "re_mock_key"
MAIL_FROM = "noreply@wpmmcc.dev"

S3_BUCKET = "wpmmcc-tpls"
S3_REGION = "us-east-1"
S3_ACCESS_KEY = "AKIAWPMMCCMOCK01"
S3_SECRET_KEY = "mock-s3-secret-key-0123456789abcdef"

GITHUB_TOKEN = "ghp_mock_ext_e2e_token_0123456789"
PLANE_API_KEY = "plane_mock_ext_e2e_api_key"
ONEPANEL_TOKEN = "tok_1panel_ext_mock"
COOLIFY_TOKEN = "tok_coolify_ext_mock"
DOKPLOY_TOKEN = "tok_dokploy_ext_mock"

ONE_TB_BYTES = 1_099_511_627_776

_NO_PROXY_OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}))


def log(msg: str) -> None:
    print(msg, flush=True)


def reserve_loopback_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def hmac_sha256_raw(key: bytes, data: bytes) -> bytes:
    return hmac.new(key, data, hashlib.sha256).digest()


def hmac_sha256_hex(key: bytes, data: bytes) -> str:
    return hmac.new(key, data, hashlib.sha256).hexdigest()


def hmac_sha256_b64(key: bytes, data: bytes) -> str:
    return base64.b64encode(hmac_sha256_raw(key, data)).decode("ascii")


def derive_aws_signing_key(secret: str, date_stamp: str, region: str, service: str) -> bytes:
    k_date = hmac_sha256_raw(f"AWS4{secret}".encode("utf-8"), date_stamp.encode("utf-8"))
    k_region = hmac_sha256_raw(k_date, region.encode("utf-8"))
    k_service = hmac_sha256_raw(k_region, service.encode("utf-8"))
    return hmac_sha256_raw(k_service, b"aws4_request")


def http_req(
    url: str,
    method: str = "GET",
    json_body: Any = None,
    raw_body: bytes | None = None,
    headers: dict[str, str] | None = None,
    token: str | None = None,
) -> tuple[int, dict[str, str], bytes]:
    hdrs = dict(headers or {})
    body: bytes | None = raw_body
    if json_body is not None:
        body = json.dumps(json_body).encode("utf-8")
        hdrs.setdefault("Content-Type", "application/json")
    if token:
        hdrs["Authorization"] = f"Bearer {token}"

    req = urllib.request.Request(url, data=body, headers=hdrs, method=method)
    try:
        with _NO_PROXY_OPENER.open(req, timeout=20) as resp:
            return resp.status, dict(resp.headers), resp.read()
    except urllib.error.HTTPError as err:
        return err.code, dict(err.headers), err.read()


def http_json(
    url: str,
    method: str = "GET",
    json_body: Any = None,
    raw_body: bytes | None = None,
    headers: dict[str, str] | None = None,
    token: str | None = None,
) -> tuple[int, dict[str, Any]]:
    status, _, data = http_req(
        url,
        method=method,
        json_body=json_body,
        raw_body=raw_body,
        headers=headers,
        token=token,
    )
    if not data:
        return status, {}
    try:
        return status, json.loads(data.decode("utf-8"))
    except Exception as exc:
        raise AssertionError(
            f"Expected JSON from {method} {url} (HTTP {status}), got: {data[:300]!r}"
        ) from exc


def wait_for_health(url: str, proc: subprocess.Popen[bytes], name: str) -> dict[str, Any]:
    deadline = time.monotonic() + 20.0
    while time.monotonic() < deadline:
        if proc.poll() is not None:
            out, err = proc.communicate()
            raise RuntimeError(
                f"{name} exited early ({proc.returncode}):\n"
                f"STDOUT:\n{out.decode(errors='replace')}\n"
                f"STDERR:\n{err.decode(errors='replace')}"
            )
        try:
            status, body = http_json(f"{url}/health")
            if status == 200 and body.get("ok"):
                return body
        except Exception:
            pass
        time.sleep(0.15)
    raise RuntimeError(f"Timed out waiting for {name} /health at {url}")


def resolve_openssl_bin() -> str:
    """Prefer real OpenSSL 3.x / 1.1.1 (supporting Ed25519 `pkeyutl -sign -rawin`) over macOS LibreSSL."""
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
        if not cand or not Path(cand).is_file():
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
    raise RuntimeError("openssl CLI is required for Ed25519/RSA signing in E2E tests")


def generate_ed25519_keypair(tmp_dir: Path) -> tuple[Path, str]:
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
    priv_pem: Path,
    tmp_dir: Path,
    version: str,
    asset_kind: str,
    payload_json: str,
    sequence: int | None = None,
) -> dict[str, Any]:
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
    # REG-02: sequence must be >0 and monotonic across refreshes (anti-rollback).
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


def generate_rsa2048_keypair(tmp_dir: Path, name: str) -> tuple[Path, Path, str, str]:
    openssl_bin = resolve_openssl_bin()
    priv_pem = tmp_dir / f"{name}.priv.pem"
    pub_pem = tmp_dir / f"{name}.pub.pem"
    subprocess.run(
        [
            openssl_bin,
            "genpkey",
            "-algorithm",
            "RSA",
            "-pkeyopt",
            "rsa_keygen_bits:2048",
            "-out",
            str(priv_pem),
        ],
        check=True,
        capture_output=True,
    )
    subprocess.run(
        [openssl_bin, "pkey", "-in", str(priv_pem), "-pubout", "-out", str(pub_pem)],
        check=True,
        capture_output=True,
    )
    return priv_pem, pub_pem, priv_pem.read_text(encoding="utf-8"), pub_pem.read_text(encoding="utf-8")


def rsa_sha256_sign_b64(priv_pem: Path, message: bytes) -> str:
    openssl_bin = resolve_openssl_bin()
    proc = subprocess.run(
        [openssl_bin, "dgst", "-sha256", "-sign", str(priv_pem)],
        input=message,
        check=True,
        capture_output=True,
    )
    return base64.b64encode(proc.stdout).decode("ascii")


def rsa_sha256_verify_b64(pub_pem: Path, message: bytes, sig_b64: str) -> bool:
    openssl_bin = shutil.which("openssl")
    if not openssl_bin:
        raise RuntimeError("openssl CLI not found")
    try:
        sig_bytes = base64.b64decode(sig_b64.strip(), validate=True)
    except Exception:
        return False
    fd, sig_path = tempfile.mkstemp(prefix="wpmmcc-rsa-sig-", suffix=".bin")
    try:
        os.write(fd, sig_bytes)
        os.close(fd)
        proc = subprocess.run(
            [openssl_bin, "dgst", "-sha256", "-verify", str(pub_pem), "-signature", sig_path],
            input=message,
            capture_output=True,
        )
        return proc.returncode == 0
    finally:
        try:
            os.unlink(sig_path)
        except OSError:
            pass


# ---- Pure-Python NIST SP 800-38D AES-256-GCM (zero third-party deps) ----
_AES_SBOX = (
    0x63, 0x7C, 0x77, 0x7B, 0xF2, 0x6B, 0x6F, 0xC5, 0x30, 0x01, 0x67, 0x2B, 0xFE, 0xD7, 0xAB, 0x76,
    0xCA, 0x82, 0xC9, 0x7D, 0xFA, 0x59, 0x47, 0xF0, 0xAD, 0xD4, 0xA2, 0xAF, 0x9C, 0xA4, 0x72, 0xC0,
    0xB7, 0xFD, 0x93, 0x26, 0x36, 0x3F, 0xF7, 0xCC, 0x34, 0xA5, 0xE5, 0xF1, 0x71, 0xD8, 0x31, 0x15,
    0x04, 0xC7, 0x23, 0xC3, 0x18, 0x96, 0x05, 0x9A, 0x07, 0x12, 0x80, 0xE2, 0xEB, 0x27, 0xB2, 0x75,
    0x09, 0x83, 0x2C, 0x1A, 0x1B, 0x6E, 0x5A, 0xA0, 0x52, 0x3B, 0xD6, 0xB3, 0x29, 0xE3, 0x2F, 0x84,
    0x53, 0xD1, 0x00, 0xED, 0x20, 0xFC, 0xB1, 0x5B, 0x6A, 0xCB, 0xBE, 0x39, 0x4A, 0x4C, 0x58, 0xCF,
    0xD0, 0xEF, 0xAA, 0xFB, 0x43, 0x4D, 0x33, 0x85, 0x45, 0xF9, 0x02, 0x7F, 0x50, 0x3C, 0x9F, 0xA8,
    0x51, 0xA3, 0x40, 0x8F, 0x92, 0x9D, 0x38, 0xF5, 0xBC, 0xB6, 0xDA, 0x21, 0x10, 0xFF, 0xF3, 0xD2,
    0xCD, 0x0C, 0x13, 0xEC, 0x5F, 0x97, 0x44, 0x17, 0xC4, 0xA7, 0x7E, 0x3D, 0x64, 0x5D, 0x19, 0x73,
    0x60, 0x81, 0x4F, 0xDC, 0x22, 0x2A, 0x90, 0x88, 0x46, 0xEE, 0xB8, 0x14, 0xDE, 0x5E, 0x0B, 0xDB,
    0xE0, 0x32, 0x3A, 0x0A, 0x49, 0x06, 0x24, 0x5C, 0xC2, 0xD3, 0xAC, 0x62, 0x91, 0x95, 0xE4, 0x79,
    0xE7, 0xC8, 0x37, 0x6D, 0x8D, 0xD5, 0x4E, 0xA9, 0x6C, 0x56, 0xF4, 0xEA, 0x65, 0x7A, 0xAE, 0x08,
    0xBA, 0x78, 0x25, 0x2E, 0x1C, 0xA6, 0xB4, 0xC6, 0xE8, 0xDD, 0x74, 0x1F, 0x4B, 0xBD, 0x8B, 0x8A,
    0x70, 0x3E, 0xB5, 0x66, 0x48, 0x03, 0xF6, 0x0E, 0x61, 0x35, 0x57, 0xB9, 0x86, 0xC1, 0x1D, 0x9E,
    0xE1, 0xF8, 0x98, 0x11, 0x69, 0xD9, 0x8E, 0x94, 0x9B, 0x1E, 0x87, 0xE9, 0xCE, 0x55, 0x28, 0xDF,
    0x8C, 0xA1, 0x89, 0x0D, 0xBF, 0xE6, 0x42, 0x68, 0x41, 0x99, 0x2D, 0x0F, 0xB0, 0x54, 0xBB, 0x16,
)
_AES_RCON = (0x00, 0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1B, 0x36)


def _aes_xtime(a: int) -> int:
    return ((a << 1) ^ 0x1B) & 0xFF if (a & 0x80) else (a << 1)


def _aes256_expand_key(key: bytes) -> list[list[int]]:
    if len(key) != 32:
        raise ValueError("AES-256 key must be 32 bytes")
    w = [list(key[i : i + 4]) for i in range(0, 32, 4)]
    for i in range(8, 60):
        t = list(w[i - 1])
        if i % 8 == 0:
            t = [_AES_SBOX[t[1]] ^ _AES_RCON[i // 8], _AES_SBOX[t[2]], _AES_SBOX[t[3]], _AES_SBOX[t[0]]]
        elif i % 8 == 4:
            t = [_AES_SBOX[b] for b in t]
        w.append([w[i - 8][j] ^ t[j] for j in range(4)])
    return [sum(w[r * 4 : (r + 1) * 4], []) for r in range(15)]


def _aes256_encrypt_block(rk: list[list[int]], block: bytes) -> bytes:
    s = [block[i] ^ rk[0][i] for i in range(16)]
    for r in range(1, 15):
        s = [_AES_SBOX[b] for b in s]
        s = [
            s[0], s[5], s[10], s[15],
            s[4], s[9], s[14], s[3],
            s[8], s[13], s[2], s[7],
            s[12], s[1], s[6], s[11],
        ]
        if r < 14:
            for c in range(0, 16, 4):
                a0, a1, a2, a3 = s[c], s[c + 1], s[c + 2], s[c + 3]
                t = a0 ^ a1 ^ a2 ^ a3
                s[c] ^= t ^ _aes_xtime(a0 ^ a1)
                s[c + 1] ^= t ^ _aes_xtime(a1 ^ a2)
                s[c + 2] ^= t ^ _aes_xtime(a2 ^ a3)
                s[c + 3] ^= t ^ _aes_xtime(a3 ^ a0)
        k = rk[r]
        s = [s[i] ^ k[i] for i in range(16)]
    return bytes(s)


def _gf128_mul(x: int, y: int) -> int:
    z = 0
    v = y
    for i in range(128):
        if (x >> (127 - i)) & 1:
            z ^= v
        lsb = v & 1
        v >>= 1
        if lsb:
            v ^= 0xE1000000000000000000000000000000
    return z


def _ghash(h: int, aad: bytes, ct: bytes) -> bytes:
    def _pad16(b: bytes) -> bytes:
        rem = len(b) % 16
        return b if rem == 0 else b + b"\x00" * (16 - rem)

    data = _pad16(aad) + _pad16(ct) + (len(aad) * 8).to_bytes(8, "big") + (len(ct) * 8).to_bytes(8, "big")
    y = 0
    for i in range(0, len(data), 16):
        blk = int.from_bytes(data[i : i + 16], "big")
        y = _gf128_mul(y ^ blk, h)
    return y.to_bytes(16, "big")


def aes_256_gcm_encrypt_b64(key_str: str, nonce_str: str, aad_str: str, plaintext: bytes) -> str:
    key = key_str.encode("utf-8")
    nonce = nonce_str.encode("utf-8")
    aad = aad_str.encode("utf-8")
    if len(key) != 32 or len(nonce) != 12:
        raise ValueError("AES-256-GCM requires 32-byte key and 12-byte nonce")
    rk = _aes256_expand_key(key)
    h = int.from_bytes(_aes256_encrypt_block(rk, b"\x00" * 16), "big")
    s0 = _aes256_encrypt_block(rk, nonce + b"\x00\x00\x00\x01")
    ct = bytearray()
    ctr = 2
    for i in range(0, len(plaintext), 16):
        ks = _aes256_encrypt_block(rk, nonce + ctr.to_bytes(4, "big"))
        chunk = plaintext[i : i + 16]
        ct.extend(a ^ b for a, b in zip(chunk, ks))
        ctr = (ctr + 1) & 0xFFFFFFFF
    ct_bytes = bytes(ct)
    g = _ghash(h, aad, ct_bytes)
    tag = bytes(a ^ b for a, b in zip(g, s0))
    return base64.b64encode(ct_bytes + tag).decode("ascii")


def build_mock_runtime_tar_gz(binary_name: str, version: str) -> bytes:
    script = (
        f"#!/bin/sh\n"
        f"# Mock runtime binary ({binary_name} {version}) with deterministic payload for Range resume\n"
        f"echo mock-{binary_name}-{version}\n"
        + ("# 0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\n" * 600)
    ).encode("utf-8")
    # Also include an incompressible-ish deterministic data file so the .tar.gz is ~20KB+
    blob = hashlib.sha256(b"wpmmcc-runtime-seed").digest()
    chunks = []
    cur = blob
    for _ in range(700):
        cur = hashlib.sha256(cur).digest()
        chunks.append(cur)
    data_blob = b"".join(chunks)

    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tf:
        exe_info = tarfile.TarInfo(name=f"bin/{binary_name}")
        exe_info.size = len(script)
        exe_info.mode = 0o755
        tf.addfile(exe_info, io.BytesIO(script))

        dat_info = tarfile.TarInfo(name="share/runtime.dat")
        dat_info.size = len(data_blob)
        dat_info.mode = 0o644
        tf.addfile(dat_info, io.BytesIO(data_blob))
    return buf.getvalue()


@dataclass
class MockProvidersState:
    lock: threading.Lock = field(default_factory=threading.Lock)
    stripe_sessions: list[dict[str, str]] = field(default_factory=list)
    stripe_session_get_calls: list[dict[str, Any]] = field(default_factory=list)
    stripe_pi_search_calls: list[dict[str, Any]] = field(default_factory=list)
    stripe_legacy_pi_by_order: dict[str, str] = field(default_factory=dict)
    stripe_pi_search_mode: str = "empty"  # "match" | "empty"
    stripe_refunds: list[dict[str, Any]] = field(default_factory=list)
    alipay_calls: list[dict[str, Any]] = field(default_factory=list)
    alipay_refund_calls: list[dict[str, Any]] = field(default_factory=list)
    wechat_calls: list[dict[str, Any]] = field(default_factory=list)
    wechat_refund_calls: list[dict[str, Any]] = field(default_factory=list)
    alipay_merchant_pub_pem: Path | None = None
    wechat_merchant_pub_pem: Path | None = None
    mail_inbox: list[dict[str, Any]] = field(default_factory=list)
    s3_objects: dict[str, bytes] = field(default_factory=dict)
    s3_put_verified: list[str] = field(default_factory=list)
    s3_get_verified: list[str] = field(default_factory=list)
    s3_get_rejected: list[str] = field(default_factory=list)
    github_gets: int = 0
    github_pushed: list[dict[str, Any]] = field(default_factory=list)
    plane_gets: int = 0
    plane_pushed: list[dict[str, Any]] = field(default_factory=list)
    deploy_hooks: list[dict[str, Any]] = field(default_factory=list)
    mirror_heads: list[str] = field(default_factory=list)
    runtime_range_headers: list[str] = field(default_factory=list)
    runtime_206_count: int = 0
    registry_valid_envelope: dict[str, str] = field(default_factory=dict)
    registry_tampered_envelope: dict[str, str] = field(default_factory=dict)
    runtime_archive_bytes: bytes = b""
    server_errors: list[str] = field(default_factory=list)


def make_mock_handler(state: MockProvidersState, verbose: bool = False) -> type[BaseHTTPRequestHandler]:
    class MockExternalHandler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, format: str, *args: Any) -> None:
            if verbose:
                log(f"[mock-ext] {self.address_string()} - {format % args}")

        def _read_body(self) -> bytes:
            length = int(self.headers.get("Content-Length", "0") or "0")
            return self.rfile.read(length) if length > 0 else b""

        def _send_json(self, code: int, payload: Any) -> None:
            raw = json.dumps(payload).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(raw)

        def _send_bytes(
            self,
            code: int,
            data: bytes,
            content_type: str = "application/octet-stream",
            extra_headers: dict[str, str] | None = None,
        ) -> None:
            self.send_response(code)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(data)))
            self.send_header("Connection", "close")
            for k, v in (extra_headers or {}).items():
                self.send_header(k, v)
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(data)

        def _record_error(self, msg: str) -> None:
            with state.lock:
                state.server_errors.append(msg)

        def _apply_fault_switch(self) -> bool:
            """Q02 fault modes via WPMMCC_MOCK_FAULT. True => request already answered."""
            cfg = FaultConfig.from_env()
            if not cfg.modes and cfg.delay_ms <= 0:
                return False
            action = apply_before_handle(cfg)
            if action.short_circuit is None:
                return False
            code, body, headers = action.short_circuit
            self.send_response(code)
            for k, v in headers.items():
                self.send_header(k, v)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Connection", "close")
            self.end_headers()
            if body and self.command != "HEAD":
                self.wfile.write(body)
            return True

        # ---- S3 SigV4 verification helpers ----
        def _verify_s3_put_sigv4(self, path: str, body: bytes) -> tuple[bool, str]:
            auth = self.headers.get("Authorization", "")
            amz_date = self.headers.get("x-amz-date", "")
            payload_hash = self.headers.get("x-amz-content-sha256", "")
            host = self.headers.get("Host", "")

            actual_sha = sha256_hex(body)
            if payload_hash != actual_sha:
                return False, f"x-amz-content-sha256 mismatch: hdr={payload_hash} actual={actual_sha}"

            m = re.match(
                r"^AWS4-HMAC-SHA256\s+Credential=([^,]+),\s*SignedHeaders=([^,]+),\s*Signature=([0-9a-f]{64})$",
                auth.strip(),
            )
            if not m:
                return False, f"Malformed SigV4 Authorization header: {auth}"

            cred_str, signed_headers_str, provided_sig = m.group(1), m.group(2), m.group(3)
            cred_parts = cred_str.split("/")
            if len(cred_parts) != 5:
                return False, f"Malformed SigV4 Credential: {cred_str}"
            access_key, date_stamp, region, service, terminator = cred_parts
            if (
                access_key != S3_ACCESS_KEY
                or region != S3_REGION
                or service != "s3"
                or terminator != "aws4_request"
            ):
                return False, f"Unexpected SigV4 credential tuple: {cred_parts}"
            if not amz_date.startswith(date_stamp):
                return False, f"amz_date {amz_date} does not match {date_stamp}"

            signed_names = [h.strip().lower() for h in signed_headers_str.split(";") if h.strip()]
            canon_hdr_lines = []
            for name in signed_names:
                val = host if name == "host" else (self.headers.get(name, "") or "").strip()
                canon_hdr_lines.append(f"{name}:{val}\n")
            canonical_headers = "".join(canon_hdr_lines)
            canonical_request = (
                f"PUT\n{path}\n\n{canonical_headers}\n{signed_headers_str}\n{payload_hash}"
            )
            scope = f"{date_stamp}/{region}/{service}/aws4_request"
            string_to_sign = (
                f"AWS4-HMAC-SHA256\n{amz_date}\n{scope}\n"
                f"{sha256_hex(canonical_request.encode('utf-8'))}"
            )
            signing_key = derive_aws_signing_key(S3_SECRET_KEY, date_stamp, region, service)
            expected_sig = hmac_sha256_hex(signing_key, string_to_sign.encode("utf-8"))
            if not hmac.compare_digest(provided_sig, expected_sig):
                return False, f"SigV4 PUT signature mismatch: got={provided_sig} expected={expected_sig}"
            return True, actual_sha

        def _verify_s3_presigned_get_sigv4(self, path: str, raw_query: str) -> tuple[bool, str]:
            if not raw_query:
                return False, "Missing presigned query parameters"
            raw_pairs: list[tuple[str, str]] = []
            for part in raw_query.split("&"):
                if "=" in part:
                    k, v = part.split("=", 1)
                    raw_pairs.append((k, v))
            query_map = {k: urllib.parse.unquote(v) for k, v in raw_pairs}

            provided_sig = query_map.get("X-Amz-Signature", "")
            algo = query_map.get("X-Amz-Algorithm", "")
            cred_str = query_map.get("X-Amz-Credential", "")
            amz_date = query_map.get("X-Amz-Date", "")
            signed_headers = query_map.get("X-Amz-SignedHeaders", "")
            if algo != "AWS4-HMAC-SHA256" or not provided_sig or not cred_str or not amz_date:
                return False, "Missing required presigned query parameters"

            cred_parts = cred_str.split("/")
            if len(cred_parts) != 5:
                return False, f"Invalid X-Amz-Credential: {cred_str}"
            access_key, date_stamp, region, service, terminator = cred_parts
            if (
                access_key != S3_ACCESS_KEY
                or region != S3_REGION
                or service != "s3"
                or terminator != "aws4_request"
            ):
                return False, f"Invalid credential tuple: {cred_parts}"

            canon_pairs = sorted((k, v) for k, v in raw_pairs if k != "X-Amz-Signature")
            canonical_query = "&".join(f"{k}={v}" for k, v in canon_pairs)

            host = self.headers.get("Host", "")
            signed_names = [h.strip().lower() for h in signed_headers.split(";") if h.strip()]
            canonical_headers = "".join(
                f"{name}:{(host if name == 'host' else (self.headers.get(name, '') or '').strip())}\n"
                for name in signed_names
            )
            canonical_request = (
                f"GET\n{path}\n{canonical_query}\n{canonical_headers}\n{signed_headers}\nUNSIGNED-PAYLOAD"
            )
            scope = f"{date_stamp}/{region}/{service}/aws4_request"
            string_to_sign = (
                f"AWS4-HMAC-SHA256\n{amz_date}\n{scope}\n"
                f"{sha256_hex(canonical_request.encode('utf-8'))}"
            )
            signing_key = derive_aws_signing_key(S3_SECRET_KEY, date_stamp, region, service)
            expected_sig = hmac_sha256_hex(signing_key, string_to_sign.encode("utf-8"))
            if not hmac.compare_digest(provided_sig, expected_sig):
                return False, "SignatureDoesNotMatch"
            return True, "ok"

        # ---- HTTP verb dispatchers ----
        def do_HEAD(self) -> None:
            parsed = urllib.parse.urlsplit(self.path)
            if parsed.path.startswith("/mirrors/"):
                with state.lock:
                    state.mirror_heads.append(parsed.path)
                if "/official/" in parsed.path:
                    time.sleep(0.06)
                if parsed.path.rstrip("/").endswith("/v2"):
                    self._send_bytes(
                        401,
                        b"",
                        content_type="application/json",
                        extra_headers={"Docker-Distribution-Api-Version": "registry/2.0"},
                    )
                    return
                self._send_bytes(
                    200,
                    b"",
                    content_type="application/octet-stream",
                    extra_headers={"Accept-Ranges": "bytes"},
                )
                return
            self._send_bytes(404, b"")

        def do_PUT(self) -> None:
            if self._apply_fault_switch():
                return
            parsed = urllib.parse.urlsplit(self.path)
            body = self._read_body()
            if parsed.path.startswith(f"/{S3_BUCKET}/"):
                ok, detail = self._verify_s3_put_sigv4(parsed.path, body)
                if not ok:
                    self._record_error(f"S3 PUT SigV4 failed: {detail}")
                    self._send_bytes(
                        403,
                        f"<Error><Code>SignatureDoesNotMatch</Code><Message>{detail}</Message></Error>".encode("utf-8"),
                        content_type="application/xml",
                    )
                    return
                with state.lock:
                    state.s3_objects[parsed.path] = body
                    state.s3_put_verified.append(parsed.path)
                self._send_bytes(200, b"", extra_headers={"ETag": f'"{detail}"'})
                return
            self._send_json(404, {"error": f"Unhandled PUT {parsed.path}"})

        def do_GET(self) -> None:
            parsed = urllib.parse.urlsplit(self.path)
            path = parsed.path
            qs = urllib.parse.parse_qs(parsed.query, keep_blank_values=True)

            if path == "/__fault":
                cfg = FaultConfig.from_env()
                self._send_json(
                    200,
                    {
                        "modes": describe_modes(cfg),
                        "vendor_api_versions": VENDOR_API_VERSIONS,
                    },
                )
                return
            if self._apply_fault_switch():
                return

            # 1a. Strict Stripe PaymentIntents Search API (`GET /v1/payment_intents/search`)
            if path == "/v1/payment_intents/search":
                auth = self.headers.get("Authorization", "")
                if auth != f"Bearer {STRIPE_SECRET_KEY}":
                    self._record_error(f"Stripe PI search bad Authorization: {auth!r}")
                    self._send_json(401, {"error": {"message": "Invalid API Key"}})
                    return
                query_str = (qs.get("query") or [""])[0]
                with state.lock:
                    state.stripe_pi_search_calls.append({"path": self.path, "query": query_str})
                    mode = state.stripe_pi_search_mode
                    legacy_map = dict(state.stripe_legacy_pi_by_order)
                data: list[dict[str, Any]] = []
                if mode == "match":
                    m_oid = re.search(r"metadata\['order_id'\]:'([^']+)'", query_str)
                    if m_oid and m_oid.group(1) in legacy_map:
                        oid = m_oid.group(1)
                        data.append({"id": legacy_map[oid], "metadata": {"order_id": oid}})
                self._send_json(200, {"object": "search_result", "data": data})
                return

            # 1b. R-15 Strict Stripe Checkout Sessions List (`GET /v1/checkout/sessions`)
            if path == "/v1/checkout/sessions":
                auth = self.headers.get("Authorization", "")
                if auth != f"Bearer {STRIPE_SECRET_KEY}":
                    self._record_error(f"Stripe sessions list bad Authorization: {auth!r}")
                    self._send_json(401, {"error": {"message": "Invalid API Key"}})
                    return
                with state.lock:
                    state.stripe_session_get_calls.append({"path": self.path, "qs": qs})
                    legacy_map = dict(state.stripe_legacy_pi_by_order)
                if "client_reference_id" in qs:
                    self._record_error(
                        f"Stripe GET /v1/checkout/sessions received unsupported param client_reference_id: {self.path}"
                    )
                    self._send_json(
                        400,
                        {
                            "error": {
                                "type": "invalid_request_error",
                                "code": "parameter_unknown",
                                "param": "client_reference_id",
                            }
                        },
                    )
                    return
                # Always put an unrelated customer's checkout session FIRST in data[]
                sessions: list[dict[str, Any]] = [
                    {
                        "id": "cs_unrelated_other_customer",
                        "object": "checkout.session",
                        "client_reference_id": "ord_unrelated_other_customer",
                        "payment_intent": "pi_unrelated_other",
                        "metadata": {"order_id": "ord_unrelated_other_customer"},
                    }
                ]
                for oid, pi in legacy_map.items():
                    sessions.append(
                        {
                            "id": f"cs_test_{oid}",
                            "object": "checkout.session",
                            "client_reference_id": oid,
                            "payment_intent": pi,
                            "metadata": {"order_id": oid},
                        }
                    )
                self._send_json(200, {"object": "list", "has_more": False, "data": sessions})
                return

            # 1c. Stripe Checkout Session Retrieve (`GET /v1/checkout/sessions/<id>`)
            if path.startswith("/v1/checkout/sessions/"):
                auth = self.headers.get("Authorization", "")
                if auth != f"Bearer {STRIPE_SECRET_KEY}":
                    self._send_json(401, {"error": {"message": "Invalid API Key"}})
                    return
                cs_id = path.rsplit("/", 1)[-1]
                with state.lock:
                    state.stripe_session_get_calls.append({"path": self.path, "cs_id": cs_id})
                    legacy_map = dict(state.stripe_legacy_pi_by_order)
                for oid, pi in legacy_map.items():
                    if cs_id == f"cs_test_{oid}":
                        self._send_json(
                            200,
                            {
                                "id": cs_id,
                                "object": "checkout.session",
                                "client_reference_id": oid,
                                "payment_intent": pi,
                                "metadata": {"order_id": oid},
                            },
                        )
                        return
                self._send_json(404, {"error": {"message": "No such checkout.session"}})
                return

            # 5. S3 Presigned GET
            if path.startswith(f"/{S3_BUCKET}/"):
                ok, reason = self._verify_s3_presigned_get_sigv4(path, parsed.query)
                if not ok:
                    with state.lock:
                        state.s3_get_rejected.append(path)
                    self._send_bytes(
                        403,
                        f"<Error><Code>SignatureDoesNotMatch</Code><Message>{reason}</Message></Error>".encode("utf-8"),
                        content_type="application/xml",
                    )
                    return
                with state.lock:
                    obj = state.s3_objects.get(path)
                    if obj is not None:
                        state.s3_get_verified.append(path)
                if obj is None:
                    self._send_bytes(404, b"<Error><Code>NoSuchKey</Code></Error>", "application/xml")
                    return
                self._send_bytes(200, obj, content_type="application/zstd")
                return

            # 6a. Mock GitHub Issues GET
            if path == "/repos/acme/wp-app/issues":
                auth = self.headers.get("Authorization", "")
                ua = self.headers.get("User-Agent", "")
                if auth != f"Bearer {GITHUB_TOKEN}":
                    self._send_json(401, {"message": "Bad credentials"})
                    return
                if not ua.startswith("wpmmcc-dev/"):
                    self._record_error(f"GitHub GET missing wpmmcc-dev User-Agent: {ua!r}")
                    self._send_json(400, {"message": "Missing User-Agent"})
                    return
                with state.lock:
                    state.github_gets += 1
                self._send_json(
                    200,
                    [
                        {
                            "number": 101,
                            "title": "GitHub Open Issue #101",
                            "body": "Implement rate-limit metrics",
                            "state": "open",
                        },
                        {
                            "number": 102,
                            "title": "GitHub Closed Issue #102",
                            "body": "Fix TLS rustls chain",
                            "state": "closed",
                        },
                        {
                            "number": 103,
                            "title": "Pull Request #103 Must Be Skipped",
                            "body": "PR payload",
                            "state": "open",
                            "pull_request": {"url": "https://api.github.com/repos/acme/wp-app/pulls/103"},
                        },
                    ],
                )
                return

            # 6b. Mock Plane Issues GET
            if path == "/api/v1/workspaces/acme/issues/":
                api_key = self.headers.get("X-API-Key", "")
                if api_key != PLANE_API_KEY:
                    self._send_json(401, {"detail": "Invalid X-API-Key"})
                    return
                with state.lock:
                    state.plane_gets += 1
                self._send_json(
                    200,
                    {
                        "results": [
                            {
                                "id": "pl-55",
                                "name": "Plane Sprint Card #55",
                                "description_stripped": "Synced from Plane workspace",
                                "state": "open",
                            }
                        ]
                    },
                )
                return

            # 8a. Track-B Signed Registry Envelopes
            if path == "/registry/mirrors-tampered.json":
                self._send_json(200, state.registry_tampered_envelope)
                return
            if path == "/registry/mirrors-valid.json":
                self._send_json(200, state.registry_valid_envelope)
                return

            # 8b. Mock Runtime Mirror Download with HTTP 206 Partial Content Range Resume
            if path in ("/mirrors/cn/uv-0.9.9.tar.gz", "/mirrors/official/uv-0.9.9.tar.gz"):
                data = state.runtime_archive_bytes
                total = len(data)
                rng = self.headers.get("Range")
                if rng:
                    with state.lock:
                        state.runtime_range_headers.append(rng)
                    m = re.match(r"^bytes=(\d+)-(\d*)$", rng.strip())
                    if not m:
                        self._send_bytes(416, b"Invalid Range")
                        return
                    start = int(m.group(1))
                    end = int(m.group(2)) if m.group(2) else total - 1
                    if start >= total or end >= total or start > end:
                        self._send_bytes(
                            416,
                            b"Range Not Satisfiable",
                            extra_headers={"Content-Range": f"bytes */{total}"},
                        )
                        return
                    chunk = data[start : end + 1]
                    with state.lock:
                        state.runtime_206_count += 1
                    self._send_bytes(
                        206,
                        chunk,
                        content_type="application/gzip",
                        extra_headers={
                            "Accept-Ranges": "bytes",
                            "Content-Range": f"bytes {start}-{end}/{total}",
                        },
                    )
                    return
                self._send_bytes(
                    200,
                    data,
                    content_type="application/gzip",
                    extra_headers={"Accept-Ranges": "bytes"},
                )
                return

            self._send_json(404, {"error": f"Unhandled GET {path}"})

        def do_POST(self) -> None:
            if self._apply_fault_switch():
                return
            parsed = urllib.parse.urlsplit(self.path)
            path = parsed.path
            raw_body = self._read_body()
            body_text = raw_body.decode("utf-8", errors="replace")

            # 1. Stripe Checkout Sessions API
            if path == "/v1/checkout/sessions":
                auth = self.headers.get("Authorization", "")
                if auth != f"Bearer {STRIPE_SECRET_KEY}":
                    self._record_error(f"Stripe bad Authorization: {auth!r}")
                    self._send_json(401, {"error": {"message": "Invalid API Key"}})
                    return
                form = {
                    k: v[0] if v else ""
                    for k, v in urllib.parse.parse_qs(body_text, keep_blank_values=True).items()
                }
                expected_checks = [
                    (form.get("mode") == "payment", f"mode={form.get('mode')}"),
                    (
                        form.get("line_items[0][price_data][currency]") == "usd",
                        f"currency={form.get('line_items[0][price_data][currency]')}",
                    ),
                    (
                        form.get("line_items[0][price_data][unit_amount]") == "1500",
                        f"unit_amount={form.get('line_items[0][price_data][unit_amount]')}",
                    ),
                    (
                        bool(form.get("client_reference_id"))
                        and form.get("client_reference_id") == form.get("metadata[order_id]"),
                        f"client_ref={form.get('client_reference_id')} meta_ord={form.get('metadata[order_id]')}",
                    ),
                    (
                        form.get("metadata[sku]") == "membership_annual_15usd",
                        f"sku={form.get('metadata[sku]')}",
                    ),
                ]
                for cond, desc in expected_checks:
                    if not cond:
                        self._record_error(f"Stripe form validation failed: {desc}")
                        self._send_json(400, {"error": {"message": f"Invalid param: {desc}"}})
                        return
                order_id = form["metadata[order_id]"]
                with state.lock:
                    state.stripe_sessions.append(form)
                self._send_json(
                    200,
                    {
                        "id": f"cs_test_{order_id}",
                        "object": "checkout.session",
                        "url": f"https://checkout.stripe.com/c/pay/cs_test_{order_id}",
                    },
                )
                return

            # 1b. Stripe Refunds API (`POST /v1/refunds`)
            if path == "/v1/refunds":
                auth = self.headers.get("Authorization", "")
                if auth != f"Bearer {STRIPE_SECRET_KEY}":
                    self._record_error(f"Stripe refund bad Authorization: {auth!r}")
                    self._send_json(401, {"error": {"message": "Invalid API Key"}})
                    return
                idem_key = (self.headers.get("Idempotency-Key") or "").strip()
                if not idem_key:
                    self._record_error("Stripe refund missing Idempotency-Key header")
                    self._send_json(400, {"error": {"message": "Missing Idempotency-Key"}})
                    return
                form = {
                    k: v[0] if v else ""
                    for k, v in urllib.parse.parse_qs(body_text, keep_blank_values=True).items()
                }
                payment_intent = form.get("payment_intent", "").strip()
                order_id = form.get("metadata[order_id]", "").strip()
                if not payment_intent or not order_id:
                    self._record_error(f"Stripe refund missing payment_intent or metadata[order_id]: {form}")
                    self._send_json(400, {"error": {"message": "Missing payment_intent or order_id"}})
                    return
                refund_id = f"re_mock_{order_id}"
                with state.lock:
                    state.stripe_refunds.append(
                        {
                            "idempotency_key": idem_key,
                            "payment_intent": payment_intent,
                            "order_id": order_id,
                            "form": form,
                        }
                    )
                self._send_json(
                    200,
                    {
                        "id": refund_id,
                        "object": "refund",
                        "payment_intent": payment_intent,
                        "status": "succeeded",
                    },
                )
                return

            # 2. Alipay OpenAPI (`alipay.trade.precreate` & `alipay.trade.refund`, official RSA2)
            if path == "/alipay/gateway.do":
                form = {
                    k: v[0] if v else ""
                    for k, v in urllib.parse.parse_qs(body_text, keep_blank_values=True).items()
                }
                method_name = form.get("method", "")
                if (
                    form.get("app_id") != ALIPAY_APP_ID
                    or method_name not in ("alipay.trade.precreate", "alipay.trade.refund")
                    or form.get("sign_type") != "RSA2"
                ):
                    self._record_error(f"Alipay unexpected form params: {form}")
                    self._send_json(400, {"error": "invalid alipay params"})
                    return
                received_sign = form.get("sign", "")
                sign_content = "&".join(
                    f"{k}={v}"
                    for k, v in sorted(form.items())
                    if k != "sign" and v != ""
                )
                if state.alipay_merchant_pub_pem is None or not rsa_sha256_verify_b64(
                    state.alipay_merchant_pub_pem,
                    sign_content.encode("utf-8"),
                    received_sign,
                ):
                    self._record_error(f"Alipay RSA2 signature verification failed for {method_name}")
                    resp_key = (
                        "alipay_trade_precreate_response"
                        if method_name == "alipay.trade.precreate"
                        else "alipay_trade_refund_response"
                    )
                    self._send_json(
                        200,
                        {resp_key: {"code": "40002", "msg": "Invalid RSA2 Signature"}},
                    )
                    return

                biz = json.loads(form.get("biz_content", "{}"))
                if method_name == "alipay.trade.precreate":
                    if biz.get("total_amount") not in ("108.00", "22.00") or biz.get("product_code") != "FACE_TO_FACE_PAYMENT":
                        self._record_error(f"Alipay biz_content mismatch: {biz}")
                        self._send_json(400, {"error": "invalid biz_content"})
                        return
                    out_trade_no = biz["out_trade_no"]
                    with state.lock:
                        state.alipay_calls.append({"form": form, "biz_content": biz})
                    self._send_json(
                        200,
                        {
                            "alipay_trade_precreate_response": {
                                "code": "10000",
                                "msg": "Success",
                                "out_trade_no": out_trade_no,
                                "qr_code": f"https://qr.alipay.com/bax_mock_{out_trade_no}",
                            }
                        },
                    )
                    return

                # method_name == "alipay.trade.refund"
                out_trade_no = biz.get("out_trade_no", "")
                if not out_trade_no or not biz.get("refund_amount") or not biz.get("out_request_no"):
                    self._record_error(f"Alipay refund biz_content invalid: {biz}")
                    self._send_json(400, {"error": "invalid alipay refund biz_content"})
                    return
                with state.lock:
                    state.alipay_refund_calls.append({"form": form, "biz_content": biz})
                self._send_json(
                    200,
                    {
                        "alipay_trade_refund_response": {
                            "code": "10000",
                            "msg": "Success",
                            "out_trade_no": out_trade_no,
                            "trade_no": biz.get("trade_no") or f"ali_ref_{out_trade_no}",
                            "fund_change": "Y",
                            "refund_fee": biz["refund_amount"],
                        }
                    },
                )
                return

            # 3. WeChat Pay v3 Native Prepay & Domestic Refunds (`WECHATPAY2-SHA256-RSA2048`)
            if path in ("/v3/pay/transactions/native", "/v3/refund/domestic/refunds"):
                auth = self.headers.get("Authorization", "")
                if not auth.startswith("WECHATPAY2-SHA256-RSA2048 "):
                    self._record_error(f"WeChat missing WECHATPAY2-SHA256-RSA2048 header: {auth!r}")
                    self._send_json(401, {"code": "SIGN_ERROR", "message": "Missing RSA2048 auth"})
                    return
                kv: dict[str, str] = {}
                for part in auth[len("WECHATPAY2-SHA256-RSA2048 ") :].split(","):
                    if "=" in part:
                        k, v = part.strip().split("=", 1)
                        kv[k.strip()] = v.strip().strip('"')
                if kv.get("mchid") != WECHAT_MCH_ID or kv.get("serial_no") != WECHAT_SERIAL_NO:
                    self._record_error(f"WeChat mchid/serial_no mismatch: {kv}")
                    self._send_json(401, {"code": "SIGN_ERROR", "message": "Bad mchid or serial_no"})
                    return
                canonical = f"POST\n{path}\n{kv.get('timestamp', '')}\n{kv.get('nonce_str', '')}\n{body_text}\n"
                if state.wechat_merchant_pub_pem is None or not rsa_sha256_verify_b64(
                    state.wechat_merchant_pub_pem,
                    canonical.encode("utf-8"),
                    kv.get("signature", ""),
                ):
                    self._record_error(f"WeChat v3 RSA2048 signature verification failed for {path}")
                    self._send_json(401, {"code": "SIGN_ERROR", "message": "Invalid RSA2048 signature"})
                    return

                payload = json.loads(body_text)
                if path == "/v3/pay/transactions/native":
                    if (
                        payload.get("appid") != WECHAT_APP_ID
                        or payload.get("mchid") != WECHAT_MCH_ID
                        or payload.get("amount", {}).get("total") not in (2200, 10800)
                        or payload.get("amount", {}).get("currency") != "CNY"
                    ):
                        self._record_error(f"WeChat v3 payload mismatch: {payload}")
                        self._send_json(400, {"code": "PARAM_ERROR", "message": "Invalid payload"})
                        return
                    out_trade_no = payload["out_trade_no"]
                    with state.lock:
                        state.wechat_calls.append({"auth": kv, "payload": payload})
                    self._send_json(200, {"code_url": f"weixin://wxpay/bizpayurl?pr={out_trade_no}"})
                    return

                # path == "/v3/refund/domestic/refunds"
                out_trade_no = payload.get("out_trade_no", "")
                out_refund_no = payload.get("out_refund_no", "")
                amt = payload.get("amount", {})
                if not out_trade_no or not out_refund_no or amt.get("currency") != "CNY" or amt.get("refund") not in (2200, 10800):
                    self._record_error(f"WeChat v3 refund payload mismatch: {payload}")
                    self._send_json(400, {"code": "PARAM_ERROR", "message": "Invalid refund payload"})
                    return
                with state.lock:
                    state.wechat_refund_calls.append({"auth": kv, "payload": payload})
                self._send_json(
                    200,
                    {
                        "refund_id": f"wx_ref_mock_{out_trade_no}",
                        "out_refund_no": out_refund_no,
                        "out_trade_no": out_trade_no,
                        "status": "SUCCESS",
                    },
                )
                return

            # 4. Transactional Email REST API
            if path == "/mail/emails":
                auth = self.headers.get("Authorization", "")
                if auth != f"Bearer {MAIL_API_KEY}":
                    self._record_error(f"Mail API bad Authorization: {auth!r}")
                    self._send_json(401, {"message": "Unauthorized"})
                    return
                payload = json.loads(body_text)
                if (
                    payload.get("from") != MAIL_FROM
                    or not isinstance(payload.get("to"), list)
                    or not payload.get("to")
                    or not payload.get("subject")
                    or not payload.get("html")
                    or not isinstance(payload.get("tags"), list)
                ):
                    self._record_error(f"Mail API invalid payload: {payload}")
                    self._send_json(400, {"message": "Invalid mail payload"})
                    return
                with state.lock:
                    state.mail_inbox.append(payload)
                    idx = len(state.mail_inbox)
                self._send_json(200, {"id": f"email_mock_{idx:03d}"})
                return

            # 6a. Mock GitHub Issues POST
            if path == "/repos/acme/wp-app/issues":
                auth = self.headers.get("Authorization", "")
                if auth != f"Bearer {GITHUB_TOKEN}":
                    self._send_json(401, {"message": "Bad credentials"})
                    return
                payload = json.loads(body_text)
                with state.lock:
                    state.github_pushed.append(payload)
                    num = 200 + len(state.github_pushed)
                self._send_json(201, {"number": num, "title": payload.get("title", "")})
                return

            # 6b. Mock Plane Issues POST
            if path == "/api/v1/workspaces/acme/issues/":
                if self.headers.get("X-API-Key", "") != PLANE_API_KEY:
                    self._send_json(401, {"detail": "Invalid X-API-Key"})
                    return
                payload = json.loads(body_text)
                with state.lock:
                    state.plane_pushed.append(payload)
                    seq = len(state.plane_pushed)
                self._send_json(201, {"id": f"pl-created-{seq}", "name": payload.get("name", "")})
                return

            # 7. External Deployment Webhooks (1Panel / Coolify / Dokploy)
            if path in ("/hooks/1panel", "/hooks/coolify", "/hooks/dokploy"):
                payload = json.loads(body_text)
                target = path.rsplit("/", 1)[-1]
                if target == "1panel" and self.headers.get("X-1Panel-Token") != ONEPANEL_TOKEN:
                    self._send_json(401, {"error": "Invalid X-1Panel-Token"})
                    return
                if target == "coolify" and self.headers.get("Authorization") != f"Bearer {COOLIFY_TOKEN}":
                    self._send_json(401, {"error": "Invalid Coolify Bearer token"})
                    return
                if target == "dokploy" and self.headers.get("X-API-Key") != DOKPLOY_TOKEN:
                    self._send_json(401, {"error": "Invalid Dokploy X-API-Key"})
                    return
                if not payload.get("project_slug") or not payload.get("version") or not payload.get("compose_file"):
                    self._send_json(400, {"error": "Missing deploy webhook fields"})
                    return
                with state.lock:
                    state.deploy_hooks.append(
                        {
                            "target": target,
                            "headers": {k.lower(): v for k, v in self.headers.items()},
                            "payload": payload,
                        }
                    )
                self._send_json(200, {"ok": True, "deployment_id": f"dep_{target}_01"})
                return

            self._send_json(404, {"error": f"Unhandled POST {path}"})

        def do_PATCH(self) -> None:
            parsed = urllib.parse.urlsplit(self.path)
            path = parsed.path
            raw_body = self._read_body()
            body_text = raw_body.decode("utf-8", errors="replace")

            # 6a-patch. Mock GitHub Issues PATCH (K13 bidirectional update / close)
            if path.startswith("/repos/acme/wp-app/issues/"):
                auth = self.headers.get("Authorization", "")
                if auth != f"Bearer {GITHUB_TOKEN}":
                    self._send_json(401, {"message": "Bad credentials"})
                    return
                payload = json.loads(body_text) if body_text.strip() else {}
                issue_num = path.rsplit("/", 1)[-1]
                self._send_json(
                    200,
                    {
                        "number": int(issue_num) if issue_num.isdigit() else issue_num,
                        "title": payload.get("title", ""),
                        "state": payload.get("state", "open"),
                    },
                )
                return

            # 6b-patch. Mock Plane Issues PATCH (K13 bidirectional update / close)
            if path.startswith("/api/v1/workspaces/acme/issues/"):
                if self.headers.get("X-API-Key", "") != PLANE_API_KEY:
                    self._send_json(401, {"detail": "Invalid X-API-Key"})
                    return
                payload = json.loads(body_text) if body_text.strip() else {}
                issue_id = path.rstrip("/").rsplit("/", 1)[-1]
                self._send_json(
                    200,
                    {
                        "id": issue_id,
                        "name": payload.get("name", ""),
                        "state": payload.get("state", "open"),
                    },
                )
                return

            self._send_json(404, {"error": f"Unhandled PATCH {path}"})

    return MockExternalHandler


class ExternalMockE2EHarness:
    def __init__(self, target_dir: Path, keep_temp: bool = False, verbose: bool = False) -> None:
        self.target_dir = target_dir
        self.keep_temp = keep_temp
        self.verbose = verbose
        self.tmp_root = Path(tempfile.mkdtemp(prefix="wpmmcc-ext-mock-e2e-"))
        self.home_dir = self.tmp_root / "home"
        self.home_dir.mkdir(parents=True, exist_ok=True)
        self.cloud_bin = target_dir / "wpmmcc-cloud-api"
        self.cli_bin = target_dir / "wpmmcc-dev"
        self.desktop_bin = target_dir / "wpmmcc-desktop"
        self.profile_name = "ext-mock-e2e"
        self.mock_state = MockProvidersState()
        self.mock_server: ThreadingHTTPServer | None = None
        self.mock_thread: threading.Thread | None = None
        self.cloud_proc: subprocess.Popen[bytes] | None = None
        self.ui_bridge_proc: subprocess.Popen[bytes] | None = None
        self.ui_bridge_addr = ""
        self.ui_bridge_token = secrets.token_hex(24)
        self.mock_base = ""
        self.cloud_url = ""
        self.alipay_platform_priv_pem: Path | None = None
        self.wechat_platform_priv_pem: Path | None = None
        self.checks_passed = 0
        self.validation_keypair = generate_keypair()
        self.cloud_registry_pubkey_b64 = ""

    def assert_true(self, cond: bool, msg: str) -> None:
        if not cond:
            raise AssertionError(msg)

    def pass_check(self, label: str) -> None:
        self.checks_passed += 1
        log(f"  [PASS #{self.checks_passed:02d}] {label}")

    def _clean_env(self) -> dict[str, str]:
        env = isolated_fixture_env(self.home_dir)
        env["WPMMCC_ALLOW_LOCAL_API_URL"] = "1"
        if self.cloud_registry_pubkey_b64:
            env["WPMMCC_OFFICIAL_REGISTRY_PUBKEY_B64"] = self.cloud_registry_pubkey_b64
        return env

    @staticmethod
    def _parse_json_envelope(stdout_text: str, stderr_text: str, rc: int, cmd: list[str]) -> dict[str, Any]:
        for line in reversed(stdout_text.splitlines()):
            s = line.strip()
            if s.startswith("{") and s.endswith("}"):
                return json.loads(s)
        raise AssertionError(
            f"CLI output not JSON (rc={rc}) for {cmd}:\n"
            f"STDOUT: {stdout_text}\nSTDERR: {stderr_text}"
        )

    def run_cli(
        self,
        args: list[str],
        project_dir: Path | None = None,
        ui_nonce: str | None = None,
        expect_ok: bool = True,
    ) -> tuple[int, dict[str, Any]]:
        cmd = [str(self.cli_bin), "--json", "--profile", self.profile_name]
        if project_dir is not None:
            cmd.extend(["--project-dir", str(project_dir)])
        if ui_nonce:
            cmd.extend(["--ui-nonce", ui_nonce])
        cmd.extend(args)

        proc = subprocess.run(
            cmd,
            env=self._clean_env(),
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=45,
        )
        parsed = self._parse_json_envelope(proc.stdout, proc.stderr, proc.returncode, cmd)

        if expect_ok and (proc.returncode != 0 or not parsed.get("ok")):
            raise AssertionError(
                f"Expected CLI success for {args}, got rc={proc.returncode}, env={parsed}, stderr={proc.stderr}"
            )
        if not expect_ok and (proc.returncode == 0 and parsed.get("ok")):
            raise AssertionError(f"Expected CLI failure for {args}, but succeeded: {parsed}")
        return proc.returncode, parsed

    def _approve_l3_request(self, request_id: str, ttl_secs: int = 60) -> str:
        self.assert_true(bool(self.ui_bridge_addr), "Desktop UI bridge is not started")
        st, body = http_json(
            f"http://{self.ui_bridge_addr}/api/ui/approve-l3-request",
            method="POST",
            headers={"X-Wpmmcc-Ui-Token": self.ui_bridge_token},
            json_body={"request_id": request_id, "ttl_secs": ttl_secs},
        )
        self.assert_true(
            st == 200 and body.get("ok") and isinstance(body.get("ticket"), str) and len(body["ticket"]) > 16,
            f"Desktop UI bridge approve-l3-request failed for {request_id}: HTTP {st} {body}",
        )
        return str(body["ticket"])

    def run_cli_interactive_l3(
        self,
        args: list[str],
        project_dir: Path | None = None,
        expect_ok: bool = True,
    ) -> tuple[int, dict[str, Any]]:
        # Step 1: invoke without --ui-ticket -> must fail with AUTH_HUMAN_APPROVAL_REQUIRED & enqueue l3req_*
        rc0, env0 = self.run_cli(args, project_dir=project_dir, expect_ok=False)
        err0 = env0.get("error") or {}
        if err0.get("code") != "AUTH_HUMAN_APPROVAL_REQUIRED":
            if not expect_ok:
                return rc0, env0
            raise AssertionError(
                f"Expected AUTH_HUMAN_APPROVAL_REQUIRED for L3 command {args}, got rc={rc0}, env={env0}"
            )
        combined = f"{err0.get('hint', '')} {err0.get('message', '')}"
        m = re.search(r"l3req_[0-9a-f]{32}", combined)
        self.assert_true(
            m is not None,
            f"Missing l3req_<32hex> in AUTH_HUMAN_APPROVAL_REQUIRED response for {args}: {env0}",
        )
        assert m is not None
        ticket = self._approve_l3_request(m.group(0))

        # Step 2: re-run with single-use --ui-ticket minted by Desktop UI Bridge
        cmd = [str(self.cli_bin), "--json", "--profile", self.profile_name]
        if project_dir is not None:
            cmd.extend(["--project-dir", str(project_dir)])
        cmd.extend(["--ui-ticket", ticket])
        cmd.extend(args)

        proc = subprocess.run(
            cmd,
            env=self._clean_env(),
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=60,
        )
        parsed = self._parse_json_envelope(proc.stdout, proc.stderr, proc.returncode, cmd)
        if expect_ok and (proc.returncode != 0 or not parsed.get("ok")):
            raise AssertionError(
                f"Expected UI-bridge L3 CLI success for {args}, got rc={proc.returncode}, env={parsed}, stderr={proc.stderr}"
            )
        if not expect_ok and (proc.returncode == 0 and parsed.get("ok")):
            raise AssertionError(f"Expected UI-bridge L3 CLI failure for {args}, but succeeded: {parsed}")
        return proc.returncode, parsed

    def _start_ui_bridge(self) -> None:
        env = self._clean_env()
        env["WPMMCC_UI_BRIDGE_TOKEN"] = self.ui_bridge_token
        self.ui_bridge_proc = subprocess.Popen(
            [
                str(self.desktop_bin),
                "--profile",
                self.profile_name,
                "--ui-bridge",
                "127.0.0.1:0",
            ],
            env=env,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        assert self.ui_bridge_proc.stdout is not None
        assert self.ui_bridge_proc.stderr is not None
        first_line = self.ui_bridge_proc.stdout.readline().decode("utf-8", errors="replace").strip()
        if not first_line:
            rc = self.ui_bridge_proc.poll()
            err = self.ui_bridge_proc.stderr.read().decode("utf-8", errors="replace")
            raise RuntimeError(f"wpmmcc-desktop --ui-bridge exited early (rc={rc}): {err}")
        info = json.loads(first_line)
        self.assert_true(
            info.get("ok") is True and bool(info.get("listen_addr")),
            f"Unexpected wpmmcc-desktop --ui-bridge banner: {info}",
        )
        self.ui_bridge_addr = str(info["listen_addr"])
        for stream in (self.ui_bridge_proc.stdout, self.ui_bridge_proc.stderr):
            threading.Thread(target=lambda s=stream: s.read(), daemon=True).start()
        log(f"[setup] wpmmcc-desktop --ui-bridge healthy on http://{self.ui_bridge_addr} (profile={self.profile_name})")

    def start_services(self) -> None:
        for binary in (self.cloud_bin, self.cli_bin, self.desktop_bin):
            if not binary.is_file():
                raise FileNotFoundError(
                    f"Compiled binary missing: {binary} (build with `cargo build -p wpmmcc-cloud-api -p wpmmcc-app-cli -p wpmmcc-desktop`)"
                )

        # Generate ephemeral RSA2048 keypairs for Alipay RSA2 & WeChat Pay v3 RSA2048
        keys_dir = self.tmp_root / "rsa-keys"
        keys_dir.mkdir(parents=True, exist_ok=True)
        _, ali_mch_pub_path, ali_mch_priv_pem, _ = generate_rsa2048_keypair(keys_dir, "alipay-merchant")
        ali_plat_priv_path, _, _, ali_plat_pub_pem = generate_rsa2048_keypair(keys_dir, "alipay-platform")
        _, wx_mch_pub_path, wx_mch_priv_pem, _ = generate_rsa2048_keypair(keys_dir, "wechat-merchant")
        wx_plat_priv_path, _, _, wx_plat_pub_pem = generate_rsa2048_keypair(keys_dir, "wechat-platform")
        self.alipay_platform_priv_pem = ali_plat_priv_path
        self.wechat_platform_priv_pem = wx_plat_priv_path
        with self.mock_state.lock:
            self.mock_state.alipay_merchant_pub_pem = ali_mch_pub_path
            self.mock_state.wechat_merchant_pub_pem = wx_mch_pub_path

        # 1. Boot Mock External Providers Server
        mock_port = reserve_loopback_port()
        self.mock_base = f"http://127.0.0.1:{mock_port}"
        handler_cls = make_mock_handler(self.mock_state, verbose=self.verbose)
        self.mock_server = ThreadingHTTPServer(("127.0.0.1", mock_port), handler_cls)
        self.mock_thread = threading.Thread(
            target=self.mock_server.serve_forever,
            name="mock-ext-providers",
            daemon=True,
        )
        self.mock_thread.start()
        log(f"[setup] Mock External Providers Server listening on {self.mock_base}")

        # 2. Boot live wpmmcc-cloud-api pointing to all mock external providers + zero-leak mode
        cloud_port = reserve_loopback_port()
        self.cloud_url = f"http://127.0.0.1:{cloud_port}"
        cloud_data = self.tmp_root / "cloud-data"
        cloud_data.mkdir(parents=True, exist_ok=True)

        cloud_env = self._clean_env()
        cloud_env.update(
            {
                "WPMMCC_EXPOSE_DEV_TOKENS": "0",
                "WPMMCC_RATE_LIMIT_PER_MIN": "600",
                "WPMMCC_STRIPE_SECRET_KEY": STRIPE_SECRET_KEY,
                "WPMMCC_STRIPE_API_BASE": self.mock_base,
                "WPMMCC_STRIPE_WEBHOOK_SECRET": STRIPE_WEBHOOK_SECRET,
                "WPMMCC_ALIPAY_GATEWAY_URL": f"{self.mock_base}/alipay/gateway.do",
                "WPMMCC_ALIPAY_APP_ID": ALIPAY_APP_ID,
                "WPMMCC_ALIPAY_PRIVATE_KEY_PEM": ali_mch_priv_pem,
                "WPMMCC_ALIPAY_PUBLIC_KEY_PEM": ali_plat_pub_pem,
                "WPMMCC_ALIPAY_NOTIFY_URL": f"{self.cloud_url}/v1/billing/webhook/alipay",
                "WPMMCC_WECHAT_API_BASE": self.mock_base,
                "WPMMCC_WECHAT_MCH_ID": WECHAT_MCH_ID,
                "WPMMCC_WECHAT_APP_ID": WECHAT_APP_ID,
                "WPMMCC_WECHAT_SERIAL_NO": WECHAT_SERIAL_NO,
                "WPMMCC_WECHAT_API_V3_KEY": WECHAT_API_V3_KEY,
                "WPMMCC_WECHAT_PRIVATE_KEY_PEM": wx_mch_priv_pem,
                "WPMMCC_WECHAT_PLATFORM_PUBLIC_KEY_PEM": wx_plat_pub_pem,
                "WPMMCC_WECHAT_PLATFORM_SERIAL_NO": WECHAT_PLAT_SERIAL_NO,
                "WPMMCC_WECHAT_NOTIFY_URL": f"{self.cloud_url}/v1/billing/webhook/wechat",
                "WPMMCC_MAIL_API_URL": f"{self.mock_base}/mail",
                "WPMMCC_MAIL_API_KEY": MAIL_API_KEY,
                "WPMMCC_MAIL_FROM": MAIL_FROM,
                "WPMMCC_S3_ENDPOINT": self.mock_base,
                "WPMMCC_S3_BUCKET": S3_BUCKET,
                "WPMMCC_S3_REGION": S3_REGION,
                "WPMMCC_S3_ACCESS_KEY": S3_ACCESS_KEY,
                "WPMMCC_S3_SECRET_KEY": S3_SECRET_KEY,
                "WPMMCC_TEMPLATE_VALIDATION_PUBLIC_KEYS_B64": public_key_b64(self.validation_keypair[2]),
            }
        )
        self.cloud_proc = subprocess.Popen(
            [
                str(self.cloud_bin),
                "--listen",
                f"127.0.0.1:{cloud_port}",
                "--data-dir",
                str(cloud_data),
                "--billing-hmac-secret",
                BILLING_HMAC_SECRET,
                "--internal-hmac-secret",
                INTERNAL_HMAC_SECRET,
                "--cdn-hmac-secret",
                CDN_HMAC_SECRET,
                "--admin-secret",
                ADMIN_SECRET,
            ],
            env=cloud_env,
            cwd=self.tmp_root,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        health = wait_for_health(self.cloud_url, self.cloud_proc, "wpmmcc-cloud-api")
        self.assert_true(health.get("object_store") == "s3", f"Expected s3 object_store: {health}")
        self.assert_true(
            health.get("free_tier_requires_login") is False,
            f"Expected free_tier_requires_login=false: {health}",
        )
        pub_status, pub_meta = http_json(f"{self.cloud_url}/v1/meta/registry-public-key")
        self.assert_true(
            pub_status == 200 and bool(pub_meta.get("public_key_b64")),
            f"Expected valid /v1/meta/registry-public-key: status={pub_status} body={pub_meta}",
        )
        self.cloud_registry_pubkey_b64 = str(pub_meta["public_key_b64"])
        self._start_ui_bridge()
        log(f"[setup] wpmmcc-cloud-api healthy on {self.cloud_url} (object_store=s3)")

    def run_all(self) -> None:
        # Register test user used across integrations 1-4
        user_email = "ext-buyer@wpmmcc.test"
        initial_pw = "InitialPass#2026"
        st, reg = http_json(
            f"{self.cloud_url}/v1/auth/register",
            method="POST",
            json_body={"email": user_email, "password": initial_pw, "device_id": "ext-e2e-dev"},
        )
        self.assert_true(st == 200 and reg.get("ok"), f"Register failed: {st} {reg}")
        access_token = reg["access_token"]

        self.test_01_stripe_checkout_and_webhook(access_token)
        self.test_02_alipay_precreate_and_notify(access_token)
        self.test_03_wechat_pay_v3_and_webhook(access_token)
        self.test_04_transactional_email_zero_leak(user_email, initial_pw, access_token)
        self.test_05_s3_sigv4_put_and_presigned_get()
        proj_dir = self.test_06_external_board_sync_github_and_plane()
        self.test_07_offline_delivery_bundle_and_zero_server_connection(proj_dir)
        self.test_08_signed_registry_mirror_race_and_range_resume()

        with self.mock_state.lock:
            errors = list(self.mock_state.server_errors)
        self.assert_true(not errors, f"Mock server recorded protocol errors: {errors}")

    # ------------------------------------------------------------------
    # Integration 1: Stripe Checkout Sessions API + Nested Event Webhook + /v1/refunds
    # ------------------------------------------------------------------
    def test_01_stripe_checkout_and_webhook(self, token: str) -> None:
        log("\n[1/8] Stripe Checkout Sessions API + Nested Event Webhook + Upstream /v1/refunds")
        st, chk = http_json(
            f"{self.cloud_url}/v1/billing/checkout",
            method="POST",
            token=token,
            json_body={
                "sku": "membership_annual_15usd",
                "provider": "stripe",
                "return_url": "https://wpmmcc.dev/billing/ok",
                "cancel_url": "https://wpmmcc.dev/billing/cancel",
            },
        )
        self.assert_true(st == 200 and chk.get("ok"), f"Stripe checkout failed: {st} {chk}")
        order_id = chk["order_id"]
        expected_url = f"https://checkout.stripe.com/c/pay/cs_test_{order_id}"
        self.assert_true(
            chk.get("checkout_url") == expected_url,
            f"Unexpected Stripe checkout_url: {chk}",
        )
        with self.mock_state.lock:
            self.assert_true(
                len(self.mock_state.stripe_sessions) == 1,
                f"Expected 1 Stripe session call, got {len(self.mock_state.stripe_sessions)}",
            )
        self.pass_check("Stripe outbound POST /v1/checkout/sessions verified Bearer + form params")

        def sign_stripe(ts: int, body: bytes) -> dict[str, str]:
            sig = hmac_sha256_hex(
                STRIPE_WEBHOOK_SECRET.encode("utf-8"), f"{ts}.".encode("utf-8") + body
            )
            return {
                "Content-Type": "application/json",
                "Stripe-Signature": f"t={ts},v1={sig}",
            }

        now_ts = int(time.time())

        # 1a. Negative (ISS-11): legacy flat payload rejected with HTTP 400
        flat_body = json.dumps(
            {"event_type": "checkout.session.completed", "order_id": order_id}
        ).encode("utf-8")
        st_flat, flat_resp = http_json(
            f"{self.cloud_url}/v1/billing/webhook/stripe",
            method="POST",
            raw_body=flat_body,
            headers=sign_stripe(now_ts, flat_body),
        )
        self.assert_true(
            st_flat == 400,
            f"Legacy flat Stripe payload must return 400, got {st_flat}: {flat_resp}",
        )

        # 1b. Negative (ISS-11): nested checkout.session.completed with payment_status=unpaid -> 200 activated=false
        unpaid_body = json.dumps(
            {
                "id": f"evt_unpaid_{order_id}",
                "type": "checkout.session.completed",
                "data": {
                    "object": {
                        "id": f"cs_test_{order_id}",
                        "payment_intent": f"pi_test_{order_id}",
                        "payment_status": "unpaid",
                        "client_reference_id": order_id,
                        "metadata": {"order_id": order_id},
                    }
                },
            }
        ).encode("utf-8")
        st_unpaid, unpaid_resp = http_json(
            f"{self.cloud_url}/v1/billing/webhook/stripe",
            method="POST",
            raw_body=unpaid_body,
            headers=sign_stripe(now_ts, unpaid_body),
        )
        self.assert_true(
            st_unpaid == 200 and unpaid_resp.get("activated") is False,
            f"Unpaid Stripe session should return 200 activated=false: {st_unpaid} {unpaid_resp}",
        )
        st, me0 = http_json(f"{self.cloud_url}/v1/me", token=token)
        self.assert_true(
            st == 200 and me0.get("is_paid_member") is False,
            f"Unpaid Stripe session must NOT unlock membership: {me0}",
        )
        self.pass_check("Stripe webhook rejected legacy flat payload (400) & ignored payment_status=unpaid (activated=false)")

        paid_body = json.dumps(
            {
                "id": f"evt_paid_{order_id}",
                "type": "checkout.session.completed",
                "data": {
                    "object": {
                        "id": f"cs_test_{order_id}",
                        "payment_intent": f"pi_test_{order_id}",
                        "payment_status": "paid",
                        "amount_total": 1500,
                        "currency": "usd",
                        "client_reference_id": order_id,
                        "metadata": {"order_id": order_id},
                    }
                },
            }
        ).encode("utf-8")

        # 1c. Negative: expired timestamp (now - 600) -> 401
        st, _ = http_json(
            f"{self.cloud_url}/v1/billing/webhook/stripe",
            method="POST",
            raw_body=paid_body,
            headers=sign_stripe(now_ts - 600, paid_body),
        )
        self.assert_true(st == 401, f"Expired Stripe webhook should return 401, got {st}")

        # 1d. Negative: wrong v1 signature -> 401
        st, _ = http_json(
            f"{self.cloud_url}/v1/billing/webhook/stripe",
            method="POST",
            raw_body=paid_body,
            headers={
                "Content-Type": "application/json",
                "Stripe-Signature": f"t={now_ts},v1={'0' * 64}",
            },
        )
        self.assert_true(st == 401, f"Tampered Stripe webhook should return 401, got {st}")
        self.pass_check("Stripe webhook rejected expired timestamp (401) & wrong v1 signature (401)")

        # 1e. Happy path: official nested checkout.session.completed -> 200 paid
        valid_hdrs = sign_stripe(now_ts, paid_body)
        st, wh_ok = http_json(
            f"{self.cloud_url}/v1/billing/webhook/stripe",
            method="POST",
            raw_body=paid_body,
            headers=valid_hdrs,
        )
        self.assert_true(
            st == 200 and wh_ok.get("action") == "paid" and wh_ok.get("activated") is True,
            f"Stripe paid webhook failed: {st} {wh_ok}",
        )
        st, me1 = http_json(f"{self.cloud_url}/v1/me", token=token)
        self.assert_true(
            st == 200
            and me1.get("is_paid_member") is True
            and me1.get("relay_included_bytes") == ONE_TB_BYTES,
            f"Membership not activated after Stripe paid webhook: {me1}",
        )

        # 1f. Duplicate -> idempotent_paid
        st, wh_dup = http_json(
            f"{self.cloud_url}/v1/billing/webhook/stripe",
            method="POST",
            raw_body=paid_body,
            headers=valid_hdrs,
        )
        self.assert_true(
            st == 200 and wh_dup.get("action") == "idempotent_paid",
            f"Expected idempotent_paid on duplicate Stripe webhook: {st} {wh_dup}",
        )
        self.pass_check("Stripe nested Event webhook settled paid membership & handled duplicate idempotently")

        # 1g. Upstream refund via POST /v1/admin/orders/{id}/refund -> calls mock POST /v1/refunds
        st, adm_ref = http_json(
            f"{self.cloud_url}/v1/admin/orders/{order_id}/refund",
            method="POST",
            headers={"X-Admin-Secret": ADMIN_SECRET, "X-Admin-Actor": "ext-e2e-admin"},
            json_body={"reason": "stripe_upstream_refund_e2e"},
        )
        self.assert_true(
            st == 200
            and adm_ref.get("status") == "refunded"
            and adm_ref.get("refund_channel_status") == "succeeded"
            and adm_ref.get("refund_provider_id") == f"re_mock_{order_id}",
            f"Stripe admin upstream refund failed: {st} {adm_ref}",
        )
        with self.mock_state.lock:
            self.assert_true(
                len(self.mock_state.stripe_refunds) == 1
                and self.mock_state.stripe_refunds[0]["payment_intent"] == f"pi_test_{order_id}"
                and self.mock_state.stripe_refunds[0]["order_id"] == order_id,
                f"Mock Stripe /v1/refunds did not receive expected call: {self.mock_state.stripe_refunds}",
            )
        st, me2 = http_json(f"{self.cloud_url}/v1/me", token=token)
        self.assert_true(
            st == 200
            and me2.get("is_paid_member") is False
            and me2.get("relay_included_bytes") == 0,
            f"Membership not downgraded after Stripe upstream refund: {me2}",
        )

        # 1h. Nested charge.refunded webhook after upstream refund -> idempotent already_refunded
        ref_body = json.dumps(
            {
                "id": f"evt_ref_{order_id}",
                "type": "charge.refunded",
                "data": {
                    "object": {
                        "id": f"ch_test_{order_id}",
                        "payment_intent": f"pi_test_{order_id}",
                        "amount": 1500,
                        "amount_refunded": 1500,
                        "currency": "usd",
                        "refunded": True,
                        "metadata": {"order_id": order_id},
                    }
                },
            }
        ).encode("utf-8")
        st, wh_ref = http_json(
            f"{self.cloud_url}/v1/billing/webhook/stripe",
            method="POST",
            raw_body=ref_body,
            headers=sign_stripe(now_ts, ref_body),
        )
        self.assert_true(
            st == 200 and wh_ref.get("action") == "already_refunded",
            f"Stripe nested charge.refunded idempotency failed: {st} {wh_ref}",
        )
        self.pass_check("Admin refund triggered outbound Stripe POST /v1/refunds (succeeded), downgraded membership & nested charge.refunded idempotent")

        # 1i. R-11 Mixed Stripe Refund Events: charge.refunded(800) + refund.updated(re_mix_ext_1, 800) -> still paid (800c),
        #     then refund.updated(re_mix_ext_2, 700) -> refunded (is_paid_member == False)!
        st, chk_mix = http_json(
            f"{self.cloud_url}/v1/billing/checkout",
            method="POST",
            token=token,
            json_body={"sku": "membership_annual_15usd", "provider": "stripe"},
        )
        self.assert_true(st == 200 and chk_mix.get("ok"), f"Stripe mixed-refund checkout failed: {st} {chk_mix}")
        ord_mix = chk_mix["order_id"]
        pi_mix = f"pi_mix_{ord_mix}"
        mix_paid_body = json.dumps(
            {
                "id": f"evt_paid_{ord_mix}",
                "type": "checkout.session.completed",
                "data": {
                    "object": {
                        "id": f"cs_test_{ord_mix}",
                        "payment_intent": pi_mix,
                        "payment_status": "paid",
                        "amount_total": 1500,
                        "currency": "usd",
                        "client_reference_id": ord_mix,
                        "metadata": {"order_id": ord_mix},
                    }
                },
            }
        ).encode("utf-8")
        st, wh_mix_paid = http_json(
            f"{self.cloud_url}/v1/billing/webhook/stripe",
            method="POST",
            raw_body=mix_paid_body,
            headers=sign_stripe(int(time.time()), mix_paid_body),
        )
        self.assert_true(st == 200 and wh_mix_paid.get("activated") is True, f"Mixed-refund settle failed: {st} {wh_mix_paid}")

        ch_mix_body = json.dumps(
            {
                "id": f"evt_ch_mix_{ord_mix}",
                "type": "charge.refunded",
                "data": {
                    "object": {
                        "id": f"ch_mix_{ord_mix}",
                        "payment_intent": pi_mix,
                        "amount": 1500,
                        "amount_refunded": 800,
                        "currency": "usd",
                        "refunded": False,
                        "metadata": {"order_id": ord_mix},
                    }
                },
            }
        ).encode("utf-8")
        st, wh_ch_mix = http_json(
            f"{self.cloud_url}/v1/billing/webhook/stripe",
            method="POST",
            raw_body=ch_mix_body,
            headers=sign_stripe(int(time.time()), ch_mix_body),
        )
        self.assert_true(
            st == 200 and wh_ch_mix.get("action") == "partially_refunded",
            f"R-11 charge.refunded(800) failed: {st} {wh_ch_mix}",
        )

        ru1_body = json.dumps(
            {
                "id": f"evt_ru1_{ord_mix}",
                "type": "refund.updated",
                "data": {
                    "object": {
                        "id": "re_mix_ext_1",
                        "payment_intent": pi_mix,
                        "amount": 800,
                        "status": "succeeded",
                        "metadata": {"order_id": ord_mix},
                    }
                },
            }
        ).encode("utf-8")
        st, wh_ru1 = http_json(
            f"{self.cloud_url}/v1/billing/webhook/stripe",
            method="POST",
            raw_body=ru1_body,
            headers=sign_stripe(int(time.time()), ru1_body),
        )
        self.assert_true(
            st == 200 and wh_ru1.get("action") == "partially_refunded",
            f"R-11 refund.updated(re_mix_ext_1, 800) must stay partially_refunded (no double-count): {st} {wh_ru1}",
        )
        st, me_mix1 = http_json(f"{self.cloud_url}/v1/me", token=token)
        self.assert_true(
            st == 200 and me_mix1.get("is_paid_member") is True,
            f"R-11 mixed partial refund wrongly revoked membership: {me_mix1}",
        )
        st, ords_mix = http_json(f"{self.cloud_url}/v1/billing/orders", token=token)
        mix_ord_row = next((o for o in ords_mix.get("orders", []) if o.get("order_id") == ord_mix), None)
        self.assert_true(
            mix_ord_row is not None
            and mix_ord_row.get("refunded_amount_cents") == 800
            and mix_ord_row.get("status") != "refunded",
            f"R-11 expected refunded_amount_cents==800 & non-refunded status, got: {mix_ord_row}",
        )

        ru2_body = json.dumps(
            {
                "id": f"evt_ru2_{ord_mix}",
                "type": "refund.updated",
                "data": {
                    "object": {
                        "id": "re_mix_ext_2",
                        "payment_intent": pi_mix,
                        "amount": 700,
                        "status": "succeeded",
                        "metadata": {"order_id": ord_mix},
                    }
                },
            }
        ).encode("utf-8")
        st, wh_ru2 = http_json(
            f"{self.cloud_url}/v1/billing/webhook/stripe",
            method="POST",
            raw_body=ru2_body,
            headers=sign_stripe(int(time.time()), ru2_body),
        )
        self.assert_true(
            st == 200 and wh_ru2.get("action") == "refunded",
            f"R-11 refund.updated(re_mix_ext_2, 700) should reach full refund: {st} {wh_ru2}",
        )
        st, me_mix2 = http_json(f"{self.cloud_url}/v1/me", token=token)
        self.assert_true(
            st == 200 and me_mix2.get("is_paid_member") is False,
            f"R-11 full cumulative refund did not revoke membership: {me_mix2}",
        )
        self.pass_check("R-11 mixed Stripe charge.refunded(800) + refund.updated(re_mix_ext_1=800, re_mix_ext_2=700) avoided double-count & revoked cleanly at 1500c")

        # 1j. R-15 Strict Stripe Legacy Refund (both GET /v1/payment_intents/search & GET /v1/checkout/sessions pagination)
        # First: session pagination (search returns empty; cs_unrelated_other_customer is FIRST; client_reference_id param returns 400)
        st, chk_r15_a = http_json(
            f"{self.cloud_url}/v1/billing/checkout",
            method="POST",
            token=token,
            json_body={"sku": "membership_annual_15usd", "provider": "stripe"},
        )
        self.assert_true(st == 200 and chk_r15_a.get("ok"), f"R-15a checkout failed: {st} {chk_r15_a}")
        ord_r15_a = chk_r15_a["order_id"]
        sb_body_a = json.dumps({"order_id": ord_r15_a, "status": "paid"}).encode("utf-8")
        sb_sig_a = base64.b64encode(hmac.new(BILLING_HMAC_SECRET.encode("utf-8"), sb_body_a, hashlib.sha256).digest()).decode("ascii")
        st, _ = http_json(
            f"{self.cloud_url}/v1/billing/webhook",
            method="POST",
            raw_body=sb_body_a,
            headers={"Content-Type": "application/json", "X-Billing-Signature": sb_sig_a},
        )
        self.assert_true(st == 200, f"R-15a legacy settle failed: {st}")
        with self.mock_state.lock:
            self.mock_state.stripe_pi_search_mode = "empty"
            self.mock_state.stripe_legacy_pi_by_order[ord_r15_a] = f"pi_r15_page_{ord_r15_a}"
        st, ref_r15_a = http_json(
            f"{self.cloud_url}/v1/admin/orders/{ord_r15_a}/refund",
            method="POST",
            headers={"X-Admin-Secret": ADMIN_SECRET, "X-Admin-Actor": "ext-e2e-admin"},
            json_body={"reason": "r15_strict_session_pagination"},
        )
        self.assert_true(
            st == 200 and ref_r15_a.get("status") == "refunded" and ref_r15_a.get("refund_channel_status") == "succeeded",
            f"R-15a strict Stripe session pagination refund failed: {st} {ref_r15_a}",
        )

        # Second: GET /v1/payment_intents/search match mode
        st, chk_r15_b = http_json(
            f"{self.cloud_url}/v1/billing/checkout",
            method="POST",
            token=token,
            json_body={"sku": "membership_annual_15usd", "provider": "stripe"},
        )
        self.assert_true(st == 200 and chk_r15_b.get("ok"), f"R-15b checkout failed: {st} {chk_r15_b}")
        ord_r15_b = chk_r15_b["order_id"]
        sb_body_b = json.dumps({"order_id": ord_r15_b, "status": "paid"}).encode("utf-8")
        sb_sig_b = base64.b64encode(hmac.new(BILLING_HMAC_SECRET.encode("utf-8"), sb_body_b, hashlib.sha256).digest()).decode("ascii")
        st, _ = http_json(
            f"{self.cloud_url}/v1/billing/webhook",
            method="POST",
            raw_body=sb_body_b,
            headers={"Content-Type": "application/json", "X-Billing-Signature": sb_sig_b},
        )
        self.assert_true(st == 200, f"R-15b legacy settle failed: {st}")
        with self.mock_state.lock:
            self.mock_state.stripe_pi_search_mode = "match"
            self.mock_state.stripe_legacy_pi_by_order[ord_r15_b] = f"pi_r15_search_{ord_r15_b}"
        st, ref_r15_b = http_json(
            f"{self.cloud_url}/v1/admin/orders/{ord_r15_b}/refund",
            method="POST",
            headers={"X-Admin-Secret": ADMIN_SECRET, "X-Admin-Actor": "ext-e2e-admin"},
            json_body={"reason": "r15_strict_pi_search"},
        )
        self.assert_true(
            st == 200 and ref_r15_b.get("status") == "refunded" and ref_r15_b.get("refund_channel_status") == "succeeded",
            f"R-15b strict Stripe PI search refund failed: {st} {ref_r15_b}",
        )
        with self.mock_state.lock:
            refund_pis = [c["payment_intent"] for c in self.mock_state.stripe_refunds]
            pi_search_cnt = len(self.mock_state.stripe_pi_search_calls)
            sess_get_cnt = len(self.mock_state.stripe_session_get_calls)
        self.assert_true(
            f"pi_r15_page_{ord_r15_a}" in refund_pis
            and f"pi_r15_search_{ord_r15_b}" in refund_pis
            and "pi_unrelated_other" not in refund_pis
            and pi_search_cnt >= 2
            and sess_get_cnt >= 1,
            f"R-15 strict mock verification failed: pis={refund_pis} search={pi_search_cnt} sess={sess_get_cnt}",
        )
        self.pass_check("R-15 strict Stripe mock verified GET /v1/payment_intents/search & GET /v1/checkout/sessions pagination (zero client_reference_id param, skipped unrelated first session)")

    # ------------------------------------------------------------------
    # Integration 2: Alipay OpenAPI (Official RSA2 precreate/refund + form-urlencoded notify)
    # ------------------------------------------------------------------
    def test_02_alipay_precreate_and_notify(self, token: str) -> None:
        log("\n[2/8] Alipay OpenAPI (Official RSA2 precreate/refund + form-urlencoded Notify)")
        assert self.alipay_platform_priv_pem is not None

        def build_alipay_rsa2_notify(params: dict[str, str]) -> bytes:
            sign_content = "&".join(
                f"{k}={v}"
                for k, v in sorted(params.items())
                if k not in ("sign", "sign_type") and v != ""
            )
            sig = rsa_sha256_sign_b64(self.alipay_platform_priv_pem, sign_content.encode("utf-8"))
            full = dict(params)
            full["sign_type"] = "RSA2"
            full["sign"] = sig
            return urllib.parse.urlencode(full).encode("utf-8")

        st, chk = http_json(
            f"{self.cloud_url}/v1/billing/checkout",
            method="POST",
            token=token,
            json_body={
                "sku": "membership_annual_15usd",
                "provider": "alipay",
                "return_url": "https://wpmmcc.dev/billing/alipay-return",
            },
        )
        self.assert_true(st == 200 and chk.get("ok"), f"Alipay checkout failed: {st} {chk}")
        self.assert_true(
            chk.get("currency") == "CNY" and chk.get("amount_cents") == 10800,
            f"Expected Alipay membership checkout CNY 10800 fen, got: {chk}",
        )
        order_id = chk["order_id"]
        expected_qr = f"https://qr.alipay.com/bax_mock_{order_id}"
        self.assert_true(
            chk.get("qr_code_url") == expected_qr and chk.get("checkout_url") == expected_qr,
            f"Unexpected Alipay checkout QR: {chk}",
        )
        with self.mock_state.lock:
            self.assert_true(len(self.mock_state.alipay_calls) == 1, "Alipay gateway was not called")
        self.pass_check("Alipay outbound alipay.trade.precreate verified official RSA2 signature & total_amount=108.00 CNY")

        # Negative 2a: legacy JSON + X-Alipay-Signature HMAC rejected with 401
        legacy_json = json.dumps({"event_type": "TRADE_SUCCESS", "order_id": order_id}).encode("utf-8")
        legacy_hmac = hmac_sha256_hex(BILLING_HMAC_SECRET.encode("utf-8"), legacy_json)
        st, _ = http_json(
            f"{self.cloud_url}/v1/billing/webhook/alipay",
            method="POST",
            raw_body=legacy_json,
            headers={"Content-Type": "application/json", "X-Alipay-Signature": legacy_hmac},
        )
        self.assert_true(st == 401, f"Legacy HMAC Alipay webhook must return 401, got {st}")

        # Negative 2b: unsigned / bad-sign form-urlencoded notify rejected with 401
        unsigned_form = urllib.parse.urlencode(
            {
                "app_id": ALIPAY_APP_ID,
                "out_trade_no": order_id,
                "trade_no": f"20261130ali_{order_id}",
                "total_amount": "108.00",
                "trade_status": "TRADE_SUCCESS",
                "sign_type": "RSA2",
                "sign": base64.b64encode(b"invalid-rsa2-signature").decode("ascii"),
            }
        ).encode("utf-8")
        st, _ = http_json(
            f"{self.cloud_url}/v1/billing/webhook/alipay",
            method="POST",
            raw_body=unsigned_form,
            headers={"Content-Type": "application/x-www-form-urlencoded"},
        )
        self.assert_true(st == 401, f"Invalid RSA2 Alipay form notify must return 401, got {st}")

        # Positive: official RSA2 form-urlencoded async notify -> 200 text/plain "success"
        trade_no = f"20261130ali_{order_id}"
        valid_form = build_alipay_rsa2_notify(
            {
                "app_id": ALIPAY_APP_ID,
                "charset": "utf-8",
                "notify_type": "trade_status_sync",
                "out_trade_no": order_id,
                "total_amount": "108.00",
                "trade_no": trade_no,
                "trade_status": "TRADE_SUCCESS",
            }
        )
        st, wh_hdrs, wh_raw = http_req(
            f"{self.cloud_url}/v1/billing/webhook/alipay",
            method="POST",
            raw_body=valid_form,
            headers={"Content-Type": "application/x-www-form-urlencoded"},
        )
        wh_ct = (wh_hdrs.get("Content-Type") or wh_hdrs.get("content-type") or "").lower()
        self.assert_true(
            st == 200 and "text/plain" in wh_ct and wh_raw == b"success",
            f"Alipay RSA2 notify must return 200 text/plain 'success', got: {st} ct={wh_ct!r} body={wh_raw!r}",
        )
        st, me = http_json(f"{self.cloud_url}/v1/me", token=token)
        self.assert_true(st == 200 and me.get("is_paid_member") is True, f"Alipay paid member check failed: {me}")
        self.pass_check("Alipay official form-urlencoded RSA2 notify rejected HMAC/unsigned (401) & settled TRADE_SUCCESS (200 text/plain 'success')")

        # Alipay upstream refund test on a CNY 22.00 / 1TB top-up order (preserves membership for Test 3)
        st, chk_top = http_json(
            f"{self.cloud_url}/v1/billing/checkout",
            method="POST",
            token=token,
            json_body={"sku": "relay_topup_1tb_3usd", "provider": "alipay"},
        )
        self.assert_true(st == 200 and chk_top.get("ok"), f"Alipay top-up checkout failed: {st} {chk_top}")
        self.assert_true(
            chk_top.get("currency") == "CNY" and chk_top.get("amount_cents") == 2200,
            f"Expected Alipay top-up checkout CNY 2200 fen, got: {chk_top}",
        )
        top_oid = chk_top["order_id"]
        top_form = build_alipay_rsa2_notify(
            {
                "app_id": ALIPAY_APP_ID,
                "out_trade_no": top_oid,
                "total_amount": "22.00",
                "trade_no": f"20261130ali_{top_oid}",
                "trade_status": "TRADE_SUCCESS",
            }
        )
        st, top_hdrs, top_raw = http_req(
            f"{self.cloud_url}/v1/billing/webhook/alipay",
            method="POST",
            raw_body=top_form,
            headers={"Content-Type": "application/x-www-form-urlencoded"},
        )
        self.assert_true(
            st == 200 and top_raw == b"success",
            f"Alipay top-up settle must return 200 'success', got: {st} hdrs={top_hdrs} body={top_raw!r}",
        )
        st, adm_ali_ref = http_json(
            f"{self.cloud_url}/v1/admin/orders/{top_oid}/refund",
            method="POST",
            headers={"X-Admin-Secret": ADMIN_SECRET, "X-Admin-Actor": "ext-e2e-admin"},
            json_body={"reason": "alipay_rsa2_refund_e2e"},
        )
        self.assert_true(
            st == 200 and adm_ali_ref.get("refund_channel_status") == "succeeded",
            f"Alipay admin upstream refund failed: {st} {adm_ali_ref}",
        )
        with self.mock_state.lock:
            self.assert_true(
                len(self.mock_state.alipay_refund_calls) == 1
                and self.mock_state.alipay_refund_calls[0]["biz_content"]["out_trade_no"] == top_oid
                and self.mock_state.alipay_refund_calls[0]["biz_content"]["refund_amount"] == "22.00",
                f"Mock Alipay did not verify RSA2 alipay.trade.refund: {self.mock_state.alipay_refund_calls}",
            )
        st, me_post_ali = http_json(f"{self.cloud_url}/v1/me", token=token)
        self.assert_true(
            st == 200 and me_post_ali.get("relay_topup_bytes") == 0 and me_post_ali.get("is_paid_member") is True,
            f"Expected 0 top-up & active membership after Alipay top-up refund: {me_post_ali}",
        )
        self.pass_check("Alipay outbound alipay.trade.refund verified RSA2 signature & reverted 1TB top-up batch cleanly")

    # ------------------------------------------------------------------
    # Integration 3: WeChat Pay v3 Native Prepay & Refunds + AEAD_AES_256_GCM Webhook
    # ------------------------------------------------------------------
    def test_03_wechat_pay_v3_and_webhook(self, token: str) -> None:
        log("\n[3/8] WeChat Pay v3 Native Prepay & Refunds (RSA2048 + AEAD_AES_256_GCM Webhook)")
        assert self.wechat_platform_priv_pem is not None

        def build_wechat_v3_notify(
            event_type: str,
            resource_obj: dict[str, Any],
            ts: int,
            header_nonce: str,
            gcm_nonce_12: str,
            aad: str = "transaction",
            serial: str | None = WECHAT_PLAT_SERIAL_NO,
        ) -> tuple[bytes, dict[str, str]]:
            pt = json.dumps(resource_obj, separators=(",", ":")).encode("utf-8")
            ct_b64 = aes_256_gcm_encrypt_b64(WECHAT_API_V3_KEY, gcm_nonce_12, aad, pt)
            body = json.dumps(
                {
                    "id": f"EV-{header_nonce}",
                    "event_type": event_type,
                    "resource_type": "encrypt-resource",
                    "resource": {
                        "algorithm": "AEAD_AES_256_GCM",
                        "ciphertext": ct_b64,
                        "associated_data": aad,
                        "nonce": gcm_nonce_12,
                    },
                },
                separators=(",", ":"),
            ).encode("utf-8")
            msg = f"{ts}\n{header_nonce}\n".encode("utf-8") + body + b"\n"
            sig = rsa_sha256_sign_b64(self.wechat_platform_priv_pem, msg)
            hdrs = {
                "Content-Type": "application/json",
                "Wechatpay-Timestamp": str(ts),
                "Wechatpay-Nonce": header_nonce,
                "Wechatpay-Signature": sig,
            }
            if serial is not None:
                hdrs["Wechatpay-Serial"] = serial
            return body, hdrs

        st, chk = http_json(
            f"{self.cloud_url}/v1/billing/checkout",
            method="POST",
            token=token,
            json_body={"sku": "relay_topup_1tb_3usd", "provider": "wechat_pay"},
        )
        self.assert_true(st == 200 and chk.get("ok"), f"WeChat checkout failed: {st} {chk}")
        self.assert_true(
            chk.get("currency") == "CNY" and chk.get("amount_cents") == 2200,
            f"Expected WeChat top-up checkout CNY 2200 fen, got: {chk}",
        )
        order_id = chk["order_id"]
        expected_code_url = f"weixin://wxpay/bizpayurl?pr={order_id}"
        self.assert_true(
            chk.get("checkout_url") == expected_code_url and chk.get("qr_code_url") == expected_code_url,
            f"Unexpected WeChat code_url: {chk}",
        )
        with self.mock_state.lock:
            self.assert_true(len(self.mock_state.wechat_calls) == 1, "WeChat v3 API was not called")
        self.pass_check("WeChat Pay v3 outbound POST /v3/pay/transactions/native verified WECHATPAY2-SHA256-RSA2048 & total=2200 CNY")

        paid_resource = {
            "appid": WECHAT_APP_ID,
            "mchid": WECHAT_MCH_ID,
            "out_trade_no": order_id,
            "transaction_id": f"wx_txn_{order_id}",
            "trade_state": "SUCCESS",
            "amount": {"total": 2200, "payer_total": 2200, "currency": "CNY"},
        }
        now_ts = int(time.time())

        # Negative 3a: legacy WECHATPAY2-HMAC-SHA256 header rejected with 401
        paid_body_legacy, paid_hdrs_legacy = build_wechat_v3_notify(
            "TRANSACTION.SUCCESS", paid_resource, now_ts, "nonce-legacy-hmac", "noncegcm0001"
        )
        paid_hdrs_legacy["Authorization"] = f'WECHATPAY2-HMAC-SHA256 mchid="{WECHAT_MCH_ID}",signature="fake"'
        st, _ = http_json(
            f"{self.cloud_url}/v1/billing/webhook/wechat",
            method="POST",
            raw_body=paid_body_legacy,
            headers=paid_hdrs_legacy,
        )
        self.assert_true(st == 401, f"Legacy WECHATPAY2-HMAC-SHA256 must return 401, got {st}")

        # Negative 3b: stale Wechatpay-Timestamp -> 401
        stale_body, stale_hdrs = build_wechat_v3_notify(
            "TRANSACTION.SUCCESS", paid_resource, now_ts - 600, "nonce-stale", "noncegcm0002"
        )
        st, _ = http_json(
            f"{self.cloud_url}/v1/billing/webhook/wechat",
            method="POST",
            raw_body=stale_body,
            headers=stale_hdrs,
        )
        self.assert_true(st == 401, f"Stale WeChat webhook should return 401, got {st}")

        # Negative 3c: wrong Wechatpay-Signature -> 401
        bad_body, bad_hdrs = build_wechat_v3_notify(
            "TRANSACTION.SUCCESS", paid_resource, now_ts, "nonce-bad", "noncegcm0003"
        )
        bad_hdrs["Wechatpay-Signature"] = base64.b64encode(b"tampered-rsa2048-sig").decode("ascii")
        st, _ = http_json(
            f"{self.cloud_url}/v1/billing/webhook/wechat",
            method="POST",
            raw_body=bad_body,
            headers=bad_hdrs,
        )
        self.assert_true(st == 401, f"Tampered WeChat webhook should return 401, got {st}")

        # Negative 3d: missing Wechatpay-Serial -> 401
        no_ser_body, no_ser_hdrs = build_wechat_v3_notify(
            "TRANSACTION.SUCCESS", paid_resource, now_ts, "nonce-noser", "noncegcm0031", serial=None
        )
        st, _ = http_json(
            f"{self.cloud_url}/v1/billing/webhook/wechat",
            method="POST",
            raw_body=no_ser_body,
            headers=no_ser_hdrs,
        )
        self.assert_true(st == 401, f"WeChat webhook missing Wechatpay-Serial must return 401, got {st}")

        # Negative 3e: mismatched Wechatpay-Serial -> 401
        bad_ser_body, bad_ser_hdrs = build_wechat_v3_notify(
            "TRANSACTION.SUCCESS", paid_resource, now_ts, "nonce-badser", "noncegcm0032", serial="WX_PLAT_SERIAL_WRONG"
        )
        st, _ = http_json(
            f"{self.cloud_url}/v1/billing/webhook/wechat",
            method="POST",
            raw_body=bad_ser_body,
            headers=bad_ser_hdrs,
        )
        self.assert_true(st == 401, f"WeChat webhook mismatched Wechatpay-Serial must return 401, got {st}")

        # Positive: official RSA2048 + AEAD_AES_256_GCM TRANSACTION.SUCCESS -> 200 paid + topup +1TB
        good_body, good_hdrs = build_wechat_v3_notify(
            "TRANSACTION.SUCCESS", paid_resource, now_ts, "nonce-paid-01", "noncegcm0004"
        )
        st, wh = http_json(
            f"{self.cloud_url}/v1/billing/webhook/wechat",
            method="POST",
            raw_body=good_body,
            headers=good_hdrs,
        )
        self.assert_true(st == 200 and wh.get("action") == "paid", f"WeChat paid webhook failed: {st} {wh}")
        st, me1 = http_json(f"{self.cloud_url}/v1/me", token=token)
        self.assert_true(
            st == 200 and me1.get("relay_topup_bytes") == ONE_TB_BYTES,
            f"Expected relay_topup_bytes == 1TB after WeChat payment, got {me1}",
        )
        self.pass_check("WeChat Pay v3 webhook rejected HMAC/stale/tampered (401), verified RSA2048 + decrypted AEAD_AES_256_GCM & credited +1TB")

        # Refund via encrypted REFUND.SUCCESS webhook -> refunded + topup reverted to 0
        ref_resource = {
            "mchid": WECHAT_MCH_ID,
            "out_trade_no": order_id,
            "out_refund_no": f"ref_{order_id}",
            "transaction_id": f"wx_txn_{order_id}",
            "refund_id": f"wx_ref_{order_id}",
            "refund_status": "SUCCESS",
            "amount": {"total": 2200, "refund": 2200, "payer_total": 2200, "payer_refund": 2200, "currency": "CNY"},
        }
        ref_body, ref_hdrs = build_wechat_v3_notify(
            "REFUND.SUCCESS", ref_resource, int(time.time()), "nonce-refund-01", "noncegcm0005", aad="refund"
        )
        st, wh_ref = http_json(
            f"{self.cloud_url}/v1/billing/webhook/wechat",
            method="POST",
            raw_body=ref_body,
            headers=ref_hdrs,
        )
        self.assert_true(
            st == 200 and wh_ref.get("action") == "refunded",
            f"WeChat refund webhook failed: {st} {wh_ref}",
        )
        st, me2 = http_json(f"{self.cloud_url}/v1/me", token=token)
        self.assert_true(
            st == 200 and me2.get("relay_topup_bytes") == 0,
            f"Expected relay_topup_bytes == 0 after WeChat refund, got {me2}",
        )

        # Second WeChat top-up -> admin upstream refund -> calls mock POST /v3/refund/domestic/refunds
        st, chk2 = http_json(
            f"{self.cloud_url}/v1/billing/checkout",
            method="POST",
            token=token,
            json_body={"sku": "relay_topup_1tb_3usd", "provider": "wechat_pay"},
        )
        self.assert_true(st == 200 and chk2.get("ok"), f"WeChat top-up #2 checkout failed: {st} {chk2}")
        oid2 = chk2["order_id"]
        b2, h2 = build_wechat_v3_notify(
            "TRANSACTION.SUCCESS",
            {
                "appid": WECHAT_APP_ID,
                "mchid": WECHAT_MCH_ID,
                "out_trade_no": oid2,
                "transaction_id": f"wx_txn_{oid2}",
                "trade_state": "SUCCESS",
                "amount": {"total": 2200, "payer_total": 2200, "currency": "CNY"},
            },
            int(time.time()),
            "nonce-paid-02",
            "noncegcm0006",
        )
        st, wh2 = http_json(f"{self.cloud_url}/v1/billing/webhook/wechat", method="POST", raw_body=b2, headers=h2)
        self.assert_true(st == 200 and wh2.get("action") == "paid", f"WeChat top-up #2 settle failed: {st} {wh2}")
        st, adm_wx_ref = http_json(
            f"{self.cloud_url}/v1/admin/orders/{oid2}/refund",
            method="POST",
            headers={"X-Admin-Secret": ADMIN_SECRET, "X-Admin-Actor": "ext-e2e-admin"},
            json_body={"reason": "wechat_v3_upstream_refund_e2e"},
        )
        self.assert_true(
            st == 200
            and adm_wx_ref.get("refund_channel_status") == "succeeded"
            and adm_wx_ref.get("refund_provider_id") == f"wx_ref_mock_{oid2}",
            f"WeChat admin upstream refund failed: {st} {adm_wx_ref}",
        )
        with self.mock_state.lock:
            self.assert_true(
                len(self.mock_state.wechat_refund_calls) == 1
                and self.mock_state.wechat_refund_calls[0]["payload"]["out_trade_no"] == oid2,
                f"Mock WeChat /v3/refund/domestic/refunds missing call: {self.mock_state.wechat_refund_calls}",
            )
        self.pass_check("WeChat Pay v3 encrypted REFUND.SUCCESS & outbound RSA2048 POST /v3/refund/domestic/refunds verified cleanly")

    # ------------------------------------------------------------------
    # Integration 4: Transactional Email REST API (Zero-Leak Mode)
    # ------------------------------------------------------------------
    def test_04_transactional_email_zero_leak(
        self, email: str, old_pw: str, token: str
    ) -> None:
        log("\n[4/8] Transactional Email REST API (Zero-Leak WPMMCC_EXPOSE_DEV_TOKENS=0)")
        st, req_ver = http_json(
            f"{self.cloud_url}/v1/auth/request-email-verify",
            method="POST",
            token=token,
        )
        self.assert_true(st == 200 and req_ver.get("ok"), f"request-email-verify failed: {st} {req_ver}")
        self.assert_true(
            req_ver.get("verify_token") is None,
            f"Zero-leak violation! verify_token leaked in HTTP response: {req_ver}",
        )

        with self.mock_state.lock:
            self.assert_true(len(self.mock_state.mail_inbox) == 1, "Expected 1 email in mock inbox")
            mail_ver = dict(self.mock_state.mail_inbox[0])
        self.assert_true(mail_ver["to"] == [email], f"Unexpected verify email recipient: {mail_ver}")
        self.assert_true(
            mail_ver["tags"] == [{"name": "category", "value": "email_verify"}],
            f"Unexpected email_verify tags: {mail_ver}",
        )
        emv_match = re.search(r"emv_[0-9a-f]{32}", mail_ver["html"])
        self.assert_true(emv_match is not None, f"emv token missing from HTML: {mail_ver['html']}")
        verify_token = emv_match.group(0)

        st, ver_ok = http_json(
            f"{self.cloud_url}/v1/auth/verify-email",
            method="POST",
            json_body={"token": verify_token},
        )
        self.assert_true(
            st == 200 and ver_ok.get("email_verified") is True,
            f"verify-email failed: {st} {ver_ok}",
        )
        st, me = http_json(f"{self.cloud_url}/v1/me", token=token)
        self.assert_true(st == 200 and me.get("email_verified") is True, f"email_verified not persisted: {me}")
        self.pass_check("Email verification hid verify_token in HTTP (null) & completed via mock /mail/emails")

        # Password reset request + confirm
        st, rst_req = http_json(
            f"{self.cloud_url}/v1/auth/password-reset/request",
            method="POST",
            json_body={"email": email},
        )
        self.assert_true(st == 200 and rst_req.get("ok"), f"password-reset/request failed: {st} {rst_req}")
        self.assert_true(
            rst_req.get("reset_token") is None,
            f"Zero-leak violation! reset_token leaked in HTTP response: {rst_req}",
        )

        with self.mock_state.lock:
            self.assert_true(len(self.mock_state.mail_inbox) == 2, "Expected 2 emails in mock inbox")
            mail_rst = dict(self.mock_state.mail_inbox[1])
        self.assert_true(
            mail_rst["tags"] == [{"name": "category", "value": "password_reset"}],
            f"Unexpected password_reset tags: {mail_rst}",
        )
        pwr_match = re.search(r"pwr_[0-9a-f]{32}", mail_rst["html"])
        self.assert_true(pwr_match is not None, f"pwr token missing from HTML: {mail_rst['html']}")
        reset_token = pwr_match.group(0)

        new_pw = "RotatedStrongPass#2026"
        st, rst_conf = http_json(
            f"{self.cloud_url}/v1/auth/password-reset/confirm",
            method="POST",
            json_body={"token": reset_token, "new_password": new_pw},
        )
        self.assert_true(st == 200 and rst_conf.get("ok"), f"password-reset/confirm failed: {st} {rst_conf}")

        st_old, _ = http_json(
            f"{self.cloud_url}/v1/auth/login",
            method="POST",
            json_body={"email": email, "password": old_pw},
        )
        self.assert_true(st_old == 401, f"Old password should fail with 401, got {st_old}")

        st_new, login_new = http_json(
            f"{self.cloud_url}/v1/auth/login",
            method="POST",
            json_body={"email": email, "password": new_pw},
        )
        self.assert_true(st_new == 200 and login_new.get("ok"), f"New password login failed: {st_new} {login_new}")
        self.pass_check("Password reset hid reset_token (null), delivered via email API, invalidated old password")

    # ------------------------------------------------------------------
    # Integration 5: AWS S3 / R2 SigV4 Object Storage (PUT + Presigned GET)
    # ------------------------------------------------------------------
    def test_05_s3_sigv4_put_and_presigned_get(self) -> None:
        log("\n[5/8] AWS S3 / R2 SigV4 Object Storage (PUT + Presigned GET + CLI cloud install-template)")
        src_proj = self.tmp_root / "tpl-source-proj"
        self.run_cli(["init", "--dir", str(src_proj), "--name", "S3 Official Kit", "--project-type", "web"])
        (src_proj / "README.md").write_text("# S3 SigV4 Verified Starter\n", encoding="utf-8")
        write_live_probe(src_proj, "web")

        tpl_path = self.tmp_root / "s3-official-kit.tplpkg"
        self.run_cli(
            [
                "template",
                "pack",
                "--output",
                str(tpl_path),
                "--id",
                "s3-official-kit",
                "--name",
                "S3 Official Kit",
                "--version",
                "1.0.0",
                "--description",
                "SigV4 E2E verified template",
                "--primary-category",
                "app-backend",
                "--category",
                "fullstack",
            ],
            project_dir=src_proj,
        )
        tpl_bytes = tpl_path.read_bytes()
        self.assert_true(len(tpl_bytes) > 64, "Packed .tplpkg unexpectedly small")
        evidence = validate_package(self.cli_bin, tpl_path, "env_live", self.validation_keypair)

        st, pub = http_json(
            f"{self.cloud_url}/v1/admin/templates/upload",
            method="POST",
            raw_body=tpl_bytes,
            headers={
                **validation_header(evidence),
                "X-Admin-Secret": ADMIN_SECRET,
                "X-Admin-Actor": "ext-e2e-bot",
                "X-Template-Slug": "s3-official-kit",
                "X-Template-Name": "S3 Official Kit",
                "X-Template-Profile": "web",
                "X-Template-Version": "1.0.0",
                "X-Template-Primary-Category": "app-backend",
                "X-Template-Category": "fullstack",
                "X-Template-Tags": "s3,sigv4",
                "Content-Type": "application/zstd",
            },
        )
        self.assert_true(st == 200 and pub.get("ok"), f"Admin S3 template upload failed: {st} {pub}")
        tpl_id = pub["template_id"]
        with self.mock_state.lock:
            self.assert_true(
                any(tpl_id in p for p in self.mock_state.s3_put_verified),
                f"Mock S3 did not verify SigV4 PUT for {tpl_id}: {self.mock_state.s3_put_verified}",
            )
        self.pass_check("S3 SigV4 PUT strictly verified AWS4-HMAC-SHA256 & x-amz-content-sha256")

        # Acquire presigned URL & test negative tampered signature -> 403 SignatureDoesNotMatch
        st, acq = http_json(f"{self.cloud_url}/v1/templates/{tpl_id}/acquire", method="POST")
        self.assert_true(st == 200 and acq.get("ok"), f"Template acquire failed: {st} {acq}")
        presigned_url = acq["download_url"]
        self.assert_true(
            presigned_url.startswith(f"{self.mock_base}/{S3_BUCKET}/")
            and "X-Amz-Algorithm=AWS4-HMAC-SHA256" in presigned_url
            and "X-Amz-Signature=" in presigned_url,
            f"Unexpected presigned S3 URL: {presigned_url}",
        )

        # Flip last character of signature
        last_ch = presigned_url[-1]
        tampered_url = presigned_url[:-1] + ("0" if last_ch != "0" else "1")
        st_bad, _, bad_body = http_req(tampered_url, method="GET")
        self.assert_true(
            st_bad == 403 and b"SignatureDoesNotMatch" in bad_body,
            f"Tampered presigned S3 URL must return 403 SignatureDoesNotMatch, got {st_bad}: {bad_body!r}",
        )
        self.pass_check("Tampered S3 SigV4 presigned URL rejected with 403 SignatureDoesNotMatch")

        # Negative (ISS-01): forged static --ui-nonce on L3 command MUST be rejected with AUTH_HUMAN_APPROVAL_REQUIRED
        install_dest = self.tmp_root / "s3-installed-app"
        _, forged_env = self.run_cli(
            [
                "cloud",
                "install-template",
                "--api-base-url",
                self.cloud_url,
                "--template-id",
                tpl_id,
                "--dest",
                str(install_dest),
                "--name",
                "Forged Nonce Should Fail",
            ],
            ui_nonce="ext-mock-e2e-approved",
            expect_ok=False,
        )
        self.assert_true(
            forged_env.get("error", {}).get("code") == "AUTH_HUMAN_APPROVAL_REQUIRED",
            f"Forged static --ui-nonce must fail with AUTH_HUMAN_APPROVAL_REQUIRED: {forged_env}",
        )
        self.pass_check("ISS-01: Forged static `--ui-nonce ext-mock-e2e-approved` rejected with AUTH_HUMAN_APPROVAL_REQUIRED")

        # A8/K30: Explicitly pin non-official local cloud-api Ed25519 template registry pubkey (silent TOFU disabled).
        # Admin uploads advertise official_public_key_b64; pin both keys on the same host.
        st_tpk, tpk_resp = http_json(f"{self.cloud_url}/v1/meta/template-public-key")
        self.assert_true(
            st_tpk == 200 and bool(tpk_resp.get("public_key_b64")),
            f"GET /v1/meta/template-public-key failed: {st_tpk} {tpk_resp}",
        )
        tpl_pub_b64 = str(tpk_resp["public_key_b64"])
        official_pub_b64 = str(tpk_resp.get("official_public_key_b64") or tpl_pub_b64)
        community_pub_b64 = str(tpk_resp.get("community_public_key_b64") or tpl_pub_b64)
        pin_keys = [community_pub_b64]
        if official_pub_b64 not in pin_keys:
            pin_keys.append(official_pub_b64)
        prof_dir = self.home_dir / f".wpmmcc-dev-{self.profile_name}"
        prof_dir.mkdir(parents=True, exist_ok=True)
        (prof_dir / "trusted-template-registries.json").write_text(
            json.dumps({self.cloud_url.rstrip("/"): pin_keys}, indent=2) + "\n",
            encoding="utf-8",
        )

        st_list, list_resp = http_json(
            f"{self.cloud_url}/v1/templates?primary_category=app-backend&category=fullstack"
        )
        self.assert_true(
            st_list == 200
            and any(t.get("id") == tpl_id and t.get("primary_category") == "app-backend" for t in list_resp.get("templates", [])),
            f"Two-tier category filter missed uploaded template {tpl_id}: {list_resp}",
        )

        # PureRead preview-template BEFORE install-template
        _, prev_env = self.run_cli(
            [
                "cloud",
                "preview-template",
                "--api-base-url",
                self.cloud_url,
                "--template-id",
                tpl_id,
            ]
        )
        self.assert_true(
            prev_env.get("ok") is True
            and (prev_env.get("data") or {}).get("manifest", {}).get("primary_category") == "app-backend",
            f"cloud preview-template failed or missed primary_category: {prev_env}",
        )

        # Positive: real PTY interactive L3 `wpmmcc-dev cloud install-template` downloads presigned S3 URL & imports cleanly
        _, inst_env = self.run_cli_interactive_l3(
            [
                "cloud",
                "install-template",
                "--api-base-url",
                self.cloud_url,
                "--template-id",
                tpl_id,
                "--dest",
                str(install_dest),
                "--name",
                "S3 Installed App",
            ]
        )
        self.assert_true(inst_env.get("ok") is True, f"cloud install-template failed: {inst_env}")
        self.assert_true((install_dest / "wpmmcc.json").is_file(), "Imported wpmmcc.json missing")
        self.assert_true((install_dest / "README.md").is_file(), "Imported README.md missing")
        with self.mock_state.lock:
            self.assert_true(
                any(tpl_id in p for p in self.mock_state.s3_get_verified),
                f"Mock S3 did not verify SigV4 presigned GET for {tpl_id}",
            )
        self.pass_check("wpmmcc-dev cloud install-template fetched SigV4 presigned S3 URL & imported cleanly")

    # ------------------------------------------------------------------
    # Integration 6: External Issue / Kanban Bidirectional Sync (GitHub + Plane)
    # ------------------------------------------------------------------
    def test_06_external_board_sync_github_and_plane(self) -> Path:
        log("\n[6/8] External Issue / Kanban Bidirectional Sync (GitHub + Plane + idempotency)")
        proj_dir = self.tmp_root / "sync-deploy-proj"
        self.run_cli(["init", "--dir", str(proj_dir), "--name", "Sync Deploy App", "--project-type", "web"])
        # ISS-10: write a real runnable web entrypoint so release prepare verifies real app code
        (proj_dir / "index.html").write_text(
            "<!doctype html><html><head><meta charset=\"utf-8\"><title>Sync Deploy App</title></head>"
            "<body><h1>Sync Deploy App</h1></body></html>\n",
            encoding="utf-8",
        )
        self.run_cli(
            [
                "board",
                "upsert",
                "--card-id",
                "TASK-LOCAL-1",
                "--title",
                "Local Kanban Feature",
                "--column",
                "todo",
                "--note",
                "Created locally before sync",
            ],
            project_dir=proj_dir,
        )

        # Negative: wrong GitHub Bearer token fails cleanly
        self.run_cli_interactive_l3(
            [
                "board",
                "sync",
                "--provider",
                "github",
                "--api-base",
                self.mock_base,
                "--repo",
                "acme/wp-app",
                "--token",
                "ghp_wrong_token",
                "--direction",
                "pull",
            ],
            project_dir=proj_dir,
            expect_ok=False,
        )
        self.pass_check("GitHub board sync rejected invalid Bearer token cleanly")

        # GitHub bidirectional sync (pulls 2 issues, skips PR #103, pushes 1 local card)
        _, gh1 = self.run_cli_interactive_l3(
            [
                "board",
                "sync",
                "--provider",
                "github",
                "--api-base",
                self.mock_base,
                "--repo",
                "acme/wp-app",
                "--token",
                GITHUB_TOKEN,
                "--direction",
                "both",
            ],
            project_dir=proj_dir,
        )
        gh1_data = gh1["data"]
        self.assert_true(
            gh1_data["pulled_count"] == 2 and gh1_data["pushed_count"] == 1,
            f"Unexpected GitHub sync #1 report: {gh1_data}",
        )
        self.assert_true((proj_dir / "board" / "SYNC-GITHUB-101.json").is_file(), "SYNC-GITHUB-101 missing")
        self.assert_true((proj_dir / "board" / "SYNC-GITHUB-102.json").is_file(), "SYNC-GITHUB-102 missing")
        self.assert_true(
            not (proj_dir / "board" / "SYNC-GITHUB-103.json").exists(),
            "GitHub PR #103 must be skipped, not imported as a board card",
        )
        card_102 = json.loads((proj_dir / "board" / "SYNC-GITHUB-102.json").read_text(encoding="utf-8"))
        self.assert_true(card_102.get("column") == "done", f"Closed GitHub issue should map to done: {card_102}")

        # Idempotent second GitHub sync -> pulled=0, pushed=0, skipped=2
        _, gh2 = self.run_cli_interactive_l3(
            [
                "board",
                "sync",
                "--provider",
                "github",
                "--api-base",
                self.mock_base,
                "--repo",
                "acme/wp-app",
                "--token",
                GITHUB_TOKEN,
                "--direction",
                "both",
            ],
            project_dir=proj_dir,
        )
        gh2_data = gh2["data"]
        self.assert_true(
            gh2_data["pulled_count"] == 0
            and gh2_data["pushed_count"] == 0
            and gh2_data["skipped_count"] == 2,
            f"GitHub sync #2 not idempotent: {gh2_data}",
        )
        with self.mock_state.lock:
            self.assert_true(
                len(self.mock_state.github_pushed) == 1
                and self.mock_state.github_pushed[0]["title"] == "Local Kanban Feature",
                f"Unexpected GitHub pushed cards: {self.mock_state.github_pushed}",
            )
        self.pass_check("GitHub sync pulled 2 issues, skipped PR #103, pushed local card & verified idempotency")

        # Plane bidirectional sync + idempotent second run
        _, pl1 = self.run_cli_interactive_l3(
            [
                "board",
                "sync",
                "--provider",
                "plane",
                "--api-base",
                self.mock_base,
                "--repo",
                "acme",
                "--token",
                PLANE_API_KEY,
                "--direction",
                "both",
            ],
            project_dir=proj_dir,
        )
        pl1_data = pl1["data"]
        self.assert_true(
            pl1_data["pulled_count"] == 1 and pl1_data["pushed_count"] >= 1,
            f"Unexpected Plane sync #1 report: {pl1_data}",
        )
        self.assert_true((proj_dir / "board" / "SYNC-PLANE-pl-55.json").is_file(), "SYNC-PLANE-pl-55 missing")

        _, pl2 = self.run_cli_interactive_l3(
            [
                "board",
                "sync",
                "--provider",
                "plane",
                "--api-base",
                self.mock_base,
                "--repo",
                "acme",
                "--token",
                PLANE_API_KEY,
                "--direction",
                "both",
            ],
            project_dir=proj_dir,
        )
        pl2_data = pl2["data"]
        self.assert_true(
            pl2_data["pulled_count"] == 0 and pl2_data["pushed_count"] == 0,
            f"Plane sync #2 not idempotent: {pl2_data}",
        )
        self.pass_check("Plane sync verified X-API-Key, results[] pull, push & second-run idempotency")
        return proj_dir

    # ------------------------------------------------------------------
    # Integration 7: Offline Delivery Bundle, Multi-Stack Plan (R4-01..05, R4-09, R4-12/13),
    #                deploy/init-env.sh & Zero-Server-Connection Verification
    # ------------------------------------------------------------------
    def test_07_offline_delivery_bundle_and_zero_server_connection(self, proj_dir: Path) -> None:
        log("\n[7/8] Offline Delivery Bundle, Multi-Stack Plan (R4-01..05/09/12/13), init-env.sh & Zero-Server-Connection")

        # 1. Verify `wpmmcc-dev release trigger ...` is physically removed (non-zero CLI exit, 0 HTTP requests)
        trig_cmd = [
            str(self.cli_bin),
            "--json",
            "--profile",
            self.profile_name,
            "--project-dir",
            str(proj_dir),
            "release",
            "trigger",
            "--target",
            "1panel",
            "--version",
            "1.0.0",
            "--endpoint",
            f"{self.mock_base}/hooks/1panel",
            "--token",
            ONEPANEL_TOKEN,
        ]
        trig_proc = subprocess.run(
            trig_cmd,
            env=self._clean_env(),
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=30,
        )
        self.assert_true(
            trig_proc.returncode != 0,
            f"Expected `release trigger` to be rejected by CLI, got rc={trig_proc.returncode} stdout={trig_proc.stdout}",
        )
        with self.mock_state.lock:
            self.assert_true(
                len(self.mock_state.deploy_hooks) == 0,
                f"Zero-server-connection violated! Received deploy_hooks={self.mock_state.deploy_hooks}",
            )
        self.pass_check("CLI rejected removed `release trigger` command and sent strictly 0 server HTTP requests")

        # Seed `.env.prod.example` with empty internal secret keys so `deploy/init-env.sh` generation is verified
        env_ex_path = proj_dir / ".env.prod.example"
        existing_ex = env_ex_path.read_text(encoding="utf-8") if env_ex_path.is_file() else ""
        if "DB_PASS=" not in existing_ex:
            env_ex_path.write_text(
                existing_ex
                + ("\n" if existing_ex and not existing_ex.endswith("\n") else "")
                + "APP_PORT=8080\nDB_PASS=\nJWT_SECRET=\nEXTERNAL_API_KEY=\n",
                encoding="utf-8",
            )

        # 2. Run `release prepare --version 1.0.0` + L3 UI Bridge approved `release export --version 1.0.0`
        _, prep = self.run_cli(["release", "prepare", "--version", "1.0.0"], project_dir=proj_dir)
        self.assert_true(prep["data"]["version"] == "1.0.0", f"release prepare failed: {prep}")
        self.assert_true(
            (proj_dir / "releases" / "v1.0.0" / "release-manifest.json").is_file(),
            "release-manifest.json not generated",
        )

        _, exp = self.run_cli_interactive_l3(
            ["release", "export", "--version", "1.0.0"],
            project_dir=proj_dir,
        )
        ed = exp["data"]
        self.assert_true(
            ed.get("exported") is True
            and ed.get("version") == "1.0.0"
            and bool(ed.get("archive_path"))
            and bool(ed.get("sha256"))
            and bool(ed.get("compose_project_name")),
            f"Unexpected release export report: {ed}",
        )

        # 3. Verify collision-free `<slug>-<tail8>-v1.0.0-delivery.tar.gz` archive contents (R4-01/03/05/09, N-07)
        proj_meta = json.loads((proj_dir / "wpmmcc.json").read_text(encoding="utf-8"))
        alnum_pid = re.sub(r"[^a-z0-9]", "", str(proj_meta["project_id"]).lower())
        tail8 = alnum_pid[-8:] if len(alnum_pid) >= 8 else alnum_pid
        deploy_slug = str(ed["compose_project_name"])
        self.assert_true(
            deploy_slug.endswith(f"-{tail8}")
            and len(deploy_slug) <= 64
            and deploy_slug == deploy_slug.lower(),
            f"R4-01/05/09 invalid deploy_slug/compose_project_name: {deploy_slug!r} (expected suffix -{tail8})",
        )

        archive_path = Path(ed["archive_path"])
        self.assert_true(archive_path.is_file(), f"Exported archive missing: {archive_path}")
        expected_archive_name = f"{deploy_slug}-v1.0.0-delivery.tar.gz"
        self.assert_true(
            archive_path.name == expected_archive_name,
            f"Expected collision-free archive name {expected_archive_name}, got {archive_path.name}",
        )
        self.assert_true(
            sha256_hex(archive_path.read_bytes()) == ed["sha256"],
            "Exported archive SHA-256 mismatch",
        )

        extract_dir = self.tmp_root / "offline-delivery-extract"
        if extract_dir.exists():
            shutil.rmtree(extract_dir)
        extract_dir.mkdir(parents=True, exist_ok=True)

        with tarfile.open(archive_path, "r:gz") as tf:
            members_by_name = {m.name.removeprefix("./"): m for m in tf.getmembers()}
            self.assert_true("deploy/init-env.sh" in members_by_name, f"Missing deploy/init-env.sh in {sorted(members_by_name)}")
            self.assert_true(
                (members_by_name["deploy/init-env.sh"].mode & 0o111) != 0,
                f"deploy/init-env.sh is not executable in tar archive: mode={oct(members_by_name['deploy/init-env.sh'].mode)}",
            )
            self.assert_true("DEPLOY.md" in members_by_name, "Missing DEPLOY.md in exported archive")
            self.assert_true(
                "deploy/docker-compose.prod.yml" in members_by_name,
                "Missing deploy/docker-compose.prod.yml in exported archive",
            )
            deploy_md_txt = tf.extractfile(members_by_name["DEPLOY.md"]).read().decode("utf-8")
            for kw in ("1Panel", "宝塔", "Coolify", "Docker Compose", "deploy/init-env.sh"):
                self.assert_true(kw in deploy_md_txt, f"DEPLOY.md missing offline platform instruction `{kw}`")
            compose_txt = tf.extractfile(members_by_name["deploy/docker-compose.prod.yml"]).read().decode("utf-8")
            self.assert_true(
                f"name: {deploy_slug}" in compose_txt,
                f"docker-compose.prod.yml missing collision-free `name: {deploy_slug}`:\n{compose_txt}",
            )
            image_lines = [
                ln.strip().split(":", 1)[1].strip()
                for ln in compose_txt.splitlines()
                if ln.strip().startswith("image:")
            ]
            self.assert_true(len(image_lines) >= 1, f"Expected at least 1 image: tag in compose:\n{compose_txt}")
            for img in image_lines:
                self.assert_true(
                    img == img.lower(),
                    f"R4-03 compose `image:` tag must be strictly lowercase, got {img!r}",
                )
            for m in tf.getmembers():
                if not m.isfile():
                    continue
                rel = m.name.removeprefix("./")
                self.assert_true(".." not in Path(rel).parts, f"Unsafe tar member path: {m.name}")
                out_p = extract_dir / rel
                out_p.parent.mkdir(parents=True, exist_ok=True)
                src_f = tf.extractfile(m)
                assert src_f is not None
                out_p.write_bytes(src_f.read())
                if m.mode & 0o111:
                    out_p.chmod(0o755)
        self.pass_check(
            f"Offline delivery archive `{expected_archive_name}` verified (executable init-env.sh, DEPLOY.md guides, lowercase image tags)"
        )

        # 4. Run `sh deploy/init-env.sh` in isolated extraction dir and verify `.env` (0600) secret generation
        init_proc = subprocess.run(
            ["sh", "deploy/init-env.sh"],
            cwd=extract_dir,
            capture_output=True,
            text=True,
            timeout=20,
        )
        self.assert_true(
            init_proc.returncode == 0,
            f"sh deploy/init-env.sh failed (rc={init_proc.returncode}): stdout={init_proc.stdout} stderr={init_proc.stderr}",
        )
        dot_env = extract_dir / ".env"
        self.assert_true(dot_env.is_file(), "deploy/init-env.sh did not create .env")
        if os.name == "posix":
            env_mode = dot_env.stat().st_mode & 0o777
            self.assert_true(env_mode == 0o600, f"Expected .env mode 0600, got {oct(env_mode)}")
        env_kv: dict[str, str] = {}
        for line in dot_env.read_text(encoding="utf-8").splitlines():
            s = line.strip()
            if not s or s.startswith("#") or "=" not in s:
                continue
            k, v = s.split("=", 1)
            env_kv[k.strip()] = v.strip()
        self.assert_true(
            len(env_kv.get("DB_PASS", "")) >= 16 and len(env_kv.get("JWT_SECRET", "")) >= 16,
            f"deploy/init-env.sh failed to populate DB_PASS / JWT_SECRET: {env_kv}",
        )
        self.assert_true(
            env_kv.get("EXTERNAL_API_KEY", "") == "",
            f"deploy/init-env.sh should leave non-internal EXTERNAL_API_KEY empty: {env_kv}",
        )
        self.pass_check("Offline `sh deploy/init-env.sh` created mode-0600 .env with generated internal secrets")

        # 5. Verify `release history` (deploy.history.list), R4-13 non-SemVer filter & R4-12 corrupt backup recovery
        (proj_dir / "releases" / "vendor-tools").mkdir(parents=True, exist_ok=True)
        _, hist = self.run_cli(["release", "history"], project_dir=proj_dir)
        hd = hist["data"]
        recs = hd.get("history") or []
        self.assert_true(
            any(
                r.get("version") == "1.0.0"
                and r.get("archive_path") == ed["archive_path"]
                and r.get("sha256") == ed["sha256"]
                and r.get("compose_project_name") == deploy_slug
                for r in recs
            ),
            f"Persisted export history record missing or mismatched: {hd}",
        )
        existing_vers = hd.get("existing_versions") or []
        self.assert_true(
            "1.0.0" in existing_vers and all("vendor" not in str(v) for v in existing_vers),
            f"R4-13 `releases/vendor-tools` leaked into existing_versions: {existing_vers}",
        )

        # Corrupt `.wpmmcc-dev/export-history.json` -> next `release history` must back it up with warning (R4-12)
        hist_file = proj_dir / ".wpmmcc-dev" / "export-history.json"
        hist_file.write_text("{corrupt-json-r4-12", encoding="utf-8")
        _, hist_rec = self.run_cli(["release", "history"], project_dir=proj_dir)
        hrd = hist_rec["data"]
        bak_files = list((proj_dir / ".wpmmcc-dev").glob("export-history.corrupt-*.bak"))
        self.assert_true(
            bool(hrd.get("corrupt_backup_warning"))
            and len(bak_files) >= 1
            and any("{corrupt-json-r4-12" in b.read_text(encoding="utf-8") for b in bak_files),
            f"R4-12 corrupt export-history.json was not backed up with warning: report={hrd}, baks={bak_files}",
        )
        with self.mock_state.lock:
            self.assert_true(
                len(self.mock_state.deploy_hooks) == 0,
                f"Unexpected remote server hooks sent during offline delivery flow: {self.mock_state.deploy_hooks}",
            )
        self.pass_check("release history persisted export record, filtered `releases/vendor-tools` (R4-13) & backed up corrupt history (R4-12)")

    # ------------------------------------------------------------------
    # Integration 8: Track-B Ed25519 Signed Registry + Mirror Race + HTTP 206 Resume
    # ------------------------------------------------------------------
    def test_08_signed_registry_mirror_race_and_range_resume(self) -> None:
        log("\n[8/8] Track-B Ed25519 Signed Registry + Mirror Race + HTTP 206 Range Resume")
        priv_pem, pubkey_b64 = generate_ed25519_keypair(self.tmp_root)

        archive_bytes = build_mock_runtime_tar_gz("uv", "0.9.9")
        archive_sha256 = sha256_hex(archive_bytes)
        self.assert_true(len(archive_bytes) > 8192, f"Expected archive > 8KB, got {len(archive_bytes)}")

        uv_platforms = {
            plat: {
                "url": f"{self.mock_base}/mirrors/official/uv-0.9.9.tar.gz",
                "cn_mirror": f"{self.mock_base}/mirrors/cn/uv-0.9.9.tar.gz",
                "archive_format": "tar.gz",
                "sha256": archive_sha256,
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
                            "official": f"{self.mock_base}/mirrors/official/caddy",
                            "cn_mirror": f"{self.mock_base}/mirrors/cn/caddy",
                        }
                    },
                    "package_managers": {
                        "cn": {"NPM_CONFIG_REGISTRY": f"{self.mock_base}/mirrors/cn/npm"},
                        "official": {"NPM_CONFIG_REGISTRY": f"{self.mock_base}/mirrors/official/npm"},
                    },
                },
                "catalog": [
                    {
                        "tool_id": "uv",
                        "display_name": "uv (Ed25519 Mock Mirror)",
                        "version": "0.9.9",
                        "binary_name": "uv",
                        "archive_format": "tar.gz",
                        "install_strategy": "managed_archive",
                        "install_kind": "managed_archive",
                        "official": f"{self.mock_base}/mirrors/official/uv-0.9.9.tar.gz",
                        "cn_mirror": f"{self.mock_base}/mirrors/cn/uv-0.9.9.tar.gz",
                        "platforms": uv_platforms,
                    }
                ],
            },
            separators=(",", ":"),
        )
        # Distinct REG-02 sequences so the later multi-layer refresh is not anti-rollback rejected.
        valid_env = sign_ed25519_registry_envelope(
            priv_pem,
            self.tmp_root,
            "2026.11.29",
            "mirrors.json",
            mirrors_payload,
            sequence=1_700_000_001,
        )
        tampered_env = dict(valid_env)
        tampered_env["payload_json"] = valid_env["payload_json"].replace("0.9.9", "9.9.9")

        with self.mock_state.lock:
            self.mock_state.registry_valid_envelope = valid_env
            self.mock_state.registry_tampered_envelope = tampered_env
            self.mock_state.runtime_archive_bytes = archive_bytes

        profile_data_dir = self.home_dir / f".wpmmcc-dev-{self.profile_name}"
        # REG-01: custom `registry refresh` installs under registry/custom/.
        mirrors_cached = profile_data_dir / "registry" / "custom" / "mirrors.json"

        # Negative: tampered Ed25519 envelope MUST be rejected and NOT written
        _, bad_reg = self.run_cli_interactive_l3(
            [
                "registry",
                "refresh",
                "--url",
                f"{self.mock_base}/registry/mirrors-tampered.json",
                "--pubkey",
                pubkey_b64,
            ],
            expect_ok=False,
        )
        self.assert_true(not mirrors_cached.exists(), "Tampered mirrors.json must NOT be written to cache")
        self.assert_true(
            "Ed25519" in (bad_reg.get("error", {}).get("message", "")),
            f"Expected Ed25519 verification error message: {bad_reg}",
        )
        self.pass_check("Tampered Ed25519 Track-B registry envelope rejected cleanly without writing cache")

        # Positive: valid Ed25519-signed mirrors.json hot-reloaded
        _, ok_reg = self.run_cli_interactive_l3(
            [
                "registry",
                "refresh",
                "--url",
                f"{self.mock_base}/registry/mirrors-valid.json",
                "--pubkey",
                pubkey_b64,
            ]
        )
        reg_data = ok_reg["data"]
        self.assert_true(
            reg_data["verified_ed25519"] is True
            and reg_data["asset_kind"] == "mirrors.json"
            and mirrors_cached.is_file(),
            f"Valid Ed25519 registry refresh failed: {reg_data}",
        )
        self.pass_check("Valid Ed25519 Track-B mirrors.json verified & atomically installed")

        # Mirror race against mock HTTP mirrors
        _, race = self.run_cli(["mirror-test", "--preset", "auto"])
        race_data = race["data"]
        self.assert_true(
            bool(race_data.get("winner_url", "").startswith(self.mock_base))
            and len(race_data.get("tested", [])) == 4
            and all(item["ok"] for item in race_data["tested"]),
            f"Unexpected mirror-test result: {race_data}",
        )
        with self.mock_state.lock:
            self.assert_true(
                len(self.mock_state.mirror_heads) >= 4,
                f"Expected >=4 HEAD probes on mock mirror, got {self.mock_state.mirror_heads}",
            )
        self.pass_check(f"wpmmcc-dev mirror-test raced 4 mock mirrors (winner={race_data['winner_url']})")

        # Seed partial `.part` file for HTTP 206 Partial Content resume
        part_path = (
            profile_data_dir / "runtimes" / "uv" / "0.9.9" / "uv-0.9.9.download.part"
        )
        part_path.parent.mkdir(parents=True, exist_ok=True)
        partial_len = 4096
        part_path.write_bytes(archive_bytes[:partial_len])

        # Negative SHA256 mismatch check -> fails & deletes `.part`
        self.run_cli_interactive_l3(
            [
                "runtime",
                "install",
                "--tool",
                "uv",
                "--preset",
                "china_mainland",
                "--sha256",
                "0" * 64,
            ],
            expect_ok=False,
        )
        self.assert_true(not part_path.exists(), "Corrupted .part must be deleted on SHA256 mismatch")

        # Re-seed partial `.part` and perform verified HTTP 206 resumable install
        part_path.write_bytes(archive_bytes[:partial_len])
        _, inst = self.run_cli_interactive_l3(
            [
                "runtime",
                "install",
                "--tool",
                "uv",
                "--preset",
                "china_mainland",
                "--sha256",
                archive_sha256,
            ]
        )
        inst_data = inst["data"]
        self.assert_true(
            inst_data["tool_id"] == "uv"
            and inst_data["version"] == "0.9.9"
            and inst_data["sha256"] == archive_sha256,
            f"Unexpected runtime install report: {inst_data}",
        )
        with self.mock_state.lock:
            range_hdrs = list(self.mock_state.runtime_range_headers)
            partial_count = self.mock_state.runtime_206_count
        self.assert_true(
            f"bytes={partial_len}-" in range_hdrs and partial_count >= 1,
            f"Expected Range: bytes={partial_len}- and HTTP 206 response, got hdrs={range_hdrs} count={partial_count}",
        )

        installed_bin = Path(inst_data["installed_path"])
        self.assert_true(installed_bin.is_file(), f"Installed binary missing: {installed_bin}")
        exec_res = subprocess.run([str(installed_bin)], capture_output=True, text=True, check=True)
        self.assert_true(
            exec_res.stdout.strip() == "mock-uv-0.9.9",
            f"Unexpected runtime binary stdout: {exec_res.stdout!r}",
        )
        self.pass_check(
            f"runtime install resumed via Range: bytes={partial_len}- (HTTP 206), verified SHA256 & executed mock-uv-0.9.9"
        )

        # Multi-layer mirror-test across binaries, containers (HTTP 401 /v2/), package_managers & models
        multi_mirrors_payload = json.dumps(
            {
                "schema_version": "1.1",
                "layers": {
                    "binaries": {
                        "caddy": {
                            "official": f"{self.mock_base}/mirrors/official/caddy.tar.gz",
                            "cn_mirror": f"{self.mock_base}/mirrors/cn/caddy.tar.gz",
                        }
                    },
                    "containers": {
                        "registries_cn": [f"{self.mock_base}/mirrors/cn/registry"],
                        "registries_official": [],
                        "prefix_mirrors_cn": {
                            "ghcr.io": f"{self.mock_base}/mirrors/cn/ghcr",
                        },
                    },
                    "package_managers": {
                        "cn": {
                            "NPM_CONFIG_REGISTRY": f"{self.mock_base}/mirrors/cn/npm",
                            "PIP_INDEX_URL": f"{self.mock_base}/mirrors/cn/pypi",
                            "GOPROXY": f"{self.mock_base}/mirrors/cn/goproxy,direct",
                            "CARGO_REGISTRIES_CRATES_IO_INDEX": f"sparse+{self.mock_base}/mirrors/cn/cargo",
                        }
                    },
                    "models": {
                        "cn": {
                            "HF_ENDPOINT": f"{self.mock_base}/mirrors/cn/hf",
                            "MODELSCOPE_MIRROR": f"{self.mock_base}/mirrors/cn/ms",
                        }
                    },
                },
                "catalog": [],
            },
            separators=(",", ":"),
        )
        multi_env = sign_ed25519_registry_envelope(
            priv_pem,
            self.tmp_root,
            "2026.12.06",
            "mirrors.json",
            multi_mirrors_payload,
            sequence=1_700_000_002,
        )
        with self.mock_state.lock:
            self.mock_state.registry_valid_envelope = multi_env
            self.mock_state.mirror_heads.clear()

        _, multi_reg = self.run_cli_interactive_l3(
            [
                "registry",
                "refresh",
                "--url",
                f"{self.mock_base}/registry/mirrors-valid.json",
                "--pubkey",
                pubkey_b64,
            ]
        )
        self.assert_true(
            multi_reg["data"]["verified_ed25519"] is True,
            f"Multi-layer mirrors.json Ed25519 refresh failed: {multi_reg}",
        )
        _, multi_race = self.run_cli(["mirror-test", "--preset", "china_mainland"])
        multi_data = multi_race["data"]
        layer_summary = multi_data.get("layer_summary", {})
        container_probes = [p for p in multi_data.get("tested", []) if p.get("layer") == "containers"]
        with self.mock_state.lock:
            multi_heads = list(self.mock_state.mirror_heads)
        self.assert_true(
            layer_summary.get("binaries") is True
            and layer_summary.get("containers") is True
            and layer_summary.get("package_managers") is True
            and layer_summary.get("models") is True
            and len(container_probes) >= 2
            and all(p.get("ok") is True and "/v2/" in p.get("url", "") for p in container_probes)
            and any(h.endswith("/v2/") for h in multi_heads),
            f"Unexpected multi-layer mirror-test result: data={multi_data} heads={multi_heads}",
        )
        self.pass_check(
            "wpmmcc-dev mirror-test --preset china_mainland verified all 4 layers (including /v2/ HTTP 401)"
        )

        # Mirror preset persistence + Official Track-B bundle sync & HTTP 304 ETag caching against wpmmcc-cloud-api
        _, preset_cn = self.run_cli(["mirror-preset", "set", "--preset", "china_mainland"])
        self.assert_true(
            preset_cn["data"]["preset"] == "china_mainland"
            and preset_cn["data"]["effective_china_mainland"] is True,
            f"Unexpected mirror-preset set result: {preset_cn}",
        )
        _, preset_get = self.run_cli(["mirror-preset", "get"])
        self.assert_true(
            preset_get["data"]["preset"] == "china_mainland",
            f"Unexpected mirror-preset get result: {preset_get}",
        )
        _, preset_auto = self.run_cli(["mirror-preset", "set", "--preset", "auto"])
        self.assert_true(
            preset_auto["data"]["preset"] == "auto",
            f"Failed resetting mirror-preset back to auto: {preset_auto}",
        )

        _, sync_first = self.run_cli(["registry", "sync", "--api-url", self.cloud_url, "--force"])
        sync_data = sync_first["data"]
        updated_kinds = {item["asset_kind"] for item in sync_data.get("updated_assets", [])}
        self.assert_true(
            sync_data["verified_ed25519"] is True
            and sync_data["not_modified"] is False
            and updated_kinds >= {"mirrors.json", "capability-catalog.json", "agent-adapters.json"},
            f"Unexpected Track-B official sync result: {sync_first}",
        )
        _, sync_cached = self.run_cli(["registry", "sync", "--api-url", self.cloud_url])
        self.assert_true(
            sync_cached["data"]["not_modified"] is True and sync_cached["data"]["verified_ed25519"] is True,
            f"Expected HTTP 304 Not Modified on second Track-B sync: {sync_cached}",
        )
        self.pass_check(
            "Verified mirror-preset persistence and official Track-B bundle sync + HTTP 304 ETag caching against Cloud API"
        )

    def cleanup(self) -> None:
        for attr in ("ui_bridge_proc", "cloud_proc"):
            proc = getattr(self, attr, None)
            if proc is not None:
                try:
                    proc.terminate()
                    proc.wait(timeout=5)
                except Exception:
                    try:
                        proc.kill()
                        proc.wait(timeout=3)
                    except Exception:
                        pass
                setattr(self, attr, None)

        if self.mock_server is not None:
            try:
                self.mock_server.shutdown()
                self.mock_server.server_close()
            except Exception:
                pass
            self.mock_server = None

        stop_fixture_owners(self.home_dir)
        if not self.keep_temp and self.tmp_root.exists():
            shutil.rmtree(self.tmp_root)


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Run full 8-provider external API protocol mock E2E verification for wpmmcc-dev."
    )
    parser.add_argument(
        "--target-dir",
        type=Path,
        default=ROOT / "target" / "debug",
        help="Directory containing compiled wpmmcc-cloud-api and wpmmcc-dev binaries (default: target/debug)",
    )
    parser.add_argument(
        "--keep-temp",
        action="store_true",
        help="Preserve temporary directories for inspection after completion.",
    )
    parser.add_argument(
        "--verbose",
        action="store_true",
        help="Log every HTTP request handled by the mock external providers server.",
    )
    args = parser.parse_args()

    harness = ExternalMockE2EHarness(
        target_dir=args.target_dir.resolve(),
        keep_temp=args.keep_temp,
        verbose=args.verbose,
    )
    try:
        harness.start_services()
        harness.run_all()
        log(
            f"\nALL 8 EXTERNAL API INTEGRATIONS PASSED ({harness.checks_passed} strict assertions verified)!"
        )
        return 0
    except Exception as exc:
        log(f"\n[FAIL] External API mock E2E failed: {exc}")
        if harness.cloud_proc is not None and harness.cloud_proc.poll() is None:
            harness.cloud_proc.terminate()
        if harness.cloud_proc is not None:
            try:
                out, err = harness.cloud_proc.communicate(timeout=3)
                if err:
                    log(f"--- wpmmcc-cloud-api stderr ---\n{err.decode(errors='replace')[-2000:]}")
            except Exception:
                pass
        return 1
    finally:
        harness.cleanup()


if __name__ == "__main__":
    sys.exit(main())
