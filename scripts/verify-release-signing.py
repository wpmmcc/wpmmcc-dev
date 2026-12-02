#!/usr/bin/env python3
"""Cross-platform pure-Python stdlib Minisign / Tauri v2 release signing verifier.

Zero third-party pip dependencies: uses only Python 3.12+ standard library
(`hashlib.sha512`, `hashlib.scrypt`, `hashlib.blake2b`) and pure-Python
RFC 8032 Ed25519 signing and verification.

Capabilities:
  - Parses Tauri v2 / Minisign public keys (`TAURI_UPDATER_PUBKEY`) and private
    keys (`TAURI_SIGNING_PRIVATE_KEY` + optional `TAURI_SIGNING_PRIVATE_KEY_PASSWORD`),
    supporting outer-base64, raw two-line Minisign text, and file path inputs.
  - Supports both password-encrypted (`kdf_alg = b"Sc"`, libsodium scrypt +
    BLAKE2b-256 checksum) and unencrypted (`kdf_alg = b"\\x00\\x00"`, 158-byte and
    110-byte) Minisign secret key boxes.
  - Rejects empty, malformed, dummy sequential, uniform/weak, or small-order keys.
  - Signs an ephemeral non-sensitive payload with the private key (both raw Ed25519
    and Minisign BLAKE2b-512 prehashed + trusted-comment global signature) and
    verifies the Ed25519 signatures + Minisign 8-byte `key_id` against the
    independently parsed `TAURI_UPDATER_PUBKEY` (rejecting mismatched valid keypairs).

Usage:
  python scripts/verify-release-signing.py --self-test
  python scripts/verify-release-signing.py --enforce-env
  python scripts/verify-release-signing.py --enforce-env \\
      --write-updater-config apps/desktop/src-tauri/tauri.updater.release.json
  python scripts/verify-release-signing.py --verify-pubkey
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import hmac
import json
import os
import pathlib
import struct
import subprocess
import sys
import tempfile
from dataclasses import dataclass
from typing import Any

sys.dont_write_bytecode = True

DUMMY_SEQUENTIAL_UPDATER_PUBKEY = (
    "dW50cnVzdGVkIGNvbW1lbnQ6IHdwbW1jYy1kZXYgdXBkYXRlciBwdWJsaWMga2V5"
    "ClJXUUFBUUlEQkFVR0J3QUJBZ01FQlFZSENBa0tDd3dORGc4UUVSSVRGQlVXRnhnWkdoc2NIUjRm"
)

# ---------------------------------------------------------------------------
# Pure-Python RFC 8032 Ed25519 (extended twisted Edwards coordinates)
# ---------------------------------------------------------------------------

_P = (1 << 255) - 19
_L = (1 << 252) + 27742317777372353535851937790883648493
_D = (-121665 * pow(121666, _P - 2, _P)) % _P
_I = pow(2, (_P - 1) // 4, _P)

Point = tuple[int, int, int, int]  # (X, Y, Z, T)
_IDENTITY: Point = (0, 1, 1, 0)


def _recover_x(y: int, sign: int) -> int:
    if y >= _P:
        raise ValueError("Ed25519 y coordinate >= p (non-canonical)")
    x2 = ((y * y - 1) * pow((_D * y * y + 1) % _P, _P - 2, _P)) % _P
    if x2 == 0:
        if sign:
            raise ValueError("Ed25519 invalid sign bit for x = 0")
        return 0
    x = pow(x2, (_P + 3) // 8, _P)
    if (x * x - x2) % _P != 0:
        x = (x * _I) % _P
    if (x * x - x2) % _P != 0:
        raise ValueError("Ed25519 point does not lie on curve")
    if (x & 1) != sign:
        x = _P - x
    return x


def _point_add(p1: Point, p2: Point) -> Point:
    x1, y1, z1, t1 = p1
    x2, y2, z2, t2 = p2
    a = ((y1 - x1) * (y2 - x2)) % _P
    b = ((y1 + x1) * (y2 + x2)) % _P
    c = (t1 * 2 * _D * t2) % _P
    d = (z1 * 2 * z2) % _P
    e = (b - a) % _P
    f = (d - c) % _P
    g = (d + c) % _P
    h = (b + a) % _P
    return ((e * f) % _P, (g * h) % _P, (f * g) % _P, (e * h) % _P)


def _scalar_mul(scalar: int, pt: Point) -> Point:
    acc = _IDENTITY
    addend = pt
    k = scalar
    while k > 0:
        if k & 1:
            acc = _point_add(acc, addend)
        addend = _point_add(addend, addend)
        k >>= 1
    return acc


def _point_equal(p1: Point, p2: Point) -> bool:
    if (p1[0] * p2[2] - p2[0] * p1[2]) % _P != 0:
        return False
    if (p1[1] * p2[2] - p2[1] * p1[2]) % _P != 0:
        return False
    return True


def _encode_point(pt: Point) -> bytes:
    x, y, z, _ = pt
    zi = pow(z, _P - 2, _P)
    xn = (x * zi) % _P
    yn = (y * zi) % _P
    encoded = yn | ((xn & 1) << 255)
    return encoded.to_bytes(32, "little")


def _decode_point(raw: bytes) -> Point:
    if len(raw) != 32:
        raise ValueError(f"Ed25519 point must be 32 bytes, got {len(raw)}")
    val = int.from_bytes(raw, "little")
    sign = val >> 255
    y = val & ((1 << 255) - 1)
    x = _recover_x(y, sign)
    return (x, y, 1, (x * y) % _P)


_BY = (4 * pow(5, _P - 2, _P)) % _P
_BX = _recover_x(_BY, 0)
_BASE_POINT: Point = (_BX, _BY, 1, (_BX * _BY) % _P)


def ed25519_public_key_from_seed(seed: bytes) -> bytes:
    if len(seed) != 32:
        raise ValueError(f"Ed25519 seed must be 32 bytes, got {len(seed)}")
    h = hashlib.sha512(seed).digest()
    a_buf = bytearray(h[:32])
    a_buf[0] &= 248
    a_buf[31] &= 127
    a_buf[31] |= 64
    a = int.from_bytes(a_buf, "little")
    return _encode_point(_scalar_mul(a, _BASE_POINT))


def ed25519_sign(seed: bytes, message: bytes) -> tuple[bytes, bytes]:
    if len(seed) != 32:
        raise ValueError(f"Ed25519 seed must be 32 bytes, got {len(seed)}")
    h = hashlib.sha512(seed).digest()
    a_buf = bytearray(h[:32])
    a_buf[0] &= 248
    a_buf[31] &= 127
    a_buf[31] |= 64
    a = int.from_bytes(a_buf, "little")
    prefix = h[32:64]
    pk = _encode_point(_scalar_mul(a, _BASE_POINT))
    r = int.from_bytes(hashlib.sha512(prefix + message).digest(), "little") % _L
    r_enc = _encode_point(_scalar_mul(r, _BASE_POINT))
    k = int.from_bytes(hashlib.sha512(r_enc + pk + message).digest(), "little") % _L
    s = (r + k * a) % _L
    return r_enc + s.to_bytes(32, "little"), pk


def ed25519_verify(public_key: bytes, message: bytes, signature: bytes) -> bool:
    if len(public_key) != 32 or len(signature) != 64:
        return False
    try:
        a_pt = _decode_point(public_key)
        r_pt = _decode_point(signature[:32])
    except ValueError:
        return False
    if _point_equal(_scalar_mul(8, a_pt), _IDENTITY):
        return False
    s = int.from_bytes(signature[32:64], "little")
    if s >= _L:
        return False
    k = int.from_bytes(hashlib.sha512(signature[:32] + public_key + message).digest(), "little") % _L
    lhs = _scalar_mul(s, _BASE_POINT)
    rhs = _point_add(r_pt, _scalar_mul(k, a_pt))
    return _point_equal(lhs, rhs)


# ---------------------------------------------------------------------------
# Minisign / Tauri key parsing, KDF, and generation helpers
# ---------------------------------------------------------------------------

class SigningKeyError(ValueError):
    """Raised when Minisign/Tauri signing key validation or pairing fails."""


@dataclass(frozen=True)
class MinisignPublicKey:
    sig_alg: bytes
    key_id: bytes
    public_key: bytes
    canonical_b64: str


@dataclass(frozen=True)
class MinisignSecretKey:
    sig_alg: bytes
    kdf_alg: bytes
    key_id: bytes
    seed: bytes
    public_key: bytes


def _pick_scrypt_params(opslimit: int, memlimit: int) -> tuple[int, int, int]:
    """Translate libsodium scrypt (opslimit, memlimit) into (N, r, p)."""
    if opslimit <= 0 or memlimit < 1024:
        raise SigningKeyError(f"Invalid Minisign scrypt parameters: opslimit={opslimit}, memlimit={memlimit}")
    # Guard against corrupted headers asking for > 2 GiB RAM
    if memlimit > 2 * 1024 * 1024 * 1024:
        raise SigningKeyError(f"Minisign scrypt memlimit exceeds 2 GiB safety cap: {memlimit}")
    r = 8
    ops = max(opslimit, 32768)
    if ops < memlimit // 32:
        p = 1
        max_n = ops // (r * 4)
        n_log2 = 1
        while n_log2 < 63:
            if (1 << n_log2) > max_n // 2:
                break
            n_log2 += 1
    else:
        max_n = memlimit // (r * 128)
        n_log2 = 1
        while n_log2 < 63:
            if (1 << n_log2) > max_n // 2:
                break
            n_log2 += 1
        maxrp = (ops // 4) // (1 << n_log2)
        if maxrp > 0x3FFFFFFF:
            maxrp = 0x3FFFFFFF
        p = max(1, maxrp // r)
    n = 1 << n_log2
    if n <= 1:
        raise SigningKeyError(f"Derived invalid scrypt N={n} from opslimit={opslimit}, memlimit={memlimit}")
    return n, r, p


def _unwrap_minisign_text(raw: str, *, allow_file_path: bool, label: str) -> tuple[str, str]:
    """Accept raw two-line Minisign text, outer-base64 text, or optional file path."""
    trimmed = raw.strip()
    if not trimmed:
        raise SigningKeyError(f"{label} is empty (fail-closed)")

    text = trimmed
    if allow_file_path and "\n" not in trimmed and "\r" not in trimmed and len(trimmed) < 1024:
        try:
            cand = pathlib.Path(trimmed)
            if cand.is_file():
                text = cand.read_text(encoding="utf-8").strip()
        except OSError:
            pass

    if not text.startswith("untrusted comment:"):
        try:
            decoded = base64.b64decode(text, validate=True).decode("utf-8")
        except Exception as exc:
            raise SigningKeyError(f"{label} is neither Minisign text nor valid outer Base64: {exc}") from exc
        text = decoded.strip()

    lines = [ln.strip() for ln in text.splitlines() if ln.strip()]
    if len(lines) < 2 or not lines[0].startswith("untrusted comment:"):
        raise SigningKeyError(f"{label} missing Minisign 'untrusted comment:' header or payload line")
    return lines[0], lines[1]


def _validate_non_weak_key_material(
    key_id: bytes, public_key: bytes, *, seed: bytes | None = None, label: str = "key"
) -> None:
    if len(key_id) != 8 or len(public_key) != 32:
        raise SigningKeyError(f"{label} has unexpected byte length")
    if key_id == bytes(range(8)) or key_id == b"\x00" * 8 or len(set(key_id)) <= 1:
        raise SigningKeyError(f"Dummy/sequential/uniform Minisign key_id rejected ({label})")
    if public_key == bytes(range(32)) or len(set(public_key)) <= 1:
        raise SigningKeyError(f"Dummy/sequential/uniform Ed25519 public key rejected ({label})")
    if seed is not None:
        if len(seed) != 32:
            raise SigningKeyError(f"{label} seed must be 32 bytes")
        if seed == bytes(range(32)) or len(set(seed)) <= 1:
            raise SigningKeyError(f"Dummy/sequential/uniform Ed25519 private seed rejected ({label})")
    try:
        pt = _decode_point(public_key)
    except ValueError as exc:
        raise SigningKeyError(f"Invalid Ed25519 curve point in {label}: {exc}") from exc
    if _point_equal(_scalar_mul(8, pt), _IDENTITY):
        raise SigningKeyError(f"Weak small-order Ed25519 public key rejected ({label})")


def parse_minisign_pubkey(pubkey_str: str) -> MinisignPublicKey:
    trimmed = pubkey_str.strip()
    if not trimmed:
        raise SigningKeyError("TAURI_UPDATER_PUBKEY is empty (fail-closed)")
    if trimmed == DUMMY_SEQUENTIAL_UPDATER_PUBKEY:
        raise SigningKeyError("Forbidden dummy sequential test TAURI_UPDATER_PUBKEY rejected")

    comment, b64_line = _unwrap_minisign_text(trimmed, allow_file_path=False, label="TAURI_UPDATER_PUBKEY")
    try:
        raw_key = base64.b64decode(b64_line, validate=True)
    except Exception as exc:
        raise SigningKeyError(f"Invalid inner Base64 in TAURI_UPDATER_PUBKEY: {exc}") from exc

    if len(raw_key) != 42 or raw_key[:2] not in (b"Ed", b"ED"):
        raise SigningKeyError(
            f"Invalid 42-byte Minisign Ed25519 public key payload (len={len(raw_key)}, alg={raw_key[:2]!r})"
        )

    sig_alg = raw_key[:2]
    key_id = raw_key[2:10]
    public_key = raw_key[10:42]
    _validate_non_weak_key_material(key_id, public_key, label="TAURI_UPDATER_PUBKEY")

    # Canonical outer-base64 representation expected by Tauri v2 updater plugin
    canonical_inner = f"{comment}\n{base64.b64encode(raw_key).decode('ascii')}\n"
    canonical_b64 = base64.b64encode(canonical_inner.encode("utf-8")).decode("ascii")
    return MinisignPublicKey(
        sig_alg=sig_alg,
        key_id=key_id,
        public_key=public_key,
        canonical_b64=canonical_b64,
    )


def parse_minisign_seckey(seckey_str: str, password: str = "") -> MinisignSecretKey:
    _, b64_line = _unwrap_minisign_text(seckey_str, allow_file_path=True, label="TAURI_SIGNING_PRIVATE_KEY")
    try:
        raw = base64.b64decode(b64_line, validate=True)
    except Exception as exc:
        raise SigningKeyError(f"Invalid inner Base64 in TAURI_SIGNING_PRIVATE_KEY: {exc}") from exc

    if len(raw) < 6:
        raise SigningKeyError(f"Truncated Minisign secret key payload (len={len(raw)})")

    sig_alg = raw[0:2]
    kdf_alg = raw[2:4]
    cksum_alg = raw[4:6]

    if sig_alg not in (b"Ed", b"ED"):
        raise SigningKeyError(f"Unsupported Minisign signature algorithm: {sig_alg!r}")
    if cksum_alg != b"B2":
        raise SigningKeyError(f"Unsupported Minisign checksum algorithm: {cksum_alg!r}")

    if kdf_alg == b"Sc":
        if len(raw) != 158:
            raise SigningKeyError(f"Encrypted Minisign secret key must be 158 bytes, got {len(raw)}")
        salt = raw[6:38]
        opslimit, memlimit = struct.unpack("<QQ", raw[38:54])
        enc_keynum_sk = raw[54:158]
        n, r, p = _pick_scrypt_params(opslimit, memlimit)
        maxmem = max(64 * 1024 * 1024, memlimit * 2, 128 * n * r * 2 + 1024 * 1024)
        keystream = hashlib.scrypt(
            password.encode("utf-8"),
            salt=salt,
            n=n,
            r=r,
            p=p,
            maxmem=maxmem,
            dklen=104,
        )
        keynum_sk = bytes(a ^ b for a, b in zip(enc_keynum_sk, keystream))
    elif kdf_alg == b"\x00\x00":
        if len(raw) == 158:
            keynum_sk = raw[54:158]
        elif len(raw) == 110:
            keynum_sk = raw[6:110]
        else:
            raise SigningKeyError(
                f"Unencrypted Minisign secret key must be 158 or 110 bytes, got {len(raw)}"
            )
    else:
        raise SigningKeyError(f"Unsupported Minisign KDF algorithm: {kdf_alg!r}")

    key_id = keynum_sk[0:8]
    seed = keynum_sk[8:40]
    embedded_pk = keynum_sk[40:72]
    stored_cksum = keynum_sk[72:104]

    expected_cksum = hashlib.blake2b(
        sig_alg + key_id + seed + embedded_pk,
        digest_size=32,
    ).digest()
    if not hmac.compare_digest(stored_cksum, expected_cksum):
        raise SigningKeyError(
            "Minisign secret key BLAKE2b checksum mismatch "
            "(wrong TAURI_SIGNING_PRIVATE_KEY_PASSWORD or corrupted private key)"
        )

    _validate_non_weak_key_material(key_id, embedded_pk, seed=seed, label="TAURI_SIGNING_PRIVATE_KEY")

    derived_pk = ed25519_public_key_from_seed(seed)
    if not hmac.compare_digest(derived_pk, embedded_pk):
        raise SigningKeyError(
            "Minisign secret key internal inconsistency: Ed25519 seed does not derive embedded public key"
        )

    return MinisignSecretKey(
        sig_alg=sig_alg,
        kdf_alg=kdf_alg,
        key_id=key_id,
        seed=seed,
        public_key=derived_pk,
    )


def verify_keypair_pairing(
    seckey_str: str,
    pubkey_str: str,
    password: str = "",
) -> dict[str, Any]:
    """Parse private & public keys, sign an ephemeral payload, and verify Ed25519 + key_id."""
    pub = parse_minisign_pubkey(pubkey_str)
    sec = parse_minisign_seckey(seckey_str, password=password)

    if not hmac.compare_digest(sec.key_id, pub.key_id):
        raise SigningKeyError(
            f"Minisign key_id mismatch between private key ({sec.key_id.hex()}) "
            f"and TAURI_UPDATER_PUBKEY ({pub.key_id.hex()})"
        )

    if not hmac.compare_digest(sec.public_key, pub.public_key):
        raise SigningKeyError(
            "Ed25519 public key mismatch: TAURI_SIGNING_PRIVATE_KEY does NOT pair with TAURI_UPDATER_PUBKEY"
        )

    # Ephemeral non-sensitive payload signed with the private key and verified strictly against pub.public_key
    nonce = os.urandom(32)
    payload = b"wpmmcc-release-signing-ephemeral-probe:" + nonce

    # 1. Legacy/direct Ed25519 signature (`Ed`)
    sig_legacy, _ = ed25519_sign(sec.seed, payload)
    if not ed25519_verify(pub.public_key, payload, sig_legacy):
        raise SigningKeyError("Direct Ed25519 signature verification failed against TAURI_UPDATER_PUBKEY")

    # 2. Prehashed Minisign `ED` signature (BLAKE2b-512) + global trusted-comment signature
    prehash = hashlib.blake2b(payload, digest_size=64).digest()
    sig_prehashed, _ = ed25519_sign(sec.seed, prehash)
    if not ed25519_verify(pub.public_key, prehash, sig_prehashed):
        raise SigningKeyError("Minisign BLAKE2b-512 prehashed Ed25519 verification failed")

    trusted_comment = f"timestamp:0\tfile:ephemeral-probe.bin\tkey_id:{pub.key_id.hex()}".encode("utf-8")
    sig_global, _ = ed25519_sign(sec.seed, sig_prehashed + trusted_comment)
    if not ed25519_verify(pub.public_key, sig_prehashed + trusted_comment, sig_global):
        raise SigningKeyError("Minisign trusted-comment global signature verification failed")

    # 3. Negative sanity check: tampered payload MUST NOT verify
    tampered = bytearray(payload)
    tampered[-1] ^= 0x01
    if ed25519_verify(pub.public_key, bytes(tampered), sig_legacy):
        raise SigningKeyError("Internal verifier error: tampered payload verified unexpectedly")

    return {
        "ok": True,
        "key_id_hex": pub.key_id.hex(),
        "kdf_encrypted": sec.kdf_alg == b"Sc",
        "pubkey_canonical_b64": pub.canonical_b64,
        "checks": [
            "pubkey_format_and_non_dummy",
            "seckey_decrypt_and_blake2b_checksum",
            "minisign_key_id_match",
            "ed25519_legacy_sign_verify",
            "minisign_blake2b512_prehashed_sign_verify",
            "minisign_global_trusted_comment_sign_verify",
            "tampered_payload_rejected",
        ],
    }


def _generate_ephemeral_minisign_pair(
    *,
    password: str | None = None,
    compact_unencrypted: bool = False,
    scrypt_opslimit: int = 32768,
    scrypt_memlimit: int = 1024 * 1024,
    outer_base64: bool = True,
) -> tuple[str, str, bytes]:
    """Generate a fresh ephemeral Minisign (secret_key, public_key, key_id) for --self-test."""
    while True:
        seed = os.urandom(32)
        key_id = os.urandom(8)
        if len(set(seed)) > 1 and len(set(key_id)) > 1 and key_id != bytes(range(8)):
            break
    pk = ed25519_public_key_from_seed(seed)
    sig_alg = b"Ed"
    cksum_alg = b"B2"
    cksum = hashlib.blake2b(sig_alg + key_id + seed + pk, digest_size=32).digest()
    keynum_sk = key_id + seed + pk + cksum

    if password is not None:
        kdf_alg = b"Sc"
        salt = os.urandom(32)
        n, r, p = _pick_scrypt_params(scrypt_opslimit, scrypt_memlimit)
        maxmem = max(64 * 1024 * 1024, scrypt_memlimit * 2, 128 * n * r * 2 + 1024 * 1024)
        stream = hashlib.scrypt(
            password.encode("utf-8"),
            salt=salt,
            n=n,
            r=r,
            p=p,
            maxmem=maxmem,
            dklen=104,
        )
        enc_box = bytes(a ^ b for a, b in zip(keynum_sk, stream))
        sk_raw = sig_alg + kdf_alg + cksum_alg + salt + struct.pack("<QQ", scrypt_opslimit, scrypt_memlimit) + enc_box
        sk_comment = "untrusted comment: rsign encrypted secret key"
    else:
        kdf_alg = b"\x00\x00"
        if compact_unencrypted:
            sk_raw = sig_alg + kdf_alg + cksum_alg + keynum_sk
        else:
            sk_raw = sig_alg + kdf_alg + cksum_alg + (b"\x00" * 48) + keynum_sk
        sk_comment = "untrusted comment: minisign unencrypted secret key"

    pk_raw = sig_alg + key_id + pk
    sk_text = f"{sk_comment}\n{base64.b64encode(sk_raw).decode('ascii')}\n"
    pk_text = (
        f"untrusted comment: minisign public key: {key_id.hex().upper()}\n"
        f"{base64.b64encode(pk_raw).decode('ascii')}\n"
    )
    if outer_base64:
        sk_out = base64.b64encode(sk_text.encode("utf-8")).decode("ascii")
        pk_out = base64.b64encode(pk_text.encode("utf-8")).decode("ascii")
    else:
        sk_out = sk_text
        pk_out = pk_text
    return sk_out, pk_out, key_id


def _run_rfc8032_test_vectors() -> None:
    """Verify pure-Python Ed25519 against RFC 8032 §7.1 official test vectors 1 & 2."""
    # RFC 8032 §7.1 TEST 1 (empty message)
    sk1 = bytes.fromhex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
    pk1_exp = bytes.fromhex("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")
    sig1_exp = bytes.fromhex(
        "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155"
        "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"
    )
    sig1, pk1 = ed25519_sign(sk1, b"")
    assert pk1 == pk1_exp, "RFC 8032 TV1 public key mismatch"
    assert sig1 == sig1_exp, "RFC 8032 TV1 signature mismatch"
    assert ed25519_verify(pk1_exp, b"", sig1_exp), "RFC 8032 TV1 verify failed"
    assert not ed25519_verify(pk1_exp, b"\x00", sig1_exp), "RFC 8032 TV1 negative verify failed"

    # RFC 8032 §7.1 TEST 2 (1-byte message 0x72)
    sk2 = bytes.fromhex("4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb")
    pk2_exp = bytes.fromhex("3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c")
    sig2_exp = bytes.fromhex(
        "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da"
        "085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00"
    )
    sig2, pk2 = ed25519_sign(sk2, b"\x72")
    assert pk2 == pk2_exp, "RFC 8032 TV2 public key mismatch"
    assert sig2 == sig2_exp, "RFC 8032 TV2 signature mismatch"
    assert ed25519_verify(pk2_exp, b"\x72", sig2_exp), "RFC 8032 TV2 verify failed"


def _invoke_self_enforce(env_overrides: dict[str, str], extra_args: list[str] | None = None) -> subprocess.CompletedProcess[str]:
    env = os.environ.copy()
    for k in (
        "TAURI_SIGNING_PRIVATE_KEY",
        "TAURI_SIGNING_PRIVATE_KEY_PASSWORD",
        "TAURI_UPDATER_PUBKEY",
        "WPMMCC_RELEASE_PUBKEY",
    ):
        env.pop(k, None)
    env.update(env_overrides)
    cmd = [sys.executable, str(pathlib.Path(__file__).resolve()), "--enforce-env"]
    if extra_args:
        cmd.extend(extra_args)
    return subprocess.run(cmd, env=env, capture_output=True, text=True, timeout=30)


def run_self_test() -> dict[str, Any]:
    results: list[dict[str, Any]] = []

    def _record(name: str, detail: str) -> None:
        results.append({"name": name, "passed": True, "detail": detail})

    # 1. RFC 8032 test vectors
    _run_rfc8032_test_vectors()
    _record("rfc8032_ed25519_vectors", "RFC 8032 §7.1 TV1 & TV2 sign/verify matched bit-for-bit")

    # 2. Valid unencrypted pair (158-byte & 110-byte + Tauri empty-password scrypt)
    sk_u158, pk_u158, _ = _generate_ephemeral_minisign_pair(password=None, compact_unencrypted=False)
    p_u158 = _invoke_self_enforce({"TAURI_SIGNING_PRIVATE_KEY": sk_u158, "TAURI_UPDATER_PUBKEY": pk_u158})
    if p_u158.returncode != 0:
        raise AssertionError(f"Valid unencrypted (158B) pair failed: {p_u158.stderr}\n{p_u158.stdout}")
    _record("valid_unencrypted_158b_pair", "exit=0")

    sk_u110, pk_u110, _ = _generate_ephemeral_minisign_pair(
        password=None, compact_unencrypted=True, outer_base64=False
    )
    res_u110 = verify_keypair_pairing(sk_u110, pk_u110)
    assert res_u110["ok"] is True
    _record("valid_unencrypted_110b_raw_pair", f"key_id={res_u110['key_id_hex']}")

    sk_empty_sc, pk_empty_sc, _ = _generate_ephemeral_minisign_pair(password="")
    p_empty_sc = _invoke_self_enforce(
        {"TAURI_SIGNING_PRIVATE_KEY": sk_empty_sc, "TAURI_UPDATER_PUBKEY": pk_empty_sc}
    )
    if p_empty_sc.returncode != 0:
        raise AssertionError(f"Valid empty-password scrypt pair failed: {p_empty_sc.stderr}")
    _record("valid_tauri_ci_empty_password_scrypt_pair", "exit=0")

    # 3. Valid password-encrypted pair (+ file path + --write-updater-config)
    pwd = "ephemeral-self-test-passphrase-2026"
    sk_enc, pk_enc, _ = _generate_ephemeral_minisign_pair(password=pwd)
    with tempfile.TemporaryDirectory(prefix="wpmmcc-sign-selftest-") as td:
        td_path = pathlib.Path(td)
        out_conf = td_path / "tauri.updater.release.json"
        key_file = td_path / "ephemeral.key"
        key_file.write_text(sk_enc, encoding="utf-8")

        p_enc = _invoke_self_enforce(
            {
                "TAURI_SIGNING_PRIVATE_KEY": sk_enc,
                "TAURI_SIGNING_PRIVATE_KEY_PASSWORD": pwd,
                "TAURI_UPDATER_PUBKEY": pk_enc,
            },
            extra_args=["--write-updater-config", str(out_conf)],
        )
        if p_enc.returncode != 0:
            raise AssertionError(f"Valid password-encrypted pair failed: {p_enc.stderr}\n{p_enc.stdout}")
        written = json.loads(out_conf.read_text(encoding="utf-8"))
        assert written["plugins"]["updater"]["pubkey"] == pk_enc
        _record("valid_password_encrypted_pair", "exit=0 + updater config written")

        # File path input for TAURI_SIGNING_PRIVATE_KEY
        p_file = _invoke_self_enforce(
            {
                "TAURI_SIGNING_PRIVATE_KEY": str(key_file),
                "TAURI_SIGNING_PRIVATE_KEY_PASSWORD": pwd,
                "TAURI_UPDATER_PUBKEY": pk_enc,
            }
        )
        if p_file.returncode != 0:
            raise AssertionError(f"Valid file-path private key failed: {p_file.stderr}")
        _record("valid_file_path_seckey", "exit=0")

        # Wrong password -> MUST fail (exit != 0)
        p_bad_pwd = _invoke_self_enforce(
            {
                "TAURI_SIGNING_PRIVATE_KEY": sk_enc,
                "TAURI_SIGNING_PRIVATE_KEY_PASSWORD": "wrong-password",
                "TAURI_UPDATER_PUBKEY": pk_enc,
            }
        )
        if p_bad_pwd.returncode == 0:
            raise AssertionError("Wrong password was unexpectedly accepted!")
        _record("wrong_password_rejected", f"exit={p_bad_pwd.returncode}")

    # 4. Mismatched valid keypair (valid priv A + valid pub B -> MUST exit != 0)
    p_mismatch = _invoke_self_enforce(
        {
            "TAURI_SIGNING_PRIVATE_KEY": sk_u158,
            "TAURI_UPDATER_PUBKEY": pk_enc,
        }
    )
    if p_mismatch.returncode == 0:
        raise AssertionError("Mismatched valid keypair was unexpectedly accepted!")
    _record("mismatched_valid_keypair_rejected", f"exit={p_mismatch.returncode}")

    # 5. Same Ed25519 key material but mismatched Minisign key_id -> MUST reject
    parsed_u158 = parse_minisign_pubkey(pk_u158)
    wrong_id = bytes(b ^ 0xFF for b in parsed_u158.key_id)
    alt_raw = b"Ed" + wrong_id + parsed_u158.public_key
    alt_pk_text = f"untrusted comment: wrong key_id\n{base64.b64encode(alt_raw).decode('ascii')}\n"
    alt_pk_b64 = base64.b64encode(alt_pk_text.encode("utf-8")).decode("ascii")
    p_bad_kid = _invoke_self_enforce(
        {
            "TAURI_SIGNING_PRIVATE_KEY": sk_u158,
            "TAURI_UPDATER_PUBKEY": alt_pk_b64,
        }
    )
    if p_bad_kid.returncode == 0:
        raise AssertionError("Mismatched Minisign key_id was unexpectedly accepted!")
    _record("mismatched_minisign_key_id_rejected", f"exit={p_bad_kid.returncode}")

    # 6. Dummy sequential / empty / uniform keys -> MUST exit != 0
    p_dummy = _invoke_self_enforce(
        {
            "TAURI_SIGNING_PRIVATE_KEY": sk_u158,
            "TAURI_UPDATER_PUBKEY": DUMMY_SEQUENTIAL_UPDATER_PUBKEY,
        }
    )
    if p_dummy.returncode == 0:
        raise AssertionError("Dummy sequential pubkey was unexpectedly accepted!")
    _record("dummy_sequential_pubkey_rejected", f"exit={p_dummy.returncode}")

    p_empty = _invoke_self_enforce(
        {
            "TAURI_SIGNING_PRIVATE_KEY": "",
            "TAURI_UPDATER_PUBKEY": "",
        }
    )
    if p_empty.returncode == 0:
        raise AssertionError("Empty keys were unexpectedly accepted!")
    _record("empty_keys_rejected", f"exit={p_empty.returncode}")

    uniform_raw = b"Ed" + b"\x11\x22\x33\x44\x55\x66\x77\x88" + (b"\x42" * 32)
    uniform_pk_b64 = base64.b64encode(
        f"untrusted comment: uniform\n{base64.b64encode(uniform_raw).decode('ascii')}\n".encode("utf-8")
    ).decode("ascii")
    p_uniform = _invoke_self_enforce(
        {
            "TAURI_SIGNING_PRIVATE_KEY": sk_u158,
            "TAURI_UPDATER_PUBKEY": uniform_pk_b64,
        }
    )
    if p_uniform.returncode == 0:
        raise AssertionError("Uniform-byte pubkey was unexpectedly accepted!")
    _record("uniform_weak_pubkey_rejected", f"exit={p_uniform.returncode}")

    return {"ok": True, "self_test_passed": len(results), "cases": results}


def _resolve_pubkey_from_env_or_conf(tauri_conf_path: pathlib.Path | None) -> str:
    for var in ("TAURI_UPDATER_PUBKEY", "WPMMCC_RELEASE_PUBKEY"):
        val = os.environ.get(var, "").strip()
        if val:
            return val
    if tauri_conf_path is not None and tauri_conf_path.is_file():
        conf = json.loads(tauri_conf_path.read_text(encoding="utf-8"))
        return str(conf.get("plugins", {}).get("updater", {}).get("pubkey", "")).strip()
    return ""


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Pure-Python stdlib Minisign / Tauri v2 release signing keypair verifier."
    )
    parser.add_argument(
        "--self-test",
        action="store_true",
        help="Run ephemeral cryptographic self-tests (unencrypted, encrypted, mismatched, dummy keys).",
    )
    parser.add_argument(
        "--enforce-env",
        action="store_true",
        help="Fail-closed verify TAURI_SIGNING_PRIVATE_KEY (+ optional PASSWORD) pairs with TAURI_UPDATER_PUBKEY.",
    )
    parser.add_argument(
        "--verify-pubkey",
        action="store_true",
        help="Verify TAURI_UPDATER_PUBKEY / WPMMCC_RELEASE_PUBKEY / tauri.conf.json pubkey only (no private key).",
    )
    parser.add_argument(
        "--tauri-conf",
        type=pathlib.Path,
        default=pathlib.Path("apps/desktop/src-tauri/tauri.conf.json"),
        help="Fallback tauri.conf.json path if TAURI_UPDATER_PUBKEY env var is unset.",
    )
    parser.add_argument(
        "--write-updater-config",
        type=pathlib.Path,
        default=None,
        help="After passing --enforce-env, write Tauri updater pubkey override JSON to this path.",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Emit machine-readable JSON output.",
    )
    args = parser.parse_args()

    if not (args.self_test or args.enforce_env or args.verify_pubkey):
        parser.error("Specify one of --self-test, --enforce-env, or --verify-pubkey")

    try:
        if args.self_test:
            report = run_self_test()
            if args.json:
                print(json.dumps(report, indent=2))
            else:
                print(f"VERIFY_RELEASE_SIGNING_SELF_TEST_OK cases={report['self_test_passed']}")
                for case in report["cases"]:
                    print(f"  [PASS] {case['name']}: {case['detail']}")
            return 0

        pubkey_str = _resolve_pubkey_from_env_or_conf(args.tauri_conf)

        if args.verify_pubkey and not args.enforce_env:
            pub = parse_minisign_pubkey(pubkey_str)
            report = {
                "ok": True,
                "mode": "verify_pubkey",
                "key_id_hex": pub.key_id.hex(),
            }
            if args.json:
                print(json.dumps(report, indent=2))
            else:
                print(f"VERIFY_RELEASE_PUBKEY_OK key_id={pub.key_id.hex()}")
            return 0

        # --enforce-env
        seckey_str = os.environ.get("TAURI_SIGNING_PRIVATE_KEY", "").strip()
        password = os.environ.get("TAURI_SIGNING_PRIVATE_KEY_PASSWORD", "")
        if not seckey_str:
            raise SigningKeyError("TAURI_SIGNING_PRIVATE_KEY is required (fail-closed)")
        if not pubkey_str:
            raise SigningKeyError("Valid non-empty TAURI_UPDATER_PUBKEY is required (fail-closed)")

        result = verify_keypair_pairing(seckey_str, pubkey_str, password=password)

        if args.write_updater_config is not None:
            override = {"plugins": {"updater": {"pubkey": result["pubkey_canonical_b64"]}}}
            args.write_updater_config.parent.mkdir(parents=True, exist_ok=True)
            args.write_updater_config.write_text(json.dumps(override) + "\n", encoding="utf-8")

        safe_report = {
            "ok": True,
            "mode": "enforce_env",
            "key_id_hex": result["key_id_hex"],
            "kdf_encrypted": result["kdf_encrypted"],
            "checks": result["checks"],
            "wrote_updater_config": str(args.write_updater_config) if args.write_updater_config else None,
        }
        if args.json:
            print(json.dumps(safe_report, indent=2))
        else:
            print(
                f"VERIFY_RELEASE_SIGNING_PAIR_OK key_id={result['key_id_hex']} "
                f"kdf_encrypted={result['kdf_encrypted']}"
            )
        return 0

    except (SigningKeyError, AssertionError, ValueError, OSError) as exc:
        if args.json:
            print(json.dumps({"ok": False, "error": str(exc)}, indent=2))
        else:
            print(f"ERROR: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
