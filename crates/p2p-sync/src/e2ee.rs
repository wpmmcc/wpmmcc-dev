//! End-to-End Encryption (`ChaCha20-Poly1305` + `HKDF-SHA256` + `X25519` + `Ed25519` signatures).
//! Even when transported through official relay nodes, plaintext project code stays opaque.

use base64::{
    Engine as _,
    engine::general_purpose::{STANDARD as B64, URL_SAFE_NO_PAD as B64_URL},
};
use ring::aead::{Aad, CHACHA20_POLY1305, LessSafeKey, Nonce, UnboundKey};
use ring::agreement::{EphemeralPrivateKey, UnparsedPublicKey, X25519, agree_ephemeral};
use ring::hkdf::{HKDF_SHA256, KeyType, Salt};
use ring::rand::{SecureRandom, SystemRandom};
use serde::{Deserialize, Serialize};

use crate::P2pError;
use crate::identity::{DeviceIdentity, verify_ed25519};

/// Alias for local Ed25519 P2P device identity.
pub type P2pIdentity = DeviceIdentity;

/// Binary magic header prefixing every authenticated E2EE sync bundle (`WPME2EE1`).
pub const E2EE_BUNDLE_MAGIC: &[u8; 8] = b"WPME2EE1";

const MAX_E2EE_HEADER_BYTES: usize = 64 * 1024;

struct ChaChaKeyLen;

impl KeyType for ChaChaKeyLen {
    fn len(&self) -> usize {
        32
    }
}

/// Authenticated E2EE packet exchanged between shared project members over direct P2P or relay.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SealedEnvelope {
    pub version: String,
    pub shared_project_id: String,
    pub sender_node_id: String,
    pub sender_pub_b64: String,
    pub recipient_node_id: String,
    pub salt_b64: String,
    pub nonce_b64: String,
    pub ciphertext_b64: String,
    pub signature_b64: String,
}

/// Generate a fresh 256-bit shared project symmetric E2EE root key.
pub fn generate_project_e2ee_key() -> Result<[u8; 32], P2pError> {
    let rng = SystemRandom::new();
    let mut key = [0u8; 32];
    rng.fill(&mut key)
        .map_err(|_| P2pError::Crypto("生成项目 E2EE 密钥失败".to_string()))?;
    Ok(key)
}

/// Perform ephemeral X25519 Diffie-Hellman key agreement for direct P2P session establishment.
pub fn derive_x25519_shared_secret(
    my_ephemeral: EphemeralPrivateKey,
    peer_public_bytes: &[u8],
) -> Result<[u8; 32], P2pError> {
    let peer_pub = UnparsedPublicKey::new(&X25519, peer_public_bytes);
    let raw_secret = agree_ephemeral(my_ephemeral, &peer_pub, |shared| shared.to_vec())
        .map_err(|_| P2pError::Crypto("X25519 密钥协商失败".to_string()))?;
    if raw_secret.len() != 32 {
        return Err(P2pError::Crypto("X25519 共享密钥长度异常".to_string()));
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&raw_secret);
    Ok(out)
}

/// Encrypt & sign `plaintext` under `project_key` using per-message HKDF-SHA256 + ChaCha20-Poly1305.
pub fn seal_e2ee_payload(
    sender: &DeviceIdentity,
    project_key: &[u8; 32],
    shared_project_id: &str,
    recipient_node_id: &str,
    plaintext: &[u8],
) -> Result<SealedEnvelope, P2pError> {
    let rng = SystemRandom::new();
    let mut salt = [0u8; 16];
    let mut nonce_bytes = [0u8; 12];
    rng.fill(&mut salt)
        .map_err(|_| P2pError::Crypto("生成随机盐失败".to_string()))?;
    rng.fill(&mut nonce_bytes)
        .map_err(|_| P2pError::Crypto("生成 AEAD Nonce 失败".to_string()))?;

    let msg_key = derive_msg_key(project_key, &salt, shared_project_id)?;
    let unbound = UnboundKey::new(&CHACHA20_POLY1305, &msg_key)
        .map_err(|_| P2pError::Crypto("初始化 ChaCha20-Poly1305 失败".to_string()))?;
    let aead_key = LessSafeKey::new(unbound);

    let aad_bytes = canonical_aad(shared_project_id, &sender.node_id, recipient_node_id);
    let mut buffer = plaintext.to_vec();
    aead_key
        .seal_in_place_append_tag(
            Nonce::assume_unique_for_key(nonce_bytes),
            Aad::from(&aad_bytes),
            &mut buffer,
        )
        .map_err(|_| P2pError::Crypto("AEAD 加密失败".to_string()))?;

    let sign_input = build_signature_transcript(&aad_bytes, &salt, &nonce_bytes, &buffer);
    let sig = sender.sign(&sign_input);

    Ok(SealedEnvelope {
        version: "1".to_string(),
        shared_project_id: shared_project_id.to_string(),
        sender_node_id: sender.node_id.clone(),
        sender_pub_b64: sender.public_key_b64.clone(),
        recipient_node_id: recipient_node_id.to_string(),
        salt_b64: B64.encode(salt),
        nonce_b64: B64.encode(nonce_bytes),
        ciphertext_b64: B64.encode(buffer),
        signature_b64: B64.encode(sig),
    })
}

/// Verify Ed25519 sender signature and decrypt `SealedEnvelope` with `project_key`.
pub fn open_e2ee_payload(project_key: &[u8; 32], env: &SealedEnvelope) -> Result<Vec<u8>, P2pError> {
    let salt = B64
        .decode(env.salt_b64.as_bytes())
        .map_err(|_| P2pError::Crypto("盐值编码无效".to_string()))?;
    let nonce_vec = B64
        .decode(env.nonce_b64.as_bytes())
        .map_err(|_| P2pError::Crypto("Nonce 编码无效".to_string()))?;
    let nonce_bytes: [u8; 12] = nonce_vec
        .try_into()
        .map_err(|_| P2pError::Crypto("Nonce 长度必须为 12 字节".to_string()))?;
    let mut ciphertext = B64
        .decode(env.ciphertext_b64.as_bytes())
        .map_err(|_| P2pError::Crypto("密文编码无效".to_string()))?;

    let aad_bytes = canonical_aad(
        &env.shared_project_id,
        &env.sender_node_id,
        &env.recipient_node_id,
    );
    let sign_input = build_signature_transcript(&aad_bytes, &salt, &nonce_bytes, &ciphertext);
    if !verify_ed25519(&env.sender_pub_b64, &sign_input, &env.signature_b64) {
        return Err(P2pError::Security(
            "E2EE 信封 Ed25519 签名校验失败，疑似被篡改或伪造".to_string(),
        ));
    }

    let msg_key = derive_msg_key(project_key, &salt, &env.shared_project_id)?;
    let unbound = UnboundKey::new(&CHACHA20_POLY1305, &msg_key)
        .map_err(|_| P2pError::Crypto("初始化解密密钥失败".to_string()))?;
    let aead_key = LessSafeKey::new(unbound);

    let plain_slice = aead_key
        .open_in_place(
            Nonce::assume_unique_for_key(nonce_bytes),
            Aad::from(&aad_bytes),
            &mut ciphertext,
        )
        .map_err(|_| P2pError::Crypto("AEAD 认证解密失败（密钥不匹配或密文损坏）".to_string()))?;

    Ok(plain_slice.to_vec())
}

fn derive_msg_key(
    project_key: &[u8; 32],
    salt_bytes: &[u8],
    shared_project_id: &str,
) -> Result<[u8; 32], P2pError> {
    let salt = Salt::new(HKDF_SHA256, salt_bytes);
    let prk = salt.extract(project_key);
    let info = format!("wpmmcc-p2p-v1:{shared_project_id}");
    let info_slices = [info.as_bytes()];
    let okm = prk
        .expand(&info_slices, ChaChaKeyLen)
        .map_err(|_| P2pError::Crypto("HKDF 密钥派生失败".to_string()))?;
    let mut out = [0u8; 32];
    okm.fill(&mut out)
        .map_err(|_| P2pError::Crypto("填充 HKDF 密钥失败".to_string()))?;
    Ok(out)
}

fn canonical_aad(shared_project_id: &str, sender: &str, recipient: &str) -> Vec<u8> {
    format!("{shared_project_id}|{sender}|{recipient}").into_bytes()
}

fn build_signature_transcript(aad: &[u8], salt: &[u8], nonce: &[u8], ciphertext: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(aad.len() + salt.len() + nonce.len() + ciphertext.len());
    out.extend_from_slice(aad);
    out.extend_from_slice(salt);
    out.extend_from_slice(nonce);
    out.extend_from_slice(ciphertext);
    out
}

/// Verified plaintext and authenticated sender metadata extracted from an E2EE sync bundle.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OpenedE2eeBundle {
    pub plaintext: Vec<u8>,
    pub sender_node_id: String,
    pub sender_public_key_b64: String,
    pub shared_project_id: String,
    pub transfer_id: String,
    pub plaintext_blake3: String,
}

/// Public unencrypted routing metadata from an E2EE sync bundle header (verified only after `open_e2ee_bundle`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct E2eeBundleMeta {
    pub sender_node_id: String,
    pub sender_public_key_b64: String,
    pub shared_project_id: String,
    pub transfer_id: String,
    pub plaintext_blake3: String,
}

/// Authenticated header metadata inside a `WPME2EE1` wire envelope.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct E2eeBundleHeader {
    pub version: u32,
    pub sender_node_id: String,
    pub sender_public_key_b64: String,
    pub shared_project_id: String,
    pub transfer_id: String,
    pub plaintext_blake3: String,
    pub salt_b64: String,
    pub nonce_b64: String,
}

/// Encode a 32-byte project E2EE key as standard Base64.
pub fn encode_e2ee_key_b64(key: &[u8; 32]) -> String {
    B64.encode(key)
}

/// Parse a 32-byte project E2EE key from 64-char hex, standard Base64, or Base64URL.
pub fn parse_e2ee_key_str(raw: &str) -> Result<[u8; 32], P2pError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(P2pError::InvalidParam("E2EE 密钥不能为空".to_string()));
    }
    if trimmed.len() == 64 && trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
        let mut out = [0u8; 32];
        for i in 0..32 {
            out[i] = u8::from_str_radix(&trimmed[i * 2..i * 2 + 2], 16)
                .map_err(|_| P2pError::InvalidParam("无效的十六进制 E2EE 密钥".to_string()))?;
        }
        return Ok(out);
    }
    let decoded = B64
        .decode(trimmed.as_bytes())
        .or_else(|_| B64_URL.decode(trimmed.as_bytes()))
        .map_err(|_| {
            P2pError::InvalidParam("E2EE 密钥必须为 32 字节的 Base64 或 64 位十六进制字符串".to_string())
        })?;
    let key: [u8; 32] = decoded.try_into().map_err(|_| {
        P2pError::InvalidParam("E2EE 密钥解码后长度必须严格为 32 字节 (256-bit)".to_string())
    })?;
    Ok(key)
}

/// Compute a short non-sensitive 16-hex-char fingerprint of a 32-byte project E2EE key.
pub fn e2ee_key_fingerprint(key: &[u8; 32]) -> String {
    blake3::hash(key).to_hex()[..16].to_string()
}

/// Encrypt and Ed25519-sign a `.tar.zst` sync bundle into an opaque `WPME2EE1` wire envelope.
///
/// Wire layout:
/// `[8B magic "WPME2EE1"][4B BE header_len][header_json][2B BE sig_len][ed25519_sig][chacha20_poly1305_ciphertext]`
/// where `header_json` is bound as AEAD AAD and Ed25519 signs `magic || header_len || header_json || blake3(ciphertext)`.
pub fn seal_e2ee_bundle(
    plaintext: &[u8],
    key: &[u8; 32],
    identity: &DeviceIdentity,
    shared_project_id: &str,
    transfer_id: &str,
) -> Result<Vec<u8>, P2pError> {
    let rng = SystemRandom::new();
    let mut salt = [0u8; 16];
    let mut nonce_bytes = [0u8; 12];
    rng.fill(&mut salt)
        .map_err(|_| P2pError::Crypto("生成 E2EE 同步包随机盐失败".to_string()))?;
    rng.fill(&mut nonce_bytes)
        .map_err(|_| P2pError::Crypto("生成 E2EE 同步包 Nonce 失败".to_string()))?;

    let plaintext_blake3 = blake3::hash(plaintext).to_hex().to_string();
    let header = E2eeBundleHeader {
        version: 1,
        sender_node_id: identity.node_id.clone(),
        sender_public_key_b64: identity.public_key_b64.clone(),
        shared_project_id: shared_project_id.to_string(),
        transfer_id: transfer_id.to_string(),
        plaintext_blake3,
        salt_b64: B64.encode(salt),
        nonce_b64: B64.encode(nonce_bytes),
    };
    let header_bytes = serde_json::to_vec(&header)?;
    if header_bytes.len() > MAX_E2EE_HEADER_BYTES {
        return Err(P2pError::Crypto("E2EE 同步包元数据头超出大小上限".to_string()));
    }

    let msg_key = derive_bundle_key(key, &salt, shared_project_id, transfer_id)?;
    let unbound = UnboundKey::new(&CHACHA20_POLY1305, &msg_key)
        .map_err(|_| P2pError::Crypto("初始化 ChaCha20-Poly1305 密钥失败".to_string()))?;
    let aead_key = LessSafeKey::new(unbound);

    let mut ciphertext = plaintext.to_vec();
    aead_key
        .seal_in_place_append_tag(
            Nonce::assume_unique_for_key(nonce_bytes),
            Aad::from(&header_bytes),
            &mut ciphertext,
        )
        .map_err(|_| P2pError::Crypto("ChaCha20-Poly1305 加密同步包失败".to_string()))?;

    let sig_transcript = build_bundle_sig_transcript(&header_bytes, &ciphertext);
    let sig_bytes = identity.sign(&sig_transcript);
    let sig_len = u16::try_from(sig_bytes.len())
        .map_err(|_| P2pError::Crypto("Ed25519 签名长度异常".to_string()))?;

    let mut wire = Vec::with_capacity(
        E2EE_BUNDLE_MAGIC.len() + 4 + header_bytes.len() + 2 + sig_bytes.len() + ciphertext.len(),
    );
    wire.extend_from_slice(E2EE_BUNDLE_MAGIC);
    wire.extend_from_slice(&(header_bytes.len() as u32).to_be_bytes());
    wire.extend_from_slice(&header_bytes);
    wire.extend_from_slice(&sig_len.to_be_bytes());
    wire.extend_from_slice(&sig_bytes);
    wire.extend_from_slice(&ciphertext);
    Ok(wire)
}

/// Inspect unverified routing headers of a `WPME2EE1` wire envelope without decrypting.
pub fn peek_e2ee_bundle_meta(wire_bytes: &[u8]) -> Result<E2eeBundleMeta, P2pError> {
    let parsed = parse_wire_bundle(wire_bytes)?;
    Ok(E2eeBundleMeta {
        sender_node_id: parsed.header.sender_node_id,
        sender_public_key_b64: parsed.header.sender_public_key_b64,
        shared_project_id: parsed.header.shared_project_id,
        transfer_id: parsed.header.transfer_id,
        plaintext_blake3: parsed.header.plaintext_blake3,
    })
}

/// Parse `WPME2EE1`, verify protocol version & `expected_shared_project_id`, compute `blake3(ciphertext)`,
/// and verify the Ed25519 signature over `WPME2EE1 || header_len || header_json || blake3(ciphertext)`.
pub fn verify_e2ee_bundle_signature(
    wire_bytes: &[u8],
    expected_shared_project_id: &str,
) -> Result<E2eeBundleHeader, P2pError> {
    let parsed = parse_wire_bundle(wire_bytes)?;
    verify_parsed_bundle_signature(&parsed, expected_shared_project_id)?;
    Ok(parsed.header)
}

fn verify_parsed_bundle_signature(
    parsed: &ParsedWireBundle<'_>,
    expected_shared_project_id: &str,
) -> Result<(), P2pError> {
    if parsed.header.version != 1 {
        return Err(P2pError::Security(format!(
            "不支持的 E2EE 同步包协议版本: {}",
            parsed.header.version
        )));
    }
    if parsed.header.shared_project_id != expected_shared_project_id {
        return Err(P2pError::Security(format!(
            "E2EE 同步包所属共享项目不匹配: expected `{expected_shared_project_id}`, got `{}`",
            parsed.header.shared_project_id
        )));
    }

    let sig_transcript = build_bundle_sig_transcript(parsed.header_bytes, parsed.ciphertext);
    let sig_b64 = B64.encode(parsed.sig_bytes);
    if !verify_ed25519(&parsed.header.sender_public_key_b64, &sig_transcript, &sig_b64) {
        return Err(P2pError::Security(
            "E2EE 同步包 Ed25519 签名校验失败，疑似被篡改或伪造".to_string(),
        ));
    }
    Ok(())
}

/// Verify `WPME2EE1` magic, Ed25519 sender signature, shared project binding, AEAD ChaCha20-Poly1305
/// decryption, and signed `plaintext_blake3` digest.
pub fn open_e2ee_bundle(
    wire_bytes: &[u8],
    key: &[u8; 32],
    expected_shared_project_id: &str,
) -> Result<OpenedE2eeBundle, P2pError> {
    let parsed = parse_wire_bundle(wire_bytes)?;
    verify_parsed_bundle_signature(&parsed, expected_shared_project_id)?;
    let ParsedWireBundle {
        header,
        header_bytes,
        sig_bytes: _,
        ciphertext: ciphertext_slice,
    } = parsed;

    let salt = B64
        .decode(header.salt_b64.as_bytes())
        .map_err(|_| P2pError::Crypto("E2EE 同步包盐值编码无效".to_string()))?;
    let nonce_vec = B64
        .decode(header.nonce_b64.as_bytes())
        .map_err(|_| P2pError::Crypto("E2EE 同步包 Nonce 编码无效".to_string()))?;
    let nonce_bytes: [u8; 12] = nonce_vec
        .try_into()
        .map_err(|_| P2pError::Crypto("E2EE 同步包 Nonce 长度必须为 12 字节".to_string()))?;

    let msg_key = derive_bundle_key(key, &salt, &header.shared_project_id, &header.transfer_id)?;
    let unbound = UnboundKey::new(&CHACHA20_POLY1305, &msg_key)
        .map_err(|_| P2pError::Crypto("初始化解密密钥失败".to_string()))?;
    let aead_key = LessSafeKey::new(unbound);

    let mut ciphertext = ciphertext_slice.to_vec();
    let plain_slice = aead_key
        .open_in_place(
            Nonce::assume_unique_for_key(nonce_bytes),
            Aad::from(header_bytes),
            &mut ciphertext,
        )
        .map_err(|_| {
            P2pError::Crypto("E2EE 同步包 AEAD 解密失败（项目密钥不匹配或密文损坏）".to_string())
        })?;
    let plaintext = plain_slice.to_vec();

    let actual_plain_blake3 = blake3::hash(&plaintext).to_hex().to_string();
    if !actual_plain_blake3.eq_ignore_ascii_case(&header.plaintext_blake3) {
        return Err(P2pError::Security(format!(
            "E2EE 解密后明文 BLAKE3 校验失败: expected {}, got {actual_plain_blake3}",
            header.plaintext_blake3
        )));
    }

    Ok(OpenedE2eeBundle {
        plaintext,
        sender_node_id: header.sender_node_id,
        sender_public_key_b64: header.sender_public_key_b64,
        shared_project_id: header.shared_project_id,
        transfer_id: header.transfer_id,
        plaintext_blake3: actual_plain_blake3,
    })
}

struct ParsedWireBundle<'a> {
    header: E2eeBundleHeader,
    header_bytes: &'a [u8],
    sig_bytes: &'a [u8],
    ciphertext: &'a [u8],
}

fn parse_wire_bundle(wire_bytes: &[u8]) -> Result<ParsedWireBundle<'_>, P2pError> {
    if wire_bytes.len() < E2EE_BUNDLE_MAGIC.len() + 6
        || &wire_bytes[..E2EE_BUNDLE_MAGIC.len()] != E2EE_BUNDLE_MAGIC
    {
        return Err(P2pError::Security(
            "拒绝未加密或格式非法的同步包（缺少 WPME2EE1 认证信封头）".to_string(),
        ));
    }
    let header_len_start = E2EE_BUNDLE_MAGIC.len();
    let header_len = u32::from_be_bytes([
        wire_bytes[header_len_start],
        wire_bytes[header_len_start + 1],
        wire_bytes[header_len_start + 2],
        wire_bytes[header_len_start + 3],
    ]) as usize;
    if header_len == 0 || header_len > MAX_E2EE_HEADER_BYTES {
        return Err(P2pError::Security("E2EE 同步包头长度非法".to_string()));
    }
    let header_start = header_len_start + 4;
    let header_end = header_start
        .checked_add(header_len)
        .ok_or_else(|| P2pError::Security("E2EE 同步包头偏移溢出".to_string()))?;
    if wire_bytes.len() < header_end + 2 {
        return Err(P2pError::Security("E2EE 同步包被截断（缺少签名长度）".to_string()));
    }
    let header_bytes = &wire_bytes[header_start..header_end];
    let header: E2eeBundleHeader = serde_json::from_slice(header_bytes)
        .map_err(|e| P2pError::Security(format!("解析 E2EE 同步包元数据头失败: {e}")))?;

    let sig_len = u16::from_be_bytes([wire_bytes[header_end], wire_bytes[header_end + 1]]) as usize;
    let sig_start = header_end + 2;
    let sig_end = sig_start
        .checked_add(sig_len)
        .ok_or_else(|| P2pError::Security("E2EE 同步包签名偏移溢出".to_string()))?;
    if sig_len == 0 || wire_bytes.len() <= sig_end {
        return Err(P2pError::Security("E2EE 同步包缺少有效签名或密文".to_string()));
    }
    let sig_bytes = &wire_bytes[sig_start..sig_end];
    let ciphertext = &wire_bytes[sig_end..];
    Ok(ParsedWireBundle {
        header,
        header_bytes,
        sig_bytes,
        ciphertext,
    })
}

fn derive_bundle_key(
    project_key: &[u8; 32],
    salt_bytes: &[u8],
    shared_project_id: &str,
    transfer_id: &str,
) -> Result<[u8; 32], P2pError> {
    let salt = Salt::new(HKDF_SHA256, salt_bytes);
    let prk = salt.extract(project_key);
    let info = format!("wpmmcc-p2p-bundle-v1:{shared_project_id}:{transfer_id}");
    let info_slices = [info.as_bytes()];
    let okm = prk
        .expand(&info_slices, ChaChaKeyLen)
        .map_err(|_| P2pError::Crypto("HKDF 同步包密钥派生失败".to_string()))?;
    let mut out = [0u8; 32];
    okm.fill(&mut out)
        .map_err(|_| P2pError::Crypto("填充 HKDF 同步包密钥失败".to_string()))?;
    Ok(out)
}

fn build_bundle_sig_transcript(header_bytes: &[u8], ciphertext: &[u8]) -> Vec<u8> {
    let ct_hash = blake3::hash(ciphertext);
    let mut out = Vec::with_capacity(E2EE_BUNDLE_MAGIC.len() + 4 + header_bytes.len() + 32);
    out.extend_from_slice(E2EE_BUNDLE_MAGIC);
    out.extend_from_slice(&(header_bytes.len() as u32).to_be_bytes());
    out.extend_from_slice(header_bytes);
    out.extend_from_slice(ct_hash.as_bytes());
    out
}
