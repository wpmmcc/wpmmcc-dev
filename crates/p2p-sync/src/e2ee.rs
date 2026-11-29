//! End-to-End Encryption (`ChaCha20-Poly1305` + `HKDF-SHA256` + `X25519` + `Ed25519` signatures).
//! Even when transported through official relay nodes, plaintext project code stays opaque.

use base64::{Engine as _, engine::general_purpose::STANDARD as B64};
use ring::aead::{Aad, CHACHA20_POLY1305, LessSafeKey, Nonce, UnboundKey};
use ring::agreement::{EphemeralPrivateKey, UnparsedPublicKey, X25519, agree_ephemeral};
use ring::hkdf::{HKDF_SHA256, KeyType, Salt};
use ring::rand::{SecureRandom, SystemRandom};
use serde::{Deserialize, Serialize};

use crate::P2pError;
use crate::identity::{DeviceIdentity, verify_ed25519};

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
