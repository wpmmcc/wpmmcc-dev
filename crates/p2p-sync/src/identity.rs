//! Persistent Ed25519 user-space identity (`NodeId`) for P2P collaboration.

use std::fs;
use std::path::Path;

use base64::{Engine as _, engine::general_purpose::STANDARD as B64};
use ring::rand::SystemRandom;
use ring::signature::{ED25519, Ed25519KeyPair, KeyPair, UnparsedPublicKey};
use serde::{Deserialize, Serialize};
use wpmmcc_pm_engine::atomic_write_json;
use wpmmcc_protocol::P2pIdentityInfo;

use crate::P2pError;

#[derive(Debug, Clone, Serialize, Deserialize)]
struct StoredIdentityFile {
    schema_version: String,
    node_id: String,
    pkcs8_b64: String,
    public_key_b64: String,
}

/// Persistent Ed25519 client identity loaded from `<data_dir>/node-identity.json`.
pub struct DeviceIdentity {
    pub node_id: String,
    pub public_key_b64: String,
    keypair: Ed25519KeyPair,
}

impl DeviceIdentity {
    /// Load existing Ed25519 identity from `path`, or generate & persist a new one (`0o600` on Unix).
    pub fn load_or_create(path: &Path) -> Result<Self, P2pError> {
        if path.is_file()
            && let Ok(raw) = fs::read_to_string(path)
            && let Ok(stored) = serde_json::from_str::<StoredIdentityFile>(&raw)
            && let Ok(pkcs8) = B64.decode(stored.pkcs8_b64.as_bytes())
            && let Ok(keypair) = Ed25519KeyPair::from_pkcs8(&pkcs8)
        {
            let pub_bytes = keypair.public_key().as_ref();
            let node_id = derive_node_id(pub_bytes);
            return Ok(Self {
                node_id,
                public_key_b64: B64.encode(pub_bytes),
                keypair,
            });
        }

        let rng = SystemRandom::new();
        let doc = Ed25519KeyPair::generate_pkcs8(&rng)
            .map_err(|_| P2pError::Crypto("生成 Ed25519 密钥对失败".to_string()))?;
        let keypair = Ed25519KeyPair::from_pkcs8(doc.as_ref())
            .map_err(|_| P2pError::Crypto("解析 PKCS#8 Ed25519 密钥失败".to_string()))?;
        let pub_bytes = keypair.public_key().as_ref();
        let node_id = derive_node_id(pub_bytes);
        let public_key_b64 = B64.encode(pub_bytes);

        let file_obj = StoredIdentityFile {
            schema_version: "1.0".to_string(),
            node_id: node_id.clone(),
            pkcs8_b64: B64.encode(doc.as_ref()),
            public_key_b64: public_key_b64.clone(),
        };
        atomic_write_json(path, &file_obj)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o600));
        }

        Ok(Self {
            node_id,
            public_key_b64,
            keypair,
        })
    }

    /// Generate an ephemeral in-memory identity (used in unit tests).
    pub fn generate_ephemeral() -> Result<Self, P2pError> {
        let rng = SystemRandom::new();
        let doc = Ed25519KeyPair::generate_pkcs8(&rng)
            .map_err(|_| P2pError::Crypto("生成临时 Ed25519 密钥对失败".to_string()))?;
        let keypair = Ed25519KeyPair::from_pkcs8(doc.as_ref())
            .map_err(|_| P2pError::Crypto("解析临时 Ed25519 密钥失败".to_string()))?;
        let pub_bytes = keypair.public_key().as_ref();
        Ok(Self {
            node_id: derive_node_id(pub_bytes),
            public_key_b64: B64.encode(pub_bytes),
            keypair,
        })
    }

    /// Export serializable identity descriptor for UI/CLI (`p2p.identity`).
    pub fn to_info(&self) -> P2pIdentityInfo {
        P2pIdentityInfo {
            node_id: self.node_id.clone(),
            public_key_b64: self.public_key_b64.clone(),
            preferred_mode: "direct_p2p_quic_then_metered_relay".to_string(),
        }
    }

    /// Sign arbitrary payload bytes with this device's Ed25519 private key.
    pub fn sign(&self, msg: &[u8]) -> Vec<u8> {
        self.keypair.sign(msg).as_ref().to_vec()
    }
}

/// Derive canonical node ID (`nd_<32hex>`) deterministically from Ed25519 public key bytes.
pub fn derive_node_id(pub_bytes: &[u8]) -> String {
    let digest = blake3::hash(pub_bytes).to_hex();
    format!("nd_{}", &digest[..32])
}

/// Verify an Ed25519 signature over `msg` using a base64 public key and signature.
pub fn verify_ed25519(pub_b64: &str, msg: &[u8], sig_b64: &str) -> bool {
    let Ok(pub_bytes) = B64.decode(pub_b64.as_bytes()) else {
        return false;
    };
    let Ok(sig_bytes) = B64.decode(sig_b64.as_bytes()) else {
        return false;
    };
    UnparsedPublicKey::new(&ED25519, &pub_bytes)
        .verify(msg, &sig_bytes)
        .is_ok()
}
