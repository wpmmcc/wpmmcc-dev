//! P2P E2EE collaboration engine for `wpmmcc-dev` (`DOC-08`).

pub mod assist;
pub mod chunked;
pub mod e2ee;
pub mod identity;
pub mod stun_punch;
pub mod sync_bundle;
pub mod transport;

use thiserror::Error;
use wpmmcc_pm_engine::PmError;

#[derive(Debug, Error)]
pub enum P2pError {
    #[error("IO 错误: {0}")]
    Io(#[from] std::io::Error),
    #[error("JSON 序列化错误: {0}")]
    Json(#[from] serde_json::Error),
    #[error("持久化错误: {0}")]
    Pm(#[from] PmError),
    #[error("加密与签名错误: {0}")]
    Crypto(String),
    #[error("安全策略拦截: {0}")]
    Security(String),
    #[error("同步包处理失败: {0}")]
    SyncBundle(String),
    #[error("传输层错误: {0}")]
    Transport(String),
    #[error("参数无效: {0}")]
    InvalidParam(String),
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::{Engine as _, engine::general_purpose::STANDARD as B64};
    use ring::agreement::{EphemeralPrivateKey, X25519};
    use ring::rand::SystemRandom;
    use std::fs;
    use std::path::PathBuf;
    use uuid::Uuid;
    use wpmmcc_protocol::AssistPermissionTier;

    struct TempGuard(PathBuf);
    impl TempGuard {
        fn new(label: &str) -> Self {
            let p = std::env::temp_dir().join(format!("wpmmcc-p2p-{label}-{}", Uuid::new_v4().simple()));
            fs::create_dir_all(&p).unwrap();
            Self(p)
        }
    }
    impl Drop for TempGuard {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn e2ee_seals_opens_and_rejects_tampering_plus_x25519() {
        let sender = identity::DeviceIdentity::generate_ephemeral().unwrap();
        let recipient = identity::DeviceIdentity::generate_ephemeral().unwrap();
        let project_key = e2ee::generate_project_e2ee_key().unwrap();

        let secret_msg = b"confidential source diff archive";
        let mut sealed = e2ee::seal_e2ee_payload(
            &sender,
            &project_key,
            "shr_123",
            &recipient.node_id,
            secret_msg,
        )
        .unwrap();

        let opened = e2ee::open_e2ee_payload(&project_key, &sealed).unwrap();
        assert_eq!(opened, secret_msg);

        // Wrong key must fail
        let wrong_key = e2ee::generate_project_e2ee_key().unwrap();
        assert!(e2ee::open_e2ee_payload(&wrong_key, &sealed).is_err());

        // Tampered ciphertext must fail Ed25519 verification before AEAD
        let mut ct = B64.decode(&sealed.ciphertext_b64).unwrap();
        ct[0] ^= 0xFF;
        sealed.ciphertext_b64 = B64.encode(ct);
        assert!(e2ee::open_e2ee_payload(&project_key, &sealed).is_err());

        // Ephemeral X25519 key agreement matches on both sides
        let rng = SystemRandom::new();
        let a_priv = EphemeralPrivateKey::generate(&X25519, &rng).unwrap();
        let a_pub = a_priv.compute_public_key().unwrap();
        let b_priv = EphemeralPrivateKey::generate(&X25519, &rng).unwrap();
        let b_pub = b_priv.compute_public_key().unwrap();

        let s_a = e2ee::derive_x25519_shared_secret(a_priv, b_pub.as_ref()).unwrap();
        let s_b = e2ee::derive_x25519_shared_secret(b_priv, a_pub.as_ref()).unwrap();
        assert_eq!(s_a, s_b);
    }

    #[test]
    fn sync_bundle_enforces_syncignore_lf_normalization_and_pre_apply_checkpoint() {
        let g = TempGuard::new("sync");
        let owner_dir = g.0.join("owner");
        let peer_dir = g.0.join("peer");
        fs::create_dir_all(owner_dir.join("src")).unwrap();
        fs::create_dir_all(peer_dir.join("src")).unwrap();
        fs::create_dir_all(peer_dir.join("node_modules/pkg")).unwrap();

        // Owner initial project
        fs::write(owner_dir.join("wpmmcc.json"), "{\"project_id\":\"p1\"}\n").unwrap();
        fs::write(owner_dir.join(".env"), "OWNER_SECRET=must_keep\n").unwrap();
        fs::write(owner_dir.join("src/index.ts"), "export const v = 1;\n").unwrap();

        // Peer modifies code with Windows CRLF, has .env, .syncignore, and node_modules
        fs::write(peer_dir.join(".syncignore"), "*.log\ncache_dir/\n").unwrap();
        fs::write(peer_dir.join(".env"), "PEER_SECRET=never_sync\n").unwrap();
        fs::write(peer_dir.join("node_modules/pkg/big.js"), "huge ignored module").unwrap();
        fs::write(peer_dir.join("debug.log"), "ignored log").unwrap();
        fs::write(
            peer_dir.join("src/index.ts"),
            "export const v = 2;\r\nexport const fixed = true;\r\n",
        )
        .unwrap();

        let bundle = g.0.join("peer-diff.tar.zst");
        let pack = sync_bundle::pack_incremental_sync_bundle(&peer_dir, &bundle, None).unwrap();
        assert!(pack.lf_normalized_files >= 1);
        assert!(pack.ignored_count >= 3);

        let apply = sync_bundle::apply_sync_bundle_safe(&owner_dir, &bundle).unwrap();
        assert!(apply.safety_checkpoint_id.starts_with("CP-"));
        assert!(apply.applied_files.iter().any(|p| p == "src/index.ts"));

        // Applied file MUST have LF line endings (no \r\n), and owner's .env MUST remain untouched!
        let applied_src = fs::read_to_string(owner_dir.join("src/index.ts")).unwrap();
        assert!(!applied_src.contains("\r\n"));
        assert!(applied_src.contains("export const v = 2;"));
        assert_eq!(
            fs::read_to_string(owner_dir.join(".env")).unwrap(),
            "OWNER_SECRET=must_keep\n"
        );
        assert!(!owner_dir.join("node_modules").exists());
        assert!(!owner_dir.join("debug.log").exists());
    }

    #[test]
    fn live_assist_blocks_secret_commands_and_gates_controlled_exec() {
        let g = TempGuard::new("assist");
        let bad = assist::propose_assist(
            &g.0,
            "nd_peer1",
            AssistPermissionTier::ControlledAssist,
            "Dump secret",
            Some("cat .env".into()),
        );
        assert!(bad.is_err());

        let readonly_cmd = assist::propose_assist(
            &g.0,
            "nd_peer1",
            AssistPermissionTier::ReadOnlyDiag,
            "Run cmd",
            Some("npm test".into()),
        );
        assert!(readonly_cmd.is_err());

        let req = assist::propose_assist(
            &g.0,
            "nd_peer1",
            AssistPermissionTier::ControlledAssist,
            "清理本地 Vite 缓存并重启测试服务",
            Some("pnpm dev".into()),
        )
        .unwrap();
        assert_eq!(req.status, "pending_human_l3");

        let resolved = assist::resolve_assist(&g.0, &req.request_id, true).unwrap();
        assert_eq!(resolved.status, "approved_by_human");
    }

    #[tokio::test]
    async fn direct_peer_transport_delivers_e2ee_envelope_without_relay() {
        let srv = transport::DirectPeerServer::bind("127.0.0.1:0").await.unwrap();
        let s = identity::DeviceIdentity::generate_ephemeral().unwrap();
        let r = identity::DeviceIdentity::generate_ephemeral().unwrap();
        let key = e2ee::generate_project_e2ee_key().unwrap();
        let env = e2ee::seal_e2ee_payload(&s, &key, "shr_dir", &r.node_id, b"hello direct p2p").unwrap();

        let route = transport::send_envelope_smart(Some(&srv.addr), None, None, &env)
            .await
            .unwrap();
        assert!(matches!(route, transport::TransportPath::DirectP2p { .. }));

        tokio::time::sleep(std::time::Duration::from_millis(80)).await;
        let inbox = srv.drain_inbox().await;
        assert_eq!(inbox.len(), 1);
        assert_eq!(e2ee::open_e2ee_payload(&key, &inbox[0]).unwrap(), b"hello direct p2p");
    }

    #[tokio::test]
    async fn rfc5389_stun_discovery_and_udp_hole_punch_delivers_e2ee_envelope() {
        let (stun_addr, stun_task) = stun_punch::spawn_mock_stun_server().await.unwrap();
        let peer_a = stun_punch::UdpPeerTransport::bind("127.0.0.1:0").await.unwrap();
        let peer_b = stun_punch::UdpPeerTransport::bind("127.0.0.1:0").await.unwrap();

        let ref_a = peer_a.discover_via_stun(stun_addr).await.unwrap();
        let ref_b = peer_b.discover_via_stun(stun_addr).await.unwrap();
        assert_eq!(ref_a.port(), peer_a.local_addr.port());
        assert_eq!(ref_b.port(), peer_b.local_addr.port());

        let timeout = std::time::Duration::from_secs(2);
        let (r1, r2) = tokio::join!(peer_a.punch_peer(ref_b, timeout), peer_b.punch_peer(ref_a, timeout));
        r1.unwrap();
        r2.unwrap();

        let id_a = identity::DeviceIdentity::generate_ephemeral().unwrap();
        let id_b = identity::DeviceIdentity::generate_ephemeral().unwrap();
        let key = e2ee::generate_project_e2ee_key().unwrap();
        let env = e2ee::seal_e2ee_payload(&id_a, &key, "shr_udp", &id_b.node_id, b"udp-hole-punch-e2ee").unwrap();

        peer_a.send_envelope_udp(ref_b, &env).await.unwrap();
        let got = peer_b.recv_envelope_udp(timeout).await.unwrap();
        assert_eq!(e2ee::open_e2ee_payload(&key, &got).unwrap(), b"udp-hole-punch-e2ee");
        stun_task.abort();
    }

    #[test]
    fn chunked_splitter_verifies_blake3_and_rejects_corruption() {
        let data: Vec<u8> = (0..50_000).map(|i| (i % 251) as u8).collect();
        let expected = blake3::hash(&data).to_hex().to_string();
        let mut chunks = chunked::split_into_chunks(&data, 16_384);
        assert!(chunks.len() >= 3);
        let reassembled = chunked::reassemble_verified_chunks(&chunks, &expected).unwrap();
        assert_eq!(reassembled, data);

        chunks[1][0] ^= 0x55;
        assert!(chunked::reassemble_verified_chunks(&chunks, &expected).is_err());
    }

    #[test]
    fn sync_bundle_diff_previews_added_modified_conflicts_without_writing() {
        let g = TempGuard::new("diff");
        let peer = g.0.join("peer");
        let local = g.0.join("local");
        fs::create_dir_all(peer.join("src")).unwrap();
        fs::create_dir_all(local.join("src")).unwrap();

        fs::write(peer.join("wpmmcc.json"), "{\"project_id\":\"remote\"}\n").unwrap();
        fs::write(peer.join("src/existing.rs"), "pub fn v() -> u32 { 2 }\n").unwrap();
        fs::write(peer.join("src/new_file.rs"), "pub fn added() {}\n").unwrap();

        fs::write(local.join("wpmmcc.json"), "{\"project_id\":\"local\"}\n").unwrap();
        fs::write(local.join("src/existing.rs"), "pub fn v() -> u32 { 1 }\n").unwrap();

        let bundle = g.0.join("diff.tar.zst");
        sync_bundle::pack_incremental_sync_bundle(&peer, &bundle, None).unwrap();

        let diff = chunked::diff_sync_bundle_against_workspace(&local, &bundle).unwrap();
        assert_eq!(diff.added_count, 1);
        assert_eq!(diff.modified_count, 1);
        assert_eq!(diff.conflict_count, 1);
        assert!(diff.skipped_protected_files.contains(&"wpmmcc.json".to_string()));
        assert!(!local.join("src/new_file.rs").exists());
        assert_eq!(
            fs::read_to_string(local.join("src/existing.rs")).unwrap(),
            "pub fn v() -> u32 { 1 }\n"
        );
    }
}
