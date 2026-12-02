//! P2P E2EE collaboration engine for `wpmmcc-dev` (`DOC-08`).

pub mod assist;
pub mod chunked;
pub mod e2ee;
pub mod identity;
pub mod stun_punch;
pub mod sync_bundle;
pub mod transport;

pub use identity::verify_ed25519;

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
    #[error("中转流量配额不足 (402): {0}")]
    QuotaExhausted(String),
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

        // R-14: First-time / unbased apply MUST preserve divergent local src/index.ts and write a conflict copy!
        let unbased_apply = sync_bundle::apply_sync_bundle_safe(&owner_dir, &bundle).unwrap();
        assert!(unbased_apply.safety_checkpoint_id.starts_with("CP-"));
        assert!(unbased_apply.conflict_files.iter().any(|p| p == "src/index.ts"));
        assert_eq!(
            fs::read_to_string(owner_dir.join("src/index.ts")).unwrap(),
            "export const v = 1;\n"
        );
        let conflict_copy = owner_dir.join("src/index.ts.sync-conflict-peer");
        let conflict_src = fs::read_to_string(&conflict_copy).unwrap();
        assert!(!conflict_src.contains("\r\n"));
        assert!(conflict_src.contains("export const v = 2;"));
        let _ = fs::remove_file(&conflict_copy);

        // With matching causal lineage (`bundle_based` packed from `owner_base`), apply cleanly updates src/index.ts with LF normalization!
        let (owner_base, _) = sync_bundle::build_sync_manifest(&owner_dir).unwrap();
        let bundle_based = g.0.join("peer-based-diff.tar.zst");
        sync_bundle::pack_incremental_sync_bundle(&peer_dir, &bundle_based, Some(&owner_base))
            .unwrap();
        let apply = sync_bundle::apply_sync_bundle_with_options(
            &owner_dir,
            &bundle_based,
            &sync_bundle::SyncApplyOptions {
                local_base_manifest: Some(owner_base),
                ..Default::default()
            },
        )
        .unwrap();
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

    #[tokio::test]
    async fn direct_p2p_tcp_transfer_and_metered_relay_fallback() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;
        use tokio::sync::oneshot;

        // 1. Direct P2P TCP delivery with real E2EE SealedEnvelope
        let peer = transport::DirectPeerServer::bind("127.0.0.1:0").await.unwrap();
        let sender = identity::DeviceIdentity::generate_ephemeral().unwrap();
        let recipient = identity::DeviceIdentity::generate_ephemeral().unwrap();
        let project_key = e2ee::generate_project_e2ee_key().unwrap();
        let plaintext = b"direct-tcp-and-metered-relay-e2ee-payload";
        let sealed = e2ee::seal_e2ee_payload(
            &sender,
            &project_key,
            "shr_smart_route",
            &recipient.node_id,
            plaintext,
        )
        .unwrap();

        let direct_route = transport::send_envelope_smart(Some(&peer.addr), None, None, &sealed)
            .await
            .unwrap();
        assert!(
            matches!(
                direct_route,
                transport::TransportPath::DirectP2p { ref addr, bytes }
                    if addr == &peer.addr && bytes > 0
            ),
            "expected DirectP2p route, got {direct_route:?}"
        );

        let mut inbox = Vec::new();
        let deadline = std::time::Instant::now() + std::time::Duration::from_millis(500);
        while std::time::Instant::now() < deadline {
            inbox = peer.drain_inbox().await;
            if !inbox.is_empty() {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(15)).await;
        }
        assert_eq!(inbox.len(), 1);
        assert_eq!(
            e2ee::open_e2ee_payload(&project_key, &inbox[0]).unwrap(),
            plaintext
        );

        // 2. Automatic metered official relay fallback when direct peer is unreachable
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let relay_addr = listener.local_addr().unwrap();
        let relay_url = format!("http://{relay_addr}");
        let (tx, rx) = oneshot::channel::<(String, Option<String>, Vec<u8>)>();

        let relay_task = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut buf = Vec::new();
            let mut chunk = [0u8; 4096];
            let header_end = loop {
                let n = stream.read(&mut chunk).await.unwrap();
                assert!(n > 0, "unexpected EOF reading HTTP request");
                buf.extend_from_slice(&chunk[..n]);
                if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                    break pos + 4;
                }
            };

            let header_text = String::from_utf8_lossy(&buf[..header_end]).to_string();
            let mut lines = header_text.split("\r\n");
            let request_line = lines.next().unwrap_or_default().to_string();
            let mut ticket_header = None;
            let mut content_length: usize = 0;
            for line in lines {
                if let Some((k, v)) = line.split_once(':') {
                    if k.eq_ignore_ascii_case("x-relay-ticket") {
                        ticket_header = Some(v.trim().to_string());
                    } else if k.eq_ignore_ascii_case("content-length") {
                        content_length = v.trim().parse::<usize>().unwrap_or(0);
                    }
                }
            }

            while buf.len() < header_end + content_length {
                let n = stream.read(&mut chunk).await.unwrap();
                if n == 0 {
                    break;
                }
                buf.extend_from_slice(&chunk[..n]);
            }
            let body = buf[header_end..header_end + content_length].to_vec();

            let resp = b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 11\r\nConnection: close\r\n\r\n{\"ok\":true}";
            stream.write_all(resp).await.unwrap();
            stream.flush().await.unwrap();
            let _ = stream.shutdown().await;
            let _ = tx.send((request_line, ticket_header, body));
        });

        let ticket = transport::RelayTicket {
            version: transport::RELAY_TICKET_VERSION_V2,
            ticket_id: "tkt_fallback_001".to_string(),
            reservation_id: "rsv_fallback_001".to_string(),
            relay_id: "relay-default".to_string(),
            user_id: "usr_tester".to_string(),
            shared_project_id: "shr_smart_route".to_string(),
            node_id: sender.node_id.clone(),
            max_bps: 10_000_000,
            reserved_bytes: 1_073_741_824,
            remaining_bytes: 1_073_741_824,
            issued_used_bytes: 0,
            expires_at: chrono::Utc::now().timestamp() + 300,
            signature_b64: "mock_ed25519_sig".to_string(),
        };

        let fallback_route = transport::send_envelope_smart(
            Some("127.0.0.1:1"),
            Some(&relay_url),
            Some(&ticket),
            &sealed,
        )
        .await
        .unwrap();
        assert!(
            matches!(
                fallback_route,
                transport::TransportPath::OfficialRelay {
                    relay_url: ref u,
                    bytes_relayed
                } if u == &relay_url && bytes_relayed > 0
            ),
            "expected OfficialRelay fallback route, got {fallback_route:?}"
        );

        let (req_line, ticket_hdr, relayed_body) =
            tokio::time::timeout(std::time::Duration::from_secs(2), rx)
                .await
                .unwrap()
                .unwrap();
        assert!(
            req_line.starts_with("POST /v1/relay/send "),
            "unexpected relay request line: {req_line}"
        );
        let raw_ticket = ticket_hdr.expect("X-Relay-Ticket header must be present");
        assert!(!raw_ticket.is_empty());
        assert_eq!(
            transport::RelayTicket::from_header_b64(&raw_ticket).unwrap(),
            ticket
        );

        let relayed_env: e2ee::SealedEnvelope = serde_json::from_slice(&relayed_body).unwrap();
        assert_eq!(
            e2ee::open_e2ee_payload(&project_key, &relayed_env).unwrap(),
            plaintext
        );

        relay_task.await.unwrap();
    }

    #[test]
    fn iss03_e2ee_bundle_seals_verifies_ed25519_and_rejects_plaintext_tamper_wrong_key() {
        let sender = identity::DeviceIdentity::generate_ephemeral().unwrap();
        let project_key = e2ee::generate_project_e2ee_key().unwrap();
        let wrong_key = e2ee::generate_project_e2ee_key().unwrap();
        let secret_src = b"SENSITIVE_PROPRIETARY_ALGORITHM_998877_TAR_ZST_PAYLOAD";

        let wire = e2ee::seal_e2ee_bundle(
            secret_src,
            &project_key,
            &sender,
            "shr_proj_alpha",
            "xfer_001",
        )
        .unwrap();

        // Must start with magic and contain ZERO plaintext substring
        assert!(wire.starts_with(e2ee::E2EE_BUNDLE_MAGIC));
        assert!(
            !wire
                .windows(b"SENSITIVE_PROPRIETARY".len())
                .any(|w| w == b"SENSITIVE_PROPRIETARY")
        );

        let opened = e2ee::open_e2ee_bundle(&wire, &project_key, "shr_proj_alpha").unwrap();
        assert_eq!(opened.plaintext, secret_src);
        assert_eq!(opened.sender_node_id, sender.node_id);
        assert_eq!(opened.transfer_id, "xfer_001");

        // Plaintext payload without WPME2EE1 envelope MUST be rejected
        assert!(e2ee::open_e2ee_bundle(secret_src, &project_key, "shr_proj_alpha").is_err());

        // Wrong key MUST fail AEAD decryption
        assert!(e2ee::open_e2ee_bundle(&wire, &wrong_key, "shr_proj_alpha").is_err());

        // Swapped shared_project_id MUST be rejected
        assert!(e2ee::open_e2ee_bundle(&wire, &project_key, "shr_proj_beta").is_err());

        // Tampered ciphertext MUST fail Ed25519 signature verification before decryption
        let mut tampered_ct = wire.clone();
        let last_idx = tampered_ct.len() - 1;
        tampered_ct[last_idx] ^= 0xFF;
        assert!(matches!(
            e2ee::open_e2ee_bundle(&tampered_ct, &project_key, "shr_proj_alpha"),
            Err(P2pError::Security(_))
        ));

        // Key hex & base64 roundtrip
        let b64 = e2ee::encode_e2ee_key_b64(&project_key);
        assert_eq!(e2ee::parse_e2ee_key_str(&b64).unwrap(), project_key);
        let hex: String = project_key.iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(e2ee::parse_e2ee_key_str(&hex).unwrap(), project_key);
    }

    #[cfg(unix)]
    #[test]
    fn iss02_sync_bundle_apply_and_diff_block_symlink_escape_writes_and_deletes() {
        use std::os::unix::fs::symlink;

        let g = TempGuard::new("iss02-sync");
        let peer_dir = g.0.join("peer");
        let target_dir = g.0.join("target");
        let outside_dir = g.0.join("outside");
        fs::create_dir_all(peer_dir.join("linked")).unwrap();
        fs::create_dir_all(peer_dir.join("a/b/linked")).unwrap();
        fs::create_dir_all(target_dir.join("a/b")).unwrap();
        fs::create_dir_all(&outside_dir).unwrap();

        let outside_victim = outside_dir.join("victim.txt");
        fs::write(&outside_victim, "KEEP_ME_SAFE").unwrap();

        // Peer packs a bundle writing linked/marker.txt and a/b/linked/file.txt
        fs::write(peer_dir.join("wpmmcc.json"), "{\"project_id\":\"p1\"}\n").unwrap();
        fs::write(peer_dir.join("linked/marker.txt"), "evil write\n").unwrap();
        fs::write(peer_dir.join("a/b/linked/file.txt"), "nested evil\n").unwrap();
        let write_bundle = g.0.join("write-attack.tar.zst");
        sync_bundle::pack_incremental_sync_bundle(&peer_dir, &write_bundle, None).unwrap();

        // Target workspace has pre-existing symlinks pointing outside
        fs::write(target_dir.join("wpmmcc.json"), "{\"project_id\":\"p2\"}\n").unwrap();
        symlink(&outside_dir, target_dir.join("linked")).unwrap();
        symlink(&outside_dir, target_dir.join("a/b/linked")).unwrap();

        // Both diff AND apply MUST fail with Security error and NEVER write outside!
        assert!(matches!(
            chunked::diff_sync_bundle_against_workspace(&target_dir, &write_bundle),
            Err(P2pError::Security(_))
        ));
        assert!(matches!(
            sync_bundle::apply_sync_bundle_safe(&target_dir, &write_bundle),
            Err(P2pError::Security(_))
        ));
        assert!(!outside_dir.join("marker.txt").exists());
        assert!(!outside_dir.join("file.txt").exists());

        // Deletion attack: peer deletes linked/victim.txt relative to base manifest
        let del_peer = g.0.join("del-peer");
        fs::create_dir_all(del_peer.join("linked")).unwrap();
        fs::write(del_peer.join("linked/victim.txt"), "base\n").unwrap();
        let (base_manifest, _) = sync_bundle::build_sync_manifest(&del_peer).unwrap();
        fs::remove_file(del_peer.join("linked/victim.txt")).unwrap();
        let del_bundle = g.0.join("del-attack.tar.zst");
        sync_bundle::pack_incremental_sync_bundle(&del_peer, &del_bundle, Some(&base_manifest))
            .unwrap();

        assert!(matches!(
            sync_bundle::apply_sync_bundle_safe(&target_dir, &del_bundle),
            Err(P2pError::Security(_))
        ));
        assert_eq!(fs::read_to_string(&outside_victim).unwrap(), "KEEP_ME_SAFE");
    }

    #[tokio::test]
    async fn iss04_direct_sync_listener_pushes_and_pulls_e2ee_bundle_without_relay() {
        use std::sync::Arc;

        let sender = identity::DeviceIdentity::generate_ephemeral().unwrap();
        let requester = identity::DeviceIdentity::generate_ephemeral().unwrap();
        let req_node = requester.node_id.clone();
        let req_pub = requester.public_key_b64.clone();
        let verifier: transport::DirectPullMemberVerifier = Arc::new(move |proj, node, _epoch| {
            let req_node = req_node.clone();
            let req_pub = req_pub.clone();
            Box::pin(async move {
                if proj == "shr_direct" && node == req_node {
                    Ok(transport::VerifiedPullMember {
                        public_key_b64: req_pub,
                        current_key_epoch: 1,
                    })
                } else {
                    Err(transport::DirectPullVerifyError::NotMember(
                        "not a member".into(),
                    ))
                }
            })
        });

        let listener = transport::DirectSyncListener::bind_with_auth(
            "127.0.0.1:0",
            None,
            Some(verifier),
        )
        .await
        .unwrap();
        let key = e2ee::generate_project_e2ee_key().unwrap();
        let plain = b"opaque-tar-zst-direct-transfer-bytes";
        let wire = e2ee::seal_e2ee_bundle(plain, &key, &sender, "shr_direct", "xfer_d1").unwrap();

        let hash =
            transport::direct_push_bundle(&listener.addr, "shr_direct", "xfer_d1", 1, &wire)
                .await
                .unwrap();
        assert_eq!(hash, blake3::hash(&wire).to_hex().to_string());

        let inbox = listener.list_inbox("shr_direct").await;
        assert_eq!(inbox.len(), 1);
        assert_eq!(inbox[0].transfer_id, "xfer_d1");
        assert_eq!(inbox[0].sender_node_id, sender.node_id);

        // Legacy unauthenticated PULL MUST be rejected with ERR AUTH_REQUIRED
        let legacy_err = transport::direct_pull_bundle(&listener.addr, "shr_direct", "xfer_d1")
            .await
            .unwrap_err()
            .to_string();
        assert!(legacy_err.contains("AUTH_REQUIRED"), "got: {legacy_err}");

        let pulled = transport::direct_pull_bundle_v2(
            &listener.addr,
            "shr_direct",
            "xfer_d1",
            &requester,
            1,
        )
        .await
        .unwrap();
        let opened = e2ee::open_e2ee_bundle(&pulled, &key, "shr_direct").unwrap();
        assert_eq!(opened.plaintext, plain);
    }

    #[tokio::test]
    async fn r08_direct_sync_listener_rejects_tampered_sig_and_wrong_aead_before_ok() {
        use std::sync::Arc;

        let sender = identity::DeviceIdentity::generate_ephemeral().unwrap();
        let real_key = e2ee::generate_project_e2ee_key().unwrap();
        let wrong_key = e2ee::generate_project_e2ee_key().unwrap();
        let plain = b"authentic-sync-payload";
        let valid_wire =
            e2ee::seal_e2ee_bundle(plain, &real_key, &sender, "shr_r08", "xfer_r08_1").unwrap();

        // 1. Even without local project key, flipping the last byte MUST fail Ed25519 verification before OK!
        let listener_no_key = transport::DirectSyncListener::bind("127.0.0.1:0")
            .await
            .unwrap();
        let mut flipped = valid_wire.clone();
        let last = flipped.len() - 1;
        flipped[last] ^= 0x01;
        let err = transport::direct_push_bundle(
            &listener_no_key.addr,
            "shr_r08",
            "xfer_r08_1",
            1,
            &flipped,
        )
        .await;
        assert!(err.is_err(), "flipped last byte MUST NOT receive OK ACK");
        assert!(
            listener_no_key.list_inbox("shr_r08").await.is_empty(),
            "rejected bundle MUST NOT be stored in inbox"
        );

        // 2. With key_resolver configured, validly-signed bundle using WRONG project E2EE key MUST fail AEAD check!
        let resolver: transport::ProjectKeyResolver = Arc::new(move |proj_id: &str| {
            if proj_id == "shr_r08" {
                Some(real_key)
            } else {
                None
            }
        });
        let listener_with_key =
            transport::DirectSyncListener::bind_with_key_resolver("127.0.0.1:0", Some(resolver))
                .await
                .unwrap();

        let wrong_key_wire =
            e2ee::seal_e2ee_bundle(plain, &wrong_key, &sender, "shr_r08", "xfer_r08_badkey")
                .unwrap();
        let err_aead = transport::direct_push_bundle(
            &listener_with_key.addr,
            "shr_r08",
            "xfer_r08_badkey",
            1,
            &wrong_key_wire,
        )
        .await;
        assert!(err_aead.is_err(), "wrong-key AEAD bundle MUST NOT receive OK ACK");
        assert!(listener_with_key.list_inbox("shr_r08").await.is_empty());

        // 3. Validly signed + matching AEAD key succeeds cleanly!
        let ok_hash = transport::direct_push_bundle(
            &listener_with_key.addr,
            "shr_r08",
            "xfer_r08_1",
            1,
            &valid_wire,
        )
        .await
        .unwrap();
        assert_eq!(ok_hash, blake3::hash(&valid_wire).to_hex().to_string());
        assert_eq!(listener_with_key.list_inbox("shr_r08").await.len(), 1);
    }

    #[test]
    fn s05_incremental_bundle_fails_before_checkpoint_if_omitted_baseline_missing_or_diverged() {
        let g = TempGuard::new("s05-guard");
        let sender = g.0.join("sender");
        let receiver_missing = g.0.join("receiver-missing");
        let receiver_diverged = g.0.join("receiver-diverged");
        let receiver_ok = g.0.join("receiver-ok");
        for dir in [&sender, &receiver_missing, &receiver_diverged, &receiver_ok] {
            fs::create_dir_all(dir.join("src")).unwrap();
            fs::write(dir.join("wpmmcc.json"), "{\"project_id\":\"p\"}\n").unwrap();
        }

        // v1: sender has unchanged.txt + changed.txt
        fs::write(sender.join("src/unchanged.txt"), "base-unchanged\n").unwrap();
        fs::write(sender.join("src/changed.txt"), "v1\n").unwrap();
        let bundle_v1 = g.0.join("v1.tar.zst");
        let (_rep_v1, manifest_v1) =
            sync_bundle::pack_incremental_sync_bundle_with_manifest(&sender, &bundle_v1, None)
                .unwrap();
        assert!(manifest_v1.base_manifest_blake3.is_none());

        // v2: sender modifies ONLY changed.txt -> packs incremental bundle omitting unchanged.txt!
        fs::write(sender.join("src/changed.txt"), "v2\n").unwrap();
        let bundle_v2 = g.0.join("v2.tar.zst");
        let (rep_v2, manifest_v2) = sync_bundle::pack_incremental_sync_bundle_with_manifest(
            &sender,
            &bundle_v2,
            Some(&manifest_v1),
        )
        .unwrap();
        assert_eq!(rep_v2.files_packed, 1);
        assert_eq!(
            manifest_v2.base_manifest_blake3.as_deref(),
            Some(sync_bundle::compute_manifest_blake3(&manifest_v1).as_str())
        );

        // Receiver 1 is missing unchanged.txt -> MUST fail with SYNC_BASELINE_MISMATCH before checkpoint or writes!
        let diff_missing = chunked::diff_sync_bundle_against_workspace(&receiver_missing, &bundle_v2);
        assert!(
            matches!(&diff_missing, Err(P2pError::SyncBundle(m)) if m.contains("SYNC_BASELINE_MISMATCH")),
            "expected SYNC_BASELINE_MISMATCH in diff, got {diff_missing:?}"
        );
        let apply_missing = sync_bundle::apply_sync_bundle_safe(&receiver_missing, &bundle_v2);
        assert!(
            matches!(&apply_missing, Err(P2pError::SyncBundle(m)) if m.contains("SYNC_BASELINE_MISMATCH")),
            "expected SYNC_BASELINE_MISMATCH in apply, got {apply_missing:?}"
        );
        assert!(!receiver_missing.join("src/changed.txt").exists());
        assert!(!receiver_missing.join(".wpmmcc-dev/checkpoints").exists());

        // Receiver 2 has a diverged unchanged.txt -> MUST also fail with SYNC_BASELINE_MISMATCH!
        fs::write(receiver_diverged.join("src/unchanged.txt"), "locally-mutated\n").unwrap();
        let apply_diverged = sync_bundle::apply_sync_bundle_safe(&receiver_diverged, &bundle_v2);
        assert!(
            matches!(&apply_diverged, Err(P2pError::SyncBundle(m)) if m.contains("SYNC_BASELINE_MISMATCH"))
        );
        assert!(!receiver_diverged.join("src/changed.txt").exists());

        // Receiver 3 has exact baseline unchanged.txt (even with CRLF) and matching local baseline -> succeeds cleanly!
        fs::write(receiver_ok.join("src/unchanged.txt"), "base-unchanged\r\n").unwrap();
        fs::write(receiver_ok.join("src/changed.txt"), "v1\n").unwrap();
        let apply_ok = sync_bundle::apply_sync_bundle_with_options(
            &receiver_ok,
            &bundle_v2,
            &sync_bundle::SyncApplyOptions {
                local_base_manifest: Some(manifest_v1),
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(apply_ok.applied_files, vec!["src/changed.txt".to_string()]);
        assert_eq!(
            fs::read_to_string(receiver_ok.join("src/changed.txt")).unwrap(),
            "v2\n"
        );
    }

    #[test]
    fn r03_discover_candidate_direct_addrs_omits_loopback_when_lan_exists() {
        let addrs = transport::discover_candidate_direct_addrs(45123);
        assert!(!addrs.is_empty());
        for addr in &addrs {
            assert!(!addr.starts_with("0.0.0.0:"), "must never advertise 0.0.0.0: {addr}");
        }
        let has_non_loopback = addrs
            .iter()
            .any(|a| !a.starts_with("127.") && !a.starts_with("localhost:"));
        if has_non_loopback {
            assert!(
                !addrs.iter().any(|a| a == "127.0.0.1:45123"),
                "must not advertise loopback when a routable LAN IP exists: {addrs:?}"
            );
        } else {
            assert_eq!(addrs, vec!["127.0.0.1:45123".to_string()]);
        }
    }

    async fn send_raw_pull_line(addr: &str, line: &str) -> String {
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
        let stream = tokio::net::TcpStream::connect(addr).await.unwrap();
        let mut reader = BufReader::new(stream);
        reader.get_mut().write_all(line.as_bytes()).await.unwrap();
        reader.get_mut().flush().await.unwrap();
        let mut reply = String::new();
        reader.read_line(&mut reply).await.unwrap();
        reply.trim().to_string()
    }

    #[tokio::test]
    async fn m03_direct_sync_listener_enforces_pull_v2_auth_and_rejects_legacy_pull() {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

        let sender = identity::DeviceIdentity::generate_ephemeral().unwrap();
        let active_member = identity::DeviceIdentity::generate_ephemeral().unwrap();
        let non_member = identity::DeviceIdentity::generate_ephemeral().unwrap();
        let key = e2ee::generate_project_e2ee_key().unwrap();
        let plain = b"sensitive-direct-sync-payload-m03";
        let wire = e2ee::seal_e2ee_bundle(plain, &key, &sender, "shr_m03", "xfer_m03").unwrap();

        // 1. Listener without member_verifier MUST fail closed on both legacy PULL and PULL_V2.
        let listener_no_auth = transport::DirectSyncListener::bind("127.0.0.1:0")
            .await
            .unwrap();
        listener_no_auth
            .stage_outgoing("shr_m03", "xfer_m03", wire.clone(), 1, None)
            .await;
        let legacy_err =
            transport::direct_pull_bundle(&listener_no_auth.addr, "shr_m03", "xfer_m03")
                .await
                .unwrap_err()
                .to_string();
        assert!(legacy_err.contains("AUTH_REQUIRED"), "got: {legacy_err}");
        let no_auth_v2 = transport::direct_pull_bundle_v2(
            &listener_no_auth.addr,
            "shr_m03",
            "xfer_m03",
            &active_member,
            1,
        )
        .await
        .unwrap_err()
        .to_string();
        assert!(no_auth_v2.contains("AUTH_REQUIRED"), "got: {no_auth_v2}");

        // 2. Listener with member_verifier enforcing active member + key_epoch + skew + replay + sig.
        let server_epoch = Arc::new(AtomicU64::new(2));
        let verifier_down = Arc::new(AtomicBool::new(false));
        let spoof_wrong_pubkey = Arc::new(AtomicBool::new(false));
        let member_node = active_member.node_id.clone();
        let member_pub = active_member.public_key_b64.clone();
        let other_pub = non_member.public_key_b64.clone();

        let epoch_ref = server_epoch.clone();
        let down_ref = verifier_down.clone();
        let spoof_ref = spoof_wrong_pubkey.clone();
        let verifier: transport::DirectPullMemberVerifier = Arc::new(move |proj, node, _epoch| {
            let member_node = member_node.clone();
            let member_pub = member_pub.clone();
            let other_pub = other_pub.clone();
            let epoch_ref = epoch_ref.clone();
            let down_ref = down_ref.clone();
            let spoof_ref = spoof_ref.clone();
            Box::pin(async move {
                if down_ref.load(Ordering::SeqCst) {
                    return Err(transport::DirectPullVerifyError::Unavailable(
                        "cloud unreachable and cache expired".into(),
                    ));
                }
                if proj == "shr_m03" && node == member_node {
                    let pk = if spoof_ref.load(Ordering::SeqCst) {
                        other_pub
                    } else {
                        member_pub
                    };
                    Ok(transport::VerifiedPullMember {
                        public_key_b64: pk,
                        current_key_epoch: epoch_ref.load(Ordering::SeqCst),
                    })
                } else {
                    Err(transport::DirectPullVerifyError::NotMember(
                        "not an active project member".into(),
                    ))
                }
            })
        });

        let listener =
            transport::DirectSyncListener::bind_with_auth("127.0.0.1:0", None, Some(verifier))
                .await
                .unwrap();
        listener
            .stage_outgoing("shr_m03", "xfer_m03", wire.clone(), 1, None)
            .await;

        // 2a) Legacy PULL -> ERR AUTH_REQUIRED
        let r_legacy = send_raw_pull_line(&listener.addr, "PULL shr_m03 xfer_m03\n").await;
        assert_eq!(r_legacy, "ERR AUTH_REQUIRED");

        // 2b) Non-member / removed member -> ERR NOT_MEMBER
        let err_non = transport::direct_pull_bundle_v2(
            &listener.addr,
            "shr_m03",
            "xfer_m03",
            &non_member,
            2,
        )
        .await
        .unwrap_err()
        .to_string();
        assert!(err_non.contains("NOT_MEMBER"), "got: {err_non}");

        // 2c) Verifier unavailable -> ERR AUTH_UNAVAILABLE
        verifier_down.store(true, Ordering::SeqCst);
        let err_unavail = transport::direct_pull_bundle_v2(
            &listener.addr,
            "shr_m03",
            "xfer_m03",
            &active_member,
            2,
        )
        .await
        .unwrap_err()
        .to_string();
        assert!(err_unavail.contains("AUTH_UNAVAILABLE"), "got: {err_unavail}");
        verifier_down.store(false, Ordering::SeqCst);

        // 2d) Stale key_epoch -> ERR STALE_EPOCH
        let err_epoch = transport::direct_pull_bundle_v2(
            &listener.addr,
            "shr_m03",
            "xfer_m03",
            &active_member,
            1,
        )
        .await
        .unwrap_err()
        .to_string();
        assert!(err_epoch.contains("STALE_EPOCH"), "got: {err_epoch}");

        // 2e) Mismatched node_id/pubkey -> ERR AUTH_FAILED
        spoof_wrong_pubkey.store(true, Ordering::SeqCst);
        let err_mismatch = transport::direct_pull_bundle_v2(
            &listener.addr,
            "shr_m03",
            "xfer_m03",
            &active_member,
            2,
        )
        .await
        .unwrap_err()
        .to_string();
        assert!(err_mismatch.contains("AUTH_FAILED"), "got: {err_mismatch}");
        spoof_wrong_pubkey.store(false, Ordering::SeqCst);

        // 2f) Timestamp skew (+/- 61s) -> ERR TIMESTAMP_EXPIRED
        let now = chrono::Utc::now().timestamp();
        for skewed_ts in [now - 61, now + 61] {
            let nonce = Uuid::new_v4().simple().to_string();
            let msg = transport::direct_pull_signing_message(
                "shr_m03",
                "xfer_m03",
                &active_member.node_id,
                2,
                skewed_ts,
                &nonce,
            );
            let sig = B64.encode(active_member.sign(msg.as_bytes()));
            let line = format!(
                "PULL_V2 shr_m03 xfer_m03 {} 2 {skewed_ts} {nonce} {sig}\n",
                active_member.node_id
            );
            assert_eq!(
                send_raw_pull_line(&listener.addr, &line).await,
                "ERR TIMESTAMP_EXPIRED"
            );
        }

        // 2g) Tampered signature with fresh nonce MUST fail AUTH_FAILED and MUST NOT pollute nonce cache!
        let fixed_nonce = Uuid::new_v4().simple().to_string();
        let valid_msg = transport::direct_pull_signing_message(
            "shr_m03",
            "xfer_m03",
            &active_member.node_id,
            2,
            now,
            &fixed_nonce,
        );
        let bad_sig = B64.encode(non_member.sign(valid_msg.as_bytes()));
        let tampered_line = format!(
            "PULL_V2 shr_m03 xfer_m03 {} 2 {now} {fixed_nonce} {bad_sig}\n",
            active_member.node_id
        );
        assert_eq!(
            send_raw_pull_line(&listener.addr, &tampered_line).await,
            "ERR AUTH_FAILED"
        );

        // 2h) Valid request with that SAME nonce succeeds once, and exact raw replay fails REPLAY_DETECTED!
        let valid_sig = B64.encode(active_member.sign(valid_msg.as_bytes()));
        let valid_line = format!(
            "PULL_V2 shr_m03 xfer_m03 {} 2 {now} {fixed_nonce} {valid_sig}\n",
            active_member.node_id
        );
        let first_reply = send_raw_pull_line(&listener.addr, &valid_line).await;
        assert!(
            first_reply.starts_with(&format!("OK {}", wire.len())),
            "valid PULL_V2 with unpolluted nonce should succeed, got: {first_reply}"
        );
        let replay_reply = send_raw_pull_line(&listener.addr, &valid_line).await;
        assert_eq!(replay_reply, "ERR REPLAY_DETECTED");

        // 2i) High-level direct_pull_bundle_v2 succeeds and E2EE decrypts plaintext cleanly!
        let pulled = transport::direct_pull_bundle_v2(
            &listener.addr,
            "shr_m03",
            "xfer_m03",
            &active_member,
            2,
        )
        .await
        .unwrap();
        let opened = e2ee::open_e2ee_bundle(&pulled, &key, "shr_m03").unwrap();
        assert_eq!(opened.plaintext, plain);
    }

    #[tokio::test]
    async fn m03_direct_pull_v2_rejects_extreme_i64_timestamps_without_overflow() {
        use std::sync::Arc;

        let member = identity::DeviceIdentity::generate_ephemeral().unwrap();
        let member_node = member.node_id.clone();
        let member_pub = member.public_key_b64.clone();
        let verifier: transport::DirectPullMemberVerifier = Arc::new(move |proj, node, _epoch| {
            let member_node = member_node.clone();
            let member_pub = member_pub.clone();
            Box::pin(async move {
                if proj == "shr_m03_ts" && node == member_node {
                    Ok(transport::VerifiedPullMember {
                        public_key_b64: member_pub,
                        current_key_epoch: 1,
                    })
                } else {
                    Err(transport::DirectPullVerifyError::NotMember(
                        "not member".into(),
                    ))
                }
            })
        });

        let listener =
            transport::DirectSyncListener::bind_with_auth("127.0.0.1:0", None, Some(verifier))
                .await
                .unwrap();

        let now = chrono::Utc::now().timestamp();
        for extreme_ts in [i64::MIN, i64::MAX, now ^ (1i64 << 63)] {
            let nonce = Uuid::new_v4().simple().to_string();
            let msg = transport::direct_pull_signing_message(
                "shr_m03_ts",
                "xfer_m03_ts",
                &member.node_id,
                1,
                extreme_ts,
                &nonce,
            );
            let sig = B64.encode(member.sign(msg.as_bytes()));
            let line = format!(
                "PULL_V2 shr_m03_ts xfer_m03_ts {} 1 {extreme_ts} {nonce} {sig}\n",
                member.node_id
            );
            let reply = send_raw_pull_line(&listener.addr, &line).await;
            assert_eq!(
                reply, "ERR TIMESTAMP_EXPIRED",
                "extreme ts={extreme_ts} must cleanly return ERR TIMESTAMP_EXPIRED without overflow/panic"
            );
        }
    }

    #[test]
    fn sync_conflict_preserves_local_diverged_file_and_writes_conflict_copy() {
        let g = TempGuard::new("conflict-preserve");
        let peer_a = g.0.join("peer_a");
        let peer_b = g.0.join("peer_b");
        for dir in [&peer_a, &peer_b] {
            fs::create_dir_all(dir.join("src")).unwrap();
            fs::write(dir.join("wpmmcc.json"), "{\"project_id\":\"p1\"}\n").unwrap();
            fs::write(dir.join("src/a.txt"), "base-a\n").unwrap();
            fs::write(dir.join("src/b.txt"), "base-b\n").unwrap();
            fs::write(dir.join("src/del_dirty.txt"), "base-del-dirty\n").unwrap();
            fs::write(dir.join("src/del_clean.txt"), "base-del-clean\n").unwrap();
        }

        // Base v1 manifest shared by both peers
        let bundle_v1 = g.0.join("v1.tar.zst");
        let (_rep_v1, base_manifest) =
            sync_bundle::pack_incremental_sync_bundle_with_manifest(&peer_a, &bundle_v1, None)
                .unwrap();

        // Peer B locally diverges on a.txt and del_dirty.txt (leaves b.txt and del_clean.txt untouched)
        fs::write(peer_b.join("src/a.txt"), "peer-b-local-edit\n").unwrap();
        fs::write(peer_b.join("src/del_dirty.txt"), "peer-b-modified-keep-me\n").unwrap();

        // Peer A edits a.txt & b.txt, and deletes del_dirty.txt & del_clean.txt
        fs::write(peer_a.join("src/a.txt"), "peer-a-remote-edit\n").unwrap();
        fs::write(peer_a.join("src/b.txt"), "peer-a-fast-forward-b\n").unwrap();
        fs::remove_file(peer_a.join("src/del_dirty.txt")).unwrap();
        fs::remove_file(peer_a.join("src/del_clean.txt")).unwrap();

        let bundle_v2 = g.0.join("v2.tar.zst");
        let (_rep_v2, _) = sync_bundle::pack_incremental_sync_bundle_with_manifest(
            &peer_a,
            &bundle_v2,
            Some(&base_manifest),
        )
        .unwrap();

        let opts = sync_bundle::SyncApplyOptions {
            local_base_manifest: Some(base_manifest.clone()),
            conflict_node_id: Some("nd_peerA".to_string()),
            preserve_unbased_conflicts: true,
            bounds: sync_bundle::SyncBoundsConfig::default(),
        };

        // Dry-run diff marks a.txt & del_dirty.txt as conflict=true, b.txt & del_clean.txt as conflict=false
        let diff = chunked::diff_sync_bundle_against_workspace_with_options(&peer_b, &bundle_v2, &opts)
            .unwrap();
        assert_eq!(diff.conflict_count, 2, "diff={diff:?}");
        let b_entry = diff.entries.iter().find(|e| e.path == "src/b.txt").unwrap();
        assert!(!b_entry.conflict);

        let report =
            sync_bundle::apply_sync_bundle_with_options(&peer_b, &bundle_v2, &opts).unwrap();
        // Peer B's local a.txt preserved; incoming written to .sync-conflict-nd_peerA
        assert_eq!(
            fs::read_to_string(peer_b.join("src/a.txt")).unwrap(),
            "peer-b-local-edit\n"
        );
        assert_eq!(
            fs::read_to_string(peer_b.join("src/a.txt.sync-conflict-nd_peerA")).unwrap(),
            "peer-a-remote-edit\n"
        );
        // Clean fast-forward applied
        assert_eq!(
            fs::read_to_string(peer_b.join("src/b.txt")).unwrap(),
            "peer-a-fast-forward-b\n"
        );
        // Clean delete applied, dirty delete preserved
        assert!(!peer_b.join("src/del_clean.txt").exists());
        assert_eq!(
            fs::read_to_string(peer_b.join("src/del_dirty.txt")).unwrap(),
            "peer-b-modified-keep-me\n"
        );
        assert!(report.conflict_files.contains(&"src/a.txt".to_string()));
        assert!(report.conflict_files.contains(&"src/del_dirty.txt".to_string()));
        assert!(
            report
                .conflict_copies
                .iter()
                .any(|c| c.path == "src/a.txt"
                    && c.conflict_copy_path.as_deref() == Some("src/a.txt.sync-conflict-nd_peerA"))
        );
        assert!(
            report
                .conflict_copies
                .iter()
                .any(|c| c.path == "src/del_dirty.txt"
                    && c.conflict_copy_path.is_none()
                    && c.reason == "local_modified_vs_remote_delete")
        );
    }

    #[test]
    fn sync_bounds_reject_oversized_file_and_bundle_early_and_stream_crlf_across_chunks() {
        let g = TempGuard::new("bounds-stream");
        let src = g.0.join("src_ws");
        let dst = g.0.join("dst_ws");
        fs::create_dir_all(src.join("data")).unwrap();
        fs::create_dir_all(&dst).unwrap();
        fs::write(src.join("wpmmcc.json"), "{\"project_id\":\"p1\"}\n").unwrap();
        fs::write(dst.join("wpmmcc.json"), "{\"project_id\":\"p1\"}\n").unwrap();

        // Construct a file > 64 KiB with CRLF split across chunk boundaries and multi-byte UTF-8
        let mut big_crlf = String::new();
        for idx in 0..4000 {
            big_crlf.push_str(&format!("行{idx:04}: 中文UTF8边界测试-payload-1234567890\r\n"));
        }
        fs::write(src.join("data/big.txt"), big_crlf.as_bytes()).unwrap();

        // Tight max_file_bytes rejects before reading full file
        let too_small_file = sync_bundle::SyncBoundsConfig {
            max_file_bytes: 1024,
            ..sync_bundle::SyncBoundsConfig::default()
        };
        let err_pack = sync_bundle::pack_incremental_sync_bundle_with_options(
            &src,
            &g.0.join("fail.tar.zst"),
            None,
            too_small_file,
        )
        .unwrap_err();
        assert!(
            err_pack.to_string().contains("SYNC_FILE_TOO_LARGE"),
            "err={err_pack}"
        );

        // Stream pack with small stream_chunk_bytes (4096) to force multi-chunk UTF-8 + CRLF boundary normalization
        let stream_bounds = sync_bundle::SyncBoundsConfig {
            max_file_bytes: 2 * 1024 * 1024,
            max_bundle_bytes: 2 * 1024 * 1024,
            max_uncompressed_total_bytes: 4 * 1024 * 1024,
            max_metadata_json_bytes: 1024 * 1024,
            stream_chunk_bytes: 4096,
        };
        let bundle = g.0.join("ok.tar.zst");
        let (pack_rep, _) = sync_bundle::pack_incremental_sync_bundle_with_options(
            &src,
            &bundle,
            None,
            stream_bounds,
        )
        .unwrap();
        assert_eq!(pack_rep.lf_normalized_files, 1);

        // Tight max_bundle_bytes rejects on apply BEFORE opening archive
        let tiny_bundle_opts = sync_bundle::SyncApplyOptions {
            bounds: sync_bundle::SyncBoundsConfig {
                max_bundle_bytes: 32,
                ..stream_bounds
            },
            ..sync_bundle::SyncApplyOptions::default()
        };
        let err_apply =
            sync_bundle::apply_sync_bundle_with_options(&dst, &bundle, &tiny_bundle_opts)
                .unwrap_err();
        assert!(
            err_apply.to_string().contains("SYNC_BUNDLE_TOO_LARGE"),
            "err={err_apply}"
        );
        assert!(!dst.join("data/big.txt").exists());

        // Apply with streaming bounds succeeds and writes LF-normalized UTF-8 content
        let ok_opts = sync_bundle::SyncApplyOptions {
            bounds: stream_bounds,
            ..sync_bundle::SyncApplyOptions::default()
        };
        let apply_rep = sync_bundle::apply_sync_bundle_with_options(&dst, &bundle, &ok_opts).unwrap();
        assert!(apply_rep.applied_files.contains(&"data/big.txt".to_string()));
        let applied_text = fs::read_to_string(dst.join("data/big.txt")).unwrap();
        assert_eq!(applied_text, big_crlf.replace("\r\n", "\n"));
    }

    #[tokio::test]
    async fn transport_rejects_oversized_push_and_pull_early_with_bundle_too_large() {
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

        let listener =
            transport::DirectSyncListener::bind_with_limits("127.0.0.1:0", None, None, 1024)
                .await
                .unwrap();

        // Client claiming 10 GiB PUSH without allocating on server must get ERR BUNDLE_TOO_LARGE immediately
        let stream = tokio::net::TcpStream::connect(&listener.addr).await.unwrap();
        let mut reader = BufReader::new(stream);
        reader
            .get_mut()
            .write_all(b"PUSH shr_big xfer_big 1 10737418240\n")
            .await
            .unwrap();
        reader.get_mut().flush().await.unwrap();
        let mut reply = String::new();
        reader.read_line(&mut reply).await.unwrap();
        assert_eq!(reply.trim(), "ERR BUNDLE_TOO_LARGE");

        // Client helper enforces max_bundle_bytes before connecting
        let err = transport::direct_push_bundle_with_limit(
            &listener.addr,
            "shr_big",
            "xfer_big",
            1,
            &vec![1u8; 2048],
            1024,
        )
        .await
        .unwrap_err();
        assert!(err.to_string().contains("SYNC_BUNDLE_TOO_LARGE"));
    }

    #[test]
    fn r14_unbased_sync_preserves_conflicts_and_selective_baseline_survives_two_rounds() {
        let g = TempGuard::new("r14-two-rounds");
        let sender = g.0.join("sender");
        let receiver = g.0.join("receiver");
        fs::create_dir_all(sender.join("src")).unwrap();
        fs::create_dir_all(receiver.join("src")).unwrap();

        // Receiver has an unbased divergent `src/shared.txt` and no `src/clean.txt`.
        fs::write(receiver.join("src/shared.txt"), "receiver-local-edit\n").unwrap();

        // Round 1: sender packs both `src/shared.txt` (divergent) and `src/clean.txt` (new).
        fs::write(sender.join("src/shared.txt"), "sender-v1\n").unwrap();
        fs::write(sender.join("src/clean.txt"), "clean-v1\n").unwrap();
        let bundle1 = g.0.join("r1.tar.zst");
        let (_, manifest1) =
            sync_bundle::pack_incremental_sync_bundle_with_manifest(&sender, &bundle1, None)
                .unwrap();

        let opts1 = sync_bundle::SyncApplyOptions {
            local_base_manifest: None,
            conflict_node_id: Some("peerA".into()),
            ..Default::default()
        };
        assert!(opts1.preserve_unbased_conflicts);
        let rep1 = sync_bundle::apply_sync_bundle_with_options(&receiver, &bundle1, &opts1).unwrap();
        assert_eq!(rep1.conflict_files, vec!["src/shared.txt".to_string()]);
        assert_eq!(rep1.applied_files, vec!["src/clean.txt".to_string()]);
        assert_eq!(
            fs::read_to_string(receiver.join("src/shared.txt")).unwrap(),
            "receiver-local-edit\n"
        );
        assert_eq!(
            fs::read_to_string(receiver.join("src/shared.txt.sync-conflict-peerA")).unwrap(),
            "sender-v1\n"
        );
        assert_eq!(
            fs::read_to_string(receiver.join("src/clean.txt")).unwrap(),
            "clean-v1\n"
        );

        // Selective baseline MUST record ONLY `src/clean.txt`, NOT unresolved `src/shared.txt`!
        let base1 = sync_bundle::advance_sync_baseline_selective(None, &manifest1, &rep1);
        assert!(base1.files.contains_key("src/clean.txt"));
        assert!(!base1.files.contains_key("src/shared.txt"));

        // Round 2: sender updates BOTH files and packs with causal lineage from `base1` while `src/shared.txt` is still unresolved.
        fs::write(sender.join("src/shared.txt"), "sender-v2\n").unwrap();
        fs::write(sender.join("src/clean.txt"), "clean-v2\n").unwrap();
        let bundle2 = g.0.join("r2.tar.zst");
        let (_, manifest2) =
            sync_bundle::pack_incremental_sync_bundle_with_manifest(&sender, &bundle2, Some(&base1))
                .unwrap();

        let opts2 = sync_bundle::SyncApplyOptions {
            local_base_manifest: Some(base1.clone()),
            conflict_node_id: Some("peerA".into()),
            ..Default::default()
        };
        let rep2 = sync_bundle::apply_sync_bundle_with_options(&receiver, &bundle2, &opts2).unwrap();
        assert_eq!(rep2.conflict_files, vec!["src/shared.txt".to_string()]);
        assert_eq!(rep2.applied_files, vec!["src/clean.txt".to_string()]);
        assert_eq!(
            fs::read_to_string(receiver.join("src/shared.txt")).unwrap(),
            "receiver-local-edit\n"
        );
        assert_eq!(
            fs::read_to_string(receiver.join("src/shared.txt.sync-conflict-peerA-2")).unwrap(),
            "sender-v2\n"
        );
        assert_eq!(
            fs::read_to_string(receiver.join("src/clean.txt")).unwrap(),
            "clean-v2\n"
        );

        let base2 = sync_bundle::advance_sync_baseline_selective(Some(&base1), &manifest2, &rep2);
        assert_eq!(
            base2.files.get("src/clean.txt").map(|e| e.blake3.as_str()),
            manifest2.files.get("src/clean.txt").map(|e| e.blake3.as_str())
        );
        assert!(!base2.files.contains_key("src/shared.txt"));
    }

    #[test]
    fn i01_receiver_enforces_causal_lineage_blocking_rollback_overwrite() {
        let g = TempGuard::new("i01-lineage");
        let alice = g.0.join("alice");
        let bob = g.0.join("bob");
        fs::create_dir_all(alice.join("src")).unwrap();
        fs::create_dir_all(bob.join("src")).unwrap();

        // Both Alice and Bob synced at v1
        fs::write(alice.join("src/app.txt"), "v1-latest\n").unwrap();
        fs::write(bob.join("src/app.txt"), "v1-latest\n").unwrap();
        let (alice_base, _) = sync_bundle::build_sync_manifest(&alice).unwrap();

        // Bob rolls back locally to v0 and packs an unbased (or differently-based) bundle
        fs::write(bob.join("src/app.txt"), "v0-rolled-back\n").unwrap();
        let (bob_stale_base, _) = sync_bundle::build_sync_manifest(&bob).unwrap();

        // Case 1: unbased bundle (`base_manifest_blake3 == None`)
        let unbased_bundle = g.0.join("bob-unbased.tar.zst");
        sync_bundle::pack_incremental_sync_bundle(&bob, &unbased_bundle, None).unwrap();

        let opts = sync_bundle::SyncApplyOptions {
            local_base_manifest: Some(alice_base.clone()),
            conflict_node_id: Some("bob".into()),
            preserve_unbased_conflicts: true,
            ..Default::default()
        };
        let diff1 =
            chunked::diff_sync_bundle_against_workspace_with_options(&alice, &unbased_bundle, &opts)
                .unwrap();
        assert_eq!(diff1.conflict_count, 1);

        let rep1 = sync_bundle::apply_sync_bundle_with_options(&alice, &unbased_bundle, &opts).unwrap();
        assert!(rep1.conflict_files.contains(&"src/app.txt".to_string()));
        assert_eq!(
            fs::read_to_string(alice.join("src/app.txt")).unwrap(),
            "v1-latest\n",
            "Alice's v1 MUST NOT be silently overwritten by Bob's rolled-back bundle!"
        );
        assert_eq!(
            fs::read_to_string(alice.join("src/app.txt.sync-conflict-bob")).unwrap(),
            "v0-rolled-back\n"
        );

        // Case 2: differently-based bundle (`base_manifest_blake3 != hash(alice_base)`)
        fs::write(bob.join("src/app.txt"), "v0-edit-after-rollback\n").unwrap();
        let mismatched_bundle = g.0.join("bob-mismatched.tar.zst");
        sync_bundle::pack_incremental_sync_bundle(&bob, &mismatched_bundle, Some(&bob_stale_base))
            .unwrap();
        let rep2 =
            sync_bundle::apply_sync_bundle_with_options(&alice, &mismatched_bundle, &opts).unwrap();
        assert!(rep2.conflict_files.contains(&"src/app.txt".to_string()));
        assert_eq!(
            fs::read_to_string(alice.join("src/app.txt")).unwrap(),
            "v1-latest\n"
        );
    }

    #[test]
    fn f02_n03_local_delete_preserved_on_unchanged_and_conflicts_on_remote_modify_with_selective_baseline()
    {
        let g = TempGuard::new("f02-n03");
        let alice = g.0.join("alice");
        let bob = g.0.join("bob");
        for dir in [&alice, &bob] {
            fs::create_dir_all(dir.join("src")).unwrap();
            fs::write(dir.join("src/keep_del.txt"), "base-keep-del\n").unwrap();
            fs::write(dir.join("src/mod_del.txt"), "base-mod-del\n").unwrap();
            fs::write(dir.join("src/same.txt"), "base-same\n").unwrap();
        }
        let (base, _) = sync_bundle::build_sync_manifest(&alice).unwrap();

        // Bob locally deletes both keep_del.txt and mod_del.txt
        fs::remove_file(bob.join("src/keep_del.txt")).unwrap();
        fs::remove_file(bob.join("src/mod_del.txt")).unwrap();

        // Alice modifies ONLY mod_del.txt and packs a full-content bundle with base lineage
        fs::write(alice.join("src/mod_del.txt"), "alice-modified\n").unwrap();
        let bundle = g.0.join("alice-full.tar.zst");
        let (_, inc_manifest) = sync_bundle::pack_sync_bundle_with_options(
            &alice,
            &bundle,
            &sync_bundle::SyncPackOptions {
                include_all_files: true,
                tombstone_base: Some(&base),
                tombstones: &[],
                bounds: sync_bundle::SyncBoundsConfig::default(),
            },
        )
        .unwrap();

        let opts = sync_bundle::SyncApplyOptions {
            local_base_manifest: Some(base.clone()),
            conflict_node_id: Some("alice".into()),
            ..Default::default()
        };
        let diff = chunked::diff_sync_bundle_against_workspace_with_options(&bob, &bundle, &opts)
            .unwrap();
        assert_eq!(diff.conflict_count, 1);
        assert!(diff.entries.iter().any(|e| e.path == "src/mod_del.txt" && e.conflict));
        assert!(!diff.entries.iter().any(|e| e.path == "src/keep_del.txt"));

        let rep = sync_bundle::apply_sync_bundle_with_options(&bob, &bundle, &opts).unwrap();
        // keep_del.txt stays deleted (NOT resurrected!)
        assert!(!bob.join("src/keep_del.txt").exists());
        // mod_del.txt stays deleted, conflict copy holds Alice's edit!
        assert!(!bob.join("src/mod_del.txt").exists());
        assert_eq!(
            fs::read_to_string(bob.join("src/mod_del.txt.sync-conflict-alice")).unwrap(),
            "alice-modified\n"
        );
        assert!(rep.conflict_files.contains(&"src/mod_del.txt".to_string()));
        assert!(rep.verified_identical_files.contains(&"src/same.txt".to_string()));

        // N-03: Selective baseline updates verified_identical_files without overwriting/re-inserting conflicted or deleted paths!
        let mut stale_base = base.clone();
        stale_base.files.get_mut("src/same.txt").unwrap().blake3 = "stale_hash".to_string();
        let next = sync_bundle::advance_sync_baseline_selective(Some(&stale_base), &inc_manifest, &rep);
        assert_eq!(
            next.files.get("src/same.txt").map(|e| e.blake3.as_str()),
            inc_manifest.files.get("src/same.txt").map(|e| e.blake3.as_str()),
            "verified_identical_files must refresh stale baseline entry"
        );
        // keep_del.txt keeps its prior base entry (never dropped or modified), so Bob's next push propagates deletion!
        assert_eq!(
            next.files.get("src/keep_del.txt").map(|e| e.blake3.as_str()),
            base.files.get("src/keep_del.txt").map(|e| e.blake3.as_str())
        );
    }

    #[test]
    fn f03_full_fallback_bundle_with_bounded_tombstones_propagates_deletes_to_lagging_peer() {
        let g = TempGuard::new("f03-tombstones");
        let alice = g.0.join("alice");
        let bob = g.0.join("bob");
        for dir in [&alice, &bob] {
            fs::create_dir_all(dir.join("src")).unwrap();
            fs::write(dir.join("src/live.txt"), "v1\n").unwrap();
            fs::write(dir.join("src/obsolete.txt"), "delete-me\n").unwrap();
        }
        let (v1_base, _) = sync_bundle::build_sync_manifest(&alice).unwrap();

        // Alice deletes obsolete.txt in v2 and updates live.txt in v3 (so Bob at v1 is lagging!)
        fs::remove_file(alice.join("src/obsolete.txt")).unwrap();
        let (v2_base, _) = sync_bundle::build_sync_manifest(&alice).unwrap();
        let present_v2: std::collections::BTreeSet<String> =
            v2_base.files.keys().cloned().collect();
        let tomb_log_path = g.0.join("tombstones.json");
        let tombs = sync_bundle::update_tombstone_log(
            &[],
            &v1_base,
            &["src/obsolete.txt".to_string()],
            &present_v2,
        );
        sync_bundle::save_tombstone_log(&tomb_log_path, &tombs).unwrap();
        let loaded_tombs = sync_bundle::load_tombstone_log(&tomb_log_path);
        assert_eq!(loaded_tombs.len(), 1);

        // Alice makes another edit so v2_base != v1_base, then packs full fallback bundle with tombstones
        fs::write(alice.join("src/live.txt"), "v3\n").unwrap();
        let full_bundle = g.0.join("full-with-tombs.tar.zst");
        let (pack_rep, _) = sync_bundle::pack_sync_bundle_with_options(
            &alice,
            &full_bundle,
            &sync_bundle::SyncPackOptions {
                include_all_files: true,
                tombstone_base: Some(&v2_base),
                tombstones: &loaded_tombs,
                bounds: sync_bundle::SyncBoundsConfig::default(),
            },
        )
        .unwrap();
        assert_eq!(pack_rep.deleted_count, 1);

        // Lagging Bob applies with v1_base -> tombstone digest matches obsolete.txt, so it IS cleanly deleted!
        let apply_rep = sync_bundle::apply_sync_bundle_with_options(
            &bob,
            &full_bundle,
            &sync_bundle::SyncApplyOptions {
                local_base_manifest: Some(v1_base),
                conflict_node_id: Some("alice".into()),
                ..Default::default()
            },
        )
        .unwrap();
        assert!(!bob.join("src/obsolete.txt").exists());
        assert!(apply_rep.deleted_files.contains(&"src/obsolete.txt".to_string()));
        // live.txt has lineage mismatch (v1 vs v2), so Bob keeps v1 + gets conflict copy safely!
        assert!(apply_rep.conflict_files.contains(&"src/live.txt".to_string()));

        // Verify tombstone log caps cleanly at MAX_SYNC_TOMBSTONES (500)
        let mut huge = Vec::new();
        for i in 0..600 {
            huge.push(sync_bundle::TombstoneEntry {
                path: format!("f{i}.txt"),
                deleted_from_blake3: "abc".into(),
                deleted_at: "2026-01-01T00:00:00Z".into(),
            });
        }
        sync_bundle::save_tombstone_log(&tomb_log_path, &huge).unwrap();
        assert_eq!(
            sync_bundle::load_tombstone_log(&tomb_log_path).len(),
            sync_bundle::MAX_SYNC_TOMBSTONES
        );
    }

    #[test]
    fn g01_h03_syncignore_moves_files_to_untracked_never_deleting_peer_files() {
        let g = TempGuard::new("g01-h03");
        let alice = g.0.join("alice");
        let bob = g.0.join("bob");
        for dir in [&alice, &bob] {
            fs::create_dir_all(dir.join("data")).unwrap();
            fs::write(dir.join("data/local.cache"), "precious-local-cache\n").unwrap();
            fs::write(dir.join("src.txt"), "v1\n").unwrap();
        }
        let (base, _) = sync_bundle::build_sync_manifest(&alice).unwrap();

        // Alice adds `*.cache` to `.syncignore` (file STILL exists on disk!)
        fs::write(alice.join(".syncignore"), "*.cache\n").unwrap();
        let bundle = g.0.join("ignore-update.tar.zst");
        let (pack, inc_manifest) =
            sync_bundle::pack_incremental_sync_bundle_with_manifest(&alice, &bundle, Some(&base))
                .unwrap();
        assert_eq!(
            pack.deleted_count, 0,
            "newly .syncignore-d file must go to untracked.json, NEVER deleted.json"
        );

        let rep = sync_bundle::apply_sync_bundle_with_options(
            &bob,
            &bundle,
            &sync_bundle::SyncApplyOptions {
                local_base_manifest: Some(base.clone()),
                ..Default::default()
            },
        )
        .unwrap();
        assert!(rep.deleted_files.is_empty());
        assert!(rep.untracked_files.contains(&"data/local.cache".to_string()));
        assert_eq!(
            fs::read_to_string(bob.join("data/local.cache")).unwrap(),
            "precious-local-cache\n",
            "Bob's local file must NOT be deleted when newly ignored"
        );

        // Baseline drops untracked file so Alice and Bob converge to identical manifest BLAKE3!
        let bob_next = sync_bundle::advance_sync_baseline_selective(Some(&base), &inc_manifest, &rep);
        assert!(!bob_next.files.contains_key("data/local.cache"));
        assert_eq!(
            sync_bundle::compute_manifest_blake3(&bob_next),
            sync_bundle::compute_manifest_blake3(&inc_manifest)
        );

        // Receiver's own local `.syncignore` also protects ignored files from overwrite!
        fs::write(bob.join(".syncignore"), "*.cache\nsecret_local.txt\n").unwrap();
        fs::write(bob.join("secret_local.txt"), "bob-private-local\n").unwrap();
        fs::write(alice.join("secret_local.txt"), "alice-overwrite-attempt\n").unwrap();
        let b2 = g.0.join("b2.tar.zst");
        sync_bundle::pack_incremental_sync_bundle(&alice, &b2, Some(&inc_manifest)).unwrap();
        let rep2 = sync_bundle::apply_sync_bundle_with_options(
            &bob,
            &b2,
            &sync_bundle::SyncApplyOptions {
                local_base_manifest: Some(bob_next),
                ..Default::default()
            },
        )
        .unwrap();
        assert!(rep2.untracked_files.contains(&"secret_local.txt".to_string()));
        assert_eq!(
            fs::read_to_string(bob.join("secret_local.txt")).unwrap(),
            "bob-private-local\n"
        );
    }

    #[test]
    fn h01_case_only_rename_unchanged_and_modified_succeeds_and_dual_case_bundle_rejected() {
        let g = TempGuard::new("h01-case");
        let alice = g.0.join("alice");
        let bob = g.0.join("bob");
        for dir in [&alice, &bob] {
            fs::create_dir_all(dir.join("src")).unwrap();
            fs::write(dir.join("src/App.ts"), "export const x = 1;\n").unwrap();
            fs::write(dir.join("src/Util.ts"), "export const u = 1;\n").unwrap();
        }
        let (base, _) = sync_bundle::build_sync_manifest(&alice).unwrap();

        // Alice does a case-only rename with UNCHANGED content (`src/App.ts -> src/app.ts`)
        // AND a case-only rename with MODIFIED content (`src/Util.ts -> src/util.ts`)!
        fs::rename(alice.join("src/App.ts"), alice.join("src/app.ts.tmp")).unwrap();
        fs::rename(alice.join("src/app.ts.tmp"), alice.join("src/app.ts")).unwrap();
        fs::rename(alice.join("src/Util.ts"), alice.join("src/util.ts.tmp")).unwrap();
        fs::rename(alice.join("src/util.ts.tmp"), alice.join("src/util.ts")).unwrap();
        fs::write(alice.join("src/util.ts"), "export const u = 2;\n").unwrap();

        let bundle = g.0.join("case-rename.tar.zst");
        let (_, m_after) =
            sync_bundle::pack_incremental_sync_bundle_with_manifest(&alice, &bundle, Some(&base))
                .unwrap();

        let opts = sync_bundle::SyncApplyOptions {
            local_base_manifest: Some(base.clone()),
            ..Default::default()
        };
        let rep = sync_bundle::apply_sync_bundle_with_options(&bob, &bundle, &opts).unwrap();
        assert!(rep.conflict_files.is_empty(), "conflicts={:?}", rep.conflict_files);
        assert!(rep.applied_files.contains(&"src/app.ts".to_string()));
        assert!(rep.applied_files.contains(&"src/util.ts".to_string()));
        assert!(rep.deleted_files.contains(&"src/App.ts".to_string()));
        assert!(rep.deleted_files.contains(&"src/Util.ts".to_string()));

        // Verify exact on-disk casing and contents survived cleanly even on APFS!
        let names: Vec<String> = fs::read_dir(bob.join("src"))
            .unwrap()
            .filter_map(Result::ok)
            .map(|e| e.file_name().to_string_lossy().to_string())
            .collect();
        assert!(names.contains(&"app.ts".to_string()), "names={names:?}");
        assert!(names.contains(&"util.ts".to_string()), "names={names:?}");
        assert!(!names.contains(&"App.ts".to_string()));
        assert_eq!(
            fs::read_to_string(bob.join("src/app.ts")).unwrap(),
            "export const x = 1;\n"
        );
        assert_eq!(
            fs::read_to_string(bob.join("src/util.ts")).unwrap(),
            "export const u = 2;\n"
        );

        let bob_next = sync_bundle::advance_sync_baseline_selective(Some(&base), &m_after, &rep);
        assert_eq!(
            sync_bundle::compute_manifest_blake3(&bob_next),
            sync_bundle::compute_manifest_blake3(&m_after)
        );

        // Dual-case collision inside a single bundle MUST be rejected during precheck!
        let dual_bundle = g.0.join("dual-case.tar.zst");
        let p_a = b"A\n";
        let p_b = b"a\n";
        let dual_manifest = serde_json::json!({
            "schema_version": "1.0",
            "files": {
                "src/Dup.ts": { "path": "src/Dup.ts", "blake3": blake3::hash(p_a).to_hex().to_string(), "bytes": p_a.len() },
                "src/dup.ts": { "path": "src/dup.ts", "blake3": blake3::hash(p_b).to_hex().to_string(), "bytes": p_b.len() }
            }
        })
        .to_string();
        {
            let f = fs::File::create(&dual_bundle).unwrap();
            let enc = zstd::stream::Encoder::new(f, 3).unwrap();
            let mut b = tar::Builder::new(enc);
            for (name, data) in [
                ("sync-manifest.json", dual_manifest.as_bytes()),
                ("deleted.json", b"[]".as_slice()),
                ("files/src/Dup.ts", p_a.as_slice()),
                ("files/src/dup.ts", p_b.as_slice()),
            ] {
                let mut h = tar::Header::new_gnu();
                h.set_size(data.len() as u64);
                h.set_mode(0o644);
                h.set_cksum();
                b.append_data(&mut h, name, data).unwrap();
            }
            b.into_inner().unwrap().finish().unwrap();
        }
        let err_dual = sync_bundle::apply_sync_bundle_safe(&bob, &dual_bundle).unwrap_err();
        assert!(
            err_dual.to_string().contains("SYNC_CASE_COLLISION"),
            "expected SYNC_CASE_COLLISION, got {err_dual:?}"
        );
    }

    #[test]
    fn h02_and_g02_file_dir_transitions_succeed_and_non_empty_local_dir_emits_conflict_copy() {
        let g = TempGuard::new("h02-g02");
        let alice = g.0.join("alice");
        let bob = g.0.join("bob");
        for dir in [&alice, &bob] {
            fs::create_dir_all(dir.join("assets")).unwrap();
            fs::write(dir.join("config"), "flat-config\n").unwrap();
            fs::write(dir.join("assets/a.txt"), "asset-a\n").unwrap();
        }
        let (base, _) = sync_bundle::build_sync_manifest(&alice).unwrap();

        // Alice flips `config` (file -> dir `config/app.json`) AND `assets/` (dir -> file `assets`)!
        fs::remove_file(alice.join("config")).unwrap();
        fs::create_dir_all(alice.join("config")).unwrap();
        fs::write(alice.join("config/app.json"), "{\"ok\":true}\n").unwrap();

        fs::remove_dir_all(alice.join("assets")).unwrap();
        fs::write(alice.join("assets"), "now-a-regular-file\n").unwrap();

        let bundle = g.0.join("type-flip.tar.zst");
        sync_bundle::pack_incremental_sync_bundle(&alice, &bundle, Some(&base)).unwrap();

        let opts = sync_bundle::SyncApplyOptions {
            local_base_manifest: Some(base.clone()),
            conflict_node_id: Some("alice".into()),
            ..Default::default()
        };
        let rep = sync_bundle::apply_sync_bundle_with_options(&bob, &bundle, &opts).unwrap();
        assert!(rep.conflict_files.is_empty(), "conflicts={:?}", rep.conflict_files);
        assert_eq!(
            fs::read_to_string(bob.join("config/app.json")).unwrap(),
            "{\"ok\":true}\n"
        );
        assert_eq!(
            fs::read_to_string(bob.join("assets")).unwrap(),
            "now-a-regular-file\n"
        );

        // G02: Local non-empty directory vs incoming file -> conflict copy in BOTH diff & apply (zero EISDIR!)
        let carol = g.0.join("carol");
        fs::create_dir_all(carol.join("assets")).unwrap();
        fs::write(carol.join("config"), "flat-config\n").unwrap();
        fs::write(carol.join("assets/a.txt"), "asset-a\n").unwrap();
        fs::write(carol.join("assets/local_extra.txt"), "do-not-wipe\n").unwrap();

        let diff = chunked::diff_sync_bundle_against_workspace_with_options(&carol, &bundle, &opts)
            .unwrap();
        assert!(
            diff.entries.iter().any(|e| e.path == "assets" && e.conflict),
            "diff must flag local-dir vs incoming-file conflict: {diff:?}"
        );

        let rep_c = sync_bundle::apply_sync_bundle_with_options(&carol, &bundle, &opts).unwrap();
        assert!(rep_c.conflict_files.contains(&"assets".to_string()));
        assert_eq!(
            fs::read_to_string(carol.join("assets/local_extra.txt")).unwrap(),
            "do-not-wipe\n"
        );
        assert_eq!(
            fs::read_to_string(carol.join("assets.sync-conflict-alice")).unwrap(),
            "now-a-regular-file\n"
        );
    }

    #[test]
    fn g05_rejects_duplicate_tar_entries_overlap_and_tampered_manifest_in_diff_and_apply() {
        let g = TempGuard::new("g05-integrity");
        let dst = g.0.join("dst");
        fs::create_dir_all(&dst).unwrap();

        let make_raw_bundle = |path: &PathBuf, entries: &[(&str, &[u8])]| {
            let f = fs::File::create(path).unwrap();
            let enc = zstd::stream::Encoder::new(f, 3).unwrap();
            let mut b = tar::Builder::new(enc);
            for (name, data) in entries {
                let mut h = tar::Header::new_gnu();
                h.set_size(data.len() as u64);
                h.set_mode(0o644);
                h.set_cksum();
                b.append_data(&mut h, *name, *data).unwrap();
            }
            b.into_inner().unwrap().finish().unwrap();
        };

        let payload = b"hello\n";
        let good_b3 = blake3::hash(payload).to_hex().to_string();

        // 1. Duplicate tar member path
        let dup_bundle = g.0.join("dup.tar.zst");
        let manifest_ok = serde_json::json!({
            "schema_version": "1.0",
            "files": { "a.txt": { "path": "a.txt", "blake3": good_b3, "bytes": payload.len() } }
        })
        .to_string();
        make_raw_bundle(
            &dup_bundle,
            &[
                ("sync-manifest.json", manifest_ok.as_bytes()),
                ("deleted.json", b"[]"),
                ("files/a.txt", payload),
                ("files/a.txt", payload),
            ],
        );
        assert!(chunked::diff_sync_bundle_against_workspace(&dst, &dup_bundle).is_err());
        assert!(sync_bundle::apply_sync_bundle_safe(&dst, &dup_bundle).is_err());

        // 2. Overlap between files/ and deleted.json
        let overlap_bundle = g.0.join("overlap.tar.zst");
        make_raw_bundle(
            &overlap_bundle,
            &[
                ("sync-manifest.json", manifest_ok.as_bytes()),
                ("deleted.json", br#"["a.txt"]"#),
                ("files/a.txt", payload),
            ],
        );
        assert!(chunked::diff_sync_bundle_against_workspace(&dst, &overlap_bundle).is_err());
        assert!(sync_bundle::apply_sync_bundle_safe(&dst, &overlap_bundle).is_err());

        // 3. Tampered payload digest mismatch vs sync-manifest.json
        let tamper_bundle = g.0.join("tamper.tar.zst");
        make_raw_bundle(
            &tamper_bundle,
            &[
                ("sync-manifest.json", manifest_ok.as_bytes()),
                ("deleted.json", b"[]"),
                ("files/a.txt", b"EVIL!\n"),
            ],
        );
        assert!(chunked::diff_sync_bundle_against_workspace(&dst, &tamper_bundle).is_err());
        assert!(sync_bundle::apply_sync_bundle_safe(&dst, &tamper_bundle).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn j03_prunes_ignored_directories_so_unreadable_subdir_never_aborts_sync() {
        use std::os::unix::fs::PermissionsExt;

        let g = TempGuard::new("j03-prune");
        let ws = g.0.join("ws");
        let locked_sub = ws.join("node_modules/locked_pkg/deep");
        fs::create_dir_all(&locked_sub).unwrap();
        fs::write(ws.join("src.txt"), "clean\n").unwrap();
        fs::write(locked_sub.join("secret.bin"), "cannot-read").unwrap();

        // Remove read+execute permissions from ignored subdir
        fs::set_permissions(&locked_sub, fs::Permissions::from_mode(0o000)).unwrap();

        let bundle = g.0.join("j03.tar.zst");
        let res = sync_bundle::pack_incremental_sync_bundle(&ws, &bundle, None);

        // Restore permissions BEFORE asserting so TempGuard cleans up cleanly even on failure
        let _ = fs::set_permissions(&locked_sub, fs::Permissions::from_mode(0o755));

        let rep = res.expect("pruned ignored directory with unreadable subdir must not abort pack");
        assert_eq!(rep.files_packed, 1);
        assert!(rep.ignored_count >= 1);
    }

    #[tokio::test]
    async fn g04_f05_chunked_download_enforces_max_relay_chunks_and_surfaces_402_quota_exhausted() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let ticket = transport::RelayTicket {
            version: transport::RELAY_TICKET_VERSION_V2,
            ticket_id: "tkt_1".into(),
            reservation_id: "rsv_1".into(),
            relay_id: "relay-1".into(),
            user_id: "u1".into(),
            shared_project_id: "shr_1".into(),
            node_id: "nd_1".into(),
            max_bps: 1_000_000,
            reserved_bytes: 1024,
            remaining_bytes: 1024,
            issued_used_bytes: 0,
            expires_at: chrono::Utc::now().timestamp() + 300,
            signature_b64: "sig".into(),
        };

        // 1. OOM guard: total_chunks > MAX_RELAY_CHUNKS rejected immediately BEFORE any network call!
        let err_oom = chunked::download_chunked_via_relay(
            "http://127.0.0.1:1",
            &ticket,
            "xfer_oom",
            chunked::MAX_RELAY_CHUNKS + 1,
            "0000",
        )
        .await
        .unwrap_err();
        assert!(
            matches!(&err_oom, P2pError::SyncBundle(m) if m.contains("SYNC_BUNDLE_TOO_LARGE")),
            "got {err_oom:?}"
        );

        // 2. HTTP 402 Payment Required maps cleanly to P2pError::QuotaExhausted
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 2048];
            let _ = stream.read(&mut buf).await;
            let resp = b"HTTP/1.1 402 Payment Required\r\nContent-Length: 15\r\nConnection: close\r\n\r\nquota exhausted";
            let _ = stream.write_all(resp).await;
            let _ = stream.shutdown().await;
        });

        let err_402 = chunked::download_chunked_via_relay(
            &format!("http://{addr}"),
            &ticket,
            "xfer_402",
            1,
            "0000",
        )
        .await
        .unwrap_err();
        assert!(
            matches!(err_402, P2pError::QuotaExhausted(_)),
            "expected QuotaExhausted on HTTP 402, got {err_402:?}"
        );
        srv.await.unwrap();
    }
}
