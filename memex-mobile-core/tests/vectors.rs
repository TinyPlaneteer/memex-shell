use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use memex_mobile_core::crypto::*;
use memex_mobile_core::ffi::{core_version, protocol_version};
use memex_mobile_core::error::*;
use memex_mobile_core::pairing::*;
use memex_mobile_core::protocol::*;
use memex_mobile_core::state::*;
use memex_mobile_core::session_binding::*;
use p256::ecdsa::signature::hazmat::PrehashSigner;
use p256::ecdsa::{Signature as P256Sig, SigningKey as P256Sk};
use p256::pkcs8::EncodePublicKey;
use sha2::{Digest, Sha256};

#[test]
fn protocol_and_core_versions() {
    assert_eq!(memex_mobile_core::PROTOCOL_VERSION, 2);
    assert_eq!(protocol_version(), 2);
    assert!(!core_version().is_empty());
}

#[test]
fn host_identity_sign_verify() {
    let (sk, pub_b64, fp) = generate_host_identity();
    assert!(fp.starts_with("SHA256:"));
    let msg = b"memex-transcript";
    let sig = sign_host(&sk, msg);
    verify_host(&pub_b64, msg, &sig).unwrap();
    assert!(verify_host(&pub_b64, b"other", &sig).is_err());
}

#[test]
fn session_keys_and_frame_roundtrip() {
    let (a_sec, a_pub) = ephemeral_keypair();
    let (b_sec, b_pub) = ephemeral_keypair();
    let th = transcript_hash(b"v1|host|device|a|b");
    let ka = derive_session_keys(&a_sec, b_pub, &th);
    let kb = derive_session_keys(&b_sec, a_pub, &th);
    assert_eq!(ka.a2h, kb.a2h);
    assert_eq!(ka.h2a, kb.h2a);
    let mut env = MobileEnvelope {
        v: 1,
        kind: "request".into(),
        seq: 1,
        session_id: "s-1".into(),
        nonce: String::new(),
        ciphertext: String::new(),
    };
    seal_frame(&ka.a2h, "a2h", &mut env, b"hello").unwrap();
    let pt = open_frame(&kb.a2h, "a2h", &env).unwrap();
    assert_eq!(pt, b"hello");
    assert!(open_frame(&kb.h2a, "a2h", &env).is_err());
    let mut tampered = env.clone();
    tampered.seq = 2;
    assert!(open_frame(&kb.a2h, "a2h", &tampered).is_err());
}

#[test]
fn replay_guard_rejects_replay() {
    let mut g = ReplayGuard::default();
    g.accept(1).unwrap();
    assert!(matches!(g.accept(1), Err(CoreError::Replay(_))));
    g.accept(2).unwrap();
    assert!(matches!(g.accept(0), Err(CoreError::Replay(_))));
}

#[test]
fn pair_payload_roundtrip_and_tamper() {
    let (sk, _pub, fp) = generate_host_identity();
    let p = create_signed_pair_payload("host-1", "Win", &sk, vec!["192.168.1.2:43142".into()], Some("wss://relay.example.com".into()), "SHA256:tls", 1000).unwrap();
    validate_pair_payload(&p, 1001).unwrap();
    assert_eq!(p.host_fingerprint, fp);
    let mut bad = p.clone();
    bad.host_name = "Evil".into();
    assert!(matches!(validate_pair_payload(&bad, 1001), Err(CoreError::PairingInvalid(_))));
    assert!(matches!(validate_pair_payload(&p, p.expires_at), Err(CoreError::PairingExpired)));
}

#[test]
fn pair_confirm_verifies_device_signature() {
    let (host_sk, _host_pub, host_fp) = generate_host_identity();
    let p = create_signed_pair_payload("host-1", "Win", &host_sk, vec!["192.168.1.2:43142".into()], None, "SHA256:tls", 1000).unwrap();
    let dev_sk = P256Sk::from_slice(&[7u8; 32]).unwrap();
    let dev_pub_der = dev_sk.verifying_key().to_public_key_der().unwrap().as_bytes().to_vec();
    let dev_pub_b64 = B64.encode(&dev_pub_der);
    let dev_fp = device_fingerprint_from_der(&dev_pub_der).unwrap();
    let nonce = "nonce-1";
    let transcript = pair_transcript(&host_fp, &p.host_pub_key, &dev_pub_der, nonce, &p.pair_token);
    let digest = Sha256::digest(&transcript);
    let mut d = [0u8; 32];
    d.copy_from_slice(&digest);
    let sig: P256Sig = dev_sk.sign_prehash(&d).unwrap();
    let req = PairConfirmRequest {
        v: memex_mobile_core::PROTOCOL_VERSION,
        pair_token: p.pair_token.clone(),
        host_fingerprint: host_fp.clone(),
        device_pub_key_der: dev_pub_b64.clone(),
        device_fingerprint: dev_fp.clone(),
        device_model: "Test Phone".into(),
        platform: "android".into(),
        nonce: nonce.into(),
        signature: B64.encode(sig.to_der().as_bytes()),
    };
    verify_pair_confirm(&req, &p.host_pub_key, &host_fp, 1001, p.expires_at).unwrap();
    let mut bad = req.clone();
    bad.device_model.clear();
    assert!(matches!(verify_pair_confirm(&bad, &p.host_pub_key, &host_fp, 1001, p.expires_at), Err(CoreError::PairingInvalid(_))));
}

#[test]
fn state_machine_rules() {
    assert!(can_send(&HostState::BoundOnline));
    assert!(!can_send(&HostState::BoundOffline));
    assert!(is_read_only(&HostState::Locked));
    assert_eq!(next_message_status(&MessageStatus::Sending, false), MessageStatus::Failed);
    assert_eq!(approval_transition(&ApprovalStatus::Pending, Some(true), false), ApprovalStatus::Approved);
    assert_eq!(approval_transition(&ApprovalStatus::Pending, Some(true), true), ApprovalStatus::Expired);
    assert!(client_message_id_ok("msg-001_a"));
    assert!(!client_message_id_ok("bad id!"));
}

#[test]
fn api_path_whitelist() {
    let sid = "12345678-1234-4321-8765-123456789abc";
    assert!(validate_api_path("GET", "/api/mobile/v1/host/status"));
    assert!(validate_api_path("GET", "/api/mobile/v1/sessions"));
    assert!(validate_api_path("POST", "/api/mobile/v1/sessions"));
    assert!(validate_api_path("GET", &format!("/api/mobile/v1/sessions/{sid}")));
    assert!(validate_api_path("POST", &format!("/api/mobile/v1/sessions/{sid}/messages")));
    assert!(validate_api_path("GET", &format!("/api/mobile/v1/sessions/{sid}/log-summary")));
    assert!(!validate_api_path("GET", "/api/mobile/v1/ssh"));
    assert!(!validate_api_path("POST", &format!("/api/mobile/v1/sessions/{sid}/terminal")));
    assert!(!validate_api_path("GET", "/api/mobile/v1/sessions/not-a-uuid"));
    assert!(validate_api_path("POST", "/api/mobile/v1/auth/manual"));
    assert!(validate_api_path("POST", "/api/mobile/v1/auth/logout"));
    assert!(validate_api_path("POST", "/api/mobile/v1/auth/qr/create"));
    assert!(validate_api_path("GET", "/api/mobile/v1/auth/qr/ticket-1"));
    assert!(validate_api_path("POST", "/api/mobile/v1/auth/qr/approve"));
    assert!(validate_api_path("POST", "/api/mobile/v1/auth/qr/scan"));
    assert!(validate_api_path("GET", "/api/mobile/v1/session-binding/status"));
    assert!(validate_api_path("POST", "/api/mobile/v1/session-binding/revoke"));
    assert!(!validate_api_path("GET", "/api/mobile/v1/session-binding/revoke"));
}

#[test]
fn session_binding_lifecycle_is_memory_only() {
    let mut st = SessionBindingStore::with_timeout(10);
    assert!(!st.is_logged_in());
    st.create_login("login-1", "acct-1", "Kerry", "manual", 1000).unwrap();
    assert!(st.is_logged_in());
    let bind = |st: &mut SessionBindingStore| {
        st.bind(SessionBindingInfo {
            session_binding_id: "sb-1".into(),
            login_session_id: "login-1".into(),
            host_id: "host-1".into(),
            host_name: "Win".into(),
            host_platform: "windows".into(),
            host_fingerprint: "SHA256:host".into(),
            device_id: "dev-1".into(),
            device_model: "Phone".into(),
            device_fingerprint: "SHA256:dev".into(),
            relay_url: None,
            bound_at: 1000,
            state: "active".into(),
        }, 1000)
    };
    bind(&mut st).unwrap();
    assert!(st.is_bound(1005));
    assert!(bind(&mut st).is_err());
    st.touch(1008);
    assert!(st.is_bound(1015));
    assert!(st.is_bound(1100) == false);
    bind(&mut st).unwrap();
    st.logout();
    assert!(!st.is_logged_in());
    assert!(st.binding.is_none());
    assert!(st.require_binding(1001).is_err());
}

#[test]
fn login_qr_ticket_one_time_and_expiry() {
    let mut st = SessionBindingStore::default();
    st.create_login_qr("t-1", "hostLogin", "nonce-1", 100).unwrap();
    assert!(st.approve_login_qr("t-1", "nonce-1", "SHA256:dev", 101).is_ok());
    assert!(st.approve_login_qr("t-1", "nonce-1", "SHA256:dev", 101).is_err());
    st.create_login_qr("t-2", "clientLogin", "nonce-2", 100).unwrap();
    assert!(matches!(st.approve_login_qr("t-2", "nonce-2", "SHA256:dev", 220), Err(CoreError::PairingExpired)));
}

#[test]
fn pair_payload_with_session_binds_signature() {
    let (sk, _pub, _fp) = generate_host_identity();
    let p = create_signed_pair_payload_with_session("host-1", "Win", &sk, vec!["192.168.1.2:43142".into()], None, "SHA256:tls", Some("login-1".into()), 1000).unwrap();
    validate_pair_payload(&p, 1001).unwrap();
    assert_eq!(p.login_session_id.as_deref(), Some("login-1"));
    let mut bad = p.clone();
    bad.login_session_id = Some("login-2".into());
    assert!(matches!(validate_pair_payload(&bad, 1001), Err(CoreError::PairingInvalid(_))));
}

#[test]
fn request_size_limit() {
    assert!(validate_request_size(72 * 1024).is_ok());
    assert!(validate_request_size(72 * 1024 + 1).is_err());
}
