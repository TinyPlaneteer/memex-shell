use crate::mobile_gateway::{api, chat_host::ChatHost, store, transport, GatewayState};

#[test]
fn relay_and_lan_validation() {
    assert!(transport::validate_relay_url("wss://relay.example.com").is_ok());
    assert!(transport::validate_relay_url("https://relay.example.com").is_ok());
    assert!(transport::validate_relay_url("ws://127.0.0.1:43142").is_ok());
    assert!(transport::validate_relay_url("http://evil.example.com").is_err());
    assert!(transport::validate_lan_port(43142).is_ok());
    assert!(transport::validate_lan_port(43141).is_err());
    assert!(transport::validate_lan_port(0).is_err());
}

#[test]
fn api_whitelist_and_lock_and_chat() {
    let mut state = GatewayState { chat: ChatHost::new(true), auth: memex_mobile_core::session_binding::SessionBindingStore::with_timeout(1800), ..Default::default() };
    // host status
    let r = api::handle_api(&mut state, "GET", "/api/mobile/v1/host/status", b"");
    assert_eq!(r.status, 200);
    assert!(r.body.contains("protocolVersion"));
    // unknown/SSH paths rejected
    let r = api::handle_api(&mut state, "GET", "/api/mobile/v1/ssh", b"");
    assert_eq!(r.status, 404);
    // unauthenticated session write rejected
    let r = api::handle_api(&mut state, "POST", "/api/mobile/v1/sessions", b"{}");
    assert_eq!(r.status, 401);
    // login (debug placeholder) then session without binding rejected
    let r = api::handle_api(&mut state, "POST", "/api/mobile/v1/auth/manual", br#"{"account":"tester"}"#);
    assert_eq!(r.status, 200);
    let r = api::handle_api(&mut state, "POST", "/api/mobile/v1/sessions", b"{}");
    assert_eq!(r.status, 409);
    // bind current login session in memory only
    let now = crate::mobile_gateway::now_unix();
    let lid = state.auth.login.as_ref().unwrap().login_session_id.clone();
    state.auth.bind(memex_mobile_core::session_binding::SessionBindingInfo {
        session_binding_id: "sb-test".into(), login_session_id: lid, host_id: "host-1".into(), host_name: "Win".into(),
        host_platform: "windows".into(), host_fingerprint: "SHA256:host".into(), device_id: "dev-1".into(),
        device_model: "Test".into(), device_fingerprint: "SHA256:dev".into(), relay_url: None, bound_at: now, state: "active".into(),
    }, now).unwrap();
    // create session
    let r = api::handle_api(&mut state, "POST", "/api/mobile/v1/sessions", b"{}");
    assert_eq!(r.status, 200);
    let v: serde_json::Value = serde_json::from_str(&r.body).unwrap();
    let sid = v["id"].as_str().unwrap().to_string();
    // send message with idempotency
    let body = br#"{"clientMessageId":"c-1","content":"hello"}"#;
    let r = api::handle_api(&mut state, "POST", &format!("/api/mobile/v1/sessions/{sid}/messages"), body);
    assert_eq!(r.status, 200);
    let before = state.chat.get_session(&sid).unwrap().messages.len();
    let r = api::handle_api(&mut state, "POST", &format!("/api/mobile/v1/sessions/{sid}/messages"), body);
    assert_eq!(r.status, 200);
    assert_eq!(state.chat.get_session(&sid).unwrap().messages.len(), before);
    // approval: high risk rejected from remote, normal works
    let a = state.chat.create_approval(&sid, "write", "write file", Some("C:/project".into()), Some("single".into()), "medium");
    let abody = format!(r#"{{"approvalId":"{}","allow":true}}"#, a.approval_id);
    let r = api::handle_api(&mut state, "POST", &format!("/api/mobile/v1/sessions/{sid}/approval"), abody.as_bytes());
    assert_eq!(r.status, 200);
    let h = state.chat.create_approval(&sid, "write", "high risk", None, None, "high");
    let hbody = format!(r#"{{"approvalId":"{}","allow":true}}"#, h.approval_id);
    let r = api::handle_api(&mut state, "POST", &format!("/api/mobile/v1/sessions/{sid}/approval"), hbody.as_bytes());
    assert_eq!(r.status, 400);
    // lock blocks writes
    state.lock.set_manual(true);
    let r = api::handle_api(&mut state, "POST", &format!("/api/mobile/v1/sessions/{sid}/stop"), b"");
    assert_eq!(r.status, 423);
    state.lock.set_manual(false);
    // oversized request rejected
    let big = vec![b'x'; memex_mobile_core::protocol::MAX_REQUEST_BYTES + 1];
    let r = api::handle_api(&mut state, "POST", "/api/mobile/v1/session", &big);
    assert_eq!(r.status, 413);
}

#[test]
fn transport_config_defaults() {
    let c = transport::TransportConfig::default();
    assert_eq!(c.lan_port, 43142);
    assert!(!c.lan_enabled);
    assert!(c.relay_url.is_empty());
    let _ = store::LinkConfig::default();
}

#[test]
fn lan_tls_roundtrip_real() {
    use std::io::{Read, Write};
    use std::net::TcpStream;
    use std::sync::{Arc, Mutex};
    use std::time::Duration;
    let state = Arc::new(Mutex::new(GatewayState { chat: ChatHost::new(true), ..Default::default() }));
    let (port, cert_der, stop) = transport::spawn_lan_server("127.0.0.1", 0, state.clone()).unwrap();
    let mut roots = rustls::RootCertStore::empty();
    roots.add(rustls::pki_types::CertificateDer::from(cert_der)).unwrap();
    let cfg = rustls::ClientConfig::builder()
        .with_root_certificates(roots)
        .with_no_client_auth();
    let server_name = rustls::pki_types::ServerName::try_from("localhost").unwrap();
    let conn = rustls::ClientConnection::new(Arc::new(cfg), server_name).unwrap();
    let tcp = TcpStream::connect(("127.0.0.1", port)).unwrap();
    tcp.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    let mut tls = rustls::StreamOwned::new(conn, tcp);
    // rustls 0.23: ConnectionCommon::complete_io needs &mut; StreamOwned exposes conn & sock
    tls.conn.complete_io(&mut tls.sock).unwrap();
    tls.write_all(b"GET /api/mobile/v1/host/status HTTP/1.1\r\nHost: localhost\r\nContent-Length: 0\r\n\r\n").unwrap();
    tls.flush().unwrap();
    let mut buf = Vec::new();
    let mut tmp = [0u8; 2048];
    loop {
        match tls.read(&mut tmp) {
            Ok(0) => break,
            Ok(n) => { buf.extend_from_slice(&tmp[..n]); if buf.windows(16).any(|w| w == b"protocolVersion") && buf.windows(4).any(|w| w == b"\r\n\r\n") { break; } }
            Err(_) => break,
        }
    }
    stop.store(true, std::sync::atomic::Ordering::Relaxed);
    let text = String::from_utf8_lossy(&buf);
    assert!(text.starts_with("HTTP/1.1 200"), "response: {}", text);
    assert!(text.contains("protocolVersion"), "response: {}", text);
}

#[test]
fn relay_status_placeholder() {
    assert_eq!(transport::relay_wire_status(""), "未配置");
    assert_eq!(transport::relay_wire_status("wss://example.com"), "已配置（WSS 出站待接入）");
}

#[test]
fn relay_wss_status_requires_https_or_loopback() {
    assert_eq!(crate::mobile_gateway::relay::relay_wire_status(""), "未配置");
    assert!(crate::mobile_gateway::relay::relay_wire_status("wss://relay.example.com").starts_with("已配置"));
    assert!(crate::mobile_gateway::relay::relay_wire_status("http://evil.example.com").starts_with("地址非法"));
}

#[test]
fn relay_websocket_handshake_local_loopback() {
    use std::net::TcpListener;
    use std::thread;
    use tungstenite::Message;
    let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let port = listener.local_addr().unwrap().port();
    let h = thread::spawn(move || {
        let (tcp, _) = listener.accept().unwrap();
        let mut ws = tungstenite::accept(tcp).unwrap();
        let hello = ws.read().unwrap();
        match hello {
            Message::Text(t) => {
                assert!(t.contains("\"type\":\"hello\""));
                ws.send(Message::Text("{\"type\":\"welcome\",\"room\":\"room1\"}".into())).unwrap();
            }
            other => panic!("unexpected frame: {:?}", other),
        }
        let _ = ws.close(None);
    });
    let (_ws, reply) = crate::mobile_gateway::relay::connect_relay(&format!("ws://127.0.0.1:{port}"), "room1", "test-token").unwrap();
    assert!(reply.contains("welcome"));
    h.join().unwrap();
}

#[test]
fn auth_login_logout_revoke_session_only() {
    let mut state = GatewayState { chat: ChatHost::new(true), auth: memex_mobile_core::session_binding::SessionBindingStore::with_timeout(1800), ..Default::default() };
    let r = api::handle_api(&mut state, "POST", "/api/mobile/v1/auth/manual", br#"{"account":"alice"}"#);
    assert_eq!(r.status, 200);
    assert!(state.auth.is_logged_in());
    let now = crate::mobile_gateway::now_unix();
    let lid = state.auth.login.as_ref().unwrap().login_session_id.clone();
    state.auth.bind(memex_mobile_core::session_binding::SessionBindingInfo {
        session_binding_id: "sb-1".into(), login_session_id: lid, host_id: "host-1".into(), host_name: "Win".into(),
        host_platform: "windows".into(), host_fingerprint: "SHA256:host".into(), device_id: "dev-1".into(),
        device_model: "Test".into(), device_fingerprint: "SHA256:dev".into(), relay_url: None, bound_at: now, state: "active".into(),
    }, now).unwrap();
    let r = api::handle_api(&mut state, "GET", "/api/mobile/v1/session-binding/status", b"");
    assert_eq!(r.status, 200);
    assert!(r.body.contains("\"sessionBound\":true"));
    let r = api::handle_api(&mut state, "POST", "/api/mobile/v1/session-binding/revoke", b"");
    assert_eq!(r.status, 200);
    assert!(state.auth.binding.is_none());
    assert!(state.auth.is_logged_in());
    let r = api::handle_api(&mut state, "POST", "/api/mobile/v1/sessions", b"{}");
    assert_eq!(r.status, 409);
    let r = api::handle_api(&mut state, "POST", "/api/mobile/v1/auth/logout", b"");
    assert_eq!(r.status, 200);
    assert!(!state.auth.is_logged_in());
    assert!(state.auth.binding.is_none());
    let r = api::handle_api(&mut state, "POST", "/api/mobile/v1/sessions", b"{}");
    assert_eq!(r.status, 401);
}

#[test]
fn login_qr_ticket_one_time() {
    let mut state = GatewayState { chat: ChatHost::new(true), auth: memex_mobile_core::session_binding::SessionBindingStore::default(), ..Default::default() };
    let r = api::handle_api(&mut state, "POST", "/api/mobile/v1/auth/qr/create", br#"{"purpose":"hostLogin"}"#);
    assert_eq!(r.status, 200);
    let v: serde_json::Value = serde_json::from_str(&r.body).unwrap();
    let id = v["ticket"]["ticketId"].as_str().unwrap().to_string();
    let nonce = v["ticket"]["nonce"].as_str().unwrap().to_string();
    let body = format!(r#"{{"ticketId":"{}","nonce":"{}","deviceFingerprint":"SHA256:dev"}}"#, id, nonce);
    let r = api::handle_api(&mut state, "POST", "/api/mobile/v1/auth/qr/scan", body.as_bytes());
    assert_eq!(r.status, 200);
    let r = api::handle_api(&mut state, "POST", "/api/mobile/v1/auth/qr/scan", body.as_bytes());
    assert_eq!(r.status, 400);
}
