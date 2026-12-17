use crate::mobile_gateway::crypto::{device_fingerprint, load_or_create_host_identity};
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use memex_mobile_core::pairing as core_pairing;
use memex_mobile_core::protocol::{PairConfirmRequest, PairPayload};
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PairSession {
    pub payload: PairPayload,
    pub used: bool,
    pub expires_at: u64,
}

#[derive(Default)]
pub struct PairingState {
    pub current: Option<PairSession>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PairStartInfo {
    pub pair_code: String,
    pub qr_payload: String,
    pub expires_at: u64,
    pub host_fingerprint: String,
    pub host_public_key: String,
    pub lan_port: u16,
    pub relay_url: String,
    pub tls_cert_fingerprint: String,
}

pub fn start_pairing(lan_port: u16, relay_url: &str, tls_cert_fingerprint: &str, login_session_id: Option<&str>) -> Result<(PairingState, PairStartInfo), String> {
    let lan_ip = local_lan_ip().unwrap_or_else(|| "127.0.0.1".to_string());
    let host = load_or_create_host_identity()?;
    let endpoints = vec![format!("{lan_ip}:{lan_port}")];
    let relay = if relay_url.trim().is_empty() { None } else { Some(relay_url.trim().to_string()) };
    let now = crate::mobile_gateway::now_unix();
    let payload = core_pairing::create_signed_pair_payload_with_session(
        "memex-shell-host",
        "Windows memex-shell",
        &host.signing_key,
        endpoints,
        relay.clone(),
        tls_cert_fingerprint,
        login_session_id.map(|s| s.to_string()),
        now,
    ).map_err(|e| e.to_string())?;
    let qr_payload = serde_json::to_string(&payload).map_err(|e| e.to_string())?;
    let info = PairStartInfo {
        pair_code: payload.pair_token.clone(),
        qr_payload,
        expires_at: payload.expires_at,
        host_fingerprint: host.fingerprint.clone(),
        host_public_key: host.public_key_b64.clone(),
        lan_port,
        relay_url: relay.unwrap_or_default(),
        tls_cert_fingerprint: tls_cert_fingerprint.to_string(),
    };
    let state = PairingState { current: Some(PairSession { payload, used: false, expires_at: info.expires_at }) };
    Ok((state, info))
}

pub fn confirm_pair(
    state: &mut PairingState,
    auth: &mut memex_mobile_core::session_binding::SessionBindingStore,
    req: &PairConfirmRequest,
) -> Result<memex_mobile_core::session_binding::SessionBindingInfo, String> {
    let now = crate::mobile_gateway::now_unix();
    if !auth.is_logged_in() {
        return Err("请先登录账号（LOGIN_REQUIRED）".into());
    }
    let sess = state.current.as_mut().ok_or("没有进行中的配对")?;
    if sess.used { return Err("本次会话绑定已使用".into()); }
    core_pairing::validate_pair_payload(&sess.payload, now).map_err(|e| e.to_string())?;
    if req.pair_token != sess.payload.pair_token { return Err("配对码不匹配".into()); }
    core_pairing::verify_pair_confirm(req, &sess.payload.host_pub_key, &sess.payload.host_fingerprint, now, sess.payload.expires_at)
        .map_err(|e| e.to_string())?;
    let fp = device_fingerprint(&req.device_pub_key_der)?;
    if fp != req.device_fingerprint { return Err("设备指纹不匹配".into()); }
    let login = auth.login.as_ref().ok_or("请先登录账号（LOGIN_REQUIRED）")?;
    if let Some(lid) = &sess.payload.login_session_id {
        if lid != &login.login_session_id {
            return Err("登录会话不匹配，请重新扫码".into());
        }
    }
    let device_id = uuid::Uuid::new_v4().to_string();
    let info = memex_mobile_core::session_binding::SessionBindingInfo {
        session_binding_id: uuid::Uuid::new_v4().to_string(),
        login_session_id: login.login_session_id.clone(),
        host_id: sess.payload.host_id.clone(),
        host_name: sess.payload.host_name.clone(),
        host_platform: "windows".into(),
        host_fingerprint: sess.payload.host_fingerprint.clone(),
        device_id: device_id.clone(),
        device_model: req.device_model.clone(),
        device_fingerprint: req.device_fingerprint.clone(),
        relay_url: sess.payload.relay_url.clone(),
        bound_at: now,
        state: "active".into(),
    };
    auth.bind(info.clone(), now).map_err(|e| e.to_string())?;
    sess.used = true;
    crate::append_audit("mobile_session_bind", &device_id, "ok", &format!("platform={} model={} (session-only, not persisted)", req.platform, req.device_model));
    Ok(info)
}

pub fn revoke_session_binding(
    auth: &mut memex_mobile_core::session_binding::SessionBindingStore,
    reason: &str,
) {
    let had = auth.binding.is_some();
    auth.revoke();
    if had {
        crate::append_audit("mobile_session_unbind", "session", "ok", reason);
    }
}

pub fn logout_and_clear(
    auth: &mut memex_mobile_core::session_binding::SessionBindingStore,
) {
    let had_binding = auth.binding.is_some();
    auth.logout();
    crate::append_audit("mobile_logout", "account", "ok", if had_binding { "logout + session binding cleared" } else { "logout" });
}

pub fn local_lan_ip() -> Option<String> {
    let sock = std::net::UdpSocket::bind("0.0.0.0:0").ok()?;
    sock.connect("8.8.8.8:80").ok()?;
    sock.local_addr().ok().map(|a| a.ip().to_string())
}

pub fn pair_code_b64(token: &str) -> String {
    B64.encode(token.as_bytes())
}
