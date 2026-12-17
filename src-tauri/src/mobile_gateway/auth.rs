// ==============================================================================
// 模块名称: memex 宿主账号登录与会话绑定（仅内存态，禁止持久化）
// 版本: v0.1.1-20261216235055
// 更新时间: 2026-12-16 23:50:55 UTC+8
// File Name: auth.rs
// File Path: /本地界面与云端授权部署权威设计/memex-shell/src-tauri/src/mobile_gateway/auth.rs
// 项目: memex
// 基于: 门1 v1.0.3 / 门2 v1.0.4 / 移动网关契约 v1.1.0
// ==============================================================================

use memex_mobile_core::session_binding::{
    LoginQrTicket, LoginSession, SessionBindingInfo, SessionBindingStore, LOGIN_QR_TTL_SECS,
};
use serde::{Deserialize, Serialize};

pub const TEST_MODE_LABEL: &str = "本地测试替身（真实云端未上线）";

#[derive(Clone, Debug, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct BindingStatus {
    pub logged_in: bool,
    pub account_id: Option<String>,
    pub account_name: Option<String>,
    pub login_session_id: Option<String>,
    pub session_bound: bool,
    pub binding_state: String,
    pub binding: Option<SessionBindingInfo>,
}

fn nonce_b64() -> String {
    uuid::Uuid::new_v4().to_string()
}

/// 手动登录（契约/本地调试替身；真实云端未上线时不得伪称生产登录）。
pub fn manual_login(store: &mut SessionBindingStore, account: &str, method: &str, now_secs: u64) -> Result<LoginSession, String> {
    let account = account.trim();
    if account.is_empty() { return Err("账号不能为空".to_string()); }
    if account.len() > 128 { return Err("账号过长".to_string()); }
    let login_session_id = uuid::Uuid::new_v4().to_string();
    let method = if method.trim().is_empty() { "manual" } else { method.trim() };
    store
        .create_login(&login_session_id, account, account, method, now_secs)
        .map_err(|e| e.to_string())
}

pub fn logout(store: &mut SessionBindingStore) {
    store.logout();
}

pub fn create_qr(store: &mut SessionBindingStore, purpose: &str, now_secs: u64) -> Result<LoginQrTicket, String> {
    let ticket_id = uuid::Uuid::new_v4().to_string();
    let nonce = nonce_b64();
    store
        .create_login_qr(&ticket_id, purpose, &nonce, now_secs)
        .map_err(|e| e.to_string())
        .map(|mut t| {
            t.expires_at = now_secs + LOGIN_QR_TTL_SECS;
            t
        })
}

pub fn qr_status(store: &mut SessionBindingStore, ticket_id: &str, now_secs: u64) -> Option<LoginQrTicket> {
    let t = store.qr.as_mut()?;
    if t.ticket_id != ticket_id {
        return None;
    }
    if t.status == "pending" && t.expires_at <= now_secs {
        t.status = "expired".to_string();
    }
    Some(t.clone())
}

pub fn approve_qr(store: &mut SessionBindingStore, ticket_id: &str, nonce: &str, device_fp: &str, now_secs: u64) -> Result<LoginQrTicket, String> {
    store
        .approve_login_qr(ticket_id, nonce, device_fp, now_secs)
        .map_err(|e| e.to_string())?;
    store.qr.clone().ok_or_else(|| "登录票据不存在".to_string())
}

pub fn status(store: &SessionBindingStore, now_secs: u64) -> BindingStatus {
    let logged_in = store.is_logged_in();
    let mut st = BindingStatus {
        logged_in,
        account_id: store.login.as_ref().map(|l| l.account_id.clone()),
        account_name: store.login.as_ref().map(|l| l.account_name.clone()),
        login_session_id: store.login.as_ref().map(|l| l.login_session_id.clone()),
        session_bound: false,
        binding_state: "none".to_string(),
        binding: None,
    };
    if let Some(b) = &store.binding {
        if b.state == "active" {
            let timeout = if store.idle_timeout_secs == 0 { 1800 } else { store.idle_timeout_secs };
            if now_secs.saturating_sub(store.last_activity_at) <= timeout {
                st.session_bound = true;
                st.binding_state = "active".to_string();
            } else {
                st.binding_state = "none".to_string();
            }
            st.binding = Some(b.clone());
        }
    }
    if st.binding_state == "none" && !st.session_bound {
        st.binding = None;
    }
    st
}

pub fn revoke(store: &mut SessionBindingStore) {
    store.revoke();
}

pub fn require_logged_in(store: &SessionBindingStore) -> Result<(), &'static str> {
    if store.is_logged_in() { Ok(()) } else { Err("LOGIN_REQUIRED") }
}

pub fn require_binding(store: &SessionBindingStore, now_secs: u64) -> Result<(), &'static str> {
    if !store.is_logged_in() {
        return Err("LOGIN_REQUIRED");
    }
    match store.binding.as_ref() {
        None => Err("BINDING_REQUIRED"),
        Some(b) if b.state != "active" => Err("BINDING_REVOKED"),
        Some(_) => {
            let timeout = if store.idle_timeout_secs == 0 { 1800 } else { store.idle_timeout_secs };
            if now_secs.saturating_sub(store.last_activity_at) > timeout {
                Err("BINDING_EXPIRED")
            } else {
                Ok(())
            }
        }
    }
}
