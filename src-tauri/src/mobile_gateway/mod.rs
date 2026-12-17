// ==============================================================================
// 模块名称: memex 移动网关（Android 远程接续宿主）
// 版本: v0.1.1-20261216235055
// 更新时间: 2026-12-16 23:50:55 UTC+8
// File Name: mod.rs
// File Path: /本地界面与云端授权部署权威设计/memex-shell/src-tauri/src/mobile_gateway/mod.rs
// 项目: memex
// 基于: 门3调整 C13 / 移动网关契约 v1.1.0
// ==============================================================================

pub mod crypto;
pub mod store;
pub mod pairing;
pub mod lock;
pub mod chat_host;
pub mod transport;
pub mod relay;
pub mod api;
pub mod auth;
#[cfg(test)]
pub mod contract_tests;

use std::sync::Mutex;

#[derive(Default)]
pub struct GatewayState {
    pub lan_started: bool,
    pub tls_cert_fingerprint: String,
    pub pairing: pairing::PairingState,
    pub auth: memex_mobile_core::session_binding::SessionBindingStore,
    pub chat: chat_host::ChatHost,
    pub lock: lock::LockState,
    pub config: store::LinkConfig,
}

pub fn now_unix() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

pub struct MobileAppState(pub Mutex<GatewayState>);

impl Default for MobileAppState {
    fn default() -> Self {
        Self(Mutex::new(GatewayState { auth: memex_mobile_core::session_binding::SessionBindingStore::with_timeout(1800), ..Default::default() }))
    }
}
