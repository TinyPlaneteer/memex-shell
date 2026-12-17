// ==============================================================================
// 模块名称: memex-mobile-core 登录会话绑定核心
// 版本: v0.1.1-20261216232023
// 更新时间: 2026-12-16 23:20:23 UTC+8
// File Name: session_binding.rs
// File Path: /本地界面与云端授权部署权威设计/memex-mobile-core/src/session_binding.rs
// 项目: memex
// 基于: 门1 v1.0.3 / 门2 v1.0.4 / 移动网关契约 v1.1.0
// ==============================================================================

use crate::error::{CoreError, CoreResult};
use serde::{Deserialize, Serialize};

pub const LOGIN_QR_TTL_SECS: u64 = 120;
pub const SESSION_BINDING_IDLE_SECS: u64 = 1800;

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct LoginSession {
    pub login_session_id: String,
    pub account_id: String,
    pub account_name: String,
    pub logged_in: bool,
    pub login_method: String,
    pub created_at: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct LoginQrTicket {
    pub ticket_id: String,
    pub purpose: String,
    pub status: String,
    pub nonce: String,
    pub created_at: u64,
    pub expires_at: u64,
    pub approved_by_device_fingerprint: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct SessionBindingInfo {
    pub session_binding_id: String,
    pub login_session_id: String,
    pub host_id: String,
    pub host_name: String,
    pub host_platform: String,
    pub host_fingerprint: String,
    pub device_id: String,
    pub device_model: String,
    pub device_fingerprint: String,
    pub relay_url: Option<String>,
    pub bound_at: u64,
    pub state: String,
}

/// 仅内存态的当前登录会话绑定；不实现任何持久化序列化落盘。
#[derive(Clone, Debug, Default)]
pub struct SessionBindingStore {
    pub login: Option<LoginSession>,
    pub binding: Option<SessionBindingInfo>,
    pub qr: Option<LoginQrTicket>,
    pub last_activity_at: u64,
    pub idle_timeout_secs: u64,
}

impl SessionBindingStore {
    pub fn with_timeout(idle_timeout_secs: u64) -> Self {
        Self { idle_timeout_secs, ..Default::default() }
    }

    pub fn create_login(&mut self, login_session_id: &str, account_id: &str, account_name: &str, method: &str, now_secs: u64) -> CoreResult<LoginSession> {
        if login_session_id.trim().is_empty() || account_id.trim().is_empty() {
            return Err(CoreError::InvalidInput("login session/account empty".into()));
        }
        self.binding = None;
        self.qr = None;
        let s = LoginSession {
            login_session_id: login_session_id.to_string(),
            account_id: account_id.to_string(),
            account_name: account_name.to_string(),
            logged_in: true,
            login_method: method.to_string(),
            created_at: now_secs,
        };
        self.login = Some(s.clone());
        self.last_activity_at = now_secs;
        Ok(s)
    }

    pub fn is_logged_in(&self) -> bool {
        self.login.as_ref().map(|l| l.logged_in).unwrap_or(false)
    }

    pub fn create_login_qr(&mut self, ticket_id: &str, purpose: &str, nonce: &str, now_secs: u64) -> CoreResult<LoginQrTicket> {
        if ticket_id.trim().is_empty() || nonce.trim().is_empty() {
            return Err(CoreError::InvalidInput("ticket/nonce empty".into()));
        }
        if purpose != "hostLogin" && purpose != "clientLogin" {
            return Err(CoreError::InvalidInput("purpose invalid".into()));
        }
        let t = LoginQrTicket {
            ticket_id: ticket_id.to_string(),
            purpose: purpose.to_string(),
            status: "pending".into(),
            nonce: nonce.to_string(),
            created_at: now_secs,
            expires_at: now_secs + LOGIN_QR_TTL_SECS,
            approved_by_device_fingerprint: None,
        };
        self.qr = Some(t.clone());
        Ok(t)
    }

    pub fn approve_login_qr(&mut self, ticket_id: &str, nonce: &str, device_fp: &str, now_secs: u64) -> CoreResult<()> {
        let t = self.qr.as_mut().ok_or_else(|| CoreError::PairingInvalid("login ticket missing".into()))?;
        if t.status != "pending" {
            return Err(CoreError::PairingInvalid("login ticket already handled".into()));
        }
        if t.expires_at <= now_secs {
            t.status = "expired".into();
            return Err(CoreError::PairingExpired);
        }
        if t.ticket_id != ticket_id || t.nonce != nonce {
            return Err(CoreError::PairingInvalid("login ticket mismatch".into()));
        }
        t.status = "approved".into();
        t.approved_by_device_fingerprint = Some(device_fp.to_string());
        Ok(())
    }

    pub fn bind(&mut self, info: SessionBindingInfo, now_secs: u64) -> CoreResult<()> {
        let login = self.login.as_ref().ok_or(CoreError::Forbidden("login required".into()))?;
        if !login.logged_in {
            return Err(CoreError::Forbidden("login required".into()));
        }
        if info.login_session_id != login.login_session_id {
            return Err(CoreError::Forbidden("login session mismatch".into()));
        }
        if self.binding.as_ref().map(|b| b.state == "active").unwrap_or(false) {
            return Err(CoreError::PairingInvalid("session binding already active".into()));
        }
        self.binding = Some(info);
        self.last_activity_at = now_secs;
        Ok(())
    }

    pub fn touch(&mut self, now_secs: u64) {
        if self.binding.is_some() {
            self.last_activity_at = now_secs;
        }
    }

    pub fn is_bound(&mut self, now_secs: u64) -> bool {
        if let Some(b) = &self.binding {
            if b.state != "active" {
                return false;
            }
            let timeout = if self.idle_timeout_secs == 0 { SESSION_BINDING_IDLE_SECS } else { self.idle_timeout_secs };
            if now_secs.saturating_sub(self.last_activity_at) > timeout {
                self.revoke();
                return false;
            }
            return true;
        }
        false
    }

    pub fn require_binding(&self, now_secs: u64) -> CoreResult<&SessionBindingInfo> {
        let b = self.binding.as_ref().ok_or(CoreError::Forbidden("binding required".into()))?;
        if b.state != "active" {
            return Err(CoreError::Forbidden("binding revoked".into()));
        }
        let timeout = if self.idle_timeout_secs == 0 { SESSION_BINDING_IDLE_SECS } else { self.idle_timeout_secs };
        if now_secs.saturating_sub(self.last_activity_at) > timeout {
            return Err(CoreError::PairingExpired);
        }
        Ok(b)
    }

    pub fn revoke(&mut self) {
        if let Some(b) = self.binding.as_mut() {
            b.state = "revoked".into();
        }
        self.binding = None;
    }

    /// 退出登录：清除登录会话、当前会话绑定与登录票据；不影响其他设备/端账号会话。
    pub fn logout(&mut self) {
        self.login = None;
        self.binding = None;
        self.qr = None;
        self.last_activity_at = 0;
    }
}
