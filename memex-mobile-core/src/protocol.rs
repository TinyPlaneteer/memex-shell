use serde::{Deserialize, Serialize};

pub const MAX_REQUEST_BYTES: usize = 72 * 1024;
pub const MAX_RESPONSE_BYTES: usize = 4 * 1024 * 1024;
pub const PAIR_TOKEN_TTL_SECS: u64 = 120;

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct PairPayload {
    pub v: u32,
    pub host_id: String,
    pub host_name: String,
    pub host_pub_key: String,
    pub host_fingerprint: String,
    #[serde(default)]
    pub tls_cert_fingerprint: String,
    pub lan_endpoints: Vec<String>,
    pub relay_url: Option<String>,
    pub pair_token: String,
    #[serde(default)]
    pub login_session_id: Option<String>,
    pub expires_at: u64,
    pub nonce: String,
    pub signature: String,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct PairConfirmRequest {
    pub v: u32,
    pub pair_token: String,
    pub host_fingerprint: String,
    pub device_pub_key_der: String,
    pub device_fingerprint: String,
    pub device_model: String,
    pub platform: String,
    pub nonce: String,
    pub signature: String,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct PairConfirmResponse {
    pub device_id: String,
    pub host_id: String,
    pub host_fingerprint: String,
    pub paired_at: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct MobileEnvelope {
    pub v: u32,
    pub kind: String,
    pub seq: u64,
    pub session_id: String,
    pub nonce: String,
    pub ciphertext: String,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct HostStatus {
    pub host_version: String,
    pub protocol_version: u32,
    pub core_version: String,
    pub host_online: bool,
    pub locked: String,
    pub lan_enabled: bool,
    pub relay_configured: bool,
    pub app_min_version: String,
    #[serde(default)]
    pub logged_in: bool,
    #[serde(default)]
    pub account_id: Option<String>,
    #[serde(default)]
    pub login_session_id: Option<String>,
    #[serde(default)]
    pub session_bound: bool,
    #[serde(default)]
    pub binding_state: String,
    #[serde(default)]
    pub test_mode: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct SessionInfo {
    pub id: String,
    pub title: String,
    pub status: String,
    pub updated_at: u64,
    pub last_message_preview: String,
    pub unread_count: u32,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ChatMessage {
    pub id: String,
    pub client_message_id: String,
    pub role: String,
    pub content: String,
    pub status: String,
    pub created_at: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ApprovalInfo {
    pub approval_id: String,
    pub session_id: String,
    pub action_type: String,
    pub summary: String,
    pub parameters: serde_json::Value,
    pub path: Option<String>,
    pub scope: Option<String>,
    pub risk_level: String,
    pub expires_at: u64,
    pub status: String,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct NotificationInfo {
    pub notification_id: String,
    pub notification_type: String,
    pub session_id: Option<String>,
    pub title: String,
    pub body: String,
    pub created_at: u64,
    pub read: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ApiError {
    pub code: u16,
    pub error: String,
    pub message: String,
}

pub fn validate_api_path(method: &str, path: &str) -> bool {
    let m = method.to_ascii_uppercase();
    if path == "/api/mobile/v1/host/status" || path == "/api/mobile/v1/notifications" || path == "/api/mobile/v1/session-binding/status" {
        return m == "GET";
    }
    if path == "/api/mobile/v1/device/ping"
        || path == "/api/mobile/v1/pair/confirm"
        || path == "/api/mobile/v1/session-binding/revoke"
        || path == "/api/mobile/v1/auth/manual"
        || path == "/api/mobile/v1/auth/logout"
        || path == "/api/mobile/v1/auth/qr/create"
        || path == "/api/mobile/v1/auth/qr/approve"
        || path == "/api/mobile/v1/auth/qr/scan"
    {
        return m == "POST";
    }
    if let Some(id) = path.strip_prefix("/api/mobile/v1/auth/qr/") {
        return m == "GET" && !id.is_empty() && !id.contains('/');
    }
    if path == "/api/mobile/v1/sessions" {
        return m == "GET" || m == "POST";
    }
    if let Some(rest) = path.strip_prefix("/api/mobile/v1/sessions/") {
        let mut parts = rest.splitn(2, '/');
        let id = parts.next().unwrap_or("");
        if uuid::Uuid::parse_str(id).is_err() {
            return false;
        }
        match parts.next() {
            None => m == "GET",
            Some("messages") | Some("stop") | Some("approval") | Some("approval-request") => m == "POST",
            Some("approvals") => m == "GET",
            Some("log-summary") => m == "GET",
            Some("events") => m == "GET",
            _ => false,
        }
    } else {
        false
    }
}
