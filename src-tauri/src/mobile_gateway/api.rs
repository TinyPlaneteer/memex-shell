use crate::mobile_gateway::chat_host::ChatHost;
use crate::mobile_gateway::GatewayState;
use memex_mobile_core::protocol::{validate_api_path, HostStatus, MAX_REQUEST_BYTES};
use serde_json::{json, Value};

pub struct ApiResponse {
    pub status: u16,
    pub body: String,
}

fn resp(status: u16, v: impl serde::Serialize) -> ApiResponse {
    ApiResponse { status, body: serde_json::to_string(&v).unwrap_or_else(|_| "{}".into()) }
}

fn error(status: u16, code: &str, message: &str) -> ApiResponse {
    resp(status, json!({"code": status, "error": code, "message": message}))
}

pub fn host_status(state: &GatewayState) -> HostStatus {
    let b = crate::mobile_gateway::auth::status(&state.auth, crate::mobile_gateway::now_unix());
    HostStatus {
        host_version: env!("CARGO_PKG_VERSION").to_string(),
        protocol_version: memex_mobile_core::PROTOCOL_VERSION,
        core_version: memex_mobile_core::CORE_VERSION.to_string(),
        host_online: true,
        locked: state.lock.effective(),
        lan_enabled: state.config.lan_enabled,
        relay_configured: !state.config.relay_url.trim().is_empty(),
        app_min_version: "1.0.0".to_string(),
        logged_in: b.logged_in,
        account_id: b.account_id,
        login_session_id: b.login_session_id,
        session_bound: b.session_bound,
        binding_state: b.binding_state,
        test_mode: state.chat.test_mode,
    }
}

fn auth_error(code: &str) -> ApiResponse {
    match code {
        "LOGIN_REQUIRED" => error(401, "LOGIN_REQUIRED", "请先登录账号"),
        "BINDING_REQUIRED" => error(409, "BINDING_REQUIRED", "当前登录会话尚未建立绑定，请重新扫码"),
        "BINDING_REVOKED" => error(409, "BINDING_REVOKED", "当前登录会话绑定已解除"),
        "BINDING_EXPIRED" => error(409, "BINDING_EXPIRED", "当前登录会话绑定已超时，请重新扫码"),
        _ => error(409, "BINDING_REQUIRED", "当前登录会话绑定无效"),
    }
}

/// Network-independent mobile API dispatcher; TLS/relay transport wraps this.
pub fn handle_api(state: &mut GatewayState, method: &str, full_path: &str, body: &[u8]) -> ApiResponse {
    if body.len() > MAX_REQUEST_BYTES { return error(413, "PAYLOAD_TOO_LARGE", "请求超过 72 KiB"); }
    let (path, query) = full_path.split_once('?').unwrap_or((full_path, ""));
    if !validate_api_path(method, path) { return error(404, "NOT_FOUND", "路径不在移动 API 白名单"); }
    let m = method.to_ascii_uppercase();
    let now = crate::mobile_gateway::now_unix();
    if m == "POST" && state.lock.is_locked() {
        return error(423, "HOST_LOCKED", "Windows 宿主已锁定，请本地解锁");
    }
    match (m.as_str(), path) {
        ("GET", "/api/mobile/v1/host/status") => resp(200, host_status(state)),
        ("POST", "/api/mobile/v1/auth/manual") => {
            let v: Value = match serde_json::from_slice(body) { Ok(v) => v, Err(e) => return error(400, "BAD_REQUEST", &format!("JSON 解析失败：{e}")) };
            let account = v.get("account").and_then(|x| x.as_str()).unwrap_or("");
            let method_name = v.get("method").and_then(|x| x.as_str()).unwrap_or("manual");
            match crate::mobile_gateway::auth::manual_login(&mut state.auth, account, method_name, now) {
                Ok(ls) => {
                    crate::append_audit("mobile_login", &ls.account_id, "ok", &format!("method={} ({})", ls.login_method, crate::mobile_gateway::auth::TEST_MODE_LABEL));
                    resp(200, json!({"loginSession": ls, "testMode": true}))
                }
                Err(e) => error(400, "BAD_REQUEST", &e),
            }
        }
        ("POST", "/api/mobile/v1/auth/logout") => {
            crate::mobile_gateway::pairing::logout_and_clear(&mut state.auth);
            resp(200, json!({"ok": true, "message": "已退出登录并解除当前登录会话绑定"}))
        }
        ("POST", "/api/mobile/v1/auth/qr/create") => {
            let v: Value = serde_json::from_slice(body).unwrap_or_else(|_| json!({}));
            let purpose = v.get("purpose").and_then(|x| x.as_str()).unwrap_or("hostLogin");
            match crate::mobile_gateway::auth::create_qr(&mut state.auth, purpose, now) {
                Ok(t) => {
                    crate::append_audit("mobile_login_qr_create", purpose, "ok", "one-time 120s session-scoped");
                    resp(200, json!({"ticket": t}))
                }
                Err(e) => error(400, "BAD_REQUEST", &e),
            }
        }
        ("GET", p) if p.starts_with("/api/mobile/v1/auth/qr/") => {
            let ticket_id = p.trim_start_matches("/api/mobile/v1/auth/qr/");
            match crate::mobile_gateway::auth::qr_status(&mut state.auth, ticket_id, now) {
                Some(t) => resp(200, json!({"ticket": t})),
                None => error(404, "NOT_FOUND", "登录票据不存在"),
            }
        }
        ("POST", "/api/mobile/v1/auth/qr/approve") | ("POST", "/api/mobile/v1/auth/qr/scan") => {
            let v: Value = match serde_json::from_slice(body) { Ok(v) => v, Err(e) => return error(400, "BAD_REQUEST", &format!("JSON 解析失败：{e}")) };
            let ticket_id = v.get("ticketId").and_then(|x| x.as_str()).unwrap_or("");
            let nonce = v.get("nonce").and_then(|x| x.as_str()).unwrap_or("");
            let device_fp = v.get("deviceFingerprint").and_then(|x| x.as_str()).unwrap_or("anonymous");
            let account = v.get("account").and_then(|x| x.as_str()).unwrap_or("");
            let is_approve = path.ends_with("/approve");
            match crate::mobile_gateway::auth::approve_qr(&mut state.auth, ticket_id, nonce, device_fp, now) {
                Ok(t) => {
                    let action = if is_approve { "mobile_login_qr_approve" } else { "mobile_login_qr_scan" };
                    crate::append_audit(action, ticket_id, "ok", "login ticket approved");
                    // Windows 未登录场景：已登录手机扫码同意后，Windows 以同一账号完成本次登录
                    let mut login_session = None;
                    if is_approve && t.purpose == "hostLogin" {
                        let acc = if account.trim().is_empty() { "qr-authorized-user" } else { account.trim() };
                        match crate::mobile_gateway::auth::manual_login(&mut state.auth, acc, "qrHostLogin", now) {
                            Ok(ls) => { login_session = Some(ls); }
                            Err(e) => return error(400, "LOGIN_FAILED", &e),
                        }
                    }
                    resp(200, json!({"ticket": t, "loginSession": login_session}))
                }
                Err(e) => error(400, "LOGIN_TICKET_INVALID", &e),
            }
        }
        ("GET", "/api/mobile/v1/session-binding/status") => {
            resp(200, crate::mobile_gateway::auth::status(&state.auth, now))
        }
        ("POST", "/api/mobile/v1/session-binding/revoke") => {
            crate::mobile_gateway::pairing::revoke_session_binding(&mut state.auth, "api revoke");
            resp(200, crate::mobile_gateway::auth::status(&state.auth, now))
        }
        ("POST", "/api/mobile/v1/pair/confirm") => {
            if let Err(code) = crate::mobile_gateway::auth::require_logged_in(&state.auth) {
                return auth_error(code);
            }
            match serde_json::from_slice::<memex_mobile_core::protocol::PairConfirmRequest>(body) {
                Ok(req) => match crate::mobile_gateway::pairing::confirm_pair(&mut state.pairing, &mut state.auth, &req) {
                    Ok(b) => resp(200, json!({
                        "sessionBindingId": b.session_binding_id,
                        "loginSessionId": b.login_session_id,
                        "deviceId": b.device_id,
                        "hostFingerprint": b.host_fingerprint,
                        "pairedAt": b.bound_at,
                        "state": b.state
                    })),
                    Err(e) => error(400, "PAIRING_INVALID", &e),
                },
                Err(e) => error(400, "BAD_REQUEST", &format!("配对请求解析失败：{e}")),
            }
        }
        _ => {
            if let Err(code) = crate::mobile_gateway::auth::require_binding(&state.auth, now) {
                return auth_error(code);
            }
            state.auth.touch(now);
            match (m.as_str(), path) {
                ("GET", "/api/mobile/v1/sessions") => resp(200, json!({"sessions": state.chat.list_sessions()})),
                ("POST", "/api/mobile/v1/sessions") => match state.chat.create_session(None) {
                    Ok(s) => resp(200, json!({"id": s.id, "title": s.title, "status": s.status, "updatedAt": s.updated_at})),
                    Err(e) => error(500, "INTERNAL", &e),
                },
                ("GET", "/api/mobile/v1/notifications") => resp(200, json!({"notifications": state.chat.notifications()})),
                ("POST", "/api/mobile/v1/device/ping") => resp(200, json!({"ok": true, "sessionScoped": true})),
                _ => handle_session(state, m.as_str(), path, query, body),
            }
        }
    }
}

fn handle_session(state: &mut GatewayState, method: &str, path: &str, query: &str, body: &[u8]) -> ApiResponse {
    let rest = match path.strip_prefix("/api/mobile/v1/sessions/") { Some(r) => r, None => return error(404, "NOT_FOUND", "未知路径") };
    let mut parts = rest.splitn(2, '/');
    let id = parts.next().unwrap_or("");
    let sub = parts.next().unwrap_or("");
    match (method, sub) {
        ("GET", "") => match state.chat.get_session(id) {
            Ok(s) => resp(200, json!({"id": s.id, "title": s.title, "status": s.status, "updatedAt": s.updated_at, "messages": s.messages})),
            Err(e) => error(404, "NOT_FOUND", &e),
        },
        ("GET", "events") => {
            let _after = query.strip_prefix("after=").unwrap_or("0");
            match state.chat.get_session(id) {
                Ok(s) => resp(200, json!({"sessionId": s.id, "status": s.status, "updatedAt": s.updated_at, "messages": s.messages})),
                Err(e) => error(404, "NOT_FOUND", &e),
            }
        },
        ("GET", "approvals") => resp(200, json!({"approvals": state.chat.list_approvals(Some(id))})),
        ("POST", "approval-request") => {
            if !state.chat.test_mode {
                return error(403, "TEST_MODE_REQUIRED", "测试审批触发仅在测试回复模式下允许；真实审批由真实 ChatRunner 产生");
            }
            let v: Value = match serde_json::from_slice(body) { Ok(v) => v, Err(e) => return error(400, "BAD_REQUEST", &format!("JSON 解析失败：{e}")) };
            let action_type = v.get("actionType").and_then(|x| x.as_str()).unwrap_or("write");
            let summary = v.get("summary").and_then(|x| x.as_str()).unwrap_or("测试写授权请求");
            let path = v.get("path").and_then(|x| x.as_str()).map(|s| s.to_string());
            let scope = v.get("scope").and_then(|x| x.as_str()).map(|s| s.to_string());
            let risk = v.get("riskLevel").and_then(|x| x.as_str()).unwrap_or("medium");
            if state.chat.get_session(id).is_err() { return error(404, "NOT_FOUND", "会话不存在"); }
            let a = state.chat.create_approval(id, action_type, summary, path, scope, risk);
            crate::append_audit("mobile_approval_request", &a.approval_id, "created", &format!("risk={}", a.risk_level));
            resp(200, json!({"approval": a}))
        }
        ("GET", "log-summary") => match state.chat.log_summary(id) {
            Ok(lines) => resp(200, json!({"sessionId": id, "lines": lines, "generatedAt": crate::mobile_gateway::now_unix()})),
            Err(e) => error(404, "NOT_FOUND", &e),
        },
        ("POST", "messages") => {
            let v: Value = match serde_json::from_slice(body) { Ok(v) => v, Err(e) => return error(400, "BAD_REQUEST", &format!("JSON 解析失败：{e}")) };
            let cid = v.get("clientMessageId").and_then(|x| x.as_str()).unwrap_or("");
            let content = v.get("content").and_then(|x| x.as_str()).unwrap_or("");
            match state.chat.send_message(id, cid, content) {
                Ok(msg) => resp(200, json!({"message": msg})),
                Err(e) => error(500, "INTERNAL", &e),
            }
        }
        ("POST", "stop") => match state.chat.stop_session(id) {
            Ok(()) => resp(200, json!({"ok": true})),
            Err(e) => error(404, "NOT_FOUND", &e),
        },
        ("POST", "approval") => {
            let v: Value = match serde_json::from_slice(body) { Ok(v) => v, Err(e) => return error(400, "BAD_REQUEST", &format!("JSON 解析失败：{e}")) };
            let aid = v.get("approvalId").and_then(|x| x.as_str()).unwrap_or("");
            let allow = v.get("allow").and_then(|x| x.as_bool()).unwrap_or(false);
            match state.chat.decide_approval(aid, allow) {
                Ok(a) => resp(200, json!({"approval": a})),
                Err(e) => error(400, "APPROVAL_INVALID", &e),
            }
        }
        _ => error(404, "NOT_FOUND", "未知会话接口"),
    }
}

pub fn test_chat_host() -> ChatHost { ChatHost::new(true) }
