use memex_mobile_core::protocol::{ApprovalInfo, ChatMessage, NotificationInfo, SessionInfo};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fs;
use std::path::PathBuf;

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StoredSession {
    pub id: String,
    pub title: String,
    pub status: String,
    pub updated_at: u64,
    #[serde(default)]
    pub messages: Vec<ChatMessage>,
}

pub struct ChatHost {
    pub test_mode: bool,
    pub approvals: HashMap<String, ApprovalInfo>,
}

pub trait ChatRunner: Send + Sync {
    fn submit(&self, session_id: &str, content: &str) -> Result<String, String>;
}

pub struct TestRunner;
impl ChatRunner for TestRunner {
    fn submit(&self, _session_id: &str, content: &str) -> Result<String, String> {
        Ok(format!("【测试模式】已收到：{content}"))
    }
}

pub struct CloudChatRunner;
impl ChatRunner for CloudChatRunner {
    fn submit(&self, _session_id: &str, _content: &str) -> Result<String, String> {
        Err("云端聊天接口尚未接入（真实云端待上线，不使用伪造回复）".to_string())
    }
}

pub fn sessions_dir() -> PathBuf { crate::shell_root().join("chat").join("sessions") }

fn session_path(id: &str) -> PathBuf { sessions_dir().join(format!("{id}.json")) }

fn atomic_write(path: &PathBuf, bytes: &[u8]) -> Result<(), String> {
    if let Some(p) = path.parent() { fs::create_dir_all(p).map_err(|e| e.to_string())?; }
    let tmp = path.with_extension("tmp");
    fs::write(&tmp, bytes).map_err(|e| e.to_string())?;
    fs::rename(&tmp, path).map_err(|e| e.to_string())
}

impl ChatHost {
    pub fn new(test_mode: bool) -> Self {
        Self { test_mode, approvals: HashMap::new() }
    }

    pub fn list_sessions(&self) -> Vec<SessionInfo> {
        let mut out = Vec::new();
        if let Ok(rd) = fs::read_dir(sessions_dir()) {
            for ent in rd.flatten() {
                if let Ok(s) = fs::read_to_string(ent.path()) {
                    if let Ok(sess) = serde_json::from_str::<StoredSession>(s.trim_start_matches('\u{feff}')) {
                        out.push(SessionInfo {
                            id: sess.id.clone(),
                            title: sess.title.clone(),
                            status: sess.status.clone(),
                            updated_at: sess.updated_at,
                            last_message_preview: sess.messages.last().map(|m| m.content.chars().take(80).collect()).unwrap_or_default(),
                            unread_count: 0,
                        });
                    }
                }
            }
        }
        out.sort_by(|a, b| b.updated_at.cmp(&a.updated_at));
        out
    }

    pub fn create_session(&mut self, title: Option<String>) -> Result<StoredSession, String> {
        let now = crate::mobile_gateway::now_unix();
        let sess = StoredSession {
            id: uuid::Uuid::new_v4().to_string(),
            title: title.unwrap_or_else(|| "新会话".to_string()),
            status: "idle".to_string(),
            updated_at: now,
            messages: Vec::new(),
        };
        atomic_write(&session_path(&sess.id), serde_json::to_string_pretty(&sess).map_err(|e| e.to_string())?.as_bytes())?;
        Ok(sess)
    }

    pub fn get_session(&self, id: &str) -> Result<StoredSession, String> {
        let s = fs::read_to_string(session_path(id)).map_err(|_| "会话不存在".to_string())?;
        serde_json::from_str(s.trim_start_matches('\u{feff}')).map_err(|e| e.to_string())
    }

    pub fn save_session(&self, sess: &StoredSession) -> Result<(), String> {
        atomic_write(&session_path(&sess.id), serde_json::to_string_pretty(sess).map_err(|e| e.to_string())?.as_bytes())
    }

    pub fn send_message(&mut self, session_id: &str, client_message_id: &str, content: &str) -> Result<ChatMessage, String> {
        if !memex_mobile_core::state::client_message_id_ok(client_message_id) {
            return Err("clientMessageId 非法".into());
        }
        if content.len() > 60 * 1024 { return Err("消息超过大小限制".into()); }
        let mut sess = self.get_session(session_id)?;
        if let Some(existing) = sess.messages.iter().find(|m| m.role == "user" && m.client_message_id == client_message_id) {
            return Ok(existing.clone());
        }
        let now = crate::mobile_gateway::now_unix();
        let user_msg = ChatMessage {
            id: uuid::Uuid::new_v4().to_string(),
            client_message_id: client_message_id.to_string(),
            role: "user".into(),
            content: content.to_string(),
            status: "sent".into(),
            created_at: now,
        };
        sess.messages.push(user_msg.clone());
        sess.status = "running".into();
        sess.updated_at = now;
        self.save_session(&sess)?;

        let runner: Box<dyn ChatRunner> = if self.test_mode { Box::new(TestRunner) } else { Box::new(CloudChatRunner) };
        match runner.submit(session_id, content) {
            Ok(reply) => {
                let bot = ChatMessage {
                    id: uuid::Uuid::new_v4().to_string(),
                    client_message_id: format!("assistant-{}", uuid::Uuid::new_v4()),
                    role: "assistant".into(),
                    content: reply,
                    status: "sent".into(),
                    created_at: crate::mobile_gateway::now_unix(),
                };
                sess.messages.push(bot);
                sess.status = "done".into();
                sess.updated_at = crate::mobile_gateway::now_unix();
                self.save_session(&sess)?;
            }
            Err(e) => {
                sess.status = "failed".into();
                sess.updated_at = crate::mobile_gateway::now_unix();
                self.save_session(&sess)?;
                return Err(e);
            }
        }
        Ok(user_msg)
    }

    pub fn stop_session(&self, session_id: &str) -> Result<(), String> {
        let mut sess = self.get_session(session_id)?;
        sess.status = "done".into();
        sess.updated_at = crate::mobile_gateway::now_unix();
        self.save_session(&sess)?;
        crate::append_audit("mobile_stop", session_id, "ok", "session stopped from mobile");
        Ok(())
    }

    pub fn list_approvals(&mut self, session_id: Option<&str>) -> Vec<ApprovalInfo> {
        let now = crate::mobile_gateway::now_unix();
        for a in self.approvals.values_mut() {
            if a.status == "pending" && a.expires_at <= now { a.status = "expired".to_string(); }
        }
        let mut out: Vec<ApprovalInfo> = self.approvals.values()
            .filter(|a| session_id.map(|s| a.session_id == s).unwrap_or(true))
            .cloned().collect();
        out.sort_by(|a, b| b.expires_at.cmp(&a.expires_at));
        out
    }

    pub fn create_approval(&mut self, session_id: &str, action_type: &str, summary: &str, path: Option<String>, scope: Option<String>, risk: &str) -> ApprovalInfo {
        let now = crate::mobile_gateway::now_unix();
        let info = ApprovalInfo {
            approval_id: uuid::Uuid::new_v4().to_string(),
            session_id: session_id.to_string(),
            action_type: action_type.to_string(),
            summary: summary.to_string(),
            parameters: serde_json::json!({"path": path, "scope": scope}),
            path,
            scope,
            risk_level: risk.to_string(),
            expires_at: now + 300,
            status: "pending".into(),
        };
        self.approvals.insert(info.approval_id.clone(), info.clone());
        info
    }

    pub fn decide_approval(&mut self, approval_id: &str, allow: bool) -> Result<ApprovalInfo, String> {
        let now = crate::mobile_gateway::now_unix();
        let a = self.approvals.get_mut(approval_id).ok_or("审批不存在")?;
        if a.expires_at <= now { a.status = "expired".into(); return Err("审批已过期".into()); }
        if a.status != "pending" { return Err("审批已处理".into()); }
        if allow && a.risk_level == "high" {
            return Err("高风险操作必须由 Windows 本地确认".into());
        }
        a.status = if allow { "approved".into() } else { "denied".into() };
        let result = a.status.clone();
        let out = a.clone();
        crate::append_audit(
            if allow { "mobile_approval_allow" } else { "mobile_approval_deny" },
            approval_id,
            &result,
            &format!("session={} risk={} path={}", out.session_id, out.risk_level, out.path.clone().unwrap_or_default()),
        );
        Ok(out)
    }

    pub fn log_summary(&self, session_id: &str) -> Result<Vec<String>, String> {
        let sess = self.get_session(session_id)?;
        let lines = sess.messages.iter().rev().take(20).map(|m| {
            let mut c: String = m.content.chars().take(160).collect();
            for marker in ["token", "refresh", "access_token", "password", "secret"] {
                c = c.replace(marker, "[REDACTED]");
            }
            format!("{} {}: {}", m.created_at, m.role, c)
        }).collect();
        Ok(lines)
    }

    pub fn notifications(&self) -> Vec<NotificationInfo> {
        self.list_sessions().into_iter().map(|s| NotificationInfo {
            notification_id: format!("n-{}", s.id),
            notification_type: match s.status.as_str() {
                "failed" => "taskFailed",
                "waitingApproval" => "approvalPending",
                "done" => "taskDone",
                _ => "taskDone",
            }.into(),
            session_id: Some(s.id.clone()),
            title: s.title.clone(),
            body: s.last_message_preview.clone(),
            created_at: s.updated_at,
            read: false,
        }).collect()
    }
}

impl Default for ChatHost {
    fn default() -> Self { Self::new(false) }
}
