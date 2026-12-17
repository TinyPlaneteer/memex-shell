use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum HostState {
    Unbound,
    Pairing,
    BoundOnline,
    BoundOffline,
    Locked,
    Error,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum SessionStatus {
    Idle,
    Running,
    Done,
    Failed,
    WaitingApproval,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum MessageStatus {
    Sending,
    Sent,
    Failed,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ApprovalStatus {
    Pending,
    Approved,
    Denied,
    Expired,
}

pub fn can_send(host: &HostState) -> bool {
    matches!(host, HostState::BoundOnline)
}

pub fn can_edit_draft(host: &HostState) -> bool {
    !matches!(host, HostState::Unbound | HostState::Pairing)
}

pub fn is_read_only(host: &HostState) -> bool {
    matches!(host, HostState::BoundOffline | HostState::Locked | HostState::Error)
}

pub fn next_message_status(current: &MessageStatus, delivered: bool) -> MessageStatus {
    match (current, delivered) {
        (MessageStatus::Sending, true) => MessageStatus::Sent,
        (MessageStatus::Sending, false) => MessageStatus::Failed,
        (MessageStatus::Failed, true) => MessageStatus::Sent,
        (MessageStatus::Failed, false) => MessageStatus::Failed,
        (other, _) => other.clone(),
    }
}

pub fn approval_transition(current: &ApprovalStatus, allow: Option<bool>, expired_at: bool) -> ApprovalStatus {
    if expired_at {
        return ApprovalStatus::Expired;
    }
    match current {
        ApprovalStatus::Pending => match allow {
            Some(true) => ApprovalStatus::Approved,
            Some(false) => ApprovalStatus::Denied,
            None => ApprovalStatus::Pending,
        },
        other => other.clone(),
    }
}

pub fn client_message_id_ok(id: &str) -> bool {
    !id.trim().is_empty() && id.len() <= 128 && id.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
}
