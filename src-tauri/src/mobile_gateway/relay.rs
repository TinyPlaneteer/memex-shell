use serde::{Deserialize, Serialize};
use std::time::Duration;
use tungstenite::{connect, Message};
use url::Url;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RelayRoomRequest {
    pub host_id: String,
    pub lookup_hash: String,
    pub protocol_version: u32,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RelayRoomResponse {
    pub room_id: String,
    pub host_token: String,
    pub client_token: String,
    pub expires_at: u64,
}

fn relay_ws_url(base: &str, path: &str) -> Result<String, String> {
    let raw = base.trim();
    if raw.is_empty() { return Err("未配置中继地址".into()); }
    let mut u = Url::parse(raw).map_err(|e| format!("中继地址非法：{e}"))?;
    match u.scheme() {
        "https" => u.set_scheme("wss").map_err(|_| "中继协议转换失败")?,
        "http" if u.host_str() == Some("127.0.0.1") => u.set_scheme("ws").map_err(|_| "中继协议转换失败")?,
        "wss" | "ws" if u.host_str() == Some("127.0.0.1") => {}
        "wss" => {}
        _ => return Err("中继地址必须是 wss:// 或 https://（本地测试仅允许 127.0.0.1）".into()),
    }
    u.set_path(path);
    Ok(u.to_string())
}

/// Establish an outbound WSS connection to a configured relay and perform one JSON handshake.
/// Production relay endpoint is configurable (not hardcoded). Returns the open socket for frame loop.
pub fn connect_relay(
    relay_base: &str,
    room_id: &str,
    token: &str,
) -> Result<(tungstenite::WebSocket<tungstenite::stream::MaybeTlsStream<std::net::TcpStream>>, String), String> {
    if relay_base.trim().is_empty() { return Err("未配置中继地址".into()); }
    let ws_url = relay_ws_url(relay_base, &format!("/v1/rooms/{room_id}/host"))?;
    use tungstenite::client::IntoClientRequest;
    let mut req = ws_url.as_str().into_client_request().map_err(|e| format!("构造中继请求失败：{e}"))?;
    req.headers_mut().insert(
        "Authorization",
        tungstenite::http::HeaderValue::from_str(&format!("Bearer {token}"))
            .map_err(|e| format!("中继认证头非法：{e}"))?,
    );
    let (mut ws, _resp) = connect(req).map_err(|e| format!("连接中继 WSS 失败：{e}"))?;
    let hello = format!(r#"{{"type":"hello","protocolVersion":{},"room":"{}"}}"#, memex_mobile_core::PROTOCOL_VERSION, room_id);
    ws.send(Message::Text(hello)).map_err(|e| format!("发送中继握手失败：{e}"))?;
    let reply = ws.read().map_err(|e| format!("读取中继握手失败：{e}"))?;
    match reply {
        Message::Text(t) => Ok((ws, t)),
        other => Err(format!("中继返回非文本帧：{other:?}")),
    }
}

pub fn relay_wire_status(relay_url: &str) -> String {
    if relay_url.trim().is_empty() {
        "未配置".to_string()
    } else {
        match relay_ws_url(relay_url, "/v1/rooms") {
            Ok(_) => "已配置（WSS 出站就绪，待中继服务器握手）".to_string(),
            Err(e) => format!("地址非法：{e}"),
        }
    }
}

pub fn relay_timeout() -> Duration { Duration::from_secs(10) }
