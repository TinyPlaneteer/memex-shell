use serde::{Deserialize, Serialize};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::{Arc, Mutex};
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TransportConfig {
    pub lan_port: u16,
    pub lan_enabled: bool,
    pub relay_url: String,
}

impl Default for TransportConfig {
    fn default() -> Self {
        Self { lan_port: 43142, lan_enabled: false, relay_url: String::new() }
    }
}

pub fn validate_relay_url(url: &str) -> Result<(), String> {
    let u = url.trim();
    if u.is_empty() { return Ok(()); }
    if u.starts_with("wss://") || u.starts_with("https://") { return Ok(()); }
    if u.starts_with("ws://127.0.0.1") || u.starts_with("http://127.0.0.1") { return Ok(()); }
    Err("中继地址必须是 wss:// 或 https://（本地测试仅允许 127.0.0.1）".to_string())
}

pub fn validate_lan_port(port: u16) -> Result<(), String> {
    if port == 0 || port == 43141 { return Err("端口非法或与本地界面服务 43141 冲突".to_string()); }
    Ok(())
}

pub fn lan_endpoint(port: u16) -> String { format!("0.0.0.0:{port}") }

pub struct TlsMaterial {
    pub cert_der: Vec<u8>,
    pub key_der: Vec<u8>,
}

pub fn make_self_signed_tls() -> Result<TlsMaterial, String> {
    let ck = rcgen::generate_simple_self_signed(vec!["localhost".to_string(), "memex-host".to_string()])
        .map_err(|e| format!("生成 TLS 自签证书失败：{e}"))?;
    let cert_der = ck.cert.der().to_vec();
    let key_der = ck.key_pair.serialize_der();
    Ok(TlsMaterial { cert_der, key_der })
}

pub fn server_config(m: &TlsMaterial) -> Result<rustls::ServerConfig, String> {
    let certs = vec![rustls::pki_types::CertificateDer::from(m.cert_der.clone())];
    let key = rustls::pki_types::PrivateKeyDer::Pkcs8(
        rustls::pki_types::PrivatePkcs8KeyDer::from(m.key_der.clone()),
    );
    rustls::ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .map_err(|e| format!("TLS 服务配置失败：{e}"))
}

fn read_request(stream: &mut impl Read) -> Result<(String, String, Vec<u8>), String> {
    let mut buf = Vec::new();
    let mut tmp = [0u8; 1024];
    let header_end;
    loop {
        let n = stream.read(&mut tmp).map_err(|e| format!("读取请求失败：{e}"))?;
        if n == 0 { return Err("连接提前关闭".into()); }
        buf.extend_from_slice(&tmp[..n]);
        if buf.len() > 96 * 1024 { return Err("请求头过大".into()); }
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            header_end = pos + 4;
            break;
        }
    }
    let head = String::from_utf8_lossy(&buf[..header_end]).to_string();
    let mut lines = head.split("\r\n");
    let req_line = lines.next().unwrap_or("");
    let mut parts = req_line.split_whitespace();
    let method = parts.next().unwrap_or("").to_string();
    let path = parts.next().unwrap_or("/").to_string();
    let mut content_length = 0usize;
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            if k.eq_ignore_ascii_case("content-length") {
                content_length = v.trim().parse::<usize>().unwrap_or(0);
            }
        }
    }
    if content_length > 72 * 1024 { return Err("请求体超过 72 KiB".into()); }
    let mut body = buf[header_end..].to_vec();
    while body.len() < content_length {
        let n = stream.read(&mut tmp).map_err(|e| format!("读取请求体失败：{e}"))?;
        if n == 0 { break; }
        body.extend_from_slice(&tmp[..n]);
    }
    body.truncate(content_length);
    Ok((method, path, body))
}

fn write_response(stream: &mut impl Write, status: u16, body: &str) {
    let reason = match status {
        200 => "OK", 400 => "Bad Request", 401 => "Unauthorized", 403 => "Forbidden",
        404 => "Not Found", 409 => "Conflict", 413 => "Payload Too Large",
        423 => "Locked", 426 => "Upgrade Required", 429 => "Too Many Requests",
        _ => "Internal Server Error",
    };
    let resp = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.as_bytes().len()
    );
    let _ = stream.write_all(resp.as_bytes());
    let _ = stream.flush();
}

/// Serve a single TLS connection: read one HTTP request, dispatch through mobile API whitelist, return JSON.
pub fn serve_tls_connection(
    mut tcp: TcpStream,
    tls_cfg: Arc<rustls::ServerConfig>,
    state: Arc<Mutex<crate::mobile_gateway::GatewayState>>,
) -> Result<(), String> {
    let conn = rustls::ServerConnection::new(tls_cfg).map_err(|e| format!("TLS 握手初始化失败：{e}"))?;
    let mut stream = rustls::StreamOwned::new(conn, tcp);
    // complete handshake via first read in read_request
    let (method, path, body) = match read_request(&mut stream) {
        Ok(v) => v,
        Err(e) => return Err(e),
    };
    let resp = {
        let mut g = state.lock().map_err(|_| "移动网关状态锁失败".to_string())?;
        crate::mobile_gateway::api::handle_api(&mut g, &method, &path, &body)
    };
    write_response(&mut stream, resp.status, &resp.body);
    Ok(())
}

/// Spawn LAN TLS listener loop. If port=0, binds ephemeral port and returns actual port + cert DER.
pub fn spawn_lan_server(
    bind_addr: &str,
    port: u16,
    state: Arc<Mutex<crate::mobile_gateway::GatewayState>>,
) -> Result<(u16, Vec<u8>, Arc<AtomicBool>), String> {
    if port != 0 { validate_lan_port(port)?; }
    let listener = TcpListener::bind((bind_addr, port)).map_err(|e| format!("绑定 LAN TLS 端口失败：{e}"))?;
    let actual_port = listener.local_addr().map_err(|e| e.to_string())?.port();
    let mat = make_self_signed_tls()?;
    let cfg = Arc::new(server_config(&mat)?);
    let cert_der = mat.cert_der.clone();
    let stop = Arc::new(AtomicBool::new(false));
    let stop2 = stop.clone();
    let _ = thread::Builder::new().name("memex-mobile-lan-tls".into()).spawn(move || {
        for incoming in listener.incoming() {
            if stop2.load(Ordering::Relaxed) { break; }
            if let Ok(tcp) = incoming {
                let st = state.clone();
                let c = cfg.clone();
                let _ = thread::Builder::new().name("memex-mobile-lan-conn".into()).spawn(move || {
                    let _ = serve_tls_connection(tcp, c, st);
                });
            }
        }
    });
    Ok((actual_port, cert_der, stop))
}

/// Relay WSS transport placeholder status: URL validation done; real relay handshake is wired in下一批.
pub fn relay_wire_status(relay_url: &str) -> String {
    if relay_url.trim().is_empty() { "未配置".to_string() } else { "已配置（WSS 出站待接入）".to_string() }
}
