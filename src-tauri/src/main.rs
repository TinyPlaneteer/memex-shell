// ==============================================================================
// 模块名称: memex 壳工程后端命令
// 版本: v1.0.12-20261216130812
// 更新时间: 2026-12-16 13:08:12 UTC+8
// 总函数数: 78
// File Name: main.rs
// File Path: /本地界面与云端授权部署权威设计/memex-shell/src-tauri/src/main.rs
// 项目: memex
// 基于: Tauri 2 + Rust 标准库 + reqwest(blocking/rustls) + sha2
// ==============================================================================

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::net::{TcpListener, TcpStream, ToSocketAddrs};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tauri::{Emitter, State};
use uuid::Uuid;

mod mobile_gateway;

const SERVICE_PORT: u16 = 43141;

// === 1. 数据结构 ===
#[derive(Clone, Serialize)]
struct ValidationItem {
    key: String,
    label: String,
    ok: bool,
    detail: String,
}

#[derive(Clone, Serialize)]
struct ServiceInfo {
    url: String,
    session: String,
    port: u16,
}

struct ServiceHandle {
    stop: Arc<AtomicBool>,
    session: String,
    owned: bool,
}

#[derive(Default)]
struct AppState {
    service: Mutex<Option<ServiceHandle>>,
    image_running: Mutex<bool>,
    last_verify: Mutex<Option<String>>,
    image_error: Mutex<Option<String>>,
    access_token: Mutex<Option<AccessToken>>,
    mobile: Arc<Mutex<mobile_gateway::GatewayState>>,
}

#[derive(Clone, Serialize, Deserialize, Default)]
struct ImageManifest {
    #[serde(default)]
    version: String,
    #[serde(default)]
    url: String,
    #[serde(default)]
    sha256: String,
    #[serde(default)]
    size: u64,
}

#[derive(Clone, Serialize, Deserialize, Default)]
struct InstalledInfo {
    #[serde(default)]
    version: String,
    #[serde(default)]
    sha256: String,
    #[serde(default)]
    size: u64,
    #[serde(default)]
    path: String,
    #[serde(default)]
    installed_at: String,
}

#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
struct ImageStatus {
    state: String,
    installed_version: String,
    manifest_version: String,
    size: u64,
    sha256: String,
    path: String,
    manifest_configured: bool,
    qemu_ready: bool,
    last_verify: String,
    message: String,
}

#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
struct ImageProgress {
    state: String,
    percent: u32,
    received: u64,
    total: u64,
    version: String,
    message: String,
}

#[derive(Clone, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
struct GuestIdentity {
    username: String,
    hostname: String,
    updated_at: String,
}

#[derive(Clone, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
struct NetworkWhitelist {
    default_policy: String,
    allowed_domains: Vec<String>,
    updated_at: String,
}

#[derive(Clone, Serialize, Deserialize, Default)]
struct AuditEntry {
    time: String,
    action: String,
    target: String,
    result: String,
    detail: String,
}

#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
struct GuestStatus {
    configured: bool,
    username: String,
    hostname: String,
    updated_at: String,
    qemu_ready: bool,
}

#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
struct NetworkStatus {
    configured: bool,
    default_policy: String,
    allowed_domains: Vec<String>,
    updated_at: String,
    qemu_ready: bool,
}

#[derive(Clone, Serialize)]
struct NetworkCheckItem {
    domain: String,
    reachable: bool,
    detail: String,
}

#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
struct NetworkCheckResult {
    config_ok: bool,
    results: Vec<NetworkCheckItem>,
    vendor_blocked_sample: String,
    vendor_blocked_by_config: bool,
    qemu_ready: bool,
    message: String,
}

#[derive(Clone, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
struct FileBoundary {
    project_path: String,
    mode: String,
    write_authorized: bool,
    updated_at: String,
}

#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
struct FileBoundaryStatus {
    configured: bool,
    project_path: String,
    mode: String,
    write_authorized: bool,
    updated_at: String,
    qemu_ready: bool,
    valid: bool,
    message: String,
}

#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
struct FileBoundaryCheck {
    valid: bool,
    message: String,
    project_path: String,
    write_authorized: bool,
    qemu_ready: bool,
}

struct AccessToken {
    #[allow(dead_code)]
    token: String,
    expires_at: u64,
}

#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
struct CredentialStatus {
    logged_in: bool,
    refresh_saved: bool,
    access_state: String,
    access_expires_at: String,
    remaining_sec: u64,
    source: String,
    qemu_ready: bool,
}

#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
struct BoundInfo {
    user_id: String,
    product: String,
    model_pool: String,
}

#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
struct SecondaryApiStatus {
    state: String,
    token_format: String,
    request_header: String,
    bound_to: BoundInfo,
    quota: String,
    rate: String,
    expires_at: String,
    revoked: bool,
    gateway: String,
}

const DEFAULT_GUEST_HOSTNAME: &str = "memex-guest-01";
const DEFAULT_ALLOWED_DOMAINS: [&str; 2] = ["api.blueberrypie.co", "pay.blueberrypie.co"];
const VENDOR_BLOCKLIST: [&str; 5] = [
    "deepseek.com",
    "openai.com",
    "anthropic.com",
    "bybit.com",
    "tradingview.com",
];

// === 2. 工具函数 ===
fn validation_item(key: &str, label: &str, ok: bool, detail: &str) -> ValidationItem {
    ValidationItem {
        key: key.to_string(),
        label: label.to_string(),
        ok,
        detail: detail.to_string(),
    }
}

fn port_available(port: u16) -> bool {
    TcpListener::bind(("127.0.0.1", port)).is_ok()
}

fn disk_writable() -> bool {
    let probe = std::env::temp_dir().join(format!("memex_shell_probe_{}.tmp", Uuid::new_v4()));
    let ok = fs::write(&probe, b"ok").is_ok();
    let _ = fs::remove_file(&probe);
    ok
}

fn service_health_ok() -> bool {
    let addr = std::net::SocketAddr::from(([127, 0, 0, 1], SERVICE_PORT));
    let timeout = Duration::from_millis(300);
    let mut stream = match TcpStream::connect_timeout(&addr, timeout) {
        Ok(s) => s,
        Err(_) => return false,
    };
    let _ = stream.set_read_timeout(Some(timeout));
    let req = format!(
        "GET /health HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nConnection: close\r\n\r\n",
        SERVICE_PORT
    );
    if stream.write_all(req.as_bytes()).is_err() {
        return false;
    }
    let mut resp = String::new();
    let _ = stream.read_to_string(&mut resp);
    resp.contains("200 OK") && resp.contains("\"ok\":true")
}

fn now_epoch() -> String {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs().to_string())
        .unwrap_or_else(|_| "0".to_string())
}

fn shell_root() -> PathBuf {
    #[cfg(target_os = "windows")]
    {
        if let Ok(v) = std::env::var("LOCALAPPDATA") {
            if !v.is_empty() {
                return PathBuf::from(v).join("memex-shell");
            }
        }
    }
    if let Ok(v) = std::env::var("HOME") {
        if !v.is_empty() {
            return PathBuf::from(v).join(".local").join("share").join("memex-shell");
        }
    }
    std::env::temp_dir().join("memex-shell")
}

fn images_dir() -> PathBuf {
    shell_root().join("images")
}

fn workspace_dir() -> PathBuf {
    shell_root().join("workspace")
}

fn guest_identity_path() -> PathBuf {
    shell_root().join("guest-identity.json")
}

fn network_whitelist_path() -> PathBuf {
    shell_root().join("network-whitelist.json")
}

fn audit_log_path() -> PathBuf {
    shell_root().join("audit.jsonl")
}

fn file_boundaries_path() -> PathBuf {
    shell_root().join("file-boundaries.json")
}

fn read_file_boundary() -> Option<FileBoundary> {
    let mut b = read_json_file::<FileBoundary>(&file_boundaries_path())?;
    if !b.project_path.is_empty() {
        b.project_path = path_display(Path::new(&b.project_path));
    }
    Some(b)
}

fn path_display(p: &Path) -> String {
    let s = p.to_string_lossy().to_string();
    let sep = char::from(92);
    let prefix: String = [sep, sep, '?', sep].iter().collect();
    let unc_prefix: String = [sep, sep, '?', sep, 'U', 'N', 'C', sep].iter().collect();
    if let Some(rest) = s.strip_prefix(&unc_prefix) {
        return format!("{}{}", sep.to_string().repeat(2), rest);
    }
    if let Some(rest) = s.strip_prefix(&prefix) {
        return rest.to_string();
    }
    s
}

fn write_file_boundary(b: &FileBoundary) -> Result<(), String> {
    fs::create_dir_all(shell_root()).map_err(|e| format!("创建数据目录失败：{}", e))?;
    let text = serde_json::to_string_pretty(b).map_err(|e| format!("序列化失败：{}", e))?;
    fs::write(file_boundaries_path(), text).map_err(|e| format!("写入 file-boundaries.json 失败：{}", e))
}

fn normalize_path_key(p: &Path) -> String {
    p.to_string_lossy()
        .to_lowercase()
        .replace(char::from(92), "/")
        .trim_end_matches('/')
        .to_string()
}

fn validate_project_path(input: &str) -> Result<String, String> {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return Err("项目目录不能为空".to_string());
    }
    let p = Path::new(trimmed);
    if !p.is_absolute() {
        return Err("项目目录必须是绝对路径".to_string());
    }
    if !p.exists() {
        return Err("项目目录不存在".to_string());
    }
    if !p.is_dir() {
        return Err("项目目录不是文件夹".to_string());
    }
    let canonical = fs::canonicalize(p).map_err(|e| format!("解析项目目录失败：{}", e))?;
    let canon = normalize_path_key(&canonical);
    if canonical.parent().is_none() || canon.is_empty() {
        return Err("禁止选择磁盘根目录".to_string());
    }
    let mut home_norm = String::new();
    for key in ["USERPROFILE", "HOME"] {
        if let Ok(v) = std::env::var(key) {
            if !v.trim().is_empty() {
                if let Ok(c) = fs::canonicalize(PathBuf::from(v)) {
                    home_norm = normalize_path_key(&c);
                    break;
                }
            }
        }
    }
    if !home_norm.is_empty() {
        if canon == home_norm {
            return Err("禁止选择宿主家目录本身".to_string());
        }
        if home_norm.starts_with(&format!("{}/", canon)) {
            return Err("禁止选择包含宿主家目录的上级目录".to_string());
        }
    }
    if let Ok(local) = std::env::var("LOCALAPPDATA") {
        if !local.trim().is_empty() {
            if let Ok(c) = fs::canonicalize(PathBuf::from(local)) {
                let local_norm = normalize_path_key(&c);
                if !local_norm.is_empty()
                    && (canon == local_norm || canon.starts_with(&format!("{}/", local_norm)))
                {
                    return Err("禁止选择 AppData 目录及其子路径".to_string());
                }
            }
        }
    }
    let forbidden_segments = [
        "/.ssh", "/.gnupg", "/.aws", "/.config/gcloud", "/.kube",
    ];
    for seg in forbidden_segments {
        if canon.contains(seg) {
            return Err(format!("禁止选择密钥/凭证目录（命中 {}）", seg));
        }
    }
    let browser_segments = [
        "/google/chrome", "/microsoft/edge", "/mozilla/firefox",
    ];
    for seg in browser_segments {
        if canon.contains(seg) {
            return Err("禁止选择浏览器资料目录及其子路径".to_string());
        }
    }
    if canon.contains("/appdata") {
        return Err("禁止选择 AppData 目录及其子路径".to_string());
    }
    Ok(path_display(&canonical))
}

fn keyring_entry() -> Result<keyring::Entry, String> {
    keyring::Entry::new("memex-shell", "refresh").map_err(|e| format!("打开系统凭据库失败：{}", e))
}

fn refresh_present() -> bool {
    match keyring_entry() {
        Ok(e) => e.get_password().is_ok(),
        Err(_) => false,
    }
}

fn credential_status_of(state: &AppState) -> CredentialStatus {
    let refresh_saved = refresh_present();
    let mut access_state = "none".to_string();
    let mut access_expires_at = String::new();
    let mut remaining_sec: u64 = 0;
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    if let Ok(g) = state.access_token.lock() {
        if let Some(a) = g.as_ref() {
            access_expires_at = a.expires_at.to_string();
            if now < a.expires_at {
                access_state = "valid".to_string();
                remaining_sec = a.expires_at - now;
            } else {
                access_state = "expired".to_string();
            }
        }
    }
    CredentialStatus {
        logged_in: refresh_saved,
        refresh_saved,
        access_state,
        access_expires_at,
        remaining_sec,
        source: "local-skeleton".to_string(),
        qemu_ready: qemu_ready(),
    }
}

fn read_json_file<T: for<'de> Deserialize<'de>>(path: &Path) -> Option<T> {
    let text = fs::read_to_string(path).ok()?;
    let text = text.trim_start_matches('\u{feff}');
    serde_json::from_str(text).ok()
}

fn valid_domain(d: &str) -> bool {
    if d.is_empty()
        || d.len() > 253
        || d.contains(' ')
        || d.contains('/')
        || d.contains(':')
        || d.starts_with('.')
        || d.ends_with('.')
        || !d.contains('.')
    {
        return false;
    }
    d.chars().all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-')
}

fn valid_hostname(h: &str) -> bool {
    if h.len() < 2 || h.len() > 63 {
        return false;
    }
    let first_ok = h.chars().next().map(|c| c.is_ascii_alphanumeric()).unwrap_or(false);
    let last_ok = h.chars().last().map(|c| c.is_ascii_alphanumeric()).unwrap_or(false);
    first_ok
        && last_ok
        && h.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
}

fn vendor_blocked(d: &str) -> bool {
    let lower = d.to_lowercase();
    VENDOR_BLOCKLIST
        .iter()
        .any(|v| lower == *v || lower.ends_with(&format!(".{}", v)))
}

fn append_audit(action: &str, target: &str, result: &str, detail: &str) {
    let _ = fs::create_dir_all(shell_root());
    let entry = AuditEntry {
        time: now_epoch(),
        action: action.to_string(),
        target: target.to_string(),
        result: result.to_string(),
        detail: detail.to_string(),
    };
    if let Ok(line) = serde_json::to_string(&entry) {
        if let Ok(mut f) = OpenOptions::new()
            .create(true)
            .append(true)
            .open(audit_log_path())
        {
            let _ = writeln!(f, "{}", line);
        }
    }
}

fn read_audit_tail(limit: usize) -> Vec<AuditEntry> {
    let text = match fs::read_to_string(audit_log_path()) {
        Ok(t) => t,
        Err(_) => return Vec::new(),
    };
    let mut entries: Vec<AuditEntry> = text
        .lines()
        .filter(|l| !l.trim().is_empty())
        .filter_map(|l| serde_json::from_str::<AuditEntry>(l.trim_start_matches('\u{feff}')).ok())
        .collect();
    if entries.len() > limit {
        entries = entries.split_off(entries.len() - limit);
    }
    entries
}

fn installed_path() -> PathBuf {
    images_dir().join("installed.json")
}

fn previous_path() -> PathBuf {
    images_dir().join("previous.json")
}

fn manifest_paths() -> Vec<PathBuf> {
    let mut paths: Vec<PathBuf> = Vec::new();
    if let Ok(p) = std::env::var("MEMEX_IMAGE_MANIFEST") {
        if !p.is_empty() {
            paths.push(PathBuf::from(p));
        }
    }
    paths.push(shell_root().join("image-manifest.json"));
    paths.push(PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("resources").join("image-manifest.json"));
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            paths.push(dir.join("resources").join("image-manifest.json"));
        }
    }
    paths
}

fn load_manifest() -> Option<(ImageManifest, PathBuf)> {
    for p in manifest_paths() {
        if !p.is_file() {
            continue;
        }
        if let Ok(text) = fs::read_to_string(&p) {
            let text = text.trim_start_matches('\u{feff}');
            if let Ok(m) = serde_json::from_str::<ImageManifest>(text) {
                return Some((m, p));
            }
        }
    }
    None
}

fn manifest_configured(m: &ImageManifest) -> bool {
    let sha_ok = m.sha256.len() == 64 && m.sha256.chars().all(|c| c.is_ascii_hexdigit());
    !m.version.is_empty()
        && (m.url.starts_with("file://")
            || m.url.starts_with("http://")
            || m.url.starts_with("https://"))
        && sha_ok
        && m.size > 0
}

fn read_installed() -> Option<InstalledInfo> {
    let text = fs::read_to_string(installed_path()).ok()?;
    serde_json::from_str::<InstalledInfo>(&text).ok()
}

fn write_installed(info: &InstalledInfo) -> Result<(), String> {
    fs::create_dir_all(images_dir()).map_err(|e| format!("创建镜像目录失败：{}", e))?;
    let text = serde_json::to_string_pretty(info).map_err(|e| format!("序列化失败：{}", e))?;
    fs::write(installed_path(), text).map_err(|e| format!("写入 installed.json 失败：{}", e))
}

fn qemu_ready() -> bool {
    Command::new("qemu-system-x86_64")
        .arg("--version")
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false)
}

fn valid_version_name(v: &str) -> bool {
    !v.is_empty() && v.chars().all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '_' || c == '-')
}

fn url_file_name(url: &str) -> String {
    let tail = url.rsplit('/').next().unwrap_or("").split('?').next().unwrap_or("");
    if tail.is_empty() || tail.contains(':') || tail.contains('\\') {
        return "image.bin".to_string();
    }
    tail.chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '.' || *c == '_' || *c == '-')
        .collect::<String>()
}

fn file_url_to_path(url: &str) -> PathBuf {
    let raw = url.strip_prefix("file://").unwrap_or(url);
    let decoded = raw.replace("%20", " ");
    #[cfg(target_os = "windows")]
    {
        if decoded.starts_with('/') && decoded.len() > 2 && decoded.as_bytes()[2] == b':' {
            return PathBuf::from(&decoded[1..]);
        }
    }
    PathBuf::from(decoded)
}

fn sha256_file(path: &Path) -> Result<String, String> {
    let mut f = File::open(path).map_err(|e| format!("打开文件失败：{}", e))?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 65536];
    loop {
        let n = f.read(&mut buf).map_err(|e| format!("读取文件失败：{}", e))?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(format!("{:x}", hasher.finalize()))
}

fn emit_progress(app: &tauri::AppHandle, state: &str, percent: u32, received: u64, total: u64, version: &str, message: &str) {
    let _ = app.emit(
        "image-progress",
        ImageProgress {
            state: state.to_string(),
            percent,
            received,
            total,
            version: version.to_string(),
            message: message.to_string(),
        },
    );
    let _ = app.emit(
        "shell-log",
        serde_json::json!({ "message": message, "cls": "dim" }),
    );
}

fn safe_remove(path: &Path, root_canon: &Path) -> Result<(), String> {
    if !path.exists() {
        return Ok(());
    }
    let canon = fs::canonicalize(path).map_err(|e| format!("解析路径失败 {}：{}", path.display(), e))?;
    if !canon.starts_with(root_canon) {
        return Err(format!("拒绝删除越界路径：{}", canon.display()));
    }
    if canon.is_dir() {
        fs::remove_dir_all(&canon).map_err(|e| format!("删除目录失败 {}：{}", canon.display(), e))
    } else {
        fs::remove_file(&canon).map_err(|e| format!("删除文件失败 {}：{}", canon.display(), e))
    }
}

// === 3. 启动校验与本地服务命令 ===
#[tauri::command]
fn validate_environment(app: tauri::AppHandle) -> Vec<ValidationItem> {
    let bind_ok = port_available(SERVICE_PORT);
    let running_ok = !bind_ok && service_health_ok();
    let port_ok = bind_ok || running_ok;
    let port_detail = if bind_ok {
        "可用"
    } else if running_ok {
        "已有本地服务在运行（可复用）"
    } else {
        "被占用"
    };
    let runtime_ok = true;
    let disk_ok = disk_writable();
    let update_ok = true;

    let items = vec![
        validation_item("port", "端口 43141", port_ok, port_detail),
        validation_item("runtime", "运行时", runtime_ok, "内置本地服务可用"),
        validation_item("disk", "磁盘", disk_ok, if disk_ok { "可写" } else { "不可写" }),
        validation_item("update", "更新", update_ok, "骨架阶段已跳过更新检查"),
    ];

    let _ = app.emit(
        "shell-log",
        serde_json::json!({
            "message": format!("启动校验完成：端口={} 运行时={} 磁盘={} 更新={}", port_ok, runtime_ok, disk_ok, update_ok),
            "cls": "dim"
        }),
    );
    items
}

fn handle_connection(mut stream: TcpStream) {
    let mut buf = [0u8; 2048];
    let _ = stream.read(&mut buf);
    let req = String::from_utf8_lossy(&buf);
    let path = req
        .lines()
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .unwrap_or("/");

    let (content_type, body) = if path.starts_with("/health") {
        (
            "application/json; charset=utf-8",
            "{\"ok\":true,\"service\":\"memex-local-ui\"}".to_string(),
        )
    } else {
        (
            "text/html; charset=utf-8",
            "<!doctype html><html lang=\"zh-CN\"><head><meta charset=\"utf-8\"><title>memex 本地界面占位</title></head><body><h1>memex 本地界面服务已启动</h1><p>27-2 骨架阶段占位页，正式会话主界面待接入。</p></body></html>".to_string(),
        )
    };

    let resp = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: {}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        content_type,
        body.len(),
        body
    );
    let _ = stream.write_all(resp.as_bytes());
    let _ = stream.flush();
}

fn spawn_server(stop: Arc<AtomicBool>) -> Result<(), String> {
    let listener = TcpListener::bind(("127.0.0.1", SERVICE_PORT))
        .map_err(|e| format!("端口 {} 绑定失败：{}", SERVICE_PORT, e))?;
    listener
        .set_nonblocking(true)
        .map_err(|e| format!("设置非阻塞失败：{}", e))?;

    thread::spawn(move || {
        while !stop.load(Ordering::SeqCst) {
            match listener.accept() {
                Ok((stream, _addr)) => {
                    let _ = stream.set_nonblocking(false);
                    handle_connection(stream);
                }
                Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(30));
                }
                Err(_) => {
                    thread::sleep(Duration::from_millis(100));
                }
            }
        }
    });
    Ok(())
}

#[tauri::command]
fn start_service(app: tauri::AppHandle, state: State<'_, AppState>) -> Result<ServiceInfo, String> {
    let mut guard = state
        .service
        .lock()
        .map_err(|_| "服务状态锁获取失败".to_string())?;
    if let Some(handle) = guard.as_ref() {
        let url = format!("http://127.0.0.1:{}/?session={}", SERVICE_PORT, handle.session);
        return Ok(ServiceInfo {
            url,
            session: handle.session.clone(),
            port: SERVICE_PORT,
        });
    }

    let stop = Arc::new(AtomicBool::new(false));
    let owned = match spawn_server(stop.clone()) {
        Ok(()) => true,
        Err(e) => {
            if service_health_ok() {
                false
            } else {
                return Err(e);
            }
        }
    };
    let session = Uuid::new_v4().to_string();
    let info = ServiceInfo {
        url: format!("http://127.0.0.1:{}/?session={}", SERVICE_PORT, session),
        session: session.clone(),
        port: SERVICE_PORT,
    };
    *guard = Some(ServiceHandle {
        stop,
        session,
        owned,
    });
    let _ = app.emit(
        "shell-log",
        serde_json::json!({
            "message": format!("本地服务已启动：127.0.0.1:{}", SERVICE_PORT),
            "cls": "dim"
        }),
    );
    Ok(info)
}

#[tauri::command]
fn stop_service(app: tauri::AppHandle, state: State<'_, AppState>) -> Result<(), String> {
    let mut guard = state
        .service
        .lock()
        .map_err(|_| "服务状态锁获取失败".to_string())?;
    if let Some(handle) = guard.take() {
        if handle.owned {
            handle.stop.store(true, Ordering::SeqCst);
        }
    }
    let _ = app.emit(
        "shell-log",
        serde_json::json!({
            "message": "本地服务已终止",
            "cls": "dim"
        }),
    );
    Ok(())
}

#[tauri::command]
fn open_session_url(app: tauri::AppHandle, url: String) -> Result<(), String> {
    if !url.starts_with("http://127.0.0.1:43141/") {
        return Err("只允许打开本地 127.0.0.1:43141 地址".to_string());
    }

    #[cfg(target_os = "windows")]
    let result = Command::new("cmd").args(["/C", "start", "", &url]).spawn();

    #[cfg(target_os = "macos")]
    let result = Command::new("open").arg(&url).spawn();

    #[cfg(all(unix, not(target_os = "macos")))]
    let result = Command::new("xdg-open").arg(&url).spawn();

    result.map_err(|e| format!("打开浏览器失败：{}", e))?;
    let _ = app.emit(
        "shell-log",
        serde_json::json!({
            "message": format!("已请求打开浏览器：{}", url),
            "cls": "dim"
        }),
    );
    Ok(())
}

// === 4. 镜像状态、安装、校验、重置命令 ===
#[tauri::command]
fn get_image_status(state: State<'_, AppState>) -> ImageStatus {
    let loaded = load_manifest();
    let configured = loaded.as_ref().map(|(m, _)| manifest_configured(m)).unwrap_or(false);
    let manifest = loaded.as_ref().map(|(m, _)| m.clone()).unwrap_or_default();
    let installed = read_installed();
    let qemu = qemu_ready();
    let last_verify = state
        .last_verify
        .lock()
        .ok()
        .and_then(|g| g.clone())
        .unwrap_or_else(|| "—".to_string());

    let err_msg = state
        .image_error
        .lock()
        .ok()
        .and_then(|g| g.clone());
    let state_name = if err_msg.is_some() {
        "failed".to_string()
    } else if let Some(inst) = installed.as_ref() {
        let sha_changed = configured
            && !manifest.sha256.is_empty()
            && !manifest.sha256.eq_ignore_ascii_case(&inst.sha256);
        if configured && ((!inst.version.is_empty() && manifest.version != inst.version) || sha_changed) {
            "update_available".to_string()
        } else {
            "installed".to_string()
        }
    } else {
        "not_installed".to_string()
    };

    let message = if let Some(e) = err_msg {
        if installed.is_some() {
            format!("{}（已保留已安装版本）", e)
        } else {
            e
        }
    } else if !configured {
        "未配置镜像清单".to_string()
    } else if state_name == "update_available" {
        format!("发现新版本 {}，可更新", manifest.version)
    } else if state_name == "installed" {
        "镜像已安装".to_string()
    } else {
        "未找到已安装镜像".to_string()
    };

    let path = installed
        .as_ref()
        .map(|i| i.path.clone())
        .filter(|p| !p.is_empty())
        .unwrap_or_else(|| images_dir().to_string_lossy().to_string());

    ImageStatus {
        state: state_name,
        installed_version: installed.as_ref().map(|i| i.version.clone()).unwrap_or_default(),
        manifest_version: if configured { manifest.version.clone() } else { String::new() },
        size: if manifest.size > 0 { manifest.size } else { installed.as_ref().map(|i| i.size).unwrap_or(0) },
        sha256: if !manifest.sha256.is_empty() { manifest.sha256.clone() } else { installed.as_ref().map(|i| i.sha256.clone()).unwrap_or_default() },
        path,
        manifest_configured: configured,
        qemu_ready: qemu,
        last_verify,
        message,
    }
}

#[tauri::command]
fn verify_image(app: tauri::AppHandle, state: State<'_, AppState>) -> Result<String, String> {
    let installed = read_installed().ok_or_else(|| "未安装镜像".to_string())?;
    if installed.path.is_empty() {
        return Err("installed.json 缺少镜像路径".to_string());
    }
    let path = PathBuf::from(&installed.path);
    if !path.is_file() {
        return Err(format!("镜像文件不存在：{}", installed.path));
    }
    let size = fs::metadata(&path).map_err(|e| format!("读取镜像大小失败：{}", e))?.len();
    if size != installed.size {
        return Err(format!("校验失败：大小不一致（实际 {}，预期 {}）", size, installed.size));
    }
    let hash = sha256_file(&path)?;
    if !hash.eq_ignore_ascii_case(&installed.sha256) {
        return Err("校验失败：sha256 不一致".to_string());
    }
    if let Ok(mut g) = state.last_verify.lock() {
        *g = Some(now_epoch());
    }
    let msg = "校验通过：sha256 一致".to_string();
    let _ = app.emit("shell-log", serde_json::json!({ "message": msg, "cls": "dim" }));
    Ok(msg)
}

fn download_file(
    app: &tauri::AppHandle,
    manifest: &ImageManifest,
    part_path: &Path,
    resume_len: u64,
) -> Result<(), String> {
    let version = &manifest.version;
    let total = manifest.size;
    if manifest.url.starts_with("file://") {
        let src_path = file_url_to_path(&manifest.url);
        let src_len = fs::metadata(&src_path)
            .map_err(|e| format!("读取本地镜像失败：{}", e))?
            .len();
        if src_len != total {
            return Err(format!("本地镜像大小不符（实际 {}，清单 {}）", src_len, total));
        }
        let mut src = File::open(&src_path).map_err(|e| format!("打开本地镜像失败：{}", e))?;
        if resume_len > 0 {
            src.seek(SeekFrom::Start(resume_len)).map_err(|e| format!("定位本地镜像失败：{}", e))?;
        }
        let mut dst = if resume_len > 0 {
            OpenOptions::new().append(true).open(part_path).map_err(|e| format!("打开续传文件失败：{}", e))?
        } else {
            File::create(part_path).map_err(|e| format!("创建临时文件失败：{}", e))?
        };
        let mut received = resume_len;
        let mut buf = [0u8; 65536];
        loop {
            let n = src.read(&mut buf).map_err(|e| format!("读取本地镜像失败：{}", e))?;
            if n == 0 {
                break;
            }
            dst.write_all(&buf[..n]).map_err(|e| format!("写入临时文件失败：{}", e))?;
            received += n as u64;
            let percent = ((received.saturating_mul(100)) / total.max(1)).min(100) as u32;
            emit_progress(app, "downloading", percent, received, total, version, &format!("正在下载镜像 {}（{}%）", version, percent));
        }
        return Ok(());
    }

    let client = reqwest::blocking::Client::builder()
        .timeout(Duration::from_secs(3600))
        .build()
        .map_err(|e| format!("创建 HTTP 客户端失败：{}", e))?;
    let mut req = client.get(&manifest.url);
    if resume_len > 0 {
        req = req.header(reqwest::header::RANGE, format!("bytes={}-", resume_len));
    }
    let mut resp = req.send().map_err(|e| format!("下载请求失败：{}", e))?;
    let status = resp.status();
    let append = if resume_len > 0 && status == reqwest::StatusCode::PARTIAL_CONTENT {
        true
    } else if status.is_success() {
        false
    } else {
        return Err(format!("下载失败：HTTP {}", status.as_u16()));
    };

    let mut dst = if append {
        OpenOptions::new().append(true).open(part_path).map_err(|e| format!("打开续传文件失败：{}", e))?
    } else {
        File::create(part_path).map_err(|e| format!("创建临时文件失败：{}", e))?
    };
    let mut received: u64 = if append { resume_len } else { 0 };
    let mut buf = [0u8; 65536];
    loop {
        let n = resp.read(&mut buf).map_err(|e| format!("读取下载流失败：{}", e))?;
        if n == 0 {
            break;
        }
        dst.write_all(&buf[..n]).map_err(|e| format!("写入临时文件失败：{}", e))?;
        received += n as u64;
        let percent = ((received.saturating_mul(100)) / total.max(1)).min(100) as u32;
        emit_progress(app, "downloading", percent, received, total, version, &format!("正在下载镜像 {}（{}%）", version, percent));
    }
    Ok(())
}

fn install_image_inner(app: &tauri::AppHandle) -> Result<String, String> {
    let (manifest, _manifest_file) = load_manifest().ok_or_else(|| "未配置镜像清单".to_string())?;
    if !manifest_configured(&manifest) {
        return Err("未配置镜像清单（version/url/sha256/size 不完整）".to_string());
    }
    if !valid_version_name(&manifest.version) {
        return Err("镜像版本号非法".to_string());
    }
    let images = images_dir();
    fs::create_dir_all(&images).map_err(|e| format!("创建镜像目录失败：{}", e))?;
    let part_path = images.join(format!("{}.part", manifest.version));

    let mut resume_len = if part_path.is_file() {
        fs::metadata(&part_path).map(|m| m.len()).unwrap_or(0)
    } else {
        0
    };
    if resume_len > manifest.size {
        let _ = fs::remove_file(&part_path);
        resume_len = 0;
    }

    if resume_len >= manifest.size {
        emit_progress(app, "verifying", 100, manifest.size, manifest.size, &manifest.version, "下载已完成，开始校验 sha256 与大小");
    } else {
        let msg = if resume_len > 0 {
            format!("发现 .part，已从 {} 字节续传", resume_len)
        } else {
            format!("开始安装镜像：{}", manifest.version)
        };
        emit_progress(app, "downloading", ((resume_len * 100) / manifest.size.max(1)) as u32, resume_len, manifest.size, &manifest.version, &msg);
        download_file(app, &manifest, &part_path, resume_len)
            .map_err(|e| {
                emit_progress(app, "failed", 0, resume_len, manifest.size, &manifest.version, &format!("下载失败：{}", e));
                e
            })?;
        emit_progress(app, "verifying", 100, manifest.size, manifest.size, &manifest.version, "下载完成，开始校验 sha256 与大小");
    }

    let actual_size = fs::metadata(&part_path).map(|m| m.len()).unwrap_or(0);
    if actual_size != manifest.size {
        let _ = fs::remove_file(&part_path);
        emit_progress(app, "failed", 0, actual_size, manifest.size, &manifest.version, "校验失败：镜像大小不一致，已删除 .part");
        return Err(format!("校验失败：大小不一致（实际 {}，清单 {}）", actual_size, manifest.size));
    }
    let actual_hash = sha256_file(&part_path)?;
    if !actual_hash.eq_ignore_ascii_case(&manifest.sha256) {
        let _ = fs::remove_file(&part_path);
        emit_progress(app, "failed", 0, manifest.size, manifest.size, &manifest.version, "校验失败：sha256 不一致，已删除 .part");
        return Err("校验失败：sha256 不一致".to_string());
    }

    let version_dir = images.join(&manifest.version);
    fs::create_dir_all(&version_dir).map_err(|e| format!("创建版本目录失败：{}", e))?;
    let final_path = version_dir.join(url_file_name(&manifest.url));
    if final_path.exists() {
        let _ = fs::remove_file(&final_path);
    }
    if fs::rename(&part_path, &final_path).is_err() {
        fs::copy(&part_path, &final_path).map_err(|e| format!("复制镜像失败：{}", e))?;
        let _ = fs::remove_file(&part_path);
    }

    if let Some(prev) = read_installed() {
        if let Ok(text) = serde_json::to_string_pretty(&prev) {
            let _ = fs::write(previous_path(), text);
        }
    }
    let info = InstalledInfo {
        version: manifest.version.clone(),
        sha256: actual_hash.to_lowercase(),
        size: manifest.size,
        path: final_path.to_string_lossy().to_string(),
        installed_at: now_epoch(),
    };
    write_installed(&info)?;
    emit_progress(app, "installed", 100, manifest.size, manifest.size, &manifest.version, "校验通过，写入 installed.json，镜像已安装");
    Ok("镜像安装完成".to_string())
}

#[tauri::command]
fn install_image(app: tauri::AppHandle, state: State<'_, AppState>) -> Result<String, String> {
    {
        let mut running = state.image_running.lock().map_err(|_| "安装状态锁获取失败".to_string())?;
        if *running {
            return Err("镜像正在安装中".to_string());
        }
        *running = true;
    }
    if let Ok(mut g) = state.image_error.lock() {
        *g = None;
    }
    let result = install_image_inner(&app);
    if let Ok(mut running) = state.image_running.lock() {
        *running = false;
    }
    if let Err(ref e) = result {
        if let Ok(mut g) = state.image_error.lock() {
            *g = Some(e.clone());
        }
        let _ = app.emit("shell-log", serde_json::json!({ "message": format!("安装失败：{}", e), "cls": "dim" }));
    }
    result
}

#[tauri::command]
fn reset_environment(app: tauri::AppHandle, state: State<'_, AppState>) -> Result<String, String> {
    {
        let running = state.image_running.lock().map_err(|_| "安装状态锁获取失败".to_string())?;
        if *running {
            return Err("镜像安装进行中，暂不能重置".to_string());
        }
    }
    let root = shell_root();
    fs::create_dir_all(&root).map_err(|e| format!("创建数据目录失败：{}", e))?;
    let root_canon = fs::canonicalize(&root).map_err(|e| format!("解析数据目录失败：{}", e))?;
    let images = images_dir();
    if images.is_dir() {
        if let Ok(entries) = fs::read_dir(&images) {
            for entry in entries.flatten() {
                let p = entry.path();
                let is_version_dir = p.is_dir();
                let is_part = p.file_name().map(|n| n.to_string_lossy().ends_with(".part")).unwrap_or(false);
                let is_state = p.file_name().map(|n| {
                    let s = n.to_string_lossy();
                    s == "installed.json" || s == "previous.json"
                }).unwrap_or(false);
                if is_version_dir || is_part || is_state {
                    safe_remove(&p, &root_canon)?;
                }
            }
        }
    }
    safe_remove(&workspace_dir(), &root_canon)?;
    safe_remove(&guest_identity_path(), &root_canon)?;
    if let Some(mut b) = read_file_boundary() {
        if b.write_authorized {
            b.write_authorized = false;
            b.updated_at = now_epoch();
            if write_file_boundary(&b).is_ok() {
                append_audit("revoke_write", &b.project_path, "ok", "writeAuthorized=false reason=reset");
            }
        }
    }
    if let Ok(mut g) = state.last_verify.lock() {
        *g = None;
    }
    if let Ok(mut g) = state.image_error.lock() {
        *g = None;
    }
    let had_refresh = refresh_present();
    let had_access = state
        .access_token
        .lock()
        .map(|g| g.is_some())
        .unwrap_or(false);
    if had_refresh {
        if let Ok(e) = keyring_entry() {
            let _ = e.delete_password();
        }
    }
    if let Ok(mut g) = state.access_token.lock() {
        *g = None;
    }
    if had_refresh || had_access {
        append_audit(
            "logout_clear",
            "refresh,access",
            "ok",
            "removed keyring entry + memory access reason=reset",
        );
    }
    let msg = "环境已重置（宿主项目目录未触碰）".to_string();
    let _ = app.emit("shell-log", serde_json::json!({ "message": msg, "cls": "dim" }));
    Ok(msg)
}


// === 5. 27-4 guest 身份、网络白名单与连通性自检命令 ===
#[tauri::command]
fn get_guest_status() -> GuestStatus {
    let loaded: Option<GuestIdentity> = read_json_file(&guest_identity_path());
    match loaded {
        Some(g) => GuestStatus {
            configured: true,
            username: g.username,
            hostname: g.hostname,
            updated_at: g.updated_at,
            qemu_ready: qemu_ready(),
        },
        None => GuestStatus {
            configured: false,
            username: String::new(),
            hostname: String::new(),
            updated_at: String::new(),
            qemu_ready: qemu_ready(),
        },
    }
}

fn guest_status_from(info: &GuestIdentity) -> GuestStatus {
    GuestStatus {
        configured: true,
        username: info.username.clone(),
        hostname: info.hostname.clone(),
        updated_at: info.updated_at.clone(),
        qemu_ready: qemu_ready(),
    }
}

#[tauri::command]
fn ensure_guest_identity(
    app: tauri::AppHandle,
    hostname: Option<String>,
) -> Result<GuestStatus, String> {
    let existing: Option<GuestIdentity> = read_json_file(&guest_identity_path());
    let host = hostname
        .filter(|h| !h.trim().is_empty())
        .map(|h| h.trim().to_string())
        .or_else(|| {
            existing
                .as_ref()
                .map(|g| g.hostname.clone())
                .filter(|h| !h.is_empty())
        })
        .unwrap_or_else(|| DEFAULT_GUEST_HOSTNAME.to_string());
    if !valid_hostname(&host) {
        return Err("主机名不合法（需小写字母/数字/连字符，2-63 位且以字母或数字开头）".to_string());
    }
    fs::create_dir_all(shell_root()).map_err(|e| format!("创建数据目录失败：{}", e))?;
    let info = GuestIdentity {
        username: "guest".to_string(),
        hostname: host,
        updated_at: now_epoch(),
    };
    let text = serde_json::to_string_pretty(&info).map_err(|e| format!("序列化失败：{}", e))?;
    fs::write(guest_identity_path(), text).map_err(|e| format!("写入 guest-identity.json 失败：{}", e))?;
    append_audit(
        "ensure_guest",
        "guest",
        "ok",
        &format!("username=guest hostname={}", info.hostname),
    );
    let msg = format!("guest 身份已配置：username=guest hostname={}", info.hostname);
    let _ = app.emit("shell-log", serde_json::json!({ "message": msg, "cls": "dim" }));
    Ok(guest_status_from(&info))
}

#[tauri::command]
fn reset_guest_identity(app: tauri::AppHandle) -> Result<String, String> {
    let root = shell_root();
    fs::create_dir_all(&root).map_err(|e| format!("创建数据目录失败：{}", e))?;
    let root_canon = fs::canonicalize(&root).map_err(|e| format!("解析数据目录失败：{}", e))?;
    safe_remove(&guest_identity_path(), &root_canon)?;
    append_audit("reset_guest", "guest", "ok", "deleted guest-identity.json");
    let msg = "guest 身份已重置（镜像、白名单、审计与宿主项目目录未动）".to_string();
    let _ = app.emit("shell-log", serde_json::json!({ "message": msg, "cls": "dim" }));
    Ok(msg)
}

#[tauri::command]
fn get_network_status() -> NetworkStatus {
    let loaded: Option<NetworkWhitelist> = read_json_file(&network_whitelist_path());
    match loaded {
        Some(w) => NetworkStatus {
            configured: true,
            default_policy: w.default_policy,
            allowed_domains: w.allowed_domains,
            updated_at: w.updated_at,
            qemu_ready: qemu_ready(),
        },
        None => NetworkStatus {
            configured: false,
            default_policy: "deny".to_string(),
            allowed_domains: DEFAULT_ALLOWED_DOMAINS.iter().map(|s| s.to_string()).collect(),
            updated_at: String::new(),
            qemu_ready: qemu_ready(),
        },
    }
}

#[tauri::command]
fn update_network_whitelist(
    app: tauri::AppHandle,
    allowed_domains: Vec<String>,
) -> Result<NetworkStatus, String> {
    let mut domains: Vec<String> = Vec::new();
    for raw in allowed_domains {
        let d = raw.trim().to_lowercase();
        if d.is_empty() {
            continue;
        }
        if !valid_domain(&d) {
            return Err(format!("允许域名格式非法：{}", d));
        }
        if vendor_blocked(&d) {
            return Err(format!("厂商域名永不放行：{}", d));
        }
        if !domains.contains(&d) {
            domains.push(d);
        }
    }
    if domains.is_empty() {
        return Err("至少保留一个允许域名".to_string());
    }
    fs::create_dir_all(shell_root()).map_err(|e| format!("创建数据目录失败：{}", e))?;
    let wl = NetworkWhitelist {
        default_policy: "deny".to_string(),
        allowed_domains: domains,
        updated_at: now_epoch(),
    };
    let text = serde_json::to_string_pretty(&wl).map_err(|e| format!("序列化失败：{}", e))?;
    fs::write(network_whitelist_path(), text)
        .map_err(|e| format!("写入 network-whitelist.json 失败：{}", e))?;
    append_audit(
        "update_whitelist",
        &wl.allowed_domains.join(","),
        "ok",
        "defaultPolicy=deny",
    );
    let msg = format!("白名单已更新：{}（defaultPolicy=deny）", wl.allowed_domains.join(", "));
    let _ = app.emit("shell-log", serde_json::json!({ "message": msg, "cls": "dim" }));
    Ok(NetworkStatus {
        configured: true,
        default_policy: wl.default_policy,
        allowed_domains: wl.allowed_domains,
        updated_at: wl.updated_at,
        qemu_ready: qemu_ready(),
    })
}

#[tauri::command]
fn get_audit_log() -> Vec<AuditEntry> {
    read_audit_tail(50)
}

#[tauri::command]
fn run_network_check(app: tauri::AppHandle) -> NetworkCheckResult {
    let loaded: Option<NetworkWhitelist> = read_json_file(&network_whitelist_path());
    let configured = loaded.is_some();
    let (policy, domains) = match loaded {
        Some(w) => (w.default_policy, w.allowed_domains),
        None => (
            "deny".to_string(),
            DEFAULT_ALLOWED_DOMAINS.iter().map(|s| s.to_string()).collect(),
        ),
    };
    let mut config_ok = configured && policy == "deny" && !domains.is_empty();
    if config_ok {
        for d in &domains {
            if !valid_domain(d) || vendor_blocked(d) {
                config_ok = false;
                break;
            }
        }
    }
    let mut results: Vec<NetworkCheckItem> = Vec::new();
    for domain in &domains {
        let mut reachable = false;
        let mut detail = String::new();
        match (domain.as_str(), 443u16).to_socket_addrs() {
            Ok(addrs) => {
                let mut any = false;
                for addr in addrs {
                    any = true;
                    if TcpStream::connect_timeout(&addr, Duration::from_secs(5)).is_ok() {
                        reachable = true;
                        detail = "443 可达".to_string();
                        break;
                    }
                }
                if !any {
                    detail = "域名解析无地址".to_string();
                } else if !reachable {
                    detail = "443 不可达（超时或拒绝）".to_string();
                }
            }
            Err(e) => {
                detail = format!("解析失败：{}", e);
            }
        }
        results.push(NetworkCheckItem {
            domain: domain.clone(),
            reachable,
            detail,
        });
    }
    let all_ok = results.iter().all(|r| r.reachable);
    let result_word = if config_ok && all_ok { "ok" } else { "fail" };
    append_audit(
        "network_check",
        &domains.join(","),
        result_word,
        &format!("configOk={} allReachable={} qemuReady={}", config_ok, all_ok, qemu_ready()),
    );
    let message = if !configured {
        "未配置白名单，按默认策略 deny 与默认两项允许域名自检；QEMU 未就绪（待提供，不阻塞）；真实拦截待 QEMU 接入".to_string()
    } else if config_ok && all_ok {
        "网络自检通过：允许域名 443 可达；api.deepseek.com 配置判定：拒绝（真实拦截待 QEMU 接入）".to_string()
    } else {
        "网络自检部分失败：请查看各域名结果；api.deepseek.com 配置判定：拒绝（真实拦截待 QEMU 接入）".to_string()
    };
    let _ = app.emit("shell-log", serde_json::json!({ "message": message, "cls": "dim" }));
    NetworkCheckResult {
        config_ok,
        results,
        vendor_blocked_sample: "api.deepseek.com".to_string(),
        vendor_blocked_by_config: true,
        qemu_ready: qemu_ready(),
        message,
    }
}


// === 6. 27-5 文件边界与写授权命令 ===
#[tauri::command]
fn get_file_boundary_status() -> FileBoundaryStatus {
    let qemu = qemu_ready();
    match read_file_boundary() {
        Some(mut b) => {
            if b.mode.is_empty() {
                b.mode = "readonly".to_string();
            }
            match validate_project_path(&b.project_path) {
                Ok(_) => FileBoundaryStatus {
                    configured: true,
                    project_path: b.project_path,
                    mode: b.mode,
                    write_authorized: b.write_authorized,
                    updated_at: b.updated_at,
                    qemu_ready: qemu,
                    valid: true,
                    message: if b.write_authorized { "已授权写入（挂载执行待 QEMU 接入）" } else { "只读（默认）；挂载执行待 QEMU 接入" }.to_string(),
                },
                Err(e) => FileBoundaryStatus {
                    configured: true,
                    project_path: b.project_path,
                    mode: b.mode,
                    write_authorized: false,
                    updated_at: b.updated_at,
                    qemu_ready: qemu,
                    valid: false,
                    message: format!("路径非法：{}", e),
                },
            }
        }
        None => FileBoundaryStatus {
            configured: false,
            project_path: String::new(),
            mode: "readonly".to_string(),
            write_authorized: false,
            updated_at: String::new(),
            qemu_ready: qemu,
            valid: true,
            message: "未配置项目目录（示例 ~/projects/demo）".to_string(),
        },
    }
}

#[tauri::command]
fn update_project_path(app: tauri::AppHandle, path: String) -> Result<FileBoundaryStatus, String> {
    let canonical = validate_project_path(&path)?;
    let old = read_file_boundary();
    let old_path = old.as_ref().map(|b| b.project_path.clone()).unwrap_or_default();
    let old_write = old.as_ref().map(|b| b.write_authorized).unwrap_or(false);
    let b = FileBoundary {
        project_path: canonical.clone(),
        mode: "readonly".to_string(),
        write_authorized: false,
        updated_at: now_epoch(),
    };
    write_file_boundary(&b)?;
    append_audit(
        "update_project",
        &canonical,
        "ok",
        &format!("old={} new={} writeAuthorized=false", old_path, canonical),
    );
    if old_write {
        append_audit("revoke_write", &canonical, "ok", "writeAuthorized=false reason=update_project");
    }
    let msg = format!("项目目录已更新：{}（默认只读；更换目录自动撤销写授权）", canonical);
    let _ = app.emit("shell-log", serde_json::json!({ "message": msg, "cls": "dim" }));
    if old_write {
        let _ = app.emit(
            "shell-log",
            serde_json::json!({ "message": "更换项目目录：已自动撤销写授权（reason=update_project，已记审计）", "cls": "dim" }),
        );
    }
    Ok(get_file_boundary_status())
}

#[tauri::command]
fn grant_write_access(app: tauri::AppHandle) -> Result<FileBoundaryStatus, String> {
    let mut b = read_file_boundary().ok_or_else(|| "未配置项目目录".to_string())?;
    validate_project_path(&b.project_path)?;
    b.mode = "readonly".to_string();
    b.write_authorized = true;
    b.updated_at = now_epoch();
    write_file_boundary(&b)?;
    append_audit(
        "grant_write",
        &b.project_path,
        "ok",
        "writeAuthorized=true (挂载执行待 QEMU 接入)",
    );
    let msg = format!("已授予写入授权：{}（已记审计；挂载执行待 QEMU 接入）", b.project_path);
    let _ = app.emit("shell-log", serde_json::json!({ "message": msg, "cls": "dim" }));
    Ok(get_file_boundary_status())
}

#[tauri::command]
fn revoke_write_access(app: tauri::AppHandle) -> Result<FileBoundaryStatus, String> {
    let mut b = read_file_boundary().ok_or_else(|| "未配置项目目录".to_string())?;
    b.write_authorized = false;
    b.updated_at = now_epoch();
    write_file_boundary(&b)?;
    append_audit("revoke_write", &b.project_path, "ok", "writeAuthorized=false reason=manual");
    let msg = format!("已撤销写入授权：{}（已记审计）", b.project_path);
    let _ = app.emit("shell-log", serde_json::json!({ "message": msg, "cls": "dim" }));
    Ok(get_file_boundary_status())
}

#[tauri::command]
fn run_file_boundary_check(app: tauri::AppHandle) -> FileBoundaryCheck {
    let qemu = qemu_ready();
    let mut b = match read_file_boundary() {
        Some(x) => x,
        None => {
            let message = "未配置项目目录".to_string();
            append_audit("file_boundary_check", "", "fail", "valid=false reason=unconfigured");
            let _ = app.emit("shell-log", serde_json::json!({ "message": message, "cls": "dim" }));
            return FileBoundaryCheck {
                valid: false,
                message,
                project_path: String::new(),
                write_authorized: false,
                qemu_ready: qemu,
            };
        }
    };
    let validation = validate_project_path(&b.project_path);
    let mut final_write = b.write_authorized;
    let (valid, message) = match validation {
        Ok(_) => (
            true,
            "路径校验通过（真实挂载待 QEMU 接入）".to_string(),
        ),
        Err(e) => {
            if b.write_authorized {
                b.write_authorized = false;
                b.updated_at = now_epoch();
                let _ = write_file_boundary(&b);
                append_audit("revoke_write", &b.project_path, "ok", "writeAuthorized=false reason=invalid-path");
                final_write = false;
            }
            (false, e)
        }
    };
    append_audit(
        "file_boundary_check",
        &b.project_path,
        if valid { "ok" } else { "fail" },
        &format!("valid={} reason={} qemuReady={}", valid, message, qemu),
    );
    let _ = app.emit("shell-log", serde_json::json!({ "message": message, "cls": "dim" }));
    FileBoundaryCheck {
        valid,
        message,
        project_path: b.project_path,
        write_authorized: final_write,
        qemu_ready: qemu,
    }
}


// === 7. 27-6 凭据隔离与二级子API命令 ===
#[tauri::command]
fn get_credential_status(state: State<'_, AppState>) -> CredentialStatus {
    credential_status_of(&state)
}

#[tauri::command]
fn save_test_refresh(app: tauri::AppHandle) -> Result<String, String> {
    let token = format!("placeholder-{}", Uuid::new_v4());
    let entry = keyring_entry()?;
    entry
        .set_password(&token)
        .map_err(|e| format!("写入系统凭据库失败：{}", e))?;
    append_audit(
        "save_refresh",
        "refresh",
        "ok",
        "stored in OS keyring (placeholder)",
    );
    let msg = "refresh 已保存到系统凭据库（不显示内容；不落明文文件）".to_string();
    let _ = app.emit("shell-log", serde_json::json!({ "message": msg, "cls": "dim" }));
    Ok(msg)
}

#[tauri::command]
fn issue_local_access(
    app: tauri::AppHandle,
    state: State<'_, AppState>,
) -> Result<CredentialStatus, String> {
    if !refresh_present() {
        return Err("请先保存 refresh".to_string());
    }
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let token = format!("placeholder-{}", Uuid::new_v4());
    if let Ok(mut g) = state.access_token.lock() {
        *g = Some(AccessToken {
            token,
            expires_at: now + 3600,
        });
    }
    append_audit(
        "issue_access",
        "secondary-api",
        "ok",
        "ttl=3600 placeholder=true",
    );
    let msg = "access 已签发（仅内存 · 1 小时 · 占位；不落盘）".to_string();
    let _ = app.emit("shell-log", serde_json::json!({ "message": msg, "cls": "dim" }));
    Ok(credential_status_of(&state))
}

#[tauri::command]
fn logout_clear_credentials(
    app: tauri::AppHandle,
    state: State<'_, AppState>,
) -> Result<String, String> {
    if let Ok(e) = keyring_entry() {
        let _ = e.delete_password();
    }
    if let Ok(mut g) = state.access_token.lock() {
        *g = None;
    }
    append_audit(
        "logout_clear",
        "refresh,access",
        "ok",
        "removed keyring entry + memory access",
    );
    let msg = "已退出登录：系统凭据库 refresh 与内存 access 已清除".to_string();
    let _ = app.emit("shell-log", serde_json::json!({ "message": msg, "cls": "dim" }));
    Ok(msg)
}

#[tauri::command]
fn get_secondary_api_status(state: State<'_, AppState>) -> SecondaryApiStatus {
    let cred = credential_status_of(&state);
    let state_word = if !cred.refresh_saved {
        "未登录"
    } else if cred.access_state == "valid" {
        "已签发（占位）"
    } else if cred.access_state == "expired" {
        "已过期"
    } else {
        "待云端接入"
    };
    SecondaryApiStatus {
        state: state_word.to_string(),
        token_format: "待云端接入（合集风险8）".to_string(),
        request_header: "Authorization: Bearer <access>".to_string(),
        bound_to: BoundInfo {
            user_id: "待云端接入".to_string(),
            product: "memex".to_string(),
            model_pool: "待云端接入".to_string(),
        },
        quota: "待云端配置".to_string(),
        rate: "待云端配置".to_string(),
        expires_at: cred.access_expires_at,
        revoked: false,
        gateway: "云端网关（待接入）".to_string(),
    }
}

// === 9. 移动网关命令（Android 远程接续） ===
#[tauri::command]
fn mobile_pair_start(state: State<'_, AppState>) -> Result<mobile_gateway::pairing::PairStartInfo, String> {
    let mut g = state.mobile.lock().map_err(|_| "移动网关状态锁失败".to_string())?;
    let cfg = g.config.clone();
    let port = if cfg.lan_port == 0 { 43142 } else { cfg.lan_port };
    if !g.lan_started {
        let (actual_port, cert_der, _stop) = mobile_gateway::transport::spawn_lan_server("0.0.0.0", port, state.mobile.clone())?;
        let cert_fp = memex_mobile_core::crypto::fingerprint_sha256(&cert_der);
        g.lan_started = true;
        g.tls_cert_fingerprint = cert_fp;
        if actual_port != port { g.config.lan_port = actual_port; }
    }
    let login_session_id = {
        mobile_gateway::auth::require_logged_in(&g.auth).map_err(|_| "请先登录账号（LOGIN_REQUIRED）".to_string())?;
        g.auth.login.as_ref().map(|l| l.login_session_id.clone())
    };
    let cert_fp = g.tls_cert_fingerprint.clone();
    let mut info = {
        let (pairing, mut info) = mobile_gateway::pairing::start_pairing(port, &cfg.relay_url, &cert_fp, login_session_id.as_deref())?;
        info.tls_cert_fingerprint = cert_fp;
        g.pairing = pairing;
        info
    };
    crate::append_audit("mobile_pair_start", "host", "ok", &format!("expiresAt={}", info.expires_at));
    Ok(info)
}

#[tauri::command]
fn mobile_pair_status(state: State<'_, AppState>) -> Result<serde_json::Value, String> {
    let mut g = state.mobile.lock().map_err(|_| "移动网关状态锁失败".to_string())?;
    let now = mobile_gateway::now_unix();
    let (active, expires_at, host_fp) = match &g.pairing.current {
        Some(p) => (serde_json::json!({"used": p.used, "hostFingerprint": p.payload.host_fingerprint}), p.expires_at, p.payload.host_fingerprint.clone()),
        None => (serde_json::json!(null), 0, String::new()),
    };
    let auth = mobile_gateway::auth::status(&g.auth, now);
    Ok(serde_json::json!({
        "active": active,
        "expiresAt": expires_at,
        "hostFingerprint": host_fp,
        "auth": auth,
        "binding": auth.binding,
        "devices": []
    }))
}

#[tauri::command]
fn mobile_list_devices(state: State<'_, AppState>) -> Result<Vec<memex_mobile_core::session_binding::SessionBindingInfo>, String> {
    let g = state.mobile.lock().map_err(|_| "移动网关状态锁失败".to_string())?;
    Ok(g.auth.binding.iter().cloned().collect())
}

#[tauri::command]
fn mobile_revoke_device(state: State<'_, AppState>, _device_id: String) -> Result<(), String> {
    let mut g = state.mobile.lock().map_err(|_| "移动网关状态锁失败".to_string())?;
    mobile_gateway::pairing::revoke_session_binding(&mut g.auth, "local revoke");
    Ok(())
}

#[tauri::command]
fn mobile_login_manual(state: State<'_, AppState>, account: String, method: Option<String>) -> Result<memex_mobile_core::session_binding::LoginSession, String> {
    let mut g = state.mobile.lock().map_err(|_| "移动网关状态锁失败".to_string())?;
    let now = mobile_gateway::now_unix();
    let m = method.unwrap_or_else(|| "manual".to_string());
    let ls = mobile_gateway::auth::manual_login(&mut g.auth, &account, &m, now)?;
    crate::append_audit("mobile_login", &ls.account_id, "ok", &format!("method={} ({})", ls.login_method, mobile_gateway::auth::TEST_MODE_LABEL));
    Ok(ls)
}

#[tauri::command]
fn mobile_logout(state: State<'_, AppState>) -> Result<(), String> {
    let mut g = state.mobile.lock().map_err(|_| "移动网关状态锁失败".to_string())?;
    mobile_gateway::pairing::logout_and_clear(&mut g.auth);
    Ok(())
}

#[tauri::command]
fn mobile_auth_qr_create(state: State<'_, AppState>, purpose: Option<String>) -> Result<serde_json::Value, String> {
    let mut g = state.mobile.lock().map_err(|_| "移动网关状态锁失败".to_string())?;
    let port = if g.config.lan_port == 0 { 43142 } else { g.config.lan_port };
    if !g.lan_started {
        let (actual_port, cert_der, _stop) = mobile_gateway::transport::spawn_lan_server("0.0.0.0", port, state.mobile.clone())?;
        let cert_fp = memex_mobile_core::crypto::fingerprint_sha256(&cert_der);
        g.lan_started = true;
        g.tls_cert_fingerprint = cert_fp;
        g.config.lan_port = actual_port;
    }
    let now = mobile_gateway::now_unix();
    let p = purpose.unwrap_or_else(|| "hostLogin".to_string());
    let t = mobile_gateway::auth::create_qr(&mut g.auth, &p, now)?;
    let port = g.config.lan_port;
    let cert_fp = g.tls_cert_fingerprint.clone();
    let ip = mobile_gateway::pairing::local_lan_ip().unwrap_or_else(|| "127.0.0.1".to_string());
    let url = format!("https://{}:{}", ip, port);
    crate::append_audit("mobile_login_qr_create", &p, "ok", "one-time 120s session-scoped; includes host url/tls fingerprint");
    Ok(serde_json::json!({
        "ticket": t,
        "url": url,
        "tlsCertFingerprint": cert_fp,
        "lanPort": port
    }))
}

#[tauri::command]
fn mobile_auth_qr_status(state: State<'_, AppState>, ticket_id: String) -> Result<Option<memex_mobile_core::session_binding::LoginQrTicket>, String> {
    let mut g = state.mobile.lock().map_err(|_| "移动网关状态锁失败".to_string())?;
    Ok(mobile_gateway::auth::qr_status(&mut g.auth, &ticket_id, mobile_gateway::now_unix()))
}

#[tauri::command]
fn mobile_auth_qr_approve(state: State<'_, AppState>, ticket_id: String, nonce: String, device_fp: String) -> Result<memex_mobile_core::session_binding::LoginQrTicket, String> {
    let mut g = state.mobile.lock().map_err(|_| "移动网关状态锁失败".to_string())?;
    let t = mobile_gateway::auth::approve_qr(&mut g.auth, &ticket_id, &nonce, &device_fp, mobile_gateway::now_unix())?;
    crate::append_audit("mobile_login_qr_approve", &ticket_id, "ok", "login ticket approved");
    Ok(t)
}

#[tauri::command]
fn mobile_auth_qr_scan(state: State<'_, AppState>, ticket_id: String, nonce: String, device_fp: String) -> Result<memex_mobile_core::session_binding::LoginQrTicket, String> {
    let mut g = state.mobile.lock().map_err(|_| "移动网关状态锁失败".to_string())?;
    let t = mobile_gateway::auth::approve_qr(&mut g.auth, &ticket_id, &nonce, &device_fp, mobile_gateway::now_unix())?;
    crate::append_audit("mobile_login_qr_scan", &ticket_id, "ok", "login ticket approved for client");
    Ok(t)
}

#[tauri::command]
fn mobile_session_binding_status(state: State<'_, AppState>) -> Result<mobile_gateway::auth::BindingStatus, String> {
    let g = state.mobile.lock().map_err(|_| "移动网关状态锁失败".to_string())?;
    Ok(mobile_gateway::auth::status(&g.auth, mobile_gateway::now_unix()))
}

#[tauri::command]
fn mobile_session_binding_revoke(state: State<'_, AppState>) -> Result<mobile_gateway::auth::BindingStatus, String> {
    let mut g = state.mobile.lock().map_err(|_| "移动网关状态锁失败".to_string())?;
    mobile_gateway::pairing::revoke_session_binding(&mut g.auth, "local revoke");
    Ok(mobile_gateway::auth::status(&g.auth, mobile_gateway::now_unix()))
}

#[tauri::command]
fn mobile_set_lock(state: State<'_, AppState>, locked: bool) -> Result<String, String> {
    let g = state.mobile.lock().map_err(|_| "移动网关状态锁失败".to_string())?;
    g.lock.set_manual(locked);
    crate::append_audit("mobile_lock", "host", if locked { "locked" } else { "unlocked" }, "local manual lock");
    Ok(g.lock.effective())
}

#[tauri::command]
fn mobile_set_relay(state: State<'_, AppState>, relay_url: String) -> Result<mobile_gateway::store::LinkConfig, String> {
    mobile_gateway::transport::validate_relay_url(&relay_url)?;
    let mut g = state.mobile.lock().map_err(|_| "移动网关状态锁失败".to_string())?;
    g.config.relay_url = relay_url.trim().to_string();
    mobile_gateway::store::save_link_config(&g.config)?;
    crate::append_audit("mobile_relay", "config", "ok", &format!("configured={}", !g.config.relay_url.is_empty()));
    Ok(g.config.clone())
}

#[tauri::command]
fn mobile_gateway_status(state: State<'_, AppState>) -> Result<memex_mobile_core::protocol::HostStatus, String> {
    let g = state.mobile.lock().map_err(|_| "移动网关状态锁失败".to_string())?;
    Ok(mobile_gateway::api::host_status(&g))
}

#[tauri::command]
fn mobile_set_test_mode(state: State<'_, AppState>, enabled: bool) -> Result<bool, String> {
    let mut g = state.mobile.lock().map_err(|_| "移动网关状态锁失败".to_string())?;
    g.chat.test_mode = enabled;
    crate::append_audit("mobile_test_mode", "chat", if enabled { "enabled" } else { "disabled" }, "TestRunner explicit test mode (not production cloud)");
    Ok(g.chat.test_mode)
}

#[tauri::command]
fn mobile_pair_qr_svg(text: String) -> Result<String, String> {
    let code = qrcode::QrCode::new(text.as_bytes()).map_err(|e| format!("生成二维码失败：{e}"))?;
    Ok(code.render::<qrcode::render::svg::Color>()
        .min_dimensions(260, 260)
        .quiet_zone(true)
        .dark_color(qrcode::render::svg::Color("#000000"))
        .light_color(qrcode::render::svg::Color("#ffffff"))
        .build())
}


// === 8. 主入口 ===
fn main() {
    tauri::Builder::default()
        .manage(AppState::default())
        .invoke_handler(tauri::generate_handler![
            validate_environment,
            start_service,
            stop_service,
            open_session_url,
            get_image_status,
            install_image,
            reset_environment,
            verify_image,
            get_guest_status,
            ensure_guest_identity,
            reset_guest_identity,
            get_network_status,
            update_network_whitelist,
            get_audit_log,
            run_network_check,
            get_file_boundary_status,
            update_project_path,
            grant_write_access,
            revoke_write_access,
            run_file_boundary_check,
            get_credential_status,
            save_test_refresh,
            issue_local_access,
            logout_clear_credentials,
            get_secondary_api_status,
            mobile_pair_start,
            mobile_pair_status,
            mobile_list_devices,
            mobile_revoke_device,
            mobile_set_lock,
            mobile_set_relay,
            mobile_gateway_status,
            mobile_pair_qr_svg,
            mobile_login_manual,
            mobile_logout,
            mobile_auth_qr_create,
            mobile_auth_qr_status,
            mobile_auth_qr_approve,
            mobile_auth_qr_scan,
            mobile_session_binding_status,
            mobile_session_binding_revoke,
            mobile_set_test_mode
        ])
        .run(tauri::generate_context!())
        .expect("memex 壳启动失败");
}

// ==============================================================================
// 模块名称: memex 壳工程后端命令
// 版本: v1.0.12-20261216130812
// 更新时间: 2026-12-16 13:08:12 UTC+8
// 总函数数: 78
// File Name: main.rs
// File Path: /本地界面与云端授权部署权威设计/memex-shell/src-tauri/src/main.rs
// 项目: memex
// 基于: Tauri 2 + Rust 标准库 + reqwest(blocking/rustls) + sha2
// ------------------------------------------------------------------------------
// 函数清单:
// 1. validation_item() - 构造校验项
// 2. port_available() - 端口可用性检查
// 3. disk_writable() - 磁盘可写检查
// 4. service_health_ok() - 探测已有本地服务健康状态
// 5. now_epoch() - 当前 Unix 时间戳
// 6. shell_root() - 壳用户数据根目录
// 7. images_dir() - 镜像目录
// 8. workspace_dir() - 占位工作区目录
// 9. installed_path() - installed.json 路径
// 10. previous_path() - previous.json 路径
// 11. manifest_paths() - 镜像清单候选路径
// 12. load_manifest() - 读取镜像清单
// 13. manifest_configured() - 清单是否完整可用
// 14. read_installed() - 读取 installed.json
// 15. write_installed() - 写入 installed.json
// 16. qemu_ready() - 检测 QEMU
// 17. valid_version_name() - 版本号合法性
// 18. url_file_name() - 从 URL 取安全文件名
// 19. file_url_to_path() - file:// 转本地路径
// 20. sha256_file() - 流式计算 sha256
// 21. emit_progress() - 发进度与日志事件
// 22. safe_remove() - 限定根目录内删除
// 23. validate_environment() - 启动校验命令
// 24. handle_connection() - 本地 HTTP 请求处理
// 25. spawn_server() - 启动本地服务线程
// 26. start_service() - 一键启动命令
// 27. stop_service() - 终止服务命令
// 28. open_session_url() - 打开本地地址命令
// 29. get_image_status() - 镜像状态命令
// 30. verify_image() - 重新校验命令
// 31. download_file() - 下载/续传实现
// 32. install_image_inner() - 安装内部实现
// 33. install_image() - 安装/更新命令
// 34. reset_environment() - 重置环境命令
// 35. main() - 应用入口
// ------------------------------------------------------------------------------
// 变更日志:
// v1.0.11-20261216044851 (2026-12-16 04:48:51)
// - 新增：27-6 凭据隔离与二级子API 5 命令 + keyring 辅助（C2-C4/C6）
// - 修改：AppState 增 access_token；reset_environment 追加清除 refresh/access（C5）
//
// v1.0.10-20261216034240 (2026-12-16 03:42:40)
// - 改进：更换项目目录且原已授权写入时，额外发 shell-log 明示“已自动撤销写授权（reason=update_project）
//
// v1.0.9-20261216033755 (2026-12-16 03:37:55)
// - 修正：canonicalize 结果去除 Windows \\?\ 扩展前缀显示（path_display）；读取 file-boundaries.json 时同步规范化显示
//
// v1.0.8-20261216032126 (2026-12-16 03:21:26)
// - 新增：27-5 文件边界/写授权/路径校验 5 命令（C1-C4/C6）
// - 修改：reset_environment 追加撤销写授权并保留项目目录配置与审计（C5）
//
// v1.0.7-20261216013158 (2026-12-16 01:31:58)
// - 新增：27-4 guest 身份（get/ensure/reset）、网络白名单（get/update）、审计日志、连通性自检 7 命令（C1-C4/C6）
// - 修改：reset_environment 追加删除 guest-identity.json，保留白名单与审计（C5）
//
// v1.0.6-20261216005533 (2026-12-16 00:55:33)
// - 修正：记录镜像安装失败状态（image_error），get_image_status 失败时返回 failed 并保留已安装版本；清单 sha256 变化识别为有更新
//
// v1.0.5-20261216003616 (2026-12-16 00:36:16)
// - 修正：ImageStatus/ImageProgress 序列化改为 camelCase，与前端 st.manifestConfigured/installedVersion 等字段一致
//
// v1.0.4-20261216003311 (2026-12-16 00:33:11)
// - 修正：读取镜像清单时剥离 UTF-8 BOM（Windows PowerShell Set-Content -Encoding UTF8 会写 BOM）
//
// v1.0.3-20261216002411 (2026-12-16 00:24:11)
// - 新增：27-3 镜像状态/安装/更新/重置/校验五个命令与 image-progress 事件（C3-C7）
// - 保留：27-2 本地服务端口 43141、健康复用与日志事件
//
// v1.0.2-20261215154955 (2026-12-15 15:49:55)
// - 修改：本地服务端口由 30141 换为 43141（常量、校验文案、URL 前缀白名单）
//
// v1.0.1-20261215154642 (2026-12-15 15:46:42)
// - 修正：启动校验端口被已有本地服务占用时探测 /health 并允许复用；start_service 绑定失败但服务健康时复用已有服务
//
// v1.0.0-20261215135929 (2026-12-15 13:59:29)
// - 初始版本：启动校验、本地服务、日志事件、打开 ?session= 地址
// ==============================================================================
