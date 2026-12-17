use serde::{Deserialize, Serialize};
use std::fs;
use std::path::PathBuf;

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LinkConfig {
    #[serde(default)]
    pub relay_url: String,
    #[serde(default = "default_lan_port")]
    pub lan_port: u16,
    #[serde(default)]
    pub lan_enabled: bool,
}

fn default_lan_port() -> u16 { 43142 }

impl Default for LinkConfig {
    fn default() -> Self {
        Self { relay_url: String::new(), lan_port: default_lan_port(), lan_enabled: false }
    }
}

pub fn link_config_path() -> PathBuf { crate::shell_root().join("mobile-link.json") }

fn write_atomic(path: &PathBuf, bytes: &[u8]) -> Result<(), String> {
    if let Some(parent) = path.parent() { fs::create_dir_all(parent).map_err(|e| e.to_string())?; }
    let tmp = path.with_extension("tmp");
    fs::write(&tmp, bytes).map_err(|e| e.to_string())?;
    fs::rename(&tmp, path).map_err(|e| e.to_string())
}

fn read_json<T: for<'de> Deserialize<'de> + Default>(path: &PathBuf) -> T {
    fs::read_to_string(path)
        .ok()
        .and_then(|s| serde_json::from_str(s.trim_start_matches('\u{feff}')).ok())
        .unwrap_or_default()
}

pub fn load_link_config() -> LinkConfig {
    let mut c: LinkConfig = read_json(&link_config_path());
    if c.lan_port == 0 { c.lan_port = default_lan_port(); }
    c
}

pub fn save_link_config(cfg: &LinkConfig) -> Result<(), String> {
    write_atomic(&link_config_path(), serde_json::to_string_pretty(cfg).map_err(|e| e.to_string())?.as_bytes())
}
