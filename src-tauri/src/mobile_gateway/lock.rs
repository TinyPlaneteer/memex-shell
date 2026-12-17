use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};

#[derive(Default)]
pub struct LockState {
    manual_locked: AtomicBool,
}

impl std::fmt::Debug for LockState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LockState").field("manual_locked", &self.manual_locked.load(Ordering::Relaxed)).finish()
    }
}

impl LockState {
    pub fn set_manual(&self, locked: bool) {
        self.manual_locked.store(locked, Ordering::Relaxed);
    }
    pub fn manual(&self) -> bool { self.manual_locked.load(Ordering::Relaxed) }
    pub fn session_locked() -> bool {
        // Windows lock/login screen runs LogonUI.exe. If tasklist fails, stay conservative only for explicit manual lock.
        if let Ok(output) = Command::new("tasklist").output() {
            let text = String::from_utf8_lossy(&output.stdout);
            return text.to_ascii_lowercase().contains("logonui.exe");
        }
        false
    }
    pub fn effective(&self) -> String {
        if self.manual() || Self::session_locked() { "true".to_string() } else { "false".to_string() }
    }
    pub fn is_locked(&self) -> bool {
        self.manual() || Self::session_locked()
    }
}
