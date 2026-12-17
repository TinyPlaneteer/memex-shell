use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use ed25519_dalek::SigningKey;
use memex_mobile_core::crypto as core_crypto;

const KEYRING_SERVICE: &str = "memex-shell";
const HOST_IDENTITY_USER: &str = "host-identity";

pub struct HostIdentity {
    pub signing_key: SigningKey,
    pub public_key_b64: String,
    pub fingerprint: String,
}

fn keyring_entry() -> Result<keyring::Entry, String> {
    keyring::Entry::new(KEYRING_SERVICE, HOST_IDENTITY_USER)
        .map_err(|e| format!("打开主机身份凭据失败：{e}"))
}

/// Load host Ed25519 identity from Windows credential manager; create on first run.
/// Never falls back to plaintext storage on keyring failure.
pub fn load_or_create_host_identity() -> Result<HostIdentity, String> {
    let entry = keyring_entry()?;
    if let Ok(saved) = entry.get_password() {
        if let Ok(raw) = B64.decode(saved.trim()) {
            if raw.len() == 32 {
                let mut seed = [0u8; 32];
                seed.copy_from_slice(&raw);
                let signing_key = SigningKey::from_bytes(&seed);
                let public_key_b64 = B64.encode(signing_key.verifying_key().to_bytes());
                let fingerprint = core_crypto::fingerprint_sha256(&signing_key.verifying_key().to_bytes());
                return Ok(HostIdentity { signing_key, public_key_b64, fingerprint });
            }
        }
    }
    let (sk, public_key_b64, fingerprint) = core_crypto::generate_host_identity();
    let seed_b64 = B64.encode(sk.to_bytes());
    entry
        .set_password(&seed_b64)
        .map_err(|e| format!("保存主机身份凭据失败（不使用明文降级）：{e}"))?;
    Ok(HostIdentity { signing_key: sk, public_key_b64, fingerprint })
}

pub fn verify_device(device_pub_der_b64: &str, digest: &[u8; 32], sig_der_b64: &str) -> Result<(), String> {
    core_crypto::verify_device_digest(device_pub_der_b64, digest, sig_der_b64).map_err(|e| e.to_string())
}

pub fn device_fingerprint(der_b64: &str) -> Result<String, String> {
    let der = B64.decode(der_b64).map_err(|e| format!("设备公钥 base64 无效：{e}"))?;
    core_crypto::device_fingerprint_from_der(&der).map_err(|e| e.to_string())
}
