use crate::crypto::{
    device_fingerprint_from_der, fingerprint_sha256, host_pub_from_b64, verify_device_digest,
    verify_host, sign_host,
};
use crate::error::{CoreError, CoreResult};
use crate::protocol::{PairConfirmRequest, PairConfirmResponse, PairPayload, PAIR_TOKEN_TTL_SECS};
use crate::PROTOCOL_VERSION as V;
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use ed25519_dalek::SigningKey;
use sha2::{Digest, Sha256};

pub fn pair_payload_signing_bytes(p: &PairPayload) -> Vec<u8> {
    format!(
        "{}|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}",
        p.v,
        p.host_id,
        p.host_name,
        p.host_pub_key,
        p.host_fingerprint,
        p.tls_cert_fingerprint,
        p.lan_endpoints.join(","),
        p.relay_url.clone().unwrap_or_default(),
        p.pair_token,
        p.login_session_id.clone().unwrap_or_default(),
        format!("{}|{}", p.expires_at, p.nonce)
    )
    .into_bytes()
}

pub fn create_signed_pair_payload(
    host_id: &str,
    host_name: &str,
    signing_key: &SigningKey,
    lan_endpoints: Vec<String>,
    relay_url: Option<String>,
    tls_cert_fingerprint: &str,
    now_secs: u64,
) -> CoreResult<PairPayload> {
    create_signed_pair_payload_with_session(host_id, host_name, signing_key, lan_endpoints, relay_url, tls_cert_fingerprint, None, now_secs)
}

pub fn create_signed_pair_payload_with_session(
    host_id: &str,
    host_name: &str,
    signing_key: &SigningKey,
    lan_endpoints: Vec<String>,
    relay_url: Option<String>,
    tls_cert_fingerprint: &str,
    login_session_id: Option<String>,
    now_secs: u64,
) -> CoreResult<PairPayload> {
    let mut token = [0u8; 32];
    rand_core::RngCore::fill_bytes(&mut rand_core::OsRng, &mut token);
    let mut nonce = [0u8; 16];
    rand_core::RngCore::fill_bytes(&mut rand_core::OsRng, &mut nonce);
    let pub_b64 = B64.encode(signing_key.verifying_key().to_bytes());
    let fp = fingerprint_sha256(&signing_key.verifying_key().to_bytes());
    let mut p = PairPayload {
        v: V,
        host_id: host_id.to_string(),
        host_name: host_name.to_string(),
        host_pub_key: pub_b64,
        host_fingerprint: fp,
        tls_cert_fingerprint: tls_cert_fingerprint.to_string(),
        lan_endpoints,
        relay_url,
        pair_token: B64.encode(token),
        login_session_id,
        expires_at: now_secs + PAIR_TOKEN_TTL_SECS,
        nonce: B64.encode(nonce),
        signature: String::new(),
    };
    let bytes = pair_payload_signing_bytes(&p);
    p.signature = sign_host(signing_key, &bytes);
    Ok(p)
}

pub fn validate_pair_payload(p: &PairPayload, now_secs: u64) -> CoreResult<()> {
    if p.v != V {
        return Err(CoreError::VersionMismatch(format!("payload v{}", p.v)));
    }
    if p.host_id.trim().is_empty() || p.host_name.trim().is_empty() {
        return Err(CoreError::PairingInvalid("host id/name empty".into()));
    }
    if p.expires_at <= now_secs {
        return Err(CoreError::PairingExpired);
    }
    if p.expires_at > now_secs + PAIR_TOKEN_TTL_SECS + 5 {
        return Err(CoreError::PairingInvalid("expires too far".into()));
    }
    let token = B64
        .decode(&p.pair_token)
        .map_err(|_| CoreError::PairingInvalid("pair token base64".into()))?;
    if token.len() < 16 {
        return Err(CoreError::PairingInvalid("pair token too short".into()));
    }
    let host_pub = host_pub_from_b64(&p.host_pub_key)?;
    let expected_fp = fingerprint_sha256(&host_pub);
    if expected_fp != p.host_fingerprint {
        return Err(CoreError::PairingInvalid("host fingerprint mismatch".into()));
    }
    if let Some(url) = &p.relay_url {
        let ok = url.starts_with("wss://")
            || url.starts_with("https://")
            || url.starts_with("ws://127.0.0.1")
            || url.starts_with("http://127.0.0.1");
        if !ok {
            return Err(CoreError::PairingInvalid("relay url must be https/wss or loopback".into()));
        }
    }
    for ep in &p.lan_endpoints {
        if ep.trim().is_empty() || ep.starts_with("http://") || ep.starts_with("ws://") {
            return Err(CoreError::PairingInvalid("lan endpoint must be TLS host:port".into()));
        }
    }
    let bytes = pair_payload_signing_bytes(p);
    verify_host(&p.host_pub_key, &bytes, &p.signature)
        .map_err(|e| CoreError::PairingInvalid(format!("host signature: {e}")))
}

pub fn pair_transcript(
    host_fingerprint: &str,
    host_pub_key: &str,
    device_pub_der: &[u8],
    nonce: &str,
    pair_token: &str,
) -> Vec<u8> {
    format!(
        "{}|{}|{}|{}|{}|{}",
        V,
        host_fingerprint,
        host_pub_key,
        B64.encode(device_pub_der),
        nonce,
        pair_token
    )
    .into_bytes()
}

pub fn verify_pair_confirm(req: &PairConfirmRequest, host_pub_key: &str, expected_host_fp: &str, now_secs: u64, payload_expires_at: u64) -> CoreResult<()> {
    if req.v != V {
        return Err(CoreError::VersionMismatch(format!("confirm v{}", req.v)));
    }
    if payload_expires_at <= now_secs {
        return Err(CoreError::PairingExpired);
    }
    if req.host_fingerprint != expected_host_fp {
        return Err(CoreError::PairingInvalid("host fingerprint mismatch".into()));
    }
    let der = B64
        .decode(&req.device_pub_key_der)
        .map_err(|_| CoreError::PairingInvalid("device pubkey base64".into()))?;
    let fp = device_fingerprint_from_der(&der)?;
    if fp != req.device_fingerprint {
        return Err(CoreError::PairingInvalid("device fingerprint mismatch".into()));
    }
    if req.platform.trim().is_empty() || req.device_model.trim().is_empty() {
        return Err(CoreError::PairingInvalid("device metadata missing".into()));
    }
    let transcript = pair_transcript(&req.host_fingerprint, host_pub_key, &der, &req.nonce, &req.pair_token);
    let digest = Sha256::digest(&transcript);
    let mut d = [0u8; 32];
    d.copy_from_slice(&digest);
    verify_device_digest(&req.device_pub_key_der, &d, &req.signature)
}

pub fn make_pair_confirm_response(device_id: &str, host_id: &str, host_fp: &str, now_secs: u64) -> PairConfirmResponse {
    PairConfirmResponse {
        device_id: device_id.to_string(),
        host_id: host_id.to_string(),
        host_fingerprint: host_fp.to_string(),
        paired_at: now_secs,
    }
}
