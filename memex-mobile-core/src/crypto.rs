use crate::error::{CoreError, CoreResult};
use crate::protocol::{MobileEnvelope, MAX_REQUEST_BYTES, MAX_RESPONSE_BYTES};
use aes_gcm::aead::{Aead, Payload};
use aes_gcm::{Aes256Gcm, KeyInit, Nonce};
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use ed25519_dalek::{Signature as EdSignature, Signer, SigningKey, Verifier, VerifyingKey};
use hkdf::Hkdf;
use p256::ecdsa::signature::hazmat::PrehashVerifier;
use p256::ecdsa::{Signature as P256Signature, VerifyingKey as P256VerifyingKey};
use p256::pkcs8::DecodePublicKey;
use rand_core::{OsRng, RngCore};
use sha2::{Digest, Sha256};
use x25519_dalek::{PublicKey as XPublicKey, StaticSecret};
use zeroize::Zeroize;

pub fn to_hex(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push_str(&format!("{b:02x}"));
    }
    s
}

pub fn sha256_hex(bytes: &[u8]) -> String {
    let d = Sha256::digest(bytes);
    to_hex(&d)
}

pub fn fingerprint_sha256(bytes: &[u8]) -> String {
    format!("SHA256:{}", sha256_hex(bytes))
}

#[derive(Clone)]
pub struct SessionKeys {
    pub a2h: [u8; 32],
    pub h2a: [u8; 32],
}

impl Drop for SessionKeys {
    fn drop(&mut self) {
        self.a2h.zeroize();
        self.h2a.zeroize();
    }
}

pub fn generate_host_identity() -> (SigningKey, String, String) {
    let sk = SigningKey::generate(&mut OsRng);
    let vk = sk.verifying_key();
    let pub_b64 = B64.encode(vk.to_bytes());
    let fp = fingerprint_sha256(&vk.to_bytes());
    (sk, pub_b64, fp)
}

pub fn host_pub_from_b64(pub_b64: &str) -> CoreResult<[u8; 32]> {
    let raw = B64
        .decode(pub_b64)
        .map_err(|e| CoreError::Crypto(format!("host pubkey base64: {e}")))?;
    let arr: [u8; 32] = raw
        .try_into()
        .map_err(|_| CoreError::Crypto("host pubkey length".into()))?;
    Ok(arr)
}

pub fn host_verifying_key(pub_b64: &str) -> CoreResult<VerifyingKey> {
    let arr = host_pub_from_b64(pub_b64)?;
    VerifyingKey::from_bytes(&arr).map_err(|e| CoreError::Crypto(format!("host pubkey: {e}")))
}

pub fn sign_host(sk: &SigningKey, message: &[u8]) -> String {
    B64.encode(sk.sign(message).to_bytes())
}

pub fn verify_host(pub_b64: &str, message: &[u8], sig_b64: &str) -> CoreResult<()> {
    let vk = host_verifying_key(pub_b64)?;
    let raw = B64
        .decode(sig_b64)
        .map_err(|e| CoreError::Crypto(format!("host signature base64: {e}")))?;
    let sig = EdSignature::from_slice(&raw)
        .map_err(|e| CoreError::Crypto(format!("host signature: {e}")))?;
    vk.verify(message, &sig)
        .map_err(|e| CoreError::Crypto(format!("host signature verify: {e}")))
}

pub fn device_fingerprint_from_der(der: &[u8]) -> CoreResult<String> {
    let _ = P256VerifyingKey::from_public_key_der(der)
        .map_err(|e| CoreError::Crypto(format!("device pubkey DER: {e}")))?;
    Ok(fingerprint_sha256(der))
}

pub fn verify_device_digest(device_pub_der_b64: &str, digest: &[u8; 32], sig_der_b64: &str) -> CoreResult<()> {
    let der = B64
        .decode(device_pub_der_b64)
        .map_err(|e| CoreError::Crypto(format!("device pubkey base64: {e}")))?;
    let vk = P256VerifyingKey::from_public_key_der(&der)
        .map_err(|e| CoreError::Crypto(format!("device pubkey DER: {e}")))?;
    let sig_raw = B64
        .decode(sig_der_b64)
        .map_err(|e| CoreError::Crypto(format!("device signature base64: {e}")))?;
    let sig = P256Signature::from_der(&sig_raw)
        .map_err(|e| CoreError::Crypto(format!("device signature DER: {e}")))?;
    vk.verify_prehash(digest, &sig)
        .map_err(|e| CoreError::Crypto(format!("device signature verify: {e}")))
}

pub fn ephemeral_keypair() -> (StaticSecret, [u8; 32]) {
    let secret = StaticSecret::random_from_rng(OsRng);
    let public = XPublicKey::from(&secret);
    (secret, public.to_bytes())
}

pub fn derive_session_keys(
    local_secret: &StaticSecret,
    peer_public: [u8; 32],
    transcript_hash: &[u8; 32],
) -> SessionKeys {
    let shared = local_secret.diffie_hellman(&XPublicKey::from(peer_public));
    let hk = Hkdf::<Sha256>::new(Some(transcript_hash), shared.as_bytes());
    let mut a2h = [0u8; 32];
    let mut h2a = [0u8; 32];
    hk.expand(b"memex-mobile/v1/a2h", &mut a2h)
        .expect("hkdf expand");
    hk.expand(b"memex-mobile/v1/h2a", &mut h2a)
        .expect("hkdf expand");
    SessionKeys { a2h, h2a }
}

pub fn transcript_hash(transcript: &[u8]) -> [u8; 32] {
    let d = Sha256::digest(transcript);
    let mut out = [0u8; 32];
    out.copy_from_slice(&d);
    out
}

fn frame_aad(env: &MobileEnvelope, direction: &str) -> Vec<u8> {
    format!("{}|{}|{}|{}|{}", env.v, env.kind, env.seq, env.session_id, direction).into_bytes()
}

pub fn seal_frame(
    key: &[u8; 32],
    direction: &str,
    env: &mut MobileEnvelope,
    plaintext: &[u8],
) -> CoreResult<()> {
    if plaintext.len() > MAX_REQUEST_BYTES {
        return Err(CoreError::InvalidInput("request exceeds 72 KiB".into()));
    }
    let mut nonce_bytes = [0u8; 12];
    OsRng.fill_bytes(&mut nonce_bytes);
    let aad = frame_aad(env, direction);
    let cipher = Aes256Gcm::new_from_slice(key).map_err(|e| CoreError::Crypto(e.to_string()))?;
    let ct = cipher
        .encrypt(Nonce::from_slice(&nonce_bytes), Payload { msg: plaintext, aad: &aad })
        .map_err(|e| CoreError::Crypto(format!("encrypt: {e}")))?;
    env.nonce = B64.encode(nonce_bytes);
    env.ciphertext = B64.encode(ct);
    Ok(())
}

pub fn open_frame(
    key: &[u8; 32],
    direction: &str,
    env: &MobileEnvelope,
) -> CoreResult<Vec<u8>> {
    let nonce_raw = B64
        .decode(&env.nonce)
        .map_err(|e| CoreError::Crypto(format!("nonce base64: {e}")))?;
    if nonce_raw.len() != 12 {
        return Err(CoreError::Crypto("nonce length".into()));
    }
    let ct = B64
        .decode(&env.ciphertext)
        .map_err(|e| CoreError::Crypto(format!("ciphertext base64: {e}")))?;
    let aad = frame_aad(env, direction);
    let cipher = Aes256Gcm::new_from_slice(key).map_err(|e| CoreError::Crypto(e.to_string()))?;
    let pt = cipher
        .decrypt(Nonce::from_slice(&nonce_raw), Payload { msg: &ct, aad: &aad })
        .map_err(|e| CoreError::Crypto(format!("decrypt: {e}")))?;
    if pt.len() > MAX_RESPONSE_BYTES {
        return Err(CoreError::InvalidInput("response exceeds 4 MiB".into()));
    }
    Ok(pt)
}

#[derive(Default)]
pub struct ReplayGuard {
    last_rx_seq: u64,
}

impl ReplayGuard {
    pub fn accept(&mut self, seq: u64) -> CoreResult<()> {
        if seq == 0 || seq <= self.last_rx_seq {
            return Err(CoreError::Replay(format!("seq {seq} <= {}", self.last_rx_seq)));
        }
        self.last_rx_seq = seq;
        Ok(())
    }
}

pub fn validate_request_size(bytes: usize) -> CoreResult<()> {
    if bytes > MAX_REQUEST_BYTES {
        return Err(CoreError::InvalidInput("request exceeds 72 KiB".into()));
    }
    Ok(())
}
