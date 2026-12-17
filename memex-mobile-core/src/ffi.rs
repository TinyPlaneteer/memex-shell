use crate::{CORE_VERSION, PROTOCOL_VERSION};

/// Version of the wire protocol shared by Windows host and Android client.
#[uniffi::export]
pub fn protocol_version() -> u32 {
    PROTOCOL_VERSION
}

#[uniffi::export]
pub fn verify_pair_payload_json(payload_json: String, now_secs: u64) -> String {
    match serde_json::from_str::<crate::protocol::PairPayload>(&payload_json) {
        Ok(p) => match crate::pairing::validate_pair_payload(&p, now_secs) {
            Ok(()) => String::new(),
            Err(e) => e.to_string(),
        },
        Err(e) => format!("payload JSON: {e}"),
    }
}

/// Version of the shared core crate.
#[uniffi::export]
pub fn core_version() -> String {
    CORE_VERSION.to_string()
}
