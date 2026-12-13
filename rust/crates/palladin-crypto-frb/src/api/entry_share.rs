//! Entry sharing v1: a link-key sealed snapshot of one Entry bound to the share scope.

use flutter_rust_bridge::frb;
use palladin_crypto::canonical_aad::JsError;
use palladin_crypto::entry_share;
use serde_json::Value;
use zeroize::Zeroizing;

use super::error::{CryptoResult, PalladinCryptoException};

fn json(text: &str) -> Value {
    serde_json::from_str(text).unwrap_or(Value::Null)
}

fn core_error(error_value: JsError) -> PalladinCryptoException {
    PalladinCryptoException::new(error_value.kind, error_value.message)
}

/// The link key and access token are secrets; nonce and ciphertext go to the server.
pub struct PreparedEntryShareBytes {
    pub key: Vec<u8>,
    pub access_token: Vec<u8>,
    pub nonce: Vec<u8>,
    pub ciphertext: Vec<u8>,
}

/// `PLDN-ENTRY-SHARE-v1` AAD of a share scope.
#[frb(sync)]
pub fn entry_share_aad(scope_json: String) -> CryptoResult<Vec<u8>> {
    entry_share::aad(&json(&scope_json)).map_err(core_error)
}

/// Seals the canonical snapshot under fresh link key, access token and nonce.
#[frb(sync)]
pub fn entry_share_prepare(
    scope_json: String,
    snapshot_json: String,
) -> CryptoResult<PreparedEntryShareBytes> {
    let snapshot_json = Zeroizing::new(snapshot_json);
    let prepared =
        entry_share::prepare(&json(&scope_json), &json(&snapshot_json)).map_err(core_error)?;
    Ok(PreparedEntryShareBytes {
        key: prepared.key.to_vec(),
        access_token: prepared.access_token.to_vec(),
        nonce: prepared.nonce.to_vec(),
        ciphertext: prepared.ciphertext,
    })
}

/// Opens a packet under the authenticated scope; returns the canonical snapshot JSON.
#[frb(sync)]
pub fn entry_share_open(
    packet_json: String,
    authority_json: String,
    requested_share_id: String,
    key: Vec<u8>,
) -> CryptoResult<String> {
    let key = Zeroizing::new(key);
    entry_share::open(
        &json(&packet_json),
        &json(&authority_json),
        &Value::String(requested_share_id),
        &key,
    )
    .map(|text| text.to_string())
    .map_err(core_error)
}
