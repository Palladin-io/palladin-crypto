//! wasm-bindgen facade for `@palladin/crypto`.
//!
//! Byte-oriented: functions take and return `Uint8Array`, strings and numbers; structured
//! values cross as JSON text. Errors are `Error` objects whose message is `Kind|detail`, where
//! `Kind` names the TypeScript error class or contract code the facade rethrows. No error ever
//! carries key material or plaintext.

mod asset;
mod encoding;
mod entry;
mod extension_connect;
mod generators;
mod handle;
mod identity;
mod mcp;
mod passkey;
mod plaintext;
mod primitives;
mod protocol;
mod script;
mod submission;
#[cfg(feature = "test-vectors")]
mod test_vectors;

use wasm_bindgen::prelude::*;

pub(crate) fn error(kind: &str, detail: impl std::fmt::Display) -> JsError {
    JsError::new(&format!("{kind}|{detail}"))
}

#[wasm_bindgen(js_name = coreVersion)]
#[must_use]
pub fn core_version() -> String {
    env!("CARGO_PKG_VERSION").to_owned()
}
