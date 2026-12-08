//! wasm-bindgen facade for `@palladin/crypto`. Byte-oriented: every function takes and returns
//! `Uint8Array`/strings; the TypeScript layer keeps the public API, names and async shape.

use wasm_bindgen::prelude::*;

#[wasm_bindgen(js_name = coreVersion)]
#[must_use]
pub fn core_version() -> String {
    env!("CARGO_PKG_VERSION").to_owned()
}
