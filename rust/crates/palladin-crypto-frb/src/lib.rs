//! flutter_rust_bridge facade for the `palladin_crypto` Flutter plugin.
//!
//! Byte-oriented like `palladin-crypto-wasm`: functions take and return bytes, strings and
//! numbers; structured values cross as JSON text. Errors carry a `kind` naming the contract
//! class and a non-secret detail. Secret inputs are zeroized after use.

pub mod api;
#[allow(unsafe_code, clippy::undocumented_unsafe_blocks)]
mod frb_generated;
