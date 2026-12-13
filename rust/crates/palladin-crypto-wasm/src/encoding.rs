use palladin_crypto::encoding::{self, EncodingError};
use wasm_bindgen::prelude::*;

use crate::error;

fn encoding_error(error_value: EncodingError) -> JsError {
    let kind = match error_value {
        EncodingError::EncodedTooLong | EncodingError::DecodedTooLong => "RangeError",
        EncodingError::InvalidBase64 => "DOMException",
        _ => "TypeError",
    };
    error(kind, error_value)
}

#[wasm_bindgen(js_name = toBase64)]
#[must_use]
pub fn to_base64(bytes: &[u8]) -> String {
    encoding::to_base64(bytes)
}

#[wasm_bindgen(js_name = fromBase64)]
pub fn from_base64(value: &str) -> Result<Vec<u8>, JsError> {
    encoding::from_base64(value).map_err(encoding_error)
}

#[wasm_bindgen(js_name = toBase64Url)]
#[must_use]
pub fn to_base64_url(bytes: &[u8]) -> String {
    encoding::to_base64_url(bytes)
}

/// `maximum_bytes` is validated by the TypeScript layer (`TypeError` for a non-integer limit).
#[wasm_bindgen(js_name = fromBase64Url)]
pub fn from_base64_url(value: &str, maximum_bytes: Option<f64>) -> Result<Vec<u8>, JsError> {
    #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
    let maximum = maximum_bytes.map(|maximum| maximum as usize);
    encoding::from_base64_url(value, maximum).map_err(encoding_error)
}
