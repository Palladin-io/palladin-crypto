//! Base64 and canonical unpadded base64url, with the exact acceptance rules of the TypeScript
//! client (`atob` forgiving-base64 for legacy base64, strict canonical base64url for protocol 2).

use base64::Engine;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};

#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
pub enum EncodingError {
    #[error("Base64url byte limit must be a non-negative safe integer")]
    InvalidLimit,
    #[error("Canonical base64url exceeds the permitted size")]
    EncodedTooLong,
    #[error("Invalid canonical base64url")]
    InvalidBase64Url,
    #[error("Decoded base64url exceeds the permitted size")]
    DecodedTooLong,
    #[error("Non-canonical base64url")]
    NonCanonical,
    #[error("The string to be decoded is not correctly encoded.")]
    InvalidBase64,
}

#[must_use]
pub fn to_base64(bytes: &[u8]) -> String {
    STANDARD.encode(bytes)
}

#[must_use]
pub fn to_base64_url(bytes: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(bytes)
}

/// WHATWG forgiving-base64 decode (`atob`): ASCII whitespace is removed, one or two `=` may
/// pad a length that is a multiple of four, padding may be omitted, and non-zero trailing bits
/// are ignored.
pub fn from_base64(value: &str) -> Result<Vec<u8>, EncodingError> {
    let mut data: Vec<u8> = value
        .bytes()
        .filter(|byte| !matches!(byte, b'\t' | b'\n' | b'\x0c' | b'\r' | b' '))
        .collect();
    if !value.is_ascii() {
        return Err(EncodingError::InvalidBase64);
    }
    if data.len().is_multiple_of(4) {
        if data.ends_with(b"==") {
            data.truncate(data.len() - 2);
        } else if data.ends_with(b"=") {
            data.truncate(data.len() - 1);
        }
    }
    if data.len() % 4 == 1
        || !data
            .iter()
            .all(|byte| byte.is_ascii_alphanumeric() || *byte == b'+' || *byte == b'/')
    {
        return Err(EncodingError::InvalidBase64);
    }
    let mut output = Vec::with_capacity(data.len() * 3 / 4);
    let mut buffer = 0_u32;
    let mut bits = 0;
    for byte in data {
        let value = match byte {
            b'A'..=b'Z' => byte - b'A',
            b'a'..=b'z' => byte - b'a' + 26,
            b'0'..=b'9' => byte - b'0' + 52,
            b'+' => 62,
            _ => 63,
        };
        buffer = (buffer << 6) | u32::from(value);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            output.push(((buffer >> bits) & 0xff) as u8);
        }
    }
    Ok(output)
}

/// Canonical unpadded base64url only. `maximum_bytes` is enforced from the encoded length
/// before decoding and again on the decoded result.
pub fn from_base64_url(
    value: &str,
    maximum_bytes: Option<usize>,
) -> Result<Vec<u8>, EncodingError> {
    if let Some(maximum) = maximum_bytes
        && value.encode_utf16().count() > (maximum * 4).div_ceil(3)
    {
        return Err(EncodingError::EncodedTooLong);
    }
    if !value
        .bytes()
        .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_')
        || value.len() % 4 == 1
    {
        return Err(EncodingError::InvalidBase64Url);
    }
    let decoded = URL_SAFE_NO_PAD
        .decode(value)
        .or_else(|_| {
            // Non-zero trailing bits: atob accepts them; the canonical check below rejects.
            from_base64(&value.replace('-', "+").replace('_', "/")).map_err(|_| ())
        })
        .map_err(|()| EncodingError::InvalidBase64Url)?;
    if maximum_bytes.is_some_and(|maximum| decoded.len() > maximum) {
        return Err(EncodingError::DecodedTooLong);
    }
    if to_base64_url(&decoded) != value {
        return Err(EncodingError::NonCanonical);
    }
    Ok(decoded)
}

impl EncodingError {
    /// The JavaScript error the TypeScript encoding facade throws for this failure.
    #[must_use]
    pub fn js_error(self) -> crate::canonical_aad::JsError {
        let kind = match self {
            Self::EncodedTooLong | Self::DecodedTooLong => "RangeError",
            Self::InvalidBase64 => "DOMException",
            _ => "TypeError",
        };
        crate::canonical_aad::JsError {
            kind,
            message: self.to_string(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn forgiving_base64_matches_atob() {
        assert_eq!(from_base64(" YW Jj ").unwrap(), b"abc");
        assert_eq!(from_base64("YQ").unwrap(), b"a");
        assert_eq!(from_base64("YR==").unwrap(), b"a");
        assert!(from_base64("Y").is_err());
        assert!(from_base64("YQ=").is_err());
        assert!(from_base64("YQ==\u{a0}").is_err());
    }

    #[test]
    fn base64url_is_canonical_and_bounded() {
        assert_eq!(from_base64_url("AAEC", Some(3)).unwrap(), [0, 1, 2]);
        assert_eq!(
            from_base64_url("AAEC", Some(2)).unwrap_err(),
            EncodingError::EncodedTooLong
        );
        assert_eq!(
            from_base64_url("AAE=", None).unwrap_err(),
            EncodingError::InvalidBase64Url
        );
        assert_eq!(
            from_base64_url("AB", None).unwrap_err(),
            EncodingError::NonCanonical
        );
        assert_eq!(
            from_base64_url("A", None).unwrap_err(),
            EncodingError::InvalidBase64Url
        );
    }
}
