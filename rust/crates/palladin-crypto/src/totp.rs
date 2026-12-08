//! RFC 6238 TOTP and RFC 4648 Base32, matching the TypeScript `totp` module.

use hmac::{Hmac, Mac};
use zeroize::Zeroizing;

use crate::CryptoError;

const ALPHABET: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

#[derive(Debug)]
pub struct TotpCode {
    pub code: Zeroizing<String>,
    pub expires_in: i64,
    pub period: i64,
}

/// Case-insensitive Base32; JavaScript whitespace and `=` padding are ignored.
pub fn base32_decode(input: &str) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
    let mut bytes = Zeroizing::new(Vec::with_capacity(input.len() * 5 / 8));
    let mut bits = 0_u32;
    let mut value = 0_u32;
    let mut seen = false;
    for c in input.chars() {
        if c == '=' || crate::vault_plaintext::js::is_js_whitespace(c) {
            continue;
        }
        seen = true;
        let upper = c.to_ascii_uppercase();
        let index = u8::try_from(upper)
            .ok()
            .and_then(|byte| ALPHABET.iter().position(|&candidate| candidate == byte))
            .ok_or(CryptoError::InvalidEncoding)?;
        value = (value << 5) | u32::try_from(index).map_err(|_| CryptoError::InvalidEncoding)?;
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            bytes.push(((value >> bits) & 0xff) as u8);
        }
    }
    if !seen {
        return Err(CryptoError::InvalidEncoding);
    }
    Ok(bytes)
}

/// The current code for `now_ms` (milliseconds since the Unix epoch). Out-of-range `digits`
/// and `period` fall back to the RFC defaults, as the TypeScript client does.
pub fn generate(
    secret: &str,
    algorithm: &str,
    digits: i64,
    period: i64,
    now_ms: f64,
) -> Result<TotpCode, CryptoError> {
    let period = if period > 0 { period } else { 30 };
    let digits = if (6..=10).contains(&digits) {
        digits
    } else {
        6
    };
    let seconds = (now_ms / 1000.0).floor();
    if !seconds.is_finite() {
        return Err(CryptoError::InvalidSigningInput);
    }
    #[allow(clippy::cast_possible_truncation)]
    let seconds = seconds as i64;
    let counter = seconds.div_euclid(period);
    let key = base32_decode(secret)?;
    // JavaScript writes the counter big-endian from its low byte with Math.floor(value / 256).
    let counter_bytes = Zeroizing::new(u64::try_from(counter).unwrap_or(0).to_be_bytes());
    let digest = Zeroizing::new(match algorithm {
        "SHA256" => mac::<Hmac<sha2::Sha256>>(&key, counter_bytes.as_slice()),
        "SHA512" => mac::<Hmac<sha2::Sha512>>(&key, counter_bytes.as_slice()),
        _ => mac::<Hmac<sha1::Sha1>>(&key, counter_bytes.as_slice()),
    });
    let offset = usize::from(digest[digest.len() - 1] & 0x0f);
    let binary = (u32::from(digest[offset] & 0x7f) << 24)
        | (u32::from(digest[offset + 1]) << 16)
        | (u32::from(digest[offset + 2]) << 8)
        | u32::from(digest[offset + 3]);
    let modulus = 10_u64.pow(u32::try_from(digits).unwrap_or(6));
    let width = usize::try_from(digits).unwrap_or(6);
    let code = Zeroizing::new(format!("{:0width$}", u64::from(binary) % modulus));
    Ok(TotpCode {
        code,
        expires_in: period - seconds.rem_euclid(period),
        period,
    })
}

fn mac<M: Mac + hmac::digest::KeyInit>(key: &[u8], message: &[u8]) -> Vec<u8> {
    let mut mac =
        <M as hmac::digest::KeyInit>::new_from_slice(key).unwrap_or_else(|_| unreachable!());
    mac.update(message);
    mac.finalize().into_bytes().to_vec()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// RFC 6238 Appendix B with the per-algorithm seeds.
    #[test]
    fn rfc6238_appendix_b() {
        let sha1 = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";
        let sha256 = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZA";
        let sha512 = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNA";
        for (time, codes) in [
            (59_i64, ["94287082", "46119246", "90693936"]),
            (1_111_111_109, ["07081804", "68084774", "25091201"]),
            (20_000_000_000, ["65353130", "77737706", "47863826"]),
        ] {
            for ((secret, algorithm), expected) in
                [(sha1, "SHA1"), (sha256, "SHA256"), (sha512, "SHA512")]
                    .into_iter()
                    .zip(codes)
            {
                #[allow(clippy::cast_precision_loss)]
                let code = generate(secret, algorithm, 8, 30, (time * 1000) as f64).unwrap();
                assert_eq!(code.code.as_str(), expected);
            }
        }
    }

    #[test]
    fn base32_rules() {
        assert_eq!(base32_decode("my======").unwrap().as_slice(), b"f");
        assert!(base32_decode(" = ").is_err());
        assert!(base32_decode("A1").is_err());
    }
}
