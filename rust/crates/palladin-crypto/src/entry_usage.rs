//! Entry usage document v1 (docs/entry-usage.md): the client-owned list of recently used Entries,
//! encrypted under a key derived from the Member private key. Unlike a wrapper sealed to the
//! Member public key, only the account itself can produce a document that opens.

use zeroize::Zeroizing;

use crate::canonical_aad::JsError;
use palladin_crypto_primitives::{aead, kdf, rng};

const PURPOSE: &[u8] = b"palladin/entry-usage/v1";
const AAD_MAGIC: &[u8] = b"PLDNEUE1";
const KDF_MAGIC: &[u8] = b"PLDNEUK1";
const LENGTH_BYTES: usize = 4;
/// Padding hides how many Entries the account uses to within one block.
const BLOCK_BYTES: usize = 4_096;
const MAX_PADDED_BYTES: usize = 32 * BLOCK_BYTES;
pub const MAX_PLAINTEXT_BYTES: usize = MAX_PADDED_BYTES - LENGTH_BYTES;

fn range_error(message: &str) -> JsError {
    JsError {
        kind: "RangeError",
        message: message.into(),
    }
}

fn open_error() -> JsError {
    JsError {
        kind: "Error",
        message: "Entry usage document cannot be opened".into(),
    }
}

fn context(magic: &[u8], account_id: &str, member_key_version: u32) -> Result<Vec<u8>, JsError> {
    let canonical = account_id.len() == 36
        && account_id
            .bytes()
            .enumerate()
            .all(|(index, byte)| match index {
                8 | 13 | 18 | 23 => byte == b'-',
                _ => byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte),
            });
    if !canonical || member_key_version == 0 {
        return Err(range_error("Entry usage context is invalid"));
    }
    let mut output = magic.to_vec();
    output.extend_from_slice(PURPOSE);
    output.push(0);
    output.extend_from_slice(account_id.as_bytes());
    output.extend_from_slice(&member_key_version.to_be_bytes());
    Ok(output)
}

fn document_key(
    member_private_key: &[u8],
    account_id: &str,
    member_key_version: u32,
) -> Result<Zeroizing<Vec<u8>>, JsError> {
    let info = context(KDF_MAGIC, account_id, member_key_version)?;
    kdf::hkdf_sha256(member_private_key, &[0; 32], &info, 32).map_err(|_| open_error())
}

/// `nonce(24) || ciphertext || tag(16)` over `length(u32 BE) || plaintext || zero padding`.
pub fn seal(
    plaintext: &[u8],
    member_private_key: &[u8],
    account_id: &str,
    member_key_version: u32,
) -> Result<Vec<u8>, JsError> {
    if plaintext.is_empty() || plaintext.len() > MAX_PLAINTEXT_BYTES {
        return Err(range_error("Entry usage document has an invalid length"));
    }
    let key = document_key(member_private_key, account_id, member_key_version)?;
    let aad = context(AAD_MAGIC, account_id, member_key_version)?;
    let used = LENGTH_BYTES + plaintext.len();
    let mut padded = Zeroizing::new(vec![0; used.next_multiple_of(BLOCK_BYTES)]);
    let length = u32::try_from(plaintext.len())
        .map_err(|_| range_error("Entry usage document has an invalid length"))?;
    padded[..LENGTH_BYTES].copy_from_slice(&length.to_be_bytes());
    padded[LENGTH_BYTES..used].copy_from_slice(plaintext);
    let nonce = rng::array::<{ aead::NONCE_BYTES }>()
        .map_err(|_| range_error("Random generation failed"))?;
    let mut payload = nonce.to_vec();
    payload.extend(
        aead::xchacha20poly1305_seal(&key, nonce.as_slice(), &padded, &aad)
            .map_err(|_| range_error("Seal failed"))?,
    );
    Ok(payload)
}

/// Opens a payload for an account and key version taken from the authenticated session, never
/// from the server's answer.
pub fn open(
    payload: &[u8],
    member_private_key: &[u8],
    account_id: &str,
    member_key_version: u32,
) -> Result<Zeroizing<Vec<u8>>, JsError> {
    let overhead = aead::NONCE_BYTES + aead::TAG_BYTES;
    let padded = payload.len().checked_sub(overhead).ok_or_else(open_error)?;
    if padded == 0 || padded > MAX_PADDED_BYTES || !padded.is_multiple_of(BLOCK_BYTES) {
        return Err(open_error());
    }
    let key = document_key(member_private_key, account_id, member_key_version)?;
    let aad = context(AAD_MAGIC, account_id, member_key_version)?;
    let (nonce, ciphertext) = payload.split_at(aead::NONCE_BYTES);
    let opened = aead::xchacha20poly1305_open(&key, nonce, ciphertext, &aad)
        .map(Zeroizing::new)
        .map_err(|_| open_error())?;
    let (length, rest) = opened
        .split_first_chunk::<LENGTH_BYTES>()
        .ok_or_else(open_error)?;
    let length = usize::try_from(u32::from_be_bytes(*length)).map_err(|_| open_error())?;
    if length == 0 || length > rest.len() || rest[length..].iter().any(|byte| *byte != 0) {
        return Err(open_error());
    }
    Ok(Zeroizing::new(rest[..length].to_vec()))
}

#[cfg(test)]
mod tests {
    use super::*;

    const ACCOUNT: &str = "11111111-1111-4111-8111-111111111111";
    const OTHER: &str = "22222222-2222-4222-8222-222222222222";

    #[test]
    fn round_trips_at_the_padding_boundaries() {
        for length in [1, 4_092, 4_093, MAX_PLAINTEXT_BYTES] {
            let payload = seal(&vec![7; length], &[4; 32], ACCOUNT, 1).unwrap();
            let expected = (length + LENGTH_BYTES).div_ceil(BLOCK_BYTES) * BLOCK_BYTES + 40;
            assert_eq!(payload.len(), expected);
            assert_eq!(
                open(&payload, &[4; 32], ACCOUNT, 1).unwrap().as_slice(),
                vec![7; length]
            );
        }
        for length in [0, MAX_PLAINTEXT_BYTES + 1] {
            assert_eq!(
                seal(&vec![7; length], &[4; 32], ACCOUNT, 1)
                    .unwrap_err()
                    .kind,
                "RangeError"
            );
        }
    }

    #[test]
    fn binds_the_key_account_and_version() {
        let payload = seal(b"document", &[4; 32], ACCOUNT, 1).unwrap();
        assert!(open(&payload, &[5; 32], ACCOUNT, 1).is_err());
        assert!(open(&payload, &[4; 32], OTHER, 1).is_err());
        assert!(open(&payload, &[4; 32], ACCOUNT, 2).is_err());
        for index in [0, 24, payload.len() - 1] {
            let mut corrupted = payload.clone();
            corrupted[index] ^= 1;
            assert!(open(&corrupted, &[4; 32], ACCOUNT, 1).is_err());
        }
        assert!(open(&payload[..payload.len() - 1], &[4; 32], ACCOUNT, 1).is_err());
        assert!(open(&[], &[4; 32], ACCOUNT, 1).is_err());
    }

    #[test]
    fn refuses_a_context_that_is_not_canonical() {
        for (account, version) in [
            (ACCOUNT, 0),
            ("", 1),
            ("11111111-1111-4111-8111-11111111111A", 1),
        ] {
            assert_eq!(
                seal(b"document", &[4; 32], account, version)
                    .unwrap_err()
                    .kind,
                "RangeError"
            );
        }
    }
}
