//! Identity password KDF v1 (frozen) and v2 (Account Secret), the Secret Key display format and
//! the Emergency Kit QR payload (palladin-protocol `contracts/identity-kdf`).

use palladin_crypto_primitives::argon2id::{self, Argon2idParams};
use palladin_crypto_primitives::{hash, kdf};
use zeroize::Zeroizing;

use crate::CryptoError;

pub const SALT_BYTES: usize = 16;
pub const ACCOUNT_SECRET_BYTES: usize = 32;
pub const MAXIMUM_PASSWORD_UTF8_BYTES: usize = 1024;
/// Both profiles: Argon2id, 32 MiB, t = 2, p = 1, 32-byte root.
pub const ARGON2_PARAMS: Argon2idParams = Argon2idParams {
    memory_kib: 32_768,
    iterations: 2,
    parallelism: 1,
    output_bytes: 32,
};

const V1_AUTH_INFO: &[u8] = b"palladin/identity/password-v1/auth-credential";
const V1_MASTER_KEY_INFO: &[u8] = b"palladin/identity/password-v1/master-key";
const V2_SECURITY_VERSION: [u8; 2] = 2_u16.to_be_bytes();
const V2_PREHASH_MAGIC: &[u8] = b"PLDNID2PW";
const V2_OUTPUT_SALT_MAGIC: &[u8] = b"PLDNID2HK";
const V2_AUTH_INFO: &[u8] = b"palladin:identity:v2:auth-credential";
const V2_MASTER_KEY_INFO: &[u8] = b"palladin:identity:v2:master-key";
const CHECKSUM_MAGIC: &[u8] = b"PLDNSK2CHK";
const SECRET_KEY_PREFIX: &str = "PSK2";
const EMERGENCY_KIT_PREFIX: &str = "palladin-kit:v1:";
pub const CROCKFORD_BASE32: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";

#[derive(Debug)]
pub struct IdentityOutputs {
    pub auth_credential: Zeroizing<Vec<u8>>,
    pub master_key: Zeroizing<Vec<u8>>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
pub enum SecretKeyError {
    #[error("secret-key-malformed")]
    Malformed,
    #[error("secret-key-checksum-mismatch")]
    ChecksumMismatch,
    #[error("account-mismatch")]
    AccountMismatch,
}

impl SecretKeyError {
    #[must_use]
    pub const fn code(self) -> &'static str {
        match self {
            Self::Malformed => "secret-key-malformed",
            Self::ChecksumMismatch => "secret-key-checksum-mismatch",
            Self::AccountMismatch => "account-mismatch",
        }
    }
}

/// Any RFC 4122-shaped UUID (case-insensitive), as the v1 profile accepts.
fn uuid_bytes_any_case(account_id: &str) -> Result<[u8; 16], CryptoError> {
    let bytes = account_id.as_bytes();
    if bytes.len() != 36 || [8, 13, 18, 23].iter().any(|&index| bytes[index] != b'-') {
        return Err(CryptoError::InvalidEncoding);
    }
    let hex: Vec<u8> = bytes.iter().copied().filter(|&byte| byte != b'-').collect();
    let mut output = [0_u8; 16];
    hex::decode_to_slice(&hex, &mut output).map_err(|_| CryptoError::InvalidEncoding)?;
    Ok(output)
}

/// The canonical lower-case UUID the v2 profile binds (`decodeUuid`).
pub fn canonical_uuid_bytes(account_id: &str) -> Result<[u8; 16], CryptoError> {
    if !crate::vault_plaintext::schema::is_canonical_uuid(account_id) {
        return Err(CryptoError::InvalidEncoding);
    }
    uuid_bytes_any_case(account_id)
}

/// The Recovery Key profile (web `deriveKey`, Dart `deriveRecoveryKey`): Argon2id with
/// m = 19 456 KiB, t = 2, p = 1 and a 32-byte output.
pub const RECOVERY_KEY_ARGON2_PARAMS: Argon2idParams = Argon2idParams {
    memory_kib: 19_456,
    iterations: 2,
    parallelism: 1,
    output_bytes: 32,
};

/// The Recovery Key from the recovery phrase exactly as entered (UTF-8, no normalization) and
/// its salt, as a handle; the key never leaves the core.
pub fn derive_recovery_key(
    mnemonic: &str,
    salt: &[u8],
) -> Result<crate::key_handle::SecretKey, CryptoError> {
    let key = argon2id::derive(mnemonic.as_bytes(), salt, RECOVERY_KEY_ARGON2_PARAMS)
        .map_err(|_| CryptoError::InvalidLength)?;
    crate::key_handle::SecretKey::new(
        crate::key_handle::KeyKind::RecoveryKey,
        Zeroizing::new(key.to_vec()),
    )
    .map_err(|_| CryptoError::InvalidLength)
}

pub fn derive_v1_outputs_from_root(
    account_root: &[u8],
    account_id: &str,
    kdf_salt: &[u8],
) -> Result<IdentityOutputs, CryptoError> {
    if account_root.len() != 32 || kdf_salt.len() != SALT_BYTES {
        return Err(CryptoError::InvalidLength);
    }
    let id = uuid_bytes_any_case(account_id)?;
    let derive = |info| {
        kdf::hkdf_sha256(account_root, &id, info, 32).map_err(|_| CryptoError::InvalidLength)
    };
    Ok(IdentityOutputs {
        auth_credential: derive(V1_AUTH_INFO)?,
        master_key: derive(V1_MASTER_KEY_INFO)?,
    })
}

pub fn derive_v1(
    password: &str,
    account_id: &str,
    kdf_salt: &[u8],
) -> Result<IdentityOutputs, CryptoError> {
    if kdf_salt.len() != SALT_BYTES {
        return Err(CryptoError::InvalidLength);
    }
    if password.len() > MAXIMUM_PASSWORD_UTF8_BYTES {
        return Err(CryptoError::InvalidLength);
    }
    let root = argon2id::derive(password.as_bytes(), kdf_salt, ARGON2_PARAMS)
        .map_err(|_| CryptoError::InvalidLength)?;
    derive_v1_outputs_from_root(&root, account_id, kdf_salt)
}

/// `HMAC-SHA256(accountSecret, "PLDNID2PW" || u16 2 || u32 len || password)`.
pub fn account_secret_password_prehash(
    password: &[u8],
    account_secret: &[u8],
) -> Result<Zeroizing<[u8; 32]>, CryptoError> {
    let length = u32::try_from(password.len()).map_err(|_| CryptoError::InvalidLength)?;
    let mut message = Zeroizing::new(Vec::with_capacity(
        V2_PREHASH_MAGIC.len() + 6 + password.len(),
    ));
    message.extend_from_slice(V2_PREHASH_MAGIC);
    message.extend_from_slice(&V2_SECURITY_VERSION);
    message.extend_from_slice(&length.to_be_bytes());
    message.extend_from_slice(password);
    Ok(Zeroizing::new(kdf::hmac_sha256(account_secret, &message)))
}

pub fn derive_v2_outputs_from_root(
    account_root: &[u8],
    account_id: &str,
    kdf_salt: &[u8],
) -> Result<IdentityOutputs, CryptoError> {
    if account_root.len() != 32 || kdf_salt.len() != SALT_BYTES {
        return Err(CryptoError::InvalidLength);
    }
    let id = canonical_uuid_bytes(account_id)?;
    let mut input = Vec::with_capacity(V2_OUTPUT_SALT_MAGIC.len() + 2 + 16 + SALT_BYTES);
    input.extend_from_slice(V2_OUTPUT_SALT_MAGIC);
    input.extend_from_slice(&V2_SECURITY_VERSION);
    input.extend_from_slice(&id);
    input.extend_from_slice(kdf_salt);
    let output_salt = Zeroizing::new(hash::sha256(&input));
    let derive = |info| {
        kdf::hkdf_sha256(account_root, output_salt.as_slice(), info, 32)
            .map_err(|_| CryptoError::InvalidLength)
    };
    Ok(IdentityOutputs {
        auth_credential: derive(V2_AUTH_INFO)?,
        master_key: derive(V2_MASTER_KEY_INFO)?,
    })
}

pub fn derive_v2(
    password: &str,
    account_secret: &[u8],
    account_id: &str,
    kdf_salt: &[u8],
) -> Result<IdentityOutputs, CryptoError> {
    if account_secret.len() != ACCOUNT_SECRET_BYTES || kdf_salt.len() != SALT_BYTES {
        return Err(CryptoError::InvalidLength);
    }
    canonical_uuid_bytes(account_id)?;
    if password.len() > MAXIMUM_PASSWORD_UTF8_BYTES {
        return Err(CryptoError::InvalidLength);
    }
    let prehash = account_secret_password_prehash(password.as_bytes(), account_secret)?;
    let root = argon2id::derive(prehash.as_slice(), kdf_salt, ARGON2_PARAMS)
        .map_err(|_| CryptoError::InvalidLength)?;
    derive_v2_outputs_from_root(&root, account_id, kdf_salt)
}

/// Crockford Base32 of the first `bit_length` bits, zero-padded to whole symbols.
#[must_use]
pub fn encode_crockford_bits(bytes: &[u8], bit_length: usize) -> String {
    let mut output = String::with_capacity(bit_length.div_ceil(5));
    for offset in (0..bit_length).step_by(5) {
        let mut symbol = 0_usize;
        for bit in offset..offset + 5 {
            let value = if bit < bit_length {
                usize::from((bytes.get(bit >> 3).copied().unwrap_or(0) >> (7 - (bit & 7))) & 1)
            } else {
                0
            };
            symbol = (symbol << 1) | value;
        }
        output.push(char::from(CROCKFORD_BASE32[symbol]));
    }
    output
}

fn secret_key_checksum(account_id: &[u8; 16], account_secret: &[u8]) -> String {
    let mut input = Zeroizing::new(Vec::with_capacity(
        CHECKSUM_MAGIC.len() + 16 + account_secret.len(),
    ));
    input.extend_from_slice(CHECKSUM_MAGIC);
    input.extend_from_slice(account_id);
    input.extend_from_slice(account_secret);
    let digest = Zeroizing::new(hash::sha256(&input));
    encode_crockford_bits(digest.as_slice(), 10)
}

/// `PSK2-XXXXXX-…` (54 symbols: 256 secret bits and a 10-bit checksum).
pub fn format_secret_key(
    account_id: &str,
    account_secret: &[u8],
) -> Result<Zeroizing<String>, SecretKeyError> {
    if account_secret.len() != ACCOUNT_SECRET_BYTES {
        return Err(SecretKeyError::Malformed);
    }
    let id = canonical_uuid_bytes(account_id).map_err(|_| SecretKeyError::Malformed)?;
    let symbols = Zeroizing::new(
        encode_crockford_bits(account_secret, 256) + &secret_key_checksum(&id, account_secret),
    );
    let mut display = Zeroizing::new(String::from(SECRET_KEY_PREFIX));
    for chunk in symbols.as_bytes().chunks(6) {
        display.push('-');
        display.push_str(std::str::from_utf8(chunk).unwrap_or_default());
    }
    Ok(display)
}

/// Accepts the display form with any case, whitespace, hyphens and the Crockford
/// look-alikes `O → 0`, `I/L → 1`.
pub fn parse_secret_key(
    account_id: &str,
    display: &str,
) -> Result<Zeroizing<Vec<u8>>, SecretKeyError> {
    let id = canonical_uuid_bytes(account_id).map_err(|_| SecretKeyError::Malformed)?;
    if display.encode_utf16().count() > 128 {
        return Err(SecretKeyError::Malformed);
    }
    let mut normalized = Zeroizing::new(String::with_capacity(display.len()));
    for c in display.chars().flat_map(char::to_uppercase) {
        if c == '-' || crate::vault_plaintext::js::is_js_whitespace(c) {
            continue;
        }
        normalized.push(match c {
            'O' => '0',
            'I' | 'L' => '1',
            other => other,
        });
    }
    let symbols = normalized
        .strip_prefix(SECRET_KEY_PREFIX)
        .ok_or(SecretKeyError::Malformed)?;
    if symbols.chars().count() != 54 {
        return Err(SecretKeyError::Malformed);
    }
    let values: Vec<u8> = symbols
        .bytes()
        .map(|symbol| {
            CROCKFORD_BASE32
                .iter()
                .position(|&candidate| candidate == symbol)
                .and_then(|index| u8::try_from(index).ok())
        })
        .collect::<Option<Vec<u8>>>()
        .ok_or(SecretKeyError::Malformed)?;
    let values = Zeroizing::new(values);
    if values.len() != 54 || values[51] & 0b1111 != 0 {
        return Err(SecretKeyError::Malformed);
    }
    let mut secret = Zeroizing::new(vec![0_u8; ACCOUNT_SECRET_BYTES]);
    for bit in 0..256 {
        let value = (values[bit / 5] >> (4 - (bit % 5))) & 1;
        secret[bit >> 3] |= value << (7 - (bit & 7));
    }
    if secret_key_checksum(&id, &secret) != symbols[52..] {
        return Err(SecretKeyError::ChecksumMismatch);
    }
    Ok(secret)
}

pub fn encode_emergency_kit_qr(
    account_id: &str,
    account_secret: &[u8],
) -> Result<Zeroizing<String>, SecretKeyError> {
    if account_secret.len() != ACCOUNT_SECRET_BYTES {
        return Err(SecretKeyError::Malformed);
    }
    let id = canonical_uuid_bytes(account_id).map_err(|_| SecretKeyError::Malformed)?;
    Ok(Zeroizing::new(format!(
        "{EMERGENCY_KIT_PREFIX}{}.{}",
        crate::encoding::to_base64_url(&id),
        crate::encoding::to_base64_url(account_secret)
    )))
}

pub fn parse_emergency_kit_qr(
    account_id: &str,
    payload: &str,
) -> Result<Zeroizing<Vec<u8>>, SecretKeyError> {
    let expected = canonical_uuid_bytes(account_id).map_err(|_| SecretKeyError::Malformed)?;
    let rest = payload
        .strip_prefix(EMERGENCY_KIT_PREFIX)
        .ok_or(SecretKeyError::Malformed)?;
    let parts: Vec<&str> = rest.split('.').collect();
    let [encoded_id, encoded_secret] = parts.as_slice() else {
        return Err(SecretKeyError::Malformed);
    };
    let id = crate::encoding::from_base64_url(encoded_id, Some(16))
        .map_err(|_| SecretKeyError::Malformed)?;
    let secret = Zeroizing::new(
        crate::encoding::from_base64_url(encoded_secret, Some(ACCOUNT_SECRET_BYTES))
            .map_err(|_| SecretKeyError::Malformed)?,
    );
    if id.len() != 16 || secret.len() != ACCOUNT_SECRET_BYTES {
        return Err(SecretKeyError::Malformed);
    }
    if id != expected {
        return Err(SecretKeyError::AccountMismatch);
    }
    Ok(secret)
}

#[cfg(test)]
mod tests {

    #[test]
    fn recovery_key_matches_the_independent_argon2id_vectors() {
        use crate::key_handle::{KeyKind, SecretKey};
        use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
        let document: serde_json::Value = serde_json::from_str(include_str!(
            "../../../../vectors/local/recovery-key-v1/vectors.json"
        ))
        .unwrap();
        let bytes =
            |value: &serde_json::Value| URL_SAFE_NO_PAD.decode(value.as_str().unwrap()).unwrap();
        for vector in document["positive"].as_array().unwrap() {
            let key =
                derive_recovery_key(vector["phrase"].as_str().unwrap(), &bytes(&vector["salt"]))
                    .unwrap();
            let expected = SecretKey::new(
                KeyKind::RecoveryKey,
                Zeroizing::new(bytes(&vector["recoveryKey"])),
            )
            .unwrap();
            assert!(key.matches(&expected), "{}", vector["name"]);
            let opened = crate::account_private_key::open_account_private_key(
                &bytes(&vector["sealedPrivateKey"]),
                key.require(&[KeyKind::RecoveryKey]).unwrap(),
            )
            .unwrap();
            assert_eq!(*opened, bytes(&vector["privateKey"]));
        }
        for vector in document["negative"].as_array().unwrap() {
            assert!(
                derive_recovery_key(vector["phrase"].as_str().unwrap(), &bytes(&vector["salt"]))
                    .is_err()
            );
        }
    }
    use super::*;

    const ACCOUNT: &str = "11111111-1111-4111-8111-111111111111";

    #[test]
    fn v2_accepts_every_rfc_9562_version_in_canonical_lower_case() {
        // Backend account and organization ids are UUIDv7.
        let v7 = "01a25728-71a6-7ade-9c4e-2f1b3a5d7e90";
        let root = [3_u8; 32];
        let salt = [4_u8; SALT_BYTES];
        let outputs = derive_v2_outputs_from_root(&root, v7, &salt).unwrap();
        assert_ne!(
            outputs.master_key.as_slice(),
            derive_v2_outputs_from_root(&root, ACCOUNT, &salt)
                .unwrap()
                .master_key
                .as_slice()
        );
        for version in ['1', '4', '7', '8'] {
            let id = format!("01a25728-71a6-{version}ade-9c4e-2f1b3a5d7e90");
            assert!(canonical_uuid_bytes(&id).is_ok(), "{id}");
        }
        for rejected in [
            "01A25728-71A6-7ADE-9C4E-2F1B3A5D7E90",
            "01a25728-71a6-0ade-9c4e-2f1b3a5d7e90",
            "01a25728-71a6-9ade-9c4e-2f1b3a5d7e90",
            "01a25728-71a6-7ade-cc4e-2f1b3a5d7e90",
            "01a2572871a67ade9c4e2f1b3a5d7e90",
        ] {
            assert_eq!(
                derive_v2_outputs_from_root(&root, rejected, &salt).unwrap_err(),
                CryptoError::InvalidEncoding,
                "{rejected}"
            );
        }
    }

    #[test]
    fn secret_key_round_trips_with_look_alikes() {
        let secret = [0xA5_u8; 32];
        let display = format_secret_key(ACCOUNT, &secret).unwrap();
        assert!(display.starts_with("PSK2-"));
        let sloppy = display.to_lowercase().replace('0', "o").replace('-', " ");
        assert_eq!(
            parse_secret_key(ACCOUNT, &sloppy).unwrap().as_slice(),
            &secret
        );
        let other = "22222222-2222-4222-8222-222222222222";
        assert_eq!(
            parse_secret_key(other, &display).unwrap_err(),
            SecretKeyError::ChecksumMismatch
        );
    }

    #[test]
    fn emergency_kit_binds_the_account() {
        let secret = [7_u8; 32];
        let kit = encode_emergency_kit_qr(ACCOUNT, &secret).unwrap();
        assert_eq!(
            parse_emergency_kit_qr(ACCOUNT, &kit).unwrap().as_slice(),
            &secret
        );
        assert_eq!(
            parse_emergency_kit_qr("22222222-2222-4222-8222-222222222222", &kit).unwrap_err(),
            SecretKeyError::AccountMismatch
        );
    }
}
