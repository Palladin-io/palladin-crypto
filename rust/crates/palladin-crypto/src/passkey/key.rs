//! The PKCS#8 private key of a passkey: ES256 (RFC 5915 in RFC 5958) or ML-DSA-65 (RFC 9881).

use palladin_crypto_primitives::{PrimitiveError, constant_time_equal, es256, rng};
use pkcs8::der::SecretDocument;
use pkcs8::{ObjectIdentifier, PrivateKeyInfoRef};
use zeroize::Zeroizing;

use super::PasskeyError;

/// Longer than every accepted encoding (RFC 9881 `both` is 4098 bytes).
pub(super) const MAX_PKCS8_BYTES: usize = 8192;

const EC_PUBLIC_KEY: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.2.1");
const P256_CURVE: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.3.1.7");
const ML_DSA_65: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.3.18");

const ES256_PKCS8_PREFIX: [u8; 29] = [
    0x30, 0x81, 0x87, 0x02, 0x01, 0x00, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02,
    0x01, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x04, 0x6d,
];
const ES256_SPKI_PREFIX: [u8; 26] = [
    0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08, 0x2a,
    0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00,
];
const ML_DSA_65_PKCS8_PREFIX: [u8; 20] = [
    0x30, 0x34, 0x02, 0x01, 0x00, 0x30, 0x0b, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04,
    0x03, 0x12, 0x04, 0x22,
];
const ML_DSA_65_SPKI_PREFIX: [u8; 22] = [
    0x30, 0x82, 0x07, 0xb2, 0x30, 0x0b, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03,
    0x12, 0x03, 0x82, 0x07, 0xa1, 0x00,
];
const SEED_PREFIX: [u8; 2] = [0x80, 0x20];
const BOTH_PREFIX: [u8; 6] = [0x30, 0x82, 0x0f, 0xe6, 0x04, 0x20];
const EXPANDED_PREFIX: [u8; 4] = [0x04, 0x82, 0x0f, 0xc0];

/// The WebAuthn signature algorithms Palladin creates and signs with.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PasskeyAlgorithm {
    Es256,
    MlDsa65,
}

impl PasskeyAlgorithm {
    /// The COSE algorithm identifier.
    #[must_use]
    pub const fn cose(self) -> i64 {
        match self {
            Self::Es256 => -7,
            Self::MlDsa65 => -49,
        }
    }

    /// ML-DSA-65 whenever the service accepts it, whatever its order of preference; else ES256.
    /// An empty list means the WebAuthn L3 defaults (-7, -257).
    pub fn select(accepted: &[i64]) -> Result<Self, PasskeyError> {
        if accepted.contains(&Self::MlDsa65.cose()) {
            Ok(Self::MlDsa65)
        } else if accepted.is_empty() || accepted.contains(&Self::Es256.cose()) {
            Ok(Self::Es256)
        } else {
            Err(PasskeyError::UnsupportedAlgorithm)
        }
    }
}

/// The P-256 scalar or the FIPS 204 seed, 32 bytes each.
pub(super) struct PrivateKey {
    pub(super) algorithm: PasskeyAlgorithm,
    secret: Zeroizing<[u8; 32]>,
}

impl PrivateKey {
    pub(super) fn generate(algorithm: PasskeyAlgorithm) -> Result<Self, PasskeyError> {
        let secret = match algorithm {
            PasskeyAlgorithm::Es256 => es256::generate(),
            PasskeyAlgorithm::MlDsa65 => rng::array(),
        }
        .map_err(|_| PasskeyError::OperationFailed)?;
        Ok(Self { algorithm, secret })
    }

    pub(super) fn from_pkcs8(der: &[u8]) -> Result<Self, PasskeyError> {
        if der.len() > MAX_PKCS8_BYTES {
            return Err(PasskeyError::InvalidKey);
        }
        let info = PrivateKeyInfoRef::try_from(der).map_err(|_| PasskeyError::InvalidKey)?;
        // The parser skips attributes and unknown extensions; only a bare version 1 key
        // re-encodes to the same bytes.
        let bare = PrivateKeyInfoRef::new(info.algorithm, info.private_key);
        let encoded = SecretDocument::encode_msg(&bare).map_err(|_| PasskeyError::InvalidKey)?;
        if !constant_time_equal(encoded.as_bytes(), der) {
            return Err(PasskeyError::InvalidKey);
        }
        match info.algorithm.oid {
            EC_PUBLIC_KEY => {
                if info.algorithm.parameters_oid() != Ok(P256_CURVE) {
                    return Err(PasskeyError::UnsupportedAlgorithm);
                }
                let secret = es256::from_ec_private_key(info.private_key.as_bytes())
                    .map_err(|_| PasskeyError::InvalidKey)?;
                Ok(Self {
                    algorithm: PasskeyAlgorithm::Es256,
                    secret,
                })
            }
            ML_DSA_65 if info.algorithm.parameters.is_some() => Err(PasskeyError::InvalidKey),
            ML_DSA_65 => Ok(Self {
                algorithm: PasskeyAlgorithm::MlDsa65,
                secret: ml_dsa_seed(info.private_key.as_bytes())?,
            }),
            _ => Err(PasskeyError::UnsupportedAlgorithm),
        }
    }

    /// The one form Palladin writes: `ECPrivateKey` with its public key, or the ML-DSA seed.
    pub(super) fn to_pkcs8(&self) -> Result<Zeroizing<Vec<u8>>, PasskeyError> {
        let mut der = Zeroizing::new(Vec::with_capacity(256));
        match self.algorithm {
            PasskeyAlgorithm::Es256 => {
                der.extend_from_slice(&ES256_PKCS8_PREFIX);
                der.extend_from_slice(
                    &es256::to_ec_private_key(self.secret.as_ref()).map_err(key_error)?,
                );
            }
            PasskeyAlgorithm::MlDsa65 => {
                der.extend_from_slice(&ML_DSA_65_PKCS8_PREFIX);
                der.extend_from_slice(&SEED_PREFIX);
                der.extend_from_slice(self.secret.as_ref());
            }
        }
        Ok(der)
    }

    pub(super) fn public_key(&self) -> Result<PublicKey, PasskeyError> {
        Ok(match self.algorithm {
            PasskeyAlgorithm::Es256 => PublicKey::Es256(
                es256::public_key(self.secret.as_ref())
                    .map_err(key_error)?
                    .to_vec(),
            ),
            PasskeyAlgorithm::MlDsa65 => PublicKey::MlDsa65(
                self.ml_dsa()?
                    .public_key()
                    .map_err(|_| PasskeyError::OperationFailed)?
                    .to_vec(),
            ),
        })
    }

    /// ES256 uses the deterministic RFC 6979 nonce; ML-DSA-65 is pure, with an empty context,
    /// and hedged unless `randomness` reproduces a vector.
    pub(super) fn sign(
        &self,
        message: &[u8],
        randomness: Option<crate::Fixed<'_, 32>>,
    ) -> Result<Vec<u8>, PasskeyError> {
        match self.algorithm {
            PasskeyAlgorithm::Es256 => {
                es256::sign(self.secret.as_ref(), message).map_err(key_error)
            }
            PasskeyAlgorithm::MlDsa65 => {
                let key = self.ml_dsa()?;
                match randomness {
                    None => key.sign(message, &[]),
                    #[cfg(feature = "test-vectors")]
                    Some(crate::Fixed(randomness)) => {
                        key.sign_with_randomness(message, &[], randomness)
                    }
                    #[cfg(not(feature = "test-vectors"))]
                    Some(fixed) => fixed.never(),
                }
                .map_err(|_| PasskeyError::OperationFailed)
            }
        }
    }

    fn ml_dsa(&self) -> Result<palladin_mldsa::SigningKey, PasskeyError> {
        palladin_mldsa::SigningKey::from_seed(self.secret.as_ref())
            .map_err(|_| PasskeyError::OperationFailed)
    }
}

fn key_error(_: PrimitiveError) -> PasskeyError {
    PasskeyError::InvalidKey
}

/// The seed of an RFC 9881 `ML-DSA-65-PrivateKey`. An `expandedKey` alone cannot be converted to
/// the stored seed form; in `both` it must be the expansion of the seed.
fn ml_dsa_seed(private_key: &[u8]) -> Result<Zeroizing<[u8; 32]>, PasskeyError> {
    let seed = |bytes: &[u8]| {
        bytes
            .try_into()
            .map(Zeroizing::new)
            .map_err(|_| PasskeyError::InvalidKey)
    };
    if let Some(value) = private_key.strip_prefix(&SEED_PREFIX) {
        return seed(value);
    }
    if private_key
        .strip_prefix(&EXPANDED_PREFIX)
        .is_some_and(|expanded| expanded.len() == palladin_mldsa::EXPANDED_KEY_BYTES)
    {
        return Err(PasskeyError::ExpandedKeyOnly);
    }
    let (value, rest) = private_key
        .strip_prefix(&BOTH_PREFIX)
        .and_then(|both| both.split_at_checked(palladin_mldsa::SEED_BYTES))
        .ok_or(PasskeyError::InvalidKey)?;
    let expanded = rest
        .strip_prefix(&EXPANDED_PREFIX)
        .ok_or(PasskeyError::InvalidKey)?;
    let value = seed(value)?;
    let matches = palladin_mldsa::SigningKey::from_seed(value.as_ref())
        .map_err(|_| PasskeyError::OperationFailed)?
        .matches_expanded(expanded);
    if matches {
        Ok(value)
    } else {
        Err(PasskeyError::InvalidKey)
    }
}

/// The raw public key: the uncompressed P-256 point or the FIPS 204 encoding.
pub(super) enum PublicKey {
    Es256(Vec<u8>),
    MlDsa65(Vec<u8>),
}

impl PublicKey {
    /// The X.509 `SubjectPublicKeyInfo` returned by `getPublicKey()`.
    pub(super) fn to_spki(&self) -> Vec<u8> {
        match self {
            Self::Es256(point) => [&ES256_SPKI_PREFIX[..], point].concat(),
            Self::MlDsa65(key) => [&ML_DSA_65_SPKI_PREFIX[..], key].concat(),
        }
    }

    /// The COSE_Key in CTAP2 canonical CBOR (RFC 9053 EC2, RFC 9964 AKP).
    pub(super) fn to_cose(&self) -> Vec<u8> {
        match self {
            // {1: 2, 3: -7, -1: 1, -2: x, -3: y}
            Self::Es256(point) => [
                &[0xa5, 0x01, 0x02, 0x03, 0x26, 0x20, 0x01, 0x21, 0x58, 0x20],
                &point[1..33],
                &[0x22, 0x58, 0x20],
                &point[33..],
            ]
            .concat(),
            // {1: 7, 3: -49, -1: key}
            Self::MlDsa65(key) => [
                &[0xa3, 0x01, 0x07, 0x03, 0x38, 0x30, 0x20, 0x59, 0x07, 0xa0][..],
                key,
            ]
            .concat(),
        }
    }
}
