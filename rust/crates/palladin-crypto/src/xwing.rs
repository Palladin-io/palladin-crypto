//! X-Wing hybrid KEM (draft-connolly-cfrg-xwing-kem-10) adapter over the primitives crate.

use palladin_crypto_primitives::xwing as primitive;
use zeroize::Zeroizing;

use crate::CryptoError;

pub(crate) const SEED_BYTES: usize = primitive::SEED_BYTES;
pub const PUBLIC_KEY_BYTES: usize = primitive::PUBLIC_KEY_BYTES;
pub const CIPHERTEXT_BYTES: usize = primitive::CIPHERTEXT_BYTES;
pub(crate) const ENCAPSULATION_RANDOMNESS_BYTES: usize = primitive::ENCAPSULATION_RANDOMNESS_BYTES;

/// The expanded key exists only for one operation.
pub(crate) struct ExpandedKey(primitive::XWingKeyPair);

impl ExpandedKey {
    pub(crate) fn from_seed(seed: &[u8; SEED_BYTES]) -> Self {
        Self(primitive::XWingKeyPair::from_seed(seed).unwrap_or_else(|_| unreachable!()))
    }

    pub(crate) fn public_key(&self) -> &[u8; PUBLIC_KEY_BYTES] {
        self.0.public_key()
    }

    /// `None` for a ciphertext whose X25519 component is a low-order point.
    pub(crate) fn decapsulate(
        &self,
        ciphertext: &[u8; CIPHERTEXT_BYTES],
    ) -> Option<Zeroizing<[u8; 32]>> {
        self.0.decapsulate(ciphertext).ok()
    }
}

/// Fresh encapsulation, or the vector's fixed randomness. Fails for an encapsulation key that
/// fails the FIPS 203 modulus check or whose X25519 component is a low-order point.
pub(crate) fn encapsulate(
    public_key: &[u8],
    randomness: Option<crate::Fixed<'_, ENCAPSULATION_RANDOMNESS_BYTES>>,
) -> Result<([u8; CIPHERTEXT_BYTES], Zeroizing<[u8; 32]>), palladin_crypto_primitives::PrimitiveError>
{
    match randomness {
        None => primitive::encapsulate(public_key),
        #[cfg(feature = "test-vectors")]
        Some(crate::Fixed(randomness)) => {
            primitive::encapsulate_deterministic(public_key, randomness)
        }
        #[cfg(not(feature = "test-vectors"))]
        Some(fixed) => fixed.never(),
    }
}

/// Fresh X-Wing key pair for one ephemeral local session, held as its 32-byte seed.
pub struct XWingKeyPair(primitive::XWingKeyPair);

impl XWingKeyPair {
    pub fn generate() -> Result<Self, CryptoError> {
        primitive::XWingKeyPair::generate()
            .map(Self)
            .map_err(|_| CryptoError::RandomGenerationFailed)
    }

    /// Reproduces shared protocol vectors from their synthetic seed. Never use for a session.
    #[cfg(feature = "test-vectors")]
    #[must_use]
    pub fn from_seed_for_vectors(seed: [u8; SEED_BYTES]) -> Self {
        Self(primitive::XWingKeyPair::from_seed(&seed).unwrap_or_else(|_| unreachable!()))
    }

    #[must_use]
    pub fn public_key(&self) -> &[u8; PUBLIC_KEY_BYTES] {
        self.0.public_key()
    }

    pub fn decapsulate(
        &self,
        ciphertext: &[u8; CIPHERTEXT_BYTES],
    ) -> Result<Zeroizing<[u8; 32]>, CryptoError> {
        self.0
            .decapsulate(ciphertext)
            .map_err(|_| CryptoError::InvalidEncoding)
    }
}

impl std::fmt::Debug for XWingKeyPair {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("XWingKeyPair([REDACTED])")
    }
}

/// Encapsulates once to a peer key with fresh randomness. A key that fails the FIPS 203
/// encapsulation-key modulus check is rejected with `InvalidEncoding`.
pub fn xwing_encapsulate(
    public_key: &[u8; PUBLIC_KEY_BYTES],
) -> Result<([u8; CIPHERTEXT_BYTES], Zeroizing<[u8; 32]>), CryptoError> {
    primitive::encapsulate(public_key).map_err(|error| match error {
        palladin_crypto_primitives::PrimitiveError::RandomGenerationFailed => {
            CryptoError::RandomGenerationFailed
        }
        _ => CryptoError::InvalidEncoding,
    })
}

/// `xwing_encapsulate` with explicit randomness, only to reproduce shared protocol vectors.
#[cfg(feature = "test-vectors")]
pub fn xwing_encapsulate_deterministic(
    public_key: &[u8; PUBLIC_KEY_BYTES],
    randomness: &[u8; ENCAPSULATION_RANDOMNESS_BYTES],
) -> Result<([u8; CIPHERTEXT_BYTES], Zeroizing<[u8; 32]>), CryptoError> {
    encapsulate(public_key, Some(crate::Fixed(randomness)))
        .map_err(|_| CryptoError::InvalidEncoding)
}
