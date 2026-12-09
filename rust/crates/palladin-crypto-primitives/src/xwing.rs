//! X-Wing hybrid KEM (ML-KEM-768 + X25519), draft-connolly-cfrg-xwing-kem-10.
//!
//! The 32-byte seed is the only stored private form; the expanded decapsulation key exists only
//! for one operation and is wiped on drop.

use libcrux_ml_kem::mlkem768::{self, MlKem768Ciphertext, MlKem768PrivateKey, MlKem768PublicKey};
use sha3::{Digest, Sha3_256};
use x25519_dalek::{X25519_BASEPOINT_BYTES, x25519};
use zeroize::{Zeroize, Zeroizing};

use crate::{PrimitiveError, hash, rng};

pub const SEED_BYTES: usize = 32;
pub const PUBLIC_KEY_BYTES: usize = 1216;
pub const CIPHERTEXT_BYTES: usize = 1120;
pub const SHARED_SECRET_BYTES: usize = 32;
pub const ENCAPSULATION_RANDOMNESS_BYTES: usize = 64;
const ML_KEM_PUBLIC_KEY_BYTES: usize = 1184;
const ML_KEM_PRIVATE_KEY_BYTES: usize = 2400;
const ML_KEM_CIPHERTEXT_BYTES: usize = 1088;
const LABEL: &[u8; 6] = b"\\.//^\\";

/// libcrux key types do not zeroize; this wrapper wipes the expanded ML-KEM key on drop.
struct ExpandedMlKemKey(MlKem768PrivateKey);

impl Drop for ExpandedMlKemKey {
    fn drop(&mut self) {
        self.0[..ML_KEM_PRIVATE_KEY_BYTES].zeroize();
    }
}

struct ExpandedKey {
    ml_kem: ExpandedMlKemKey,
    x25519_secret: Zeroizing<[u8; 32]>,
    public_key: [u8; PUBLIC_KEY_BYTES],
}

impl ExpandedKey {
    fn from_seed(seed: &[u8; SEED_BYTES]) -> Self {
        let expanded = Zeroizing::new(hash::shake256(seed, 96));
        let mut ml_kem_seed = Zeroizing::new([0_u8; 64]);
        ml_kem_seed.copy_from_slice(&expanded[..64]);
        let (private_key, public_key) = mlkem768::generate_key_pair(*ml_kem_seed).into_parts();
        let ml_kem = ExpandedMlKemKey(private_key);
        let mut x25519_secret = Zeroizing::new([0_u8; 32]);
        x25519_secret.copy_from_slice(&expanded[64..]);
        let x25519_public = x25519(*x25519_secret, X25519_BASEPOINT_BYTES);
        let mut encoded = [0_u8; PUBLIC_KEY_BYTES];
        encoded[..ML_KEM_PUBLIC_KEY_BYTES].copy_from_slice(public_key.as_slice());
        encoded[ML_KEM_PUBLIC_KEY_BYTES..].copy_from_slice(&x25519_public);
        Self {
            ml_kem,
            x25519_secret,
            public_key: encoded,
        }
    }

    fn decapsulate(
        &self,
        ciphertext: &[u8; CIPHERTEXT_BYTES],
    ) -> Result<Zeroizing<[u8; 32]>, PrimitiveError> {
        let (ml_kem_ciphertext, x25519_ciphertext) = ciphertext.split_at(ML_KEM_CIPHERTEXT_BYTES);
        let mut ml_kem_ciphertext_bytes = [0_u8; ML_KEM_CIPHERTEXT_BYTES];
        ml_kem_ciphertext_bytes.copy_from_slice(ml_kem_ciphertext);
        let ml_kem_shared = Zeroizing::new(mlkem768::decapsulate(
            &self.ml_kem.0,
            &MlKem768Ciphertext::from(ml_kem_ciphertext_bytes),
        ));
        let mut x25519_ciphertext_bytes = [0_u8; 32];
        x25519_ciphertext_bytes.copy_from_slice(x25519_ciphertext);
        let x25519_shared = Zeroizing::new(x25519(*self.x25519_secret, x25519_ciphertext_bytes));
        reject_low_order(&x25519_shared)?;
        let mut x25519_public = [0_u8; 32];
        x25519_public.copy_from_slice(&self.public_key[ML_KEM_PUBLIC_KEY_BYTES..]);
        Ok(combine(
            &ml_kem_shared[..],
            &x25519_shared,
            &x25519_ciphertext_bytes,
            &x25519_public,
        ))
    }
}

/// An X-Wing key pair held as its 32-byte seed.
pub struct XWingKeyPair {
    seed: Zeroizing<[u8; SEED_BYTES]>,
    public_key: [u8; PUBLIC_KEY_BYTES],
}

impl XWingKeyPair {
    pub fn generate() -> Result<Self, PrimitiveError> {
        Ok(Self::from_zeroizing_seed(rng::array::<SEED_BYTES>()?))
    }

    pub fn from_seed(seed: &[u8]) -> Result<Self, PrimitiveError> {
        Ok(Self::from_zeroizing_seed(Zeroizing::new(crate::array(
            seed,
        )?)))
    }

    fn from_zeroizing_seed(seed: Zeroizing<[u8; SEED_BYTES]>) -> Self {
        let public_key = ExpandedKey::from_seed(&seed).public_key;
        Self { seed, public_key }
    }

    #[must_use]
    pub fn public_key(&self) -> &[u8; PUBLIC_KEY_BYTES] {
        &self.public_key
    }

    #[must_use]
    pub fn seed(&self) -> &[u8; SEED_BYTES] {
        &self.seed
    }

    pub fn decapsulate(&self, ciphertext: &[u8]) -> Result<Zeroizing<[u8; 32]>, PrimitiveError> {
        let ciphertext: [u8; CIPHERTEXT_BYTES] = crate::array(ciphertext)?;
        ExpandedKey::from_seed(&self.seed).decapsulate(&ciphertext)
    }
}

impl core::fmt::Debug for XWingKeyPair {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter.write_str("XWingKeyPair([REDACTED])")
    }
}

/// Encapsulates to a peer key with fresh randomness. A key failing the FIPS 203
/// encapsulation-key modulus check, or whose X25519 component is a low-order point, is rejected
/// with `InvalidKey`.
pub fn encapsulate(
    public_key: &[u8],
) -> Result<([u8; CIPHERTEXT_BYTES], Zeroizing<[u8; 32]>), PrimitiveError> {
    let randomness = rng::array::<ENCAPSULATION_RANDOMNESS_BYTES>()?;
    encapsulate_with(public_key, &randomness)
}

/// `encapsulate` with explicit randomness, only to reproduce vectors.
#[cfg(feature = "test-vectors")]
pub fn encapsulate_deterministic(
    public_key: &[u8],
    randomness: &[u8; ENCAPSULATION_RANDOMNESS_BYTES],
) -> Result<([u8; CIPHERTEXT_BYTES], Zeroizing<[u8; 32]>), PrimitiveError> {
    encapsulate_with(public_key, randomness)
}

fn encapsulate_with(
    public_key: &[u8],
    randomness: &[u8; ENCAPSULATION_RANDOMNESS_BYTES],
) -> Result<([u8; CIPHERTEXT_BYTES], Zeroizing<[u8; 32]>), PrimitiveError> {
    let public_key: [u8; PUBLIC_KEY_BYTES] = crate::array(public_key)?;
    let mut ml_kem_public_bytes = [0_u8; ML_KEM_PUBLIC_KEY_BYTES];
    ml_kem_public_bytes.copy_from_slice(&public_key[..ML_KEM_PUBLIC_KEY_BYTES]);
    let ml_kem_public = MlKem768PublicKey::from(ml_kem_public_bytes);
    if !mlkem768::validate_public_key(&ml_kem_public) {
        return Err(PrimitiveError::InvalidKey);
    }
    let mut ml_kem_randomness = Zeroizing::new([0_u8; 32]);
    ml_kem_randomness.copy_from_slice(&randomness[..32]);
    let (ml_kem_ciphertext, ml_kem_shared) =
        mlkem768::encapsulate(&ml_kem_public, *ml_kem_randomness);
    let ml_kem_shared = Zeroizing::new(ml_kem_shared);
    let mut ephemeral = Zeroizing::new([0_u8; 32]);
    ephemeral.copy_from_slice(&randomness[32..]);
    let mut x25519_public = [0_u8; 32];
    x25519_public.copy_from_slice(&public_key[ML_KEM_PUBLIC_KEY_BYTES..]);
    let x25519_ciphertext = x25519(*ephemeral, X25519_BASEPOINT_BYTES);
    let x25519_shared = Zeroizing::new(x25519(*ephemeral, x25519_public));
    reject_low_order(&x25519_shared)?;
    let shared = combine(
        &ml_kem_shared[..],
        &x25519_shared,
        &x25519_ciphertext,
        &x25519_public,
    );
    let mut ciphertext = [0_u8; CIPHERTEXT_BYTES];
    ciphertext[..ML_KEM_CIPHERTEXT_BYTES].copy_from_slice(ml_kem_ciphertext.as_ref());
    ciphertext[ML_KEM_CIPHERTEXT_BYTES..].copy_from_slice(&x25519_ciphertext);
    Ok((ciphertext, shared))
}

/// Like libsodium, an all-zero X25519 result (a low-order point) fails closed in both directions.
fn reject_low_order(shared: &[u8; 32]) -> Result<(), PrimitiveError> {
    if bool::from(subtle::ConstantTimeEq::ct_eq(
        shared.as_slice(),
        &[0_u8; 32],
    )) {
        return Err(PrimitiveError::InvalidKey);
    }
    Ok(())
}

fn combine(
    ml_kem_shared: &[u8],
    x25519_shared: &[u8; 32],
    x25519_ciphertext: &[u8; 32],
    x25519_public: &[u8; 32],
) -> Zeroizing<[u8; 32]> {
    let mut hasher = Sha3_256::new();
    for part in [
        ml_kem_shared,
        x25519_shared,
        x25519_ciphertext,
        x25519_public,
        LABEL.as_slice(),
    ] {
        hasher.update(part);
    }
    Zeroizing::new(hasher.finalize().into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn expanded_key_secrets_zeroize_on_drop() {
        fn wiped_on_drop<T: zeroize::ZeroizeOnDrop>() {}
        wiped_on_drop::<Zeroizing<[u8; 32]>>();
        let key = ExpandedKey::from_seed(&[3; 32]);
        assert_ne!(key.ml_kem.0.as_slice(), &[0_u8; ML_KEM_PRIVATE_KEY_BYTES]);
    }
}
