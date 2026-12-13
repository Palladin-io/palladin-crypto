use flutter_rust_bridge::frb;
use palladin_crypto_primitives::{ed25519, hash, rng, PrimitiveError};
use zeroize::Zeroizing;

use super::error::{CryptoResult, PalladinCryptoException};

pub(crate) fn primitive_error(error_value: PrimitiveError) -> PalladinCryptoException {
    PalladinCryptoException::new("Error", error_value)
}

#[cfg_attr(not(feature = "test-vectors"), allow(dead_code))]
pub(crate) fn mldsa_error(error_value: palladin_mldsa::MlDsaError) -> PalladinCryptoException {
    PalladinCryptoException::new("Error", error_value)
}

/// `[publicKey || privateKey]` returned by key-pair generators.
pub struct KeyPairBytes {
    pub public_key: Vec<u8>,
    pub private_key: Vec<u8>,
}

/// `crypto_kem`-style encapsulation result.
pub struct EncapsulationBytes {
    pub ciphertext: Vec<u8>,
    pub shared_secret: Vec<u8>,
}

#[frb(sync)]
pub fn random_bytes(length: u32) -> CryptoResult<Vec<u8>> {
    let mut bytes = vec![0_u8; length as usize];
    rng::fill(&mut bytes).map_err(primitive_error)?;
    Ok(bytes)
}

/// Uniform integer in `0..bound` (rejection sampling).
#[frb(sync)]
pub fn random_below(bound: u32) -> CryptoResult<u32> {
    rng::uniform_below(bound).map_err(primitive_error)
}

#[frb(sync)]
pub fn sha256(input: Vec<u8>) -> Vec<u8> {
    let input = Zeroizing::new(input);
    hash::sha256(&input).to_vec()
}

#[frb(sync)]
pub fn ed25519_verify(public_key: Vec<u8>, message: Vec<u8>, signature: Vec<u8>) -> bool {
    ed25519::verify(&public_key, &message, &signature)
}

#[frb(sync)]
pub fn mldsa65_verify(
    public_key: Vec<u8>,
    message: Vec<u8>,
    context: Vec<u8>,
    signature: Vec<u8>,
) -> bool {
    palladin_mldsa::verify(&public_key, &message, &context, &signature)
}
