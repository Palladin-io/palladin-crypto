use flutter_rust_bridge::frb;
use palladin_crypto_primitives::argon2id::{self, Argon2idParams};
use palladin_crypto_primitives::{
    aead, ed25519, hash, kdf, rng, sealed_box, secretbox, x25519, xwing, PrimitiveError,
};
use zeroize::Zeroizing;

use super::error::{CryptoResult, PalladinCryptoException};

fn primitive_error(error_value: PrimitiveError) -> PalladinCryptoException {
    PalladinCryptoException::new("Error", error_value)
}

fn mldsa_error(error_value: palladin_mldsa::MlDsaError) -> PalladinCryptoException {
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
pub fn hkdf_sha256(
    ikm: Vec<u8>,
    salt: Vec<u8>,
    info: Vec<u8>,
    length: u32,
) -> CryptoResult<Vec<u8>> {
    let ikm = Zeroizing::new(ikm);
    kdf::hkdf_sha256(&ikm, &salt, &info, length as usize)
        .map(|output| output.to_vec())
        .map_err(primitive_error)
}

#[frb(sync)]
pub fn hmac_sha256(key: Vec<u8>, message: Vec<u8>) -> Vec<u8> {
    let key = Zeroizing::new(key);
    let message = Zeroizing::new(message);
    kdf::hmac_sha256(&key, &message).to_vec()
}

/// libsodium `crypto_secretbox_easy` (XSalsa20-Poly1305).
#[frb(sync)]
pub fn secretbox_seal(plaintext: Vec<u8>, nonce: Vec<u8>, key: Vec<u8>) -> CryptoResult<Vec<u8>> {
    let plaintext = Zeroizing::new(plaintext);
    let key = Zeroizing::new(key);
    secretbox::seal(&key, &nonce, &plaintext).map_err(primitive_error)
}

/// libsodium `crypto_secretbox_open_easy`; every failure has libsodium's message.
#[frb(sync)]
pub fn secretbox_open(ciphertext: Vec<u8>, nonce: Vec<u8>, key: Vec<u8>) -> CryptoResult<Vec<u8>> {
    let key = Zeroizing::new(key);
    secretbox::open(&key, &nonce, &ciphertext).map_err(|_| {
        PalladinCryptoException::new("Error", "wrong secret key for the given ciphertext")
    })
}

/// libsodium `crypto_aead_xchacha20poly1305_ietf_encrypt`: `ciphertext || tag(16)`.
#[frb(sync)]
pub fn xchacha_seal(
    plaintext: Vec<u8>,
    aad: Vec<u8>,
    nonce: Vec<u8>,
    key: Vec<u8>,
) -> CryptoResult<Vec<u8>> {
    let plaintext = Zeroizing::new(plaintext);
    let key = Zeroizing::new(key);
    aead::xchacha20poly1305_seal(&key, &nonce, &plaintext, &aad).map_err(primitive_error)
}

#[frb(sync)]
pub fn xchacha_open(
    ciphertext: Vec<u8>,
    aad: Vec<u8>,
    nonce: Vec<u8>,
    key: Vec<u8>,
) -> CryptoResult<Vec<u8>> {
    let key = Zeroizing::new(key);
    aead::xchacha20poly1305_open(&key, &nonce, &ciphertext, &aad).map_err(|_| {
        PalladinCryptoException::new("Error", "ciphertext cannot be decrypted using that key")
    })
}

/// libsodium `crypto_box_seal`.
#[frb(sync)]
pub fn box_seal(plaintext: Vec<u8>, recipient_public_key: Vec<u8>) -> CryptoResult<Vec<u8>> {
    let plaintext = Zeroizing::new(plaintext);
    sealed_box::seal(&plaintext, &recipient_public_key).map_err(primitive_error)
}

/// libsodium `crypto_box_seal_open`.
#[frb(sync)]
pub fn box_seal_open(
    sealed: Vec<u8>,
    public_key: Vec<u8>,
    private_key: Vec<u8>,
) -> CryptoResult<Vec<u8>> {
    let private_key = Zeroizing::new(private_key);
    sealed_box::open(&sealed, &public_key, &private_key)
        .map(|plaintext| plaintext.to_vec())
        .map_err(|_| {
            PalladinCryptoException::new("Error", "incorrect key pair for the given ciphertext")
        })
}

#[frb(sync)]
pub fn box_keypair() -> CryptoResult<KeyPairBytes> {
    let (private_key, public_key) = x25519::generate().map_err(primitive_error)?;
    Ok(KeyPairBytes {
        public_key: public_key.to_vec(),
        private_key: private_key.to_vec(),
    })
}

/// libsodium `crypto_scalarmult_base`.
#[frb(sync)]
pub fn scalar_mult_base(private_key: Vec<u8>) -> CryptoResult<Vec<u8>> {
    let private_key = Zeroizing::new(private_key);
    x25519::public_key(&private_key)
        .map(|key| key.to_vec())
        .map_err(primitive_error)
}

/// Argon2id raw hash, byte-identical to libsodium `crypto_pwhash` (ALG_ARGON2ID13).
/// Runs on a worker thread, never on the Dart UI isolate.
pub fn argon2id(
    password: Vec<u8>,
    salt: Vec<u8>,
    memory_kib: u32,
    iterations: u32,
    parallelism: u32,
    output_bytes: u32,
) -> CryptoResult<Vec<u8>> {
    let password = Zeroizing::new(password);
    let params = Argon2idParams {
        memory_kib,
        iterations,
        parallelism,
        output_bytes: output_bytes as usize,
    };
    argon2id::derive(&password, &salt, params)
        .map(|output| output.to_vec())
        .map_err(primitive_error)
}

/// Ed25519 key pair from a 32-byte seed. `private_key` is the seed.
#[frb(sync)]
pub fn ed25519_seed_keypair(seed: Vec<u8>) -> CryptoResult<KeyPairBytes> {
    let seed = Zeroizing::new(seed);
    let public_key = ed25519::public_key(&seed).map_err(primitive_error)?;
    Ok(KeyPairBytes {
        public_key: public_key.to_vec(),
        private_key: seed.to_vec(),
    })
}

#[frb(sync)]
pub fn ed25519_sign(seed: Vec<u8>, message: Vec<u8>) -> CryptoResult<Vec<u8>> {
    let seed = Zeroizing::new(seed);
    ed25519::sign(&seed, &message)
        .map(|signature| signature.to_vec())
        .map_err(primitive_error)
}

#[frb(sync)]
pub fn ed25519_verify(public_key: Vec<u8>, message: Vec<u8>, signature: Vec<u8>) -> bool {
    ed25519::verify(&public_key, &message, &signature)
}

/// X-Wing (draft-10) key pair from a 32-byte seed. `private_key` is the seed.
#[frb(sync)]
pub fn xwing_seed_keypair(seed: Vec<u8>) -> CryptoResult<KeyPairBytes> {
    let seed = Zeroizing::new(seed);
    let pair = xwing::XWingKeyPair::from_seed(&seed).map_err(primitive_error)?;
    Ok(KeyPairBytes {
        public_key: pair.public_key().to_vec(),
        private_key: seed.to_vec(),
    })
}

/// X-Wing encapsulation; `randomness` (64 bytes) only reproduces vectors.
#[frb(sync)]
pub fn xwing_encapsulate(
    public_key: Vec<u8>,
    randomness: Option<Vec<u8>>,
) -> CryptoResult<EncapsulationBytes> {
    let (ciphertext, shared) = match randomness {
        None => xwing::encapsulate(&public_key),
        Some(randomness) => {
            let randomness = Zeroizing::new(randomness);
            let fixed: &[u8; xwing::ENCAPSULATION_RANDOMNESS_BYTES] =
                randomness.as_slice().try_into().map_err(|_| {
                    PalladinCryptoException::new(
                        "RangeError",
                        "Invalid X-Wing encapsulation randomness length",
                    )
                })?;
            xwing::encapsulate_deterministic(&public_key, fixed)
        }
    }
    .map_err(primitive_error)?;
    Ok(EncapsulationBytes {
        ciphertext: ciphertext.to_vec(),
        shared_secret: shared.to_vec(),
    })
}

#[frb(sync)]
pub fn xwing_decapsulate(ciphertext: Vec<u8>, seed: Vec<u8>) -> CryptoResult<Vec<u8>> {
    let seed = Zeroizing::new(seed);
    xwing::XWingKeyPair::from_seed(&seed)
        .and_then(|pair| pair.decapsulate(&ciphertext))
        .map(|shared| shared.to_vec())
        .map_err(primitive_error)
}

/// ML-DSA-65 public key from a 32-byte seed (mldsa-native).
#[frb(sync)]
pub fn mldsa65_public_key(seed: Vec<u8>) -> CryptoResult<Vec<u8>> {
    let seed = Zeroizing::new(seed);
    palladin_mldsa::SigningKey::from_seed(&seed)
        .and_then(|key| key.public_key())
        .map(|key| key.to_vec())
        .map_err(mldsa_error)
}

/// Hedged ML-DSA-65 signing unless `randomness` (32 bytes, vectors only) is given.
#[frb(sync)]
pub fn mldsa65_sign(
    seed: Vec<u8>,
    message: Vec<u8>,
    context: Vec<u8>,
    randomness: Option<Vec<u8>>,
) -> CryptoResult<Vec<u8>> {
    let seed = Zeroizing::new(seed);
    let key = palladin_mldsa::SigningKey::from_seed(&seed).map_err(mldsa_error)?;
    match randomness {
        None => key.sign(&message, &context),
        Some(randomness) => {
            let randomness = Zeroizing::new(randomness);
            let fixed: [u8; 32] = randomness.as_slice().try_into().map_err(|_| {
                PalladinCryptoException::new("RangeError", "Invalid ML-DSA randomness length")
            })?;
            key.sign_with_randomness(&message, &context, &fixed)
        }
    }
    .map_err(mldsa_error)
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
