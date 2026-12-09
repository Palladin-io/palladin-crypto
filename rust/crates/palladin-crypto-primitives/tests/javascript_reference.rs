//! Byte-for-byte agreement with libsodium, @noble and hash-wasm, the libraries the TypeScript
//! package used before the Rust core (vectors/primitives/javascript-reference.json).

mod common;

use common::{hex, load};
use palladin_crypto_primitives::argon2id::{self, Argon2idParams};
use palladin_crypto_primitives::{aead, ed25519, hash, kdf, sealed_box, secretbox, x25519};
use serde_json::Value;

fn cases<'a>(document: &'a Value, name: &str) -> &'a Vec<Value> {
    let cases = document[name].as_array().unwrap();
    assert!(!cases.is_empty(), "{name}");
    cases
}

#[test]
fn secretbox_matches_libsodium() {
    let document = load("primitives/javascript-reference.json");
    for case in cases(&document, "secretbox") {
        let (key, nonce, message) = (hex(case, "key"), hex(case, "nonce"), hex(case, "message"));
        let ciphertext = secretbox::seal(&key, &nonce, &message).unwrap();
        assert_eq!(ciphertext, hex(case, "ciphertext"));
        assert_eq!(secretbox::open(&key, &nonce, &ciphertext).unwrap(), message);
    }
}

#[test]
fn xchacha20poly1305_matches_libsodium() {
    let document = load("primitives/javascript-reference.json");
    for case in cases(&document, "xchacha20poly1305") {
        let (key, nonce, aad, message) = (
            hex(case, "key"),
            hex(case, "nonce"),
            hex(case, "aad"),
            hex(case, "message"),
        );
        let ciphertext = aead::xchacha20poly1305_seal(&key, &nonce, &message, &aad).unwrap();
        assert_eq!(ciphertext, hex(case, "ciphertext"));
        assert_eq!(
            aead::xchacha20poly1305_open(&key, &nonce, &ciphertext, &aad).unwrap(),
            message
        );
    }
}

#[test]
fn sealed_boxes_from_libsodium_open() {
    let document = load("primitives/javascript-reference.json");
    for case in cases(&document, "sealedBox") {
        let (private, public) = (hex(case, "privateKey"), hex(case, "publicKey"));
        assert_eq!(x25519::public_key(&private).unwrap().to_vec(), public);
        let opened = sealed_box::open(&hex(case, "sealed"), &public, &private).unwrap();
        assert_eq!(*opened, hex(case, "message"));
        let resealed = sealed_box::seal(&opened, &public).unwrap();
        assert_eq!(
            *sealed_box::open(&resealed, &public, &private).unwrap(),
            *opened
        );
    }
}

#[test]
fn x25519_matches_libsodium() {
    let document = load("primitives/javascript-reference.json");
    for case in cases(&document, "x25519") {
        let private = hex(case, "privateKey");
        assert_eq!(
            x25519::public_key(&private).unwrap().to_vec(),
            hex(case, "publicKey")
        );
        let shared = x25519::diffie_hellman(&private, &hex(case, "peerPublicKey")).unwrap();
        assert_eq!(shared.to_vec(), hex(case, "shared"));
    }
}

#[test]
fn ed25519_matches_libsodium() {
    let document = load("primitives/javascript-reference.json");
    for case in cases(&document, "ed25519") {
        let (seed, public, message) = (
            hex(case, "seed"),
            hex(case, "publicKey"),
            hex(case, "message"),
        );
        assert_eq!(ed25519::public_key(&seed).unwrap().to_vec(), public);
        let signature = ed25519::sign(&seed, &message).unwrap();
        assert_eq!(signature.to_vec(), hex(case, "signature"));
        assert!(ed25519::verify(&public, &message, &signature));
    }
}

#[test]
fn hkdf_hashes_and_hmac_match_noble() {
    let document = load("primitives/javascript-reference.json");
    for case in cases(&document, "hkdfSha256") {
        let length = usize::try_from(case["length"].as_u64().unwrap()).unwrap();
        let okm = kdf::hkdf_sha256(
            &hex(case, "ikm"),
            &hex(case, "salt"),
            &hex(case, "info"),
            length,
        )
        .unwrap();
        assert_eq!(*okm, hex(case, "okm"));
    }
    for case in cases(&document, "hash") {
        let input = hex(case, "input");
        assert_eq!(hash::sha256(&input).to_vec(), hex(case, "sha256"));
        assert_eq!(hash::sha512(&input).to_vec(), hex(case, "sha512"));
        assert_eq!(hash::sha3_256(&input).to_vec(), hex(case, "sha3_256"));
        let length = usize::try_from(case["shakeLength"].as_u64().unwrap()).unwrap();
        assert_eq!(hash::shake256(&input, length), hex(case, "shake256"));
    }
    for case in cases(&document, "hmac") {
        let (key, message) = (hex(case, "key"), hex(case, "message"));
        assert_eq!(
            kdf::hmac_sha256(&key, &message).to_vec(),
            hex(case, "sha256")
        );
        assert_eq!(
            kdf::hmac_sha512(&key, &message).to_vec(),
            hex(case, "sha512")
        );
    }
}

#[cfg(feature = "test-vectors")]
#[test]
fn xwing_matches_noble() {
    use palladin_crypto_primitives::xwing;
    let document = load("primitives/javascript-reference.json");
    for case in cases(&document, "xwing") {
        let pair = xwing::XWingKeyPair::from_seed(&hex(case, "seed")).unwrap();
        assert_eq!(pair.public_key().to_vec(), hex(case, "publicKey"));
        let randomness: [u8; 64] = hex(case, "randomness").try_into().unwrap();
        let (ciphertext, shared) =
            xwing::encapsulate_deterministic(pair.public_key(), &randomness).unwrap();
        assert_eq!(ciphertext.to_vec(), hex(case, "ciphertext"));
        assert_eq!(shared.to_vec(), hex(case, "sharedSecret"));
        assert_eq!(*pair.decapsulate(&ciphertext).unwrap(), *shared);
    }
}

#[test]
fn argon2id_matches_hash_wasm() {
    let document = load("primitives/javascript-reference.json");
    for case in cases(&document, "argon2id") {
        let number = |field: &str| u32::try_from(case[field].as_u64().unwrap()).unwrap();
        let params = Argon2idParams {
            memory_kib: number("memoryKib"),
            iterations: number("iterations"),
            parallelism: number("parallelism"),
            output_bytes: 32,
        };
        let output = argon2id::derive(&hex(case, "password"), &hex(case, "salt"), params).unwrap();
        assert_eq!(*output, hex(case, "output"));
    }
}
