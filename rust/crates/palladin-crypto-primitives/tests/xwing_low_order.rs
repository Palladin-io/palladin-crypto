//! X-Wing fails closed on a low-order X25519 component in both directions, as libsodium does
//! for X25519, while a valid ML-KEM component alone does not rescue the key or ciphertext.

use palladin_crypto_primitives::{PrimitiveError, xwing};

const ML_KEM_PUBLIC_KEY_BYTES: usize = 1184;
const ML_KEM_CIPHERTEXT_BYTES: usize = 1088;

/// Curve25519 u-coordinates of small order, including the non-canonical encodings p-1, p, p+1.
const LOW_ORDER_POINTS: [&str; 7] = [
    "0000000000000000000000000000000000000000000000000000000000000000",
    "0100000000000000000000000000000000000000000000000000000000000000",
    "e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800",
    "5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f1157",
    "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
    "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
    "eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
];

fn point(hex_point: &str) -> [u8; 32] {
    hex::decode(hex_point).unwrap().try_into().unwrap()
}

#[test]
fn encapsulation_to_an_all_zero_public_key_is_rejected() {
    let public_key = [0_u8; xwing::PUBLIC_KEY_BYTES];
    assert_eq!(
        xwing::encapsulate(&public_key).unwrap_err(),
        PrimitiveError::InvalidKey
    );
}

#[test]
fn encapsulation_rejects_a_valid_ml_kem_key_with_a_low_order_x25519_component() {
    let pair = xwing::XWingKeyPair::from_seed(&[7; 32]).unwrap();
    for low_order in LOW_ORDER_POINTS {
        let mut public_key = *pair.public_key();
        public_key[ML_KEM_PUBLIC_KEY_BYTES..].copy_from_slice(&point(low_order));
        assert_eq!(
            xwing::encapsulate_deterministic(&public_key, &[9; 64]).unwrap_err(),
            PrimitiveError::InvalidKey,
            "{low_order}"
        );
    }
}

#[test]
fn decapsulation_rejects_a_low_order_x25519_ciphertext_component() {
    let pair = xwing::XWingKeyPair::from_seed(&[7; 32]).unwrap();
    let (ciphertext, _) = xwing::encapsulate_deterministic(pair.public_key(), &[9; 64]).unwrap();
    assert!(pair.decapsulate(&ciphertext).is_ok());
    for low_order in LOW_ORDER_POINTS {
        let mut forged = ciphertext;
        forged[ML_KEM_CIPHERTEXT_BYTES..].copy_from_slice(&point(low_order));
        assert_eq!(
            pair.decapsulate(&forged).unwrap_err(),
            PrimitiveError::InvalidKey,
            "{low_order}"
        );
    }
}
