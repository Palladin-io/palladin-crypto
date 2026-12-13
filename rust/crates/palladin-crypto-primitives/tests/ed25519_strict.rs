//! Strict Ed25519: non-canonical `A`, `R` or `S` and small-order `A` or `R` are rejected even
//! when a permissive RFC 8032 verifier would accept the signature.

use palladin_crypto_primitives::{PrimitiveError, ed25519};

const SEED: [u8; 32] = [0x42; 32];
const MESSAGE: &[u8] = b"palladin strict ed25519";
/// The group order l, little-endian.
const ORDER: [u8; 32] = [
    0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde, 0x14,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x10,
];
/// Small-order points: the identity (y = 1), y = -1 (order 2) and an order-8 point.
const SMALL_ORDER: [&str; 3] = [
    "0100000000000000000000000000000000000000000000000000000000000000",
    "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
    "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a",
];

fn signed() -> ([u8; 32], [u8; 64]) {
    let public_key = ed25519::public_key(&SEED).unwrap();
    let signature = ed25519::sign(&SEED, MESSAGE).unwrap();
    assert!(ed25519::verify(&public_key, MESSAGE, &signature));
    (public_key, signature)
}

fn point(encoded: &str) -> [u8; 32] {
    hex::decode(encoded).unwrap().try_into().unwrap()
}

#[test]
fn non_canonical_s_is_rejected() {
    let (public_key, mut signature) = signed();
    // S + l encodes the same scalar mod l but is not the canonical encoding.
    let mut carry = 0_u16;
    for (byte, order) in signature[32..].iter_mut().zip(ORDER) {
        let sum = u16::from(*byte) + u16::from(order) + carry;
        *byte = sum as u8;
        carry = sum >> 8;
    }
    assert_eq!(carry, 0);
    assert_eq!(
        ed25519::verify_strict(&public_key, MESSAGE, &signature),
        Err(PrimitiveError::AuthenticationFailed)
    );
}

#[test]
fn small_order_public_keys_are_rejected() {
    let (_, signature) = signed();
    for encoded in SMALL_ORDER {
        assert!(
            !ed25519::verify(&point(encoded), MESSAGE, &signature),
            "{encoded}"
        );
    }
}

#[test]
fn small_order_r_is_rejected() {
    let (public_key, signature) = signed();
    for encoded in SMALL_ORDER {
        let mut forged = signature;
        forged[..32].copy_from_slice(&point(encoded));
        assert!(!ed25519::verify(&public_key, MESSAGE, &forged), "{encoded}");
    }
}

#[test]
fn non_canonical_r_is_rejected() {
    let (public_key, mut signature) = signed();
    // Setting the sign bit of an x = 0 point is a non-canonical encoding of the same point.
    signature[..32].copy_from_slice(&point(SMALL_ORDER[0]));
    signature[31] |= 0x80;
    assert!(!ed25519::verify(&public_key, MESSAGE, &signature));
}

#[test]
fn non_canonical_public_key_encodings_are_rejected() {
    let (_, signature) = signed();
    // y + p for small y: the same point as y, but y + p >= p is not a canonical field element.
    let mut decodable = 0;
    for y in 2_u8..19 {
        let mut encoded = point(SMALL_ORDER[1]);
        encoded[0] = encoded[0].wrapping_add(1 + y);
        assert_eq!(encoded[0], 0xed + y);
        // ed25519-dalek alone decodes some of these; only the canonical check rejects them.
        decodable += usize::from(ed25519_dalek::VerifyingKey::from_bytes(&encoded).is_ok());
        assert_eq!(
            ed25519::verify_strict(&encoded, MESSAGE, &signature),
            Err(PrimitiveError::InvalidKey),
            "y = {y}"
        );
    }
    assert!(decodable > 0);
}
