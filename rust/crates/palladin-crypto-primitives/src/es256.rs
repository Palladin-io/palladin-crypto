//! ES256 (ECDSA over P-256 with SHA-256). Private keys are the 32-byte big-endian scalar.

use alloc::vec::Vec;

use p256::ecdsa::{Signature, SigningKey, signature::Signer};
use zeroize::Zeroizing;

use crate::{PrimitiveError, constant_time_equal, rng};

pub const PRIVATE_KEY_BYTES: usize = 32;
/// The uncompressed SEC 1 point `04 || x || y`.
pub const PUBLIC_KEY_BYTES: usize = 65;

const EC_PRIVATE_KEY_PREFIX: [u8; 5] = [0x02, 0x01, 0x01, 0x04, 0x20];
const P256_PARAMETERS: [u8; 12] = [
    0xa0, 0x0a, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07,
];
const PUBLIC_KEY_PREFIX: [u8; 5] = [0xa1, 0x44, 0x03, 0x42, 0x00];

pub fn generate() -> Result<Zeroizing<[u8; PRIVATE_KEY_BYTES]>, PrimitiveError> {
    loop {
        // Rejection sampling: a draw outside 1..n (about 2^-32) is drawn again, never reduced.
        let scalar = rng::array::<PRIVATE_KEY_BYTES>()?;
        if signing_key(scalar.as_ref()).is_ok() {
            return Ok(scalar);
        }
    }
}

pub fn public_key(private_key: &[u8]) -> Result<[u8; PUBLIC_KEY_BYTES], PrimitiveError> {
    let key = signing_key(private_key)?;
    crate::array(key.verifying_key().to_sec1_point(false).as_bytes())
}

/// The DER `ECDSA-Sig-Value` with the deterministic nonce of RFC 6979.
pub fn sign(private_key: &[u8], message: &[u8]) -> Result<Vec<u8>, PrimitiveError> {
    let signature: Signature = signing_key(private_key)?
        .try_sign(message)
        .map_err(|_| PrimitiveError::InvalidKey)?;
    Ok(signature.to_der().as_bytes().to_vec())
}

/// The RFC 5915 `ECPrivateKey` with its public key and without the redundant curve parameters,
/// as WebCrypto and OpenSSL place it in PKCS#8.
pub fn to_ec_private_key(private_key: &[u8]) -> Result<Zeroizing<Vec<u8>>, PrimitiveError> {
    let public_key = public_key(private_key)?;
    Ok(encode_ec_private_key(private_key, false, Some(&public_key)))
}

/// Reads an RFC 5915 `ECPrivateKey` of P-256 in any of its four DER forms (optional parameters,
/// optional uncompressed public key). Comparing with the only valid encodings of the scalar
/// rejects another curve, a foreign public key, trailing data and every non-DER encoding.
pub fn from_ec_private_key(
    der: &[u8],
) -> Result<Zeroizing<[u8; PRIVATE_KEY_BYTES]>, PrimitiveError> {
    let offset = 2 + EC_PRIVATE_KEY_PREFIX.len();
    let scalar = Zeroizing::new(crate::array::<PRIVATE_KEY_BYTES>(
        der.get(offset..offset + PRIVATE_KEY_BYTES)
            .ok_or(PrimitiveError::InvalidKey)?,
    )?);
    let public_key = public_key(scalar.as_ref())?;
    let valid = [
        (false, Some(&public_key)),
        (true, Some(&public_key)),
        (false, None),
        (true, None),
    ]
    .into_iter()
    .any(|(parameters, public_key)| {
        constant_time_equal(
            &encode_ec_private_key(scalar.as_ref(), parameters, public_key),
            der,
        )
    });
    if valid {
        Ok(scalar)
    } else {
        Err(PrimitiveError::InvalidKey)
    }
}

fn encode_ec_private_key(
    private_key: &[u8],
    parameters: bool,
    public_key: Option<&[u8; PUBLIC_KEY_BYTES]>,
) -> Zeroizing<Vec<u8>> {
    // The longest form is 121 bytes: reserving it keeps the scalar out of reallocated buffers,
    // and every length fits one DER length byte.
    let mut der = Zeroizing::new(Vec::with_capacity(128));
    der.extend_from_slice(&[0x30, 0]);
    der.extend_from_slice(&EC_PRIVATE_KEY_PREFIX);
    der.extend_from_slice(private_key);
    if parameters {
        der.extend_from_slice(&P256_PARAMETERS);
    }
    if let Some(public_key) = public_key {
        der.extend_from_slice(&PUBLIC_KEY_PREFIX);
        der.extend_from_slice(public_key);
    }
    der[1] = (der.len() - 2) as u8;
    der
}

fn signing_key(private_key: &[u8]) -> Result<SigningKey, PrimitiveError> {
    let private_key = Zeroizing::new(crate::array::<PRIVATE_KEY_BYTES>(private_key)?);
    SigningKey::from_slice(private_key.as_ref()).map_err(|_| PrimitiveError::InvalidKey)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ec_private_key_reads_only_the_four_der_forms_of_its_scalar() {
        let scalar = generate().unwrap();
        let public = public_key(scalar.as_ref()).unwrap();
        for parameters in [false, true] {
            for public_key in [None, Some(&public)] {
                let der = encode_ec_private_key(scalar.as_ref(), parameters, public_key);
                assert_eq!(*from_ec_private_key(&der).unwrap(), *scalar);
                for index in (0..7).chain(39..der.len()) {
                    let mut changed = der.clone();
                    changed[index] ^= 1;
                    assert!(from_ec_private_key(&changed).is_err(), "{index}");
                }
                let mut trailing = der.clone();
                trailing.push(0);
                assert!(from_ec_private_key(&trailing).is_err());
                assert!(from_ec_private_key(&der[..der.len() - 1]).is_err());
            }
        }
    }

    #[test]
    fn a_scalar_outside_the_group_order_is_rejected() {
        for scalar in [[0_u8; 32], [0xff; 32]] {
            assert_eq!(public_key(&scalar), Err(PrimitiveError::InvalidKey));
            let der = encode_ec_private_key(&scalar, false, None);
            assert!(from_ec_private_key(&der).is_err());
        }
        assert_eq!(public_key(&[1; 31]), Err(PrimitiveError::InvalidLength));
    }
}
