//! Account recovery challenges: v1 (X25519 sealed box, `PLDNRCV1`) and v2 (X-Wing, HKDF and
//! XChaCha20-Poly1305 under a single-use key, `PLDNRCV2`). Both return the 32-byte proof only
//! when the challenge names the expected user.

use palladin_crypto_primitives::{aead, hash, kdf, sealed_box, x25519, xwing};
use zeroize::Zeroizing;

use crate::encoding::from_base64_url;

pub const PROOF_BYTES: usize = 32;
pub const V1_PLAINTEXT_BYTES: usize = 8 + 16 + PROOF_BYTES;
pub const V1_SEALED_BYTES: usize = V1_PLAINTEXT_BYTES + 48;
pub const V2_BYTES: usize = xwing::CIPHERTEXT_BYTES + PROOF_BYTES + 16;
const V1_MAGIC: &[u8] = b"PLDNRCV1";
const V2_MAGIC: &[u8] = b"PLDNRCV2";

/// `AccountRecoveryChallengeErrorCode`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    MalformedEnvelope,
    AeadFailure,
}

impl Error {
    #[must_use]
    pub const fn code(self) -> &'static str {
        match self {
            Self::MalformedEnvelope => "malformed-envelope",
            Self::AeadFailure => "aead-failure",
        }
    }
}

fn package(value: &str, length: usize) -> Result<Vec<u8>, Error> {
    from_base64_url(value, Some(length))
        .ok()
        .filter(|bytes| bytes.len() == length)
        .ok_or(Error::MalformedEnvelope)
}

/// `decodeUuid`: canonical lowercase RFC 4122 text.
fn user_bytes(user_id: &str) -> Result<[u8; 16], Error> {
    let canonical = user_id.len() == 36
        && user_id
            .bytes()
            .enumerate()
            .all(|(index, byte)| match index {
                8 | 13 | 18 | 23 => byte == b'-',
                14 => (b'1'..=b'8').contains(&byte),
                19 => matches!(byte, b'8' | b'9' | b'a' | b'b'),
                _ => byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte),
            });
    let mut output = [0_u8; 16];
    if !canonical || hex::decode_to_slice(user_id.replace('-', ""), &mut output).is_err() {
        return Err(Error::AeadFailure);
    }
    Ok(output)
}

pub fn open_v1(
    sealed_challenge: &str,
    user_id: &str,
    recipient_private_key: &[u8],
) -> Result<Zeroizing<[u8; PROOF_BYTES]>, Error> {
    let sealed = package(sealed_challenge, V1_SEALED_BYTES)?;
    let user = user_bytes(user_id)?;
    let public_key = x25519::public_key(recipient_private_key).map_err(|_| Error::AeadFailure)?;
    let opened = sealed_box::open(&sealed, &public_key, recipient_private_key)
        .map_err(|_| Error::AeadFailure)?;
    if opened.len() != V1_PLAINTEXT_BYTES || &opened[..8] != V1_MAGIC || opened[8..24] != user {
        return Err(Error::AeadFailure);
    }
    let mut proof = Zeroizing::new([0_u8; PROOF_BYTES]);
    proof.copy_from_slice(&opened[24..]);
    Ok(proof)
}

pub fn open_v2(
    challenge: &str,
    user_id: &str,
    member_private_key: &[u8],
) -> Result<Zeroizing<[u8; PROOF_BYTES]>, Error> {
    let sealed = package(challenge, V2_BYTES)?;
    let user = user_bytes(user_id)?;
    let pair =
        xwing::XWingKeyPair::from_seed(member_private_key).map_err(|_| Error::AeadFailure)?;
    let (kem_ciphertext, ciphertext) = sealed.split_at(xwing::CIPHERTEXT_BYTES);
    let shared = pair
        .decapsulate(kem_ciphertext)
        .map_err(|_| Error::AeadFailure)?;
    let info = [
        V2_MAGIC,
        &user,
        &hash::sha256(pair.public_key()),
        &hash::sha256(kem_ciphertext),
    ]
    .concat();
    let key =
        kdf::hkdf_sha256(shared.as_slice(), &[], &info, 32).map_err(|_| Error::AeadFailure)?;
    let aad = [V2_MAGIC, &user].concat();
    let opened = Zeroizing::new(
        aead::xchacha20poly1305_open(&key, &[0; 24], ciphertext, &aad)
            .map_err(|_| Error::AeadFailure)?,
    );
    let mut proof = Zeroizing::new([0_u8; PROOF_BYTES]);
    if opened.len() != PROOF_BYTES {
        return Err(Error::AeadFailure);
    }
    proof.copy_from_slice(&opened);
    Ok(proof)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::encoding::to_base64_url;

    const USER: &str = "11111111-1111-4111-8111-111111111111";

    #[test]
    fn v1_requires_the_expected_user() {
        let (private_key, public_key) = x25519::generate().unwrap();
        let plaintext = [V1_MAGIC, &user_bytes(USER).unwrap(), &[7; 32]].concat();
        let sealed = to_base64_url(&sealed_box::seal(&plaintext, &public_key).unwrap());
        assert_eq!(
            *open_v1(&sealed, USER, private_key.as_slice()).unwrap(),
            [7; 32]
        );
        assert_eq!(
            open_v1(
                &sealed,
                "22222222-2222-4222-8222-222222222222",
                private_key.as_slice()
            )
            .err(),
            Some(Error::AeadFailure)
        );
        assert_eq!(
            open_v1("AA", USER, private_key.as_slice()).err(),
            Some(Error::MalformedEnvelope)
        );
    }
}
