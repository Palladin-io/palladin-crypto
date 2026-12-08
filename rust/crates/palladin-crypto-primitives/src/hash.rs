//! SHA-2, SHA-3 and SHAKE256.

use alloc::vec::Vec;

use sha2::Digest as _;

pub fn sha256(input: &[u8]) -> [u8; 32] {
    sha2::Sha256::digest(input).into()
}

pub fn sha512(input: &[u8]) -> [u8; 64] {
    sha2::Sha512::digest(input).into()
}

pub fn sha3_256(input: &[u8]) -> [u8; 32] {
    use sha3::Digest as _;
    sha3::Sha3_256::digest(input).into()
}

pub fn shake256(input: &[u8], output_length: usize) -> Vec<u8> {
    use shake::{ExtendableOutput, Update, XofReader};
    let mut hasher = shake::Shake256::default();
    hasher.update(input);
    let mut output = alloc::vec![0_u8; output_length];
    hasher.finalize_xof().read(&mut output);
    output
}
