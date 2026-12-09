//! The 24-word BIP-39 (English) recovery phrase: 256 bits of fresh entropy with its checksum.
//! The phrase is the Recovery Key's Argon2id input (`account_kdf::derive_recovery_key`).

use bip39::{Language, Mnemonic};
use palladin_crypto_primitives::rng;

use crate::CryptoError;

pub const WORD_COUNT: usize = 24;
const ENTROPY_BYTES: usize = 32;

/// A fresh 24-word phrase.
pub fn generate_recovery_phrase() -> Result<Vec<&'static str>, CryptoError> {
    let entropy = rng::array::<ENTROPY_BYTES>().map_err(|_| CryptoError::RandomGenerationFailed)?;
    let mnemonic = Mnemonic::from_entropy_in(Language::English, entropy.as_slice())
        .map_err(|_| CryptoError::RandomGenerationFailed)?;
    Ok(mnemonic.words().collect())
}

/// Whether `words` are 24 English BIP-39 words, exactly as listed, with a valid checksum.
#[must_use]
pub fn is_valid_recovery_phrase(words: &[String]) -> bool {
    words.len() == WORD_COUNT
        && words
            .iter()
            .all(|word| !word.is_empty() && !word.contains(' '))
        && Mnemonic::parse_in_normalized(Language::English, &words.join(" ")).is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generated_phrases_are_valid_and_distinct() {
        let first = generate_recovery_phrase().unwrap();
        let second = generate_recovery_phrase().unwrap();
        assert_eq!(first.len(), WORD_COUNT);
        assert_ne!(first, second);
        let owned = |words: &[&str]| {
            words
                .iter()
                .map(|word| (*word).to_owned())
                .collect::<Vec<_>>()
        };
        assert!(is_valid_recovery_phrase(&owned(&first)));
        assert!(!is_valid_recovery_phrase(&owned(&first[..12])));
    }

    #[test]
    fn checks_the_bip39_checksum() {
        // BIP-39 English test vector: 32 zero bytes of entropy.
        let mut words = vec!["abandon".to_owned(); 23];
        words.push("art".to_owned());
        assert!(is_valid_recovery_phrase(&words));
        words[23] = "abandon".to_owned();
        assert!(!is_valid_recovery_phrase(&words));
        words[23] = "Art".to_owned();
        assert!(!is_valid_recovery_phrase(&words));
    }
}
