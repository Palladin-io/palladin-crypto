//! CSPRNG password and Diceware-style passphrase generators (uniform by rejection sampling).

use palladin_crypto_primitives::{rng, wordlist};
use zeroize::Zeroizing;

use crate::CryptoError;

pub const PASSWORD_MIN_LENGTH: f64 = 8.0;
pub const PASSWORD_MAX_LENGTH: f64 = 64.0;
pub const PASSPHRASE_MIN_WORDS: f64 = 4.0;
pub const PASSPHRASE_MAX_WORDS: f64 = 10.0;
pub const PASSPHRASE_SEPARATORS: [&str; 4] = ["-", ".", "_", " "];

const LOWER: &str = "abcdefghijklmnopqrstuvwxyz";
const UPPER: &str = "ABCDEFGHIJKLMNOPQRSTUVWXYZ";
const DIGITS: &str = "0123456789";
// Avoids ambiguous, space-like and quote characters that break shell/CSV round trips.
const SYMBOLS: &str = "!@#$%^&*()-_=+[]{};:,.?/";

/// `Math.min(max, Math.max(min, Math.floor(value)))`, which keeps NaN as NaN.
fn js_clamp(value: f64, min: f64, max: f64) -> f64 {
    let floored = value.floor();
    if floored.is_nan() {
        f64::NAN
    } else {
        floored.max(min).min(max)
    }
}

fn index(bound: usize) -> Result<usize, CryptoError> {
    let bound = u32::try_from(bound).map_err(|_| CryptoError::InvalidLength)?;
    let value = rng::uniform_below(bound).map_err(|_| CryptoError::RandomGenerationFailed)?;
    usize::try_from(value).map_err(|_| CryptoError::InvalidLength)
}

fn pick(alphabet: &str) -> Result<char, CryptoError> {
    let bytes = alphabet.as_bytes();
    Ok(char::from(bytes[index(bytes.len())?]))
}

/// `length` is clamped to 8..=64 after `Math.floor`; one character of every enabled class is
/// guaranteed, the rest is uniform over the union, and the result is shuffled.
pub fn generate_password(
    length: f64,
    digits: bool,
    symbols: bool,
) -> Result<Zeroizing<String>, CryptoError> {
    let length = js_clamp(length, PASSWORD_MIN_LENGTH, PASSWORD_MAX_LENGTH);
    let mut classes = vec![LOWER, UPPER];
    if digits {
        classes.push(DIGITS);
    }
    if symbols {
        classes.push(SYMBOLS);
    }
    let all: String = classes.concat();
    let mut chars = Zeroizing::new(Vec::with_capacity(64));
    for class in &classes {
        chars.push(pick(class)?);
    }
    #[allow(clippy::cast_precision_loss)]
    while (chars.len() as f64) < length {
        chars.push(pick(&all)?);
    }
    for position in (1..chars.len()).rev() {
        let other = index(position + 1)?;
        chars.swap(position, other);
    }
    Ok(Zeroizing::new(chars.iter().collect()))
}

/// `words` is clamped to 4..=10 after `Math.floor`; words come from the BIP-39 English list.
pub fn generate_passphrase(
    words: f64,
    separator: &str,
    capitalize: bool,
    include_number: bool,
) -> Result<Zeroizing<String>, PassphraseError> {
    let count = js_clamp(words, PASSPHRASE_MIN_WORDS, PASSPHRASE_MAX_WORDS);
    if !PASSPHRASE_SEPARATORS.contains(&separator) {
        return Err(PassphraseError::UnsupportedSeparator);
    }
    let list = wordlist::bip39_english();
    #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
    let count = if count.is_nan() { 0 } else { count as usize };
    let mut chosen: Vec<Zeroizing<String>> = Vec::with_capacity(count);
    for _ in 0..count {
        let word = list[index(list.len()).map_err(PassphraseError::Crypto)?];
        chosen.push(Zeroizing::new(if capitalize {
            let mut characters = word.chars();
            characters
                .next()
                .map(|first| first.to_uppercase().chain(characters).collect())
                .unwrap_or_default()
        } else {
            word.to_owned()
        }));
    }
    if include_number {
        let position = index(chosen.len()).map_err(|_| PassphraseError::RandomRange)?;
        let digit = index(10).map_err(PassphraseError::Crypto)?;
        chosen[position].push(char::from(b'0' + u8::try_from(digit).unwrap_or(0)));
    }
    let parts: Vec<&str> = chosen.iter().map(|word| word.as_str()).collect();
    Ok(Zeroizing::new(parts.join(separator)))
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
pub enum PassphraseError {
    #[error("Unsupported passphrase separator")]
    UnsupportedSeparator,
    #[error("Random range must be an integer between 1 and 65536")]
    RandomRange,
    #[error("passphrase randomness unavailable")]
    Crypto(CryptoError),
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn passwords_contain_every_enabled_class() {
        for _ in 0..200 {
            let password = generate_password(12.7, true, true).unwrap();
            assert_eq!(password.len(), 12);
            assert!(password.chars().any(|c| c.is_ascii_lowercase()));
            assert!(password.chars().any(|c| c.is_ascii_uppercase()));
            assert!(password.chars().any(|c| c.is_ascii_digit()));
            assert!(password.chars().any(|c| SYMBOLS.contains(c)));
        }
        assert_eq!(generate_password(1000.0, false, false).unwrap().len(), 64);
        assert_eq!(generate_password(f64::NAN, false, false).unwrap().len(), 2);
    }

    #[test]
    fn passphrases_use_the_word_list_and_separator() {
        let phrase = generate_passphrase(6.0, "-", true, true).unwrap();
        let words: Vec<&str> = phrase.split('-').collect();
        assert_eq!(words.len(), 6);
        assert!(
            words
                .iter()
                .all(|word| word.chars().next().is_some_and(char::is_uppercase))
        );
        assert_eq!(phrase.chars().filter(char::is_ascii_digit).count(), 1);
        assert_eq!(
            generate_passphrase(6.0, "+", false, false).unwrap_err(),
            PassphraseError::UnsupportedSeparator
        );
    }
}
