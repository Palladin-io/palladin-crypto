//! The BIP-39 English word list (2048 words), used by the passphrase generator.

pub fn bip39_english() -> &'static [&'static str; 2048] {
    bip39::Language::English.word_list()
}
