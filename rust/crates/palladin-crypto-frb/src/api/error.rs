use std::fmt;

/// Failure of a core operation. `kind` names the contract class (`Error`, `RangeError`,
/// `TypeError`, `SecretKeyError`); `message` never contains key material or plaintext.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PalladinCryptoException {
    pub kind: String,
    pub message: String,
}

impl PalladinCryptoException {
    pub(crate) fn new(kind: &str, message: impl fmt::Display) -> Self {
        Self {
            kind: kind.to_owned(),
            message: message.to_string(),
        }
    }
}

impl fmt::Display for PalladinCryptoException {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{}: {}", self.kind, self.message)
    }
}

impl std::error::Error for PalladinCryptoException {}

pub(crate) type CryptoResult<T> = Result<T, PalladinCryptoException>;
