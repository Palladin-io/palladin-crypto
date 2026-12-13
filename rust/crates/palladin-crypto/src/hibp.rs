//! Have I Been Pwned range lookups require SHA-1. This digest is a breach-corpus lookup key
//! only, never key derivation or integrity.

/// Upper-case hex SHA-1 of the UTF-8 password, as the Pwned Passwords range API expects.
#[must_use]
pub fn hibp_sha1_hex(password: &str) -> String {
    use sha1::{Digest, Sha1};
    hex::encode_upper(Sha1::digest(password.as_bytes()))
}

#[cfg(test)]
mod tests {
    #[test]
    fn matches_the_known_digest() {
        assert_eq!(
            super::hibp_sha1_hex("password"),
            "5BAA61E4C9B93F3F0682250B6CF8331B7EE68FD8"
        );
    }
}
