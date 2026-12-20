//! Host rules and the host commitment of the blind tunnel (contract §14.1, §14.4).
//!
//! The tunnel service applies the same rules and also checks every resolved address; these are
//! the client's own checks, made before a ticket is requested.

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use sha2::{Digest, Sha256};

pub const COMMITMENT_DOMAIN: &[u8] = b"palladin-mcp-tunnel-host-v1";
pub const NONCE_BYTES: usize = 32;

const MAX_HOST_LENGTH: usize = 253;
const MAX_LABEL_LENGTH: usize = 63;
const RESERVED_SUFFIXES: [&str; 6] = [
    "localhost",
    "local",
    "internal",
    "home.arpa",
    "onion",
    "test",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HostRejected;

/// Accepts a DNS name in lowercase ASCII (A-labels), LDH labels, at least two labels, no trailing
/// dot and no IP literal. Names under special-use suffixes never reach a public server.
pub fn check_host(host: &str) -> Result<(), HostRejected> {
    if host.is_empty() || host.len() > MAX_HOST_LENGTH {
        return Err(HostRejected);
    }
    let labels: Vec<&str> = host.split('.').collect();
    if labels.len() < 2 || !labels.iter().all(|label| valid_label(label)) {
        return Err(HostRejected);
    }
    // An all-digit last label is how an IPv4 literal, also a shortened one, looks.
    if labels
        .last()
        .is_some_and(|label| label.bytes().all(|byte| byte.is_ascii_digit()))
    {
        return Err(HostRejected);
    }
    let reserved = RESERVED_SUFFIXES.iter().any(|suffix| {
        host == *suffix
            || host
                .strip_suffix(suffix)
                .is_some_and(|rest| rest.ends_with('.'))
    });
    if reserved { Err(HostRejected) } else { Ok(()) }
}

fn valid_label(label: &str) -> bool {
    !label.is_empty()
        && label.len() <= MAX_LABEL_LENGTH
        && !label.starts_with('-')
        && !label.ends_with('-')
        && label
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
}

/// `SHA-256(domain || 0x00 || nonce || host)`, base64url without padding. The backend signs it
/// into the ticket without learning the host; the tunnel recomputes it from the host and nonce.
pub fn commitment(host: &str, nonce: &[u8; NONCE_BYTES]) -> Result<String, HostRejected> {
    check_host(host)?;
    let digest = Sha256::new()
        .chain_update(COMMITMENT_DOMAIN)
        .chain_update([0])
        .chain_update(nonce)
        .chain_update(host.as_bytes())
        .finalize();
    Ok(URL_SAFE_NO_PAD.encode(digest))
}

/// A fresh nonce and the commitment to `host` under it, both base64url.
pub fn new_commitment(host: &str) -> Result<(String, String), HostRejected> {
    let mut nonce = [0_u8; NONCE_BYTES];
    getrandom::fill(&mut nonce).map_err(|_| HostRejected)?;
    let commitment = commitment(host, &nonce)?;
    Ok((commitment, URL_SAFE_NO_PAD.encode(nonce)))
}

/// Decodes a base64url nonce as the tunnel and the vector tests receive it.
pub fn decode_nonce(nonce: &str) -> Option<[u8; NONCE_BYTES]> {
    URL_SAFE_NO_PAD.decode(nonce).ok()?.try_into().ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_public_dns_names() {
        for host in [
            "mcp.posthog.com",
            "a.b",
            "xn--bcher-kva.example",
            "api-1.eu.example.com",
        ] {
            assert_eq!(check_host(host), Ok(()), "{host}");
        }
    }

    #[test]
    fn rejects_literals_local_names_and_malformed_hosts() {
        let long_label = format!("{}.com", "a".repeat(64));
        let long_host = format!("{}.com", ["a".repeat(63)].repeat(4).join("."));
        for host in [
            "",
            "localhost",
            "com",
            "127.0.0.1",
            "10.1",
            "0x7f.1",
            "::1",
            "[::1]",
            "fe80::1",
            "printer.local",
            "db.internal",
            "router.home.arpa",
            "x.onion",
            "a.test",
            "api.localhost",
            "MCP.posthog.com",
            "mcp.posthog.com.",
            "-a.com",
            "a-.com",
            "a..com",
            "a_b.com",
            "bücher.example",
            "mcp.posthog.com:443",
            long_label.as_str(),
            long_host.as_str(),
        ] {
            assert_eq!(check_host(host), Err(HostRejected), "{host:?}");
        }
    }

    #[test]
    fn commitment_binds_host_and_nonce() {
        let nonce = [7_u8; NONCE_BYTES];
        let first = commitment("mcp.posthog.com", &nonce).unwrap();
        assert_eq!(first.len(), 43);
        assert_ne!(first, commitment("oauth.posthog.com", &nonce).unwrap());
        assert_ne!(
            first,
            commitment("mcp.posthog.com", &[8; NONCE_BYTES]).unwrap()
        );
        assert_eq!(commitment("localhost", &nonce), Err(HostRejected));
    }

    #[test]
    fn matches_the_shared_vectors() {
        let vectors: serde_json::Value = serde_json::from_str(include_str!(
            "../../../../vectors/local/mcp-tunnel-v1/host-commitment.json"
        ))
        .unwrap();
        for case in vectors["valid"].as_array().unwrap() {
            let nonce = decode_nonce(case["nonce"].as_str().unwrap()).unwrap();
            assert_eq!(
                commitment(case["host"].as_str().unwrap(), &nonce).unwrap(),
                case["hostCommitment"]
            );
        }
        for host in vectors["rejectedHosts"].as_array().unwrap() {
            assert_eq!(
                check_host(host.as_str().unwrap()),
                Err(HostRejected),
                "{host}"
            );
        }
    }

    #[test]
    fn new_commitment_round_trips_its_nonce() {
        let (committed, nonce) = new_commitment("mcp.posthog.com").unwrap();
        let nonce = decode_nonce(&nonce).unwrap();
        assert_eq!(committed, commitment("mcp.posthog.com", &nonce).unwrap());
    }
}
