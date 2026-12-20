//! Client end of Palladin's blind MCP tunnel (contract §14). The tunnel service forwards TCP bytes
//! only; TLS 1.3 ends here, so the service sees ciphertext. Key exchange prefers the hybrid
//! X25519MLKEM768 and falls back to X25519.

pub mod host;

#[cfg(feature = "client")]
mod exchange;
#[cfg(feature = "client")]
mod http;
#[cfg(feature = "client")]
mod kx;

#[cfg(feature = "client")]
pub use exchange::{Exchange, ExchangeError};
#[cfg(feature = "client")]
pub use http::{MAX_REQUEST_BODY, MAX_RESPONSE_BODY, Request, ResponseHead};
#[cfg(feature = "client")]
pub use rustls::NamedGroup;
#[cfg(feature = "client")]
pub use rustls::time_provider::TimeProvider;

#[cfg(all(test, feature = "client"))]
mod tls_tests;
