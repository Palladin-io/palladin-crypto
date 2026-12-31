//! One HTTP/1.1 request over TLS 1.3, driven by the caller's transport: ciphertext in, ciphertext
//! out. Certificates are verified against the compiled-in Mozilla roots; there is no other
//! verifier and no switch to turn verification off.

use std::io::{ErrorKind, Read, Write};
use std::sync::Arc;

use rustls::client::Resumption;
use rustls::crypto::{CryptoProvider, ring};
use rustls::pki_types::ServerName;
use rustls::time_provider::TimeProvider;
use rustls::{ClientConfig, ClientConnection, NamedGroup, RootCertStore};

use crate::host::check_host;
use crate::http::{HttpError, Request, ResponseHead, ResponseParser, encode_request};
use crate::kx::X25519MLKEM768;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExchangeError {
    HostRejected,
    RequestInvalid,
    HandshakeFailed,
    CertificateInvalid,
    ResponseInvalid,
    ResponseTooLarge,
}

impl ExchangeError {
    /// The client error code of contract §14.6.
    pub fn code(self) -> &'static str {
        match self {
            Self::HostRejected => "host-rejected",
            Self::RequestInvalid => "request-invalid",
            Self::HandshakeFailed => "tls-handshake-failed",
            Self::CertificateInvalid => "tls-certificate-invalid",
            Self::ResponseInvalid => "response-invalid",
            Self::ResponseTooLarge => "response-too-large",
        }
    }
}

impl From<HttpError> for ExchangeError {
    fn from(error: HttpError) -> Self {
        match error {
            HttpError::InvalidRequest => Self::RequestInvalid,
            HttpError::InvalidResponse => Self::ResponseInvalid,
            HttpError::ResponseTooLarge => Self::ResponseTooLarge,
        }
    }
}

// `ring::default_provider` is deprecated only because it lacks a post-quantum group, which this
// provider adds; its signature algorithms and randomness stay in use.
#[allow(deprecated)]
fn provider() -> CryptoProvider {
    let ring = ring::default_provider();
    CryptoProvider {
        cipher_suites: vec![
            ring::cipher_suite::TLS13_AES_256_GCM_SHA384,
            ring::cipher_suite::TLS13_AES_128_GCM_SHA256,
            ring::cipher_suite::TLS13_CHACHA20_POLY1305_SHA256,
        ],
        kx_groups: vec![X25519MLKEM768, ring::kx_group::X25519],
        signature_verification_algorithms: ring.signature_verification_algorithms,
        secure_random: ring.secure_random,
        key_provider: ring.key_provider,
    }
}

fn mozilla_roots() -> RootCertStore {
    RootCertStore {
        roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
    }
}

const REQUEST_BUFFER_SLACK: usize = 64 * 1024;

pub struct Exchange {
    connection: ClientConnection,
    request: Option<Vec<u8>>,
    parser: ResponseParser,
}

impl Exchange {
    /// `time` is the only clock certificate validity is checked against.
    pub fn new(
        host: &str,
        request: &Request,
        time: Arc<dyn TimeProvider>,
    ) -> Result<Self, ExchangeError> {
        Self::with_roots(host, request, time, mozilla_roots())
    }

    pub(crate) fn with_roots(
        host: &str,
        request: &Request,
        time: Arc<dyn TimeProvider>,
        roots: RootCertStore,
    ) -> Result<Self, ExchangeError> {
        check_host(host).map_err(|_| ExchangeError::HostRejected)?;
        let request = encode_request(host, request)?;
        let mut config = ClientConfig::builder_with_details(Arc::new(provider()), time)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .map_err(|_| ExchangeError::HandshakeFailed)?
            .with_root_certificates(roots)
            .with_no_client_auth();
        config.alpn_protocols = vec![b"http/1.1".to_vec()];
        config.resumption = Resumption::disabled();
        config.enable_early_data = false;
        let name =
            ServerName::try_from(host.to_owned()).map_err(|_| ExchangeError::HostRejected)?;
        let mut connection = ClientConnection::new(Arc::new(config), name)
            .map_err(|_| ExchangeError::HandshakeFailed)?;
        // The whole request is written at once after the handshake, so the buffer must hold the largest one
        // (rustls's default 64 KiB would refuse a larger body). The bound stays finite.
        connection.set_buffer_limit(Some(request.len() + REQUEST_BUFFER_SLACK));
        Ok(Self {
            connection,
            request: Some(request),
            parser: ResponseParser::default(),
        })
    }

    /// Feeds ciphertext from the server. Plaintext is parsed as it arrives.
    pub fn receive(&mut self, mut ciphertext: &[u8]) -> Result<(), ExchangeError> {
        while !ciphertext.is_empty() {
            self.connection
                .read_tls(&mut ciphertext)
                .map_err(|_| ExchangeError::ResponseInvalid)?;
            self.connection
                .process_new_packets()
                .map_err(|error| self.tls_error(&error))?;
            self.send_request()?;
            self.read_plaintext()?;
        }
        Ok(())
    }

    /// Ciphertext for the server, including the `ClientHello` before the first `receive`.
    pub fn outgoing(&mut self) -> Vec<u8> {
        let mut out = Vec::new();
        while self.connection.wants_write() {
            if self.connection.write_tls(&mut out).is_err() {
                break;
            }
        }
        out
    }

    /// The transport closed. A response that did not end is an error, as is a close during the
    /// handshake; a body read until close needs the server's `close_notify` (no truncation).
    pub fn transport_closed(&self) -> Result<(), ExchangeError> {
        match (self.parser.is_done(), self.connection.is_handshaking()) {
            (true, _) => Ok(()),
            (false, true) => Err(ExchangeError::HandshakeFailed),
            (false, false) => Err(ExchangeError::ResponseInvalid),
        }
    }

    pub fn take_head(&mut self) -> Option<ResponseHead> {
        self.parser.take_head()
    }

    pub fn take_body(&mut self) -> Vec<u8> {
        self.parser.take_body()
    }

    pub fn is_done(&self) -> bool {
        self.parser.is_done()
    }

    pub fn close(&mut self) {
        self.connection.send_close_notify();
    }

    pub fn key_exchange_group(&self) -> Option<NamedGroup> {
        self.connection
            .negotiated_key_exchange_group()
            .map(|group| group.name())
    }

    fn tls_error(&self, error: &rustls::Error) -> ExchangeError {
        match error {
            rustls::Error::InvalidCertificate(_) => ExchangeError::CertificateInvalid,
            _ if self.connection.is_handshaking() => ExchangeError::HandshakeFailed,
            _ => ExchangeError::ResponseInvalid,
        }
    }

    fn send_request(&mut self) -> Result<(), ExchangeError> {
        if self.connection.is_handshaking() {
            return Ok(());
        }
        if let Some(request) = self.request.take() {
            self.connection
                .writer()
                .write_all(&request)
                .map_err(|_| ExchangeError::ResponseInvalid)?;
        }
        Ok(())
    }

    fn read_plaintext(&mut self) -> Result<(), ExchangeError> {
        let mut buffer = [0_u8; 16 * 1024];
        loop {
            match self.connection.reader().read(&mut buffer) {
                Ok(0) => return self.parser.finish().map_err(Into::into),
                Ok(read) => self.parser.push(&buffer[..read])?,
                Err(error) if error.kind() == ErrorKind::WouldBlock => return Ok(()),
                Err(_) => return Err(ExchangeError::ResponseInvalid),
            }
        }
    }
}
