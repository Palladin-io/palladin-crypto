//! TLS end-to-end tests against in-memory rustls servers. The test root and certificates live
//! under `vectors/local/mcp-tunnel-v1/tls`; production code never sees them.

use std::io::{Read, Write};
use std::sync::Arc;
use std::time::Duration;

use rustls::crypto::{CryptoProvider, SupportedKxGroup, ring};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, UnixTime};
use rustls::server::ServerConnection;
use rustls::time_provider::TimeProvider;
use rustls::{NamedGroup, RootCertStore, ServerConfig, SupportedProtocolVersion};

use crate::exchange::{Exchange, ExchangeError};
use crate::http::Request;
use crate::kx::X25519MLKEM768;

const CA: &[u8] = include_bytes!("../../../../vectors/local/mcp-tunnel-v1/tls/ca.pem");
const LEAF: &[u8] = include_bytes!("../../../../vectors/local/mcp-tunnel-v1/tls/leaf.pem");
const LEAF_KEY: &[u8] = include_bytes!("../../../../vectors/local/mcp-tunnel-v1/tls/leaf.key");
const SELF_SIGNED: &[u8] =
    include_bytes!("../../../../vectors/local/mcp-tunnel-v1/tls/self-signed.pem");
const HOST: &str = "mcp.example.com";
const JSON_RESPONSE: &[u8] =
    b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 11\r\n\r\n{\"ok\":true}";

/// 2027-01-01, inside the fixtures' ten-year validity.
const NOW: u64 = 1_798_761_600;
const YEAR: u64 = 365 * 24 * 3600;

#[derive(Debug)]
struct Clock(u64);

impl TimeProvider for Clock {
    fn current_time(&self) -> Option<UnixTime> {
        Some(UnixTime::since_unix_epoch(Duration::from_secs(self.0)))
    }
}

fn test_roots() -> RootCertStore {
    let mut roots = RootCertStore::empty();
    roots
        .add(CertificateDer::from_pem_slice(CA).unwrap())
        .unwrap();
    roots
}

#[allow(deprecated)]
fn server(
    chain: &[u8],
    groups: Vec<&'static dyn SupportedKxGroup>,
    version: &'static SupportedProtocolVersion,
) -> ServerConnection {
    let base = ring::default_provider();
    let provider = CryptoProvider {
        kx_groups: groups,
        ..base
    };
    let config = ServerConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(&[version])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![CertificateDer::from_pem_slice(chain).unwrap()],
            PrivateKeyDer::from_pem_slice(LEAF_KEY).unwrap(),
        )
        .unwrap();
    ServerConnection::new(Arc::new(config)).unwrap()
}

fn hybrid_server() -> ServerConnection {
    server(
        LEAF,
        vec![X25519MLKEM768, ring::kx_group::X25519],
        &rustls::version::TLS13,
    )
}

fn get() -> Request {
    Request {
        method: "GET".into(),
        target: "/.well-known/oauth-authorization-server".into(),
        headers: vec![],
        body: vec![],
    }
}

fn client(host: &str, clock: u64) -> Exchange {
    Exchange::with_roots(host, &get(), Arc::new(Clock(clock)), test_roots()).unwrap()
}

struct Run {
    status: Option<u16>,
    body: Vec<u8>,
    client_flights: usize,
    group: Option<NamedGroup>,
}

/// Pumps bytes until neither side has anything to send. The server answers the first complete
/// request with `response`, then sends `close_notify` if asked.
fn run(
    client: &mut Exchange,
    server: &mut ServerConnection,
    response: &[u8],
    close_notify: bool,
) -> Result<Run, ExchangeError> {
    let mut status = None;
    let mut body = Vec::new();
    let mut client_flights = 0;
    let mut request = Vec::new();
    let mut answered = false;
    loop {
        let to_server = client.outgoing();
        if !to_server.is_empty() && server.is_handshaking() {
            client_flights += 1;
        }
        let mut input = to_server.as_slice();
        while !input.is_empty() {
            server.read_tls(&mut input).unwrap();
            if server.process_new_packets().is_err() {
                let mut alert = Vec::new();
                server.write_tls(&mut alert).ok();
                client.receive(&alert)?;
                return Err(client.transport_closed().unwrap_err());
            }
        }
        let mut buffer = [0_u8; 4096];
        while let Ok(read) = server.reader().read(&mut buffer) {
            if read == 0 {
                break;
            }
            request.extend_from_slice(&buffer[..read]);
        }
        if !answered && request.windows(4).any(|window| window == b"\r\n\r\n") {
            server.writer().write_all(response).unwrap();
            if close_notify {
                server.send_close_notify();
            }
            answered = true;
        }
        let mut to_client = Vec::new();
        while server.wants_write() {
            server.write_tls(&mut to_client).unwrap();
        }
        if to_server.is_empty() && to_client.is_empty() {
            break;
        }
        client.receive(&to_client)?;
        if let Some(head) = client.take_head() {
            status = Some(head.status);
        }
        body.extend(client.take_body());
    }
    Ok(Run {
        status,
        body,
        client_flights,
        group: client.key_exchange_group(),
    })
}

#[test]
fn negotiates_the_hybrid_group_and_completes_a_request() {
    let mut client = client(HOST, NOW);
    let run = run(&mut client, &mut hybrid_server(), JSON_RESPONSE, false).unwrap();
    assert_eq!(run.group, Some(NamedGroup::X25519MLKEM768));
    assert_eq!(
        (run.status, run.body.as_slice()),
        (Some(200), &b"{\"ok\":true}"[..])
    );
    assert!(client.is_done());
    assert_eq!(client.transport_closed(), Ok(()));
}

#[test]
fn falls_back_to_x25519_without_a_hello_retry() {
    let mut client = client(HOST, NOW);
    let mut server = server(LEAF, vec![ring::kx_group::X25519], &rustls::version::TLS13);
    let run = run(&mut client, &mut server, JSON_RESPONSE, false).unwrap();
    assert_eq!(run.group, Some(NamedGroup::X25519));
    assert_eq!(run.status, Some(200));
    // ClientHello and Finished; a HelloRetryRequest would add a second ClientHello.
    assert_eq!(run.client_flights, 2);
}

#[test]
fn rejects_servers_without_an_offered_group_or_tls_13() {
    let mut no_group = server(
        LEAF,
        vec![ring::kx_group::SECP256R1],
        &rustls::version::TLS13,
    );
    assert_eq!(
        run(&mut client(HOST, NOW), &mut no_group, JSON_RESPONSE, false).err(),
        Some(ExchangeError::HandshakeFailed)
    );
    let mut tls12 = server(LEAF, vec![ring::kx_group::X25519], &rustls::version::TLS12);
    assert_eq!(
        run(&mut client(HOST, NOW), &mut tls12, JSON_RESPONSE, false).err(),
        Some(ExchangeError::HandshakeFailed)
    );
}

#[test]
fn rejects_wrong_name_self_signed_and_out_of_validity_certificates() {
    let cases = [
        (client("other.example.com", NOW), hybrid_server()),
        (
            client(HOST, NOW),
            server(
                SELF_SIGNED,
                vec![ring::kx_group::X25519],
                &rustls::version::TLS13,
            ),
        ),
        (client(HOST, NOW + 20 * YEAR), hybrid_server()),
        (client(HOST, NOW - 2 * YEAR), hybrid_server()),
    ];
    for (mut client, mut server) in cases {
        assert_eq!(
            run(&mut client, &mut server, JSON_RESPONSE, false).err(),
            Some(ExchangeError::CertificateInvalid)
        );
    }
}

#[test]
fn production_roots_do_not_trust_the_test_root() {
    let mut client = Exchange::new(HOST, &get(), Arc::new(Clock(NOW))).unwrap();
    assert_eq!(
        run(&mut client, &mut hybrid_server(), JSON_RESPONSE, false).err(),
        Some(ExchangeError::CertificateInvalid)
    );
}

#[test]
fn reads_a_stream_until_close_notify_and_rejects_truncation() {
    let stream = b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\n\r\ndata: {\"id\":1}\n\n";
    let mut closed = client(HOST, NOW);
    let run_closed = run(&mut closed, &mut hybrid_server(), stream, true).unwrap();
    assert_eq!(run_closed.body, b"data: {\"id\":1}\n\n");
    assert!(closed.is_done());

    let mut cut = client(HOST, NOW);
    run(&mut cut, &mut hybrid_server(), stream, false).unwrap();
    assert!(!cut.is_done());
    assert_eq!(cut.transport_closed(), Err(ExchangeError::ResponseInvalid));
}

#[test]
fn a_close_during_the_handshake_is_a_handshake_failure() {
    let mut client = client(HOST, NOW);
    assert!(!client.outgoing().is_empty());
    assert_eq!(
        client.transport_closed(),
        Err(ExchangeError::HandshakeFailed)
    );
}

#[test]
fn rejects_invalid_hosts_and_requests_before_connecting() {
    let clock = Arc::new(Clock(NOW));
    assert_eq!(
        Exchange::new("127.0.0.1", &get(), clock.clone()).err(),
        Some(ExchangeError::HostRejected)
    );
    let bad = Request {
        method: "GET".into(),
        target: "/\r\n".into(),
        headers: vec![],
        body: vec![],
    };
    assert_eq!(
        Exchange::new(HOST, &bad, clock).err(),
        Some(ExchangeError::RequestInvalid)
    );
}

#[test]
fn sends_a_request_body_larger_than_the_default_tls_buffer() {
    let body = vec![b'x'; 200 * 1024];
    let request = Request {
        method: "POST".into(),
        target: "/mcp".into(),
        headers: vec![],
        body: body.clone(),
    };
    let mut client =
        Exchange::with_roots(HOST, &request, Arc::new(Clock(NOW)), test_roots()).unwrap();
    let mut server = hybrid_server();
    let mut received = Vec::new();
    for _ in 0..1000 {
        let outgoing = client.outgoing();
        let mut input = outgoing.as_slice();
        if input.is_empty() && received.len() > body.len() {
            break;
        }
        let mut buffer = [0_u8; 65536];
        while !input.is_empty() {
            server.read_tls(&mut input).unwrap();
            server.process_new_packets().unwrap();
            while let Ok(read) = server.reader().read(&mut buffer) {
                if read == 0 {
                    break;
                }
                received.extend_from_slice(&buffer[..read]);
            }
        }
        let mut to_client = Vec::new();
        while server.wants_write() {
            server.write_tls(&mut to_client).unwrap();
        }
        client.receive(&to_client).unwrap();
    }
    assert!(received.ends_with(&body));
}
