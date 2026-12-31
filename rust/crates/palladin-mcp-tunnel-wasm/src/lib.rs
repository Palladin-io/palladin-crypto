//! wasm-bindgen facade for `@palladin/crypto/mcp-tunnel`. Errors are `Error` objects whose
//! message is `McpTunnelError|<code>`; no error carries request or response content.

use std::sync::Arc;
use std::time::Duration;

use palladin_mcp_tunnel::{Exchange, ExchangeError, Request, TimeProvider, host};
use rustls::pki_types::UnixTime;
use wasm_bindgen::prelude::*;

fn error(code: &str) -> JsError {
    JsError::new(&format!("McpTunnelError|{code}"))
}

fn exchange_error(value: ExchangeError) -> JsError {
    error(value.code())
}

/// wasm32-unknown-unknown has no system clock; certificate validity uses the page's clock. A
/// wrong clock makes valid certificates fail, never invalid ones pass.
#[derive(Debug)]
struct PageClock;

impl TimeProvider for PageClock {
    fn current_time(&self) -> Option<UnixTime> {
        let milliseconds = js_sys::Date::now();
        (milliseconds.is_finite() && milliseconds >= 0.0)
            .then(|| UnixTime::since_unix_epoch(Duration::from_millis(milliseconds as u64)))
    }
}

/// Checks a host against the tunnel rules; throws `host-rejected`.
#[wasm_bindgen(js_name = mcpTunnelCheckHost)]
pub fn mcp_tunnel_check_host(host_name: &str) -> Result<(), JsError> {
    host::check_host(host_name).map_err(|_| error("host-rejected"))
}

/// One HTTP/1.1 request over TLS 1.3. `headers` is a flat `[name, value, …]` list.
#[wasm_bindgen]
pub struct McpTunnelExchange {
    exchange: Exchange,
    status: u16,
    headers: Vec<String>,
}

#[wasm_bindgen]
impl McpTunnelExchange {
    #[wasm_bindgen(constructor)]
    pub fn new(
        host_name: &str,
        method: &str,
        target: &str,
        headers: Vec<String>,
        body: Vec<u8>,
    ) -> Result<McpTunnelExchange, JsError> {
        if !headers.len().is_multiple_of(2) {
            return Err(error("request-invalid"));
        }
        let request = Request {
            method: method.to_owned(),
            target: target.to_owned(),
            headers: headers
                .chunks_exact(2)
                .map(|pair| (pair[0].clone(), pair[1].clone()))
                .collect(),
            body,
        };
        let exchange =
            Exchange::new(host_name, &request, Arc::new(PageClock)).map_err(exchange_error)?;
        Ok(Self {
            exchange,
            status: 0,
            headers: Vec::new(),
        })
    }

    /// Ciphertext from the tunnel.
    pub fn receive(&mut self, ciphertext: &[u8]) -> Result<(), JsError> {
        self.exchange.receive(ciphertext).map_err(exchange_error)?;
        if let Some(head) = self.exchange.take_head() {
            self.status = head.status;
            self.headers = head
                .headers
                .into_iter()
                .flat_map(|(name, value)| [name, value])
                .collect();
        }
        Ok(())
    }

    /// Ciphertext for the tunnel.
    pub fn outgoing(&mut self) -> Vec<u8> {
        self.exchange.outgoing()
    }

    /// The tunnel connection closed; throws unless the response ended.
    #[wasm_bindgen(js_name = transportClosed)]
    pub fn transport_closed(&self) -> Result<(), JsError> {
        self.exchange.transport_closed().map_err(exchange_error)
    }

    /// The response status, or 0 before the head arrived.
    #[wasm_bindgen(getter)]
    pub fn status(&self) -> u16 {
        self.status
    }

    /// The response headers as a flat `[name, value, …]` list, once.
    #[wasm_bindgen(js_name = takeHeaders)]
    pub fn take_headers(&mut self) -> Vec<String> {
        std::mem::take(&mut self.headers)
    }

    /// Body bytes decoded since the last call.
    #[wasm_bindgen(js_name = takeBody)]
    pub fn take_body(&mut self) -> Vec<u8> {
        self.exchange.take_body()
    }

    #[wasm_bindgen(getter)]
    pub fn done(&self) -> bool {
        self.exchange.is_done()
    }

    /// Queues `close_notify`; send `outgoing()` afterwards.
    pub fn close(&mut self) {
        self.exchange.close();
    }

    /// The negotiated key exchange group, e.g. `X25519MLKEM768`, or empty before the handshake.
    #[wasm_bindgen(getter, js_name = keyExchangeGroup)]
    pub fn key_exchange_group(&self) -> String {
        self.exchange
            .key_exchange_group()
            .map(|group| format!("{group:?}"))
            .unwrap_or_default()
    }
}
