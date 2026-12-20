//! GrantMethods bits of palladin-protocol `contracts/grant-methods/v1`.

pub const GET: u16 = 1;
pub const EXEC: u16 = 2;
pub const INJECT: u16 = 4;
/// MCP call; only FULL and McpAccess Grants approve it, never a credential delivery.
pub const CALL: u16 = 8;
pub const HERMES: u16 = 16;
pub const PLAYWRIGHT: u16 = 32;

/// Every bit a granular Grant may approve.
pub const CREDENTIAL_DELIVERY_MASK: u16 = GET | EXEC | INJECT | HERMES | PLAYWRIGHT;
/// Every bit a FULL Grant may approve.
pub const FULL_GRANT_MASK: u16 = CREDENTIAL_DELIVERY_MASK | CALL;
/// The methods GrantPayload v1, v2 and v3 register.
pub(crate) const PAYLOAD_V3_MASK: u16 = GET | EXEC | INJECT;

/// One credential delivery: exactly one of Get, Exec, Inject, Hermes or Playwright.
#[must_use]
pub const fn is_credential_delivery(method: u16) -> bool {
    matches!(method, GET | EXEC | INJECT | HERMES | PLAYWRIGHT)
}

/// Inject, Hermes and Playwright deliver the Inject field set, only for an Entry with a URL and
/// only to an origin of that URL's host.
#[must_use]
pub const fn is_origin_bound(method: u16) -> bool {
    matches!(method, INJECT | HERMES | PLAYWRIGHT)
}
