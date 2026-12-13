//! Inject provider session v2 (browser extension ↔ native host): the signed X-Wing handshake
//! and the sequenced XChaCha20-Poly1305 secure frames.

use palladin_crypto_primitives::{aead, hash, kdf, xwing};
use serde_json::json;
use zeroize::Zeroizing;

use crate::canonical_aad::JsError;
use crate::encoding::to_base64_url;
use crate::signature_suite_api;

const PROTOCOL: &str = "palladin.inject-provider.v2";
const SESSION_SUITE: &str = "XWING-HKDF-SHA256-XCHACHA20POLY1305";
const SIGNATURE_SUITE_ID: &str = "palladin-ed25519-mldsa65-v1";
const SIGNATURE_CONTEXT: &str = "PLDNV2SIG:INJECT-PROVIDER-SESSION:";
const BROWSER_HOST_SIGNING: u16 = 8;
const HOST_KEY_VERSION: u32 = 1;
pub const SESSION_MATERIAL_BYTES: usize = 112;

fn inject(code: &str) -> JsError {
    JsError {
        kind: "InjectChannelError",
        message: code.to_owned(),
    }
}

fn item(output: &mut Vec<u8>, value: &[u8]) {
    output.extend_from_slice(&u32::try_from(value.len()).unwrap_or(u32::MAX).to_be_bytes());
    output.extend_from_slice(value);
}

/// The signed handshake transcript: context, then length-prefixed protocol, suites and inputs.
#[must_use]
pub fn transcript(
    extension_origin: &str,
    extension_nonce: &[u8],
    extension_kem_public_key: &[u8],
    host_nonce: &[u8],
    kem_ciphertext: &[u8],
    host_signing_public_key: &[u8],
) -> Vec<u8> {
    let mut output = SIGNATURE_CONTEXT.as_bytes().to_vec();
    for part in [
        PROTOCOL.as_bytes(),
        SESSION_SUITE.as_bytes(),
        SIGNATURE_SUITE_ID.as_bytes(),
        extension_origin.as_bytes(),
        extension_nonce,
        extension_kem_public_key,
        host_nonce,
        kem_ciphertext,
        host_signing_public_key,
    ] {
        item(&mut output, part);
    }
    output
}

/// The handshake inputs the extension holds or received in `session.ready`.
#[derive(Debug)]
pub struct ReadyInput<'a> {
    pub extension_origin: &'a str,
    pub extension_nonce: &'a [u8],
    pub extension_kem_seed: &'a [u8],
    pub host_nonce: &'a [u8],
    pub kem_ciphertext: &'a [u8],
    pub host_signing_public_key: &'a [u8],
    pub signature: &'a [u8],
    pub session_id: &'a str,
}

/// Verifies the host's hybrid signature against the offered (port-pinned) key and the session
/// id, then derives the 112-byte session material: `inKey || outKey || inNonce || outNonce`.
pub fn accept_ready(input: &ReadyInput<'_>) -> Result<(String, Zeroizing<Vec<u8>>), JsError> {
    let pair =
        xwing::XWingKeyPair::from_seed(input.extension_kem_seed).map_err(|_| inject("binding"))?;
    let signed = Zeroizing::new(transcript(
        input.extension_origin,
        input.extension_nonce,
        pair.public_key(),
        input.host_nonce,
        input.kem_ciphertext,
        input.host_signing_public_key,
    ));
    let publication = json!({
        "signatureSuiteId": SIGNATURE_SUITE_ID,
        "keyKind": BROWSER_HOST_SIGNING,
        "keyVersion": HOST_KEY_VERSION,
        "publicKey": to_base64_url(input.host_signing_public_key),
    });
    let fingerprint = signature_suite_api::signing_key_fingerprint(&publication)
        .map_err(|_| inject("signature"))?;
    let pinned = json!({
        "signatureSuiteId": SIGNATURE_SUITE_ID,
        "keyKind": BROWSER_HOST_SIGNING,
        "keyVersion": HOST_KEY_VERSION,
        "fingerprint": to_base64_url(&fingerprint),
    });
    let envelope = json!({ "signatureSuiteId": SIGNATURE_SUITE_ID, "signature": to_base64_url(input.signature) });
    signature_suite_api::verify_with_suite(
        &pinned,
        &publication,
        &envelope,
        &json!(SIGNATURE_CONTEXT),
        &signed,
    )
    .map_err(|_| inject("signature"))?;
    let mut session_input = format!("{PROTOCOL}\0session-id\0").into_bytes();
    session_input.extend_from_slice(&signed);
    session_input.extend_from_slice(input.signature);
    let session_id = to_base64_url(&hash::sha256(&session_input));
    if session_id != input.session_id {
        return Err(inject("session-id"));
    }
    let shared = pair
        .decapsulate(input.kem_ciphertext)
        .map_err(|_| inject("kem-ciphertext"))?;
    let salt = hash::sha256(&signed);
    let info = format!("{PROTOCOL}\0session-keys\0");
    let material = kdf::hkdf_sha256(
        shared.as_slice(),
        &salt,
        info.as_bytes(),
        SESSION_MATERIAL_BYTES,
    )
    .map_err(|_| inject("binding"))?;
    Ok((session_id, material))
}

fn frame_nonce(base: &[u8], sequence: u64) -> Result<[u8; 24], JsError> {
    let mut nonce: [u8; 24] = base.try_into().map_err(|_| inject("frame"))?;
    for (byte, encoded) in nonce[16..].iter_mut().zip(sequence.to_be_bytes()) {
        *byte ^= encoded;
    }
    Ok(nonce)
}

fn frame_aad(session_id: &str, direction: &str, sequence: u64) -> Vec<u8> {
    let mut aad = format!("{PROTOCOL}\0secure-frame\0{session_id}\0{direction}\0").into_bytes();
    aad.extend_from_slice(&sequence.to_be_bytes());
    aad
}

pub fn seal_frame(
    key: &[u8],
    nonce_base: &[u8],
    session_id: &str,
    direction: &str,
    sequence: u64,
    plaintext: &[u8],
) -> Result<Vec<u8>, JsError> {
    let nonce = frame_nonce(nonce_base, sequence)?;
    aead::xchacha20poly1305_seal(
        key,
        &nonce,
        plaintext,
        &frame_aad(session_id, direction, sequence),
    )
    .map_err(|_| inject("frame"))
}

pub fn open_frame(
    key: &[u8],
    nonce_base: &[u8],
    session_id: &str,
    direction: &str,
    sequence: u64,
    ciphertext: &[u8],
) -> Result<Zeroizing<Vec<u8>>, JsError> {
    let nonce = frame_nonce(nonce_base, sequence)?;
    aead::xchacha20poly1305_open(
        key,
        &nonce,
        ciphertext,
        &frame_aad(session_id, direction, sequence),
    )
    .map(Zeroizing::new)
    .map_err(|_| inject("authentication"))
}
