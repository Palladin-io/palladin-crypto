//! Shared unlock v2 between the web panel and the browser extension: the expected context, the
//! length-prefixed transcript, the transcript-bound MK key and the XChaCha20-Poly1305 MK
//! envelope. The participants' lifecycle (single use, deadlines, authority callback) stays with
//! the caller; every function here is a pure step of it.

use serde_json::Value;
use zeroize::Zeroizing;

use crate::encoding::{from_base64_url, to_base64_url};
use crate::js_value::{safe_integer, strict_equal};
use palladin_crypto_primitives::{aead, hash, kdf, rng, xwing};

pub const PROTOCOL: &str = "palladin.shared-unlock.v2";
pub const SUITE: &str = "XWING-HKDF-SHA256-XCHACHA20POLY1305";
const NONCE_BYTES: usize = 24;
const ENVELOPE_FIELDS: [&str; 7] = [
    "protocol",
    "suite",
    "context",
    "recipientPublicKey",
    "kemCiphertext",
    "nonce",
    "ciphertext",
];

/// Context fields in transcript order.
pub const FIELDS: [&str; 22] = [
    "protocol",
    "direction",
    "operationId",
    "accountId",
    "organizationId",
    "apiOrigin",
    "webOrigin",
    "extensionId",
    "documentBinding",
    "webGeneration",
    "extensionGeneration",
    "linkId",
    "linkEpoch",
    "preferenceRevision",
    "authorizationVersion",
    "keyContextDigest",
    "issuedAtMs",
    "expiresAtMs",
    "unlockedAtMs",
    "idleDeadlineMs",
    "absoluteDeadlineMs",
    "offlineDeadlineMs",
];
const INTEGERS: [&str; 9] = [
    "linkEpoch",
    "preferenceRevision",
    "authorizationVersion",
    "issuedAtMs",
    "expiresAtMs",
    "unlockedAtMs",
    "idleDeadlineMs",
    "absoluteDeadlineMs",
    "offlineDeadlineMs",
];

/// `SharedUnlockErrorCode`.
pub type Code = &'static str;

fn is_uuid(value: &str) -> bool {
    let bytes = value.as_bytes();
    bytes.len() == 36
        && bytes.iter().enumerate().all(|(index, byte)| match index {
            8 | 13 | 18 | 23 => *byte == b'-',
            _ => byte.is_ascii_digit() || (b'a'..=b'f').contains(byte),
        })
}

fn exact_object<'a>(
    value: &'a Value,
    keys: &[&str],
) -> Result<&'a serde_json::Map<String, Value>, Code> {
    let object = value.as_object().ok_or("shape")?;
    if object.len() != keys.len() || object.keys().any(|key| !keys.contains(&key.as_str())) {
        return Err("shape");
    }
    Ok(object)
}

fn fixed_bytes(value: Option<&Value>, length: usize, code: Code) -> Result<Vec<u8>, Code> {
    let text = value.and_then(Value::as_str).ok_or(code)?;
    let decoded = from_base64_url(text, Some(length)).map_err(|_| code)?;
    if decoded.len() != length {
        return Err(code);
    }
    Ok(decoded)
}

fn origin_allowed(value: &str, allow_http_origins: &[String]) -> bool {
    if value.encode_utf16().count() > 256 {
        return false;
    }
    let Ok(url) = url::Url::parse(value) else {
        return false;
    };
    let origin = url.origin().ascii_serialization();
    if origin != value {
        return false;
    }
    match url.scheme() {
        "https" => true,
        "http" => {
            matches!(url.host_str(), Some("localhost" | "127.0.0.1" | "[::1]"))
                || allow_http_origins.contains(&origin)
        }
        _ => false,
    }
}

/// Validates an expected context in the order of the TypeScript reference.
pub fn validate_context(value: &Value, allow_http_origins: &[String]) -> Result<(), Code> {
    let context = exact_object(value, &FIELDS)?;
    if context.get("protocol").and_then(Value::as_str) != Some(PROTOCOL) {
        return Err("protocol");
    }
    if !matches!(
        context.get("direction").and_then(Value::as_str),
        Some("web-to-extension" | "extension-to-web")
    ) {
        return Err("shape");
    }
    for name in ["operationId", "accountId", "organizationId", "linkId"] {
        if !context
            .get(name)
            .and_then(Value::as_str)
            .is_some_and(is_uuid)
        {
            return Err("shape");
        }
    }
    for name in ["apiOrigin", "webOrigin"] {
        let valid = context
            .get(name)
            .and_then(Value::as_str)
            .is_some_and(|origin| origin_allowed(origin, allow_http_origins));
        if !valid {
            return Err("shape");
        }
    }
    for name in ["extensionId", "documentBinding"] {
        let valid = context
            .get(name)
            .and_then(Value::as_str)
            .is_some_and(|text| {
                (1..=256).contains(&text.len())
                    && text.bytes().all(|byte| (0x21..=0x7e).contains(&byte))
            });
        if !valid {
            return Err("shape");
        }
    }
    for name in ["webGeneration", "extensionGeneration", "keyContextDigest"] {
        fixed_bytes(context.get(name), 32, "encoding")?;
    }
    let mut numbers = std::collections::HashMap::new();
    for name in INTEGERS {
        let number = context
            .get(name)
            .and_then(safe_integer)
            .filter(|number| *number > 0)
            .ok_or("shape")?;
        numbers.insert(name, number);
    }
    let (issued, expires) = (numbers["issuedAtMs"], numbers["expiresAtMs"]);
    let deadline = numbers["idleDeadlineMs"]
        .min(numbers["absoluteDeadlineMs"])
        .min(numbers["offlineDeadlineMs"]);
    if expires <= issued
        || expires - issued > 30_000
        || numbers["unlockedAtMs"] > issued
        || expires > deadline
    {
        return Err("time");
    }
    Ok(())
}

fn field_text(value: &Value) -> String {
    crate::js_value::to_js_string(Some(value))
}

/// The transcript over a validated context, the recipient public key and the KEM ciphertext.
pub fn transcript(
    context: &Value,
    recipient_public_key: &Value,
    kem_ciphertext: &Value,
) -> Result<Vec<u8>, Code> {
    fixed_bytes(
        Some(recipient_public_key),
        xwing::PUBLIC_KEY_BYTES,
        "public-key",
    )?;
    fixed_bytes(
        Some(kem_ciphertext),
        xwing::CIPHERTEXT_BYTES,
        "kem-ciphertext",
    )?;
    let mut parts = vec![PROTOCOL.to_owned(), SUITE.to_owned()];
    parts.extend(FIELDS.iter().map(|field| field_text(&context[*field])));
    parts.push(field_text(recipient_public_key));
    parts.push(field_text(kem_ciphertext));
    let mut output = Vec::new();
    for part in parts {
        output.extend_from_slice(&u32::try_from(part.len()).unwrap_or(u32::MAX).to_be_bytes());
        output.extend_from_slice(part.as_bytes());
    }
    Ok(output)
}

/// The transcript after checking it against the hash both participants authorized.
pub fn authorized_transcript(
    context: &Value,
    recipient_public_key: &Value,
    kem_ciphertext: &Value,
    authorized_hash: &Value,
) -> Result<Vec<u8>, Code> {
    let transcript = transcript(context, recipient_public_key, kem_ciphertext)?;
    if authorized_hash.as_str() != Some(to_base64_url(&hash::sha256(&transcript)).as_str()) {
        return Err("binding");
    }
    Ok(transcript)
}

fn direction_key(
    shared: &[u8],
    transcript: &[u8],
    direction: &str,
) -> Result<Zeroizing<Vec<u8>>, Code> {
    let info = format!("{PROTOCOL}/mk/{direction}");
    kdf::hkdf_sha256(shared, &hash::sha256(transcript), info.as_bytes(), 32)
        .map_err(|_| "authentication")
}

/// Encrypts the 32-byte MK to the recipient under the authorized transcript with a fresh
/// nonce: `nonce(24) || ciphertext(48)`.
pub fn seal(
    shared_secret: &[u8],
    transcript: &[u8],
    direction: &str,
    master_key: &[u8],
) -> Result<Vec<u8>, Code> {
    let nonce = rng::array::<NONCE_BYTES>().map_err(|_| "authentication")?;
    seal_with(shared_secret, transcript, direction, master_key, &nonce)
}

/// `seal` with an explicit nonce, only to reproduce shared vectors.
#[cfg(feature = "test-vectors")]
pub fn seal_with_nonce(
    shared_secret: &[u8],
    transcript: &[u8],
    direction: &str,
    master_key: &[u8],
    nonce: &[u8; NONCE_BYTES],
) -> Result<Vec<u8>, Code> {
    seal_with(shared_secret, transcript, direction, master_key, nonce)
}

fn seal_with(
    shared_secret: &[u8],
    transcript: &[u8],
    direction: &str,
    master_key: &[u8],
    nonce: &[u8; NONCE_BYTES],
) -> Result<Vec<u8>, Code> {
    if master_key.len() != 32 {
        return Err("shape");
    }
    let key = direction_key(shared_secret, transcript, direction)?;
    let ciphertext = aead::xchacha20poly1305_seal(&key, nonce, master_key, transcript)
        .map_err(|_| "authentication")?;
    let mut sealed = Vec::with_capacity(NONCE_BYTES + ciphertext.len());
    sealed.extend_from_slice(nonce);
    sealed.extend_from_slice(&ciphertext);
    Ok(sealed)
}

/// Checks a received MK envelope, in the order of the TypeScript reference, against the
/// expected context, the recipient's own public key and the transcript hash its own Identity
/// response authorized, never against values taken from the envelope. Returns the transcript.
pub fn check_envelope(
    envelope: &Value,
    expected: &Value,
    recipient_public_key: &str,
    authorized_hash: &Value,
) -> Result<Vec<u8>, Code> {
    let object = js_object(envelope).ok_or("shape")?;
    if object.get("protocol").and_then(Value::as_str) != Some(PROTOCOL)
        || object.get("suite").and_then(Value::as_str) != Some(SUITE)
    {
        return Err("protocol");
    }
    exact_object(envelope, &ENVELOPE_FIELDS)?;
    let received = js_object(&envelope["context"]).ok_or("shape")?;
    exact_object(&envelope["context"], &FIELDS)?;
    if received.get("protocol").and_then(Value::as_str) != Some(PROTOCOL) {
        return Err("protocol");
    }
    fixed_bytes(
        object.get("recipientPublicKey"),
        xwing::PUBLIC_KEY_BYTES,
        "public-key",
    )?;
    fixed_bytes(
        object.get("kemCiphertext"),
        xwing::CIPHERTEXT_BYTES,
        "kem-ciphertext",
    )?;
    if FIELDS
        .iter()
        .any(|field| !strict_equal(received.get(*field), expected.get(*field)))
        || object.get("recipientPublicKey").and_then(Value::as_str) != Some(recipient_public_key)
    {
        return Err("binding");
    }
    let transcript = authorized_transcript(
        expected,
        &Value::from(recipient_public_key),
        &object["kemCiphertext"],
        authorized_hash,
    )?;
    fixed_bytes(object.get("nonce"), NONCE_BYTES, "encoding")?;
    fixed_bytes(object.get("ciphertext"), 48, "encoding")?;
    Ok(transcript)
}

/// `check_envelope`, then decapsulates and opens the MK; a cryptographic failure is
/// `authentication`.
pub fn open_envelope(
    seed: &[u8],
    envelope: &Value,
    expected: &Value,
    recipient_public_key: &str,
    authorized_hash: &Value,
) -> Result<Zeroizing<Vec<u8>>, Code> {
    open_with_device(
        seed,
        envelope,
        expected,
        recipient_public_key,
        authorized_hash,
        &mut None,
    )
}

/// Optional post-install continuation. No v2 MK bytes change.
pub fn open_with_device(
    seed: &[u8],
    envelope: &Value,
    expected: &Value,
    recipient_public_key: &str,
    authorized_hash: &Value,
    device: &mut Option<DeviceTransfer>,
) -> Result<Zeroizing<Vec<u8>>, Code> {
    let transcript = check_envelope(envelope, expected, recipient_public_key, authorized_hash)?;
    let direction = expected["direction"].as_str().ok_or("shape")?;
    let bytes = |name: &str, length| fixed_bytes(envelope.get(name), length, "encoding");
    open_inner(
        device,
        seed,
        &bytes("kemCiphertext", xwing::CIPHERTEXT_BYTES)?,
        &transcript,
        direction,
        &bytes("nonce", NONCE_BYTES)?,
        &bytes("ciphertext", 48)?,
    )
}

/// A JavaScript object (`typeof value === 'object'`, not `null` or an array).
fn js_object(value: &Value) -> Option<&serde_json::Map<String, Value>> {
    let is_primitive_marker = crate::js_value::bigint(value).is_some()
        || crate::js_value::is_undefined(Some(value))
        || (value.is_object() && crate::js_value::number(value).is_some());
    value.as_object().filter(|_| !is_primitive_marker)
}

/// Decapsulates and opens the MK envelope; any failure is `authentication`.
pub fn open(
    seed: &[u8],
    kem_ciphertext: &[u8],
    transcript: &[u8],
    direction: &str,
    nonce: &[u8],
    ciphertext: &[u8],
) -> Result<Zeroizing<Vec<u8>>, Code> {
    open_inner(
        &mut None,
        seed,
        kem_ciphertext,
        transcript,
        direction,
        nonce,
        ciphertext,
    )
}

fn open_inner(
    device: &mut Option<DeviceTransfer>,
    seed: &[u8],
    kem_ciphertext: &[u8],
    transcript: &[u8],
    direction: &str,
    nonce: &[u8],
    ciphertext: &[u8],
) -> Result<Zeroizing<Vec<u8>>, Code> {
    let pair = xwing::XWingKeyPair::from_seed(seed).map_err(|_| "authentication")?;
    let shared = pair
        .decapsulate(kem_ciphertext)
        .map_err(|_| "authentication")?;
    let key = direction_key(shared.as_slice(), transcript, direction)?;
    let plaintext = Zeroizing::new(
        aead::xchacha20poly1305_open(&key, nonce, ciphertext, transcript)
            .map_err(|_| "authentication")?,
    );
    if plaintext.len() != 32 {
        return Err("authentication");
    }
    *device = DeviceTransfer::derive(shared.as_slice(), &plaintext, transcript, direction);
    Ok(plaintext)
}

/// Single-use, RAM-only continuation of an authorized extension-to-web KEM.
pub struct DeviceTransfer {
    material: Zeroizing<Vec<u8>>,
    digest: [u8; 32],
}

impl DeviceTransfer {
    #[must_use]
    pub fn derive(
        shared: &[u8],
        master: &[u8],
        transcript: &[u8],
        direction: &str,
    ) -> Option<Self> {
        if direction != "extension-to-web" || shared.len() != 32 || master.len() != 32 {
            return None;
        }
        let digest = hash::sha256(transcript);
        let mut ikm = Zeroizing::new(Vec::with_capacity(64));
        ikm.extend_from_slice(shared);
        ikm.extend_from_slice(master);
        let material = kdf::hkdf_sha256(
            &ikm,
            &digest,
            b"palladin.shared-unlock.device.v1/extension-to-web",
            64,
        )
        .ok()?;
        Some(Self { material, digest })
    }

    #[must_use]
    pub fn receipt(&self) -> &[u8] {
        &self.material[..32]
    }

    pub fn seal(self, receipt: &[u8], secret: &[u8]) -> Result<Vec<u8>, Code> {
        if secret.len() != 32
            || !palladin_crypto_primitives::constant_time_equal(self.receipt(), receipt)
        {
            return Err("authentication");
        }
        let nonce = rng::array::<NONCE_BYTES>().map_err(|_| "authentication")?;
        let ciphertext = aead::xchacha20poly1305_seal(
            &self.material[32..],
            nonce.as_slice(),
            secret,
            &self.digest,
        )
        .map_err(|_| "authentication")?;
        Ok([nonce.as_slice(), &ciphertext].concat())
    }

    pub fn open(self, packet: &[u8]) -> Result<Vec<u8>, Code> {
        if packet.len() != 72 {
            return Err("shape");
        }
        aead::xchacha20poly1305_open(
            &self.material[32..],
            &packet[..24],
            &packet[24..],
            &self.digest,
        )
        .map_err(|_| "authentication")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn context() -> Value {
        let digest = to_base64_url(&[7; 32]);
        json!({
            "protocol": PROTOCOL, "direction": "web-to-extension",
            "operationId": "11111111-1111-4111-8111-111111111111", "accountId": "22222222-2222-4222-8222-222222222222",
            "organizationId": "33333333-3333-4333-8333-333333333333", "apiOrigin": "https://api.example.test",
            "webOrigin": "http://localhost:3000", "extensionId": "ext", "documentBinding": "doc",
            "webGeneration": digest, "extensionGeneration": digest, "linkId": "44444444-4444-4444-8444-444444444444",
            "linkEpoch": 1, "preferenceRevision": 1, "authorizationVersion": 1, "keyContextDigest": digest,
            "issuedAtMs": 1000, "expiresAtMs": 2000, "unlockedAtMs": 900, "idleDeadlineMs": 5000,
            "absoluteDeadlineMs": 5000, "offlineDeadlineMs": 5000,
        })
    }

    #[test]
    fn validates_origins_and_time() {
        assert_eq!(validate_context(&context(), &[]), Ok(()));
        let mut remote_http = context();
        remote_http["webOrigin"] = json!("http://dev.example.test:8080");
        assert_eq!(validate_context(&remote_http, &[]), Err("shape"));
        assert_eq!(
            validate_context(&remote_http, &["http://dev.example.test:8080".to_owned()]),
            Ok(())
        );
        let mut long = context();
        long["expiresAtMs"] = json!(31_001);
        assert_eq!(validate_context(&long, &[]), Err("time"));
    }

    #[test]
    fn mk_round_trips_only_under_the_same_transcript() {
        let pair = xwing::XWingKeyPair::from_seed(&[9; 32]).unwrap();
        let (kem, shared) = xwing::encapsulate(pair.public_key()).unwrap();
        let transcript = b"transcript";
        let sealed = seal(shared.as_slice(), transcript, "web-to-extension", &[5; 32]).unwrap();
        let (nonce, ciphertext) = sealed.split_at(NONCE_BYTES);
        let open_as = |transcript: &[u8], direction| {
            open(&[9; 32], &kem, transcript, direction, nonce, ciphertext)
        };
        assert_eq!(
            open_as(transcript, "web-to-extension").unwrap().as_slice(),
            &[5; 32]
        );
        assert_eq!(open_as(b"other", "web-to-extension"), Err("authentication"));
        assert_eq!(
            open_as(transcript, "extension-to-web"),
            Err("authentication")
        );
        let again = seal(shared.as_slice(), transcript, "web-to-extension", &[5; 32]).unwrap();
        assert_ne!(again[..NONCE_BYTES], sealed[..NONCE_BYTES]);
    }

    #[test]
    fn golden_envelopes_open_and_reseal_byte_for_byte() {
        let fixture: Value = serde_json::from_str(include_str!(
            "../../../../vectors/protocol/shared-unlock/v2/fixtures.json"
        ))
        .unwrap();
        for vector in fixture["positive"].as_array().unwrap() {
            let envelope = &vector["envelope"];
            let expected = &envelope["context"];
            let bytes = |value: &Value| from_base64_url(value.as_str().unwrap(), None).unwrap();
            let opened = open_envelope(
                &bytes(&vector["synthetic"]["recipientSeed"]),
                envelope,
                expected,
                envelope["recipientPublicKey"].as_str().unwrap(),
                &vector["transcriptHash"],
            )
            .unwrap();
            assert_eq!(*opened, bytes(&vector["synthetic"]["masterKey"]));
            let mut substituted = envelope.clone();
            substituted["context"]["linkEpoch"] = json!(99);
            assert_eq!(
                check_envelope(
                    &substituted,
                    expected,
                    envelope["recipientPublicKey"].as_str().unwrap(),
                    &vector["transcriptHash"]
                ),
                Err("binding")
            );
            #[cfg(feature = "test-vectors")]
            {
                let nonce: [u8; NONCE_BYTES] = bytes(&envelope["nonce"]).try_into().unwrap();
                let sealed = seal_with_nonce(
                    &bytes(&vector["sharedSecret"]),
                    &bytes(&vector["transcript"]),
                    expected["direction"].as_str().unwrap(),
                    &bytes(&vector["synthetic"]["masterKey"]),
                    &nonce,
                )
                .unwrap();
                assert_eq!(sealed[NONCE_BYTES..], bytes(&envelope["ciphertext"]));
            }
        }
    }
}

pub const IDENTITY_PROOF_PROTOCOL: &str = "palladin.shared-unlock.identity-proof.v2";
const IDENTITY_PROOF_SUITE: &str = "palladin-ed25519-mldsa65-v1";
pub const IDENTITY_PROOF_CONTEXT: &str = "PLDNV2SIG:SHARED-UNLOCK-PROOF:";
const IDENTITY_PROOF_FIELDS: [&str; 5] = [
    "operationId",
    "challenge",
    "transcriptHash",
    "issuedAtMs",
    "expiresAtMs",
];

/// The single rejection of a shared-unlock Identity proof.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IdentityProofRejected;

/// Validates a shared-unlock Identity proof context; every failure is the one rejection.
pub fn validate_identity_proof_context(value: &Value) -> Result<(), IdentityProofRejected> {
    let context = exact_object(value, &IDENTITY_PROOF_FIELDS).map_err(|_| IdentityProofRejected)?;
    let operation = context
        .get("operationId")
        .and_then(Value::as_str)
        .ok_or(IdentityProofRejected)?;
    let lowercase_uuid = operation.len() == 36
        && operation
            .bytes()
            .enumerate()
            .all(|(index, byte)| match index {
                8 | 13 | 18 | 23 => byte == b'-',
                _ => byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte),
            });
    if !lowercase_uuid || operation == "00000000-0000-0000-0000-000000000000" {
        return Err(IdentityProofRejected);
    }
    let issued = context
        .get("issuedAtMs")
        .and_then(safe_integer)
        .ok_or(IdentityProofRejected)?;
    let expires = context
        .get("expiresAtMs")
        .and_then(safe_integer)
        .ok_or(IdentityProofRejected)?;
    if issued <= 0 || expires <= issued || expires - issued > 30_000 {
        return Err(IdentityProofRejected);
    }
    fixed_bytes(context.get("challenge"), 32, "shape").map_err(|_| IdentityProofRejected)?;
    fixed_bytes(context.get("transcriptHash"), 32, "shape").map_err(|_| IdentityProofRejected)?;
    Ok(())
}

/// `encodeSharedUnlockIdentityProof`: the context prefix and length-prefixed proof fields.
pub fn identity_proof(
    context: &Value,
    recipient_proof_public_key: &Value,
    purpose: &Value,
) -> Result<Vec<u8>, IdentityProofRejected> {
    validate_identity_proof_context(context)?;
    fixed_bytes(Some(recipient_proof_public_key), 1984, "shape")
        .map_err(|_| IdentityProofRejected)?;
    let purpose = purpose
        .as_str()
        .filter(|purpose| matches!(*purpose, "consume" | "commit"))
        .ok_or(IdentityProofRejected)?;
    let parts = [
        IDENTITY_PROOF_PROTOCOL.to_owned(),
        IDENTITY_PROOF_SUITE.to_owned(),
        purpose.to_owned(),
        field_text(&context["operationId"]),
        field_text(&context["challenge"]),
        field_text(&context["transcriptHash"]),
        field_text(recipient_proof_public_key),
        field_text(&context["issuedAtMs"]),
        field_text(&context["expiresAtMs"]),
    ];
    let mut output = IDENTITY_PROOF_CONTEXT.as_bytes().to_vec();
    for part in parts {
        output.extend_from_slice(&u32::try_from(part.len()).unwrap_or(u32::MAX).to_be_bytes());
        output.extend_from_slice(part.as_bytes());
    }
    Ok(output)
}
