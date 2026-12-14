//! Extension connect v1: the panel seals the MasterKey (as a handle) and the Account Secret; the
//! extension's one-time X-Wing seed stays in the core and the opened MasterKey leaves as a handle.

use palladin_crypto::extension_connect;
use palladin_crypto::key_handle::KeyKind;
use palladin_crypto_primitives::{rng, xwing};
use wasm_bindgen::prelude::*;
use zeroize::Zeroizing;

use crate::error;
use crate::handle::SecretKeyHandle;
use crate::protocol::json;

fn connect_error(code: extension_connect::Code) -> JsError {
    error("ExtensionConnectError", code)
}

#[wasm_bindgen(js_name = extensionConnectParseMessage)]
pub fn extension_connect_parse_message(kind: &str, message_json: &str) -> Result<(), JsError> {
    extension_connect::parse_message(kind, &json(message_json)).map_err(connect_error)
}

/// The `offer.envelope` JSON sealed with fresh randomness.
#[wasm_bindgen(js_name = extensionConnectSealMaterial)]
pub fn extension_connect_seal_material(
    authority_json: &str,
    request_json: &str,
    issued_json: &str,
    master_key: &SecretKeyHandle,
    account_secret: &[u8],
) -> Result<String, JsError> {
    extension_connect::seal_material(
        &json(authority_json),
        &json(request_json),
        &json(issued_json),
        master_key.bytes(&[KeyKind::MasterKey])?,
        account_secret,
    )
    .map(|envelope| envelope.to_string())
    .map_err(connect_error)
}

/// The member private key of Identity's bound key context, unwrapped with the opened MasterKey.
#[wasm_bindgen(js_name = extensionConnectVerifyRedeem)]
pub fn extension_connect_verify_redeem(
    context_json: &str,
    response_json: &str,
    master_key: &SecretKeyHandle,
) -> Result<SecretKeyHandle, JsError> {
    let member_key = extension_connect::verify_redeem(
        &json(context_json),
        &json(response_json),
        master_key.bytes(&[KeyKind::MasterKey])?,
    )
    .map_err(connect_error)?;
    SecretKeyHandle::wrap(KeyKind::MemberPrivateKey, member_key)
}

/// The extension's one-time X-Wing key and connect nonce for one request; the seed is consumed by
/// `open` (or zeroed by `free()`).
#[wasm_bindgen]
pub struct ExtensionConnectRecipientKeys {
    seed: Option<Zeroizing<Vec<u8>>>,
    public_key: String,
    connect_nonce: String,
}

impl ExtensionConnectRecipientKeys {
    fn from_parts(seed: Zeroizing<Vec<u8>>, connect_nonce: String) -> Result<Self, JsError> {
        let public_key = xwing::XWingKeyPair::from_seed(&seed)
            .map_err(|_| connect_error("shape"))?
            .public_key()
            .to_vec();
        Ok(Self {
            seed: Some(seed),
            public_key: palladin_crypto::encoding::to_base64_url(&public_key),
            connect_nonce,
        })
    }
}

#[wasm_bindgen]
impl ExtensionConnectRecipientKeys {
    pub fn generate() -> Result<ExtensionConnectRecipientKeys, JsError> {
        let unavailable = |_| error("Error", "randomness unavailable");
        let seed = rng::array::<32>().map_err(unavailable)?;
        let nonce = rng::array::<32>().map_err(unavailable)?;
        Self::from_parts(
            Zeroizing::new(seed.to_vec()),
            palladin_crypto::encoding::to_base64_url(nonce.as_slice()),
        )
    }

    /// Only to reproduce the shared protocol vectors.
    #[cfg(feature = "test-vectors")]
    #[wasm_bindgen(js_name = fromSeed)]
    pub fn from_seed(
        seed: Vec<u8>,
        connect_nonce: String,
    ) -> Result<ExtensionConnectRecipientKeys, JsError> {
        Self::from_parts(Zeroizing::new(seed), connect_nonce)
    }

    /// Base64url X-Wing public key.
    #[wasm_bindgen(getter, js_name = publicKey)]
    #[must_use]
    pub fn public_key(&self) -> String {
        self.public_key.clone()
    }

    /// Base64url 32-byte connect nonce.
    #[wasm_bindgen(getter, js_name = connectNonce)]
    #[must_use]
    pub fn connect_nonce(&self) -> String {
        self.connect_nonce.clone()
    }

    /// Checks and opens an `offer`; the seed is consumed whether or not it opens.
    pub fn open(
        &mut self,
        offer_json: &str,
        expected_json: &str,
    ) -> Result<ExtensionConnectOpened, JsError> {
        let seed = self.seed.take().ok_or_else(|| connect_error("cancelled"))?;
        let opened = extension_connect::open_offer(
            &seed,
            &self.connect_nonce,
            &json(offer_json),
            &json(expected_json),
        )
        .map_err(connect_error)?;
        Ok(ExtensionConnectOpened {
            context_json: opened.context.to_string(),
            grant_secret: Zeroizing::new(palladin_crypto::encoding::to_base64_url(
                &opened.grant_secret,
            )),
            account_secret: opened.account_secret,
            master_key: Some(SecretKeyHandle::wrap(
                KeyKind::MasterKey,
                opened.master_key,
            )?),
        })
    }
}

/// An opened offer: the MasterKey is a handle taken once; the grant secret (for the redeem
/// request) and the Account Secret (for the browser device wrapper) are the caller's to wipe.
#[wasm_bindgen]
pub struct ExtensionConnectOpened {
    context_json: String,
    grant_secret: Zeroizing<String>,
    account_secret: Zeroizing<Vec<u8>>,
    master_key: Option<SecretKeyHandle>,
}

#[wasm_bindgen]
impl ExtensionConnectOpened {
    #[wasm_bindgen(getter, js_name = contextJson)]
    #[must_use]
    pub fn context_json(&self) -> String {
        self.context_json.clone()
    }

    /// Canonical base64url grant secret.
    #[wasm_bindgen(getter, js_name = grantSecret)]
    #[must_use]
    pub fn grant_secret(&self) -> String {
        self.grant_secret.to_string()
    }

    #[wasm_bindgen(getter, js_name = accountSecret)]
    #[must_use]
    pub fn account_secret(&self) -> Vec<u8> {
        self.account_secret.to_vec()
    }

    #[wasm_bindgen(js_name = takeMasterKey)]
    pub fn take_master_key(&mut self) -> Result<SecretKeyHandle, JsError> {
        self.master_key
            .take()
            .ok_or_else(|| connect_error("cancelled"))
    }
}
