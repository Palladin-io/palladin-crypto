//! Encrypted Vault and Entry icons. The scope crosses as JSON text; the opened icon returns as
//! `mediaTypeId(1) || icon`.

use palladin_crypto::presentation_asset::{
    self, AssetMediaType, AssetScope, PresentationAssetError,
};
use wasm_bindgen::prelude::*;

use crate::error;
use crate::handle::SecretKeyHandle;
use palladin_crypto::key_handle::KeyKind;

/// A Vault icon is sealed under the Vault key, an Entry icon under the Entry DEK.
const ASSET_KEY_KINDS: [KeyKind; 2] = [KeyKind::VaultKey, KeyKind::EntryKey];
use crate::protocol::json;

fn asset_error(code: PresentationAssetError) -> JsError {
    error("PresentationAssetError", code.code())
}

fn media(value: &str) -> Result<AssetMediaType, JsError> {
    AssetMediaType::from_mime(value)
        .ok_or_else(|| asset_error(PresentationAssetError::UnsupportedFormat))
}

#[wasm_bindgen(js_name = validatePresentationAsset)]
pub fn validate_presentation_asset(bytes: &[u8], media_type: &str) -> Result<(), JsError> {
    presentation_asset::validate_presentation_asset(bytes, media(media_type)?).map_err(asset_error)
}

#[wasm_bindgen(js_name = sealPresentationAsset)]
pub fn seal_presentation_asset(
    plaintext: &[u8],
    media_type: &str,
    scope_json: &str,
    base_key: &SecretKeyHandle,
) -> Result<Vec<u8>, JsError> {
    let scope = AssetScope::from_json(&json(scope_json)).map_err(asset_error)?;
    let base_key = base_key.bytes(&ASSET_KEY_KINDS)?;
    presentation_asset::seal_presentation_asset(plaintext, media(media_type)?, &scope, base_key)
        .map_err(asset_error)
}

#[wasm_bindgen(js_name = openPresentationAsset)]
pub fn open_presentation_asset(
    container: &[u8],
    scope_json: &str,
    base_key: &SecretKeyHandle,
    expected_media_type: Option<String>,
) -> Result<Vec<u8>, JsError> {
    let scope = AssetScope::from_json(&json(scope_json)).map_err(asset_error)?;
    let base_key = base_key.bytes(&ASSET_KEY_KINDS)?;
    let expected = expected_media_type.as_deref().map(media).transpose()?;
    let opened = presentation_asset::open_presentation_asset(container, &scope, base_key, expected)
        .map_err(asset_error)?;
    let mut output = Vec::with_capacity(1 + opened.bytes.len());
    output.push(opened.media_type.id() as u8);
    output.extend_from_slice(&opened.bytes);
    Ok(output)
}
