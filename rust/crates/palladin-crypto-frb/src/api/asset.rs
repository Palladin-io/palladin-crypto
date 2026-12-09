//! Encrypted presentation assets (Vault and Entry icons). The scope comes from authenticated
//! request state as the facade JSON object; media types cross as MIME text.

use flutter_rust_bridge::frb;
use palladin_crypto::presentation_asset::{
    self as asset, AssetMediaType, AssetScope, PresentationAssetError,
};
use zeroize::Zeroizing;

use super::error::{CryptoResult, PalladinCryptoException};
use super::protocol::json;

fn asset_error(error_value: PresentationAssetError) -> PalladinCryptoException {
    PalladinCryptoException::new("PresentationAssetError", error_value.code())
}

fn media(mime: &str) -> CryptoResult<AssetMediaType> {
    AssetMediaType::from_mime(mime)
        .ok_or_else(|| asset_error(PresentationAssetError::UnsupportedFormat))
}

fn scope(scope_json: &str) -> CryptoResult<AssetScope> {
    AssetScope::from_json(&json(scope_json)).map_err(asset_error)
}

/// The MIME type whose signature the image carries.
#[frb(sync)]
pub fn detect_presentation_asset_media_type(bytes: Vec<u8>) -> CryptoResult<String> {
    asset::detect_media_type(&bytes)
        .map(|media| media.mime().to_owned())
        .map_err(asset_error)
}

#[frb(sync)]
pub fn validate_presentation_asset(bytes: Vec<u8>, mime: String) -> CryptoResult<()> {
    asset::validate_presentation_asset(&bytes, media(&mime)?).map_err(asset_error)
}

#[frb(sync)]
pub fn seal_presentation_asset(
    plaintext: Vec<u8>,
    mime: String,
    scope_json: String,
    base_key: Vec<u8>,
) -> CryptoResult<Vec<u8>> {
    let base_key = Zeroizing::new(base_key);
    asset::seal_presentation_asset(&plaintext, media(&mime)?, &scope(&scope_json)?, &base_key)
        .map_err(asset_error)
}

pub struct OpenedPresentationAsset {
    pub bytes: Vec<u8>,
    pub mime: String,
}

#[frb(sync)]
pub fn open_presentation_asset(
    container: Vec<u8>,
    scope_json: String,
    base_key: Vec<u8>,
    expected_mime: Option<String>,
) -> CryptoResult<OpenedPresentationAsset> {
    let base_key = Zeroizing::new(base_key);
    let expected = expected_mime.as_deref().map(media).transpose()?;
    let opened =
        asset::open_presentation_asset(&container, &scope(&scope_json)?, &base_key, expected)
            .map_err(asset_error)?;
    Ok(OpenedPresentationAsset {
        bytes: opened.bytes.to_vec(),
        mime: opened.media_type.mime().to_owned(),
    })
}
