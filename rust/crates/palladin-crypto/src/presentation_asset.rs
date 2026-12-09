//! Encrypted Vault and Entry icons: the `PLDNV2AS` container shared by web and mobile.
//!
//! `magic(8) || version(1) || protocol(2) || suite(1) || target || media || reserved(0) ||
//! keyVersion(u32) || memberKeyGeneration(u32) || assetId(16) || entryId(16 or zeros) ||
//! nonce(24) || XChaCha20-Poly1305(icon)`, big-endian `u16` unless noted. The key is the
//! `encrypted-asset` Vault projection key of the Vault key (Vault icon) or Entry DEK (Entry
//! icon). The `PLDNV2AA` AAD binds organization, Vault, asset, target, Entry, media type and both
//! versions, so the header's media type is authenticated; the caller's expected media type is
//! only a consistency check against REST metadata.

use palladin_crypto_primitives::{aead, rng};
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::vault_v2::{self, HkdfContext};

pub const MAXIMUM_PLAINTEXT_BYTES: usize = 2 * 1024 * 1024;
pub const HEADER_BYTES: usize = 84;
const TAG_BYTES: usize = 16;
pub const MAXIMUM_CONTAINER_BYTES: usize = MAXIMUM_PLAINTEXT_BYTES + HEADER_BYTES + TAG_BYTES;
const NONCE_BYTES: usize = 24;
const CONTAINER_MAGIC: &[u8; 8] = b"PLDNV2AS";
const AAD_MAGIC: &[u8; 8] = b"PLDNV2AA";
const ENCRYPTED_ASSET_PURPOSE: u16 = 5;
const PNG_SIGNATURE: [u8; 8] = [137, 80, 78, 71, 13, 10, 26, 10];

#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum PresentationAssetError {
    #[error("Icon exceeds size limit")]
    TooLarge,
    #[error("Icon content does not match its media type")]
    UnsupportedFormat,
    #[error("Icon image is corrupt")]
    Corrupt,
    #[error("Invalid encrypted asset container")]
    InvalidContainer,
    #[error("Encrypted asset scope mismatch")]
    ScopeMismatch,
    #[error("Invalid encrypted asset scope")]
    InvalidScope,
    #[error("Encrypted asset authentication failed")]
    AuthenticationFailed,
    #[error("Randomness unavailable")]
    RandomUnavailable,
}

impl PresentationAssetError {
    #[must_use]
    pub fn code(self) -> &'static str {
        match self {
            Self::TooLarge => "too-large",
            Self::UnsupportedFormat => "unsupported-format",
            Self::Corrupt => "corrupt",
            Self::InvalidContainer => "invalid-container",
            Self::ScopeMismatch => "scope-mismatch",
            Self::InvalidScope => "invalid-scope",
            Self::AuthenticationFailed => "authentication-failed",
            Self::RandomUnavailable => "random-unavailable",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AssetMediaType {
    Jpeg = 1,
    Png = 2,
    Webp = 3,
}

impl AssetMediaType {
    #[must_use]
    pub fn from_mime(value: &str) -> Option<Self> {
        match value {
            "image/jpeg" => Some(Self::Jpeg),
            "image/png" => Some(Self::Png),
            "image/webp" => Some(Self::Webp),
            _ => None,
        }
    }

    #[must_use]
    pub fn mime(self) -> &'static str {
        match self {
            Self::Jpeg => "image/jpeg",
            Self::Png => "image/png",
            Self::Webp => "image/webp",
        }
    }

    #[must_use]
    pub fn id(self) -> u16 {
        self as u16
    }

    #[must_use]
    pub fn from_id(id: u16) -> Option<Self> {
        match id {
            1 => Some(Self::Jpeg),
            2 => Some(Self::Png),
            3 => Some(Self::Webp),
            _ => None,
        }
    }
}

/// The resource an icon belongs to, taken from the authenticated request context. A Vault icon
/// (target 1) has no Entry; an Entry icon (target 2) has one.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AssetScope {
    pub organization_id: [u8; 16],
    pub vault_id: [u8; 16],
    pub asset_id: [u8; 16],
    pub entry_id: Option<[u8; 16]>,
    pub key_version: u32,
    pub member_key_generation: u32,
}

impl AssetScope {
    #[must_use]
    pub fn target(&self) -> u16 {
        if self.entry_id.is_some() { 2 } else { 1 }
    }

    fn entry_bytes(&self) -> [u8; 16] {
        self.entry_id.unwrap_or([0; 16])
    }
}

impl AssetScope {
    /// The facade scope object: canonical lower-case UUIDs, `target` 1 or 2 matching the
    /// presence of `entryId`, and `u32` versions.
    pub fn from_json(value: &serde_json::Value) -> Result<Self, PresentationAssetError> {
        let uuid = |key: &str| {
            value
                .get(key)
                .and_then(serde_json::Value::as_str)
                .and_then(|text| crate::account_kdf::canonical_uuid_bytes(text).ok())
                .ok_or(PresentationAssetError::InvalidScope)
        };
        let version = |key: &str| {
            value
                .get(key)
                .and_then(serde_json::Value::as_u64)
                .and_then(|number| u32::try_from(number).ok())
                .ok_or(PresentationAssetError::InvalidScope)
        };
        let entry_id = crate::js_value::defined(value.get("entryId"))
            .filter(|entry| !entry.is_null() && entry.as_str() != Some(""))
            .map(|_| uuid("entryId"))
            .transpose()?;
        let target = value.get("target").and_then(serde_json::Value::as_u64);
        if target != Some(if entry_id.is_some() { 2 } else { 1 }) {
            return Err(PresentationAssetError::InvalidScope);
        }
        Ok(Self {
            organization_id: uuid("organizationId")?,
            vault_id: uuid("vaultId")?,
            asset_id: uuid("assetId")?,
            entry_id,
            key_version: version("keyVersion")?,
            member_key_generation: version("memberKeyGeneration")?,
        })
    }
}

pub struct OpenedAsset {
    pub bytes: Zeroizing<Vec<u8>>,
    pub media_type: AssetMediaType,
}

/// The media type whose leading signature the icon carries.
pub fn detect_media_type(bytes: &[u8]) -> Result<AssetMediaType, PresentationAssetError> {
    check_size(bytes)?;
    if bytes.len() >= 24 && bytes.starts_with(&PNG_SIGNATURE) {
        Ok(AssetMediaType::Png)
    } else if bytes.len() >= 4 && bytes.starts_with(&[0xff, 0xd8]) {
        Ok(AssetMediaType::Jpeg)
    } else if bytes.len() >= 30 && bytes.starts_with(b"RIFF") && &bytes[8..12] == b"WEBP" {
        Ok(AssetMediaType::Webp)
    } else {
        Err(PresentationAssetError::UnsupportedFormat)
    }
}

/// Size, signature and structural end of the icon (PNG `IEND`, JPEG `EOI`, WebP RIFF length).
/// Pixel dimensions need an image decoder and stay with the clients.
pub fn validate_presentation_asset(
    bytes: &[u8],
    media_type: AssetMediaType,
) -> Result<(), PresentationAssetError> {
    if detect_media_type(bytes)? != media_type {
        return Err(PresentationAssetError::UnsupportedFormat);
    }
    let length = bytes.len();
    let complete = match media_type {
        AssetMediaType::Png => {
            bytes[length - 12..length - 8] == [0; 4] && &bytes[length - 8..length - 4] == b"IEND"
        }
        AssetMediaType::Jpeg => bytes[length - 2..] == [0xff, 0xd9],
        AssetMediaType::Webp => {
            let declared = u32::from_le_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]);
            usize::try_from(declared).is_ok_and(|declared| declared.checked_add(8) == Some(length))
        }
    };
    if complete {
        Ok(())
    } else {
        Err(PresentationAssetError::Corrupt)
    }
}

/// Encrypts an icon under the projection key of `base_key` (Vault key or Entry DEK).
pub fn seal_presentation_asset(
    plaintext: &[u8],
    media_type: AssetMediaType,
    scope: &AssetScope,
    base_key: &[u8],
) -> Result<Vec<u8>, PresentationAssetError> {
    let nonce =
        rng::array::<NONCE_BYTES>().map_err(|_| PresentationAssetError::RandomUnavailable)?;
    seal_with(plaintext, media_type, scope, base_key, &nonce)
}

/// `seal_presentation_asset` with an explicit nonce, only to reproduce shared vectors.
#[cfg(feature = "test-vectors")]
pub fn seal_presentation_asset_with_nonce(
    plaintext: &[u8],
    media_type: AssetMediaType,
    scope: &AssetScope,
    base_key: &[u8],
    nonce: &[u8; NONCE_BYTES],
) -> Result<Vec<u8>, PresentationAssetError> {
    seal_with(plaintext, media_type, scope, base_key, nonce)
}

fn seal_with(
    plaintext: &[u8],
    media_type: AssetMediaType,
    scope: &AssetScope,
    base_key: &[u8],
    nonce: &[u8; NONCE_BYTES],
) -> Result<Vec<u8>, PresentationAssetError> {
    validate_presentation_asset(plaintext, media_type)?;
    let key = projection_key(scope, base_key)?;
    let ciphertext = aead::xchacha20poly1305_seal(
        key.expose_for_crypto_operation(),
        nonce,
        plaintext,
        &aad(scope, media_type),
    )
    .map_err(|_| PresentationAssetError::InvalidScope)?;
    let mut container = Vec::with_capacity(HEADER_BYTES + ciphertext.len());
    container.extend_from_slice(CONTAINER_MAGIC);
    for value in [
        1,
        vault_v2::PROTOCOL_VERSION,
        vault_v2::ALGORITHM_SUITE,
        scope.target(),
        media_type.id(),
        0,
    ] {
        container.extend_from_slice(&value.to_be_bytes());
    }
    container.extend_from_slice(&scope.key_version.to_be_bytes());
    container.extend_from_slice(&scope.member_key_generation.to_be_bytes());
    container.extend_from_slice(&scope.asset_id);
    container.extend_from_slice(&scope.entry_bytes());
    container.extend_from_slice(nonce);
    container.extend_from_slice(&ciphertext);
    Ok(container)
}

/// Opens a container for the expected scope. Every header field is compared with `scope`
/// (never with the container itself); `expected_media_type`, when the caller knows it from REST
/// metadata, must equal the authenticated header media type.
pub fn open_presentation_asset(
    container: &[u8],
    scope: &AssetScope,
    base_key: &[u8],
    expected_media_type: Option<AssetMediaType>,
) -> Result<OpenedAsset, PresentationAssetError> {
    if container.len() > MAXIMUM_CONTAINER_BYTES {
        return Err(PresentationAssetError::TooLarge);
    }
    if container.len() <= HEADER_BYTES + TAG_BYTES || !container.starts_with(CONTAINER_MAGIC) {
        return Err(PresentationAssetError::InvalidContainer);
    }
    let u16_at = |offset: usize| u16::from_be_bytes([container[offset], container[offset + 1]]);
    let u32_at = |offset: usize| {
        u32::from_be_bytes([
            container[offset],
            container[offset + 1],
            container[offset + 2],
            container[offset + 3],
        ])
    };
    if u16_at(8) != 1
        || u16_at(10) != vault_v2::PROTOCOL_VERSION
        || u16_at(12) != vault_v2::ALGORITHM_SUITE
        || u16_at(18) != 0
        || !matches!(u16_at(14), 1 | 2)
    {
        return Err(PresentationAssetError::InvalidContainer);
    }
    let media_type =
        AssetMediaType::from_id(u16_at(16)).ok_or(PresentationAssetError::InvalidContainer)?;
    if u16_at(14) != scope.target()
        || u32_at(20) != scope.key_version
        || u32_at(24) != scope.member_key_generation
        || container[28..44] != scope.asset_id
        || container[44..60] != scope.entry_bytes()
        || expected_media_type.is_some_and(|expected| expected != media_type)
    {
        return Err(PresentationAssetError::ScopeMismatch);
    }
    let key = projection_key(scope, base_key)?;
    let bytes = aead::xchacha20poly1305_open(
        key.expose_for_crypto_operation(),
        &container[60..HEADER_BYTES],
        &container[HEADER_BYTES..],
        &aad(scope, media_type),
    )
    .map(Zeroizing::new)
    .map_err(|_| PresentationAssetError::AuthenticationFailed)?;
    validate_presentation_asset(&bytes, media_type)?;
    Ok(OpenedAsset { bytes, media_type })
}

fn check_size(bytes: &[u8]) -> Result<(), PresentationAssetError> {
    if bytes.is_empty() || bytes.len() > MAXIMUM_PLAINTEXT_BYTES {
        Err(PresentationAssetError::TooLarge)
    } else {
        Ok(())
    }
}

fn projection_key(
    scope: &AssetScope,
    base_key: &[u8],
) -> Result<vault_v2::SecretBytes, PresentationAssetError> {
    vault_v2::derive_projection_key(
        base_key,
        HkdfContext {
            resource_kind: scope.target(),
            organization_id: Uuid::from_bytes(scope.organization_id),
            vault_id: Uuid::from_bytes(scope.vault_id),
            entry_id: scope.entry_id.map(Uuid::from_bytes),
            key_version: scope.key_version,
            member_key_generation: scope.member_key_generation,
            purpose_id: ENCRYPTED_ASSET_PURPOSE,
        },
    )
    .map_err(|_| PresentationAssetError::InvalidScope)
}

fn aad(scope: &AssetScope, media_type: AssetMediaType) -> Vec<u8> {
    let mut aad = Vec::with_capacity(84);
    aad.extend_from_slice(AAD_MAGIC);
    aad.extend_from_slice(&1_u16.to_be_bytes());
    aad.extend_from_slice(&scope.organization_id);
    aad.extend_from_slice(&scope.vault_id);
    aad.extend_from_slice(&scope.asset_id);
    aad.extend_from_slice(&scope.target().to_be_bytes());
    aad.extend_from_slice(&scope.entry_bytes());
    aad.extend_from_slice(&media_type.id().to_be_bytes());
    aad.extend_from_slice(&scope.key_version.to_be_bytes());
    aad.extend_from_slice(&scope.member_key_generation.to_be_bytes());
    aad
}

#[cfg(test)]
mod tests {
    use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
    use serde_json::Value;

    use super::*;

    fn vectors() -> Value {
        serde_json::from_str(include_str!(
            "../../../../vectors/local/presentation-asset-v1/vectors.json"
        ))
        .unwrap()
    }

    fn bytes(value: &Value) -> Vec<u8> {
        URL_SAFE_NO_PAD.decode(value.as_str().unwrap()).unwrap()
    }

    fn uuid(value: &Value) -> [u8; 16] {
        *Uuid::parse_str(value.as_str().unwrap()).unwrap().as_bytes()
    }

    fn scope(value: &Value) -> AssetScope {
        AssetScope {
            organization_id: uuid(&value["organizationId"]),
            vault_id: uuid(&value["vaultId"]),
            asset_id: uuid(&value["assetId"]),
            entry_id: value.get("entryId").map(uuid),
            key_version: value["keyVersion"].as_u64().unwrap() as u32,
            member_key_generation: value["memberKeyGeneration"].as_u64().unwrap() as u32,
        }
    }

    #[test]
    fn opens_independent_vectors_and_rejects_negatives() {
        let document = vectors();
        let base_key = bytes(&document["baseKey"]);
        for vector in document["positive"].as_array().unwrap() {
            let media = AssetMediaType::from_mime(vector["mediaType"].as_str().unwrap()).unwrap();
            let opened = open_presentation_asset(
                &bytes(&vector["container"]),
                &scope(&vector["scope"]),
                &base_key,
                Some(media),
            )
            .unwrap();
            assert_eq!(*opened.bytes, bytes(&vector["plaintext"]));
            assert_eq!(opened.media_type, media);
        }
        for vector in document["negative"].as_array().unwrap() {
            let error = open_presentation_asset(
                &bytes(&vector["container"]),
                &scope(&vector["scope"]),
                &base_key,
                None,
            )
            .err()
            .unwrap();
            assert_eq!(error.code(), vector["expectedError"], "{}", vector["name"]);
        }
    }

    #[cfg(feature = "test-vectors")]
    #[test]
    fn seal_reproduces_independent_vectors() {
        let document = vectors();
        let base_key = bytes(&document["baseKey"]);
        for vector in document["positive"].as_array().unwrap() {
            let nonce: [u8; NONCE_BYTES] = bytes(&vector["nonce"]).try_into().unwrap();
            let sealed = seal_presentation_asset_with_nonce(
                &bytes(&vector["plaintext"]),
                AssetMediaType::from_mime(vector["mediaType"].as_str().unwrap()).unwrap(),
                &scope(&vector["scope"]),
                &base_key,
                &nonce,
            )
            .unwrap();
            assert_eq!(sealed, bytes(&vector["container"]));
        }
    }

    #[test]
    fn rejects_media_type_that_disagrees_with_the_authenticated_header() {
        let document = vectors();
        let vector = &document["positive"][0];
        let error = open_presentation_asset(
            &bytes(&vector["container"]),
            &scope(&vector["scope"]),
            &bytes(&document["baseKey"]),
            Some(AssetMediaType::Jpeg),
        )
        .err();
        assert_eq!(error, Some(PresentationAssetError::ScopeMismatch));
    }

    #[test]
    fn container_limit_admits_the_largest_icon() {
        let mut jpeg = vec![0_u8; MAXIMUM_PLAINTEXT_BYTES];
        jpeg[..2].copy_from_slice(&[0xff, 0xd8]);
        jpeg[MAXIMUM_PLAINTEXT_BYTES - 2..].copy_from_slice(&[0xff, 0xd9]);
        let document = vectors();
        let scope = scope(&document["positive"][1]["scope"]);
        let base_key = bytes(&document["baseKey"]);
        let sealed =
            seal_presentation_asset(&jpeg, AssetMediaType::Jpeg, &scope, &base_key).unwrap();
        assert_eq!(sealed.len(), MAXIMUM_CONTAINER_BYTES);
        let opened = open_presentation_asset(&sealed, &scope, &base_key, None).unwrap();
        assert_eq!(opened.bytes.len(), MAXIMUM_PLAINTEXT_BYTES);
        let mut oversized = sealed;
        oversized.push(0);
        assert_eq!(
            open_presentation_asset(&oversized, &scope, &base_key, None).err(),
            Some(PresentationAssetError::TooLarge)
        );
        jpeg.push(0xd9);
        assert_eq!(
            seal_presentation_asset(&jpeg, AssetMediaType::Jpeg, &scope, &base_key).err(),
            Some(PresentationAssetError::TooLarge)
        );
    }

    #[test]
    fn validates_signatures_and_structural_ends() {
        let document = vectors();
        let png = bytes(&document["positive"][0]["plaintext"]);
        let jpeg = bytes(&document["positive"][1]["plaintext"]);
        let webp = bytes(&document["positive"][2]["plaintext"]);
        assert!(validate_presentation_asset(&png, AssetMediaType::Png).is_ok());
        assert!(validate_presentation_asset(&jpeg, AssetMediaType::Jpeg).is_ok());
        assert!(validate_presentation_asset(&webp, AssetMediaType::Webp).is_ok());
        assert_eq!(
            validate_presentation_asset(&png, AssetMediaType::Jpeg),
            Err(PresentationAssetError::UnsupportedFormat)
        );
        assert_eq!(
            validate_presentation_asset(&[], AssetMediaType::Png),
            Err(PresentationAssetError::TooLarge)
        );
        let corrupt = |mut value: Vec<u8>, media| {
            value.push(0);
            validate_presentation_asset(&value, media)
        };
        assert_eq!(
            corrupt(png, AssetMediaType::Png),
            Err(PresentationAssetError::Corrupt)
        );
        assert_eq!(
            corrupt(jpeg, AssetMediaType::Jpeg),
            Err(PresentationAssetError::Corrupt)
        );
        assert_eq!(
            corrupt(webp, AssetMediaType::Webp),
            Err(PresentationAssetError::Corrupt)
        );
    }
}
