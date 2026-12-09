//! The encrypted Member search index cache. The opened bundle stays an opaque Rust object, so
//! reused chunk ciphertext never round-trips through Dart.

use flutter_rust_bridge::frb;
use palladin_crypto::member_search_index::{
    self as index, MemberSearchIndexBinding, MemberSearchIndexBundle, MemberSearchIndexError,
};
use zeroize::Zeroizing;

use super::error::{CryptoResult, PalladinCryptoException};
use super::handle::SecretKeyHandle;
use palladin_crypto::key_handle::KeyKind;

fn index_error(error_value: MemberSearchIndexError) -> PalladinCryptoException {
    PalladinCryptoException::new("MemberSearchIndexError", error_value)
}

/// An opened or sealed index; holds no key.
#[frb(opaque)]
pub struct MemberSearchIndex(MemberSearchIndexBundle);

impl MemberSearchIndex {
    #[frb(sync, getter)]
    pub fn encoded(&self) -> String {
        self.0.encoded().to_owned()
    }

    /// The rows as one JSON array, in bucket order.
    #[frb(sync)]
    pub fn rows_json(&self) -> String {
        serde_json::Value::from(self.0.rows().to_vec()).to_string()
    }
}

/// `scope` is the access context JSON without `issuedAt` and `notAfter`; `access_context` the
/// complete one.
pub struct MemberSearchIndexStream {
    pub scope: String,
    /// Decimal text, as the sync cursor stores it.
    pub sequence: String,
    pub access_context: String,
}

fn binding(stream: &MemberSearchIndexStream) -> MemberSearchIndexBinding<'_> {
    MemberSearchIndexBinding {
        scope: &stream.scope,
        sequence: &stream.sequence,
        access_context: &stream.access_context,
    }
}

#[frb(sync)]
pub fn seal_member_search_index(
    rows_json: String,
    stream: MemberSearchIndexStream,
    vault_key: &SecretKeyHandle,
) -> CryptoResult<MemberSearchIndex> {
    seal(rows_json, &stream, vault_key, None)
}

/// Seals while reusing the authenticated chunks of `previous` whose plaintext is unchanged.
#[frb(sync)]
pub fn reseal_member_search_index(
    rows_json: String,
    stream: MemberSearchIndexStream,
    vault_key: &SecretKeyHandle,
    previous: &MemberSearchIndex,
) -> CryptoResult<MemberSearchIndex> {
    seal(rows_json, &stream, vault_key, Some(previous))
}

fn seal(
    rows_json: String,
    stream: &MemberSearchIndexStream,
    vault_key: &SecretKeyHandle,
    previous: Option<&MemberSearchIndex>,
) -> CryptoResult<MemberSearchIndex> {
    let rows_json = Zeroizing::new(rows_json);
    let vault_key = vault_key.bytes(&[KeyKind::VaultKey])?;
    index::seal(
        &rows_json,
        &binding(stream),
        vault_key,
        previous.map(|value| &value.0),
    )
    .map(MemberSearchIndex)
    .map_err(index_error)
}

/// `None` when the scope or key changed and a full seal is needed.
#[frb(sync)]
pub fn rebind_member_search_index(
    previous: &MemberSearchIndex,
    stream: MemberSearchIndexStream,
    vault_key: &SecretKeyHandle,
) -> CryptoResult<Option<MemberSearchIndex>> {
    let vault_key = vault_key.bytes(&[KeyKind::VaultKey])?;
    index::rebind(&previous.0, &binding(&stream), vault_key)
        .map(|bundle| bundle.map(MemberSearchIndex))
        .map_err(index_error)
}

#[frb(sync)]
pub fn open_member_search_index(
    encoded: String,
    stream: MemberSearchIndexStream,
    vault_key: &SecretKeyHandle,
) -> CryptoResult<MemberSearchIndex> {
    let vault_key = vault_key.bytes(&[KeyKind::VaultKey])?;
    index::open(&encoded, &binding(&stream), vault_key)
        .map(MemberSearchIndex)
        .map_err(index_error)
}
