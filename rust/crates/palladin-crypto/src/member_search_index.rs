//! The mobile Member search index cache (`palladin.mobile.member-search-index.v1`): a local
//! ciphertext format under the Vault key, independent of the server's Entry envelopes.
//!
//! Rows are opaque JSON objects with a string `entryId`, spread over 16 buckets by
//! `sha256(entryId)[0] % 16`. Each bucket is one XChaCha20-Poly1305 chunk bound to the access
//! scope and bucket number; an encrypted manifest of chunk digests binds the stream sequence and
//! the full access context. Unchanged chunks are reused without re-encryption. The caller
//! supplies the authenticated stream state as the binding, never state read from the cache.

use base64::{Engine, engine::general_purpose::STANDARD};
use palladin_crypto_primitives::{aead, hash::sha256, kdf, rng};
use serde_json::Value;
use zeroize::Zeroizing;

const PURPOSE: &str = "palladin.mobile.member-search-index.v1";
const BUCKET_COUNT: usize = 16;
const MAXIMUM_CHUNK_BYTES: usize = 4 * 1024 * 1024;
const MAXIMUM_MANIFEST_BYTES: usize = 4096;
pub const MAXIMUM_ENCODED_BYTES: usize = 90 * 1024 * 1024;
pub const MAXIMUM_INDEXED_ENTRIES: usize = 20_000;
const NONCE_BYTES: usize = 24;
const SEALED_OVERHEAD: usize = NONCE_BYTES + 16;

#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum MemberSearchIndexError {
    #[error("invalid Member search index")]
    InvalidIndex,
}

use MemberSearchIndexError::InvalidIndex;

/// The authenticated stream state the index is bound to.
pub struct MemberSearchIndexBinding<'a> {
    /// JSON text of the access context without `issuedAt` and `notAfter`; binds the chunks.
    pub scope: &'a str,
    /// The stream sequence as the mobile cache state holds it (decimal text); bound as a
    /// JSON string, byte-compatible with existing caches.
    pub sequence: &'a str,
    /// JSON text of the full access context; binds the manifest.
    pub access_context: &'a str,
}

/// An opened or sealed index: the encoded cache, its rows and the authenticated ciphertext that
/// later seals reuse. Holds no key.
#[derive(Clone)]
pub struct MemberSearchIndexBundle {
    encoded: String,
    rows: Vec<Value>,
    scope: String,
    key_identity: String,
    chunks: Vec<String>,
    hashes: Vec<String>,
    manifest_aad: String,
    manifest_json: String,
}

impl MemberSearchIndexBundle {
    #[must_use]
    pub fn encoded(&self) -> &str {
        &self.encoded
    }

    /// Rows in bucket order (sealed bundles: the rows as given).
    #[must_use]
    pub fn rows(&self) -> &[Value] {
        &self.rows
    }
}

/// Encrypts `rows` (a JSON array of objects with unique string `entryId`s), reusing chunks of
/// `previous` whose plaintext is unchanged under the same scope and key.
pub fn seal(
    rows_json: &str,
    binding: &MemberSearchIndexBinding<'_>,
    vault_key: &[u8],
    previous: Option<&MemberSearchIndexBundle>,
) -> Result<MemberSearchIndexBundle, MemberSearchIndexError> {
    check_key(vault_key)?;
    let manifest_aad = manifest_aad(binding)?;
    check_scope(binding.scope)?;
    let rows: Vec<Value> = serde_json::from_str(rows_json).map_err(|_| InvalidIndex)?;
    if rows.len() > MAXIMUM_INDEXED_ENTRIES {
        return Err(InvalidIndex);
    }
    let identity = key_identity(vault_key)?;
    let reusable = previous
        .filter(|previous| previous.scope == binding.scope && previous.key_identity == identity);
    let mut buckets: Vec<Vec<&Value>> = vec![Vec::new(); BUCKET_COUNT];
    let mut ids = std::collections::HashSet::new();
    for row in &rows {
        let id = entry_id(row)?;
        if !ids.insert(id) {
            return Err(InvalidIndex);
        }
        buckets[bucket(id)].push(row);
    }
    let mut chunks = Vec::with_capacity(BUCKET_COUNT);
    let mut hashes = Vec::with_capacity(BUCKET_COUNT);
    for (index, bucket_rows) in buckets.iter_mut().enumerate() {
        bucket_rows.sort_by(|left, right| {
            let (left, right) = (entry_id(left).unwrap_or(""), entry_id(right).unwrap_or(""));
            left.encode_utf16().cmp(right.encode_utf16())
        });
        let plaintext = Zeroizing::new(serde_json::to_vec(&bucket_rows).map_err(|_| InvalidIndex)?);
        if plaintext.len() > MAXIMUM_CHUNK_BYTES {
            return Err(InvalidIndex);
        }
        let hash = hex::encode(sha256(&plaintext));
        let chunk = match reusable {
            Some(previous) if previous.hashes[index] == hash => previous.chunks[index].clone(),
            _ => encrypt(
                vault_key,
                &plaintext,
                &chunk_aad(binding.scope, index),
                "chunk",
            )?,
        };
        chunks.push(chunk);
        hashes.push(hash);
    }
    let manifest_json = manifest_json(chunks.iter().map(|chunk| ciphertext_digest(chunk)));
    let manifest = encrypt(
        vault_key,
        manifest_json.as_bytes(),
        &manifest_aad,
        "manifest",
    )?;
    let encoded = encode(&manifest, &chunks);
    if encoded.len() > MAXIMUM_ENCODED_BYTES {
        return Err(InvalidIndex);
    }
    Ok(MemberSearchIndexBundle {
        encoded,
        rows,
        scope: binding.scope.to_owned(),
        key_identity: identity,
        chunks,
        hashes,
        manifest_aad,
        manifest_json,
    })
}

/// Re-binds the manifest of `previous` to a new stream state without touching the chunks. The
/// caller must independently establish that the stream content is unchanged. `None` when the
/// scope or key differ and a full seal is needed.
pub fn rebind(
    previous: &MemberSearchIndexBundle,
    binding: &MemberSearchIndexBinding<'_>,
    vault_key: &[u8],
) -> Result<Option<MemberSearchIndexBundle>, MemberSearchIndexError> {
    check_key(vault_key)?;
    if previous.scope != binding.scope || previous.key_identity != key_identity(vault_key)? {
        return Ok(None);
    }
    let manifest_aad = manifest_aad(binding)?;
    if previous.manifest_aad == manifest_aad {
        return Ok(Some(previous.clone()));
    }
    let manifest = encrypt(
        vault_key,
        previous.manifest_json.as_bytes(),
        &manifest_aad,
        "manifest",
    )?;
    Ok(Some(MemberSearchIndexBundle {
        encoded: encode(&manifest, &previous.chunks),
        manifest_aad,
        ..previous.clone()
    }))
}

pub fn open(
    encoded: &str,
    binding: &MemberSearchIndexBinding<'_>,
    vault_key: &[u8],
) -> Result<MemberSearchIndexBundle, MemberSearchIndexError> {
    check_key(vault_key)?;
    if encoded.len() > MAXIMUM_ENCODED_BYTES {
        return Err(InvalidIndex);
    }
    check_scope(binding.scope)?;
    let manifest_aad = manifest_aad(binding)?;
    let value: Value = serde_json::from_str(encoded).map_err(|_| InvalidIndex)?;
    if value.get("version").and_then(Value::as_u64) != Some(1) {
        return Err(InvalidIndex);
    }
    let chunks = strings(value.get("chunks"))?;
    let manifest_text = value
        .get("manifest")
        .and_then(Value::as_str)
        .ok_or(InvalidIndex)?;
    let manifest = decrypt(
        vault_key,
        manifest_text,
        &manifest_aad,
        "manifest",
        MAXIMUM_MANIFEST_BYTES,
    )?;
    let manifest: Value = serde_json::from_slice(&manifest).map_err(|_| InvalidIndex)?;
    let digests = strings(manifest.get("digests"))?;
    let mut rows = Vec::new();
    let mut hashes = Vec::with_capacity(BUCKET_COUNT);
    let mut ids = std::collections::HashSet::new();
    for (index, chunk) in chunks.iter().enumerate() {
        if ciphertext_digest(chunk) != digests[index] {
            return Err(InvalidIndex);
        }
        let plaintext = decrypt(
            vault_key,
            chunk,
            &chunk_aad(binding.scope, index),
            "chunk",
            MAXIMUM_CHUNK_BYTES,
        )?;
        hashes.push(hex::encode(sha256(&plaintext)));
        let bucket_rows: Vec<Value> =
            serde_json::from_slice(&plaintext).map_err(|_| InvalidIndex)?;
        if rows.len() + bucket_rows.len() > MAXIMUM_INDEXED_ENTRIES {
            return Err(InvalidIndex);
        }
        for row in bucket_rows {
            let id = entry_id(&row)?;
            if bucket(id) != index || !ids.insert(id.to_owned()) {
                return Err(InvalidIndex);
            }
            rows.push(row);
        }
    }
    Ok(MemberSearchIndexBundle {
        encoded: encoded.to_owned(),
        rows,
        scope: binding.scope.to_owned(),
        key_identity: key_identity(vault_key)?,
        chunks,
        hashes,
        manifest_aad,
        manifest_json: manifest_json(digests.into_iter()),
    })
}

fn check_key(key: &[u8]) -> Result<(), MemberSearchIndexError> {
    if key.len() == 32 {
        Ok(())
    } else {
        Err(InvalidIndex)
    }
}

fn check_scope(scope: &str) -> Result<(), MemberSearchIndexError> {
    match serde_json::from_str::<Value>(scope) {
        Ok(Value::Object(_)) => Ok(()),
        _ => Err(InvalidIndex),
    }
}

/// The access context is embedded as given, so it must be exactly one JSON object.
fn manifest_aad(binding: &MemberSearchIndexBinding<'_>) -> Result<String, MemberSearchIndexError> {
    check_scope(binding.access_context)?;
    Ok(format!(
        "[\"{PURPOSE}\",\"manifest\",{},{}]",
        Value::from(binding.sequence),
        binding.access_context
    ))
}

fn chunk_aad(scope: &str, bucket: usize) -> String {
    serde_json::json!([PURPOSE, "chunk", scope, bucket]).to_string()
}

fn entry_id(row: &Value) -> Result<&str, MemberSearchIndexError> {
    row.get("entryId")
        .and_then(Value::as_str)
        .ok_or(InvalidIndex)
}

fn bucket(entry_id: &str) -> usize {
    usize::from(sha256(entry_id.as_bytes())[0]) % BUCKET_COUNT
}

fn strings(value: Option<&Value>) -> Result<Vec<String>, MemberSearchIndexError> {
    let items = value.and_then(Value::as_array).ok_or(InvalidIndex)?;
    if items.len() != BUCKET_COUNT {
        return Err(InvalidIndex);
    }
    items
        .iter()
        .map(|item| item.as_str().map(str::to_owned).ok_or(InvalidIndex))
        .collect()
}

fn ciphertext_digest(ciphertext: &str) -> String {
    hex::encode(sha256(ciphertext.as_bytes()))
}

fn manifest_json(digests: impl Iterator<Item = String>) -> String {
    serde_json::json!({ "digests": digests.collect::<Vec<_>>() }).to_string()
}

fn encode(manifest: &str, chunks: &[String]) -> String {
    serde_json::json!({ "version": 1, "manifest": manifest, "chunks": chunks }).to_string()
}

fn key_identity(vault_key: &[u8]) -> Result<String, MemberSearchIndexError> {
    Ok(hex::encode(sha256(&derive(vault_key, "reuse-identity")?)))
}

/// HKDF-SHA256 with a zero salt and info `"{PURPOSE}/{purpose}"`.
fn derive(vault_key: &[u8], purpose: &str) -> Result<Zeroizing<Vec<u8>>, MemberSearchIndexError> {
    kdf::hkdf_sha256(
        vault_key,
        &[0; 32],
        format!("{PURPOSE}/{purpose}").as_bytes(),
        32,
    )
    .map_err(|_| InvalidIndex)
}

fn encrypt(
    vault_key: &[u8],
    plaintext: &[u8],
    aad: &str,
    purpose: &str,
) -> Result<String, MemberSearchIndexError> {
    let key = derive(vault_key, purpose)?;
    let nonce = rng::array::<NONCE_BYTES>().map_err(|_| InvalidIndex)?;
    let ciphertext = aead::xchacha20poly1305_seal(&key, &*nonce, plaintext, aad.as_bytes())
        .map_err(|_| InvalidIndex)?;
    let mut sealed = Vec::with_capacity(NONCE_BYTES + ciphertext.len());
    sealed.extend_from_slice(&*nonce);
    sealed.extend_from_slice(&ciphertext);
    Ok(STANDARD.encode(sealed))
}

fn decrypt(
    vault_key: &[u8],
    encoded: &str,
    aad: &str,
    purpose: &str,
    maximum_bytes: usize,
) -> Result<Zeroizing<Vec<u8>>, MemberSearchIndexError> {
    if encoded.len() > (maximum_bytes + SEALED_OVERHEAD).div_ceil(3) * 4 {
        return Err(InvalidIndex);
    }
    let sealed = STANDARD.decode(encoded).map_err(|_| InvalidIndex)?;
    if sealed.len() < SEALED_OVERHEAD || sealed.len() > maximum_bytes + SEALED_OVERHEAD {
        return Err(InvalidIndex);
    }
    let key = derive(vault_key, purpose)?;
    let (nonce, ciphertext) = sealed.split_at(NONCE_BYTES);
    aead::xchacha20poly1305_open(&key, nonce, ciphertext, aad.as_bytes())
        .map(Zeroizing::new)
        .map_err(|_| InvalidIndex)
}

#[cfg(test)]
mod tests {
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use serde_json::json;

    use super::*;

    fn vectors() -> Value {
        serde_json::from_str(include_str!(
            "../../../../vectors/local/member-search-index-v1/vectors.json"
        ))
        .unwrap()
    }

    fn fixture() -> (Value, Vec<u8>) {
        let document = vectors();
        let key = URL_SAFE_NO_PAD
            .decode(document["vaultKey"].as_str().unwrap())
            .unwrap();
        (document, key)
    }

    fn binding<'a>(document: &'a Value, sequence: &'a str) -> MemberSearchIndexBinding<'a> {
        MemberSearchIndexBinding {
            scope: document["binding"]["scope"].as_str().unwrap(),
            sequence,
            access_context: document["binding"]["accessContext"].as_str().unwrap(),
        }
    }

    fn sorted_ids(rows: &[Value]) -> Vec<String> {
        let mut ids: Vec<String> = rows
            .iter()
            .map(|row| row["entryId"].as_str().unwrap().to_owned())
            .collect();
        ids.sort();
        ids
    }

    #[test]
    fn opens_the_independent_cache_and_rejects_negatives() {
        let (document, key) = fixture();
        let sequence = document["binding"]["sequence"].as_str().unwrap();
        let opened = open(
            document["encoded"].as_str().unwrap(),
            &binding(&document, sequence),
            &key,
        )
        .unwrap();
        let mut expected = document["rows"].as_array().unwrap().clone();
        let mut actual = opened.rows().to_vec();
        let by_id = |row: &Value| row["entryId"].as_str().unwrap().to_owned();
        expected.sort_by_key(by_id);
        actual.sort_by_key(by_id);
        assert_eq!(actual, expected);
        for negative in document["negative"].as_array().unwrap() {
            let sequence = negative
                .get("sequence")
                .and_then(Value::as_str)
                .unwrap_or(sequence);
            let result = open(
                negative["encoded"].as_str().unwrap(),
                &binding(&document, sequence),
                &key,
            );
            assert_eq!(result.err(), Some(InvalidIndex), "{}", negative["name"]);
        }
    }

    #[test]
    fn seal_reuses_unchanged_chunks_and_rebind_keeps_them() {
        let (document, key) = fixture();
        let rows = document["rows"].to_string();
        let first = seal(&rows, &binding(&document, "1"), &key, None).unwrap();
        assert_eq!(
            sorted_ids(
                open(first.encoded(), &binding(&document, "1"), &key)
                    .unwrap()
                    .rows()
            ),
            sorted_ids(first.rows())
        );

        let mut changed: Vec<Value> = serde_json::from_str(&rows).unwrap();
        changed[0]["memberLabel"] = json!("renamed");
        let second = seal(
            &Value::from(changed.clone()).to_string(),
            &binding(&document, "2"),
            &key,
            Some(&first),
        )
        .unwrap();
        let reused = (0..BUCKET_COUNT)
            .filter(|&index| first.chunks[index] == second.chunks[index])
            .count();
        assert_eq!(reused, BUCKET_COUNT - 1);
        let reopened = open(second.encoded(), &binding(&document, "2"), &key).unwrap();
        assert!(
            reopened
                .rows()
                .iter()
                .any(|row| row["memberLabel"] == "renamed")
        );

        let rebound = rebind(&second, &binding(&document, "3"), &key)
            .unwrap()
            .unwrap();
        assert_eq!(rebound.chunks, second.chunks);
        assert!(open(rebound.encoded(), &binding(&document, "2"), &key).is_err());
        assert_eq!(
            open(rebound.encoded(), &binding(&document, "3"), &key)
                .unwrap()
                .rows()
                .len(),
            changed.len()
        );
        let other_key = [7_u8; 32];
        assert!(
            rebind(&second, &binding(&document, "3"), &other_key)
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn rejects_duplicate_ids_rows_without_ids_and_bad_bindings() {
        let (document, key) = fixture();
        let row = &document["rows"][0];
        let twice = Value::from(vec![row.clone(), row.clone()]).to_string();
        assert!(seal(&twice, &binding(&document, "1"), &key, None).is_err());
        assert!(seal("[{\"entryId\":1}]", &binding(&document, "1"), &key, None).is_err());
        let injected = MemberSearchIndexBinding {
            access_context: "{},{}",
            ..binding(&document, "1")
        };
        assert!(seal("[]", &injected, &key, None).is_err());
        assert!(seal("[]", &binding(&document, "1"), &key[..31], None).is_err());
    }
}
