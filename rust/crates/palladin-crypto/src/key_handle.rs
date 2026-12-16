//! Opaque key handles for the language bindings (decisions 19, 27 and 34).
//!
//! A [`SecretKey`] owns one key in zeroizing memory and records what it is. The wasm and frb
//! layers hand clients only the handle; the bytes stay in Rust and are passed to core
//! operations through [`SecretKey::require`]. The single permanent byte export is the Master
//! Key's [`SecretKey::export_for_device_envelope`], reserved for the native biometric envelope.

use zeroize::Zeroizing;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeyKind {
    MasterKey,
    /// The account Recovery Key, the second wrapping key of the account private key.
    RecoveryKey,
    VaultKey,
    VaultDiscoveryKey,
    EntryKey,
    /// A Member key-wrapper recipient private key (X-Wing seed, or the X25519 key of a legacy
    /// account), also the account private key wrapped under the MK or RK.
    MemberPrivateKey,
    /// A signature-suite private key (Ed25519 seed, or Ed25519 and ML-DSA-65 seeds).
    SigningPrivateKey,
    /// The Vault Agent Message private key: the recipient of a ReasonDEK only.
    VaultAgentMessagePrivateKey,
    /// The DEK of one encrypted Agent access reason.
    ReasonKey,
    /// The organization approver message private key (opens submission DEKs).
    ApproverMessagePrivateKey,
    /// Encrypts the token state of one MCP Entry.
    McpStateKey,
    /// Encrypts the tool catalog of one MCP Entry; every Agent with discovery holds it.
    McpCatalogKey,
    /// Encrypts the tool policy and member grant scopes of one MCP Entry.
    McpPolicyKey,
}

impl KeyKind {
    /// The key roles a key-wrapper `purpose` (palladin-protocol registry) carries; a facade seals
    /// or opens a handle only when its kind is listed, so no wrapper relabels a key as another
    /// role (for example as the exportable Master Key). DEK purposes the core seals and opens
    /// itself (grant, Script execution, submission, MCP access) carry no handle kind.
    #[must_use]
    pub fn wrapped_by_purpose(purpose: Option<u64>) -> &'static [KeyKind] {
        match purpose {
            Some(1 | 5) => &[Self::VaultKey],
            Some(2) => &[Self::VaultDiscoveryKey],
            Some(3) => &[Self::ReasonKey],
            Some(8) => &[Self::ApproverMessagePrivateKey],
            Some(9 | 10) => &[Self::SigningPrivateKey],
            _ => &[],
        }
    }

    #[must_use]
    pub fn name(self) -> &'static str {
        match self {
            Self::MasterKey => "master-key",
            Self::RecoveryKey => "recovery-key",
            Self::VaultKey => "vault-key",
            Self::VaultDiscoveryKey => "vault-discovery-key",
            Self::EntryKey => "entry-key",
            Self::MemberPrivateKey => "member-private-key",
            Self::SigningPrivateKey => "signing-private-key",
            Self::VaultAgentMessagePrivateKey => "vault-agent-message-private-key",
            Self::ReasonKey => "reason-key",
            Self::ApproverMessagePrivateKey => "approver-message-private-key",
            Self::McpStateKey => "mcp-state-key",
            Self::McpCatalogKey => "mcp-catalog-key",
            Self::McpPolicyKey => "mcp-policy-key",
        }
    }

    #[must_use]
    pub fn from_name(name: &str) -> Option<Self> {
        [
            Self::MasterKey,
            Self::RecoveryKey,
            Self::VaultKey,
            Self::VaultDiscoveryKey,
            Self::EntryKey,
            Self::MemberPrivateKey,
            Self::SigningPrivateKey,
            Self::VaultAgentMessagePrivateKey,
            Self::ReasonKey,
            Self::ApproverMessagePrivateKey,
            Self::McpStateKey,
            Self::McpCatalogKey,
            Self::McpPolicyKey,
        ]
        .into_iter()
        .find(|kind| kind.name() == name)
    }

    fn accepts_length(self, length: usize) -> bool {
        match self {
            Self::SigningPrivateKey => matches!(length, 32 | 64),
            _ => length == 32,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum KeyHandleError {
    #[error("key-length")]
    InvalidLength,
    #[error("key-kind")]
    WrongKind,
}

/// One key of a known kind. Not `Clone`; its `Debug` shows only the kind; dropping it zeroes
/// the bytes.
pub struct SecretKey {
    kind: KeyKind,
    bytes: Zeroizing<Vec<u8>>,
}

impl std::fmt::Debug for SecretKey {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("SecretKey")
            .field("kind", &self.kind)
            .finish_non_exhaustive()
    }
}

impl SecretKey {
    /// Takes ownership of key bytes produced inside Rust (a KDF output or an opened wrapper).
    pub fn new(kind: KeyKind, bytes: Zeroizing<Vec<u8>>) -> Result<Self, KeyHandleError> {
        if kind.accepts_length(bytes.len()) {
            Ok(Self { kind, bytes })
        } else {
            Err(KeyHandleError::InvalidLength)
        }
    }

    /// Test key bytes without a length check, so an operation reports a malformed key; only in
    /// the `test-vectors` build (decision 34).
    #[cfg(feature = "test-vectors")]
    #[must_use]
    pub fn from_caller_bytes(kind: KeyKind, bytes: Zeroizing<Vec<u8>>) -> Self {
        Self { kind, bytes }
    }

    #[must_use]
    pub fn kind(&self) -> KeyKind {
        self.kind
    }

    /// The bytes for a core operation that accepts one of `kinds`. Binding code passes them
    /// straight to the operation and never returns them across the language boundary.
    pub fn require(&self, kinds: &[KeyKind]) -> Result<&[u8], KeyHandleError> {
        if kinds.contains(&self.kind) {
            Ok(&self.bytes)
        } else {
            Err(KeyHandleError::WrongKind)
        }
    }

    /// Whether `other` is the same kind of key with the same bytes, compared in constant time
    /// (for example a Master Key re-derived from the password against the session's).
    #[must_use]
    pub fn matches(&self, other: &SecretKey) -> bool {
        use subtle::ConstantTimeEq;
        self.kind == other.kind && bool::from(self.bytes.as_slice().ct_eq(other.bytes.as_slice()))
    }

    /// The Master Key for the native biometric device envelope only (decision 27); no other
    /// key kind and no other caller may export bytes.
    pub fn export_for_device_envelope(&self) -> Result<Zeroizing<Vec<u8>>, KeyHandleError> {
        Ok(Zeroizing::new(
            self.require(&[KeyKind::MasterKey])?.to_vec(),
        ))
    }

    /// The Master Key opened natively from the device envelope; `bytes` is zeroed.
    pub fn import_from_device_envelope(bytes: &mut [u8]) -> Result<Self, KeyHandleError> {
        let key = Zeroizing::new(bytes.to_vec());
        zeroize::Zeroize::zeroize(bytes);
        Self::new(KeyKind::MasterKey, key)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn checks_kind_and_length() {
        let key = SecretKey::new(KeyKind::VaultKey, Zeroizing::new(vec![7; 32])).unwrap();
        assert_eq!(
            key.require(&[KeyKind::VaultKey, KeyKind::EntryKey])
                .unwrap(),
            &[7; 32]
        );
        assert_eq!(
            key.require(&[KeyKind::MasterKey]),
            Err(KeyHandleError::WrongKind)
        );
        assert_eq!(
            SecretKey::new(KeyKind::VaultKey, Zeroizing::new(vec![7; 31])).err(),
            Some(KeyHandleError::InvalidLength)
        );
        assert!(SecretKey::new(KeyKind::SigningPrivateKey, Zeroizing::new(vec![1; 64])).is_ok());
        assert_eq!(format!("{key:?}"), "SecretKey { kind: VaultKey, .. }");
    }

    #[test]
    fn matches_requires_the_same_kind_and_bytes() {
        let key = |kind, byte| SecretKey::new(kind, Zeroizing::new(vec![byte; 32])).unwrap();
        assert!(key(KeyKind::MasterKey, 1).matches(&key(KeyKind::MasterKey, 1)));
        assert!(!key(KeyKind::MasterKey, 1).matches(&key(KeyKind::MasterKey, 2)));
        assert!(!key(KeyKind::MasterKey, 1).matches(&key(KeyKind::RecoveryKey, 1)));
    }

    #[test]
    fn only_the_master_key_leaves_for_the_device_envelope() {
        let mut opened = [5_u8; 32];
        let master = SecretKey::import_from_device_envelope(&mut opened).unwrap();
        assert_eq!(opened, [0; 32]);
        assert_eq!(*master.export_for_device_envelope().unwrap(), vec![5; 32]);
        let vault = SecretKey::new(KeyKind::VaultKey, Zeroizing::new(vec![5; 32])).unwrap();
        assert_eq!(
            vault.export_for_device_envelope().err(),
            Some(KeyHandleError::WrongKind)
        );
        let mut short = [5_u8; 16];
        assert!(SecretKey::import_from_device_envelope(&mut short).is_err());
        assert_eq!(short, [0; 16]);
    }
}
