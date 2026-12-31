//! X25519MLKEM768 (draft-ietf-tls-ecdhe-mlkem): the ML-KEM-768 part comes first in shares and in
//! the shared secret. The X25519 half is *ring*'s group, offered separately as well, so a server
//! without the hybrid picks X25519 from the same `ClientHello` without a `HelloRetryRequest`.

use libcrux_ml_kem::mlkem768::{self, MlKem768Ciphertext, MlKem768PrivateKey, MlKem768PublicKey};
use rustls::crypto::ring::kx_group::X25519;
use rustls::crypto::{ActiveKeyExchange, CompletedKeyExchange, SharedSecret, SupportedKxGroup};
use rustls::{Error, NamedGroup, PeerMisbehaved, ProtocolVersion};
use zeroize::{Zeroize, Zeroizing};

const ENCAPSULATION_KEY_BYTES: usize = 1184;
const DECAPSULATION_KEY_BYTES: usize = 2400;
const CIPHERTEXT_BYTES: usize = 1088;
const X25519_BYTES: usize = 32;

#[derive(Debug)]
struct X25519MlKem768;

pub static X25519MLKEM768: &dyn SupportedKxGroup = &X25519MlKem768;

fn invalid_share() -> Error {
    Error::PeerMisbehaved(PeerMisbehaved::InvalidKeyShare)
}

fn random<const N: usize>() -> Result<Zeroizing<[u8; N]>, Error> {
    let mut bytes = Zeroizing::new([0_u8; N]);
    getrandom::fill(bytes.as_mut_slice()).map_err(|_| Error::FailedToGetRandomBytes)?;
    Ok(bytes)
}

impl SupportedKxGroup for X25519MlKem768 {
    fn start(&self) -> Result<Box<dyn ActiveKeyExchange>, Error> {
        let classical = X25519.start()?;
        let (decapsulation_key, encapsulation_key) =
            mlkem768::generate_key_pair(*random::<64>()?).into_parts();
        let pub_key = [encapsulation_key.as_slice().as_slice(), classical.pub_key()].concat();
        Ok(Box::new(ActiveHybrid {
            classical,
            decapsulation_key: DecapsulationKey(decapsulation_key),
            pub_key,
        }))
    }

    // Server side; the client never calls it. It lets tests run a hybrid server.
    fn start_and_complete(&self, client_share: &[u8]) -> Result<CompletedKeyExchange, Error> {
        if client_share.len() != ENCAPSULATION_KEY_BYTES + X25519_BYTES {
            return Err(invalid_share());
        }
        let (post_quantum, classical) = client_share.split_at(ENCAPSULATION_KEY_BYTES);
        let mut encapsulation_key = [0_u8; ENCAPSULATION_KEY_BYTES];
        encapsulation_key.copy_from_slice(post_quantum);
        let encapsulation_key = MlKem768PublicKey::from(encapsulation_key);
        if !mlkem768::validate_public_key(&encapsulation_key) {
            return Err(invalid_share());
        }
        let classical = X25519.start_and_complete(classical)?;
        let (ciphertext, secret) = mlkem768::encapsulate(&encapsulation_key, *random::<32>()?);
        let secret = Zeroizing::new(secret);
        Ok(CompletedKeyExchange {
            group: self.name(),
            pub_key: [ciphertext.as_slice().as_slice(), &classical.pub_key].concat(),
            secret: SharedSecret::from(
                [secret.as_slice(), classical.secret.secret_bytes()].concat(),
            ),
        })
    }

    fn name(&self) -> NamedGroup {
        NamedGroup::X25519MLKEM768
    }

    fn usable_for_version(&self, version: ProtocolVersion) -> bool {
        version == ProtocolVersion::TLSv1_3
    }
}

/// libcrux key types do not zeroize; this wrapper wipes the decapsulation key on drop.
struct DecapsulationKey(MlKem768PrivateKey);

impl Drop for DecapsulationKey {
    fn drop(&mut self) {
        self.0[..DECAPSULATION_KEY_BYTES].zeroize();
    }
}

struct ActiveHybrid {
    classical: Box<dyn ActiveKeyExchange>,
    decapsulation_key: DecapsulationKey,
    pub_key: Vec<u8>,
}

impl ActiveKeyExchange for ActiveHybrid {
    fn complete(self: Box<Self>, peer_pub_key: &[u8]) -> Result<SharedSecret, Error> {
        if peer_pub_key.len() != CIPHERTEXT_BYTES + X25519_BYTES {
            return Err(invalid_share());
        }
        let (post_quantum, classical) = peer_pub_key.split_at(CIPHERTEXT_BYTES);
        let mut ciphertext = [0_u8; CIPHERTEXT_BYTES];
        ciphertext.copy_from_slice(post_quantum);
        let post_quantum = Zeroizing::new(mlkem768::decapsulate(
            &self.decapsulation_key.0,
            &MlKem768Ciphertext::from(ciphertext),
        ));
        let classical = self.classical.complete(classical)?;
        Ok(SharedSecret::from(
            [post_quantum.as_slice(), classical.secret_bytes()].concat(),
        ))
    }

    fn hybrid_component(&self) -> Option<(NamedGroup, &[u8])> {
        Some((self.classical.group(), self.classical.pub_key()))
    }

    fn complete_hybrid_component(
        self: Box<Self>,
        peer_pub_key: &[u8],
    ) -> Result<SharedSecret, Error> {
        self.classical.complete(peer_pub_key)
    }

    fn pub_key(&self) -> &[u8] {
        &self.pub_key
    }

    fn group(&self) -> NamedGroup {
        NamedGroup::X25519MLKEM768
    }
}
