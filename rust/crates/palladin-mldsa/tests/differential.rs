//! Differential checks against independent ML-DSA-65 implementations: RustCrypto `ml-dsa`
//! (live) and AWS-LC (vectors recorded from the agent runtime's former backend).

use ml_dsa::{B32, EncodedSignature, EncodedVerifyingKey, MlDsa65, Signature, VerifyingKey};
use palladin_mldsa::{SigningKey, verify};
use serde_json::Value;

/// Deterministic splitmix64 stream so failures reproduce from the case number.
struct Stream(u64);

impl Stream {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    fn bytes(&mut self, length: usize) -> Vec<u8> {
        (0..length).map(|_| self.next() as u8).collect()
    }
}

fn reference_verify(public_key: &[u8], message: &[u8], context: &[u8], signature: &[u8]) -> bool {
    let key = VerifyingKey::<MlDsa65>::decode(
        &EncodedVerifyingKey::<MlDsa65>::try_from(public_key).unwrap(),
    );
    Signature::<MlDsa65>::decode(&EncodedSignature::<MlDsa65>::try_from(signature).unwrap())
        .is_some_and(|signature| key.verify_with_context(message, context, &signature))
}

#[test]
fn matches_rustcrypto_byte_for_byte() {
    let cases = if cfg!(debug_assertions) { 300 } else { 2_000 };
    for case in 0..cases {
        let mut stream = Stream(case);
        let seed = stream.bytes(32);
        let message_length = (stream.next() % 300) as usize;
        let message = stream.bytes(message_length);
        let context_length = (stream.next() % 256) as usize;
        let context = stream.bytes(context_length);

        let ours = SigningKey::from_seed(&seed).unwrap();
        let reference =
            ml_dsa::SigningKey::<MlDsa65>::from_seed(&B32::try_from(seed.as_slice()).unwrap());
        let public_key = ours.public_key().unwrap();
        assert_eq!(
            public_key.as_slice(),
            reference.expanded_key().verifying_key().encode().as_slice(),
            "case {case}"
        );

        #[cfg(feature = "test-vectors")]
        {
            let deterministic = ours
                .sign_with_randomness(&message, &context, &[0; 32])
                .unwrap();
            let expected = reference
                .expanded_key()
                .sign_deterministic(&message, &context)
                .unwrap();
            assert_eq!(deterministic, expected.encode().to_vec(), "case {case}");
        }

        let hedged = ours.sign(&message, &context).unwrap();
        assert!(
            reference_verify(&public_key, &message, &context, &hedged),
            "case {case}"
        );
        assert!(
            verify(&public_key, &message, &context, &hedged),
            "case {case}"
        );
    }
}

#[test]
#[allow(deprecated)] // `to_expanded` is how the reference exposes the FIPS 204 private key encoding.
fn recognizes_only_the_expanded_key_of_its_seed() {
    let seed = Stream(1).bytes(32);
    let key = SigningKey::from_seed(&seed).unwrap();
    let mut expanded =
        ml_dsa::SigningKey::<MlDsa65>::from_seed(&B32::try_from(seed.as_slice()).unwrap())
            .expanded_key()
            .to_expanded()
            .to_vec();
    assert!(key.matches_expanded(&expanded));
    assert!(!key.matches_expanded(&expanded[1..]));
    for index in (0..expanded.len()).step_by(97) {
        expanded[index] ^= 0x80;
        assert!(!key.matches_expanded(&expanded), "{index}");
        expanded[index] ^= 0x80;
    }
}

#[test]
fn interoperates_with_recorded_aws_lc_signatures() {
    let path = format!(
        "{}/../../../vectors/mldsa65-aws-lc.json",
        env!("CARGO_MANIFEST_DIR")
    );
    let document: Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    let hex = |test: &Value, field: &str| hex::decode(test[field].as_str().unwrap()).unwrap();
    let cases = document["cases"].as_array().unwrap();
    assert!(cases.len() >= 100);
    for test in cases {
        let key = SigningKey::from_seed(&hex(test, "seed")).unwrap();
        assert_eq!(key.public_key().unwrap().to_vec(), hex(test, "publicKey"));
        let (message, context, signature) = (
            hex(test, "message"),
            hex(test, "context"),
            hex(test, "signature"),
        );
        assert!(verify(
            &hex(test, "publicKey"),
            &message,
            &context,
            &signature
        ));
        let mut tampered = signature.clone();
        tampered[0] ^= 1;
        assert!(!verify(
            &hex(test, "publicKey"),
            &message,
            &context,
            &tampered
        ));
    }
}
