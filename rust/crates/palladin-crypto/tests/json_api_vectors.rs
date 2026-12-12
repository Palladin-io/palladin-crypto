//! The JSON-level key-wrapper and signature-suite APIs (what wasm and FFI clients call)
//! reproduce every shared palladin-protocol vector and its exact error code.

use palladin_crypto::key_wrapper_api::{self, RecipientPublication};
use palladin_crypto::signature_suite_api;
use serde_json::Value;
use zeroize::Zeroizing;

fn load(path: &str) -> Value {
    let path = format!(
        "{}/../../../vectors/protocol/{path}",
        env!("CARGO_MANIFEST_DIR")
    );
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

fn hex(value: &Value) -> Option<Vec<u8>> {
    value.as_str().map(|text| hex::decode(text).unwrap())
}

fn recipient(value: &Value) -> RecipientPublication {
    RecipientPublication {
        key_suite_id: value["directorySuiteId"].clone(),
        key_kind: value["keyKind"].clone(),
        key_version: value["keyVersion"].clone(),
        public_key: hex(&value["publicKeyHex"]),
        private_key: hex(&value["privateKeyHex"]).map(Zeroizing::new),
    }
}

#[test]
fn key_wrapper_vectors() {
    let vectors = load("key-wrapper/v1/vectors.json");
    let mut checked = 0;
    for vector in vectors["positive"]
        .as_array()
        .unwrap()
        .iter()
        .chain(vectors["legacy"].as_array().unwrap())
    {
        let publication = recipient(&vector["recipient"]);
        let opened = key_wrapper_api::open_key(
            &vector["descriptor"],
            &vector["encodedSealedKeyPackage"],
            Some(&publication),
        )
        .unwrap_or_else(|code| panic!("{}: {code}", vector["name"]));
        assert_eq!(opened.to_vec(), hex(&vector["wrappedKeyHex"]).unwrap());
        assert_eq!(
            key_wrapper_api::encode_context(&vector["descriptor"]).unwrap(),
            hex(&vector["expectedContextHex"]).unwrap()
        );
        #[cfg(feature = "test-vectors")]
        if let Some(randomness) = hex(&vector["encapsulationRandomnessHex"]) {
            let randomness: [u8; 64] = randomness.try_into().unwrap();
            let sealed = key_wrapper_api::seal_key_with_randomness(
                &vector["descriptor"],
                &hex(&vector["wrappedKeyHex"]).unwrap(),
                Some(&publication),
                &randomness,
            )
            .unwrap();
            assert_eq!(
                Value::String(sealed),
                vector["encodedSealedKeyPackage"],
                "{}",
                vector["name"]
            );
        }
        checked += 1;
    }
    for vector in vectors["negative"].as_array().unwrap() {
        let publication = recipient(&vector["recipient"]);
        let code = if vector["operation"] == "seal" {
            key_wrapper_api::seal_key(&vector["descriptor"], &[7; 32], Some(&publication)).err()
        } else {
            key_wrapper_api::open_key(
                &vector["descriptor"],
                &vector["encodedSealedKeyPackage"],
                Some(&publication),
            )
            .err()
        };
        assert_eq!(
            code.map(|code| code.to_string()),
            vector["expectedError"].as_str().map(str::to_owned),
            "{}",
            vector["name"]
        );
        checked += 1;
    }
    assert_eq!(checked, 74);
}

#[test]
fn signature_suite_vectors() {
    let vectors = load("signature-suite/v1/vectors.json");
    for vector in vectors["positive"].as_array().unwrap() {
        let message = hex(&vector["messageHex"]).unwrap();
        signature_suite_api::verify_with_suite(
            &vector["pinned"],
            &vector["publication"],
            &vector["envelope"],
            &vector["context"],
            &message,
        )
        .unwrap_or_else(|code| panic!("{}: {code}", vector["name"]));
        let private_key = hex(&vector["privateKeyHex"]).unwrap();
        let randomness: Option<[u8; 32]> =
            hex(&vector["mldsaRandomnessHex"]).map(|bytes| bytes.try_into().unwrap());
        let suite = &vector["publication"]["signatureSuiteId"];
        let signature = match randomness {
            None => signature_suite_api::sign_with_suite(
                suite,
                &private_key,
                &vector["context"],
                &message,
            ),
            #[cfg(feature = "test-vectors")]
            Some(randomness) => signature_suite_api::sign_with_suite_with_randomness(
                suite,
                &private_key,
                &vector["context"],
                &message,
                &randomness,
            ),
            // Hedged ML-DSA signatures cannot reproduce the vector bytes without the feature.
            #[cfg(not(feature = "test-vectors"))]
            Some(_) => continue,
        }
        .unwrap();
        assert_eq!(
            Value::String(signature),
            vector["envelope"]["signature"],
            "{}",
            vector["name"]
        );
    }
    for vector in vectors["negative"].as_array().unwrap() {
        let message = hex(&vector["messageHex"]).unwrap_or_default();
        let result = if vector["operation"] == "sign" {
            signature_suite_api::sign_with_suite(
                &vector["publication"]["signatureSuiteId"],
                &[0_u8; 64][..vector["privateKeyBytes"].as_u64().unwrap_or(32) as usize],
                &vector["context"],
                &message,
            )
            .map(drop)
        } else {
            signature_suite_api::verify_with_suite(
                &vector["pinned"],
                &vector["publication"],
                &vector["envelope"],
                &vector["context"],
                &message,
            )
        };
        assert_eq!(
            result.err().map(|code| code.code()),
            vector["expectedError"].as_str(),
            "{}",
            vector["name"]
        );
    }
}
