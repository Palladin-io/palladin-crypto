//! NIST ACVP ML-DSA-65 known answers (keyGen, sigGen, sigVer), pruned in `vectors/acvp`.
//!
//! sigGen and sigVer vectors carry the expanded secret key, which the safe API never accepts,
//! so these tests call the vendored mldsa-native entry points that the binding itself wraps.
#![allow(unsafe_code)]

use serde_json::Value;

unsafe extern "C" {
    fn PQCP_MLDSA_NATIVE_MLDSA65_signature_internal(
        sig: *mut u8,
        message: *const u8,
        message_length: usize,
        prefix: *const u8,
        prefix_length: usize,
        rnd: *const u8,
        sk: *const u8,
        external_mu: i32,
    ) -> i32;
    fn PQCP_MLDSA_NATIVE_MLDSA65_verify_internal(
        sig: *const u8,
        message: *const u8,
        message_length: usize,
        prefix: *const u8,
        prefix_length: usize,
        pk: *const u8,
        external_mu: i32,
    ) -> i32;
}

const SECRET_KEY_BYTES: usize = 4032;

fn load(name: &str) -> Value {
    let path = format!(
        "{}/../../../vectors/acvp/{name}.json",
        env!("CARGO_MANIFEST_DIR")
    );
    serde_json::from_str(&std::fs::read_to_string(path).expect("vector file")).expect("JSON")
}

fn bytes(test: &Value, field: &str) -> Vec<u8> {
    hex::decode(test[field].as_str().expect(field)).expect("hex")
}

fn groups(document: &Value) -> impl Iterator<Item = &Value> {
    document["testGroups"].as_array().expect("groups").iter()
}

/// FIPS 204 external interface prefix `0 || len(ctx) || ctx`; the internal interface has none.
fn prefix(group: &Value, test: &Value) -> Vec<u8> {
    if group["signatureInterface"] == "internal" {
        return Vec::new();
    }
    let context = bytes(test, "context");
    let mut prefix = vec![0, u8::try_from(context.len()).expect("context")];
    prefix.extend_from_slice(&context);
    prefix
}

#[test]
fn key_generation_matches_acvp() {
    let mut count = 0;
    for group in groups(&load("ML-DSA-keyGen-FIPS204")) {
        for test in group["tests"].as_array().unwrap() {
            let key = palladin_mldsa::SigningKey::from_seed(&bytes(test, "seed")).unwrap();
            assert_eq!(
                key.public_key().unwrap().to_vec(),
                bytes(test, "pk"),
                "tcId {}",
                test["tcId"]
            );
            count += 1;
        }
    }
    assert_eq!(count, 25);
}

#[test]
fn signature_generation_matches_acvp() {
    let mut count = 0;
    for group in groups(&load("ML-DSA-sigGen-FIPS204")) {
        for test in group["tests"].as_array().unwrap() {
            let sk = bytes(test, "sk");
            assert_eq!(sk.len(), SECRET_KEY_BYTES);
            let message = bytes(test, "message");
            let prefix = prefix(group, test);
            let rnd = if group["deterministic"] == true {
                vec![0; 32]
            } else {
                bytes(test, "rnd")
            };
            let mut signature = vec![0_u8; palladin_mldsa::SIGNATURE_BYTES];
            // SAFETY: buffers have the exact FIPS 204 ML-DSA-65 sizes; the call retains nothing.
            let status = unsafe {
                PQCP_MLDSA_NATIVE_MLDSA65_signature_internal(
                    signature.as_mut_ptr(),
                    message.as_ptr(),
                    message.len(),
                    prefix.as_ptr(),
                    prefix.len(),
                    rnd.as_ptr(),
                    sk.as_ptr(),
                    0,
                )
            };
            assert_eq!(status, 0);
            assert_eq!(signature, bytes(test, "signature"), "tcId {}", test["tcId"]);
            if group["signatureInterface"] == "external" {
                let context = bytes(test, "context");
                assert!(palladin_mldsa::verify(
                    &bytes(test, "pk"),
                    &message,
                    &context,
                    &signature
                ));
            }
            count += 1;
        }
    }
    assert_eq!(count, 60);
}

#[test]
fn signature_verification_matches_acvp() {
    let (mut accepted, mut rejected) = (0, 0);
    for group in groups(&load("ML-DSA-sigVer-FIPS204")) {
        for test in group["tests"].as_array().unwrap() {
            let pk = bytes(test, "pk");
            let message = bytes(test, "message");
            let signature = bytes(test, "signature");
            let expected = test["testPassed"].as_bool().unwrap();
            let actual = if group["signatureInterface"] == "external" {
                palladin_mldsa::verify(&pk, &message, &bytes(test, "context"), &signature)
            } else {
                assert_eq!(signature.len(), palladin_mldsa::SIGNATURE_BYTES);
                assert_eq!(pk.len(), palladin_mldsa::PUBLIC_KEY_BYTES);
                // SAFETY: pk and signature have the ML-DSA-65 sizes asserted above.
                unsafe {
                    PQCP_MLDSA_NATIVE_MLDSA65_verify_internal(
                        signature.as_ptr(),
                        message.as_ptr(),
                        message.len(),
                        core::ptr::null(),
                        0,
                        pk.as_ptr(),
                        0,
                    ) == 0
                }
            };
            assert_eq!(
                actual, expected,
                "tcId {} ({})",
                test["tcId"], test["reason"]
            );
            if expected {
                accepted += 1
            } else {
                rejected += 1
            }
        }
    }
    assert!(accepted > 0 && rejected > 0);
    assert_eq!(accepted + rejected, 30);
}
