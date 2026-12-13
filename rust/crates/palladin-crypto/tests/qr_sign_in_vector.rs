//! qr-sign-in v1 protocol vector: a deterministic seal reproduces the envelope byte for byte.
#![cfg(feature = "test-vectors")]

use palladin_crypto::encoding::from_base64_url;
use palladin_crypto::qr_sign_in::{QrSignInMaterial, QrSignInSession, seal_with_randomness};
use serde_json::Value;

#[test]
fn deterministic_seal_reproduces_the_protocol_vector() {
    let vectors: Value = serde_json::from_str(include_str!(
        "../../../../vectors/protocol/qr-sign-in/v1/vectors.json"
    ))
    .unwrap();
    let vector = &vectors["qrSignIn"];
    let text = |name: &str| vector[name].as_str().unwrap();
    let session = QrSignInSession {
        account_id: text("accountId"),
        sign_in_id: text("signInIdBase64url"),
        challenge: text("challengeBase64url"),
        recipient_public_key_digest: text("recipientPublicKeySha256Base64url"),
    };
    let material = &vector["material"];
    let member_private_key =
        hex::decode(material["memberPrivateKeyHex"].as_str().unwrap()).unwrap();
    let account_secret =
        from_base64_url(material["accountSecretBase64url"].as_str().unwrap(), None).unwrap();
    let material = QrSignInMaterial {
        member_private_key: Some(&member_private_key),
        member_key_version: material["memberKeyVersion"].as_f64().unwrap(),
        member_key_suite_id: material["memberKeySuiteId"].as_str(),
        account_secret: Some(&account_secret),
    };
    let recipient_public_key = from_base64_url(text("recipientPublicKeyBase64url"), None).unwrap();
    let randomness: [u8; 64] = hex::decode(text("encapsulationRandomnessHex"))
        .unwrap()
        .try_into()
        .unwrap();
    let (kem_ciphertext, ciphertext) = seal_with_randomness(
        &session,
        text("challengeBase64url"),
        Some(&recipient_public_key),
        &material,
        &randomness,
    )
    .unwrap();
    assert_eq!(
        kem_ciphertext,
        vector["envelope"]["kemCiphertext"].as_str().unwrap()
    );
    assert_eq!(
        ciphertext,
        vector["envelope"]["ciphertext"].as_str().unwrap()
    );
}
