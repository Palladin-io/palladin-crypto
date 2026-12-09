//! Published known answers: RFC 7748, RFC 8032, RFC 5869, RFC 4231, FIPS 180-4/202,
//! draft-irtf-cfrg-xchacha-03, and NIST ACVP ML-KEM-768.

mod common;

use common::{h, hex, load};
use palladin_crypto_primitives::{aead, ed25519, hash, kdf, x25519};

#[test]
fn x25519_rfc7748_section_6_1() {
    let alice = h("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a");
    let bob = h("5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb");
    let alice_public = x25519::public_key(&alice).unwrap();
    let bob_public = x25519::public_key(&bob).unwrap();
    assert_eq!(
        alice_public.to_vec(),
        h("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a")
    );
    assert_eq!(
        bob_public.to_vec(),
        h("de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f")
    );
    let shared = h("4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742");
    assert_eq!(
        x25519::diffie_hellman(&alice, &bob_public)
            .unwrap()
            .to_vec(),
        shared
    );
    assert_eq!(
        x25519::diffie_hellman(&bob, &alice_public)
            .unwrap()
            .to_vec(),
        shared
    );
}

#[test]
fn x25519_rejects_a_low_order_peer() {
    assert!(x25519::diffie_hellman(&[1; 32], &[0; 32]).is_err());
}

#[test]
fn ed25519_rfc8032_section_7_1() {
    for (seed, public, message, signature) in [
        (
            "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
            "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
            "",
            "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b",
        ),
        (
            "4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb",
            "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c",
            "72",
            "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00",
        ),
    ] {
        let (seed, public, message, signature) = (h(seed), h(public), h(message), h(signature));
        assert_eq!(ed25519::public_key(&seed).unwrap().to_vec(), public);
        assert_eq!(ed25519::sign(&seed, &message).unwrap().to_vec(), signature);
        let mut libsodium_private = seed.clone();
        libsodium_private.extend_from_slice(&public);
        assert_eq!(
            ed25519::sign(&libsodium_private, &message)
                .unwrap()
                .to_vec(),
            signature
        );
        assert!(ed25519::verify(&public, &message, &signature));
        let mut tampered = signature.clone();
        tampered[63] ^= 0x10;
        assert!(!ed25519::verify(&public, &message, &tampered));
    }
}

#[test]
fn ed25519_rejects_a_mismatched_libsodium_private_key() {
    let mut private = vec![1_u8; 64];
    private[40] ^= 1;
    assert!(ed25519::sign(&private, b"m").is_err());
}

#[test]
fn hkdf_sha256_rfc5869_case_1() {
    let okm = kdf::hkdf_sha256(
        &[0x0b; 22],
        &h("000102030405060708090a0b0c"),
        &h("f0f1f2f3f4f5f6f7f8f9"),
        42,
    )
    .unwrap();
    assert_eq!(
        okm.to_vec(),
        h("3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865")
    );
}

#[test]
fn hmac_rfc4231_case_2() {
    let message = b"what do ya want for nothing?";
    assert_eq!(
        kdf::hmac_sha256(b"Jefe", message).to_vec(),
        h("5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843")
    );
    assert_eq!(
        kdf::hmac_sha512(b"Jefe", message).to_vec(),
        h(
            "164b7a7bfcf819e2e395fbe73b56e0a387bd64222e831fd610270cd7ea2505549758bf75c05a994a6d034f65f8f0e6fdcaeab1a34d4a6b4b636e070a38bce737"
        )
    );
}

#[test]
fn hashes_fips_known_answers() {
    assert_eq!(
        hash::sha256(b"abc").to_vec(),
        h("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")
    );
    assert_eq!(
        hash::sha512(b"abc").to_vec(),
        h(
            "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f"
        )
    );
    assert_eq!(
        hash::sha3_256(b"abc").to_vec(),
        h("3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532")
    );
    assert_eq!(
        hash::shake256(b"", 32),
        h("46b9dd2b0ba88d13233b3feb743eeb243fcd52ea62b81b82b50c27646ed5762f")
    );
}

#[test]
fn xchacha20poly1305_draft_irtf_cfrg_xchacha_a_3_1() {
    let key: Vec<u8> = (0x80..=0x9f).collect();
    let nonce: Vec<u8> = (0x40..=0x57).collect();
    let aad = h("50515253c0c1c2c3c4c5c6c7");
    let plaintext = b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.";
    let mut expected = h(
        "bd6d179d3e83d43b9576579493c0e939572a1700252bfaccbed2902c21396cbb731c7f1b0b4aa6440bf3a82f4eda7e39ae64c6708c54c216cb96b72e1213b4522f8c9ba40db5d945b11b69b982c1bb9e3f3fac2bc369488f76b2383565d3fff921f9664c97637da9768812f615c68b13b52e",
    );
    expected.extend_from_slice(&h("c0875924c1c7987947deafd8780acf49"));
    assert_eq!(
        aead::xchacha20poly1305_seal(&key, &nonce, plaintext, &aad).unwrap(),
        expected
    );
    assert_eq!(
        aead::xchacha20poly1305_open(&key, &nonce, &expected, &aad).unwrap(),
        plaintext
    );
    let mut tampered = expected.clone();
    tampered[0] ^= 1;
    assert!(aead::xchacha20poly1305_open(&key, &nonce, &tampered, &aad).is_err());
}

#[test]
fn ml_kem_768_acvp_key_generation() {
    use libcrux_ml_kem::mlkem768;
    let document = load("acvp/ML-KEM-keyGen-FIPS203.json");
    let mut count = 0;
    for group in document["testGroups"].as_array().unwrap() {
        for test in group["tests"].as_array().unwrap() {
            let mut seed = [0_u8; 64];
            seed[..32].copy_from_slice(&hex(test, "d"));
            seed[32..].copy_from_slice(&hex(test, "z"));
            let pair = mlkem768::generate_key_pair(seed);
            assert_eq!(pair.pk().to_vec(), hex(test, "ek"));
            assert_eq!(pair.sk().to_vec(), hex(test, "dk"));
            count += 1;
        }
    }
    assert_eq!(count, 25);
}

#[test]
fn ml_kem_768_acvp_encapsulation_and_decapsulation() {
    use libcrux_ml_kem::mlkem768::{
        self, MlKem768Ciphertext, MlKem768PrivateKey, MlKem768PublicKey,
    };
    let document = load("acvp/ML-KEM-encapDecap-FIPS203.json");
    let mut seen = std::collections::BTreeMap::<String, usize>::new();
    for group in document["testGroups"].as_array().unwrap() {
        let function = group["function"].as_str().unwrap().to_owned();
        for test in group["tests"].as_array().unwrap() {
            let ek = || MlKem768PublicKey::try_from(hex(test, "ek").as_slice()).unwrap();
            let dk = || MlKem768PrivateKey::try_from(hex(test, "dk").as_slice()).unwrap();
            match function.as_str() {
                "encapsulation" => {
                    let randomness: [u8; 32] = hex(test, "m").try_into().unwrap();
                    let (ciphertext, shared) = mlkem768::encapsulate(&ek(), randomness);
                    assert_eq!(ciphertext.as_ref().to_vec(), hex(test, "c"));
                    assert_eq!(shared.to_vec(), hex(test, "k"));
                }
                "decapsulation" => {
                    let ciphertext =
                        MlKem768Ciphertext::try_from(hex(test, "c").as_slice()).unwrap();
                    assert_eq!(
                        mlkem768::decapsulate(&dk(), &ciphertext).to_vec(),
                        hex(test, "k")
                    );
                }
                "encapsulationKeyCheck" => {
                    let valid =
                        hex(test, "ek").len() == 1184 && mlkem768::validate_public_key(&ek());
                    assert_eq!(
                        valid,
                        test["testPassed"].as_bool().unwrap(),
                        "tcId {}",
                        test["tcId"]
                    );
                }
                // Palladin never imports an expanded decapsulation key, only 32-byte seeds.
                "decapsulationKeyCheck" => continue,
                other => panic!("unexpected ACVP function {other}"),
            }
            *seen.entry(function.clone()).or_default() += 1;
        }
    }
    assert_eq!(seen.values().sum::<usize>(), 45);
}

#[test]
fn constant_time_equal_compares_length_and_contents() {
    use palladin_crypto_primitives::constant_time_equal;
    assert!(constant_time_equal(b"", b""));
    assert!(constant_time_equal(&[1, 2, 3], &[1, 2, 3]));
    assert!(!constant_time_equal(&[1, 2, 3], &[1, 2, 4]));
    assert!(!constant_time_equal(&[1, 2, 3], &[1, 2]));
}
