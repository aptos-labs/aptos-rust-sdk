//! Cross-SDK FIPS 204 ML-DSA-44 test vectors.
//!
//! Asserts the shared canonical `ml_dsa_44_vectors.json` fixture vendored from
//! `aptos-labs/aptos-core` using only the SDK's public APIs, plus the
//! cross-verified BIP-32/SLIP-0010 mnemonic derivation vectors.

use aptos_sdk::account::MlDsa44Account;
#[cfg(feature = "mnemonic")]
use aptos_sdk::account::{Account as _, DerivationPath, Mnemonic};
use aptos_sdk::crypto::{
    AnyPublicKey, AnyPublicKeyVariant, AnySignature, AnySignatureVariant,
    ML_DSA_44_PUBLIC_KEY_LENGTH, ML_DSA_44_SIGNATURE_LENGTH, MlDsa44PrivateKey, MlDsa44PublicKey,
    MlDsa44Signature, SINGLE_KEY_SCHEME,
};
use serde::Deserialize;

const FIXTURE_JSON: &str = include_str!("../fixtures/ml_dsa_44_vectors.json");

#[derive(Deserialize)]
struct Fixture {
    scheme: String,
    seed_vector: SeedVector,
    signature_vector: SignatureVector,
}

#[derive(Deserialize)]
struct SeedVector {
    seed_hex: String,
    aip80_private_key: String,
    public_key_hex: String,
}

#[derive(Deserialize)]
struct SignatureVector {
    seed_hex: String,
    public_key_hex: String,
    message_utf8: String,
    message_hex: String,
    deterministic_signature_hex: String,
}

fn load_fixture() -> Fixture {
    serde_json::from_str(FIXTURE_JSON).expect("valid ml_dsa_44_vectors.json")
}

#[test]
fn test_ml_dsa_44_shared_fixture_metadata_and_seed_vector() {
    let fixture = load_fixture();
    assert_eq!(fixture.scheme, "ml-dsa-44");
    assert_eq!(AnyPublicKeyVariant::MlDsa44.as_byte(), 6);
    assert_eq!(AnySignatureVariant::MlDsa44.as_byte(), 5);
    assert_eq!(SINGLE_KEY_SCHEME, 2);

    let v = &fixture.seed_vector;
    let private_key = MlDsa44PrivateKey::from_hex(&v.seed_hex).unwrap();
    assert_eq!(private_key.to_aip80(), v.aip80_private_key);
    assert_eq!(
        MlDsa44PrivateKey::from_aip80(&v.aip80_private_key)
            .unwrap()
            .to_bytes(),
        private_key.to_bytes()
    );

    let public_key = private_key.public_key();
    assert_eq!(public_key.to_bytes().len(), ML_DSA_44_PUBLIC_KEY_LENGTH);
    assert_eq!(const_hex::encode(public_key.to_bytes()), v.public_key_hex);
    assert_eq!(
        MlDsa44PublicKey::from_aip80(&public_key.to_aip80())
            .unwrap()
            .to_bytes(),
        public_key.to_bytes()
    );

    let bcs_pk = public_key.to_bcs_bytes();
    assert_eq!(bcs_pk.len(), 1 + 2 + ML_DSA_44_PUBLIC_KEY_LENGTH);
    assert_eq!(&bcs_pk[..3], &[0x06, 0xA0, 0x0A]);
    assert_eq!(AnyPublicKey::ml_dsa_44(&public_key).to_bcs_bytes(), bcs_pk);

    let account = MlDsa44Account::from_private_key(private_key);
    assert_eq!(
        account.address().to_string(),
        "0x044c40b6eb07f92061b21e81ccad59af7431cc5c16f9d87cc4f4a38bf8831373"
    );
    assert_eq!(account.address(), public_key.to_address());
}

#[test]
fn test_ml_dsa_44_shared_fixture_signature_verification_and_hedged_signing() {
    let fixture = load_fixture();
    let v = &fixture.signature_vector;

    let message = v.message_utf8.as_bytes();
    assert_eq!(const_hex::encode(message), v.message_hex);

    let private_key = MlDsa44PrivateKey::from_hex(&v.seed_hex).unwrap();
    let public_key = private_key.public_key();
    assert_eq!(const_hex::encode(public_key.to_bytes()), v.public_key_hex);

    // 1. Verify the deterministic aptos-core vector signature directly and via AnyPublicKey.
    let parsed_pk = MlDsa44PublicKey::from_hex(&v.public_key_hex).unwrap();
    let parsed_sig = MlDsa44Signature::from_hex(&v.deterministic_signature_hex).unwrap();
    assert_eq!(parsed_sig.to_bytes().len(), ML_DSA_44_SIGNATURE_LENGTH);
    assert!(parsed_pk.verify(message, &parsed_sig).is_ok());
    assert!(parsed_pk.verify(b"tampered message", &parsed_sig).is_err());
    assert!(
        AnyPublicKey::ml_dsa_44(&parsed_pk)
            .verify(message, &AnySignature::ml_dsa_44(&parsed_sig))
            .is_ok()
    );

    // 2. Public sign() uses hedged (randomized) FIPS 204 signing: both verify,
    //    and two signatures over the same message must differ.
    let sig1 = private_key.sign(message);
    let sig2 = private_key.sign(message);
    assert_eq!(sig1.to_bytes().len(), ML_DSA_44_SIGNATURE_LENGTH);
    assert_eq!(sig2.to_bytes().len(), ML_DSA_44_SIGNATURE_LENGTH);
    assert!(parsed_pk.verify(message, &sig1).is_ok());
    assert!(parsed_pk.verify(message, &sig2).is_ok());
    assert_ne!(
        sig1.to_bytes(),
        sig2.to_bytes(),
        "public MlDsa44PrivateKey::sign must use hedged (randomized) signing"
    );
}

#[cfg(feature = "mnemonic")]
#[test]
fn test_ml_dsa_44_bip32_slip0010_mnemonic_vectors() {
    struct Case<'a> {
        mnemonic: &'a str,
        path: &'a str,
        index: Option<u32>,
        expected_seed_hex: &'a str,
        expected_address: &'a str,
    }

    let cases = [
        Case {
            mnemonic: "shoot island position soft burden budget tooth cruel issue economy destroy above",
            path: "m/44'/637'/0'/0'/0'",
            index: Some(0),
            expected_seed_hex: "2454d3a649286787b769583573cc7f309b18434f8766ce73496f252cb4fbd29f",
            expected_address: "0x615700dfe38d7d9d81e8a7e812039a33fcbd5348d09c6bbcda4459c68d74764a",
        },
        Case {
            mnemonic: "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about",
            path: "m/44'/637'/0'/0'/0'",
            index: Some(0),
            expected_seed_hex: "404486de6ad340c90f048b8d6fcf6ba9745acfde5fb36e02217ccbbd39341903",
            expected_address: "0x61077e18ad8425a66da02390aaba0ad8e45e557c7b62c3819cac395c75f5ac47",
        },
        Case {
            mnemonic: "shoot island position soft burden budget tooth cruel issue economy destroy above",
            path: "m/44'/637'/1'/0'/0'",
            index: None,
            expected_seed_hex: "ee1b24bc3da63f79e522f792419fcebd2a236a0c88e4800e197ef2c1a24d2666",
            expected_address: "0x21b683818bf0dd39444ed9155643026c960c9ff334c3bc55e86a55be61937dac",
        },
    ];

    for case in cases {
        let expected_addr =
            aptos_sdk::types::AccountAddress::from_hex(case.expected_address).unwrap();
        let mnemonic = Mnemonic::from_phrase(case.mnemonic).unwrap();
        let path = DerivationPath::from_str(case.path).unwrap();
        let key = mnemonic.derive_ml_dsa_44_key_at_path(&path).unwrap();
        assert_eq!(const_hex::encode(key.to_bytes()), case.expected_seed_hex);
        assert_eq!(key.public_key().to_address(), expected_addr);

        let via_path = MlDsa44Account::from_mnemonic_with_path(case.mnemonic, case.path).unwrap();
        assert_eq!(
            const_hex::encode(via_path.private_key().to_bytes()),
            case.expected_seed_hex
        );
        assert_eq!(via_path.address(), expected_addr);
        assert_eq!(
            via_path.authentication_key().as_bytes(),
            via_path.address().as_bytes()
        );

        if let Some(index) = case.index {
            let via_index = MlDsa44Account::from_mnemonic(case.mnemonic, index).unwrap();
            assert_eq!(
                via_index.private_key().to_bytes(),
                via_path.private_key().to_bytes()
            );
            assert_eq!(via_index.address(), via_path.address());
        }
    }
}
