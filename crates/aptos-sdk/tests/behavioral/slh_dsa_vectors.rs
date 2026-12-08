//! Cross-SDK SLH-DSA-SHA2-128s (AIP-137) test vectors.
//!
//! Asserts the shared canonical JSON fixture committed identically across all
//! five Aptos SDKs (TypeScript, Rust, Go, Java, Python).

use aptos_sdk::account::SlhDsaSha2128sAccount;
use aptos_sdk::crypto::{
    AnyPublicKey, AnyPublicKeyVariant, AnySignature, AnySignatureVariant, SINGLE_KEY_SCHEME,
    SlhDsaSha2128sPrivateKey, SlhDsaSha2128sPublicKey, SlhDsaSha2128sSignature,
};
use serde::Deserialize;
use sha2::{Digest as _, Sha256};

const FIXTURE_JSON: &str = include_str!("../fixtures/slh_dsa_sha2_128s_vectors.json");

#[derive(Deserialize)]
struct Fixture {
    scheme: String,
    any_public_key_variant: u8,
    any_signature_variant: u8,
    single_key_scheme: u8,
    seed_vector: SeedVector,
    #[cfg(feature = "mnemonic")]
    mnemonic_vector: MnemonicVector,
    signature_vector: SignatureVector,
}

#[derive(Deserialize)]
struct SeedVector {
    seed_hex: String,
    aip80_private_key: String,
    public_key_hex: String,
    bcs_any_public_key_hex: String,
    auth_key_hex: String,
    address: String,
}

#[cfg(feature = "mnemonic")]
#[derive(Deserialize)]
struct MnemonicVector {
    mnemonic: String,
    path: String,
    seed_hex: String,
    public_key_hex: String,
    bcs_any_public_key_hex: String,
    auth_key_hex: String,
    address: String,
}

#[derive(Deserialize)]
struct SignatureVector {
    seed_hex: String,
    public_key_hex: String,
    message_utf8: String,
    message_hex: String,
    deterministic_signature_hex: String,
    deterministic_signature_sha256_hex: String,
}

fn load_fixture() -> Fixture {
    serde_json::from_str(FIXTURE_JSON).expect("valid slh_dsa_sha2_128s_vectors.json")
}

#[test]
fn test_slh_dsa_shared_fixture_metadata_and_seed_vector() {
    let fixture = load_fixture();
    assert_eq!(fixture.scheme, "slh-dsa-sha2-128s");
    assert_eq!(
        fixture.any_public_key_variant,
        AnyPublicKeyVariant::SlhDsaSha2_128s.as_byte()
    );
    assert_eq!(
        fixture.any_signature_variant,
        AnySignatureVariant::SlhDsaSha2_128s.as_byte()
    );
    assert_eq!(fixture.single_key_scheme, SINGLE_KEY_SCHEME);

    let v = &fixture.seed_vector;
    let private_key = SlhDsaSha2128sPrivateKey::from_hex(&v.seed_hex).unwrap();
    assert_eq!(private_key.to_aip80(), v.aip80_private_key);
    assert_eq!(
        SlhDsaSha2128sPrivateKey::from_aip80(&v.aip80_private_key)
            .unwrap()
            .to_bytes(),
        private_key.to_bytes()
    );

    let public_key = private_key.public_key();
    assert_eq!(const_hex::encode(public_key.to_bytes()), v.public_key_hex);
    assert_eq!(
        const_hex::encode(public_key.to_bcs_bytes()),
        v.bcs_any_public_key_hex
    );
    assert_eq!(
        const_hex::encode(AnyPublicKey::slh_dsa_sha2_128s(&public_key).to_bcs_bytes()),
        v.bcs_any_public_key_hex
    );
    assert_eq!(
        const_hex::encode(public_key.to_authentication_key()),
        v.auth_key_hex
    );
    assert_eq!(public_key.to_address().to_string(), v.address);

    let account = SlhDsaSha2128sAccount::from_private_key(private_key);
    assert_eq!(account.address().to_string(), v.address);
}

#[cfg(feature = "mnemonic")]
#[test]
fn test_slh_dsa_shared_fixture_mnemonic_vector() {
    use aptos_sdk::account::{Account as _, DerivationPath, Mnemonic};

    let fixture = load_fixture();
    let v = &fixture.mnemonic_vector;

    let mnemonic = Mnemonic::from_phrase(&v.mnemonic).unwrap();
    let path = DerivationPath::from_str(&v.path).unwrap();
    let private_key = mnemonic
        .derive_slh_dsa_sha2_128s_key_at_path(&path)
        .unwrap();
    assert_eq!(const_hex::encode(private_key.to_bytes()), v.seed_hex);

    let public_key = private_key.public_key();
    assert_eq!(const_hex::encode(public_key.to_bytes()), v.public_key_hex);
    assert_eq!(
        const_hex::encode(public_key.to_bcs_bytes()),
        v.bcs_any_public_key_hex
    );
    assert_eq!(
        const_hex::encode(public_key.to_authentication_key()),
        v.auth_key_hex
    );
    assert_eq!(public_key.to_address().to_string(), v.address);

    let account = SlhDsaSha2128sAccount::from_mnemonic(&v.mnemonic, 0).unwrap();
    assert_eq!(
        const_hex::encode(account.private_key().to_bytes()),
        v.seed_hex
    );
    assert_eq!(
        const_hex::encode(account.public_key().to_bytes()),
        v.public_key_hex
    );
    assert_eq!(
        const_hex::encode(account.authentication_key().as_bytes()),
        v.auth_key_hex
    );
    assert_eq!(account.address().to_string(), v.address);
}

#[test]
fn test_slh_dsa_shared_fixture_deterministic_signature() {
    let fixture = load_fixture();
    let v = &fixture.signature_vector;

    let message = v.message_utf8.as_bytes();
    assert_eq!(const_hex::encode(message), v.message_hex);

    let private_key = SlhDsaSha2128sPrivateKey::from_hex(&v.seed_hex).unwrap();
    let public_key = private_key.public_key();
    assert_eq!(const_hex::encode(public_key.to_bytes()), v.public_key_hex);

    let signature = private_key.sign(message);
    let sig_bytes = signature.to_bytes();
    assert_eq!(sig_bytes.len(), 7856);
    assert_eq!(const_hex::encode(&sig_bytes), v.deterministic_signature_hex);

    let sig_sha256 = const_hex::encode(Sha256::digest(&sig_bytes));
    assert_eq!(sig_sha256, v.deterministic_signature_sha256_hex);

    // Verify both directly and via AnyPublicKey / AnySignature.
    let parsed_pk = SlhDsaSha2128sPublicKey::from_hex(&v.public_key_hex).unwrap();
    let parsed_sig = SlhDsaSha2128sSignature::from_hex(&v.deterministic_signature_hex).unwrap();
    assert!(parsed_pk.verify(message, &parsed_sig).is_ok());
    assert!(
        AnyPublicKey::slh_dsa_sha2_128s(&parsed_pk)
            .verify(message, &AnySignature::slh_dsa_sha2_128s(&parsed_sig))
            .is_ok()
    );
}
