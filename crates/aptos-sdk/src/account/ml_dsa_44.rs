//! ML-DSA-44 (FIPS 204, post-quantum) account implementation.
//!
//! This is a `SingleKey` account (`SINGLE_KEY_SCHEME = 2`): there is no legacy
//! authenticator for ML-DSA-44. Public keys are 1,312 bytes
//! (`AnyPublicKey::MlDsa44`, variant `6`) and signatures are 2,420 bytes
//! (`AnySignature::MlDsa44`, variant `5`).

#[cfg(feature = "mnemonic")]
use crate::account::Mnemonic;
use crate::account::account::{Account, AuthenticationKey};
use crate::crypto::{
    MlDsa44PrivateKey, MlDsa44PublicKey, SINGLE_KEY_SCHEME, derive_authentication_key,
};
use crate::error::AptosResult;
use crate::types::AccountAddress;
use std::fmt;

/// An ML-DSA-44 account for signing transactions.
///
/// # Example
///
/// ```rust
/// use aptos_sdk::account::MlDsa44Account;
///
/// let account = MlDsa44Account::generate();
/// println!("Address: {}", account.address());
/// ```
#[derive(Clone)]
pub struct MlDsa44Account {
    private_key: MlDsa44PrivateKey,
    public_key: MlDsa44PublicKey,
    address: AccountAddress,
}

impl MlDsa44Account {
    /// Generates a new random ML-DSA-44 account.
    pub fn generate() -> Self {
        let private_key = MlDsa44PrivateKey::generate();
        Self::from_private_key(private_key)
    }

    /// Creates an account from a private key.
    pub fn from_private_key(private_key: MlDsa44PrivateKey) -> Self {
        let public_key = private_key.public_key();
        let address = public_key.to_address();
        Self {
            private_key,
            public_key,
            address,
        }
    }

    /// Creates an account from private key bytes (the 32-byte FIPS 204 seed `ξ`).
    ///
    /// # Errors
    ///
    /// Returns an error if the bytes are not a valid ML-DSA-44 private key
    /// (must be exactly 32 bytes).
    pub fn from_private_key_bytes(bytes: &[u8]) -> AptosResult<Self> {
        let private_key = MlDsa44PrivateKey::from_bytes(bytes)?;
        Ok(Self::from_private_key(private_key))
    }

    /// Creates an account from a private key hex string, with or without a `0x`
    /// prefix. Keys in AIP-80 format are also accepted.
    ///
    /// # Errors
    ///
    /// Returns an error if the hex string is invalid or the decoded bytes
    /// are not 32 bytes.
    pub fn from_private_key_hex(hex_str: &str) -> AptosResult<Self> {
        let private_key = MlDsa44PrivateKey::from_hex(hex_str)?;
        Ok(Self::from_private_key(private_key))
    }

    /// Creates an account from a BIP-39 English mnemonic phrase.
    ///
    /// Strictly validates the phrase against the BIP-39 English wordlist and
    /// checksum (normalizing whitespace and case) and derives the 32-byte seed
    /// `ξ` using the standard Aptos hardened derivation path
    /// `m/44'/637'/0'/0'/index'` with the SLIP-0010 `"ML-DSA-44 seed"` master
    /// HMAC key.
    ///
    /// # Errors
    ///
    /// Returns [`crate::error::AptosError::InvalidMnemonic`] if the mnemonic
    /// phrase is invalid (bad checksum, unknown word, wrong word count, or
    /// empty input) without leaking the phrase, or
    /// [`crate::error::AptosError::KeyDerivation`] if `index >= 2^31`.
    #[cfg(feature = "mnemonic")]
    pub fn from_mnemonic(mnemonic: &str, index: u32) -> AptosResult<Self> {
        let mnemonic = Mnemonic::from_phrase(mnemonic)?;
        let private_key = mnemonic.derive_ml_dsa_44_key(index)?;
        Ok(Self::from_private_key(private_key))
    }

    /// Creates an account from a BIP-39 English mnemonic phrase at a custom
    /// strict 5-segment hardened Aptos BIP-44 path (`m/44'/637'/a'/c'/i'`).
    ///
    /// Enforces `^m/44'/637'/[0-9]+'/[0-9]+'/[0-9]+'$` strictly (rejecting
    /// non-hardened segments, `h` suffix, uppercase `M/`, signed indices,
    /// wrong depth/purpose/coin type, and indices `>= 2^31`).
    ///
    /// # Errors
    ///
    /// Returns [`crate::error::AptosError::InvalidMnemonic`] if the mnemonic
    /// phrase is invalid (without leaking the phrase), or
    /// [`crate::error::AptosError::KeyDerivation`] if `path` is invalid.
    #[cfg(feature = "mnemonic")]
    pub fn from_mnemonic_with_path(mnemonic: &str, path: &str) -> AptosResult<Self> {
        let parsed_path = crate::account::mnemonic::parse_strict_aptos_hardened_path(path)?;
        let mnemonic = Mnemonic::from_phrase(mnemonic)?;
        let private_key = mnemonic.derive_ml_dsa_44_key_at_path(&parsed_path)?;
        Ok(Self::from_private_key(private_key))
    }

    /// Overrides the account address, keeping this key (for use after an
    /// authentication-key rotation).
    #[must_use]
    pub fn with_address(mut self, address: AccountAddress) -> Self {
        self.address = address;
        self
    }

    /// Returns the account address.
    pub fn address(&self) -> AccountAddress {
        self.address
    }

    /// Returns the public key.
    pub fn public_key(&self) -> &MlDsa44PublicKey {
        &self.public_key
    }

    /// Returns a reference to the private key.
    pub fn private_key(&self) -> &MlDsa44PrivateKey {
        &self.private_key
    }

    /// Signs a message using hedged FIPS 204 ML-DSA-44 and returns the signature.
    pub fn sign_message(&self, message: &[u8]) -> crate::crypto::MlDsa44Signature {
        self.private_key.sign(message)
    }
}

impl Account for MlDsa44Account {
    fn address(&self) -> AccountAddress {
        self.address
    }

    fn authentication_key(&self) -> AuthenticationKey {
        let key = derive_authentication_key(&self.public_key.to_bcs_bytes(), SINGLE_KEY_SCHEME);
        AuthenticationKey::new(key)
    }

    fn sign(&self, message: &[u8]) -> AptosResult<Vec<u8>> {
        // BCS-serialized `AnySignature::MlDsa44`
        // (variant=5, ULEB128(2420), 2,420 raw signature bytes).
        Ok(self.private_key.sign(message).to_bcs_bytes())
    }

    fn public_key_bytes(&self) -> Vec<u8> {
        // BCS-serialized `AnyPublicKey::MlDsa44`
        // (variant=6, ULEB128(1312), 1,312-byte public key).
        self.public_key.to_bcs_bytes()
    }

    fn signature_scheme(&self) -> u8 {
        SINGLE_KEY_SCHEME
    }
}

impl fmt::Debug for MlDsa44Account {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MlDsa44Account")
            .field("address", &self.address)
            .field("public_key", &self.public_key)
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(feature = "mnemonic")]
    use crate::crypto::sha2_256;
    use std::sync::LazyLock;

    static ACCOUNT: LazyLock<MlDsa44Account> =
        LazyLock::new(|| MlDsa44Account::from_private_key_bytes(&[7u8; 32]).unwrap());

    fn account() -> &'static MlDsa44Account {
        &ACCOUNT
    }

    #[test]
    fn test_generate() {
        let account = MlDsa44Account::generate();
        assert!(!account.address().is_zero());
    }

    #[test]
    fn test_from_private_key_roundtrip() {
        let account = account();
        let restored =
            MlDsa44Account::from_private_key_bytes(&account.private_key().to_bytes()).unwrap();
        assert_eq!(account.address(), restored.address());
        let restored =
            MlDsa44Account::from_private_key_hex(&account.private_key().to_hex()).unwrap();
        assert_eq!(account.address(), restored.address());
    }

    #[test]
    fn test_sign_and_verify() {
        let account = MlDsa44Account::generate();
        let signature = account.sign_message(b"hello aptos");
        assert!(
            account
                .public_key()
                .verify(b"hello aptos", &signature)
                .is_ok()
        );
    }

    #[test]
    fn test_public_key_bytes_framing() {
        let account = account();
        let bytes = account.public_key_bytes();
        // BCS(AnyPublicKey::MlDsa44): variant 6 + ULEB128(1312) + 1,312 bytes.
        assert_eq!(bytes.len(), 1 + 2 + 1312);
        assert_eq!(bytes[0], 6, "AnyPublicKey::MlDsa44 variant tag");
        assert_eq!(&bytes[1..3], &[0xA0, 0x0A], "ULEB128(1312)");
    }

    #[test]
    fn test_sign_trait_framing() {
        let account = account();
        let sig_bytes = Account::sign(account, b"hello aptos").unwrap();
        // BCS(AnySignature::MlDsa44): variant 5 + ULEB128(2420) + 2,420 bytes.
        assert_eq!(sig_bytes.len(), 1 + 2 + 2420);
        assert_eq!(sig_bytes[0], 5, "AnySignature::MlDsa44 variant tag");
        assert_eq!(&sig_bytes[1..3], &[0xF4, 0x12], "ULEB128(2420)");
    }

    #[test]
    fn test_authentication_key_matches_address() {
        let account = account();
        assert_eq!(
            account.authentication_key().as_bytes(),
            account.address().as_bytes()
        );
        assert_eq!(account.signature_scheme(), SINGLE_KEY_SCHEME);
    }

    #[test]
    fn test_with_address_override() {
        let custom = AccountAddress::from_hex("0x1234").unwrap();
        let account = account().clone().with_address(custom);
        assert_eq!(account.address(), custom);
        assert_ne!(account.authentication_key().to_address(), custom);
    }

    #[test]
    fn test_invalid_private_key_bytes() {
        assert!(MlDsa44Account::from_private_key_bytes(&[0u8; 16]).is_err());
        assert!(MlDsa44Account::from_private_key_bytes(&[0u8; 33]).is_err());
        assert!(MlDsa44Account::from_private_key_hex("invalid").is_err());
    }

    #[test]
    fn test_debug_output() {
        let account = account();
        let debug = format!("{account:?}");
        assert!(debug.contains("MlDsa44Account"));
        assert!(!debug.contains(&account.private_key().to_hex()));
    }

    #[test]
    #[cfg(feature = "mnemonic")]
    fn test_from_mnemonic_and_cross_sdk_vectors() {
        // Vector 1: Canonical Aptos SDK test mnemonic at m/44'/637'/0'/0'/0'
        let shoot_mnemonic =
            "shoot island position soft burden budget tooth cruel issue economy destroy above";
        let v1 = MlDsa44Account::from_mnemonic(shoot_mnemonic, 0).unwrap();
        assert_eq!(
            const_hex::encode(v1.private_key().to_bytes()),
            "2454d3a649286787b769583573cc7f309b18434f8766ce73496f252cb4fbd29f"
        );
        assert_eq!(
            v1.private_key().to_aip80(),
            "ml-dsa-44-priv-0x2454d3a649286787b769583573cc7f309b18434f8766ce73496f252cb4fbd29f"
        );
        let v1_pk = v1.public_key().to_bytes();
        assert_eq!(v1_pk.len(), 1312);
        assert_eq!(
            const_hex::encode(&v1_pk[..32]),
            "b45b701b124e654f5ccb14631247b164ee99334272e48ff75e1e2db4dfd0e454"
        );
        assert_eq!(
            const_hex::encode(&v1_pk[1312 - 16..]),
            "df31ffc25a97b88ec93373282cd4f1e7"
        );
        assert_eq!(
            const_hex::encode(sha2_256(&v1_pk)),
            "f89ca2792432a15e84c85c5b54207a0e539ab04a9101689988ad485d48ec884a"
        );
        assert_eq!(
            const_hex::encode(sha2_256(&v1.public_key().to_bcs_bytes())),
            "897b5d661be224fdd6f44292d2220a57cad8802fdf0c778cd3278fd07ec42ef6"
        );
        assert_eq!(
            v1.address(),
            AccountAddress::from_hex(
                "0x615700dfe38d7d9d81e8a7e812039a33fcbd5348d09c6bbcda4459c68d74764a"
            )
            .unwrap()
        );
        let v1_via_path =
            MlDsa44Account::from_mnemonic_with_path(shoot_mnemonic, "m/44'/637'/0'/0'/0'").unwrap();
        assert_eq!(v1.address(), v1_via_path.address());

        // Vector 2: Standard BIP-39 "abandon ... about" at m/44'/637'/0'/0'/0'
        let abandon_mnemonic = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
        let v2 = MlDsa44Account::from_mnemonic(abandon_mnemonic, 0).unwrap();
        assert_eq!(
            const_hex::encode(v2.private_key().to_bytes()),
            "404486de6ad340c90f048b8d6fcf6ba9745acfde5fb36e02217ccbbd39341903"
        );
        assert_eq!(
            v2.private_key().to_aip80(),
            "ml-dsa-44-priv-0x404486de6ad340c90f048b8d6fcf6ba9745acfde5fb36e02217ccbbd39341903"
        );
        let v2_pk = v2.public_key().to_bytes();
        assert_eq!(
            const_hex::encode(&v2_pk[..32]),
            "aac3c8e511beafc03faeeb5aad9bdf8bc92ec77e41b7e0125abc33d71152732a"
        );
        assert_eq!(
            const_hex::encode(&v2_pk[1312 - 16..]),
            "3f4dff9244d0840819fc0736da659ec5"
        );
        assert_eq!(
            const_hex::encode(sha2_256(&v2_pk)),
            "ed70463421cfd235a6bad1338a64de1dc45c8d0d68da053a3f6a7490c659a1c7"
        );
        assert_eq!(
            const_hex::encode(sha2_256(&v2.public_key().to_bcs_bytes())),
            "d31b349ee9647fc47991a3419f08043420dfbf3b4c8214c8190d26db589f341c"
        );
        assert_eq!(
            v2.address(),
            AccountAddress::from_hex(
                "0x61077e18ad8425a66da02390aaba0ad8e45e557c7b62c3819cac395c75f5ac47"
            )
            .unwrap()
        );

        // Vector 3: Second account index at m/44'/637'/1'/0'/0'
        let v3 =
            MlDsa44Account::from_mnemonic_with_path(shoot_mnemonic, "m/44'/637'/1'/0'/0'").unwrap();
        assert_eq!(
            const_hex::encode(v3.private_key().to_bytes()),
            "ee1b24bc3da63f79e522f792419fcebd2a236a0c88e4800e197ef2c1a24d2666"
        );
        let v3_pk = v3.public_key().to_bytes();
        assert_eq!(
            const_hex::encode(&v3_pk[..32]),
            "ad3046785bc694ac298f8cf39199190667c71971c720511fc859c84385626248"
        );
        assert_eq!(
            const_hex::encode(&v3_pk[1312 - 16..]),
            "5325fd6f707dc55e6f1011bfb83b69af"
        );
        assert_eq!(
            const_hex::encode(sha2_256(&v3_pk)),
            "fe94622a7c13625520ecdd1d3f1465b0dd54ac32cac152f99e9a0722aacbe665"
        );
        assert_eq!(
            const_hex::encode(sha2_256(&v3.public_key().to_bcs_bytes())),
            "4c8df1075010d9aec0c86993863fb0c2086c20f6623d0cb82db29d8386fe5d91"
        );
        assert_eq!(
            v3.address(),
            AccountAddress::from_hex(
                "0x21b683818bf0dd39444ed9155643026c960c9ff334c3bc55e86a55be61937dac"
            )
            .unwrap()
        );

        // Whitespace-normalized phrase derives the exact same account.
        let padded = "  abandon   abandon\tabandon\nabandon abandon abandon abandon abandon abandon abandon abandon about  ";
        let v2_padded = MlDsa44Account::from_mnemonic(padded, 0).unwrap();
        assert_eq!(v2.address(), v2_padded.address());

        // Different address index produces a different account.
        let v2_idx1 = MlDsa44Account::from_mnemonic(abandon_mnemonic, 1).unwrap();
        assert_ne!(v2.address(), v2_idx1.address());

        // Invalid mnemonics are rejected without leaking any mnemonic words.
        for invalid in [
            "shoot island position soft burden budget tooth cruel issue economy destroy abandon",
            "shoot island position soft burden budget tooth cruel issue economy destroy notaword",
            "shoot island position soft burden budget tooth cruel issue economy destroy",
            "",
            "   ",
        ] {
            let err = MlDsa44Account::from_mnemonic(invalid, 0).unwrap_err();
            assert!(matches!(err, crate::error::AptosError::InvalidMnemonic(_)));
            let msg = format!("{err} {err:?}");
            for word in invalid.split_whitespace() {
                assert!(!msg.contains(word), "error leaked mnemonic word '{word}'");
            }
        }

        // Strict path rejection in from_mnemonic_with_path (including 'h' suffix & 'M/').
        for bad_path in [
            "m",
            "M/44'/637'/0'/0'/0'",
            "m/44h/637h/0h/0h/0h",
            "m/44'/637'/0'/0'/0h",
            "m/44'/637'/0'/0/0'",
            "m/44'/637'/0'/0'/0",
            "m/44'/637'/0'/0'",
            "m/44'/637'/0'/0'/0'/0'",
            "m/44'/0'/0'/0'/0'",
            "m/44'/637'/-1'/0'/0'",
            "m/44'/637'/+1'/0'/0'",
            "m/44'/637'/2147483648'/0'/0'",
            "m/44'/637'/00'/0'/0'",
            "m/44'/637'/0'/01'/0'",
            "m/44'/637'/0'/0'/00'",
        ] {
            assert!(
                MlDsa44Account::from_mnemonic_with_path(shoot_mnemonic, bad_path).is_err(),
                "path '{bad_path}' must be rejected"
            );
        }

        assert!(MlDsa44Account::from_mnemonic(abandon_mnemonic, 0x8000_0000).is_err());
    }
}
