//! Transaction authenticators.

use crate::types::AccountAddress;
use serde::ser::{SerializeTuple, SerializeTupleVariant};
use serde::{Deserialize, Deserializer, Serialize, Serializer};

/// Helpers for emitting/consuming raw, length-prefix-free byte runs inside
/// BCS-serialized structures.
///
/// The Aptos on-chain `AccountAuthenticator::{SingleKey, MultiKey}` variants
/// carry typed fields (e.g. `AnyPublicKey`, `AnySignature`, `MultiKeyPublicKey`,
/// `MultiKeySignature`, `SingleKeyAuthenticator`) whose BCS encodings already begin
/// with their own enum/struct tags. When the SDK represents those fields as
/// `Vec<u8>` of pre-encoded bytes, the default serde-BCS impl wraps each `Vec<u8>`
/// with another ULEB128 length prefix, producing wire bytes the on-chain
/// deserializer rejects.
///
/// `serialize_tuple(len)` in `aptos_bcs` emits its elements without a length prefix,
/// which is exactly what we need.
fn serialize_raw_bytes<S: Serializer>(bytes: &[u8], serializer: S) -> Result<S::Ok, S::Error> {
    // For empty payloads we can't open a 0-element tuple in some serializers,
    // but BCS handles `serialize_tuple(0)` fine -- it produces no bytes.
    let mut tup = serializer.serialize_tuple(bytes.len())?;
    for byte in bytes {
        tup.serialize_element(byte)?;
    }
    tup.end()
}

/// Ed25519 public key (32 bytes).
/// Serializes WITH a length prefix as required by Aptos BCS format.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Ed25519PublicKey(pub [u8; 32]);

impl Serialize for Ed25519PublicKey {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        // Aptos BCS format requires a length prefix for public keys
        // Use serde_bytes to serialize with ULEB128 length prefix
        serde_bytes::Bytes::new(&self.0).serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for Ed25519PublicKey {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        // Deserialize with length prefix
        let bytes: Vec<u8> = serde_bytes::deserialize(deserializer)?;
        if bytes.len() != 32 {
            return Err(serde::de::Error::invalid_length(bytes.len(), &"32 bytes"));
        }
        let mut arr = [0u8; 32];
        arr.copy_from_slice(&bytes);
        Ok(Ed25519PublicKey(arr))
    }
}

impl From<Vec<u8>> for Ed25519PublicKey {
    /// Converts a `Vec<u8>` to `Ed25519PublicKey`.
    ///
    /// # Panics
    ///
    /// Panics if the input is not exactly 32 bytes. Use `Ed25519PublicKey::try_from_bytes`
    /// for fallible conversion.
    fn from(bytes: Vec<u8>) -> Self {
        assert!(
            bytes.len() == 32,
            "Ed25519PublicKey requires exactly 32 bytes, got {}",
            bytes.len()
        );
        let mut arr = [0u8; 32];
        arr.copy_from_slice(&bytes);
        Ed25519PublicKey(arr)
    }
}

impl Ed25519PublicKey {
    /// Attempts to create an `Ed25519PublicKey` from a byte slice.
    ///
    /// Returns an error if the input is not exactly 32 bytes.
    ///
    /// # Errors
    ///
    /// Returns an error if the input slice is not exactly 32 bytes.
    pub fn try_from_bytes(bytes: &[u8]) -> crate::error::AptosResult<Self> {
        if bytes.len() != 32 {
            return Err(crate::error::AptosError::InvalidPublicKey(format!(
                "Ed25519PublicKey requires exactly 32 bytes, got {}",
                bytes.len()
            )));
        }
        let mut arr = [0u8; 32];
        arr.copy_from_slice(bytes);
        Ok(Ed25519PublicKey(arr))
    }
}

/// Ed25519 signature (64 bytes).
/// Serializes WITH a length prefix as required by Aptos BCS format.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Ed25519Signature(pub [u8; 64]);

impl Serialize for Ed25519Signature {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        // Aptos BCS format requires a length prefix for signatures
        // Use serde_bytes to serialize with ULEB128 length prefix
        serde_bytes::Bytes::new(&self.0).serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for Ed25519Signature {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        // Deserialize with length prefix
        let bytes: Vec<u8> = serde_bytes::deserialize(deserializer)?;
        if bytes.len() != 64 {
            return Err(serde::de::Error::invalid_length(bytes.len(), &"64 bytes"));
        }
        let mut arr = [0u8; 64];
        arr.copy_from_slice(&bytes);
        Ok(Ed25519Signature(arr))
    }
}

impl From<Vec<u8>> for Ed25519Signature {
    /// Converts a `Vec<u8>` to `Ed25519Signature`.
    ///
    /// # Panics
    ///
    /// Panics if the input is not exactly 64 bytes. Use `Ed25519Signature::try_from_bytes`
    /// for fallible conversion.
    fn from(bytes: Vec<u8>) -> Self {
        assert!(
            bytes.len() == 64,
            "Ed25519Signature requires exactly 64 bytes, got {}",
            bytes.len()
        );
        let mut arr = [0u8; 64];
        arr.copy_from_slice(&bytes);
        Ed25519Signature(arr)
    }
}

impl Ed25519Signature {
    /// Attempts to create an `Ed25519Signature` from a byte slice.
    ///
    /// # Errors
    ///
    /// Returns an error if the input is not exactly 64 bytes.
    pub fn try_from_bytes(bytes: &[u8]) -> crate::error::AptosResult<Self> {
        if bytes.len() != 64 {
            return Err(crate::error::AptosError::InvalidSignature(format!(
                "Ed25519Signature requires exactly 64 bytes, got {}",
                bytes.len()
            )));
        }
        let mut arr = [0u8; 64];
        arr.copy_from_slice(bytes);
        Ok(Ed25519Signature(arr))
    }
}

/// An authenticator for a transaction.
///
/// This contains the signature(s) and public key(s) that prove
/// the transaction was authorized by the sender.
///
/// Note: Variant indices must match Aptos core for BCS compatibility:
/// - 0: Ed25519
/// - 1: `MultiEd25519`
/// - 2: `MultiAgent`
/// - 3: `FeePayer`
/// - 4: `SingleSender` (for unified key support)
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum TransactionAuthenticator {
    /// Ed25519 single-key authentication (variant 0).
    Ed25519 {
        /// The Ed25519 public key (32 bytes).
        public_key: Ed25519PublicKey,
        /// The Ed25519 signature (64 bytes).
        signature: Ed25519Signature,
    },
    /// Multi-Ed25519 authentication (variant 1).
    MultiEd25519 {
        /// The multi-Ed25519 public key.
        public_key: Vec<u8>,
        /// The multi-Ed25519 signature.
        signature: Vec<u8>,
    },
    /// Multi-agent transaction authentication (variant 2).
    MultiAgent {
        /// The sender's authenticator.
        sender: AccountAuthenticator,
        /// Secondary signer addresses.
        secondary_signer_addresses: Vec<AccountAddress>,
        /// Secondary signers' authenticators.
        secondary_signers: Vec<AccountAuthenticator>,
    },
    /// Fee payer transaction authentication (variant 3).
    FeePayer {
        /// The sender's authenticator.
        sender: AccountAuthenticator,
        /// Secondary signer addresses.
        secondary_signer_addresses: Vec<AccountAddress>,
        /// Secondary signers' authenticators.
        secondary_signers: Vec<AccountAuthenticator>,
        /// The fee payer's address.
        fee_payer_address: AccountAddress,
        /// The fee payer's authenticator.
        fee_payer_signer: AccountAuthenticator,
    },
    /// Single sender authentication with account authenticator (variant 4).
    /// Used for newer single-key and multi-key accounts.
    SingleSender {
        /// The account authenticator.
        sender: AccountAuthenticator,
    },
}

/// An authenticator for a single account (not the full transaction).
///
/// The on-chain BCS schema for the `SingleKey` and `MultiKey`
/// variants wraps the public key and signature in typed Aptos-core structs
/// (`SingleKeyAuthenticator`, `MultiKeyAuthenticator`)
/// whose BCS encodings already begin with their own enum/struct tags.
/// Internally we still hold pre-encoded `Vec<u8>` (callers produce those via the
/// `AnyPublicKey`/`AnySignature`/`MultiKeyPublicKey`/`MultiKeySignature` helpers).
/// To match the on-chain wire format exactly we hand-roll the `Serialize`
/// implementation so those variants emit the inner bytes inline -- without the
/// extra ULEB128 length prefix that the derive impl would add to a `Vec<u8>` field.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AccountAuthenticator {
    /// Ed25519 authentication (variant 0).
    Ed25519 {
        /// The public key (32 bytes).
        public_key: Ed25519PublicKey,
        /// The signature (64 bytes).
        signature: Ed25519Signature,
    },
    /// Multi-Ed25519 authentication (variant 1).
    MultiEd25519 {
        /// The public key.
        public_key: Vec<u8>,
        /// The signature.
        signature: Vec<u8>,
    },
    /// Single-key authentication (ed25519, secp256k1 and secp256r1) (variant 2).
    SingleKey {
        /// The public key (BCS-serialized `AnyPublicKey`).
        public_key: Vec<u8>,
        /// The signature (BCS-serialized `AnySignature`).
        signature: Vec<u8>,
    },
    /// Multi-key authentication (mixed signature types) (variant 3).
    MultiKey {
        /// The public key (BCS-serialized `MultiKeyPublicKey`).
        public_key: Vec<u8>,
        /// The signature (BCS-serialized `MultiKeySignature`).
        signature: Vec<u8>,
    },
    /// No account authenticator used for simulation only (variant 4).
    NoAccountAuthenticator,
}

// Tag values must match the order of the on-chain Rust enum, exactly.
const ACCOUNT_AUTH_TAG_ED25519: u32 = 0;
const ACCOUNT_AUTH_TAG_MULTI_ED25519: u32 = 1;
const ACCOUNT_AUTH_TAG_SINGLE_KEY: u32 = 2;
const ACCOUNT_AUTH_TAG_MULTI_KEY: u32 = 3;
const ACCOUNT_AUTH_TAG_NO_ACCOUNT: u32 = 4;

impl Serialize for AccountAuthenticator {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match self {
            AccountAuthenticator::Ed25519 {
                public_key,
                signature,
            } => {
                // Ed25519 carries strongly-typed fields whose Serialize impls already
                // produce the correct BCS bytes; derive-equivalent emission is fine.
                let mut tv = serializer.serialize_tuple_variant(
                    "AccountAuthenticator",
                    ACCOUNT_AUTH_TAG_ED25519,
                    "Ed25519",
                    2,
                )?;
                tv.serialize_field(public_key)?;
                tv.serialize_field(signature)?;
                tv.end()
            }
            AccountAuthenticator::MultiEd25519 {
                public_key,
                signature,
            } => {
                // On-chain `MultiEd25519PublicKey` and `MultiEd25519Signature` are both
                // `Vec<u8>`-wrappers, so emitting our `Vec<u8>` fields with a length
                // prefix matches the wire format.
                let mut tv = serializer.serialize_tuple_variant(
                    "AccountAuthenticator",
                    ACCOUNT_AUTH_TAG_MULTI_ED25519,
                    "MultiEd25519",
                    2,
                )?;
                tv.serialize_field(public_key)?;
                tv.serialize_field(signature)?;
                tv.end()
            }
            AccountAuthenticator::SingleKey {
                public_key,
                signature,
            } => {
                // `SingleKey { authenticator: SingleKeyAuthenticator }`. We emit the inner
                // `SingleKeyAuthenticator` bytes inline (AnyPublicKey then AnySignature).
                serialize_account_auth_raw_pair(
                    serializer,
                    ACCOUNT_AUTH_TAG_SINGLE_KEY,
                    "SingleKey",
                    public_key,
                    signature,
                )
            }
            AccountAuthenticator::MultiKey {
                public_key,
                signature,
            } => {
                // `MultiKey { authenticator: MultiKeyAuthenticator }`. Emit the inner
                // bytes inline (MultiKeyPublicKey then MultiKeySignature).
                serialize_account_auth_raw_pair(
                    serializer,
                    ACCOUNT_AUTH_TAG_MULTI_KEY,
                    "MultiKey",
                    public_key,
                    signature,
                )
            }
            AccountAuthenticator::NoAccountAuthenticator => serializer
                .serialize_tuple_variant(
                    "AccountAuthenticator",
                    ACCOUNT_AUTH_TAG_NO_ACCOUNT,
                    "NoAccountAuthenticator",
                    0,
                )
                .and_then(SerializeTupleVariant::end),
        }
    }
}

fn serialize_account_auth_raw_pair<S: Serializer>(
    serializer: S,
    tag: u32,
    name: &'static str,
    public_key: &[u8],
    signature: &[u8],
) -> Result<S::Ok, S::Error> {
    // We model the inner authenticator struct (e.g. `SingleKeyAuthenticator`) as
    // two raw-byte-runs concatenated together: emitting them as tuple-variant
    // fields means BCS writes the tag then each field's bytes inline.
    //
    // Each raw field is serialized via `serialize_raw_bytes` which uses
    // `serialize_tuple(len)` -- BCS emits no length prefix for tuples.
    struct Raw<'a>(&'a [u8]);
    impl Serialize for Raw<'_> {
        fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
            serialize_raw_bytes(self.0, s)
        }
    }

    let mut tv = serializer.serialize_tuple_variant("AccountAuthenticator", tag, name, 2)?;
    tv.serialize_field(&Raw(public_key))?;
    tv.serialize_field(&Raw(signature))?;
    tv.end()
}

impl<'de> Deserialize<'de> for AccountAuthenticator {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        // Mirror of the on-chain enum. The `SingleKey`/`MultiKey` variants are
        // parsed field-by-field in the chain's typed layout (see `wire`) and
        // re-encoded into the SDK's pre-encoded `Vec<u8>` representation, so
        // this is the exact inverse of the hand-rolled `Serialize` impl above
        // and accepts chain-produced bytes.
        #[derive(Deserialize)]
        #[serde(rename = "AccountAuthenticator")]
        enum Wire {
            Ed25519 {
                public_key: Ed25519PublicKey,
                signature: Ed25519Signature,
            },
            MultiEd25519 {
                public_key: Vec<u8>,
                signature: Vec<u8>,
            },
            SingleKey {
                public_key: wire::AnyPublicKey,
                signature: wire::AnySignature,
            },
            MultiKey {
                public_key: wire::MultiKeyPublicKey,
                signature: wire::MultiKeySignature,
            },
            NoAccountAuthenticator,
        }

        Ok(match Wire::deserialize(deserializer)? {
            Wire::Ed25519 {
                public_key,
                signature,
            } => AccountAuthenticator::Ed25519 {
                public_key,
                signature,
            },
            Wire::MultiEd25519 {
                public_key,
                signature,
            } => AccountAuthenticator::MultiEd25519 {
                public_key,
                signature,
            },
            Wire::SingleKey {
                public_key,
                signature,
            } => AccountAuthenticator::SingleKey {
                public_key: public_key.into_bcs_bytes(),
                signature: signature.into_bcs_bytes(),
            },
            Wire::MultiKey {
                public_key,
                signature,
            } => AccountAuthenticator::MultiKey {
                public_key: public_key.into_bytes::<D::Error>()?,
                signature: signature.into_bytes::<D::Error>()?,
            },
            Wire::NoAccountAuthenticator => AccountAuthenticator::NoAccountAuthenticator,
        })
    }
}

/// Serde mirrors of the on-chain typed structs nested inside
/// `AccountAuthenticator::{SingleKey, MultiKey}`, used only to *parse* BCS.
///
/// Each type deserializes the chain layout and converts back into the SDK's
/// canonical pre-encoded bytes (`AnyPublicKey::to_bcs_bytes`,
/// `MultiKeySignature::to_bytes`, ...), so parsing then re-serializing is
/// byte-identical for every layout the SDK can produce.
mod wire {
    use crate::crypto::{AnyPublicKeyVariant, AnySignatureVariant};
    use serde::Deserialize;
    use serde::de::Error as _;

    /// Keyless key/signature material is not modelled by this SDK: this
    /// uninhabited type always fails to deserialize.
    pub(super) enum Unsupported {}

    impl<'de> Deserialize<'de> for Unsupported {
        fn deserialize<D: serde::Deserializer<'de>>(_: D) -> Result<Self, D::Error> {
            Err(D::Error::custom(
                "keyless public keys/signatures are not supported by this SDK",
            ))
        }
    }

    /// Exact on-chain byte lengths of the key/signature material nested in
    /// `AnyPublicKey` / `AnySignature`. aptos-core's typed deserializers reject
    /// any other length, so the SDK must too: otherwise it would accept (and
    /// hash) authenticators the chain cannot even parse.
    const ED25519_PUBLIC_KEY_LEN: usize = 32;
    const ED25519_SIGNATURE_LEN: usize = 64;
    /// SEC1 uncompressed point. aptos-core's parsers also tolerate other
    /// point encodings, but they always re-serialize as 65 bytes, so any other
    /// length would make the SDK's transaction hash / auth key diverge from
    /// the chain's.
    const SECP256_PUBLIC_KEY_LEN: usize = 65;
    const SECP256_SIGNATURE_LEN: usize = 64;
    const SLH_DSA_SHA2_128S_PUBLIC_KEY_LEN: usize = 32;
    const SLH_DSA_SHA2_128S_SIGNATURE_LEN: usize = 7856;
    const ML_DSA_44_PUBLIC_KEY_LEN: usize = 1312;
    const ML_DSA_44_SIGNATURE_LEN: usize = 2420;

    fn check_len(what: &str, bytes: &[u8], expected: usize) -> Result<(), String> {
        if bytes.len() == expected {
            Ok(())
        } else {
            Err(format!(
                "{what} must be {expected} bytes, got {}",
                bytes.len()
            ))
        }
    }

    /// Raw serde mirror of the on-chain `AnyPublicKey` enum; lengths are
    /// validated by the `TryFrom` conversion into [`AnyPublicKey`].
    #[derive(Deserialize)]
    #[serde(rename = "AnyPublicKey")]
    enum AnyPublicKeyRepr {
        Ed25519(Vec<u8>),
        Secp256k1(Vec<u8>),
        Secp256r1(Vec<u8>),
        Keyless(Unsupported),
        FederatedKeyless(Unsupported),
        SlhDsaSha2_128s(Vec<u8>),
        MlDsa44(Vec<u8>),
    }

    /// On-chain `AnyPublicKey`, with exact per-variant length validation.
    #[derive(Deserialize)]
    #[serde(try_from = "AnyPublicKeyRepr")]
    pub(super) struct AnyPublicKey(crate::crypto::AnyPublicKey);

    impl TryFrom<AnyPublicKeyRepr> for AnyPublicKey {
        type Error = String;

        fn try_from(repr: AnyPublicKeyRepr) -> Result<Self, String> {
            let (variant, bytes, what, expected) = match repr {
                AnyPublicKeyRepr::Ed25519(b) => (
                    AnyPublicKeyVariant::Ed25519,
                    b,
                    "Ed25519 public key",
                    ED25519_PUBLIC_KEY_LEN,
                ),
                AnyPublicKeyRepr::Secp256k1(b) => (
                    AnyPublicKeyVariant::Secp256k1,
                    b,
                    "Secp256k1 public key",
                    SECP256_PUBLIC_KEY_LEN,
                ),
                AnyPublicKeyRepr::Secp256r1(b) => (
                    AnyPublicKeyVariant::Secp256r1,
                    b,
                    "Secp256r1 public key",
                    SECP256_PUBLIC_KEY_LEN,
                ),
                AnyPublicKeyRepr::SlhDsaSha2_128s(b) => (
                    AnyPublicKeyVariant::SlhDsaSha2_128s,
                    b,
                    "SLH-DSA-SHA2-128s public key",
                    SLH_DSA_SHA2_128S_PUBLIC_KEY_LEN,
                ),
                AnyPublicKeyRepr::MlDsa44(b) => (
                    AnyPublicKeyVariant::MlDsa44,
                    b,
                    "ML-DSA-44 public key",
                    ML_DSA_44_PUBLIC_KEY_LEN,
                ),
                AnyPublicKeyRepr::Keyless(never) | AnyPublicKeyRepr::FederatedKeyless(never) => {
                    match never {}
                }
            };
            check_len(what, &bytes, expected)?;
            Ok(Self(crate::crypto::AnyPublicKey::new(variant, bytes)))
        }
    }

    impl AnyPublicKey {
        pub(super) fn into_bcs_bytes(self) -> Vec<u8> {
            self.0.to_bcs_bytes()
        }
    }

    /// `AssertionSignature` (only the `Secp256r1Ecdsa` variant exists on chain).
    #[derive(Deserialize)]
    enum AssertionSignature {
        Secp256r1Ecdsa { signature: Vec<u8> },
    }

    /// `PartialAuthenticatorAssertionResponse` (the on-chain `WebAuthn` payload).
    #[derive(Deserialize)]
    pub(super) struct WebAuthn {
        signature: AssertionSignature,
        authenticator_data: Vec<u8>,
        client_data_json: Vec<u8>,
    }

    impl WebAuthn {
        /// Re-encodes the struct's BCS bytes (the SDK stores these as the
        /// `AnySignature` payload for the `WebAuthn` shape).
        fn into_bcs_bytes(self) -> Vec<u8> {
            let AssertionSignature::Secp256r1Ecdsa { signature } = self.signature;
            let mut out = Vec::with_capacity(
                1 + 1
                    + signature.len()
                    + 2
                    + self.authenticator_data.len()
                    + 2
                    + self.client_data_json.len(),
            );
            out.push(0); // AssertionSignature::Secp256r1Ecdsa
            for field in [&signature, &self.authenticator_data, &self.client_data_json] {
                out.extend(crate::crypto::multi_key::uleb128_encode(field.len()));
                out.extend_from_slice(field);
            }
            out
        }
    }

    /// Raw serde mirror of the on-chain `AnySignature`. Variant 2 is
    /// `WebAuthn`: a bare 64-byte secp256r1 signature is not a valid on-chain
    /// `AnySignature`. Lengths are validated by the `TryFrom` conversion into
    /// [`AnySignature`].
    #[derive(Deserialize)]
    #[serde(rename = "AnySignature")]
    enum AnySignatureRepr {
        Ed25519(Vec<u8>),
        Secp256k1(Vec<u8>),
        WebAuthn(WebAuthn),
        Keyless(Unsupported),
        SlhDsaSha2_128s(Vec<u8>),
        MlDsa44(Vec<u8>),
    }

    /// On-chain `AnySignature`, with exact per-variant length validation.
    #[derive(Deserialize)]
    #[serde(try_from = "AnySignatureRepr")]
    pub(super) struct AnySignature(crate::crypto::AnySignature);

    impl TryFrom<AnySignatureRepr> for AnySignature {
        type Error = String;

        fn try_from(repr: AnySignatureRepr) -> Result<Self, String> {
            let (variant, bytes) = match repr {
                AnySignatureRepr::Ed25519(b) => {
                    check_len("Ed25519 signature", &b, ED25519_SIGNATURE_LEN)?;
                    (AnySignatureVariant::Ed25519, b)
                }
                AnySignatureRepr::Secp256k1(b) => {
                    check_len("Secp256k1 signature", &b, SECP256_SIGNATURE_LEN)?;
                    (AnySignatureVariant::Secp256k1, b)
                }
                AnySignatureRepr::WebAuthn(w) => {
                    let AssertionSignature::Secp256r1Ecdsa { signature } = &w.signature;
                    check_len(
                        "WebAuthn secp256r1 signature",
                        signature,
                        SECP256_SIGNATURE_LEN,
                    )?;
                    (AnySignatureVariant::Secp256r1, w.into_bcs_bytes())
                }
                AnySignatureRepr::SlhDsaSha2_128s(b) => {
                    check_len(
                        "SLH-DSA-SHA2-128s signature",
                        &b,
                        SLH_DSA_SHA2_128S_SIGNATURE_LEN,
                    )?;
                    (AnySignatureVariant::SlhDsaSha2_128s, b)
                }
                AnySignatureRepr::MlDsa44(b) => {
                    check_len("ML-DSA-44 signature", &b, ML_DSA_44_SIGNATURE_LEN)?;
                    (AnySignatureVariant::MlDsa44, b)
                }
                AnySignatureRepr::Keyless(never) => match never {},
            };
            Ok(Self(crate::crypto::AnySignature::new(variant, bytes)))
        }
    }

    impl AnySignature {
        pub(super) fn into_bcs_bytes(self) -> Vec<u8> {
            self.0.to_bcs_bytes()
        }
    }

    #[derive(Deserialize)]
    pub(super) struct MultiKeyPublicKey {
        public_keys: Vec<AnyPublicKey>,
        signatures_required: u8,
    }

    impl MultiKeyPublicKey {
        /// Re-encodes the chain layout and validates it with the SDK's strict
        /// [`crate::crypto::MultiKeyPublicKey::from_bytes`] parser.
        pub(super) fn into_bytes<E: serde::de::Error>(self) -> Result<Vec<u8>, E> {
            let mut out = crate::crypto::multi_key::uleb128_encode(self.public_keys.len());
            for pk in self.public_keys {
                out.extend(pk.into_bcs_bytes());
            }
            out.push(self.signatures_required);
            crate::crypto::MultiKeyPublicKey::from_bytes(&out)
                .map(|pk| pk.to_bytes())
                .map_err(E::custom)
        }
    }

    #[derive(Deserialize)]
    pub(super) struct MultiKeySignature {
        signatures: Vec<AnySignature>,
        signatures_bitmap: Vec<u8>,
    }

    impl MultiKeySignature {
        /// Re-encodes the chain layout and validates it with the SDK's strict
        /// [`crate::crypto::MultiKeySignature::from_bytes`] parser (which
        /// preserves the on-wire `BitVec` length).
        pub(super) fn into_bytes<E: serde::de::Error>(self) -> Result<Vec<u8>, E> {
            let mut out = crate::crypto::multi_key::uleb128_encode(self.signatures.len());
            for sig in self.signatures {
                out.extend(sig.into_bcs_bytes());
            }
            out.extend(crate::crypto::multi_key::uleb128_encode(
                self.signatures_bitmap.len(),
            ));
            out.extend_from_slice(&self.signatures_bitmap);
            crate::crypto::MultiKeySignature::from_bytes(&out)
                .map(|sig| sig.to_bytes())
                .map_err(E::custom)
        }
    }
}

/// Ed25519 authenticator helper.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Ed25519Authenticator {
    /// The public key.
    pub public_key: Vec<u8>,
    /// The signature.
    pub signature: Vec<u8>,
}

impl Ed25519Authenticator {
    /// Creates a new Ed25519 authenticator.
    pub fn new(public_key: Vec<u8>, signature: Vec<u8>) -> Self {
        Self {
            public_key,
            signature,
        }
    }
}

impl From<Ed25519Authenticator> for TransactionAuthenticator {
    fn from(auth: Ed25519Authenticator) -> Self {
        TransactionAuthenticator::Ed25519 {
            public_key: auth.public_key.into(),
            signature: auth.signature.into(),
        }
    }
}

impl From<Ed25519Authenticator> for AccountAuthenticator {
    fn from(auth: Ed25519Authenticator) -> Self {
        AccountAuthenticator::Ed25519 {
            public_key: auth.public_key.into(),
            signature: auth.signature.into(),
        }
    }
}

/// Zeroes the Ed25519 signature scalars in a BCS-encoded `MultiEd25519Signature`
/// blob while preserving the trailing 4-byte signer bitmap (and therefore the
/// signer count implied by it).
///
/// The legacy `MultiEd25519Signature` wire layout is
/// `sig_0(64) || .. || sig_{m-1}(64) || bitmap(4)` with no per-signature tags, so
/// keeping the final four bytes intact yields a structurally valid signature whose
/// signer count and bitmap match the input but whose signature scalars are all
/// zero. This is what the `/transactions/simulate` endpoint expects: an
/// authenticator that deserializes correctly but carries an (intentionally)
/// invalid signature. Zeroing the whole blob -- as a naive length-preserving
/// zeroing would -- destroys the bitmap and makes the byte length disagree with
/// the implied signer count, so the fullnode rejects the request at
/// deserialization instead of accepting it as an invalid signature.
fn zeroed_multi_ed25519_signature(signature: &[u8]) -> Vec<u8> {
    let mut out = signature.to_vec();
    match out.len().checked_sub(4) {
        // Zero every signature scalar byte, keep the 4-byte bitmap intact.
        Some(sig_bytes_len) => {
            for byte in &mut out[..sig_bytes_len] {
                *byte = 0;
            }
        }
        // Malformed / too short to contain a bitmap: fall back to zeroing the
        // whole (length-preserving) blob. SDK-produced authenticators never hit
        // this branch.
        None => out.iter_mut().for_each(|byte| *byte = 0),
    }
    out
}

/// Rebuilds a BCS-encoded `MultiKeySignature` blob with every inner `AnySignature`
/// payload zeroed, while preserving the signature count (leading ULEB128), each
/// signature's variant tag and length framing, and the trailing `BitVec` bitmap
/// (including its exact on-wire length).
///
/// The `MultiKeySignature` wire layout is
/// `ULEB128(num_sigs) || (variant || ULEB128(len) || payload).. || ULEB128(n) || bitmap(n)`.
/// A naive length-preserving zeroing of the whole blob destroys the signature
/// count, the per-signature variant tags/length prefixes, and the bitmap, so the
/// fullnode cannot parse it back into a `MultiKeySignature`. Here we parse the
/// structure, zero only the signature payload bytes (keeping each variant and
/// byte length), and re-serialize so the result still deserializes into a valid
/// `MultiKeySignature` with the same signer count, bitmap and total size as the
/// real signature (so simulated gas/size matches the submitted transaction).
fn zeroed_multi_key_signature(signature: &[u8]) -> Vec<u8> {
    match crate::crypto::MultiKeySignature::from_bytes(signature) {
        Ok(parsed) => parsed.with_zeroed_signatures().to_bytes(),
        // Not SDK-produced / unparseable: preserve length as a last resort.
        Err(_) => vec![0u8; signature.len()],
    }
}

/// Builds a BCS-encoded zeroed post-quantum `AnySignature` when `public_key`
/// is a valid BCS-encoded `AnyPublicKey::SlhDsa_Sha2_128s` (7,856 zero bytes)
/// or `AnyPublicKey::MlDsa44` (2,420 zero bytes), so transaction simulation
/// preserves the large post-quantum public key + signature size for accurate
/// gas estimation. Returns `None` for all other `SingleKey` variants (which
/// collapse to `NoAccountAuthenticator`).
fn zeroed_pq_single_key_signature(public_key: &[u8]) -> Option<Vec<u8>> {
    use crate::crypto::{AnyPublicKey, AnyPublicKeyVariant, AnySignature, AnySignatureVariant};

    const SLH_DSA_SHA2_128S_PK_LEN: usize = 32;
    const SLH_DSA_SHA2_128S_SIG_LEN: usize = 7856;
    const ML_DSA_44_PK_LEN: usize = 1312;
    const ML_DSA_44_SIG_LEN: usize = 2420;

    let pk = AnyPublicKey::from_bcs_bytes(public_key).ok()?;
    match pk.variant {
        AnyPublicKeyVariant::SlhDsaSha2_128s if pk.bytes.len() == SLH_DSA_SHA2_128S_PK_LEN => Some(
            AnySignature::new(
                AnySignatureVariant::SlhDsaSha2_128s,
                vec![0u8; SLH_DSA_SHA2_128S_SIG_LEN],
            )
            .to_bcs_bytes(),
        ),
        AnyPublicKeyVariant::MlDsa44 if pk.bytes.len() == ML_DSA_44_PK_LEN => Some(
            AnySignature::new(AnySignatureVariant::MlDsa44, vec![0u8; ML_DSA_44_SIG_LEN])
                .to_bcs_bytes(),
        ),
        _ => None,
    }
}

impl TransactionAuthenticator {
    /// Creates an Ed25519 authenticator.
    pub fn ed25519(public_key: Vec<u8>, signature: Vec<u8>) -> Self {
        Self::Ed25519 {
            public_key: public_key.into(),
            signature: signature.into(),
        }
    }

    /// Creates a multi-Ed25519 authenticator.
    pub fn multi_ed25519(public_key: Vec<u8>, signature: Vec<u8>) -> Self {
        Self::MultiEd25519 {
            public_key,
            signature,
        }
    }

    /// Creates a multi-agent authenticator.
    pub fn multi_agent(
        sender: AccountAuthenticator,
        secondary_signer_addresses: Vec<AccountAddress>,
        secondary_signers: Vec<AccountAuthenticator>,
    ) -> Self {
        Self::MultiAgent {
            sender,
            secondary_signer_addresses,
            secondary_signers,
        }
    }

    /// Creates a fee payer authenticator.
    pub fn fee_payer(
        sender: AccountAuthenticator,
        secondary_signer_addresses: Vec<AccountAddress>,
        secondary_signers: Vec<AccountAuthenticator>,
        fee_payer_address: AccountAddress,
        fee_payer_signer: AccountAuthenticator,
    ) -> Self {
        Self::FeePayer {
            sender,
            secondary_signer_addresses,
            secondary_signers,
            fee_payer_address,
            fee_payer_signer,
        }
    }

    /// Creates a single sender authenticator.
    /// This is used for accounts with the unified key model (including multi-key accounts).
    pub fn single_sender(sender: AccountAuthenticator) -> Self {
        Self::SingleSender { sender }
    }

    /// Rewrites this transaction authenticator for `/transactions/simulate`.
    ///
    /// Delegates nested [`AccountAuthenticator`] values to
    /// [`AccountAuthenticator::for_simulate_endpoint`]. Top-level legacy
    /// [`TransactionAuthenticator::Ed25519`] / [`TransactionAuthenticator::MultiEd25519`]
    /// variants keep their public keys but zero signature bytes (there is no
    /// [`AccountAuthenticator::NoAccountAuthenticator`] field in those top-level
    /// authenticator shapes).
    #[must_use]
    pub fn for_simulate_endpoint(self) -> Self {
        match self {
            Self::Ed25519 {
                public_key,
                signature: _,
            } => Self::Ed25519 {
                public_key,
                signature: Ed25519Signature([0u8; 64]),
            },
            Self::MultiEd25519 {
                public_key,
                signature,
            } => Self::MultiEd25519 {
                public_key,
                signature: zeroed_multi_ed25519_signature(&signature),
            },
            Self::MultiAgent {
                sender,
                secondary_signer_addresses,
                secondary_signers,
            } => {
                let secondary: Vec<AccountAuthenticator> = secondary_signers
                    .into_iter()
                    .map(AccountAuthenticator::for_simulate_endpoint)
                    .collect();
                Self::multi_agent(
                    sender.for_simulate_endpoint(),
                    secondary_signer_addresses,
                    secondary,
                )
            }
            Self::FeePayer {
                sender,
                secondary_signer_addresses,
                secondary_signers,
                fee_payer_address,
                fee_payer_signer,
            } => {
                let secondary: Vec<AccountAuthenticator> = secondary_signers
                    .into_iter()
                    .map(AccountAuthenticator::for_simulate_endpoint)
                    .collect();
                Self::fee_payer(
                    sender.for_simulate_endpoint(),
                    secondary_signer_addresses,
                    secondary,
                    fee_payer_address,
                    fee_payer_signer.for_simulate_endpoint(),
                )
            }
            Self::SingleSender { sender } => Self::single_sender(sender.for_simulate_endpoint()),
        }
    }
}

impl AccountAuthenticator {
    /// Creates an Ed25519 account authenticator.
    pub fn ed25519(public_key: Vec<u8>, signature: Vec<u8>) -> Self {
        Self::Ed25519 {
            public_key: public_key.into(),
            signature: signature.into(),
        }
    }
    /// Creates a single-key account authenticator.
    pub fn single_key(public_key: Vec<u8>, signature: Vec<u8>) -> Self {
        Self::SingleKey {
            public_key,
            signature,
        }
    }

    /// Creates a multi-key account authenticator.
    pub fn multi_key(public_key: Vec<u8>, signature: Vec<u8>) -> Self {
        Self::MultiKey {
            public_key,
            signature,
        }
    }

    /// Creates a no account authenticator.
    pub fn no_account_authenticator() -> Self {
        Self::NoAccountAuthenticator
    }

    /// Rewrites this authenticator for the Aptos `/transactions/simulate` endpoint.
    ///
    /// The fullnode rejects requests whose authenticators contain a cryptographically
    /// **valid** signature (HTTP 400: "Simulated transactions must not have a valid
    /// signature"). The SDK applies this transform automatically before simulate HTTP
    /// calls so callers do not need to hand-replace authenticators.
    ///
    /// * [`SingleKey`](AccountAuthenticator::SingleKey)
    ///   keeps its public key and replaces the signature with a BCS-encoded
    ///   zeroed `AnySignature` for post-quantum accounts (7,856 bytes for
    ///   SLH-DSA-SHA2-128s, 2,420 bytes for ML-DSA-44) so simulation accounts
    ///   for the large key/signature size when estimating gas, and otherwise
    ///   becomes [`AccountAuthenticator::NoAccountAuthenticator`], matching the
    ///   common workaround for unified-key accounts.
    /// * [`Ed25519`](AccountAuthenticator::Ed25519), [`MultiEd25519`](AccountAuthenticator::MultiEd25519),
    ///   and [`MultiKey`](AccountAuthenticator::MultiKey) keep their public key material but replace
    ///   only the signature bytes with zeros. For `MultiEd25519` / `MultiKey` the surrounding
    ///   framing (signer count, per-signature variant tags/lengths, and the bitmap/`BitVec`) is
    ///   preserved so the rewritten authenticator still deserializes into a valid
    ///   `MultiEd25519Signature` / `MultiKeySignature` on the fullnode.
    #[must_use]
    pub fn for_simulate_endpoint(self) -> Self {
        match self {
            Self::NoAccountAuthenticator => Self::NoAccountAuthenticator,
            Self::Ed25519 {
                public_key,
                signature: _,
            } => Self::Ed25519 {
                public_key,
                signature: Ed25519Signature([0u8; 64]),
            },
            Self::MultiEd25519 {
                public_key,
                signature,
            } => Self::MultiEd25519 {
                public_key,
                signature: zeroed_multi_ed25519_signature(&signature),
            },
            Self::SingleKey {
                public_key,
                signature: _,
            } => {
                if let Some(signature) = zeroed_pq_single_key_signature(&public_key) {
                    Self::SingleKey {
                        public_key,
                        signature,
                    }
                } else {
                    Self::NoAccountAuthenticator
                }
            }
            Self::MultiKey {
                public_key,
                signature,
            } => Self::MultiKey {
                public_key,
                signature: zeroed_multi_key_signature(&signature),
            },
        }
    }

    /// Verifies the authenticator against a signing message.
    ///
    /// # Errors
    ///
    /// Returns an error if the authenticator does not verify for the message.
    pub fn verify(&self, message: &[u8]) -> crate::error::AptosResult<()> {
        match self {
            #[cfg(feature = "ed25519")]
            Self::Ed25519 {
                public_key,
                signature,
            } => {
                let public_key = crate::crypto::Ed25519PublicKey::from_bytes(&public_key.0)?;
                let signature = crate::crypto::Ed25519Signature::from_bytes(&signature.0)?;
                public_key.verify(message, &signature)
            }
            #[cfg(not(feature = "ed25519"))]
            Self::Ed25519 { .. } => Err(crate::error::AptosError::FeatureNotEnabled(
                "Ed25519 verification".into(),
            )),
            #[cfg(feature = "ed25519")]
            Self::MultiEd25519 {
                public_key,
                signature,
            } => {
                let public_key = crate::crypto::MultiEd25519PublicKey::from_bytes(public_key)?;
                let signature = crate::crypto::MultiEd25519Signature::from_bytes(signature)?;
                public_key.verify(message, &signature)
            }
            #[cfg(not(feature = "ed25519"))]
            Self::MultiEd25519 { .. } => Err(crate::error::AptosError::FeatureNotEnabled(
                "MultiEd25519 verification".into(),
            )),
            Self::SingleKey {
                public_key,
                signature,
            } => {
                let pk = crate::crypto::AnyPublicKey::from_bcs_bytes(public_key)?;
                let sig = crate::crypto::AnySignature::from_bcs_bytes(signature)?;
                if sig.is_bare_secp256r1() {
                    return Err(crate::error::AptosError::InvalidSignature(
                        "the chain only accepts secp256r1 signatures in a WebAuthn assertion"
                            .into(),
                    ));
                }
                pk.verify(message, &sig)
            }
            Self::MultiKey {
                public_key,
                signature,
            } => {
                let pk = crate::crypto::MultiKeyPublicKey::from_bytes(public_key)?;
                let sig = crate::crypto::MultiKeySignature::from_bytes(signature)?;
                pk.verify(message, &sig)
            }
            Self::NoAccountAuthenticator => Err(crate::error::AptosError::InvalidSignature(
                "no account authenticator cannot be verified".into(),
            )),
        }
    }

    /// Returns the account address implied by this authenticator's public key material.
    ///
    /// # Errors
    ///
    /// Returns an error if the contained public key bytes cannot be parsed.
    pub fn derived_address(&self) -> crate::error::AptosResult<AccountAddress> {
        match self {
            #[cfg(feature = "ed25519")]
            Self::Ed25519 { public_key, .. } => {
                let public_key = crate::crypto::Ed25519PublicKey::from_bytes(&public_key.0)?;
                Ok(public_key.to_address())
            }
            #[cfg(not(feature = "ed25519"))]
            Self::Ed25519 { .. } => Err(crate::error::AptosError::FeatureNotEnabled(
                "Ed25519 address derivation".into(),
            )),
            #[cfg(feature = "ed25519")]
            Self::MultiEd25519 { public_key, .. } => {
                let public_key = crate::crypto::MultiEd25519PublicKey::from_bytes(public_key)?;
                Ok(public_key.to_address())
            }
            #[cfg(not(feature = "ed25519"))]
            Self::MultiEd25519 { .. } => Err(crate::error::AptosError::FeatureNotEnabled(
                "MultiEd25519 address derivation".into(),
            )),
            Self::SingleKey { public_key, .. } => Ok(AccountAddress::new(
                crate::crypto::derive_authentication_key(
                    public_key,
                    crate::crypto::SINGLE_KEY_SCHEME,
                ),
            )),
            Self::MultiKey { public_key, .. } => {
                let pk = crate::crypto::MultiKeyPublicKey::from_bytes(public_key)?;
                Ok(pk.to_address())
            }
            Self::NoAccountAuthenticator => Err(crate::error::AptosError::InvalidSignature(
                "no account authenticator has no derived address".into(),
            )),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::{AnyPublicKey, AnySignature, MultiKeyPublicKey, MultiKeySignature};

    #[test]
    fn test_ed25519_authenticator() {
        let mut pk = [0u8; 32];
        pk[0..3].copy_from_slice(&[1, 2, 3]);
        let mut sig = [0u8; 64];
        sig[0..3].copy_from_slice(&[4, 5, 6]);

        let auth = Ed25519Authenticator::new(pk.to_vec(), sig.to_vec());
        let txn_auth: TransactionAuthenticator = auth.into();

        match txn_auth {
            TransactionAuthenticator::Ed25519 {
                public_key,
                signature,
            } => {
                assert_eq!(public_key.0[0..3], [1, 2, 3]);
                assert_eq!(signature.0[0..3], [4, 5, 6]);
            }
            _ => panic!("wrong authenticator type"),
        }
    }

    #[test]
    fn test_multi_agent_authenticator() {
        let sender = AccountAuthenticator::ed25519(vec![0; 32], vec![0; 64]);
        let auth = TransactionAuthenticator::multi_agent(sender, vec![], vec![]);

        match auth {
            TransactionAuthenticator::MultiAgent { .. } => {}
            _ => panic!("wrong authenticator type"),
        }
    }

    #[test]
    fn test_ed25519_bcs_format() {
        // Test that Ed25519 serializes WITH length prefixes (Aptos BCS format)
        let auth = TransactionAuthenticator::Ed25519 {
            public_key: Ed25519PublicKey([0xab; 32]),
            signature: Ed25519Signature([0xcd; 64]),
        };
        let bcs = aptos_bcs::to_bytes(&auth).unwrap();

        // Ed25519 variant should be index 0
        assert_eq!(bcs[0], 0, "Ed25519 variant index should be 0");
        // Next byte is length prefix for pubkey (32 = 0x20)
        assert_eq!(bcs[1], 32, "Pubkey length prefix should be 32");
        // Next 32 bytes should be the pubkey
        assert_eq!(bcs[2], 0xab, "First pubkey byte should be 0xab");
        // After pubkey (1 + 1 + 32 = 34), length prefix for signature (64 = 0x40)
        assert_eq!(bcs[34], 64, "Signature length prefix should be 64");
        // Signature starts at offset 35
        assert_eq!(bcs[35], 0xcd, "First signature byte should be 0xcd");
        // Total: 1 (variant) + 1 (pubkey len) + 32 (pubkey) + 1 (sig len) + 64 (sig) = 99
        assert_eq!(bcs.len(), 99, "BCS length should be 99");
    }

    #[test]
    fn test_ed25519_authenticator_into_account_authenticator() {
        let auth = Ed25519Authenticator::new(vec![0xaa; 32], vec![0xbb; 64]);
        let account_auth: AccountAuthenticator = auth.into();

        match account_auth {
            AccountAuthenticator::Ed25519 {
                public_key,
                signature,
            } => {
                assert_eq!(public_key.0[0], 0xaa);
                assert_eq!(signature.0[0], 0xbb);
            }
            _ => panic!("Expected Ed25519 variant"),
        }
    }

    #[test]
    fn test_transaction_authenticator_ed25519() {
        let auth = TransactionAuthenticator::ed25519(vec![0x11; 32], vec![0x22; 64]);
        match auth {
            TransactionAuthenticator::Ed25519 {
                public_key,
                signature,
            } => {
                assert_eq!(public_key.0[0], 0x11);
                assert_eq!(signature.0[0], 0x22);
            }
            _ => panic!("Expected Ed25519 variant"),
        }
    }

    #[test]
    fn test_transaction_authenticator_multi_ed25519() {
        let auth = TransactionAuthenticator::multi_ed25519(vec![0x33; 64], vec![0x44; 128]);
        match auth {
            TransactionAuthenticator::MultiEd25519 {
                public_key,
                signature,
            } => {
                assert_eq!(public_key.len(), 64);
                assert_eq!(signature.len(), 128);
            }
            _ => panic!("Expected MultiEd25519 variant"),
        }
    }

    #[test]
    fn test_fee_payer_authenticator() {
        let sender = AccountAuthenticator::ed25519(vec![0; 32], vec![0; 64]);
        let fee_payer = AccountAuthenticator::ed25519(vec![1; 32], vec![1; 64]);
        let fee_payer_address = AccountAddress::from_hex("0x123").unwrap();

        let auth = TransactionAuthenticator::fee_payer(
            sender,
            vec![],
            vec![],
            fee_payer_address,
            fee_payer,
        );

        match auth {
            TransactionAuthenticator::FeePayer {
                fee_payer_address: addr,
                ..
            } => {
                assert_eq!(addr, fee_payer_address);
            }
            _ => panic!("Expected FeePayer variant"),
        }
    }

    #[test]
    fn test_single_sender_authenticator() {
        let sender = AccountAuthenticator::ed25519(vec![0x55; 32], vec![0x66; 64]);
        let auth = TransactionAuthenticator::single_sender(sender);

        match auth {
            TransactionAuthenticator::SingleSender { sender } => match sender {
                AccountAuthenticator::Ed25519 { public_key, .. } => {
                    assert_eq!(public_key.0[0], 0x55);
                }
                _ => panic!("Expected Ed25519 sender"),
            },
            _ => panic!("Expected SingleSender variant"),
        }
    }

    #[test]
    fn test_account_authenticator_multi_key() {
        let auth = AccountAuthenticator::multi_key(vec![0x77; 100], vec![0x88; 200]);
        match auth {
            AccountAuthenticator::MultiKey {
                public_key,
                signature,
            } => {
                assert_eq!(public_key.len(), 100);
                assert_eq!(signature.len(), 200);
            }
            _ => panic!("Expected MultiKey variant"),
        }
    }

    #[test]
    fn test_ed25519_public_key_from_vec() {
        let pk: Ed25519PublicKey = vec![0x12; 32].into();
        assert_eq!(pk.0[0], 0x12);
        assert_eq!(pk.0.len(), 32);
    }

    #[test]
    fn test_ed25519_signature_from_vec() {
        let sig: Ed25519Signature = vec![0x34; 64].into();
        assert_eq!(sig.0[0], 0x34);
        assert_eq!(sig.0.len(), 64);
    }

    #[test]
    fn test_ed25519_public_key_bcs_roundtrip() {
        let pk = Ed25519PublicKey([0xef; 32]);
        let serialized = aptos_bcs::to_bytes(&pk).unwrap();
        // Aptos BCS format: 1 byte length prefix (32) + 32 bytes = 33 bytes
        assert_eq!(serialized.len(), 33);
        assert_eq!(serialized[0], 32); // Length prefix
        let deserialized: Ed25519PublicKey = aptos_bcs::from_bytes(&serialized).unwrap();
        assert_eq!(pk, deserialized);
    }

    #[test]
    fn test_ed25519_signature_bcs_roundtrip() {
        let sig = Ed25519Signature([0x99; 64]);
        let serialized = aptos_bcs::to_bytes(&sig).unwrap();
        let deserialized: Ed25519Signature = aptos_bcs::from_bytes(&serialized).unwrap();
        assert_eq!(sig, deserialized);
    }

    #[test]
    fn test_multi_agent_with_secondary_signers() {
        let sender = AccountAuthenticator::ed25519(vec![0; 32], vec![0; 64]);
        let secondary_signer1 = AccountAuthenticator::ed25519(vec![1; 32], vec![1; 64]);
        let secondary_signer2 = AccountAuthenticator::ed25519(vec![2; 32], vec![2; 64]);
        let addr1 = AccountAddress::from_hex("0x111").unwrap();
        let addr2 = AccountAddress::from_hex("0x222").unwrap();

        let auth = TransactionAuthenticator::multi_agent(
            sender,
            vec![addr1, addr2],
            vec![secondary_signer1, secondary_signer2],
        );

        match auth {
            TransactionAuthenticator::MultiAgent {
                secondary_signer_addresses,
                secondary_signers,
                ..
            } => {
                assert_eq!(secondary_signer_addresses.len(), 2);
                assert_eq!(secondary_signers.len(), 2);
            }
            _ => panic!("Expected MultiAgent variant"),
        }
    }

    #[test]
    fn test_transaction_authenticator_bcs_roundtrip() {
        let auth = TransactionAuthenticator::Ed25519 {
            public_key: Ed25519PublicKey([0x11; 32]),
            signature: Ed25519Signature([0x22; 64]),
        };

        let serialized = aptos_bcs::to_bytes(&auth).unwrap();
        let deserialized: TransactionAuthenticator = aptos_bcs::from_bytes(&serialized).unwrap();

        assert_eq!(auth, deserialized);
    }

    #[test]
    fn test_account_authenticator_bcs_roundtrip() {
        let auth = AccountAuthenticator::Ed25519 {
            public_key: Ed25519PublicKey([0x33; 32]),
            signature: Ed25519Signature([0x44; 64]),
        };

        let serialized = aptos_bcs::to_bytes(&auth).unwrap();
        let deserialized: AccountAuthenticator = aptos_bcs::from_bytes(&serialized).unwrap();

        assert_eq!(auth, deserialized);
    }

    /// `Deserialize` must be the exact inverse of the wire-format `Serialize`
    /// for `SingleKey` / `MultiKey` (previously it expected an SDK-private,
    /// length-prefixed layout and failed on chain-format bytes with
    /// `RemainingInput`).
    #[test]
    fn test_single_and_multi_key_authenticator_wire_bcs_roundtrip() {
        use crate::crypto::{AnyPublicKeyVariant, AnySignatureVariant};

        let ed_pk = AnyPublicKey::new(AnyPublicKeyVariant::Ed25519, vec![0x11; 32]);
        let k1_pk = AnyPublicKey::new(AnyPublicKeyVariant::Secp256k1, vec![0x04; 65]);
        let ed_sig = AnySignature::new(AnySignatureVariant::Ed25519, vec![0x22; 64]);
        // WebAuthn-shaped `AnySignature` payload:
        // Secp256r1Ecdsa(0) || sig(64) || authenticator_data || client_data_json.
        let mut webauthn = vec![0x00, 64];
        webauthn.extend([0x33; 64]);
        webauthn.extend([3, 0xaa, 0xbb, 0xcc]);
        webauthn.extend([2, b'{', b'}']);
        let r1_sig = AnySignature::new(AnySignatureVariant::Secp256r1, webauthn);

        let single = AccountAuthenticator::single_key(ed_pk.to_bcs_bytes(), ed_sig.to_bcs_bytes());
        let single_webauthn = AccountAuthenticator::single_key(
            AnyPublicKey::new(AnyPublicKeyVariant::Secp256r1, vec![0x04; 65]).to_bcs_bytes(),
            r1_sig.to_bcs_bytes(),
        );
        let mk_pk = MultiKeyPublicKey::new(vec![ed_pk, k1_pk], 2).unwrap();
        let mk_sig = MultiKeySignature::new(vec![
            (0, ed_sig),
            (
                1,
                AnySignature::new(AnySignatureVariant::Secp256k1, vec![0x44; 64]),
            ),
        ])
        .unwrap();
        let multi = AccountAuthenticator::multi_key(mk_pk.to_bytes(), mk_sig.to_bytes());

        for auth in [single, single_webauthn, multi] {
            let bytes = aptos_bcs::to_bytes(&auth).unwrap();
            let back: AccountAuthenticator = aptos_bcs::from_bytes(&bytes).unwrap();
            assert_eq!(back, auth);
            assert_eq!(aptos_bcs::to_bytes(&back).unwrap(), bytes);

            let txn_auth = TransactionAuthenticator::single_sender(auth);
            let bytes = aptos_bcs::to_bytes(&txn_auth).unwrap();
            let back: TransactionAuthenticator = aptos_bcs::from_bytes(&bytes).unwrap();
            assert_eq!(back, txn_auth);
        }
    }

    #[test]
    fn test_account_authenticator_single_key() {
        let auth = AccountAuthenticator::single_key(vec![0x55; 33], vec![0x66; 65]);
        match auth {
            AccountAuthenticator::SingleKey {
                public_key,
                signature,
            } => {
                assert_eq!(public_key.len(), 33);
                assert_eq!(signature.len(), 65);
            }
            _ => panic!("Expected SingleKey variant"),
        }
    }

    #[test]
    fn test_account_authenticator_single_key_bcs_wire_format() {
        // The on-chain `AccountAuthenticator::SingleKey { authenticator: SingleKeyAuthenticator }`
        // BCS encoding is:
        //   * variant tag (ULEB128 of 2) -> 1 byte
        //   * BCS(SingleKeyAuthenticator) = BCS(AnyPublicKey) || BCS(AnySignature)
        //
        // The inner public_key/signature byte runs already start with their own
        // enum/struct tags, so they must be emitted *without* any additional
        // length prefix. Verify this by hand-building the expected output.
        let pk = vec![0x77; 33]; // simulated AnyPublicKey bytes
        let sig = vec![0x88; 65]; // simulated AnySignature bytes

        let auth = AccountAuthenticator::SingleKey {
            public_key: pk.clone(),
            signature: sig.clone(),
        };

        let serialized = aptos_bcs::to_bytes(&auth).unwrap();
        let mut expected = Vec::new();
        expected.push(2u8); // variant tag
        expected.extend_from_slice(&pk);
        expected.extend_from_slice(&sig);
        assert_eq!(
            serialized, expected,
            "SingleKey wire format must be variant tag + raw pubkey bytes + raw signature bytes \
             (no inner length prefixes)"
        );
    }

    #[cfg(feature = "ed25519")]
    #[test]
    fn test_account_authenticator_single_key_verify_and_derived_address() {
        use crate::crypto::{Ed25519PrivateKey, SINGLE_KEY_SCHEME, derive_authentication_key};

        let private_key = Ed25519PrivateKey::generate();
        let message = b"single-key verify test";
        let public_key = crate::crypto::AnyPublicKey::ed25519(&private_key.public_key());
        let signature = crate::crypto::AnySignature::ed25519(&private_key.sign(message));
        let auth =
            AccountAuthenticator::single_key(public_key.to_bcs_bytes(), signature.to_bcs_bytes());

        auth.verify(message).unwrap();
        let expected = AccountAddress::new(derive_authentication_key(
            &public_key.to_bcs_bytes(),
            SINGLE_KEY_SCHEME,
        ));
        assert_eq!(auth.derived_address().unwrap(), expected);
    }

    #[cfg(feature = "slh-dsa-sha2-128s")]
    #[test]
    fn test_account_authenticator_single_key_slh_verify_and_derived_address() {
        use crate::crypto::{AnyPublicKey, AnySignature};

        // Reuse the shared SLH fixture: 1 verify below, 0 signs/keygens.
        let f = crate::crypto::slh_dsa_sha2_128s::test_support::fixture();
        let private_key = &f.private_key;
        let message = crate::crypto::slh_dsa_sha2_128s::test_support::MESSAGE;
        let public_key = AnyPublicKey::slh_dsa_sha2_128s(&f.public_key);
        let signature = AnySignature::slh_dsa_sha2_128s(&f.signature);
        // Pin the divergent variant indices: PK 5, signature 4.
        assert_eq!(public_key.to_bcs_bytes()[0], 5);
        assert_eq!(signature.to_bcs_bytes()[0], 4);
        let auth =
            AccountAuthenticator::single_key(public_key.to_bcs_bytes(), signature.to_bcs_bytes());

        auth.verify(message).unwrap();
        // Wrong-message rejection is already covered by the crypto and
        // multi_key SLH tests; don't pay for a second SLH verify here.
        assert_eq!(
            auth.derived_address().unwrap(),
            private_key.public_key().to_address()
        );

        // Wire format: variant tag 2, then PK BCS inline, then signature BCS inline.
        let serialized = aptos_bcs::to_bytes(&auth).unwrap();
        assert_eq!(serialized[0], 2, "AccountAuthenticator::SingleKey variant");
        assert_eq!(serialized[1], 5, "AnyPublicKey::SlhDsa_Sha2_128s variant");
        assert_eq!(
            serialized.len(),
            1 + public_key.to_bcs_bytes().len() + signature.to_bcs_bytes().len()
        );
    }

    #[cfg(feature = "ml-dsa-44")]
    #[test]
    fn test_account_authenticator_single_key_ml_dsa_44_verify_and_derived_address() {
        use crate::crypto::{AnyPublicKey, AnySignature};

        let f = crate::crypto::ml_dsa_44::test_support::fixture();
        let private_key = &f.private_key;
        let message = crate::crypto::ml_dsa_44::test_support::MESSAGE;
        let public_key = AnyPublicKey::ml_dsa_44(&f.public_key);
        let signature = AnySignature::ml_dsa_44(&f.signature);
        // Pin the divergent variant indices: PK 6, signature 5.
        assert_eq!(public_key.to_bcs_bytes()[0], 6);
        assert_eq!(signature.to_bcs_bytes()[0], 5);
        let auth =
            AccountAuthenticator::single_key(public_key.to_bcs_bytes(), signature.to_bcs_bytes());

        auth.verify(message).unwrap();
        assert!(auth.verify(b"wrong message").is_err());
        assert_eq!(
            auth.derived_address().unwrap(),
            private_key.public_key().to_address()
        );

        // Wire format: variant tag 2, then PK BCS inline (1315B), then sig BCS inline (2423B).
        let serialized = aptos_bcs::to_bytes(&auth).unwrap();
        assert_eq!(serialized[0], 2, "AccountAuthenticator::SingleKey variant");
        assert_eq!(serialized[1], 6, "AnyPublicKey::MlDsa44 variant");
        assert_eq!(&serialized[2..4], &[0xA0, 0x0A], "ULEB128(1312)");
        assert_eq!(
            serialized.len(),
            1 + public_key.to_bcs_bytes().len() + signature.to_bcs_bytes().len()
        );

        let back: AccountAuthenticator = aptos_bcs::from_bytes(&serialized).unwrap();
        assert_eq!(back, auth);
    }

    #[cfg(feature = "ed25519")]
    #[test]
    fn test_account_authenticator_multi_ed25519_verify_and_derived_address() {
        use crate::account::{Account, MultiEd25519Account};
        use crate::crypto::Ed25519PrivateKey;

        let account = MultiEd25519Account::new(
            vec![Ed25519PrivateKey::generate(), Ed25519PrivateKey::generate()],
            2,
        )
        .unwrap();
        let message = b"multi-ed25519 verify test";
        let auth = AccountAuthenticator::MultiEd25519 {
            public_key: account.public_key_bytes(),
            signature: account.sign(message).unwrap().to_bytes(),
        };

        auth.verify(message).unwrap();
        assert_eq!(auth.derived_address().unwrap(), account.address());
    }

    #[test]
    fn test_no_account_authenticator() {
        let auth = AccountAuthenticator::no_account_authenticator();
        match auth {
            AccountAuthenticator::NoAccountAuthenticator => {}
            _ => panic!("Expected NoAccountAuthenticator variant"),
        }
    }

    #[cfg(feature = "ed25519")]
    #[test]
    fn test_account_authenticator_for_simulate_endpoint_single_key_to_no_account() {
        let auth = AccountAuthenticator::single_key(vec![0x01, 0x02], vec![0x03, 0x04]);
        let sanitized = auth.for_simulate_endpoint();
        assert!(matches!(
            sanitized,
            AccountAuthenticator::NoAccountAuthenticator
        ));
    }

    #[cfg(feature = "ed25519")]
    #[test]
    fn test_transaction_authenticator_for_simulate_endpoint_single_sender_strips_single_key() {
        let sender = AccountAuthenticator::single_key(vec![0x05, 0x06], vec![0x07, 0x08]);
        let auth = TransactionAuthenticator::single_sender(sender);
        let sanitized = auth.for_simulate_endpoint();
        assert!(matches!(
            sanitized,
            TransactionAuthenticator::SingleSender { ref sender }
                if matches!(sender, AccountAuthenticator::NoAccountAuthenticator)
        ));
    }

    #[cfg(feature = "ed25519")]
    #[test]
    fn test_transaction_authenticator_for_simulate_endpoint_ed25519_zeros_sig() {
        let auth = TransactionAuthenticator::Ed25519 {
            public_key: Ed25519PublicKey([7u8; 32]),
            signature: Ed25519Signature([9u8; 64]),
        };
        let sanitized = auth.for_simulate_endpoint();
        match sanitized {
            TransactionAuthenticator::Ed25519 { signature, .. } => {
                assert_eq!(signature.0, [0u8; 64]);
            }
            _ => panic!("expected Ed25519"),
        }
    }

    #[test]
    fn test_no_account_authenticator_verify_and_derived_address_errors() {
        let auth = AccountAuthenticator::NoAccountAuthenticator;
        assert!(auth.verify(b"no-auth").is_err());
        assert!(auth.derived_address().is_err());
    }

    #[test]
    fn test_no_account_authenticator_bcs_roundtrip() {
        let auth = AccountAuthenticator::NoAccountAuthenticator;

        let serialized = aptos_bcs::to_bytes(&auth).unwrap();
        // NoAccountAuthenticator should be variant index 4
        assert_eq!(
            serialized[0], 4,
            "NoAccountAuthenticator variant index should be 4"
        );
        // It should be just the variant index, no payload
        assert_eq!(
            serialized.len(),
            1,
            "NoAccountAuthenticator should be 1 byte"
        );
        let deserialized: AccountAuthenticator = aptos_bcs::from_bytes(&serialized).unwrap();
        assert_eq!(auth, deserialized);
    }

    #[test]
    fn test_single_sender_with_single_key() {
        let sender = AccountAuthenticator::single_key(vec![0x99; 33], vec![0xaa; 65]);
        let auth = TransactionAuthenticator::single_sender(sender);

        match auth {
            TransactionAuthenticator::SingleSender { sender } => match sender {
                AccountAuthenticator::SingleKey { public_key, .. } => {
                    assert_eq!(public_key.len(), 33);
                }
                _ => panic!("Expected SingleKey sender"),
            },
            _ => panic!("Expected SingleSender variant"),
        }
    }

    #[test]
    fn test_account_authenticator_variant_indices() {
        // Verify all variant indices match Aptos core
        let ed25519 = AccountAuthenticator::ed25519(vec![0; 32], vec![0; 64]);
        let multi_ed25519 = AccountAuthenticator::MultiEd25519 {
            public_key: vec![0; 64],
            signature: vec![0; 128],
        };
        let single_key = AccountAuthenticator::single_key(vec![0; 33], vec![0; 65]);
        let multi_key = AccountAuthenticator::multi_key(vec![0; 100], vec![0; 200]);
        let no_account = AccountAuthenticator::no_account_authenticator();

        assert_eq!(aptos_bcs::to_bytes(&ed25519).unwrap()[0], 0, "Ed25519 = 0");
        assert_eq!(
            aptos_bcs::to_bytes(&multi_ed25519).unwrap()[0],
            1,
            "MultiEd25519 = 1"
        );
        assert_eq!(
            aptos_bcs::to_bytes(&single_key).unwrap()[0],
            2,
            "SingleKey = 2"
        );
        assert_eq!(
            aptos_bcs::to_bytes(&multi_key).unwrap()[0],
            3,
            "MultiKey = 3"
        );
        assert_eq!(
            aptos_bcs::to_bytes(&no_account).unwrap()[0],
            4,
            "NoAccountAuthenticator = 4"
        );
    }

    #[test]
    fn test_ed25519_public_key_try_from_bytes_valid() {
        let bytes = vec![0x12; 32];
        let pk = Ed25519PublicKey::try_from_bytes(&bytes).unwrap();
        assert_eq!(pk.0[0], 0x12);
    }

    #[test]
    fn test_ed25519_public_key_try_from_bytes_invalid_length() {
        let bytes = vec![0x12; 16]; // Wrong length
        let result = Ed25519PublicKey::try_from_bytes(&bytes);
        assert!(result.is_err());
    }

    #[test]
    fn test_ed25519_signature_try_from_bytes_valid() {
        let bytes = vec![0x34; 64];
        let sig = Ed25519Signature::try_from_bytes(&bytes).unwrap();
        assert_eq!(sig.0[0], 0x34);
    }

    #[test]
    fn test_ed25519_signature_try_from_bytes_invalid_length() {
        let bytes = vec![0x34; 32]; // Wrong length
        let result = Ed25519Signature::try_from_bytes(&bytes);
        assert!(result.is_err());
    }

    #[test]
    fn test_transaction_authenticator_variant_indices() {
        // Verify transaction authenticator variant indices
        let ed25519 = TransactionAuthenticator::ed25519(vec![0; 32], vec![0; 64]);
        let multi_ed25519 = TransactionAuthenticator::multi_ed25519(vec![0; 64], vec![0; 128]);
        let sender = AccountAuthenticator::ed25519(vec![0; 32], vec![0; 64]);
        let multi_agent = TransactionAuthenticator::multi_agent(sender.clone(), vec![], vec![]);
        let fee_payer = TransactionAuthenticator::fee_payer(
            sender.clone(),
            vec![],
            vec![],
            AccountAddress::ONE,
            sender.clone(),
        );
        let single_sender = TransactionAuthenticator::single_sender(sender);

        assert_eq!(aptos_bcs::to_bytes(&ed25519).unwrap()[0], 0, "Ed25519 = 0");
        assert_eq!(
            aptos_bcs::to_bytes(&multi_ed25519).unwrap()[0],
            1,
            "MultiEd25519 = 1"
        );
        assert_eq!(
            aptos_bcs::to_bytes(&multi_agent).unwrap()[0],
            2,
            "MultiAgent = 2"
        );
        assert_eq!(
            aptos_bcs::to_bytes(&fee_payer).unwrap()[0],
            3,
            "FeePayer = 3"
        );
        assert_eq!(
            aptos_bcs::to_bytes(&single_sender).unwrap()[0],
            4,
            "SingleSender = 4"
        );
    }

    #[test]
    fn test_single_key_single_sender_bcs_wire_format() {
        // Pin the byte-for-byte wire layout of
        // `TransactionAuthenticator::SingleSender(AccountAuthenticator::SingleKey)`
        // so that a future regression in the hand-rolled Serialize impl is
        // caught at unit-test time (rather than at submission time on the
        // chain). The inner AnyPublicKey / AnySignature payloads must be
        // emitted *inline* after the variant tags -- no outer length prefixes.
        let mut pk = vec![0u8; 67];
        pk[0] = 0x02; // AnyPublicKey::Secp256r1Ecdsa variant
        pk[1] = 65; // ULEB128(65)
        pk[2] = 0x04; // SEC1 uncompressed marker
        let mut sig = vec![0u8; 66];
        sig[0] = 0x02; // AnySignature::WebAuthn variant
        sig[1] = 64; // ULEB128(64)

        let auth = AccountAuthenticator::single_key(pk.clone(), sig.clone());
        let bytes = aptos_bcs::to_bytes(&auth).unwrap();
        let mut expected_inner = Vec::new();
        expected_inner.push(2u8); // AccountAuthenticator::SingleKey variant tag
        expected_inner.extend_from_slice(&pk); // AnyPublicKey inline (no length prefix)
        expected_inner.extend_from_slice(&sig); // AnySignature inline (no length prefix)
        assert_eq!(bytes, expected_inner);

        let txn = TransactionAuthenticator::single_sender(auth);
        let bytes = aptos_bcs::to_bytes(&txn).unwrap();
        let mut expected_outer = Vec::new();
        expected_outer.push(4u8); // TransactionAuthenticator::SingleSender variant tag
        expected_outer.extend_from_slice(&expected_inner);
        assert_eq!(bytes, expected_outer);
    }

    #[test]
    fn test_multi_key_authenticator_bcs_wire_format() {
        // Same logic as test_account_authenticator_single_key_bcs_wire_format, but for
        // MultiKey. The on-chain `AccountAuthenticator::MultiKey { authenticator: MultiKeyAuthenticator }`
        // BCS encoding is:
        //   * variant tag (ULEB128 of 3) -> 1 byte
        //   * BCS(MultiKeyPublicKey) || BCS(MultiKeySignature)
        // Each inner blob already carries its own structural framing.
        let pk = vec![0xaa; 100];
        let sig = vec![0xbb; 200];
        let auth = AccountAuthenticator::multi_key(pk.clone(), sig.clone());

        let serialized = aptos_bcs::to_bytes(&auth).unwrap();
        let mut expected = Vec::new();
        expected.push(3u8); // variant tag
        expected.extend_from_slice(&pk);
        expected.extend_from_slice(&sig);
        assert_eq!(
            serialized, expected,
            "MultiKey wire format must be variant tag + raw pubkey bytes + raw signature bytes"
        );
    }

    #[test]
    fn test_multi_key_authenticator_bcs_rejects_keyless_public_key() {
        let mk_pk = MultiKeyPublicKey::new(
            vec![AnyPublicKey::new(
                crate::crypto::AnyPublicKeyVariant::Keyless,
                vec![],
            )],
            1,
        )
        .unwrap();
        let mk_sig = MultiKeySignature::new(vec![(
            0,
            AnySignature::new(crate::crypto::AnySignatureVariant::Ed25519, vec![0x66; 64]),
        )])
        .unwrap();
        let auth = AccountAuthenticator::multi_key(mk_pk.to_bytes(), mk_sig.to_bytes());

        let serialized = aptos_bcs::to_bytes(&auth).unwrap();
        let result: Result<AccountAuthenticator, _> = aptos_bcs::from_bytes(&serialized);
        assert!(result.is_err());
    }

    #[test]
    fn test_multi_ed25519_authenticator_bcs_roundtrip() {
        let auth = AccountAuthenticator::MultiEd25519 {
            public_key: vec![0xcc; 64],
            signature: vec![0xdd; 128],
        };

        let serialized = aptos_bcs::to_bytes(&auth).unwrap();
        // MultiEd25519 should be variant index 1
        assert_eq!(serialized[0], 1, "MultiEd25519 variant index should be 1");
        let deserialized: AccountAuthenticator = aptos_bcs::from_bytes(&serialized).unwrap();
        assert_eq!(auth, deserialized);
    }

    #[test]
    fn test_ed25519_public_key_deserialize_invalid_length() {
        // Serialize with wrong length (use 16 bytes instead of 32)
        let mut bytes = vec![16u8]; // Length prefix
        bytes.extend_from_slice(&[0xab; 16]); // Only 16 bytes
        let result: Result<Ed25519PublicKey, _> = aptos_bcs::from_bytes(&bytes);
        assert!(result.is_err());
    }

    #[test]
    fn test_ed25519_signature_deserialize_invalid_length() {
        // Serialize with wrong length (use 32 bytes instead of 64)
        let mut bytes = vec![32u8]; // Length prefix
        bytes.extend_from_slice(&[0xab; 32]); // Only 32 bytes
        let result: Result<Ed25519Signature, _> = aptos_bcs::from_bytes(&bytes);
        assert!(result.is_err());
    }

    #[cfg(feature = "ed25519")]
    #[test]
    fn test_account_authenticator_for_simulate_endpoint_multi_ed25519_stays_valid() {
        use crate::account::{Account, MultiEd25519Account};
        use crate::crypto::{Ed25519PrivateKey, MultiEd25519Signature};

        let account = MultiEd25519Account::new(
            vec![
                Ed25519PrivateKey::generate(),
                Ed25519PrivateKey::generate(),
                Ed25519PrivateKey::generate(),
            ],
            2,
        )
        .unwrap();
        let message = b"multi-ed25519 simulate test";
        let original_sig_bytes = account.sign(message).unwrap().to_bytes();
        let original = MultiEd25519Signature::from_bytes(&original_sig_bytes).unwrap();

        let auth = AccountAuthenticator::MultiEd25519 {
            public_key: account.public_key_bytes(),
            signature: original_sig_bytes.clone(),
        };

        let AccountAuthenticator::MultiEd25519 { signature, .. } = auth.for_simulate_endpoint()
        else {
            panic!("expected MultiEd25519 after simulate rewrite");
        };

        // Same total blob length as the input.
        assert_eq!(signature.len(), original_sig_bytes.len());

        // The rewritten blob must still deserialize into a valid
        // MultiEd25519Signature with the SAME signer count and SAME bitmap.
        let rewritten = MultiEd25519Signature::from_bytes(&signature).unwrap();
        assert_eq!(rewritten.num_signatures(), original.num_signatures());
        assert_eq!(rewritten.bitmap(), original.bitmap());

        // Every signature scalar byte is zero (only the 4-byte bitmap survives).
        assert!(signature[..signature.len() - 4].iter().all(|b| *b == 0));
        for (_, sig) in rewritten.signatures() {
            let sig_bytes = sig.to_bytes();
            assert_eq!(sig_bytes.len(), 64);
            assert!(sig_bytes.iter().all(|b| *b == 0));
        }
    }

    #[cfg(feature = "ed25519")]
    #[test]
    fn test_account_authenticator_for_simulate_endpoint_multi_key_stays_valid() {
        use crate::crypto::{
            AnyPublicKey, AnySignature, Ed25519PrivateKey, MultiKeyPublicKey, MultiKeySignature,
        };

        let sk0 = Ed25519PrivateKey::generate();
        let sk1 = Ed25519PrivateKey::generate();
        let sk2 = Ed25519PrivateKey::generate();
        let pk = MultiKeyPublicKey::new(
            vec![
                AnyPublicKey::ed25519(&sk0.public_key()),
                AnyPublicKey::ed25519(&sk1.public_key()),
                AnyPublicKey::ed25519(&sk2.public_key()),
            ],
            2,
        )
        .unwrap();
        let message = b"multi-key simulate test";
        let original = MultiKeySignature::new(vec![
            (0, AnySignature::ed25519(&sk0.sign(message))),
            (2, AnySignature::ed25519(&sk2.sign(message))),
        ])
        .unwrap();
        let original_sig_bytes = original.to_bytes();

        let auth = AccountAuthenticator::multi_key(pk.to_bytes(), original_sig_bytes.clone());
        let AccountAuthenticator::MultiKey { signature, .. } = auth.for_simulate_endpoint() else {
            panic!("expected MultiKey after simulate rewrite");
        };

        // Same total blob length as the input.
        assert_eq!(signature.len(), original_sig_bytes.len());

        // The rewritten blob must still deserialize into a valid MultiKeySignature
        // with the SAME signer count and SAME bitmap, but zeroed signature bytes.
        let rewritten = MultiKeySignature::from_bytes(&signature).unwrap();
        assert_eq!(rewritten.num_signatures(), original.num_signatures());
        assert_eq!(rewritten.bitmap(), original.bitmap());
        for ((idx_r, sig_r), (idx_o, sig_o)) in
            rewritten.signatures().iter().zip(original.signatures())
        {
            assert_eq!(idx_r, idx_o);
            assert_eq!(sig_r.variant, sig_o.variant);
            assert_eq!(sig_r.bytes.len(), sig_o.bytes.len());
            assert!(sig_r.bytes.iter().all(|b| *b == 0));
        }
    }

    #[test]
    fn test_zeroed_multi_ed25519_signature_wire_layout_pinned() {
        // Fixed input: two 64-byte signatures for signers {0, 2}. Aptos MSB-first
        // bitmap for {0, 2} is 0b1010_0000 in byte 0.
        let mut input = Vec::new();
        input.extend_from_slice(&[0x11u8; 64]);
        input.extend_from_slice(&[0x22u8; 64]);
        input.extend_from_slice(&[0b1010_0000, 0x00, 0x00, 0x00]);

        let out = zeroed_multi_ed25519_signature(&input);

        // Expected: all 128 signature bytes zeroed, 4-byte bitmap preserved.
        let mut expected = vec![0u8; 128];
        expected.extend_from_slice(&[0b1010_0000, 0x00, 0x00, 0x00]);
        assert_eq!(out, expected);
    }

    #[test]
    fn test_zeroed_multi_key_signature_wire_layout_pinned() {
        // Fixed input: two Ed25519 AnySignatures for signers {0, 1}.
        // Layout: ULEB(num_sigs=2) || (0x00 0x40 payload)*2 || ULEB(4) || bitmap.
        // MSB-first bitmap for {0, 1} is 0b1100_0000.
        let mut input = vec![0x02u8]; // num_sigs = 2
        input.extend_from_slice(&[0x00, 0x40]); // Ed25519 variant + ULEB128(64)
        input.extend_from_slice(&[0xaa; 64]);
        input.extend_from_slice(&[0x00, 0x40]);
        input.extend_from_slice(&[0xbb; 64]);
        input.push(0x04); // BCS BitVec length prefix
        input.extend_from_slice(&[0b1100_0000, 0x00, 0x00, 0x00]);

        let out = zeroed_multi_key_signature(&input);

        let mut expected = vec![0x02u8];
        expected.extend_from_slice(&[0x00, 0x40]);
        expected.extend_from_slice(&[0u8; 64]);
        expected.extend_from_slice(&[0x00, 0x40]);
        expected.extend_from_slice(&[0u8; 64]);
        expected.push(0x04);
        expected.extend_from_slice(&[0b1100_0000, 0x00, 0x00, 0x00]);
        assert_eq!(
            out, expected,
            "simulate-rewritten MultiKey signature wire layout drifted"
        );

        // And it still deserializes into a valid MultiKeySignature.
        let parsed = crate::crypto::MultiKeySignature::from_bytes(&out).unwrap();
        assert_eq!(parsed.num_signatures(), 2);
        assert_eq!(parsed.bitmap(), &[0b1100_0000, 0x00, 0x00, 0x00]);
    }

    #[test]
    fn test_account_authenticator_for_simulate_endpoint_slh_dsa_keeps_zeroed_single_key() {
        use crate::crypto::{AnyPublicKey, AnyPublicKeyVariant, AnySignature, AnySignatureVariant};

        let pk = AnyPublicKey::new(AnyPublicKeyVariant::SlhDsaSha2_128s, vec![0x11u8; 32]);
        let pk_bcs = pk.to_bcs_bytes();
        let sig = AnySignature::new(AnySignatureVariant::SlhDsaSha2_128s, vec![0xAAu8; 7856]);
        let sig_bcs = sig.to_bcs_bytes();

        let auth = AccountAuthenticator::single_key(pk_bcs.clone(), sig_bcs);
        let sanitized = auth.for_simulate_endpoint();

        let AccountAuthenticator::SingleKey {
            public_key,
            signature,
        } = sanitized
        else {
            panic!("expected SLH-DSA SingleKey authenticator to be preserved for simulation");
        };

        assert_eq!(public_key, pk_bcs);
        assert_eq!(signature.len(), 1 + 2 + 7856);
        assert_eq!(
            signature[0], 4,
            "AnySignature::SlhDsa_Sha2_128s variant tag"
        );
        assert_eq!(&signature[1..3], &[0xB0, 0x3D], "ULEB128(7856)");
        assert!(signature[3..].iter().all(|&b| b == 0));

        let parsed = AnySignature::from_bcs_bytes(&signature).unwrap();
        assert_eq!(parsed.variant, AnySignatureVariant::SlhDsaSha2_128s);
        assert_eq!(parsed.bytes.len(), 7856);
        assert!(parsed.bytes.iter().all(|&b| b == 0));
    }

    #[test]
    fn test_account_authenticator_for_simulate_endpoint_ml_dsa_44_keeps_zeroed_single_key() {
        use crate::crypto::{AnyPublicKey, AnyPublicKeyVariant, AnySignature, AnySignatureVariant};

        let pk = AnyPublicKey::new(AnyPublicKeyVariant::MlDsa44, vec![0x11u8; 1312]);
        let pk_bcs = pk.to_bcs_bytes();
        let sig = AnySignature::new(AnySignatureVariant::MlDsa44, vec![0xAAu8; 2420]);
        let sig_bcs = sig.to_bcs_bytes();

        let auth = AccountAuthenticator::single_key(pk_bcs.clone(), sig_bcs);
        let sanitized = auth.for_simulate_endpoint();

        let AccountAuthenticator::SingleKey {
            public_key,
            signature,
        } = sanitized
        else {
            panic!("expected ML-DSA-44 SingleKey authenticator to be preserved for simulation");
        };

        assert_eq!(public_key, pk_bcs);
        assert_eq!(signature.len(), 1 + 2 + 2420);
        assert_eq!(signature[0], 5, "AnySignature::MlDsa44 variant tag");
        assert_eq!(&signature[1..3], &[0xF4, 0x12], "ULEB128(2420)");
        assert!(signature[3..].iter().all(|&b| b == 0));

        let parsed = AnySignature::from_bcs_bytes(&signature).unwrap();
        assert_eq!(parsed.variant, AnySignatureVariant::MlDsa44);
        assert_eq!(parsed.bytes.len(), 2420);
        assert!(parsed.bytes.iter().all(|&b| b == 0));
    }

    #[test]
    fn test_ed25519_account_authenticator_bcs_roundtrip() {
        let auth = AccountAuthenticator::ed25519(vec![0x55; 32], vec![0x66; 64]);
        let bytes = aptos_bcs::to_bytes(&auth).unwrap();
        let back: AccountAuthenticator = aptos_bcs::from_bytes(&bytes).unwrap();
        assert_eq!(back, auth);
    }

    #[test]
    fn test_single_key_authenticator_bcs_rejects_keyless() {
        // SingleKey { AnyPublicKey::Keyless(..), .. }: the SDK does not model
        // keyless material, so parsing must fail rather than misread it.
        let bytes = [2u8, 3, 0, 0];
        let err = aptos_bcs::from_bytes::<AccountAuthenticator>(&bytes).unwrap_err();
        assert!(err.to_string().contains("keyless"), "{err}");
    }

    /// BCS `AccountAuthenticator::SingleKey` with raw (unvalidated) inner
    /// lengths: tag 2 || `AnyPublicKey(pk_tag, pk_len)` || `AnySignature(sig_tag, sig_len)`.
    fn raw_single_key_bytes(pk_tag: u8, pk_len: usize, sig_tag: u8, sig_len: usize) -> Vec<u8> {
        use crate::crypto::multi_key::uleb128_encode;
        let mut bytes = vec![2u8, pk_tag];
        bytes.extend(uleb128_encode(pk_len));
        bytes.extend(std::iter::repeat_n(0x11u8, pk_len));
        bytes.push(sig_tag);
        bytes.extend(uleb128_encode(sig_len));
        bytes.extend(std::iter::repeat_n(0x22u8, sig_len));
        bytes
    }

    #[test]
    fn test_single_key_authenticator_bcs_rejects_wrong_inner_lengths() {
        // (pk_tag, pk_len, sig_tag, sig_len): every case violates an exact
        // aptos-core length (Ed25519 32/64, secp256k1 65/64, secp256r1 pk 65,
        // SLH-DSA-SHA2-128s 32/7856, ML-DSA-44 1312/2420), so the chain cannot parse it.
        let cases: &[(u8, usize, u8, usize)] = &[
            (5, 31, 4, 7856),
            (5, 32, 4, 100),
            (5, 0, 4, 0),
            (5, 33, 4, 7857),
            (5, 32, 4, 7855),
            (6, 1311, 5, 2420),
            (6, 1313, 5, 2420),
            (6, 1312, 5, 2419),
            (6, 1312, 5, 2421),
            (6, 0, 5, 0),
            (0, 31, 0, 64),
            (0, 32, 0, 63),
            (0, 33, 0, 65),
            (1, 33, 1, 64),
            (1, 64, 1, 64),
            (1, 65, 1, 63),
            (2, 33, 0, 64),
        ];
        for &(pk_tag, pk_len, sig_tag, sig_len) in cases {
            let bytes = raw_single_key_bytes(pk_tag, pk_len, sig_tag, sig_len);
            let err = aptos_bcs::from_bytes::<AccountAuthenticator>(&bytes).expect_err(&format!(
                "pk({pk_tag}, {pk_len}) sig({sig_tag}, {sig_len}) must not decode"
            ));
            assert!(err.to_string().contains("must be"), "{err}");
        }
    }

    #[test]
    fn test_single_key_authenticator_bcs_accepts_exact_inner_lengths() {
        for (pk_tag, pk_len, sig_tag, sig_len) in [
            (6u8, 1312, 5u8, 2420),
            (5u8, 32, 4u8, 7856),
            (0, 32, 0, 64),
            (1, 65, 1, 64),
        ] {
            let bytes = raw_single_key_bytes(pk_tag, pk_len, sig_tag, sig_len);
            let auth: AccountAuthenticator = aptos_bcs::from_bytes(&bytes).unwrap();
            assert_eq!(aptos_bcs::to_bytes(&auth).unwrap(), bytes);
        }
    }

    /// BCS `AccountAuthenticator::SingleKey` with a secp256r1 key and a
    /// `WebAuthn` signature whose inner ECDSA signature is `sig_len` bytes.
    fn raw_webauthn_single_key_bytes(sig_len: usize) -> Vec<u8> {
        use crate::crypto::multi_key::uleb128_encode;
        let mut bytes = vec![2u8, 2, 65];
        bytes.extend([0x04u8; 65]);
        bytes.extend([2u8, 0]); // AnySignature::WebAuthn, AssertionSignature::Secp256r1Ecdsa
        bytes.extend(uleb128_encode(sig_len));
        bytes.extend(std::iter::repeat_n(0x33u8, sig_len));
        bytes.extend([3u8, 1, 2, 3]); // authenticator_data
        bytes.extend([2u8, b'{', b'}']); // client_data_json
        bytes
    }

    #[test]
    fn test_single_key_authenticator_bcs_webauthn_signature_length() {
        let ok = raw_webauthn_single_key_bytes(64);
        let auth: AccountAuthenticator = aptos_bcs::from_bytes(&ok).unwrap();
        assert_eq!(aptos_bcs::to_bytes(&auth).unwrap(), ok);

        for sig_len in [0, 63, 65] {
            let bad = raw_webauthn_single_key_bytes(sig_len);
            let err = aptos_bcs::from_bytes::<AccountAuthenticator>(&bad).unwrap_err();
            assert!(err.to_string().contains("WebAuthn"), "{err}");
        }
    }

    #[test]
    fn test_multi_key_authenticator_bcs_rejects_wrong_inner_lengths() {
        // MultiKey { 1 Ed25519 key of 31 bytes, threshold 1 } || sig: rejected.
        let mut bytes = vec![3u8, 1, 0, 31];
        bytes.extend([0x11u8; 31]);
        bytes.push(1);
        bytes.extend([1u8, 0, 64]);
        bytes.extend([0x22u8; 64]);
        bytes.extend([1u8, 0b1000_0000]);
        assert!(aptos_bcs::from_bytes::<AccountAuthenticator>(&bytes).is_err());
    }

    #[test]
    fn test_zeroed_multi_key_signature_preserves_bitvec_length() {
        // 1-of-2 Ed25519 signed by aptos-core / `new_for_num_keys`: a 1-byte
        // BitVec, 69 bytes total. Simulation must not grow it to a 4-byte
        // BitVec (72 bytes), or gas/size estimates diverge from the real txn.
        for bitvec in [vec![0b1000_0000u8], vec![0b1000_0000, 0, 0, 0, 0, 0]] {
            let mut input = vec![0x01u8, 0x00, 0x40];
            input.extend_from_slice(&[0xaa; 64]);
            input.extend(crate::crypto::multi_key::uleb128_encode(bitvec.len()));
            input.extend_from_slice(&bitvec);

            let mut expected = vec![0x01u8, 0x00, 0x40];
            expected.extend_from_slice(&[0u8; 64]);
            expected.extend(crate::crypto::multi_key::uleb128_encode(bitvec.len()));
            expected.extend_from_slice(&bitvec);

            assert_eq!(zeroed_multi_key_signature(&input), expected);
            let auth = AccountAuthenticator::multi_key(vec![1, 2, 3], input);
            let AccountAuthenticator::MultiKey { signature, .. } = auth.for_simulate_endpoint()
            else {
                panic!("expected MultiKey after simulate rewrite");
            };
            assert_eq!(signature, expected);
        }
    }
}
