//! Secp256k1 ECDSA signature scheme implementation.
//!
//! Secp256k1 is the same elliptic curve used by Bitcoin and Ethereum.
//!
//! # Security: Signature Malleability
//!
//! This implementation enforces **low-S only** signatures to match the Aptos
//! blockchain's on-chain verification, which rejects high-S signatures to
//! prevent signature malleability attacks.
//!
//! - **Signing** always produces low-S signatures (the `k256` crate normalizes
//!   by default).
//! - **Parsing** (`from_bytes`, `from_hex`) rejects high-S signatures.
//! - **Verification** also rejects high-S signatures as a defense-in-depth
//!   measure.

use crate::crypto::traits::{PublicKey, Signature, Signer, Verifier};
use crate::error::{AptosError, AptosResult};
use k256::ecdsa::{
    Signature as K256Signature, SigningKey, VerifyingKey,
    signature::hazmat::{PrehashSigner, PrehashVerifier},
};
use k256::elliptic_curve::Generate;
use serde::{Deserialize, Serialize};
use std::fmt;
use zeroize::Zeroize;

/// Prefix of a private key in AIP-80 format.
const AIP80_PRIVATE_KEY_PREFIX: &str = "secp256k1-priv-";
/// Secp256k1 private key length in bytes.
pub const SECP256K1_PRIVATE_KEY_LENGTH: usize = 32;
/// Secp256k1 public key length in bytes (compressed).
pub const SECP256K1_PUBLIC_KEY_LENGTH: usize = 33;
/// Secp256k1 uncompressed public key length in bytes.
#[allow(dead_code)] // Public API constant
pub const SECP256K1_PUBLIC_KEY_UNCOMPRESSED_LENGTH: usize = 65;
/// Secp256k1 signature length in bytes (raw fixed-width `r || s`, 32 bytes each).
pub const SECP256K1_SIGNATURE_LENGTH: usize = 64;

/// A Secp256k1 ECDSA private key.
///
/// The private key is zeroized when dropped.
#[derive(Clone, Zeroize)]
#[zeroize(drop)]
pub struct Secp256k1PrivateKey {
    #[zeroize(skip)]
    #[allow(unused)] // Field is used; lint false positive from Zeroize derive
    inner: SigningKey,
}

impl Secp256k1PrivateKey {
    /// Generates a new random Secp256k1 private key.
    pub fn generate() -> Self {
        let signing_key = SigningKey::generate();
        Self { inner: signing_key }
    }

    /// Creates a private key from raw bytes.
    ///
    /// # Errors
    ///
    /// Returns [`AptosError::InvalidPrivateKey`] if:
    /// - The byte slice length is not exactly 32 bytes
    /// - The bytes do not represent a valid Secp256k1 private key
    pub fn from_bytes(bytes: &[u8]) -> AptosResult<Self> {
        if bytes.len() != SECP256K1_PRIVATE_KEY_LENGTH {
            return Err(AptosError::InvalidPrivateKey(format!(
                "expected {} bytes, got {}",
                SECP256K1_PRIVATE_KEY_LENGTH,
                bytes.len()
            )));
        }
        let signing_key = SigningKey::from_slice(bytes)
            .map_err(|e| AptosError::InvalidPrivateKey(e.to_string()))?;
        Ok(Self { inner: signing_key })
    }

    /// Creates a private key from a hex string, with or without a `0x` prefix.
    ///
    /// Also accepts the AIP-80 format (`secp256k1-priv-0x...`). A key with the AIP-80
    /// prefix of another key type is rejected.
    ///
    /// # Errors
    ///
    /// Returns [`AptosError::Hex`] if the hex string is invalid.
    /// Returns [`AptosError::InvalidPrivateKey`] if the decoded bytes are not exactly 32 bytes or do not represent a valid Secp256k1 private key.
    pub fn from_hex(hex_str: &str) -> AptosResult<Self> {
        Self::from_unprefixed_hex(
            hex_str
                .strip_prefix(AIP80_PRIVATE_KEY_PREFIX)
                .unwrap_or(hex_str),
        )
    }

    fn from_unprefixed_hex(hex_str: &str) -> AptosResult<Self> {
        // The decoded bytes are secret: wipe the intermediate buffer.
        let bytes = zeroize::Zeroizing::new(const_hex::decode(hex_str)?);
        Self::from_bytes(&bytes)
    }

    /// Creates a private key from AIP-80 format string.
    ///
    /// AIP-80 format: `secp256k1-priv-0x{hex_bytes}`
    ///
    /// # Errors
    ///
    /// Returns an error if the format is invalid or the key bytes are invalid.
    pub fn from_aip80(s: &str) -> AptosResult<Self> {
        if let Some(hex_part) = s.strip_prefix(AIP80_PRIVATE_KEY_PREFIX) {
            Self::from_unprefixed_hex(hex_part)
        } else {
            Err(AptosError::InvalidPrivateKey(format!(
                "invalid AIP-80 format: expected prefix '{AIP80_PRIVATE_KEY_PREFIX}'"
            )))
        }
    }

    /// Returns the private key as bytes.
    pub fn to_bytes(&self) -> [u8; SECP256K1_PRIVATE_KEY_LENGTH] {
        self.inner.to_bytes().into()
    }

    /// Returns the private key as a hex string.
    pub fn to_hex(&self) -> String {
        const_hex::encode_prefixed(self.inner.to_bytes())
    }

    /// Returns the private key in AIP-80 format.
    ///
    /// AIP-80 format: `secp256k1-priv-0x{hex_bytes}`
    pub fn to_aip80(&self) -> String {
        format!("secp256k1-priv-{}", self.to_hex())
    }

    /// Returns the corresponding public key.
    pub fn public_key(&self) -> Secp256k1PublicKey {
        Secp256k1PublicKey {
            inner: *self.inner.verifying_key(),
        }
    }

    /// Signs `message` and returns a low-S ECDSA signature over the
    /// `SHA3-256` digest of `message`.
    ///
    /// Aptos on-chain verification (see `aptos-crypto::secp256k1_ecdsa::Signature::verify`)
    /// hashes the signing-message preimage with **SHA-3-256** before invoking
    /// ECDSA on the 32-byte digest. We mirror that flow exactly: compute the
    /// SHA-3-256 digest first, then sign it via `PrehashSigner` so the k256
    /// crate does not apply its default SHA-256 internally.
    ///
    /// Historical note: prior versions of this SDK relied on `Signer::sign`
    /// which does an internal SHA-256, producing a signature over
    /// `SHA-256(message)` (or, with a SHA-256 pre-hash, over
    /// `SHA-256(SHA-256(message))`). Both forms verified internally but
    /// were rejected by the chain because the chain hashes with SHA-3-256.
    ///
    /// # Panics
    ///
    /// Panics only in the (mathematically impossible) case that
    /// `k256::ecdsa::SigningKey::sign_prehash` returns `Err` for a 32-byte
    /// prehash, which the `signature::hazmat::PrehashSigner` contract for
    /// `secp256k1` does not produce.
    pub fn sign(&self, message: &[u8]) -> Secp256k1Signature {
        let digest = crate::crypto::sha3_256(message);
        let signature: K256Signature = self
            .inner
            .sign_prehash(&digest)
            .expect("32-byte SHA3-256 digest is a valid ECDSA prehash");
        // SECURITY: Ensure low-S (defense-in-depth; k256 should already do this)
        let normalized = signature.normalize_s();
        Secp256k1Signature { inner: normalized }
    }

    /// Signs a 32-byte pre-computed digest directly, with NO further hashing.
    ///
    /// The caller is responsible for ensuring `digest` is the correct hash
    /// for the on-chain verification scheme (Aptos uses SHA-3-256).
    ///
    /// # Panics
    ///
    /// Panics only if `k256::ecdsa::SigningKey::sign_prehash` returns `Err`
    /// for the supplied 32-byte digest, which the
    /// `signature::hazmat::PrehashSigner` contract for `secp256k1` does not
    /// produce.
    pub fn sign_prehashed(&self, digest: &[u8; 32]) -> Secp256k1Signature {
        let signature: K256Signature = self
            .inner
            .sign_prehash(digest)
            .expect("32-byte digest is a valid ECDSA prehash");
        let normalized = signature.normalize_s();
        Secp256k1Signature { inner: normalized }
    }
}

impl Signer for Secp256k1PrivateKey {
    type Signature = Secp256k1Signature;

    fn sign(&self, message: &[u8]) -> Secp256k1Signature {
        Secp256k1PrivateKey::sign(self, message)
    }

    fn public_key(&self) -> Secp256k1PublicKey {
        Secp256k1PrivateKey::public_key(self)
    }
}

impl fmt::Debug for Secp256k1PrivateKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Secp256k1PrivateKey([REDACTED])")
    }
}

/// A Secp256k1 ECDSA public key.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Secp256k1PublicKey {
    inner: VerifyingKey,
}

impl Secp256k1PublicKey {
    /// Creates a public key from bytes in any accepted encoding.
    ///
    /// Accepts all of the following:
    /// - 33-byte SEC1 compressed (`0x02`/`0x03` prefix)
    /// - 65-byte SEC1 uncompressed (`0x04` prefix)
    /// - 64-byte raw `X || Y` affine coordinates (the Aptos on-chain encoding,
    ///   with the leading `0x04` marker dropped)
    ///
    /// # Errors
    ///
    /// Returns [`AptosError::InvalidPublicKey`] if the bytes do not decode to a
    /// valid Secp256k1 public key in one of the accepted encodings.
    pub fn from_bytes(bytes: &[u8]) -> AptosResult<Self> {
        // Accept any SEC1-style encoding (33 compressed, 65 uncompressed) as
        // before; *also* accept the raw 64-byte `(X || Y)` Aptos on-chain
        // format by reconstructing the SEC1 uncompressed form (a leading 0x04
        // followed by the 64 raw bytes).
        if bytes.len() == 64 {
            let mut sec1 = Vec::with_capacity(65);
            sec1.push(0x04);
            sec1.extend_from_slice(bytes);
            return VerifyingKey::from_sec1_bytes(&sec1)
                .map(|inner| Self { inner })
                .map_err(|e| AptosError::InvalidPublicKey(e.to_string()));
        }
        let verifying_key = VerifyingKey::from_sec1_bytes(bytes)
            .map_err(|e| AptosError::InvalidPublicKey(e.to_string()))?;
        Ok(Self {
            inner: verifying_key,
        })
    }

    /// Creates a public key from a hex string.
    ///
    /// # Errors
    ///
    /// Returns [`AptosError::Hex`] if the hex string is invalid.
    /// Returns [`AptosError::InvalidPublicKey`] if the decoded bytes do not represent a valid
    /// Secp256k1 public key in one of the encodings accepted by [`Self::from_bytes`]
    /// (33-byte compressed, 65-byte SEC1 uncompressed, or 64-byte raw `X || Y`).
    pub fn from_hex(hex_str: &str) -> AptosResult<Self> {
        let bytes = const_hex::decode(hex_str)?;
        Self::from_bytes(&bytes)
    }

    /// Creates a public key from AIP-80 format string.
    ///
    /// AIP-80 format: `secp256k1-pub-0x{hex_bytes}`
    ///
    /// # Errors
    ///
    /// Returns an error if the format is invalid or the key bytes are invalid.
    pub fn from_aip80(s: &str) -> AptosResult<Self> {
        const PREFIX: &str = "secp256k1-pub-";
        if let Some(hex_part) = s.strip_prefix(PREFIX) {
            Self::from_hex(hex_part)
        } else {
            Err(AptosError::InvalidPublicKey(format!(
                "invalid AIP-80 format: expected prefix '{PREFIX}'"
            )))
        }
    }

    /// Returns the public key as compressed bytes (33 bytes).
    pub fn to_bytes(&self) -> Vec<u8> {
        self.inner.to_sec1_bytes().to_vec()
    }

    /// Returns the public key in SEC1 uncompressed encoding (65 bytes, leading 0x04 marker).
    ///
    /// Most Aptos on-chain APIs use the *raw* 64-byte encoding (the `X || Y`
    /// coordinates with the 0x04 marker dropped) -- see [`Self::to_raw_bytes`].
    /// This method is retained for callers that need the SEC1 form.
    pub fn to_uncompressed_bytes(&self) -> Vec<u8> {
        self.inner.to_sec1_point(false).as_bytes().to_vec()
    }

    /// Returns the public key as the raw 64 bytes of the `X || Y` affine
    /// coordinates, without the leading SEC1 0x04 uncompressed-point marker.
    ///
    /// This is the encoding expected by `aptos-stdlib`'s
    /// `secp256k1::ecdsa_raw_public_key_from_64_bytes` and by the
    /// `AnyPublicKey::Secp256k1Ecdsa` variant on-chain (each variant carries a
    /// `vector<u8>` of length 64).
    pub fn to_raw_bytes(&self) -> [u8; 64] {
        let uncompressed = self.to_uncompressed_bytes();
        // The encoded form is always `0x04 || X(32) || Y(32)` so we can safely
        // drop the first byte here.
        debug_assert_eq!(uncompressed.len(), 65);
        debug_assert_eq!(uncompressed[0], 0x04);
        let mut out = [0u8; 64];
        out.copy_from_slice(&uncompressed[1..]);
        out
    }

    /// Returns the public key as a hex string (compressed format).
    pub fn to_hex(&self) -> String {
        const_hex::encode_prefixed(self.to_bytes())
    }

    /// Returns the public key in AIP-80 format (compressed).
    ///
    /// AIP-80 format: `secp256k1-pub-0x{hex_bytes}`
    pub fn to_aip80(&self) -> String {
        format!("secp256k1-pub-{}", self.to_hex())
    }

    /// Verifies a signature against a message.
    ///
    /// # Security
    ///
    /// Rejects high-S signatures before verification, matching Aptos on-chain
    /// behavior. This is a defense-in-depth check; signatures created through
    /// this SDK's `from_bytes` are already guaranteed to be low-S.
    ///
    /// # Errors
    ///
    /// Returns [`AptosError::SignatureVerificationFailed`] if the signature has
    /// a high-S value, is invalid, or does not match the message.
    pub fn verify(&self, message: &[u8], signature: &Secp256k1Signature) -> AptosResult<()> {
        // SECURITY: Reject high-S signatures (matches aptos-core behavior)
        if signature.inner.normalize_s() != signature.inner {
            return Err(AptosError::SignatureVerificationFailed);
        }
        // Aptos hashes secp256k1 signing messages with SHA-3-256 -- not SHA-256.
        // Match that exactly via `verify_prehash` so k256 does not apply its
        // default SHA-256 hashing.
        let digest = crate::crypto::sha3_256(message);
        self.inner
            .verify_prehash(&digest, &signature.inner)
            .map_err(|_| AptosError::SignatureVerificationFailed)
    }

    /// Verifies a signature against a pre-hashed message.
    ///
    /// # Security
    ///
    /// Rejects high-S signatures before verification, matching Aptos on-chain
    /// behavior.
    ///
    /// # Errors
    ///
    /// Returns [`AptosError::SignatureVerificationFailed`] if the signature has
    /// a high-S value, is invalid, or does not match the hash.
    pub fn verify_prehashed(
        &self,
        hash: &[u8; 32],
        signature: &Secp256k1Signature,
    ) -> AptosResult<()> {
        // SECURITY: Reject high-S signatures (matches aptos-core behavior)
        if signature.inner.normalize_s() != signature.inner {
            return Err(AptosError::SignatureVerificationFailed);
        }
        // Verify against the 32-byte digest directly (no additional hashing).
        self.inner
            .verify_prehash(hash, &signature.inner)
            .map_err(|_| AptosError::SignatureVerificationFailed)
    }

    /// Derives the account address for this public key.
    ///
    /// Uses the `SingleKey` authentication scheme (`scheme_id` = 2):
    /// `auth_key = SHA3-256(BCS(AnyPublicKey::Secp256k1Ecdsa) || 0x02)`
    ///
    /// Where `BCS(AnyPublicKey::Secp256k1Ecdsa)` = `0x01 || ULEB128(65) || uncompressed_public_key`
    pub fn to_address(&self) -> crate::types::AccountAddress {
        // BCS format: variant_byte || ULEB128(length) || pubkey_bytes.
        //
        // The chain's `AccountAuthenticator::SingleKey` authentication-key
        // derivation goes through `bcs::to_bytes(&AnyPublicKey)`, which for
        // the `Secp256k1Ecdsa` variant re-serializes the underlying
        // `secp256k1_ecdsa::PublicKey` via `libsecp256k1::PublicKey::serialize()`
        // -- always producing 65 bytes of SEC1 uncompressed encoding
        // (0x04 || X || Y), regardless of which form (33/64/65) was on the
        // wire. We must therefore derive the address using the same 65-byte
        // canonical form to obtain an address the chain will agree with.
        let uncompressed = self.to_uncompressed_bytes();
        let mut bcs_bytes = Vec::with_capacity(1 + 1 + uncompressed.len());
        bcs_bytes.push(0x01); // AnyPublicKey::Secp256k1Ecdsa variant
        bcs_bytes.push(65); // ULEB128(65)
        bcs_bytes.extend_from_slice(&uncompressed);
        crate::crypto::derive_address(&bcs_bytes, crate::crypto::SINGLE_KEY_SCHEME)
    }
}

impl PublicKey for Secp256k1PublicKey {
    const LENGTH: usize = SECP256K1_PUBLIC_KEY_LENGTH;

    fn from_bytes(bytes: &[u8]) -> AptosResult<Self> {
        Secp256k1PublicKey::from_bytes(bytes)
    }

    fn to_bytes(&self) -> Vec<u8> {
        Secp256k1PublicKey::to_bytes(self)
    }
}

impl Verifier for Secp256k1PublicKey {
    type Signature = Secp256k1Signature;

    fn verify(&self, message: &[u8], signature: &Secp256k1Signature) -> AptosResult<()> {
        Secp256k1PublicKey::verify(self, message, signature)
    }
}

impl fmt::Debug for Secp256k1PublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Secp256k1PublicKey({})", self.to_hex())
    }
}

impl fmt::Display for Secp256k1PublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.to_hex())
    }
}

impl Serialize for Secp256k1PublicKey {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        if serializer.is_human_readable() {
            serializer.serialize_str(&self.to_hex())
        } else {
            serializer.serialize_bytes(&self.to_bytes())
        }
    }
}

impl<'de> Deserialize<'de> for Secp256k1PublicKey {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        if deserializer.is_human_readable() {
            let s = String::deserialize(deserializer)?;
            Self::from_hex(&s).map_err(serde::de::Error::custom)
        } else {
            let bytes = Vec::<u8>::deserialize(deserializer)?;
            Self::from_bytes(&bytes).map_err(serde::de::Error::custom)
        }
    }
}

/// A Secp256k1 ECDSA signature.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Secp256k1Signature {
    inner: K256Signature,
}

impl Secp256k1Signature {
    /// Creates a signature from raw bytes (64 bytes, r || s).
    ///
    /// # Security
    ///
    /// Rejects high-S signatures to match Aptos on-chain verification behavior.
    /// The Aptos VM only accepts low-S (canonical) ECDSA signatures to prevent
    /// signature malleability attacks.
    ///
    /// # Errors
    ///
    /// Returns [`AptosError::InvalidSignature`] if:
    /// - The byte slice length is not exactly 64 bytes
    /// - The bytes do not represent a valid Secp256k1 signature
    /// - The signature has a high-S value (not canonical)
    pub fn from_bytes(bytes: &[u8]) -> AptosResult<Self> {
        if bytes.len() != SECP256K1_SIGNATURE_LENGTH {
            return Err(AptosError::InvalidSignature(format!(
                "expected {} bytes, got {}",
                SECP256K1_SIGNATURE_LENGTH,
                bytes.len()
            )));
        }
        let signature = K256Signature::from_slice(bytes)
            .map_err(|e| AptosError::InvalidSignature(e.to_string()))?;
        // SECURITY: Reject high-S signatures. Aptos on-chain verification only
        // accepts low-S (canonical) signatures to prevent malleability.
        // normalize_s() changes the signature iff it was high-S.
        if signature.normalize_s() != signature {
            return Err(AptosError::InvalidSignature(
                "high-S signature rejected: Aptos requires low-S (canonical) ECDSA signatures"
                    .into(),
            ));
        }
        Ok(Self { inner: signature })
    }

    /// Creates a signature from a hex string.
    ///
    /// # Errors
    ///
    /// Returns [`AptosError::Hex`] if the hex string is invalid.
    /// Returns [`AptosError::InvalidSignature`] if the decoded bytes are not exactly 64 bytes or do not represent a valid Secp256k1 signature.
    pub fn from_hex(hex_str: &str) -> AptosResult<Self> {
        let bytes = const_hex::decode(hex_str)?;
        Self::from_bytes(&bytes)
    }

    /// Returns the signature as bytes (64 bytes, r || s).
    pub fn to_bytes(&self) -> [u8; SECP256K1_SIGNATURE_LENGTH] {
        self.inner.to_bytes().into()
    }

    /// Returns the signature as a hex string.
    pub fn to_hex(&self) -> String {
        const_hex::encode_prefixed(self.to_bytes())
    }
}

impl Signature for Secp256k1Signature {
    type PublicKey = Secp256k1PublicKey;
    const LENGTH: usize = SECP256K1_SIGNATURE_LENGTH;

    fn from_bytes(bytes: &[u8]) -> AptosResult<Self> {
        Secp256k1Signature::from_bytes(bytes)
    }

    fn to_bytes(&self) -> Vec<u8> {
        self.inner.to_bytes().to_vec()
    }
}

impl fmt::Debug for Secp256k1Signature {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Secp256k1Signature({})", self.to_hex())
    }
}

impl fmt::Display for Secp256k1Signature {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.to_hex())
    }
}

impl Serialize for Secp256k1Signature {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        if serializer.is_human_readable() {
            serializer.serialize_str(&self.to_hex())
        } else {
            serializer.serialize_bytes(&self.to_bytes())
        }
    }
}

impl<'de> Deserialize<'de> for Secp256k1Signature {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        if deserializer.is_human_readable() {
            let s = String::deserialize(deserializer)?;
            Self::from_hex(&s).map_err(serde::de::Error::custom)
        } else {
            let bytes = Vec::<u8>::deserialize(deserializer)?;
            Self::from_bytes(&bytes).map_err(serde::de::Error::custom)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_from_hex_accepts_aip80_of_the_same_key_type() {
        let hex = format!("0x{}", "01".repeat(32));
        let key = Secp256k1PrivateKey::from_hex(&hex).unwrap();
        let aip80 = key.to_aip80();
        assert_eq!(
            Secp256k1PrivateKey::from_hex(&aip80).unwrap().to_bytes(),
            key.to_bytes()
        );

        let other = format!("ed25519-priv-{hex}");
        assert!(Secp256k1PrivateKey::from_hex(&other).is_err());
        // The prefix may appear only once.
        let twice = format!("secp256k1-priv-{aip80}");
        assert!(Secp256k1PrivateKey::from_hex(&twice).is_err());
        assert!(Secp256k1PrivateKey::from_aip80(&twice).is_err());
    }

    #[test]
    fn test_generate_and_sign() {
        let private_key = Secp256k1PrivateKey::generate();
        let message = b"hello world";
        let signature = private_key.sign(message);

        let public_key = private_key.public_key();
        assert!(public_key.verify(message, &signature).is_ok());
    }

    #[test]
    fn test_wrong_message_fails() {
        let private_key = Secp256k1PrivateKey::generate();
        let message = b"hello world";
        let wrong_message = b"hello world!";
        let signature = private_key.sign(message);

        let public_key = private_key.public_key();
        assert!(public_key.verify(wrong_message, &signature).is_err());
    }

    #[test]
    fn test_from_bytes_roundtrip() {
        let private_key = Secp256k1PrivateKey::generate();
        let bytes = private_key.to_bytes();
        let restored = Secp256k1PrivateKey::from_bytes(&bytes).unwrap();
        assert_eq!(private_key.to_bytes(), restored.to_bytes());
    }

    #[test]
    fn test_public_key_compressed() {
        let private_key = Secp256k1PrivateKey::generate();
        let public_key = private_key.public_key();

        // Compressed should be 33 bytes
        assert_eq!(public_key.to_bytes().len(), 33);

        // Uncompressed should be 65 bytes
        assert_eq!(public_key.to_uncompressed_bytes().len(), 65);
    }

    #[test]
    fn test_public_key_from_bytes_roundtrip() {
        let private_key = Secp256k1PrivateKey::generate();
        let public_key = private_key.public_key();
        let bytes = public_key.to_bytes();
        let restored = Secp256k1PublicKey::from_bytes(&bytes).unwrap();
        assert_eq!(public_key.to_bytes(), restored.to_bytes());
    }

    #[test]
    fn test_signature_from_bytes_roundtrip() {
        let private_key = Secp256k1PrivateKey::generate();
        let signature = private_key.sign(b"test");
        let bytes = signature.to_bytes();
        let restored = Secp256k1Signature::from_bytes(&bytes).unwrap();
        assert_eq!(signature.to_bytes(), restored.to_bytes());
    }

    #[test]
    fn test_hex_roundtrip() {
        let private_key = Secp256k1PrivateKey::generate();
        let hex = private_key.to_hex();
        let restored = Secp256k1PrivateKey::from_hex(&hex).unwrap();
        assert_eq!(private_key.to_bytes(), restored.to_bytes());
    }

    #[test]
    fn test_public_key_hex_roundtrip() {
        let private_key = Secp256k1PrivateKey::generate();
        let public_key = private_key.public_key();
        let hex = public_key.to_hex();
        let restored = Secp256k1PublicKey::from_hex(&hex).unwrap();
        assert_eq!(public_key.to_bytes(), restored.to_bytes());
    }

    #[test]
    fn test_signature_hex_roundtrip() {
        let private_key = Secp256k1PrivateKey::generate();
        let signature = private_key.sign(b"test");
        let hex = signature.to_hex();
        let restored = Secp256k1Signature::from_hex(&hex).unwrap();
        assert_eq!(signature.to_bytes(), restored.to_bytes());
    }

    #[test]
    fn test_invalid_private_key_bytes() {
        let bytes = vec![0u8; 16]; // Wrong length
        let result = Secp256k1PrivateKey::from_bytes(&bytes);
        assert!(result.is_err());
    }

    #[test]
    fn test_invalid_public_key_bytes() {
        let bytes = vec![0u8; 16]; // Wrong length
        let result = Secp256k1PublicKey::from_bytes(&bytes);
        assert!(result.is_err());
    }

    #[test]
    fn test_invalid_signature_bytes() {
        let bytes = vec![0u8; 16]; // Wrong length
        let result = Secp256k1Signature::from_bytes(&bytes);
        assert!(result.is_err());
    }

    #[test]
    fn test_high_s_signature_rejected() {
        use k256::elliptic_curve::ops::Neg;

        // Sign a message (produces low-S)
        let private_key = Secp256k1PrivateKey::generate();
        let signature = private_key.sign(b"test message");

        // Construct high-S by negating the S component: S' = n - S
        let low_s_sig = k256::ecdsa::Signature::from_slice(&signature.to_bytes()).unwrap();
        let (r, s) = low_s_sig.split_scalars();
        let neg_s = s.neg();
        let high_s_sig = k256::ecdsa::Signature::from_scalars(r, neg_s).unwrap();
        // Confirm it really is high-S (normalize_s changes high-S signatures)
        assert!(
            high_s_sig.normalize_s() != high_s_sig,
            "constructed signature should be high-S"
        );
        let high_s_bytes = high_s_sig.to_bytes();

        // from_bytes should reject high-S
        let result = Secp256k1Signature::from_bytes(&high_s_bytes);
        assert!(result.is_err(), "high-S signature should be rejected");
        assert!(
            result
                .unwrap_err()
                .to_string()
                .contains("high-S signature rejected"),
            "error message should mention high-S rejection"
        );

        // Verify should also reject high-S (defense-in-depth via inner field)
        let sig_with_high_s = Secp256k1Signature { inner: high_s_sig };
        let public_key = private_key.public_key();
        let result = public_key.verify(b"test message", &sig_with_high_s);
        assert!(result.is_err(), "verify should reject high-S signature");
    }

    #[test]
    fn test_signing_always_produces_low_s() {
        // Run multiple iterations to increase confidence
        for _ in 0..20 {
            let private_key = Secp256k1PrivateKey::generate();
            let signature = private_key.sign(b"test low-s");
            // normalize_s leaves already low-S signatures unchanged
            assert!(
                signature.inner.normalize_s() == signature.inner,
                "signing must always produce low-S signatures"
            );
        }
    }

    #[test]
    fn test_sign_prehashed_and_verify_prehashed_roundtrip() {
        let private_key = Secp256k1PrivateKey::generate();
        let public_key = private_key.public_key();
        let hash = crate::crypto::sha3_256(b"prehash roundtrip");

        let signature = private_key.sign_prehashed(&hash);
        public_key.verify_prehashed(&hash, &signature).unwrap();
    }

    #[test]
    fn test_verify_prehashed_wrong_hash_fails() {
        let private_key = Secp256k1PrivateKey::generate();
        let public_key = private_key.public_key();
        let hash = crate::crypto::sha3_256(b"prehash correct");
        let wrong_hash = crate::crypto::sha3_256(b"prehash wrong");
        let signature = private_key.sign_prehashed(&hash);

        let result = public_key.verify_prehashed(&wrong_hash, &signature);
        assert!(result.is_err());
    }

    #[test]
    fn test_json_serialization_public_key() {
        let private_key = Secp256k1PrivateKey::generate();
        let public_key = private_key.public_key();
        let json = serde_json::to_string(&public_key).unwrap();
        let restored: Secp256k1PublicKey = serde_json::from_str(&json).unwrap();
        assert_eq!(public_key.to_bytes(), restored.to_bytes());
    }

    #[test]
    fn test_json_serialization_signature() {
        let private_key = Secp256k1PrivateKey::generate();
        let signature = private_key.sign(b"test");
        let json = serde_json::to_string(&signature).unwrap();
        let restored: Secp256k1Signature = serde_json::from_str(&json).unwrap();
        assert_eq!(signature.to_bytes(), restored.to_bytes());
    }

    #[test]
    fn test_key_lengths() {
        assert_eq!(Secp256k1PublicKey::LENGTH, SECP256K1_PUBLIC_KEY_LENGTH);
        assert_eq!(Secp256k1Signature::LENGTH, SECP256K1_SIGNATURE_LENGTH);
    }

    #[test]
    fn test_display_debug() {
        let private_key = Secp256k1PrivateKey::generate();
        let public_key = private_key.public_key();
        let signature = private_key.sign(b"test");

        // Debug should contain type name
        assert!(format!("{public_key:?}").contains("Secp256k1PublicKey"));
        assert!(format!("{signature:?}").contains("Secp256k1Signature"));

        // Display should show hex
        assert!(format!("{public_key}").starts_with("0x"));
        assert!(format!("{signature}").starts_with("0x"));
    }

    #[test]
    fn test_private_key_aip80_roundtrip() {
        let private_key = Secp256k1PrivateKey::generate();
        let aip80 = private_key.to_aip80();

        // Should have correct prefix
        assert!(aip80.starts_with("secp256k1-priv-0x"));

        // Should roundtrip correctly
        let restored = Secp256k1PrivateKey::from_aip80(&aip80).unwrap();
        assert_eq!(private_key.to_bytes(), restored.to_bytes());
    }

    #[test]
    fn test_private_key_aip80_format() {
        let bytes = [0x01; 32];
        let private_key = Secp256k1PrivateKey::from_bytes(&bytes).unwrap();
        let aip80 = private_key.to_aip80();

        // Expected format: secp256k1-priv-0x0101...01
        let expected = format!("secp256k1-priv-0x{}", "01".repeat(32));
        assert_eq!(aip80, expected);
    }

    #[test]
    fn test_private_key_aip80_invalid_prefix() {
        let result = Secp256k1PrivateKey::from_aip80("ed25519-priv-0x01");
        assert!(result.is_err());
    }

    #[test]
    fn test_public_key_aip80_roundtrip() {
        let private_key = Secp256k1PrivateKey::generate();
        let public_key = private_key.public_key();
        let aip80 = public_key.to_aip80();

        // Should have correct prefix
        assert!(aip80.starts_with("secp256k1-pub-0x"));

        // Should roundtrip correctly
        let restored = Secp256k1PublicKey::from_aip80(&aip80).unwrap();
        assert_eq!(public_key.to_bytes(), restored.to_bytes());
    }

    #[test]
    fn test_public_key_aip80_invalid_prefix() {
        let result = Secp256k1PublicKey::from_aip80("ed25519-pub-0x01");
        assert!(result.is_err());
    }

    #[test]
    fn test_signer_trait() {
        use crate::crypto::traits::Signer;

        let private_key = Secp256k1PrivateKey::generate();
        let message = b"trait test";

        let signature = Signer::sign(&private_key, message);
        let public_key = Signer::public_key(&private_key);

        assert!(public_key.verify(message, &signature).is_ok());
    }

    #[test]
    fn test_verifier_trait() {
        use crate::crypto::traits::Verifier;

        let private_key = Secp256k1PrivateKey::generate();
        let public_key = private_key.public_key();
        let message = b"verifier test";
        let signature = private_key.sign(message);

        assert!(Verifier::verify(&public_key, message, &signature).is_ok());
    }

    #[test]
    fn test_public_key_trait() {
        use crate::crypto::traits::PublicKey;

        let private_key = Secp256k1PrivateKey::generate();
        let public_key = private_key.public_key();
        let bytes = PublicKey::to_bytes(&public_key);
        let restored = Secp256k1PublicKey::from_bytes(&bytes).unwrap();
        assert_eq!(public_key.to_bytes(), restored.to_bytes());
    }

    #[test]
    fn test_signature_trait() {
        use crate::crypto::traits::Signature;

        let private_key = Secp256k1PrivateKey::generate();
        let signature = private_key.sign(b"test");
        let bytes = Signature::to_bytes(&signature);
        let restored = Secp256k1Signature::from_bytes(&bytes).unwrap();
        assert_eq!(signature.to_bytes(), restored.to_bytes());
    }

    #[test]
    fn test_private_key_debug() {
        let private_key = Secp256k1PrivateKey::generate();
        let debug = format!("{private_key:?}");
        assert!(debug.contains("REDACTED"));
        assert!(!debug.contains(&private_key.to_hex()));
    }

    #[test]
    fn test_address_derivation() {
        let private_key = Secp256k1PrivateKey::generate();
        let public_key = private_key.public_key();
        let address = public_key.to_address();

        // Address should not be zero
        assert!(!address.is_zero());

        // Same public key should derive same address
        let address2 = public_key.to_address();
        assert_eq!(address, address2);
    }

    #[test]
    fn test_uncompressed_bytes() {
        let private_key = Secp256k1PrivateKey::generate();
        let public_key = private_key.public_key();

        // Uncompressed should be 65 bytes (0x04 prefix + 64 bytes)
        let uncompressed = public_key.to_uncompressed_bytes();
        assert_eq!(uncompressed.len(), 65);
        assert_eq!(uncompressed[0], 0x04); // Uncompressed point prefix
    }

    #[test]
    fn test_private_key_clone() {
        let private_key = Secp256k1PrivateKey::generate();
        let cloned = private_key.clone();
        assert_eq!(private_key.to_bytes(), cloned.to_bytes());
    }

    #[test]
    fn test_public_key_equality() {
        let private_key = Secp256k1PrivateKey::generate();
        let pk1 = private_key.public_key();
        let pk2 = private_key.public_key();
        assert_eq!(pk1, pk2);

        let different = Secp256k1PrivateKey::generate().public_key();
        assert_ne!(pk1, different);
    }

    #[test]
    fn test_signature_equality() {
        let private_key = Secp256k1PrivateKey::generate();
        let sig1 = private_key.sign(b"test");
        let sig2 = private_key.sign(b"test");
        // Note: ECDSA signatures may have randomness, so they might not be equal
        // But they should both verify
        let public_key = private_key.public_key();
        assert!(public_key.verify(b"test", &sig1).is_ok());
        assert!(public_key.verify(b"test", &sig2).is_ok());
    }

    /// The documented drop-clearing guarantee relies on the inner `k256`
    /// `SigningKey` zeroizing its secret on drop. This compile-time assertion
    /// pins that contract so the `crypto/mod.rs` docs stay truthful.
    #[test]
    fn test_inner_key_zeroizes_on_drop() {
        fn assert_zeroize_on_drop<T: zeroize::ZeroizeOnDrop>() {}
        assert_zeroize_on_drop::<SigningKey>();
    }
}
