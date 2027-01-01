//! ML-DSA-44 (FIPS 204, post-quantum) signature scheme implementation.
//!
//! ML-DSA (FIPS 204, formerly CRYSTALS-Dilithium) is a module-lattice-based
//! digital signature scheme. The ML-DSA-44 parameter set is the one Aptos
//! supports on-chain (`aptos-core` PRs #21234, #21235, #21265): 32-byte
//! private-key seeds (`ξ`), 1,312-byte public keys, and 2,420-byte signatures.
//!
//! The underlying implementation is the pure-Rust RustCrypto `ml-dsa` crate,
//! matching FIPS 204 pure ML-DSA with an empty context string (`b""`). Public
//! signing uses the FIPS 204 **hedged (randomized)** variant via
//! [`ml_dsa::signature::RandomizedSigner::sign_with_rng`] with OS entropy,
//! matching `aptos-core`'s `aptos-crypto::ml_dsa::PrivateKey::sign` and
//! hardening against fault and side-channel attacks.
//!
//! On-chain variant indices (see `aptos-core`'s
//! `types/src/transaction/authenticator.rs`): `AnyPublicKey::MlDsa44` is
//! variant **6**, while `AnySignature::MlDsa44` is variant **5**.

use crate::crypto::traits::{PublicKey, Signature, Signer, Verifier};
use crate::error::{AptosError, AptosResult};
#[cfg(feature = "mnemonic")]
use hmac::{Hmac, KeyInit, Mac};
#[cfg(test)]
use ml_dsa::signature::Signer as MlDsaSigner;
use ml_dsa::signature::{
    Keypair as _, RandomizedSigner as MlDsaRandomizedSigner, Verifier as MlDsaVerifier,
};
use serde::{Deserialize, Serialize};
#[cfg(feature = "mnemonic")]
use sha2::Sha512;
use std::fmt;
use zeroize::{Zeroize, Zeroizing};

/// ML-DSA-44 private key (seed `ξ`) length in bytes.
pub const ML_DSA_44_PRIVATE_KEY_LENGTH: usize = 32;
/// ML-DSA-44 public key length in bytes.
pub const ML_DSA_44_PUBLIC_KEY_LENGTH: usize = 1312;
/// ML-DSA-44 signature length in bytes.
pub const ML_DSA_44_SIGNATURE_LENGTH: usize = 2420;

/// SLIP-0010 master-key seed string for ML-DSA-44 HD key derivation.
///
/// Defined per <https://alinush.github.io/bip-32#ml-dsa-observation> and shared
/// across Aptos SDKs so all SDKs derive identical 32-byte seeds `ξ` from the
/// same BIP-39 mnemonic and hardened Aptos BIP-44 path.
pub const ML_DSA_44_SLIP0010_SEED: &str = "ML-DSA-44 seed";

type MlDsaSigningKey = ml_dsa::SigningKey<ml_dsa::MlDsa44>;
type MlDsaVerifyingKey = ml_dsa::VerifyingKey<ml_dsa::MlDsa44>;
type MlDsaSignature = ml_dsa::Signature<ml_dsa::MlDsa44>;

fn signing_key_from_seed(seed: &[u8; ML_DSA_44_PRIVATE_KEY_LENGTH]) -> MlDsaSigningKey {
    let mut ml_dsa_seed = ml_dsa::Seed::from(*seed);
    let key = MlDsaSigningKey::from_seed(&ml_dsa_seed);
    ml_dsa_seed.zeroize();
    key
}

/// An ML-DSA-44 private key (32-byte FIPS 204 seed `ξ`).
///
/// Serializes as only the 32-byte seed `ξ`, the same representation
/// `aptos-crypto` and the other Aptos SDKs use. The expanded signing key and
/// precomputed verifying key are computed once at construction and retained in
/// `ml_dsa::SigningKey<MlDsa44>` (heap-boxed internally via `alloc`). Both the
/// seed and the expanded signing key are zeroized on drop (the `ml-dsa` crate's
/// `ZeroizeOnDrop` impl is pinned by a unit test below).
#[derive(Clone, Zeroize)]
#[zeroize(drop)]
pub struct MlDsa44PrivateKey {
    seed: [u8; ML_DSA_44_PRIVATE_KEY_LENGTH],
    #[zeroize(skip)]
    #[allow(unused)] // Field is used; lint false positive from Zeroize derive
    inner: MlDsaSigningKey,
}

impl MlDsa44PrivateKey {
    /// Builds the key from a borrowed seed array, copying it straight into
    /// the (zeroize-on-drop) struct so callers can keep their temporary in
    /// a [`Zeroizing`] wrapper.
    fn from_seed(seed: &[u8; ML_DSA_44_PRIVATE_KEY_LENGTH]) -> Self {
        Self {
            inner: signing_key_from_seed(seed),
            seed: *seed,
        }
    }

    /// Generates a new random ML-DSA-44 private key.
    ///
    /// # Panics
    ///
    /// Panics if the operating system RNG fails.
    pub fn generate() -> Self {
        let mut seed = Zeroizing::new([0u8; ML_DSA_44_PRIVATE_KEY_LENGTH]);
        rand::TryRng::try_fill_bytes(&mut rand::rngs::SysRng, &mut *seed)
            .expect("OS RNG failure while generating ML-DSA-44 key");
        Self::from_seed(&seed)
    }

    /// Creates a private key from raw bytes (the 32-byte seed `ξ`).
    ///
    /// # Errors
    ///
    /// Returns [`AptosError::InvalidPrivateKey`] if the slice is not exactly
    /// 32 bytes.
    pub fn from_bytes(bytes: &[u8]) -> AptosResult<Self> {
        if bytes.len() != ML_DSA_44_PRIVATE_KEY_LENGTH {
            return Err(AptosError::InvalidPrivateKey(format!(
                "expected {} bytes, got {}",
                ML_DSA_44_PRIVATE_KEY_LENGTH,
                bytes.len()
            )));
        }
        let mut seed = Zeroizing::new([0u8; ML_DSA_44_PRIVATE_KEY_LENGTH]);
        seed.copy_from_slice(bytes);
        Ok(Self::from_seed(&seed))
    }

    /// Creates a private key from a hex string, with or without a `0x` prefix.
    ///
    /// Also accepts the AIP-80 format (see [`from_aip80`](Self::from_aip80)). A key
    /// with the AIP-80 prefix of another key type is rejected.
    ///
    /// # Errors
    ///
    /// Returns [`AptosError::Hex`] on invalid hex, or
    /// [`AptosError::InvalidPrivateKey`] if not exactly 32 bytes.
    pub fn from_hex(hex_str: &str) -> AptosResult<Self> {
        if hex_str.starts_with("ml-dsa-44-priv-") {
            return Self::from_aip80(hex_str);
        }
        Self::from_unprefixed_hex(hex_str)
    }

    fn from_unprefixed_hex(hex_str: &str) -> AptosResult<Self> {
        // The decoded seed bytes are secret: wipe the intermediate buffer.
        let bytes = Zeroizing::new(const_hex::decode(hex_str)?);
        Self::from_bytes(&bytes)
    }

    /// Creates a private key from an AIP-80 format string.
    ///
    /// AIP-80 format: `ml-dsa-44-priv-0x{hex_bytes}` (the prefix
    /// `aptos-crypto` defines for this scheme).
    ///
    /// # Errors
    ///
    /// Returns an error if the format is invalid or the key bytes are invalid.
    pub fn from_aip80(s: &str) -> AptosResult<Self> {
        const PREFIX: &str = "ml-dsa-44-priv-0x";
        if let Some(hex_body) = s.strip_prefix(PREFIX) {
            if hex_body.starts_with("0x") || hex_body.starts_with("0X") {
                return Err(AptosError::InvalidPrivateKey(format!(
                    "invalid AIP-80 format: duplicate hex prefix after '{PREFIX}'"
                )));
            }
            Self::from_unprefixed_hex(hex_body)
        } else {
            Err(AptosError::InvalidPrivateKey(format!(
                "invalid AIP-80 format: expected prefix '{PREFIX}'"
            )))
        }
    }

    /// Derives the 32-byte seed `ξ` from a BIP-39 seed and hardened path
    /// components using SLIP-0010 with root HMAC key `"ML-DSA-44 seed"`.
    ///
    /// Master key: `HMAC-SHA512(key = b"ML-DSA-44 seed", data = seed)`.
    /// Each child step: `HMAC-SHA512(key = chain_code, data = 0x00 || key || index_be)`
    /// with the hardened bit (`0x8000_0000`) already applied to `index`.
    /// Returns `k_d` directly (32 bytes; zero bytes from the chain code).
    #[cfg(feature = "mnemonic")]
    pub(crate) fn derive_seed(
        seed: &[u8],
        encoded_components: &[u32],
    ) -> Zeroizing<[u8; ML_DSA_44_PRIVATE_KEY_LENGTH]> {
        type HmacSha512 = Hmac<Sha512>;

        let mut mac = HmacSha512::new_from_slice(ML_DSA_44_SLIP0010_SEED.as_bytes())
            .expect("HMAC accepts keys of any length");
        mac.update(seed);
        let mut result = mac.finalize().into_bytes();

        let mut key = Zeroizing::new([0u8; 32]);
        let mut chain_code = Zeroizing::new([0u8; 32]);
        key.copy_from_slice(&result[..32]);
        chain_code.copy_from_slice(&result[32..]);
        result.as_mut_slice().zeroize();

        let mut data = Zeroizing::new([0u8; 1 + 32 + 4]);
        for &encoded in encoded_components {
            data[0] = 0u8;
            data[1..33].copy_from_slice(&*key);
            data[33..37].copy_from_slice(&encoded.to_be_bytes());

            let mut mac =
                HmacSha512::new_from_slice(&*chain_code).expect("HMAC accepts keys of any length");
            mac.update(&*data);
            let mut result = mac.finalize().into_bytes();

            key.copy_from_slice(&result[..32]);
            chain_code.copy_from_slice(&result[32..]);
            result.as_mut_slice().zeroize();
        }

        key
    }

    /// Derives a private key from `seed` at the given hardened path.
    #[cfg(feature = "mnemonic")]
    pub(crate) fn from_seed_and_path(seed: &[u8], encoded_components: &[u32]) -> Self {
        let derived_seed = Self::derive_seed(seed, encoded_components);
        Self::from_seed(&derived_seed)
    }

    /// Returns the private key as bytes (the 32-byte seed `ξ`).
    ///
    /// The returned array is a plain copy of secret material that is **not**
    /// wiped when dropped; prefer [`Self::to_bytes_zeroizing`] unless you need
    /// an owned `[u8; 32]`.
    pub fn to_bytes(&self) -> [u8; ML_DSA_44_PRIVATE_KEY_LENGTH] {
        self.seed
    }

    /// Returns the private key bytes (the 32-byte seed `ξ`) in a
    /// [`Zeroizing`] wrapper that wipes the copy when it is dropped.
    pub fn to_bytes_zeroizing(&self) -> Zeroizing<[u8; ML_DSA_44_PRIVATE_KEY_LENGTH]> {
        Zeroizing::new(self.seed)
    }

    /// Returns the private key as a hex string.
    ///
    /// The returned `String` holds secret material and is not wiped on drop;
    /// wrap it in [`Zeroizing`] if it must not linger in memory.
    pub fn to_hex(&self) -> String {
        const_hex::encode_prefixed(self.seed)
    }

    /// Returns the private key in AIP-80 format.
    ///
    /// AIP-80 format: `ml-dsa-44-priv-0x{hex_bytes}`
    ///
    /// The returned `String` holds secret material and is not wiped on drop;
    /// wrap it in [`Zeroizing`] if it must not linger in memory.
    pub fn to_aip80(&self) -> String {
        // Wipe the intermediate hex string; only the returned value remains.
        let hex = Zeroizing::new(self.to_hex());
        format!("ml-dsa-44-priv-{}", hex.as_str())
    }

    /// Returns the corresponding public key (1,312 bytes).
    pub fn public_key(&self) -> MlDsa44PublicKey {
        let bytes = self.inner.verifying_key().encode().to_vec();
        MlDsa44PublicKey { bytes }
    }

    /// Signs a message and returns the 2,420-byte ML-DSA-44 signature.
    ///
    /// Uses FIPS 204 **hedged (randomized)** pure ML-DSA signing with an empty
    /// context string (`b""`) and fresh OS randomness on every call, matching
    /// `aptos-core`'s on-chain and SDK signing behavior.
    ///
    /// # Panics
    ///
    /// Panics if the operating system RNG fails.
    pub fn sign(&self, message: &[u8]) -> MlDsa44Signature {
        let mut csprng = rand::rand_core::UnwrapErr(rand::rngs::SysRng);
        let signature: MlDsaSignature =
            MlDsaRandomizedSigner::sign_with_rng(self.inner.expanded_key(), &mut csprng, message);
        MlDsa44Signature {
            bytes: signature.encode().to_vec(),
        }
    }

    /// Internal deterministic signing (`rnd = 0^32`, empty context) used solely
    /// by unit tests to verify byte-for-byte reproduction of `aptos-core`'s
    /// deterministic test vectors. Public callers must always use [`Self::sign`].
    #[cfg(test)]
    pub(crate) fn sign_deterministic(&self, message: &[u8]) -> MlDsa44Signature {
        let signature: MlDsaSignature = MlDsaSigner::sign(&self.inner, message);
        MlDsa44Signature {
            bytes: signature.encode().to_vec(),
        }
    }
}

impl Signer for MlDsa44PrivateKey {
    type Signature = MlDsa44Signature;

    fn sign(&self, message: &[u8]) -> MlDsa44Signature {
        MlDsa44PrivateKey::sign(self, message)
    }

    fn public_key(&self) -> MlDsa44PublicKey {
        MlDsa44PrivateKey::public_key(self)
    }
}

impl fmt::Debug for MlDsa44PrivateKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "MlDsa44PrivateKey([REDACTED])")
    }
}

/// An ML-DSA-44 public key (1,312 bytes).
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct MlDsa44PublicKey {
    bytes: Vec<u8>,
}

impl MlDsa44PublicKey {
    /// Creates a public key from raw bytes.
    ///
    /// # Errors
    ///
    /// Returns [`AptosError::InvalidPublicKey`] if not exactly 1,312 bytes.
    pub fn from_bytes(bytes: &[u8]) -> AptosResult<Self> {
        if bytes.len() != ML_DSA_44_PUBLIC_KEY_LENGTH {
            return Err(AptosError::InvalidPublicKey(format!(
                "expected {} bytes, got {}",
                ML_DSA_44_PUBLIC_KEY_LENGTH,
                bytes.len()
            )));
        }
        Ok(Self {
            bytes: bytes.to_vec(),
        })
    }

    /// Creates a public key from a hex string.
    ///
    /// # Errors
    ///
    /// Returns [`AptosError::Hex`] on invalid hex, or
    /// [`AptosError::InvalidPublicKey`] if not exactly 1,312 bytes.
    pub fn from_hex(hex_str: &str) -> AptosResult<Self> {
        let bytes = const_hex::decode(hex_str)?;
        Self::from_bytes(&bytes)
    }

    /// Creates a public key from an AIP-80 format string.
    ///
    /// AIP-80 format: `ml-dsa-44-pub-0x{hex_bytes}`
    ///
    /// # Errors
    ///
    /// Returns an error if the format is invalid or the key bytes are invalid.
    pub fn from_aip80(s: &str) -> AptosResult<Self> {
        const PREFIX: &str = "ml-dsa-44-pub-0x";
        if let Some(hex_body) = s.strip_prefix(PREFIX) {
            if hex_body.starts_with("0x") || hex_body.starts_with("0X") {
                return Err(AptosError::InvalidPublicKey(format!(
                    "invalid AIP-80 format: duplicate hex prefix after '{PREFIX}'"
                )));
            }
            Self::from_hex(hex_body)
        } else {
            Err(AptosError::InvalidPublicKey(format!(
                "invalid AIP-80 format: expected prefix '{PREFIX}'"
            )))
        }
    }

    /// Returns the public key as bytes (1,312 bytes).
    pub fn to_bytes(&self) -> Vec<u8> {
        self.bytes.clone()
    }

    /// Returns a slice of the raw 1,312-byte public key.
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// Returns the public key as a hex string.
    pub fn to_hex(&self) -> String {
        const_hex::encode_prefixed(&self.bytes)
    }

    /// Returns the public key in AIP-80 format.
    ///
    /// AIP-80 format: `ml-dsa-44-pub-0x{hex_bytes}`
    pub fn to_aip80(&self) -> String {
        format!("ml-dsa-44-pub-{}", self.to_hex())
    }

    /// Verifies a signature against a message using FIPS 204 pure ML-DSA with
    /// an empty context string (`b""`).
    ///
    /// # Errors
    ///
    /// Returns [`AptosError::SignatureVerificationFailed`] if the public key or
    /// signature is malformed or does not verify for the message.
    pub fn verify(&self, message: &[u8], signature: &MlDsa44Signature) -> AptosResult<()> {
        let encoded_vk =
            ml_dsa::EncodedVerifyingKey::<ml_dsa::MlDsa44>::try_from(self.bytes.as_slice())
                .map_err(|_| AptosError::SignatureVerificationFailed)?;
        let verifying_key = MlDsaVerifyingKey::decode(&encoded_vk);
        let ml_dsa_signature = MlDsaSignature::try_from(signature.bytes.as_slice())
            .map_err(|_| AptosError::SignatureVerificationFailed)?;
        MlDsaVerifier::verify(&verifying_key, message, &ml_dsa_signature)
            .map_err(|_| AptosError::SignatureVerificationFailed)
    }

    /// Derives the account address for this public key.
    ///
    /// Uses the `SingleKey` authentication scheme (`scheme_id` = 2):
    /// `auth_key = SHA3-256(BCS(AnyPublicKey::MlDsa44) || 0x02)`,
    /// where `BCS(AnyPublicKey::MlDsa44)` = `0x06 || ULEB128(1312) || public_key`.
    pub fn to_address(&self) -> crate::types::AccountAddress {
        crate::crypto::derive_address(&self.to_bcs_bytes(), crate::crypto::SINGLE_KEY_SCHEME)
    }

    /// Derives the authentication key for this public key.
    pub fn to_authentication_key(&self) -> [u8; 32] {
        crate::crypto::derive_authentication_key(
            &self.to_bcs_bytes(),
            crate::crypto::SINGLE_KEY_SCHEME,
        )
    }

    /// BCS-serialized `AnyPublicKey::MlDsa44`: `0x06 || ULEB128(1312) || public_key`.
    pub fn to_bcs_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(1 + 2 + self.bytes.len());
        out.push(6); // AnyPublicKey::MlDsa44 variant
        out.extend_from_slice(&crate::crypto::multi_key::uleb128_encode(self.bytes.len()));
        out.extend_from_slice(&self.bytes);
        out
    }
}

impl PublicKey for MlDsa44PublicKey {
    const LENGTH: usize = ML_DSA_44_PUBLIC_KEY_LENGTH;

    fn from_bytes(bytes: &[u8]) -> AptosResult<Self> {
        MlDsa44PublicKey::from_bytes(bytes)
    }

    fn to_bytes(&self) -> Vec<u8> {
        self.bytes.clone()
    }
}

impl Verifier for MlDsa44PublicKey {
    type Signature = MlDsa44Signature;

    fn verify(&self, message: &[u8], signature: &MlDsa44Signature) -> AptosResult<()> {
        MlDsa44PublicKey::verify(self, message, signature)
    }
}

impl fmt::Debug for MlDsa44PublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "MlDsa44PublicKey({} bytes)", self.bytes.len())
    }
}

impl fmt::Display for MlDsa44PublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.to_hex())
    }
}

impl Serialize for MlDsa44PublicKey {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        if serializer.is_human_readable() {
            serializer.serialize_str(&self.to_hex())
        } else {
            serializer.serialize_bytes(&self.bytes)
        }
    }
}

impl<'de> Deserialize<'de> for MlDsa44PublicKey {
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

/// An ML-DSA-44 signature (2,420 bytes).
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct MlDsa44Signature {
    bytes: Vec<u8>,
}

impl MlDsa44Signature {
    /// Creates a signature from raw bytes.
    ///
    /// Only the length is validated; cryptographic validity is determined at
    /// verification time.
    ///
    /// # Errors
    ///
    /// Returns [`AptosError::InvalidSignature`] if not exactly 2,420 bytes.
    pub fn from_bytes(bytes: &[u8]) -> AptosResult<Self> {
        if bytes.len() != ML_DSA_44_SIGNATURE_LENGTH {
            return Err(AptosError::InvalidSignature(format!(
                "expected {} bytes, got {}",
                ML_DSA_44_SIGNATURE_LENGTH,
                bytes.len()
            )));
        }
        Ok(Self {
            bytes: bytes.to_vec(),
        })
    }

    /// Creates a signature from a hex string.
    ///
    /// # Errors
    ///
    /// Returns [`AptosError::Hex`] on invalid hex, or
    /// [`AptosError::InvalidSignature`] if not exactly 2,420 bytes.
    pub fn from_hex(hex_str: &str) -> AptosResult<Self> {
        let bytes = const_hex::decode(hex_str)?;
        Self::from_bytes(&bytes)
    }

    /// Returns the signature as bytes (2,420 bytes).
    pub fn to_bytes(&self) -> Vec<u8> {
        self.bytes.clone()
    }

    /// Returns a slice of the raw 2,420-byte signature.
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// Returns the signature as a hex string.
    pub fn to_hex(&self) -> String {
        const_hex::encode_prefixed(&self.bytes)
    }

    /// Creates a signature from an AIP-80 format string.
    ///
    /// AIP-80 format: `ml-dsa-44-sig-0x{hex_bytes}` (the prefix `aptos-crypto`
    /// defines for this scheme's signatures).
    ///
    /// # Errors
    ///
    /// Returns [`AptosError::InvalidSignature`] if the prefix is missing,
    /// [`AptosError::Hex`] on invalid hex, or
    /// [`AptosError::InvalidSignature`] if not exactly 2,420 bytes.
    pub fn from_aip80(s: &str) -> AptosResult<Self> {
        const PREFIX: &str = "ml-dsa-44-sig-0x";
        if let Some(hex_body) = s.strip_prefix(PREFIX) {
            if hex_body.starts_with("0x") || hex_body.starts_with("0X") {
                return Err(AptosError::InvalidSignature(format!(
                    "invalid AIP-80 format: duplicate hex prefix after '{PREFIX}'"
                )));
            }
            Self::from_hex(hex_body)
        } else {
            Err(AptosError::InvalidSignature(format!(
                "invalid AIP-80 format: expected prefix '{PREFIX}'"
            )))
        }
    }

    /// Returns the signature in AIP-80 format.
    ///
    /// AIP-80 format: `ml-dsa-44-sig-0x{hex_bytes}`
    pub fn to_aip80(&self) -> String {
        format!("ml-dsa-44-sig-{}", self.to_hex())
    }

    /// BCS-serialized `AnySignature::MlDsa44`:
    /// `0x05 || ULEB128(2420) || signature`.
    pub fn to_bcs_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(1 + 2 + self.bytes.len());
        out.push(5); // AnySignature::MlDsa44 variant
        out.extend_from_slice(&crate::crypto::multi_key::uleb128_encode(self.bytes.len()));
        out.extend_from_slice(&self.bytes);
        out
    }
}

impl Signature for MlDsa44Signature {
    type PublicKey = MlDsa44PublicKey;
    const LENGTH: usize = ML_DSA_44_SIGNATURE_LENGTH;

    fn from_bytes(bytes: &[u8]) -> AptosResult<Self> {
        MlDsa44Signature::from_bytes(bytes)
    }

    fn to_bytes(&self) -> Vec<u8> {
        self.bytes.clone()
    }
}

impl fmt::Debug for MlDsa44Signature {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "MlDsa44Signature({} bytes)", self.bytes.len())
    }
}

impl fmt::Display for MlDsa44Signature {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.to_hex())
    }
}

impl Serialize for MlDsa44Signature {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        if serializer.is_human_readable() {
            serializer.serialize_str(&self.to_hex())
        } else {
            serializer.serialize_bytes(&self.bytes)
        }
    }
}

impl<'de> Deserialize<'de> for MlDsa44Signature {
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

/// Shared ML-DSA-44 test fixture: one key and one signature, computed once for
/// the whole test binary.
#[cfg(test)]
pub(crate) mod test_support {
    use super::{MlDsa44PrivateKey, MlDsa44PublicKey, MlDsa44Signature};
    use std::sync::LazyLock;

    /// Message signed by the shared fixture signature.
    pub(crate) const MESSAGE: &[u8] = b"hello aptos";

    pub(crate) struct Fixture {
        pub(crate) private_key: MlDsa44PrivateKey,
        pub(crate) public_key: MlDsa44PublicKey,
        pub(crate) signature: MlDsa44Signature,
    }

    static FIXTURE: LazyLock<Fixture> = LazyLock::new(|| {
        let private_key = MlDsa44PrivateKey::from_bytes(&[7u8; 32]).unwrap();
        let public_key = private_key.public_key();
        let signature = private_key.sign(MESSAGE);
        Fixture {
            private_key,
            public_key,
            signature,
        }
    });

    pub(crate) fn fixture() -> &'static Fixture {
        &FIXTURE
    }
}

#[cfg(test)]
mod tests {
    use super::test_support::{MESSAGE, fixture};
    use super::*;

    #[test]
    fn test_from_hex_accepts_aip80_of_the_same_key_type() {
        let hex = format!("0x{}", "01".repeat(32));
        let key = MlDsa44PrivateKey::from_hex(&hex).unwrap();
        let aip80 = key.to_aip80();
        assert_eq!(
            MlDsa44PrivateKey::from_hex(&aip80).unwrap().to_bytes(),
            key.to_bytes()
        );

        assert!(MlDsa44PrivateKey::from_hex(&format!("ed25519-priv-{hex}")).is_err());
        // The prefix may appear only once.
        let twice = format!("ml-dsa-44-priv-{aip80}");
        assert!(MlDsa44PrivateKey::from_hex(&twice).is_err());
    }

    #[test]
    fn test_generate_and_sign() {
        let private_key = MlDsa44PrivateKey::generate();
        let message = b"hello aptos";
        let signature = private_key.sign(message);
        assert_eq!(signature.bytes.len(), ML_DSA_44_SIGNATURE_LENGTH);
        assert_eq!(
            private_key.public_key().bytes.len(),
            ML_DSA_44_PUBLIC_KEY_LENGTH
        );
        assert!(private_key.public_key().verify(message, &signature).is_ok());
    }

    #[test]
    fn test_signing_is_hedged_randomized() {
        // Public `sign()` MUST use hedged (randomized) FIPS 204 signing:
        // signing the same message twice with the same key produces distinct
        // signatures that both verify against the public key.
        let f = fixture();
        let sig1 = f.private_key.sign(MESSAGE);
        let sig2 = f.private_key.sign(MESSAGE);
        assert_ne!(
            sig1.bytes, sig2.bytes,
            "public ML-DSA-44 sign() must use hedged (randomized) signing"
        );
        assert!(f.public_key.verify(MESSAGE, &sig1).is_ok());
        assert!(f.public_key.verify(MESSAGE, &sig2).is_ok());
    }

    #[test]
    fn test_wrong_message_fails() {
        let f = fixture();
        assert!(f.public_key.verify(b"wrong message", &f.signature).is_err());
    }

    #[test]
    fn test_from_bytes_roundtrip() {
        let private_key = &fixture().private_key;
        let restored = MlDsa44PrivateKey::from_bytes(&private_key.to_bytes()).unwrap();
        assert_eq!(private_key.to_bytes(), restored.to_bytes());
        assert_eq!(private_key.public_key(), restored.public_key());
    }

    #[test]
    fn test_invalid_lengths() {
        assert!(MlDsa44PrivateKey::from_bytes(&[0u8; 31]).is_err());
        assert!(MlDsa44PrivateKey::from_bytes(&[0u8; 33]).is_err());
        assert!(MlDsa44PublicKey::from_bytes(&[0u8; 1311]).is_err());
        assert!(MlDsa44PublicKey::from_bytes(&[0u8; 1313]).is_err());
        assert!(MlDsa44Signature::from_bytes(&[0u8; 2419]).is_err());
        assert!(MlDsa44Signature::from_bytes(&[0u8; 2421]).is_err());
    }

    #[test]
    fn test_aip80_roundtrip() {
        let private_key = &fixture().private_key;
        let aip80 = private_key.to_aip80();
        assert!(aip80.starts_with("ml-dsa-44-priv-0x"));
        assert_eq!(
            MlDsa44PrivateKey::from_aip80(&aip80).unwrap().to_bytes(),
            private_key.to_bytes()
        );
        assert!(MlDsa44PrivateKey::from_aip80("ed25519-priv-0x01").is_err());
        assert!(MlDsa44PrivateKey::from_aip80("slh-dsa-sha2-128s-priv-0x01").is_err());
        // Strict AIP-80 requires literal lowercase `0x` immediately after the prefix.
        let priv_hex_bare = aip80.strip_prefix("ml-dsa-44-priv-0x").unwrap();
        assert!(MlDsa44PrivateKey::from_aip80(&format!("ml-dsa-44-priv-{priv_hex_bare}")).is_err());
        assert!(
            MlDsa44PrivateKey::from_aip80(&format!("ml-dsa-44-priv-0X{priv_hex_bare}")).is_err()
        );
        assert!(
            MlDsa44PrivateKey::from_aip80(&format!("ml-dsa-44-priv-0x0x{priv_hex_bare}")).is_err()
        );
        assert!(MlDsa44PrivateKey::from_aip80(&format!(" {aip80}")).is_err());
        assert!(MlDsa44PrivateKey::from_aip80(&format!("{aip80} ")).is_err());

        let public_key = &fixture().public_key;
        let aip80 = public_key.to_aip80();
        assert!(aip80.starts_with("ml-dsa-44-pub-0x"));
        assert_eq!(MlDsa44PublicKey::from_aip80(&aip80).unwrap(), *public_key);
        assert!(MlDsa44PublicKey::from_aip80("ml-dsa-44-priv-0x00").is_err());
        let pub_hex_bare = aip80.strip_prefix("ml-dsa-44-pub-0x").unwrap();
        assert!(MlDsa44PublicKey::from_aip80(&format!("ml-dsa-44-pub-{pub_hex_bare}")).is_err());
        assert!(MlDsa44PublicKey::from_aip80(&format!("ml-dsa-44-pub-0X{pub_hex_bare}")).is_err());
        assert!(
            MlDsa44PublicKey::from_aip80(&format!("ml-dsa-44-pub-0x0x{pub_hex_bare}")).is_err()
        );
    }

    #[test]
    fn test_hex_roundtrip() {
        let f = fixture();
        assert_eq!(
            MlDsa44PrivateKey::from_hex(&f.private_key.to_hex())
                .unwrap()
                .to_bytes(),
            f.private_key.to_bytes()
        );
        assert_eq!(
            MlDsa44PublicKey::from_hex(&f.public_key.to_hex()).unwrap(),
            f.public_key
        );
        assert_eq!(
            MlDsa44Signature::from_hex(&f.signature.to_hex())
                .unwrap()
                .bytes,
            f.signature.bytes
        );
    }

    #[test]
    fn test_bcs_framing() {
        let f = fixture();
        let bcs_pk = f.public_key.to_bcs_bytes();
        // ULEB128(1312) = [0xA0, 0x0A]
        assert_eq!(bcs_pk[0], 6, "AnyPublicKey::MlDsa44 variant");
        assert_eq!(&bcs_pk[1..3], &[0xA0, 0x0A], "ULEB128(1312)");
        assert_eq!(bcs_pk.len(), 1 + 2 + ML_DSA_44_PUBLIC_KEY_LENGTH);

        let bcs_sig = f.signature.to_bcs_bytes();
        // ULEB128(2420) = [0xF4, 0x12]
        assert_eq!(bcs_sig[0], 5, "AnySignature::MlDsa44 variant");
        assert_eq!(&bcs_sig[1..3], &[0xF4, 0x12], "ULEB128(2420)");
        assert_eq!(bcs_sig.len(), 1 + 2 + ML_DSA_44_SIGNATURE_LENGTH);
    }

    #[test]
    fn test_address_derivation() {
        let public_key = &fixture().public_key;
        let address = public_key.to_address();
        assert!(!address.is_zero());
        assert_eq!(address, public_key.to_address());
        assert_eq!(address.as_bytes(), &public_key.to_authentication_key());
    }

    #[test]
    fn test_json_and_bcs_serialization() {
        let f = fixture();
        let json = serde_json::to_string(&f.public_key).unwrap();
        assert_eq!(
            serde_json::from_str::<MlDsa44PublicKey>(&json).unwrap(),
            f.public_key
        );
        let json = serde_json::to_string(&f.signature).unwrap();
        assert_eq!(
            serde_json::from_str::<MlDsa44Signature>(&json).unwrap(),
            f.signature
        );

        let bcs = aptos_bcs::to_bytes(&f.public_key).unwrap();
        assert_eq!(
            aptos_bcs::from_bytes::<MlDsa44PublicKey>(&bcs).unwrap(),
            f.public_key
        );
        let bcs = aptos_bcs::to_bytes(&f.signature).unwrap();
        assert_eq!(
            aptos_bcs::from_bytes::<MlDsa44Signature>(&bcs).unwrap(),
            f.signature
        );
    }

    #[test]
    fn test_traits() {
        let f = fixture();
        let signature = <MlDsa44PrivateKey as Signer>::sign(&f.private_key, MESSAGE);
        let public_key = <MlDsa44PrivateKey as Signer>::public_key(&f.private_key);
        assert_eq!(public_key, f.public_key);
        assert!(<MlDsa44PublicKey as Verifier>::verify(&public_key, MESSAGE, &signature).is_ok());
        assert_eq!(<MlDsa44PublicKey as PublicKey>::LENGTH, 1312);
        assert_eq!(<MlDsa44Signature as Signature>::LENGTH, 2420);
    }

    #[test]
    fn test_private_key_debug_redacted() {
        let private_key = &fixture().private_key;
        let debug = format!("{private_key:?}");
        assert!(debug.contains("REDACTED"));
        assert!(!debug.contains(&private_key.to_hex()));
    }

    /// The cached expanded key must zeroize its seed and polynomial material
    /// on drop (the reason the `Zeroize` derive above may skip it).
    #[test]
    fn test_inner_key_zeroizes_on_drop() {
        fn assert_zeroize_on_drop<T: zeroize::ZeroizeOnDrop>() {}
        assert_zeroize_on_drop::<MlDsaSigningKey>();
    }

    #[test]
    fn test_to_bytes_zeroizing_matches_to_bytes() {
        let private_key = &fixture().private_key;
        let zeroizing = private_key.to_bytes_zeroizing();
        assert_eq!(*zeroizing, private_key.to_bytes());
    }

    #[test]
    fn test_from_hex_rejects_wrong_length() {
        assert!(MlDsa44PrivateKey::from_hex(&"00".repeat(31)).is_err());
        assert!(MlDsa44PrivateKey::from_hex("zz").is_err());
    }

    #[test]
    fn test_signature_aip80_roundtrip() {
        let signature = &fixture().signature;
        let aip80 = signature.to_aip80();
        assert!(aip80.starts_with("ml-dsa-44-sig-0x"));
        assert_eq!(
            MlDsa44Signature::from_aip80(&aip80).unwrap().bytes,
            signature.bytes
        );
        // Wrong prefix (public-key prefix) and wrong length are rejected.
        let wrong_prefix = aip80.replacen("-sig-", "-pub-", 1);
        assert!(MlDsa44Signature::from_aip80(&wrong_prefix).is_err());
        assert!(MlDsa44Signature::from_aip80("ml-dsa-44-sig-0x00").is_err());
        // Strict AIP-80 requires literal lowercase `0x` immediately after the prefix.
        let sig_hex_bare = aip80.strip_prefix("ml-dsa-44-sig-0x").unwrap();
        assert!(MlDsa44Signature::from_aip80(&format!("ml-dsa-44-sig-{sig_hex_bare}")).is_err());
        assert!(MlDsa44Signature::from_aip80(&format!("ml-dsa-44-sig-0X{sig_hex_bare}")).is_err());
        assert!(
            MlDsa44Signature::from_aip80(&format!("ml-dsa-44-sig-0x0x{sig_hex_bare}")).is_err()
        );
    }

    #[test]
    fn test_tampered_signature_fails() {
        let f = fixture();
        for pos in [0, 32, ML_DSA_44_SIGNATURE_LENGTH - 1] {
            let mut bytes = f.signature.to_bytes();
            bytes[pos] ^= 0x01;
            let tampered = MlDsa44Signature::from_bytes(&bytes).unwrap();
            assert!(
                f.public_key.verify(MESSAGE, &tampered).is_err(),
                "tampered byte {pos} must not verify"
            );
        }
    }

    /// Verifies that internal deterministic signing (`rnd = 0^32`, empty
    /// context) reproduces `aptos-core`'s deterministic test vector signatures
    /// byte-for-byte for both `ml_dsa_44_vectors.json` and all three
    /// transaction vectors in `ml_dsa_44_signed_txn_vectors.json`.
    #[test]
    fn test_deterministic_signing_matches_aptos_core_vectors() {
        let vectors: serde_json::Value =
            serde_json::from_str(include_str!("../../tests/fixtures/ml_dsa_44_vectors.json"))
                .unwrap();

        let seed_hex = vectors["signature_vector"]["seed_hex"].as_str().unwrap();
        let pk_hex = vectors["signature_vector"]["public_key_hex"]
            .as_str()
            .unwrap();
        let msg_hex = vectors["signature_vector"]["message_hex"].as_str().unwrap();
        let expected_sig_hex = vectors["signature_vector"]["deterministic_signature_hex"]
            .as_str()
            .unwrap();

        let sk = MlDsa44PrivateKey::from_hex(seed_hex).unwrap();
        assert_eq!(const_hex::encode(sk.public_key().to_bytes()), pk_hex);

        let msg = const_hex::decode(msg_hex).unwrap();
        let det_sig = sk.sign_deterministic(&msg);
        assert_eq!(
            const_hex::encode(det_sig.to_bytes()),
            expected_sig_hex,
            "internal deterministic signing must match ml_dsa_44_vectors.json byte-for-byte"
        );
        assert!(sk.public_key().verify(&msg, &det_sig).is_ok());

        // Also check all three signing messages in ml_dsa_44_signed_txn_vectors.json.
        let txn_vectors: serde_json::Value = serde_json::from_str(include_str!(
            "../../tests/fixtures/ml_dsa_44_signed_txn_vectors.json"
        ))
        .unwrap();
        let txn_sk =
            MlDsa44PrivateKey::from_hex(txn_vectors["keys"]["ml_dsa_seed_hex"].as_str().unwrap())
                .unwrap();
        for (section, sig_field) in [
            ("single_sender", "sender_signature_hex"),
            ("fee_payer", "sender_signature_hex"),
            ("multi_key", "ml_dsa_signature_hex"),
        ] {
            let signing_msg = const_hex::decode(
                txn_vectors[section]["signing_message_hex"]
                    .as_str()
                    .unwrap(),
            )
            .unwrap();
            let expected = txn_vectors[section][sig_field].as_str().unwrap();
            let det = txn_sk.sign_deterministic(&signing_msg);
            assert_eq!(
                const_hex::encode(det.to_bytes()),
                expected,
                "internal deterministic signing must match {section}.{sig_field} byte-for-byte"
            );
            assert!(txn_sk.public_key().verify(&signing_msg, &det).is_ok());
        }
    }

    /// SLIP-0010 raw-seed chain test vectors for ML-DSA-44:
    /// seed `000102...0f`, root HMAC key `"ML-DSA-44 seed"`, hardened-only,
    /// output `ξ = k_d` (32 bytes directly, no chain-code bytes).
    #[test]
    #[cfg(feature = "mnemonic")]
    fn test_hd_derivation_slip0010_raw_seed_vectors() {
        const HARDENED: u32 = 0x8000_0000;
        let seed = const_hex::decode("000102030405060708090a0b0c0d0e0f").unwrap();
        let vectors: &[(&[u32], &str)] = &[
            (
                &[],
                "ac756033129f91856e7e6c5d02a250082b4bc06ca9c1fc0cbd2a4daf4b355c41",
            ),
            (
                &[HARDENED],
                "6d00b54eedfac86da354a5573b962bffe5bd03ff5fcf08b1d1fca2f86a515902",
            ),
            (
                &[HARDENED, 1 | HARDENED],
                "d64f0f29c286773b984229e6b03e4485eea1b16ff4aaa9caedeab673028ca934",
            ),
            (
                &[HARDENED, 1 | HARDENED, 2 | HARDENED],
                "873dd58e4fd6dbe62cf9ac035d6f721d441c6b83c9402d9aa0d3e3327e631fa3",
            ),
            (
                &[HARDENED, 1 | HARDENED, 2 | HARDENED, 2 | HARDENED],
                "592f13d4784e1065b2e8e14086e89f0e8ce296656be2f6d0b61ff6bb28bfdcd1",
            ),
            (
                &[
                    HARDENED,
                    1 | HARDENED,
                    2 | HARDENED,
                    2 | HARDENED,
                    HARDENED + 1_000_000_000,
                ],
                "17f5ffd1d7d7bbd29e75401709f1628b2af6f269682350ed76fc3106a646b9e0",
            ),
        ];
        for (path, expected_hex) in vectors {
            let derived = MlDsa44PrivateKey::derive_seed(&seed, path);
            assert_eq!(const_hex::encode(*derived), *expected_hex, "path {path:?}");
        }
        // Also exercise `from_seed_and_path` end-to-end on the deepest vector.
        let (deep_path, deep_expected) = vectors[vectors.len() - 1];
        let key = MlDsa44PrivateKey::from_seed_and_path(&seed, deep_path);
        assert_eq!(const_hex::encode(key.to_bytes()), deep_expected);
    }
}
