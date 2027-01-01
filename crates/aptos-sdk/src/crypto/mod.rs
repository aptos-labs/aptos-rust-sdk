//! Cryptographic primitives for the Aptos SDK.
//!
//! This module provides implementations of the signature schemes supported
//! by Aptos, including Ed25519, Secp256k1, and Secp256r1 (P-256).
//!
//! # Feature Flags
//!
//! - `ed25519` (default): Ed25519 signatures
//! - `secp256k1` (default): Secp256k1 ECDSA signatures
//! - `secp256r1` (default): Secp256r1 (P-256) ECDSA signatures
//! - `ml-dsa-44` (default): ML-DSA-44 (FIPS 204) post-quantum signatures
//! - `bls`: BLS12-381 signatures
//! - `slh-dsa-sha2-128s`: SLH-DSA-SHA2-128s post-quantum signatures (opt-in)
//!
//! # Security Considerations
//!
//! ## Timing Attacks
//!
//! The `PartialEq` implementations for cryptographic types use standard byte
//! comparisons which may not be constant-time. This is generally acceptable
//! because:
//!
//! - Public keys and signatures are not secret material
//! - Signature verification in the underlying libraries uses constant-time
//!   operations for the actual cryptographic comparisons
//!
//! If you need constant-time comparisons for specific use cases (e.g., comparing
//! against expected signatures in tests), consider using the `subtle` crate's
//! `ConstantTimeEq` trait.
//!
//! ## Key Material Protection
//!
//! Private key types clear their secret key material from memory when they are
//! dropped. The SDK wrappers hold the underlying key types directly
//! (`ed25519_dalek::SigningKey`, the `k256`/`p256` `SigningKey`, and
//! `blst::min_pk::SecretKey`), each of which zeroizes its own secret on drop
//! (`ed25519-dalek` / `k256` / `p256` implement `ZeroizeOnDrop`; `blst`
//! zeroizes its `SecretKey` on drop). The secret is therefore wiped when the
//! wrapper goes out of scope.
//!
//! The BLS private key (`Bls12381PrivateKey`) additionally implements
//! `Zeroize`, so it can be wiped eagerly via `zeroize()`. For the Ed25519,
//! Secp256k1, and Secp256r1 keys the underlying types do not expose `Zeroize`,
//! so eager zeroization is delegated to drop rather than an explicit
//! `zeroize()` call.
//!
//! Note: secret bytes copied out via `to_bytes()`, `to_hex()`, or `Clone` are
//! independent copies that this mechanism does not track; callers must wipe
//! those themselves.
//!
//! # Example
//!
//! ```rust,ignore
//! use aptos_sdk::crypto::{Ed25519PrivateKey, Signer};
//!
//! let private_key = Ed25519PrivateKey::generate();
//! let message = b"hello world";
//! let signature = private_key.sign(message);
//!
//! let public_key = private_key.public_key();
//! assert!(public_key.verify(message, &signature).is_ok());
//! ```

mod hash;
mod traits;

#[cfg(feature = "bls")]
mod bls12381;
#[cfg(feature = "ed25519")]
mod ed25519;
#[cfg(feature = "ml-dsa-44")]
pub(crate) mod ml_dsa_44;
#[cfg(feature = "ed25519")]
mod multi_ed25519;
pub(crate) mod multi_key;
#[cfg(feature = "secp256k1")]
mod secp256k1;
#[cfg(feature = "secp256r1")]
mod secp256r1;
#[cfg(feature = "slh-dsa-sha2-128s")]
pub(crate) mod slh_dsa_sha2_128s;
pub(crate) mod webauthn;

// Re-export hash functions
pub use hash::{HashFunction, sha2_256, sha3_256, sha3_256_of, signing_message};

// Re-export traits
pub use traits::{PublicKey, Signature, Signer, Verifier};

// Re-export Ed25519 types
#[cfg(feature = "ed25519")]
pub use ed25519::{
    ED25519_PRIVATE_KEY_LENGTH, ED25519_PUBLIC_KEY_LENGTH, ED25519_SIGNATURE_LENGTH,
    Ed25519PrivateKey, Ed25519PublicKey, Ed25519Signature,
};

// Re-export Multi-Ed25519 types
#[cfg(feature = "ed25519")]
pub use multi_ed25519::{
    MAX_NUM_OF_KEYS, MIN_THRESHOLD, MultiEd25519PublicKey, MultiEd25519Signature,
};

// Re-export Multi-Key types
pub use multi_key::{
    AnyPublicKey, AnyPublicKeyVariant, AnySignature, AnySignatureVariant,
    MAX_NUM_OF_KEYS as MULTI_KEY_MAX_NUM_OF_KEYS, MIN_THRESHOLD as MULTI_KEY_MIN_THRESHOLD,
    MultiKeyPublicKey, MultiKeySignature,
};

// Re-export SLH-DSA-SHA2-128s (post-quantum) types
#[cfg(feature = "slh-dsa-sha2-128s")]
pub use slh_dsa_sha2_128s::{
    SLH_DSA_SHA2_128S_PRIVATE_KEY_LENGTH, SLH_DSA_SHA2_128S_PUBLIC_KEY_LENGTH,
    SLH_DSA_SHA2_128S_SIGNATURE_LENGTH, SLH_DSA_SHA2_128S_SLIP0010_SEED, SlhDsaSha2128sPrivateKey,
    SlhDsaSha2128sPublicKey, SlhDsaSha2128sSignature,
};

// Re-export ML-DSA-44 (post-quantum) types
#[cfg(feature = "ml-dsa-44")]
pub use ml_dsa_44::{
    ML_DSA_44_PRIVATE_KEY_LENGTH, ML_DSA_44_PUBLIC_KEY_LENGTH, ML_DSA_44_SIGNATURE_LENGTH,
    ML_DSA_44_SLIP0010_SEED, MlDsa44PrivateKey, MlDsa44PublicKey, MlDsa44Signature,
};

// Re-export Secp256k1 types
#[cfg(feature = "secp256k1")]
pub use secp256k1::{
    SECP256K1_PRIVATE_KEY_LENGTH, SECP256K1_PUBLIC_KEY_LENGTH,
    SECP256K1_PUBLIC_KEY_UNCOMPRESSED_LENGTH, SECP256K1_SIGNATURE_LENGTH, Secp256k1PrivateKey,
    Secp256k1PublicKey, Secp256k1Signature,
};

// Re-export Secp256r1 types
#[cfg(feature = "secp256r1")]
pub use secp256r1::{
    SECP256R1_PRIVATE_KEY_LENGTH, SECP256R1_PUBLIC_KEY_LENGTH, SECP256R1_SIGNATURE_LENGTH,
    Secp256r1PrivateKey, Secp256r1PublicKey, Secp256r1Signature,
};

// Re-export BLS12-381 types
#[cfg(feature = "bls")]
pub use bls12381::{
    BLS12381_POP_LENGTH, BLS12381_PRIVATE_KEY_LENGTH, BLS12381_PUBLIC_KEY_LENGTH,
    BLS12381_SIGNATURE_LENGTH, Bls12381PrivateKey, Bls12381ProofOfPossession, Bls12381PublicKey,
    Bls12381Signature,
};

/// The authentication key scheme byte for Ed25519 single-key accounts.
pub const ED25519_SCHEME: u8 = 0;

/// The authentication key scheme byte for multi-Ed25519 accounts.
pub const MULTI_ED25519_SCHEME: u8 = 1;

/// The authentication key scheme byte for single-key accounts (unified).
pub const SINGLE_KEY_SCHEME: u8 = 2;

/// The authentication key scheme byte for multi-key accounts (unified).
pub const MULTI_KEY_SCHEME: u8 = 3;

/// Derives an authentication key from a public key and scheme.
///
/// The authentication key is SHA3-256(public_key_bytes || `scheme_byte`).
pub fn derive_authentication_key(public_key: &[u8], scheme: u8) -> [u8; 32] {
    use sha3::{Digest, Sha3_256};
    let mut hasher = Sha3_256::new();
    hasher.update(public_key);
    hasher.update([scheme]);
    let result = hasher.finalize();
    let mut auth_key = [0u8; 32];
    auth_key.copy_from_slice(&result);
    auth_key
}

/// Derives an account address from a public key and scheme.
///
/// For most accounts, the address equals the authentication key.
pub fn derive_address(public_key: &[u8], scheme: u8) -> crate::types::AccountAddress {
    let auth_key = derive_authentication_key(public_key, scheme);
    crate::types::AccountAddress::new(auth_key)
}
