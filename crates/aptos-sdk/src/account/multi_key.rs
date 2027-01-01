//! `MultiKey` account implementation.
//!
//! This module provides the [`MultiKeyAccount`] type for M-of-N
//! threshold signature accounts with mixed key types.

use crate::account::account::{Account, AuthenticationKey};
use crate::crypto::{
    AnyPublicKey, AnyPublicKeyVariant, AnySignature, MULTI_KEY_SCHEME, MultiKeyPublicKey,
    MultiKeySignature,
};
use crate::error::{AptosError, AptosResult};
use crate::transaction::MAX_TRANSACTION_SIZE_IN_BYTES;
use crate::types::AccountAddress;
use std::fmt;

/// BCS size of one classical `AnySignature` (`Ed25519`, `Secp256k1`, or bare
/// `Secp256r1` -- also a strict lower bound on `WebAuthn` PAAR signatures):
/// variant (1) + `ULEB128(64)` (1) + 64 signature bytes.
const CLASSICAL_ANY_SIGNATURE_BCS_LEN: usize = 1 + 1 + 64;

/// BCS size of one `AnySignature::SlhDsa_Sha2_128s`:
/// variant (1) + `ULEB128(7856)` (2) + 7,856 signature bytes.
const SLH_DSA_ANY_SIGNATURE_BCS_LEN: usize = 1 + 2 + 7856;

/// BCS size of one `AnySignature::MlDsa44`:
/// variant (1) + `ULEB128(2420)` (2) + 2,420 signature bytes.
const ML_DSA_44_ANY_SIGNATURE_BCS_LEN: usize = 1 + 2 + 2420;

/// Lower bound on the BCS size of any `RawTransaction`, ignoring the payload
/// body: sender (32) + sequence number (8) + payload variant tag (1) +
/// max gas (8) + gas unit price (8) + expiration (8) + chain id (1).
const MIN_RAW_TRANSACTION_LEN: usize = 32 + 8 + 1 + 8 + 8 + 8 + 1;

/// `TransactionAuthenticator::SingleSender` tag + `AccountAuthenticator::MultiKey` tag.
const MULTI_KEY_AUTHENTICATOR_TAGS_LEN: usize = 2;

/// `MultiKeySignature` framing for `num_keys` registered keys:
/// `ULEB128(num_sigs)` (1 byte for <= 32) + `BitVec` (`ULEB128(bitmap_len)` +
/// `bitmap_len` bytes, where `bitmap_len = num_keys.div_ceil(8)`).
fn multi_key_signature_framing_len(num_keys: usize) -> usize {
    1 + 1 + num_keys.div_ceil(8).max(1)
}

/// Lower bound on the size of a signed transaction from this account given
/// the multi-key public key length and the multi-key signature length.
fn min_signed_transaction_len(public_key_len: usize, signature_len: usize) -> usize {
    MIN_RAW_TRANSACTION_LEN + MULTI_KEY_AUTHENTICATOR_TAGS_LEN + public_key_len + signature_len
}

/// Lower bound on the BCS size of an `AnySignature` for the given public-key
/// variant. Exact for Ed25519, Secp256k1, ML-DSA-44, and
/// SLH-DSA-SHA2-128s; conservative lower bound for variable-size variants
/// (WebAuthn PAAR >= 66 bytes, Keyless >= 1 byte for the variant tag).
fn any_signature_bcs_len(variant: AnyPublicKeyVariant) -> usize {
    match variant {
        AnyPublicKeyVariant::Ed25519
        | AnyPublicKeyVariant::Secp256k1
        | AnyPublicKeyVariant::Secp256r1 => CLASSICAL_ANY_SIGNATURE_BCS_LEN,
        AnyPublicKeyVariant::MlDsa44 => ML_DSA_44_ANY_SIGNATURE_BCS_LEN,
        AnyPublicKeyVariant::SlhDsaSha2_128s => SLH_DSA_ANY_SIGNATURE_BCS_LEN,
        AnyPublicKeyVariant::Keyless | AnyPublicKeyVariant::FederatedKeyless => 1,
    }
}

/// Rejects a signing set whose serialized signatures (plus the serialized
/// multi-key public key and framing) already push every possible signed
/// transaction past [`MAX_TRANSACTION_SIZE_IN_BYTES`].
///
/// Each SLH-DSA-SHA2-128s signature is ~7.9 KB (at most 8 fit) and each
/// ML-DSA-44 public key + signature pair is 1,315 + 2,423 = 3,738 bytes (at
/// most 17 fit in an all-ML-DSA-44 `MultiKeyAccount`). Classical signatures
/// (66 bytes each) are also included so boundary mixed accounts are rejected
/// upfront instead of wasting signing work on transactions the chain will
/// always reject with `EXCEEDED_MAX_TRANSACTION_SIZE`.
fn ensure_signatures_fit(
    public_key_len: usize,
    num_keys: usize,
    sig_bytes: usize,
) -> AptosResult<()> {
    let lower_bound = min_signed_transaction_len(
        public_key_len,
        multi_key_signature_framing_len(num_keys) + sig_bytes,
    );
    if lower_bound > MAX_TRANSACTION_SIZE_IN_BYTES {
        return Err(AptosError::Transaction(format!(
            "multi-key signature would carry at least {sig_bytes} bytes of signatures \
             (with a {public_key_len}-byte multi-key public key); any signed transaction would be \
             at least {lower_bound} bytes, exceeding the {MAX_TRANSACTION_SIZE_IN_BYTES}-byte \
             maximum transaction size"
        )));
    }
    Ok(())
}

/// A private key that can be any supported signature scheme.
pub enum AnyPrivateKey {
    /// Ed25519 private key.
    #[cfg(feature = "ed25519")]
    Ed25519(crate::crypto::Ed25519PrivateKey),
    /// Secp256k1 private key.
    #[cfg(feature = "secp256k1")]
    Secp256k1(crate::crypto::Secp256k1PrivateKey),
    /// Secp256r1 private key.
    #[cfg(feature = "secp256r1")]
    Secp256r1(crate::crypto::Secp256r1PrivateKey),
    /// SLH-DSA-SHA2-128s private key.
    #[cfg(feature = "slh-dsa-sha2-128s")]
    SlhDsaSha2128s(crate::crypto::SlhDsaSha2128sPrivateKey),
    /// ML-DSA-44 private key.
    #[cfg(feature = "ml-dsa-44")]
    MlDsa44(crate::crypto::MlDsa44PrivateKey),
}

impl AnyPrivateKey {
    /// Gets the signature scheme variant.
    #[allow(unreachable_code)]
    pub fn variant(&self) -> AnyPublicKeyVariant {
        match self {
            #[cfg(feature = "ed25519")]
            Self::Ed25519(_) => AnyPublicKeyVariant::Ed25519,
            #[cfg(feature = "secp256k1")]
            Self::Secp256k1(_) => AnyPublicKeyVariant::Secp256k1,
            #[cfg(feature = "secp256r1")]
            Self::Secp256r1(_) => AnyPublicKeyVariant::Secp256r1,
            #[cfg(feature = "slh-dsa-sha2-128s")]
            Self::SlhDsaSha2128s(_) => AnyPublicKeyVariant::SlhDsaSha2_128s,
            #[cfg(feature = "ml-dsa-44")]
            Self::MlDsa44(_) => AnyPublicKeyVariant::MlDsa44,
            #[allow(unreachable_patterns)]
            _ => unreachable!("AnyPrivateKey requires at least one crypto feature to be enabled"),
        }
    }

    /// Gets the public key.
    #[allow(unreachable_code)]
    pub fn public_key(&self) -> AnyPublicKey {
        match self {
            #[cfg(feature = "ed25519")]
            Self::Ed25519(key) => AnyPublicKey::ed25519(&key.public_key()),
            #[cfg(feature = "secp256k1")]
            Self::Secp256k1(key) => AnyPublicKey::secp256k1(&key.public_key()),
            #[cfg(feature = "secp256r1")]
            Self::Secp256r1(key) => AnyPublicKey::secp256r1(&key.public_key()),
            #[cfg(feature = "slh-dsa-sha2-128s")]
            Self::SlhDsaSha2128s(key) => AnyPublicKey::slh_dsa_sha2_128s(&key.public_key()),
            #[cfg(feature = "ml-dsa-44")]
            Self::MlDsa44(key) => AnyPublicKey::ml_dsa_44(&key.public_key()),
            #[allow(unreachable_patterns)]
            _ => unreachable!("AnyPrivateKey requires at least one crypto feature to be enabled"),
        }
    }

    /// Signs a message.
    ///
    /// Secp256r1 keys produce a `WebAuthn` assertion, the only form the chain
    /// accepts, as [`WebAuthnAccount`](super::WebAuthnAccount) does.
    #[allow(unreachable_code, unused_variables)]
    pub fn sign(&self, message: &[u8]) -> AnySignature {
        match self {
            #[cfg(feature = "ed25519")]
            Self::Ed25519(key) => AnySignature::ed25519(&key.sign(message)),
            #[cfg(feature = "secp256k1")]
            Self::Secp256k1(key) => AnySignature::secp256k1(&key.sign(message)),
            #[cfg(feature = "secp256r1")]
            Self::Secp256r1(key) => AnySignature::new(
                crate::crypto::AnySignatureVariant::Secp256r1,
                super::WebAuthnAccount::from_private_key(key.clone()).sign_assertion(message),
            ),
            #[cfg(feature = "slh-dsa-sha2-128s")]
            Self::SlhDsaSha2128s(key) => AnySignature::slh_dsa_sha2_128s(&key.sign(message)),
            #[cfg(feature = "ml-dsa-44")]
            Self::MlDsa44(key) => AnySignature::ml_dsa_44(&key.sign(message)),
            #[allow(unreachable_patterns)]
            _ => unreachable!("AnyPrivateKey requires at least one crypto feature to be enabled"),
        }
    }

    /// Creates an Ed25519 private key.
    #[cfg(feature = "ed25519")]
    pub fn ed25519(key: crate::crypto::Ed25519PrivateKey) -> Self {
        Self::Ed25519(key)
    }

    /// Creates a Secp256k1 private key.
    #[cfg(feature = "secp256k1")]
    pub fn secp256k1(key: crate::crypto::Secp256k1PrivateKey) -> Self {
        Self::Secp256k1(key)
    }

    /// Creates a Secp256r1 private key.
    #[cfg(feature = "secp256r1")]
    pub fn secp256r1(key: crate::crypto::Secp256r1PrivateKey) -> Self {
        Self::Secp256r1(key)
    }

    /// Creates an SLH-DSA-SHA2-128s private key.
    #[cfg(feature = "slh-dsa-sha2-128s")]
    pub fn slh_dsa_sha2_128s(key: crate::crypto::SlhDsaSha2128sPrivateKey) -> Self {
        Self::SlhDsaSha2128s(key)
    }

    /// Creates an ML-DSA-44 private key.
    #[cfg(feature = "ml-dsa-44")]
    pub fn ml_dsa_44(key: crate::crypto::MlDsa44PrivateKey) -> Self {
        Self::MlDsa44(key)
    }
}

impl Clone for AnyPrivateKey {
    #[allow(unreachable_code)]
    fn clone(&self) -> Self {
        match self {
            #[cfg(feature = "ed25519")]
            Self::Ed25519(key) => Self::Ed25519(key.clone()),
            #[cfg(feature = "secp256k1")]
            Self::Secp256k1(key) => Self::Secp256k1(key.clone()),
            #[cfg(feature = "secp256r1")]
            Self::Secp256r1(key) => Self::Secp256r1(key.clone()),
            #[cfg(feature = "slh-dsa-sha2-128s")]
            Self::SlhDsaSha2128s(key) => Self::SlhDsaSha2128s(key.clone()),
            #[cfg(feature = "ml-dsa-44")]
            Self::MlDsa44(key) => Self::MlDsa44(key.clone()),
            #[allow(unreachable_patterns)]
            _ => unreachable!("AnyPrivateKey requires at least one crypto feature to be enabled"),
        }
    }
}

impl fmt::Debug for AnyPrivateKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "AnyPrivateKey({:?})", self.variant())
    }
}

/// A multi-key account supporting M-of-N threshold signatures with mixed key types.
///
/// Unlike `MultiEd25519Account`, this account type supports mixed signature
/// schemes (e.g., 2-of-3 where one key is Ed25519 and two are Secp256k1).
///
/// # Example
///
/// ```rust,ignore
/// use aptos_sdk::account::{MultiKeyAccount, AnyPrivateKey};
/// use aptos_sdk::crypto::{Ed25519PrivateKey, Secp256k1PrivateKey};
///
/// // Create a 2-of-3 multisig with mixed key types
/// let keys = vec![
///     AnyPrivateKey::ed25519(Ed25519PrivateKey::generate()),
///     AnyPrivateKey::secp256k1(Secp256k1PrivateKey::generate()),
///     AnyPrivateKey::ed25519(Ed25519PrivateKey::generate()),
/// ];
/// let account = MultiKeyAccount::new(keys, 2).unwrap();
///
/// println!("Address: {}", account.address());
/// println!("Threshold: {}/{}", account.threshold(), account.num_keys());
/// ```
pub struct MultiKeyAccount {
    /// The private keys owned by this account (may be a subset).
    private_keys: Vec<(u8, AnyPrivateKey)>,
    /// The multi-key public key (contains all public keys).
    public_key: MultiKeyPublicKey,
    /// The derived account address.
    address: AccountAddress,
}

impl MultiKeyAccount {
    /// Creates a new multi-key account from private keys.
    ///
    /// All provided private keys will be used for signing. The threshold
    /// specifies how many signatures are required.
    ///
    /// # Arguments
    ///
    /// * `private_keys` - The private keys (can be mixed types)
    /// * `threshold` - The required number of signatures (M in M-of-N)
    ///
    /// # Errors
    ///
    /// This function will return an error if:
    /// - No private keys are provided
    /// - The threshold exceeds the number of keys
    /// - The multi-key public key creation fails (e.g., too many keys, invalid threshold)
    /// - Every threshold-sized signing set (including classical and post-quantum
    ///   signatures plus the serialized public key) exceeds
    ///   [`MAX_TRANSACTION_SIZE_IN_BYTES`] (e.g., more than 8 SLH-DSA-SHA2-128s
    ///   or more than 17 ML-DSA-44 keys in an all-PQ account)
    pub fn new(private_keys: Vec<AnyPrivateKey>, threshold: u8) -> AptosResult<Self> {
        if private_keys.is_empty() {
            return Err(AptosError::InvalidPrivateKey(
                "at least one private key is required".into(),
            ));
        }
        if (threshold as usize) > private_keys.len() {
            return Err(AptosError::InvalidPrivateKey(format!(
                "threshold {} exceeds number of keys {}",
                threshold,
                private_keys.len()
            )));
        }

        let public_keys: Vec<_> = private_keys.iter().map(AnyPrivateKey::public_key).collect();
        let multi_public_key = MultiKeyPublicKey::new(public_keys, threshold)?;
        Self::ensure_can_fit_max_transaction_size(&multi_public_key)?;
        let address = multi_public_key.to_address();

        // Index the private keys (safe: validated by MultiKeyPublicKey::new above)
        #[allow(clippy::cast_possible_truncation)]
        let indexed_keys: Vec<_> = private_keys
            .into_iter()
            .enumerate()
            .map(|(i, k)| (i as u8, k))
            .collect();

        Ok(Self {
            private_keys: indexed_keys,
            public_key: multi_public_key,
            address,
        })
    }

    /// Creates a multi-key account from public keys with a subset of private keys.
    ///
    /// Use this when you don't have all the private keys.
    ///
    /// # Arguments
    ///
    /// * `public_keys` - All the public keys in the account
    /// * `private_keys` - The private keys you own, with their indices
    /// * `threshold` - The required number of signatures
    ///
    /// # Errors
    ///
    /// This function will return an error if:
    /// - The multi-key public key creation fails
    /// - A private key index is out of bounds
    /// - A private key doesn't match the public key at its index (wrong type or bytes)
    /// - Every threshold-sized signing set (including classical and post-quantum
    ///   signatures plus the serialized public key) exceeds
    ///   [`MAX_TRANSACTION_SIZE_IN_BYTES`] (e.g., more than 8 SLH-DSA-SHA2-128s
    ///   or more than 17 ML-DSA-44 keys in an all-PQ account)
    pub fn from_keys(
        public_keys: Vec<AnyPublicKey>,
        private_keys: Vec<(u8, AnyPrivateKey)>,
        threshold: u8,
    ) -> AptosResult<Self> {
        let multi_public_key = MultiKeyPublicKey::new(public_keys, threshold)?;
        Self::ensure_can_fit_max_transaction_size(&multi_public_key)?;

        // Validate private key indices and types
        for (index, key) in &private_keys {
            if *index as usize >= multi_public_key.num_keys() {
                return Err(AptosError::InvalidPrivateKey(format!(
                    "private key index {index} out of bounds"
                )));
            }

            // Verify the private key matches the public key at that index
            let Some(expected_pk) = multi_public_key.get(*index as usize) else {
                return Err(AptosError::InvalidPrivateKey(format!(
                    "private key index {index} out of bounds"
                )));
            };

            let actual_pk = key.public_key();
            if expected_pk.variant != actual_pk.variant || expected_pk.bytes != actual_pk.bytes {
                return Err(AptosError::InvalidPrivateKey(format!(
                    "private key at index {index} doesn't match public key"
                )));
            }
        }

        let address = multi_public_key.to_address();

        Ok(Self {
            private_keys,
            public_key: multi_public_key,
            address,
        })
    }

    /// Creates a view-only multi-key account (no signing capability).
    ///
    /// Unlike [`Self::new`] / [`Self::from_keys`], this does not reject key
    /// sets whose required signatures cannot fit in a transaction, so
    /// such accounts can still be inspected (e.g. to derive their address).
    ///
    /// # Errors
    ///
    /// Returns an error if the multi-key public key creation fails (e.g., no keys provided, too many keys, invalid threshold).
    pub fn view_only(public_keys: Vec<AnyPublicKey>, threshold: u8) -> AptosResult<Self> {
        let multi_public_key = MultiKeyPublicKey::new(public_keys, threshold)?;
        let address = multi_public_key.to_address();

        Ok(Self {
            private_keys: vec![],
            public_key: multi_public_key,
            address,
        })
    }

    /// Fails if *every* threshold-sized signing set (signatures plus the
    /// serialized multi-key public key and framing) exceeds
    /// [`MAX_TRANSACTION_SIZE_IN_BYTES`] (e.g., more than 8 SLH-DSA-SHA2-128s
    /// or more than 17 ML-DSA-44 keys in an all-PQ account), i.e. the account
    /// could never submit a transaction.
    fn ensure_can_fit_max_transaction_size(public_key: &MultiKeyPublicKey) -> AptosResult<()> {
        // Best case: signers pick the keys with the smallest signature
        // footprint first (classical 66B < ML-DSA-44 2,423B < SLH-DSA 7,859B).
        let mut sig_sizes: Vec<usize> = public_key
            .public_keys()
            .iter()
            .map(|pk| any_signature_bcs_len(pk.variant))
            .collect();
        sig_sizes.sort_unstable();
        let min_sig_bytes: usize = sig_sizes
            .into_iter()
            .take(public_key.threshold() as usize)
            .sum();
        ensure_signatures_fit(
            public_key.to_bytes().len(),
            public_key.num_keys(),
            min_sig_bytes,
        )
        .map_err(|e| {
            AptosError::InvalidPublicKey(format!(
                "{}-of-{} multi-key account cannot sign any transaction: {e}",
                public_key.threshold(),
                public_key.num_keys()
            ))
        })
    }

    /// Checks a signing set before (potentially slow) signing and the produced
    /// signature after, against [`MAX_TRANSACTION_SIZE_IN_BYTES`].
    fn ensure_signing_set_fits<'a>(
        &self,
        keys: impl Iterator<Item = &'a AnyPrivateKey>,
    ) -> AptosResult<()> {
        let sig_bytes: usize = keys.map(|k| any_signature_bcs_len(k.variant())).sum();
        ensure_signatures_fit(
            self.public_key.to_bytes().len(),
            self.public_key.num_keys(),
            sig_bytes,
        )
    }

    fn ensure_signature_fits(&self, signature: &MultiKeySignature) -> AptosResult<()> {
        let lower_bound = min_signed_transaction_len(
            self.public_key.to_bytes().len(),
            signature.to_bytes().len(),
        );
        if lower_bound > MAX_TRANSACTION_SIZE_IN_BYTES {
            return Err(AptosError::Transaction(format!(
                "multi-key signature makes any signed transaction at least {lower_bound} bytes, \
                 exceeding the {MAX_TRANSACTION_SIZE_IN_BYTES}-byte maximum transaction size"
            )));
        }
        Ok(())
    }

    /// Returns the account address.
    pub fn address(&self) -> AccountAddress {
        self.address
    }

    /// Returns the multi-key public key.
    pub fn public_key(&self) -> &MultiKeyPublicKey {
        &self.public_key
    }

    /// Returns the number of keys in the account.
    pub fn num_keys(&self) -> usize {
        self.public_key.num_keys()
    }

    /// Returns the signature threshold.
    pub fn threshold(&self) -> u8 {
        self.public_key.threshold()
    }

    /// Returns the number of private keys we have.
    pub fn num_owned_keys(&self) -> usize {
        self.private_keys.len()
    }

    /// Checks if we can sign (have enough private keys to meet threshold).
    pub fn can_sign(&self) -> bool {
        self.private_keys.len() >= self.threshold() as usize
    }

    /// Returns the indices of the private keys we own.
    pub fn owned_key_indices(&self) -> Vec<u8> {
        self.private_keys.iter().map(|(i, _)| *i).collect()
    }

    /// Returns the key types for each index.
    pub fn key_types(&self) -> Vec<AnyPublicKeyVariant> {
        self.public_key
            .public_keys()
            .iter()
            .map(|pk| pk.variant)
            .collect()
    }

    /// The `threshold` owned keys [`Self::sign_message`] signs with.
    ///
    /// Keys are ordered by increasing signature size (classical keys first,
    /// then ML-DSA-44, then SLH-DSA-SHA2-128s, preserving index order within
    /// each tier), matching the best case [`Self::new`] / [`Self::from_keys`]
    /// assume when deciding whether the account can sign at all. The chosen
    /// subset is returned sorted by signer index.
    fn default_signing_keys(&self) -> Vec<&(u8, AnyPrivateKey)> {
        let mut keys: Vec<_> = self.private_keys.iter().collect();
        keys.sort_by_key(|(_, key)| any_signature_bcs_len(key.variant()));
        keys.truncate(self.threshold() as usize);
        keys.sort_by_key(|(index, _)| *index);
        keys
    }

    /// Signs a message using the owned private keys.
    ///
    /// Signs with exactly `threshold` owned keys, preferring keys with smaller
    /// signature sizes (classical < ML-DSA-44 < SLH-DSA-SHA2-128s) so the
    /// signature stays as small (and fast to produce) as possible.
    ///
    /// # Errors
    ///
    /// Returns an error if we don't have enough private keys to meet the threshold,
    /// or if the resulting signature (e.g. more than 8 SLH-DSA-SHA2-128s or
    /// more than 17 ML-DSA-44 signatures) would make any signed transaction
    /// exceed [`MAX_TRANSACTION_SIZE_IN_BYTES`]. The size check runs before
    /// signing.
    pub fn sign_message(&self, message: &[u8]) -> AptosResult<MultiKeySignature> {
        let threshold = self.threshold() as usize;
        if self.private_keys.len() < threshold {
            return Err(AptosError::InsufficientSignatures {
                required: threshold,
                provided: self.private_keys.len(),
            });
        }

        let signing_keys = self.default_signing_keys();
        self.ensure_signing_set_fits(signing_keys.iter().map(|(_, key)| key))?;

        let signatures: Vec<_> = signing_keys
            .iter()
            .map(|(index, key)| (*index, key.sign(message)))
            .collect();

        let signature = MultiKeySignature::new_for_num_keys(signatures, self.num_keys())?;
        self.ensure_signature_fits(&signature)?;
        Ok(signature)
    }

    /// Signs a message using specific key indices.
    ///
    /// # Errors
    ///
    /// This function will return an error if:
    /// - Not enough indices are provided to meet the threshold
    /// - We don't own a private key at one of the specified indices
    /// - The resulting signature (e.g. more than 8 SLH-DSA-SHA2-128s or
    ///   more than 17 ML-DSA-44 signatures) would make any signed transaction
    ///   exceed [`MAX_TRANSACTION_SIZE_IN_BYTES`]; checked before signing
    pub fn sign_with_indices(
        &self,
        message: &[u8],
        indices: &[u8],
    ) -> AptosResult<MultiKeySignature> {
        if indices.len() < self.threshold() as usize {
            return Err(AptosError::InsufficientSignatures {
                required: self.threshold() as usize,
                provided: indices.len(),
            });
        }

        let mut signing_keys = Vec::with_capacity(indices.len());
        for &index in indices {
            let key = self
                .private_keys
                .iter()
                .find(|(i, _)| *i == index)
                .ok_or_else(|| {
                    AptosError::InvalidPrivateKey(format!(
                        "don't have private key at index {index}"
                    ))
                })?;
            signing_keys.push((index, &key.1));
        }
        self.ensure_signing_set_fits(signing_keys.iter().map(|(_, key)| *key))?;

        let signatures: Vec<_> = signing_keys
            .into_iter()
            .map(|(index, key)| (index, key.sign(message)))
            .collect();

        let signature = MultiKeySignature::new_for_num_keys(signatures, self.num_keys())?;
        self.ensure_signature_fits(&signature)?;
        Ok(signature)
    }

    /// Verifies a signature against a message.
    ///
    /// # Errors
    ///
    /// Returns an error if signature verification fails (e.g., invalid signature, insufficient signatures, signature mismatch).
    pub fn verify(&self, message: &[u8], signature: &MultiKeySignature) -> AptosResult<()> {
        self.public_key.verify(message, signature)
    }

    /// Returns the authentication key for this account.
    pub fn auth_key(&self) -> AuthenticationKey {
        AuthenticationKey::new(self.public_key.to_authentication_key())
    }

    /// Collects individual signatures into a multi-key signature.
    ///
    /// # Errors
    ///
    /// This function will return an error if:
    /// - No signatures are provided
    /// - Too many signatures are provided (more than 32)
    /// - Signer indices are out of bounds or duplicated
    pub fn aggregate_signatures(
        signatures: Vec<(u8, AnySignature)>,
    ) -> AptosResult<MultiKeySignature> {
        MultiKeySignature::new(signatures)
    }

    /// Creates an individual signature contribution.
    ///
    /// # Errors
    ///
    /// Returns an error if we don't have a private key at the specified index.
    pub fn create_signature_contribution(
        &self,
        message: &[u8],
        key_index: u8,
    ) -> AptosResult<(u8, AnySignature)> {
        let key = self
            .private_keys
            .iter()
            .find(|(i, _)| *i == key_index)
            .ok_or_else(|| {
                AptosError::InvalidPrivateKey(format!(
                    "don't have private key at index {key_index}"
                ))
            })?;

        Ok((key_index, key.1.sign(message)))
    }
}

impl Account for MultiKeyAccount {
    fn address(&self) -> AccountAddress {
        self.address
    }

    fn public_key_bytes(&self) -> Vec<u8> {
        self.public_key.to_bytes()
    }

    fn sign(&self, message: &[u8]) -> AptosResult<Vec<u8>> {
        let sig = self.sign_message(message)?;
        Ok(sig.to_bytes())
    }

    fn authentication_key(&self) -> AuthenticationKey {
        self.auth_key()
    }

    fn signature_scheme(&self) -> u8 {
        MULTI_KEY_SCHEME
    }
}

impl fmt::Debug for MultiKeyAccount {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // SECURITY: Intentionally omit private_keys to prevent secret leakage
        // in logs, panic messages, or debug output
        f.debug_struct("MultiKeyAccount")
            .field("address", &self.address)
            .field(
                "keys",
                &format!(
                    "{}-of-{} (own {})",
                    self.threshold(),
                    self.num_keys(),
                    self.num_owned_keys()
                ),
            )
            .field("types", &self.key_types())
            .field("public_key", &self.public_key)
            .field("private_keys", &"[REDACTED]")
            .finish()
    }
}

impl fmt::Display for MultiKeyAccount {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "MultiKeyAccount({}, {}-of-{})",
            self.address.to_short_string(),
            self.threshold(),
            self.num_keys()
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[cfg(feature = "ed25519")]
    fn test_create_ed25519_only() {
        use crate::crypto::Ed25519PrivateKey;

        let keys: Vec<_> = (0..3)
            .map(|_| AnyPrivateKey::ed25519(Ed25519PrivateKey::generate()))
            .collect();
        let account = MultiKeyAccount::new(keys, 2).unwrap();

        assert_eq!(account.num_keys(), 3);
        assert_eq!(account.threshold(), 2);
        assert_eq!(account.num_owned_keys(), 3);
        assert!(account.can_sign());

        // All keys should be Ed25519
        for variant in account.key_types() {
            assert_eq!(variant, AnyPublicKeyVariant::Ed25519);
        }
    }

    #[test]
    #[cfg(all(feature = "ed25519", feature = "secp256k1"))]
    fn test_create_mixed_types() {
        use crate::crypto::{Ed25519PrivateKey, Secp256k1PrivateKey};

        let keys = vec![
            AnyPrivateKey::ed25519(Ed25519PrivateKey::generate()),
            AnyPrivateKey::secp256k1(Secp256k1PrivateKey::generate()),
            AnyPrivateKey::ed25519(Ed25519PrivateKey::generate()),
        ];
        let account = MultiKeyAccount::new(keys, 2).unwrap();

        assert_eq!(account.num_keys(), 3);
        let types = account.key_types();
        assert_eq!(types[0], AnyPublicKeyVariant::Ed25519);
        assert_eq!(types[1], AnyPublicKeyVariant::Secp256k1);
        assert_eq!(types[2], AnyPublicKeyVariant::Ed25519);
    }

    #[test]
    #[cfg(feature = "ed25519")]
    fn test_sign_and_verify() {
        use crate::crypto::Ed25519PrivateKey;

        let keys: Vec<_> = (0..3)
            .map(|_| AnyPrivateKey::ed25519(Ed25519PrivateKey::generate()))
            .collect();
        let account = MultiKeyAccount::new(keys, 2).unwrap();

        let message = b"test message";
        let signature = account.sign_message(message).unwrap();

        assert!(account.verify(message, &signature).is_ok());
        assert!(account.verify(b"wrong message", &signature).is_err());
    }

    #[test]
    #[cfg(all(feature = "ed25519", feature = "secp256k1"))]
    fn test_sign_mixed_types() {
        use crate::crypto::{Ed25519PrivateKey, Secp256k1PrivateKey};

        let keys = vec![
            AnyPrivateKey::ed25519(Ed25519PrivateKey::generate()),
            AnyPrivateKey::secp256k1(Secp256k1PrivateKey::generate()),
            AnyPrivateKey::ed25519(Ed25519PrivateKey::generate()),
        ];
        let account = MultiKeyAccount::new(keys, 2).unwrap();

        let message = b"test message";
        let signature = account.sign_message(message).unwrap();

        assert!(account.verify(message, &signature).is_ok());
    }

    #[test]
    #[cfg(feature = "ed25519")]
    fn test_partial_keys() {
        use crate::crypto::Ed25519PrivateKey;

        let all_keys: Vec<_> = (0..3).map(|_| Ed25519PrivateKey::generate()).collect();
        let public_keys: Vec<_> = all_keys
            .iter()
            .map(|k| AnyPublicKey::ed25519(&k.public_key()))
            .collect();

        // Only own keys 0 and 2
        let my_keys = vec![
            (0u8, AnyPrivateKey::ed25519(all_keys[0].clone())),
            (2u8, AnyPrivateKey::ed25519(all_keys[2].clone())),
        ];

        let account = MultiKeyAccount::from_keys(public_keys, my_keys, 2).unwrap();

        assert_eq!(account.num_keys(), 3);
        assert_eq!(account.num_owned_keys(), 2);
        assert!(account.can_sign());

        // Should be able to sign
        let message = b"test";
        let signature = account.sign_message(message).unwrap();
        assert!(account.verify(message, &signature).is_ok());
    }

    #[test]
    #[cfg(feature = "ed25519")]
    fn test_insufficient_keys() {
        use crate::crypto::Ed25519PrivateKey;

        let all_keys: Vec<_> = (0..3).map(|_| Ed25519PrivateKey::generate()).collect();
        let public_keys: Vec<_> = all_keys
            .iter()
            .map(|k| AnyPublicKey::ed25519(&k.public_key()))
            .collect();

        // Only own 1 key but need 2
        let my_keys = vec![(0u8, AnyPrivateKey::ed25519(all_keys[0].clone()))];

        let account = MultiKeyAccount::from_keys(public_keys, my_keys, 2).unwrap();

        assert!(!account.can_sign());
        assert!(account.sign_message(b"test").is_err());
    }

    #[test]
    #[cfg(feature = "ed25519")]
    fn test_view_only() {
        use crate::crypto::Ed25519PrivateKey;

        let keys: Vec<_> = (0..3).map(|_| Ed25519PrivateKey::generate()).collect();
        let public_keys: Vec<_> = keys
            .iter()
            .map(|k| AnyPublicKey::ed25519(&k.public_key()))
            .collect();

        let view_only = MultiKeyAccount::view_only(public_keys, 2).unwrap();

        assert_eq!(view_only.num_keys(), 3);
        assert_eq!(view_only.num_owned_keys(), 0);
        assert!(!view_only.can_sign());
        assert!(view_only.sign_message(b"test").is_err());
    }

    #[test]
    #[cfg(feature = "ed25519")]
    fn test_deterministic_address() {
        use crate::crypto::Ed25519PrivateKey;

        let keys: Vec<_> = (0..3).map(|_| Ed25519PrivateKey::generate()).collect();
        let public_keys: Vec<_> = keys
            .iter()
            .map(|k| AnyPublicKey::ed25519(&k.public_key()))
            .collect();

        let account1 = MultiKeyAccount::new(
            keys.iter()
                .map(|k| AnyPrivateKey::ed25519(k.clone()))
                .collect(),
            2,
        )
        .unwrap();
        let account2 = MultiKeyAccount::view_only(public_keys, 2).unwrap();

        // Same public keys should produce same address
        assert_eq!(account1.address(), account2.address());
    }

    #[test]
    #[cfg(feature = "ed25519")]
    fn test_any_private_key_variant() {
        use crate::crypto::Ed25519PrivateKey;

        let key = AnyPrivateKey::ed25519(Ed25519PrivateKey::generate());
        assert_eq!(key.variant(), AnyPublicKeyVariant::Ed25519);
    }

    #[test]
    #[cfg(feature = "secp256k1")]
    fn test_any_private_key_secp256k1() {
        use crate::crypto::Secp256k1PrivateKey;

        let key = AnyPrivateKey::secp256k1(Secp256k1PrivateKey::generate());
        assert_eq!(key.variant(), AnyPublicKeyVariant::Secp256k1);

        // Test public key extraction
        let pk = key.public_key();
        assert_eq!(pk.variant, AnyPublicKeyVariant::Secp256k1);

        // Test signing - just verify it doesn't panic
        let _sig = key.sign(b"test message");
    }

    #[test]
    #[cfg(feature = "secp256r1")]
    fn test_any_private_key_secp256r1() {
        use crate::crypto::Secp256r1PrivateKey;

        let key = AnyPrivateKey::secp256r1(Secp256r1PrivateKey::generate());
        assert_eq!(key.variant(), AnyPublicKeyVariant::Secp256r1);

        // Test public key extraction
        let pk = key.public_key();
        assert_eq!(pk.variant, AnyPublicKeyVariant::Secp256r1);

        // Test signing - just verify it doesn't panic
        let _sig = key.sign(b"test message");
    }

    #[test]
    #[cfg(feature = "ed25519")]
    fn test_any_private_key_clone() {
        use crate::crypto::Ed25519PrivateKey;

        let key = AnyPrivateKey::ed25519(Ed25519PrivateKey::generate());
        let cloned = key.clone();
        assert_eq!(key.variant(), cloned.variant());
        // Both should produce same public key
        assert_eq!(
            key.public_key().to_bcs_bytes(),
            cloned.public_key().to_bcs_bytes()
        );
    }

    #[test]
    #[cfg(feature = "ed25519")]
    fn test_any_private_key_debug() {
        use crate::crypto::Ed25519PrivateKey;

        let key = AnyPrivateKey::ed25519(Ed25519PrivateKey::generate());
        let debug = format!("{key:?}");
        assert!(debug.contains("AnyPrivateKey"));
        assert!(debug.contains("Ed25519"));
    }

    #[test]
    #[cfg(all(feature = "ed25519", feature = "slh-dsa-sha2-128s"))]
    fn test_create_and_sign_with_slh_key() {
        use crate::crypto::{Ed25519PrivateKey, SlhDsaSha2128sPrivateKey};

        let keys = vec![
            AnyPrivateKey::ed25519(Ed25519PrivateKey::generate()),
            AnyPrivateKey::slh_dsa_sha2_128s(SlhDsaSha2128sPrivateKey::generate()),
        ];
        let account = MultiKeyAccount::new(keys, 2).unwrap();
        assert_eq!(account.key_types()[1], AnyPublicKeyVariant::SlhDsaSha2_128s);

        let message = b"multi-key with pq key";
        let signature = account.sign_message(message).unwrap();
        assert!(account.verify(message, &signature).is_ok());
        // Wrong-message rejection is covered by the crypto MultiKey SLH
        // test; don't pay for a second SLH verify here.
    }

    #[test]
    #[cfg(feature = "ed25519")]
    fn test_multi_key_account_empty_keys() {
        let result = MultiKeyAccount::new(vec![], 1);
        assert!(result.is_err());
    }

    #[test]
    #[cfg(feature = "ed25519")]
    fn test_multi_key_account_threshold_zero() {
        use crate::crypto::Ed25519PrivateKey;

        let keys: Vec<_> = (0..2)
            .map(|_| AnyPrivateKey::ed25519(Ed25519PrivateKey::generate()))
            .collect();
        let result = MultiKeyAccount::new(keys, 0);
        assert!(result.is_err());
    }

    #[test]
    #[cfg(feature = "ed25519")]
    fn test_multi_key_account_threshold_exceeds_keys() {
        use crate::crypto::Ed25519PrivateKey;

        let keys: Vec<_> = (0..2)
            .map(|_| AnyPrivateKey::ed25519(Ed25519PrivateKey::generate()))
            .collect();
        let result = MultiKeyAccount::new(keys, 5);
        assert!(result.is_err());
    }

    #[test]
    #[cfg(feature = "ed25519")]
    fn test_from_keys_invalid_index() {
        use crate::crypto::Ed25519PrivateKey;

        let keys: Vec<_> = (0..3).map(|_| Ed25519PrivateKey::generate()).collect();
        let public_keys: Vec<_> = keys
            .iter()
            .map(|k| AnyPublicKey::ed25519(&k.public_key()))
            .collect();

        // Index 10 is out of bounds (only 3 keys)
        let my_keys = vec![(10u8, AnyPrivateKey::ed25519(keys[0].clone()))];

        let result = MultiKeyAccount::from_keys(public_keys, my_keys, 1);
        assert!(result.is_err());
    }

    #[test]
    #[cfg(feature = "ed25519")]
    fn test_from_keys_mismatched_public_key() {
        use crate::crypto::Ed25519PrivateKey;

        let keys: Vec<_> = (0..3).map(|_| Ed25519PrivateKey::generate()).collect();
        let public_keys: Vec<_> = keys
            .iter()
            .map(|k| AnyPublicKey::ed25519(&k.public_key()))
            .collect();

        // Provide a different private key at index 0
        let different_key = Ed25519PrivateKey::generate();
        let my_keys = vec![(0u8, AnyPrivateKey::ed25519(different_key))];

        let result = MultiKeyAccount::from_keys(public_keys, my_keys, 1);
        assert!(result.is_err());
    }

    #[test]
    #[cfg(feature = "ed25519")]
    fn test_multi_key_account_public_key() {
        use crate::crypto::Ed25519PrivateKey;

        let keys: Vec<_> = (0..2)
            .map(|_| AnyPrivateKey::ed25519(Ed25519PrivateKey::generate()))
            .collect();
        let account = MultiKeyAccount::new(keys, 2).unwrap();
        let pk = account.public_key();
        assert_eq!(pk.num_keys(), 2);
    }

    #[test]
    #[cfg(feature = "ed25519")]
    fn test_multi_key_account_address_not_zero() {
        use crate::crypto::Ed25519PrivateKey;

        let keys: Vec<_> = (0..2)
            .map(|_| AnyPrivateKey::ed25519(Ed25519PrivateKey::generate()))
            .collect();
        let account = MultiKeyAccount::new(keys, 2).unwrap();
        assert!(!account.address().is_zero());
    }

    #[test]
    #[cfg(feature = "ed25519")]
    fn test_multi_key_account_display() {
        use crate::crypto::Ed25519PrivateKey;

        let keys: Vec<_> = (0..2)
            .map(|_| AnyPrivateKey::ed25519(Ed25519PrivateKey::generate()))
            .collect();
        let account = MultiKeyAccount::new(keys, 2).unwrap();
        let display = format!("{account}");
        // Display contains the address which starts with 0x
        assert!(display.contains("0x") || display.contains("MultiKeyAccount"));
    }

    #[test]
    #[cfg(feature = "ed25519")]
    fn test_multi_key_account_debug() {
        use crate::crypto::Ed25519PrivateKey;

        let keys: Vec<_> = (0..2)
            .map(|_| AnyPrivateKey::ed25519(Ed25519PrivateKey::generate()))
            .collect();
        let account = MultiKeyAccount::new(keys, 2).unwrap();
        let debug = format!("{account:?}");
        assert!(debug.contains("MultiKeyAccount"));
    }

    // ---- Max transaction size guard (SLH-DSA signatures are ~7.9 KB) ----

    fn slh_pk(seed: u8) -> AnyPublicKey {
        AnyPublicKey::new(AnyPublicKeyVariant::SlhDsaSha2_128s, vec![seed; 32])
    }

    #[test]
    fn test_from_keys_rejects_more_than_eight_required_slh_signatures() {
        let pks: Vec<_> = (0..9).map(slh_pk).collect();
        let err = MultiKeyAccount::from_keys(pks, vec![], 9).unwrap_err();
        assert!(
            err.to_string().contains("maximum transaction size"),
            "{err}"
        );
    }

    #[test]
    fn test_from_keys_allows_eight_slh_signatures() {
        let pks: Vec<_> = (0..8).map(slh_pk).collect();
        assert!(MultiKeyAccount::from_keys(pks, vec![], 8).is_ok());
    }

    #[test]
    fn test_from_keys_allows_slh_heavy_set_if_some_signing_set_fits() {
        // 9-of-10 with one non-SLH key: signing with it + 8 SLH keys fits.
        let mut pks: Vec<_> = (0..9).map(slh_pk).collect();
        pks.push(AnyPublicKey::new(
            AnyPublicKeyVariant::Ed25519,
            vec![1u8; 32],
        ));
        assert!(MultiKeyAccount::from_keys(pks, vec![], 9).is_ok());
    }

    #[test]
    fn test_view_only_does_not_apply_size_guard() {
        let pks: Vec<_> = (0..9).map(slh_pk).collect();
        assert!(MultiKeyAccount::view_only(pks, 9).is_ok());
    }

    #[test]
    #[cfg(feature = "slh-dsa-sha2-128s")]
    fn test_new_rejects_nine_slh_keys_threshold_nine() {
        // Cloning the shared fixture key avoids nine slow keygens.
        let key = crate::crypto::slh_dsa_sha2_128s::test_support::fixture()
            .private_key
            .clone();
        let keys: Vec<_> = (0..9)
            .map(|_| AnyPrivateKey::slh_dsa_sha2_128s(key.clone()))
            .collect();
        let err = MultiKeyAccount::new(keys, 9).unwrap_err();
        assert!(
            err.to_string().contains("maximum transaction size"),
            "{err}"
        );
    }

    #[test]
    #[cfg(feature = "slh-dsa-sha2-128s")]
    fn test_signing_nine_slh_keys_fails_before_signing() {
        let f = crate::crypto::slh_dsa_sha2_128s::test_support::fixture();
        // 9 SLH keys (owned) + 1 non-SLH key (not owned), threshold 9: the
        // account is constructible (a signing set with the Ed25519 key fits),
        // but signing with the 9 owned SLH keys cannot fit and must fail fast
        // -- these calls would take many seconds if they signed first.
        let mut pks: Vec<_> = (0..9)
            .map(|_| AnyPublicKey::slh_dsa_sha2_128s(&f.public_key))
            .collect();
        pks.push(AnyPublicKey::new(
            AnyPublicKeyVariant::Ed25519,
            vec![1u8; 32],
        ));
        let privs: Vec<_> = (0u8..9)
            .map(|i| (i, AnyPrivateKey::slh_dsa_sha2_128s(f.private_key.clone())))
            .collect();
        let account = MultiKeyAccount::from_keys(pks, privs, 9).unwrap();

        let started = std::time::Instant::now();
        let err = account.sign_message(b"msg").unwrap_err();
        assert!(matches!(err, AptosError::Transaction(_)), "{err}");
        assert!(
            err.to_string().contains("maximum transaction size"),
            "{err}"
        );
        let err = account
            .sign_with_indices(b"msg", &[0, 1, 2, 3, 4, 5, 6, 7, 8])
            .unwrap_err();
        assert!(matches!(err, AptosError::Transaction(_)), "{err}");
        let err = Account::sign(&account, b"msg").unwrap_err();
        assert!(matches!(err, AptosError::Transaction(_)), "{err}");
        assert!(
            started.elapsed() < std::time::Duration::from_secs(5),
            "size guard must run before SLH signing"
        );
    }

    #[test]
    fn test_slh_size_constants_match_limit() {
        // 8 SLH signatures (plus framing) fit, 9 do not.
        assert!(
            ensure_signatures_fit(1 + 9 * 34 + 1, 9, 8 * SLH_DSA_ANY_SIGNATURE_BCS_LEN).is_ok()
        );
        assert!(
            ensure_signatures_fit(1 + 9 * 34 + 1, 9, 9 * SLH_DSA_ANY_SIGNATURE_BCS_LEN).is_err()
        );
    }

    // ---- Max transaction size guard for ML-DSA-44 (1,315B PK + 2,423B sig) ----

    fn mldsa_pk(seed: u8) -> AnyPublicKey {
        AnyPublicKey::new(AnyPublicKeyVariant::MlDsa44, vec![seed; 1312])
    }

    #[test]
    fn test_from_keys_allows_seventeen_ml_dsa_44_keys_and_rejects_eighteen() {
        // 17-of-17 ML-DSA-44: 17 * (1315 + 2423) + framing(5) + tags(2) + min raw txn(66) = 63,621 <= 65,536.
        let pks_17: Vec<_> = (0..17).map(mldsa_pk).collect();
        assert!(MultiKeyAccount::from_keys(pks_17, vec![], 17).is_ok());

        // 18-of-18 ML-DSA-44: 18 * (1315 + 2423) + framing(5) + tags(2) + min raw txn(66) = 67,359 > 65,536.
        let pks_18: Vec<_> = (0..18).map(mldsa_pk).collect();
        let err = MultiKeyAccount::from_keys(pks_18, vec![], 18).unwrap_err();
        assert!(
            err.to_string().contains("maximum transaction size"),
            "{err}"
        );
    }

    #[test]
    fn test_from_keys_allows_eighteen_ml_dsa_44_if_classical_key_reduces_sig_set() {
        // 18-of-19 with 18 ML-DSA-44 + 1 Ed25519: picking 1 Ed25519 + 17 ML-DSA-44
        // yields 23,706 (PK) + 41,257 (17 ML-DSA + 1 Ed25519 sigs) + 73 = 65,036 <= 65,536.
        let mut pks: Vec<_> = (0..18).map(mldsa_pk).collect();
        pks.push(AnyPublicKey::new(
            AnyPublicKeyVariant::Ed25519,
            vec![1u8; 32],
        ));
        assert!(MultiKeyAccount::from_keys(pks, vec![], 18).is_ok());
    }

    #[test]
    fn test_mixed_classical_and_ml_dsa_44_size_guard_counts_classical_signatures() {
        // 23-of-24 (18 ML-DSA-44 + 6 Ed25519):
        //   PK = 2 + 18*1315 + 6*34 = 23,876
        //   Sigs (6 Ed25519 + 17 ML-DSA) = 6*66 + 17*2423 = 41,587
        //   Lower bound = 66 + 2 + 23,876 + 5 + 41,587 = 65,536 == MAX_TRANSACTION_SIZE_IN_BYTES.
        let mut pks_24: Vec<_> = (0..18).map(mldsa_pk).collect();
        pks_24.extend((0..6).map(|i| AnyPublicKey::new(AnyPublicKeyVariant::Ed25519, vec![i; 32])));
        assert!(MultiKeyAccount::from_keys(pks_24, vec![], 23).is_ok());

        // 24-of-25 (18 ML-DSA-44 + 7 Ed25519):
        //   PK = 2 + 18*1315 + 7*34 = 23,910
        //   Sigs (7 Ed25519 + 17 ML-DSA) = 7*66 + 17*2423 = 41,653
        //   Lower bound = 66 + 2 + 23,910 + 6 + 41,653 = 65,637 > 65,536.
        // Without counting classical signatures this would have been 65,175 <= 65,536.
        let mut pks_25: Vec<_> = (0..18).map(mldsa_pk).collect();
        pks_25.extend((0..7).map(|i| AnyPublicKey::new(AnyPublicKeyVariant::Ed25519, vec![i; 32])));
        let err = MultiKeyAccount::from_keys(pks_25, vec![], 24).unwrap_err();
        assert!(
            err.to_string().contains("maximum transaction size"),
            "{err}"
        );

        // 32-of-32 (17 ML-DSA-44 + 15 Ed25519): 65,122 <= 65,536 (fits).
        let mut pks_ed: Vec<_> = (0..17).map(mldsa_pk).collect();
        pks_ed
            .extend((0..15).map(|i| AnyPublicKey::new(AnyPublicKeyVariant::Ed25519, vec![i; 32])));
        assert!(MultiKeyAccount::from_keys(pks_ed, vec![], 32).is_ok());

        // 32-of-32 (17 ML-DSA-44 + 15 Secp256k1):
        //   PK = 2 + 17*1315 + 15*67 = 23,362
        //   Sigs = 17*2423 + 15*66 = 42,181
        //   Lower bound = 66 + 2 + 23,362 + 6 + 42,181 = 65,617 > 65,536.
        let mut pks_secp: Vec<_> = (0..17).map(mldsa_pk).collect();
        pks_secp.extend(
            (0..15).map(|i| AnyPublicKey::new(AnyPublicKeyVariant::Secp256k1, vec![i; 65])),
        );
        let err = MultiKeyAccount::from_keys(pks_secp, vec![], 32).unwrap_err();
        assert!(
            err.to_string().contains("maximum transaction size"),
            "{err}"
        );
    }

    #[test]
    fn test_view_only_allows_eighteen_ml_dsa_44_keys() {
        let pks: Vec<_> = (0..18).map(mldsa_pk).collect();
        assert!(MultiKeyAccount::view_only(pks, 18).is_ok());
    }

    #[test]
    #[cfg(feature = "ml-dsa-44")]
    fn test_new_allows_seventeen_and_rejects_eighteen_ml_dsa_44_keys() {
        let key = crate::crypto::ml_dsa_44::test_support::fixture()
            .private_key
            .clone();

        let keys_17: Vec<_> = (0..17)
            .map(|_| AnyPrivateKey::ml_dsa_44(key.clone()))
            .collect();
        let account_17 = MultiKeyAccount::new(keys_17, 17).unwrap();
        let sig = account_17.sign_message(b"17-of-17 ml-dsa-44").unwrap();
        assert!(account_17.verify(b"17-of-17 ml-dsa-44", &sig).is_ok());

        let keys_18: Vec<_> = (0..18)
            .map(|_| AnyPrivateKey::ml_dsa_44(key.clone()))
            .collect();
        let err = MultiKeyAccount::new(keys_18, 18).unwrap_err();
        assert!(
            err.to_string().contains("maximum transaction size"),
            "{err}"
        );
    }

    #[test]
    #[cfg(all(feature = "ed25519", feature = "ml-dsa-44"))]
    fn test_create_and_sign_with_ml_dsa_44_key() {
        use crate::crypto::{Ed25519PrivateKey, MlDsa44PrivateKey};

        let keys = vec![
            AnyPrivateKey::ed25519(Ed25519PrivateKey::generate()),
            AnyPrivateKey::ml_dsa_44(MlDsa44PrivateKey::generate()),
        ];
        let account = MultiKeyAccount::new(keys, 2).unwrap();
        assert_eq!(account.key_types()[1], AnyPublicKeyVariant::MlDsa44);

        let message = b"multi-key with ml-dsa-44 key";
        let signature = account.sign_message(message).unwrap();
        assert!(account.verify(message, &signature).is_ok());
        assert!(account.verify(b"wrong message", &signature).is_err());
    }

    #[test]
    #[cfg(all(
        feature = "ed25519",
        feature = "ml-dsa-44",
        feature = "slh-dsa-sha2-128s"
    ))]
    fn test_default_signing_set_prefers_smallest_pq_tier() {
        use crate::crypto::Ed25519PrivateKey;

        let slh = crate::crypto::slh_dsa_sha2_128s::test_support::fixture()
            .private_key
            .clone();
        let mldsa = crate::crypto::ml_dsa_44::test_support::fixture()
            .private_key
            .clone();
        // Order: [SLH (0), ML-DSA (1), Ed25519 (2)], threshold 2 -> picks Ed25519 + ML-DSA.
        let keys = vec![
            AnyPrivateKey::slh_dsa_sha2_128s(slh),
            AnyPrivateKey::ml_dsa_44(mldsa),
            AnyPrivateKey::ed25519(Ed25519PrivateKey::generate()),
        ];
        let account = MultiKeyAccount::new(keys, 2).unwrap();
        let indices: Vec<u8> = account
            .default_signing_keys()
            .iter()
            .map(|(i, _)| *i)
            .collect();
        assert_eq!(indices, vec![1, 2]);
    }

    #[test]
    #[cfg(feature = "ed25519")]
    fn test_sign_with_indices_uses_requested_keys() {
        use crate::crypto::Ed25519PrivateKey;

        let keys: Vec<_> = (0..3)
            .map(|_| AnyPrivateKey::ed25519(Ed25519PrivateKey::generate()))
            .collect();
        let account = MultiKeyAccount::new(keys, 2).unwrap();

        let message = b"test message";
        let signature = account.sign_with_indices(message, &[0, 2]).unwrap();
        assert!(signature.has_signature(0));
        assert!(!signature.has_signature(1));
        assert!(signature.has_signature(2));
        // 3 keys -> a 1-byte BitVec, as aptos-core encodes it.
        let bytes = signature.to_bytes();
        assert_eq!(&bytes[bytes.len() - 2..], &[1, 0b1010_0000]);
        assert!(account.verify(message, &signature).is_ok());
    }

    #[test]
    fn test_ensure_signature_fits_rejects_oversized_signature() {
        // 8 SLH keys + 24 Ed25519 keys, 32-of-32: the 24 Ed25519 signatures
        // (1,584 B) push the total to 65,620 B > 64 KiB, so `from_keys` now
        // rejects it upfront.
        let mut pks: Vec<_> = (0..8).map(slh_pk).collect();
        pks.extend((0..24).map(|i| AnyPublicKey::new(AnyPublicKeyVariant::Ed25519, vec![i; 32])));
        let err = MultiKeyAccount::from_keys(pks.clone(), vec![], 32).unwrap_err();
        assert!(
            err.to_string().contains("maximum transaction size"),
            "{err}"
        );

        // `view_only` bypasses the constructor guard so we can still test
        // `ensure_signature_fits` directly on the assembled signature.
        let account = MultiKeyAccount::view_only(pks, 32).unwrap();

        let sigs: Vec<_> = (0u8..32)
            .map(|i| {
                if i < 8 {
                    (
                        i,
                        AnySignature::new(
                            crate::crypto::AnySignatureVariant::SlhDsaSha2_128s,
                            vec![0; 7856],
                        ),
                    )
                } else {
                    (
                        i,
                        AnySignature::new(crate::crypto::AnySignatureVariant::Ed25519, vec![0; 64]),
                    )
                }
            })
            .collect();
        let signature = MultiKeySignature::new_for_num_keys(sigs, 32).unwrap();
        let err = account.ensure_signature_fits(&signature).unwrap_err();
        assert!(matches!(err, AptosError::Transaction(_)), "{err}");
        assert!(
            err.to_string().contains("maximum transaction size"),
            "{err}"
        );

        // The same signature minus the Ed25519 ones fits.
        let small =
            MultiKeySignature::new_for_num_keys(signature.signatures()[..8].to_vec(), 32).unwrap();
        assert!(account.ensure_signature_fits(&small).is_ok());
    }

    #[test]
    #[cfg(all(feature = "ed25519", feature = "slh-dsa-sha2-128s"))]
    fn test_default_signing_set_prefers_non_slh_keys() {
        use crate::crypto::Ed25519PrivateKey;

        // Audit repro: [SLH x9, Ed25519], threshold 9. `new` accepts it because
        // the Ed25519 key + 8 SLH keys fit; signing must pick that set rather
        // than the first 9 (all-SLH) keys, which can never fit.
        let slh = crate::crypto::slh_dsa_sha2_128s::test_support::fixture()
            .private_key
            .clone();
        let mut keys: Vec<_> = (0..9)
            .map(|_| AnyPrivateKey::slh_dsa_sha2_128s(slh.clone()))
            .collect();
        keys.push(AnyPrivateKey::ed25519(Ed25519PrivateKey::generate()));
        let account = MultiKeyAccount::new(keys, 9).unwrap();

        let indices: Vec<u8> = account
            .default_signing_keys()
            .iter()
            .map(|(i, _)| *i)
            .collect();
        assert_eq!(indices, vec![0, 1, 2, 3, 4, 5, 6, 7, 9]);
        assert!(
            account
                .ensure_signing_set_fits(account.default_signing_keys().iter().map(|(_, k)| k))
                .is_ok()
        );

        // Mixed order: non-SLH keys first, final set sorted by index.
        let keys = vec![
            AnyPrivateKey::slh_dsa_sha2_128s(slh.clone()),
            AnyPrivateKey::ed25519(Ed25519PrivateKey::generate()),
            AnyPrivateKey::slh_dsa_sha2_128s(slh.clone()),
            AnyPrivateKey::ed25519(Ed25519PrivateKey::generate()),
        ];
        let account = MultiKeyAccount::new(keys, 3).unwrap();
        let indices: Vec<u8> = account
            .default_signing_keys()
            .iter()
            .map(|(i, _)| *i)
            .collect();
        assert_eq!(indices, vec![0, 1, 3]);
    }

    #[test]
    #[cfg(all(feature = "ed25519", feature = "slh-dsa-sha2-128s"))]
    fn test_sign_message_prefers_non_slh_key() {
        use crate::crypto::Ed25519PrivateKey;

        // 1-of-2 [SLH, Ed25519]: the (small, fast) Ed25519 key must sign.
        let slh = crate::crypto::slh_dsa_sha2_128s::test_support::fixture()
            .private_key
            .clone();
        let keys = vec![
            AnyPrivateKey::slh_dsa_sha2_128s(slh),
            AnyPrivateKey::ed25519(Ed25519PrivateKey::generate()),
        ];
        let account = MultiKeyAccount::new(keys, 1).unwrap();
        let message = b"prefer non-SLH";
        let signature = account.sign_message(message).unwrap();
        assert!(!signature.has_signature(0));
        assert!(signature.has_signature(1));
        assert!(account.verify(message, &signature).is_ok());
        let bytes = Account::sign(&account, message).unwrap();
        assert_eq!(bytes, signature.to_bytes());
    }

    /// A 2-of-2 account over a secp256r1 and an Ed25519 key, and a transaction
    /// signed by it.
    #[cfg(all(feature = "ed25519", feature = "secp256r1"))]
    fn sign_with_secp256r1_member() -> (MultiKeyAccount, crate::transaction::SignedTransaction) {
        use crate::crypto::{Ed25519PrivateKey, Secp256r1PrivateKey};
        use crate::transaction::{EntryFunction, TransactionBuilder};

        let account = MultiKeyAccount::new(
            vec![
                AnyPrivateKey::secp256r1(Secp256r1PrivateKey::from_bytes(&[3u8; 32]).unwrap()),
                AnyPrivateKey::ed25519(Ed25519PrivateKey::from_bytes(&[4u8; 32]).unwrap()),
            ],
            2,
        )
        .unwrap();
        let signed = TransactionBuilder::new()
            .sender(account.address())
            .sequence_number(0)
            .payload(
                EntryFunction::apt_transfer(AccountAddress::ONE, 1)
                    .unwrap()
                    .into(),
            )
            .chain_id(crate::types::ChainId::testnet())
            .expiration_timestamp_secs(1)
            .build_and_sign(&account)
            .unwrap();
        (account, signed)
    }

    /// Pins the layout of a multi-key signature with a secp256r1 member: a
    /// `WebAuthn` assertion, whose struct has no length prefix of its own.
    #[test]
    #[cfg(all(feature = "ed25519", feature = "secp256r1"))]
    fn test_secp256r1_member_signature_layout() {
        let (account, _) = sign_with_secp256r1_member();
        let message = b"message";
        let bytes = account.sign(message).unwrap();

        let challenge =
            crate::crypto::webauthn::base64url_no_pad(&crate::crypto::sha3_256(message));
        let mut offset = 0;
        let mut expect = |expected: &[u8]| {
            assert_eq!(&bytes[offset..offset + expected.len()], expected);
            offset += expected.len();
        };
        expect(&[2]); // number of signatures
        expect(&[2, 0, 64]); // WebAuthn, Secp256r1Ecdsa, signature length
        let assertion = crate::account::WebAuthnAccount::from_private_key(
            crate::crypto::Secp256r1PrivateKey::from_bytes(&[3u8; 32]).unwrap(),
        )
        .sign_assertion(message);
        expect(&assertion[2..66]);
        expect(&[37]);
        expect(&assertion[67..104]);
        // The clientDataJSON: two-byte ULEB128 length, then the text.
        expect(&assertion[104..]);
        assert!(assertion[106..].starts_with(
            format!(r#"{{"type":"webauthn.get","challenge":"{challenge}""#).as_bytes()
        ));
        expect(&[0, 64]); // Ed25519, signature length
        let ed25519 = crate::crypto::Ed25519PrivateKey::from_bytes(&[4u8; 32])
            .unwrap()
            .sign(message);
        expect(&ed25519.to_bytes());
        expect(&[1, 0b1100_0000]); // bitmap
        assert_eq!(offset, bytes.len());
    }

    #[test]
    #[cfg(all(feature = "ed25519", feature = "secp256r1"))]
    fn test_secp256r1_member_signs_verifiable_transactions() {
        use crate::transaction::SignedTransaction;

        let (account, signed) = sign_with_secp256r1_member();
        signed.verify_signature().unwrap();

        let decoded: SignedTransaction = aptos_bcs::from_bytes(&signed.to_bcs().unwrap()).unwrap();
        decoded.verify_signature().unwrap();

        let signature = account.sign(b"message").unwrap();
        let parsed = MultiKeySignature::from_bytes(&signature).unwrap();
        assert_eq!(parsed.to_bytes(), signature);
        account.verify(b"message", &parsed).unwrap();
        assert!(account.verify(b"other", &parsed).is_err());
    }

    #[test]
    #[cfg(all(feature = "ed25519", feature = "secp256r1"))]
    fn test_secp256r1_member_signature_stays_decodable_for_simulation() {
        use crate::transaction::SignedTransaction;

        let (_, signed) = sign_with_secp256r1_member();
        let simulated = signed.for_simulate_endpoint();
        let bytes = simulated.to_bcs().unwrap();
        // Only signatures were zeroed, so the size is that of the real transaction.
        assert_eq!(bytes.len(), signed.to_bcs().unwrap().len());
        let decoded: SignedTransaction = aptos_bcs::from_bytes(&bytes).unwrap();
        assert!(decoded.verify_signature().is_err());
    }

    #[test]
    #[cfg(feature = "secp256r1")]
    fn test_bare_secp256r1_member_signature_is_rejected() {
        let key = crate::crypto::Secp256r1PrivateKey::from_bytes(&[3u8; 32]).unwrap();
        let bare = AnySignature::secp256r1(&key.sign(b"message"));
        let err = MultiKeySignature::new(vec![(0, bare)]).unwrap_err();
        assert!(err.to_string().contains("WebAuthn"), "{err}");

        // The layout earlier versions sent, with a length instead of an assertion.
        let mut bytes = vec![1, 2, 64];
        bytes.extend([7u8; 64]);
        bytes.extend([1, 0b1000_0000]);
        assert!(MultiKeySignature::from_bytes(&bytes).is_err());
    }
}
