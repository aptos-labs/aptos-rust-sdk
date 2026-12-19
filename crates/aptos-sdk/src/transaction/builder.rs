//! Transaction builder.

use crate::account::Account;
use crate::crypto::{AnyPublicKey, AnySignature, MultiKeyPublicKey, MultiKeySignature};
use crate::error::{AptosError, AptosResult};
use crate::transaction::authenticator::{AccountAuthenticator, TransactionAuthenticator};
use crate::transaction::payload::TransactionPayload;
use crate::transaction::types::{
    FeePayerRawTransaction, MultiAgentRawTransaction, RawTransaction, SignedTransaction,
};
use crate::types::{AccountAddress, ChainId};
use std::time::{SystemTime, UNIX_EPOCH};

/// Default maximum gas amount.
pub const DEFAULT_MAX_GAS_AMOUNT: u64 = 2_000_000;
/// Default gas unit price in octas.
pub const DEFAULT_GAS_UNIT_PRICE: u64 = 100;
/// Default transaction expiration time in seconds.
pub const DEFAULT_EXPIRATION_SECONDS: u64 = 600; // 10 minutes
/// Maximum size in bytes of a (non-governance) signed transaction accepted
/// on-chain.
///
/// Mirrors `aptos-core`'s gas-schedule parameter
/// `max_transaction_size_in_bytes = 64 * 1024`. With the
/// `UseFullTransactionSizeForGasCheck` timed feature the limit covers the
/// whole `SignedTransaction` (raw transaction **plus** authenticator), so
/// large signatures such as SLH-DSA-SHA2-128s (7,856 bytes each) count
/// against it.
pub const MAX_TRANSACTION_SIZE_IN_BYTES: usize = 64 * 1024;

/// A builder for constructing transactions.
///
/// # Example
///
/// ```rust,no_run
/// use aptos_sdk::transaction::{TransactionBuilder, EntryFunction};
/// use aptos_sdk::types::{AccountAddress, ChainId};
///
/// let payload = EntryFunction::apt_transfer(
///     AccountAddress::from_hex("0x123").unwrap(),
///     1000,
/// ).unwrap();
///
/// let txn = TransactionBuilder::new()
///     .sender(AccountAddress::ONE)
///     .sequence_number(0)
///     .payload(payload.into())
///     .chain_id(ChainId::testnet())
///     .build()
///     .unwrap();
/// ```
#[derive(Debug, Clone)]
pub struct TransactionBuilder {
    sender: Option<AccountAddress>,
    sequence_number: Option<u64>,
    payload: Option<TransactionPayload>,
    max_gas_amount: u64,
    gas_unit_price: u64,
    expiration_timestamp_secs: Option<u64>,
    chain_id: Option<ChainId>,
}

impl Default for TransactionBuilder {
    fn default() -> Self {
        Self::new()
    }
}

impl TransactionBuilder {
    /// Creates a new transaction builder with default values.
    #[must_use]
    pub fn new() -> Self {
        Self {
            sender: None,
            sequence_number: None,
            payload: None,
            max_gas_amount: DEFAULT_MAX_GAS_AMOUNT,
            gas_unit_price: DEFAULT_GAS_UNIT_PRICE,
            expiration_timestamp_secs: None,
            chain_id: None,
        }
    }

    /// Sets the sender address.
    #[must_use]
    pub fn sender(mut self, sender: AccountAddress) -> Self {
        self.sender = Some(sender);
        self
    }

    /// Sets the sequence number.
    #[must_use]
    pub fn sequence_number(mut self, sequence_number: u64) -> Self {
        self.sequence_number = Some(sequence_number);
        self
    }

    /// Sets the transaction payload.
    #[must_use]
    pub fn payload(mut self, payload: TransactionPayload) -> Self {
        self.payload = Some(payload);
        self
    }

    /// Sets the maximum gas amount.
    #[must_use]
    pub fn max_gas_amount(mut self, max_gas_amount: u64) -> Self {
        self.max_gas_amount = max_gas_amount;
        self
    }

    /// Sets the gas unit price in octas.
    #[must_use]
    pub fn gas_unit_price(mut self, gas_unit_price: u64) -> Self {
        self.gas_unit_price = gas_unit_price;
        self
    }

    /// Sets the expiration timestamp in seconds since Unix epoch.
    #[must_use]
    pub fn expiration_timestamp_secs(mut self, expiration_timestamp_secs: u64) -> Self {
        self.expiration_timestamp_secs = Some(expiration_timestamp_secs);
        self
    }

    /// Sets the expiration time relative to now.
    ///
    /// Uses saturating arithmetic to handle edge cases like system time going backwards.
    #[must_use]
    pub fn expiration_from_now(mut self, seconds: u64) -> Self {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        self.expiration_timestamp_secs = Some(now.saturating_add(seconds));
        self
    }

    /// Sets the chain ID.
    #[must_use]
    pub fn chain_id(mut self, chain_id: ChainId) -> Self {
        self.chain_id = Some(chain_id);
        self
    }

    /// Builds the raw transaction.
    ///
    /// # Errors
    ///
    /// Returns an error if any required field is missing:
    /// - `sender` is required
    /// - `sequence_number` is required
    /// - `payload` is required
    /// - `chain_id` is required
    pub fn build(self) -> AptosResult<RawTransaction> {
        let sender = self
            .sender
            .ok_or_else(|| AptosError::transaction("sender is required"))?;
        let sequence_number = self
            .sequence_number
            .ok_or_else(|| AptosError::transaction("sequence_number is required"))?;
        let payload = self
            .payload
            .ok_or_else(|| AptosError::transaction("payload is required"))?;
        let chain_id = self
            .chain_id
            .ok_or_else(|| AptosError::transaction("chain_id is required"))?;

        let expiration_timestamp_secs = self.expiration_timestamp_secs.unwrap_or_else(|| {
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs()
                .saturating_add(DEFAULT_EXPIRATION_SECONDS)
        });

        Ok(RawTransaction::new(
            sender,
            sequence_number,
            payload,
            self.max_gas_amount,
            self.gas_unit_price,
            expiration_timestamp_secs,
            chain_id,
        ))
    }

    /// Builds and signs the transaction with the given account.
    ///
    /// # Errors
    ///
    /// Returns an error if the transaction cannot be built or signed.
    pub fn build_and_sign<A: Account>(self, account: &A) -> AptosResult<SignedTransaction> {
        let sender = self.sender.unwrap_or_else(|| account.address());
        let raw_txn = Self {
            sender: Some(sender),
            ..self
        }
        .build()?;

        sign_transaction(&raw_txn, account)
    }
}

/// Signs a raw transaction with the given account.
///
/// # Errors
///
/// Returns an error if generating the signing message fails or if the account fails to sign.
pub fn sign_transaction<A: Account>(
    raw_txn: &RawTransaction,
    account: &A,
) -> AptosResult<SignedTransaction> {
    let signing_message = raw_txn.signing_message()?;
    let signature = account.sign(&signing_message)?;
    let public_key = account.public_key_bytes();

    let authenticator =
        make_transaction_authenticator(account.signature_scheme(), public_key, signature)?;

    Ok(SignedTransaction::new(raw_txn.clone(), authenticator))
}

/// Creates a transaction authenticator based on the signature scheme.
///
/// # Errors
///
/// Returns an error if the signature scheme is not recognized.
fn make_transaction_authenticator(
    scheme: u8,
    public_key: Vec<u8>,
    signature: Vec<u8>,
) -> AptosResult<TransactionAuthenticator> {
    match scheme {
        crate::crypto::ED25519_SCHEME => {
            Ok(TransactionAuthenticator::ed25519(public_key, signature))
        }
        crate::crypto::MULTI_ED25519_SCHEME => Ok(TransactionAuthenticator::multi_ed25519(
            public_key, signature,
        )),
        crate::crypto::MULTI_KEY_SCHEME => {
            let _ = MultiKeyPublicKey::from_bytes(&public_key)?;
            let _ = MultiKeySignature::from_bytes(&signature)?;
            Ok(TransactionAuthenticator::single_sender(
                AccountAuthenticator::multi_key(public_key, signature),
            ))
        }
        crate::crypto::SINGLE_KEY_SCHEME => {
            let _ = AnyPublicKey::from_bcs_bytes(&public_key)?;
            let _ = AnySignature::from_bcs_bytes(&signature)?;
            Ok(TransactionAuthenticator::single_sender(
                AccountAuthenticator::single_key(public_key, signature),
            ))
        }
        _ => Err(AptosError::InvalidSignature(format!(
            "unknown signature scheme: {scheme}"
        ))),
    }
}

/// Creates an account authenticator based on the signature scheme.
///
/// # Errors
///
/// Returns an error if the signature scheme is not recognized.
fn make_account_authenticator(
    scheme: u8,
    public_key: Vec<u8>,
    signature: Vec<u8>,
) -> AptosResult<AccountAuthenticator> {
    match scheme {
        crate::crypto::ED25519_SCHEME => Ok(AccountAuthenticator::ed25519(public_key, signature)),
        crate::crypto::MULTI_ED25519_SCHEME => Ok(AccountAuthenticator::MultiEd25519 {
            public_key,
            signature,
        }),
        crate::crypto::SINGLE_KEY_SCHEME => {
            let _ = AnyPublicKey::from_bcs_bytes(&public_key)?;
            let _ = AnySignature::from_bcs_bytes(&signature)?;
            Ok(AccountAuthenticator::single_key(public_key, signature))
        }
        crate::crypto::MULTI_KEY_SCHEME => {
            let _ = MultiKeyPublicKey::from_bytes(&public_key)?;
            let _ = MultiKeySignature::from_bytes(&signature)?;
            Ok(AccountAuthenticator::multi_key(public_key, signature))
        }
        _ => Err(AptosError::InvalidSignature(format!(
            "unknown signature scheme: {scheme}"
        ))),
    }
}

/// Signs a multi-agent transaction.
///
/// # Errors
///
/// Returns an error if generating the signing message fails or if any signer fails to sign.
pub fn sign_multi_agent_transaction<A: Account>(
    multi_agent: &MultiAgentRawTransaction,
    sender: &A,
    secondary_signers: &[&dyn Account],
) -> AptosResult<SignedTransaction> {
    let signing_message = multi_agent.signing_message()?;

    // Sign with sender
    let sender_signature = sender.sign(&signing_message)?;
    let sender_public_key = sender.public_key_bytes();
    let sender_auth = make_account_authenticator(
        sender.signature_scheme(),
        sender_public_key,
        sender_signature,
    )?;

    // Sign with secondary signers
    let mut secondary_auths = Vec::with_capacity(secondary_signers.len());
    for signer in secondary_signers {
        let signature = signer.sign(&signing_message)?;
        let public_key = signer.public_key_bytes();
        secondary_auths.push(make_account_authenticator(
            signer.signature_scheme(),
            public_key,
            signature,
        )?);
    }

    let authenticator = TransactionAuthenticator::multi_agent(
        sender_auth,
        multi_agent.secondary_signer_addresses.clone(),
        secondary_auths,
    );

    Ok(SignedTransaction::new(
        multi_agent.raw_txn.clone(),
        authenticator,
    ))
}

/// Signs a fee payer transaction.
///
/// # Errors
///
/// Returns an error if generating the signing message fails or if any signer fails to sign.
pub fn sign_fee_payer_transaction<A: Account>(
    fee_payer_txn: &FeePayerRawTransaction,
    sender: &A,
    secondary_signers: &[&dyn Account],
    fee_payer: &dyn Account,
) -> AptosResult<SignedTransaction> {
    let signing_message = fee_payer_txn.signing_message()?;

    // Sign with sender
    let sender_signature = sender.sign(&signing_message)?;
    let sender_public_key = sender.public_key_bytes();
    let sender_auth = make_account_authenticator(
        sender.signature_scheme(),
        sender_public_key,
        sender_signature,
    )?;

    // Sign with secondary signers
    let mut secondary_auths = Vec::with_capacity(secondary_signers.len());
    for signer in secondary_signers {
        let signature = signer.sign(&signing_message)?;
        let public_key = signer.public_key_bytes();
        secondary_auths.push(make_account_authenticator(
            signer.signature_scheme(),
            public_key,
            signature,
        )?);
    }

    // Sign with fee payer
    let fee_payer_signature = fee_payer.sign(&signing_message)?;
    let fee_payer_public_key = fee_payer.public_key_bytes();
    let fee_payer_auth = make_account_authenticator(
        fee_payer.signature_scheme(),
        fee_payer_public_key,
        fee_payer_signature,
    )?;

    let authenticator = TransactionAuthenticator::fee_payer(
        sender_auth,
        fee_payer_txn.secondary_signer_addresses.clone(),
        secondary_auths,
        fee_payer_txn.fee_payer_address,
        fee_payer_auth,
    );

    Ok(SignedTransaction::new(
        fee_payer_txn.raw_txn.clone(),
        authenticator,
    ))
}

/// Builds a signed transaction for simulation only (multi-agent).
///
/// Uses [`AccountAuthenticator::NoAccountAuthenticator`] for all signers so that
/// the transaction can be sent to the simulate endpoint without real signatures.
/// Use this to simulate a multi-agent transaction before collecting signatures.
///
/// # Example
///
/// ```rust,ignore
/// let multi_agent = MultiAgentRawTransaction::new(raw_txn, secondary_addresses);
/// let signed = build_simulation_signed_multi_agent(&multi_agent);
/// let result = aptos.simulate_signed(&signed).await?;
/// ```
pub fn build_simulation_signed_multi_agent(
    multi_agent: &MultiAgentRawTransaction,
) -> SignedTransaction {
    let sender_auth = AccountAuthenticator::no_account_authenticator();
    let secondary_auths: Vec<AccountAuthenticator> = multi_agent
        .secondary_signer_addresses
        .iter()
        .map(|_| AccountAuthenticator::no_account_authenticator())
        .collect();
    let authenticator = TransactionAuthenticator::multi_agent(
        sender_auth,
        multi_agent.secondary_signer_addresses.clone(),
        secondary_auths,
    );
    SignedTransaction::new(multi_agent.raw_txn.clone(), authenticator)
}

/// Builds a signed transaction for simulation only (fee-payer / sponsored).
///
/// Uses [`AccountAuthenticator::NoAccountAuthenticator`] for all signers (sender,
/// secondary signers, and fee payer) so that the transaction can be sent to the
/// simulate endpoint without real signatures. Use this to simulate a fee-payer
/// transaction before collecting signatures.
///
/// # Example
///
/// ```rust,ignore
/// let fee_payer_txn = FeePayerRawTransaction::new_simple(raw_txn, fee_payer_address);
/// let signed = build_simulation_signed_fee_payer(&fee_payer_txn);
/// let result = aptos.simulate_signed(&signed).await?;
/// ```
pub fn build_simulation_signed_fee_payer(
    fee_payer_txn: &FeePayerRawTransaction,
) -> SignedTransaction {
    let sender_auth = AccountAuthenticator::no_account_authenticator();
    let secondary_auths: Vec<AccountAuthenticator> = fee_payer_txn
        .secondary_signer_addresses
        .iter()
        .map(|_| AccountAuthenticator::no_account_authenticator())
        .collect();
    let fee_payer_auth = AccountAuthenticator::no_account_authenticator();
    let authenticator = TransactionAuthenticator::fee_payer(
        sender_auth,
        fee_payer_txn.secondary_signer_addresses.clone(),
        secondary_auths,
        fee_payer_txn.fee_payer_address,
        fee_payer_auth,
    );
    SignedTransaction::new(fee_payer_txn.raw_txn.clone(), authenticator)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::transaction::payload::EntryFunction;

    #[test]
    fn test_builder_missing_fields() {
        let result = TransactionBuilder::new().build();
        assert!(result.is_err());
    }

    #[test]
    fn test_builder_complete() {
        let recipient = AccountAddress::from_hex("0x123").unwrap();
        let payload = EntryFunction::apt_transfer(recipient, 1000).unwrap();

        let txn = TransactionBuilder::new()
            .sender(AccountAddress::ONE)
            .sequence_number(0)
            .payload(payload.into())
            .chain_id(ChainId::testnet())
            .build()
            .unwrap();

        assert_eq!(txn.sender, AccountAddress::ONE);
        assert_eq!(txn.sequence_number, 0);
        assert_eq!(txn.max_gas_amount, DEFAULT_MAX_GAS_AMOUNT);
        assert_eq!(txn.gas_unit_price, DEFAULT_GAS_UNIT_PRICE);
    }

    #[test]
    fn test_builder_custom_gas() {
        let recipient = AccountAddress::from_hex("0x123").unwrap();
        let payload = EntryFunction::apt_transfer(recipient, 1000).unwrap();

        let txn = TransactionBuilder::new()
            .sender(AccountAddress::ONE)
            .sequence_number(0)
            .payload(payload.into())
            .max_gas_amount(500_000)
            .gas_unit_price(200)
            .chain_id(ChainId::testnet())
            .build()
            .unwrap();

        assert_eq!(txn.max_gas_amount, 500_000);
        assert_eq!(txn.gas_unit_price, 200);
    }

    #[test]
    fn test_builder_missing_sender() {
        let recipient = AccountAddress::from_hex("0x123").unwrap();
        let payload = EntryFunction::apt_transfer(recipient, 1000).unwrap();

        let result = TransactionBuilder::new()
            .sequence_number(0)
            .payload(payload.into())
            .chain_id(ChainId::testnet())
            .build();

        assert!(result.is_err());
    }

    #[test]
    fn test_builder_missing_payload() {
        let result = TransactionBuilder::new()
            .sender(AccountAddress::ONE)
            .sequence_number(0)
            .chain_id(ChainId::testnet())
            .build();

        assert!(result.is_err());
    }

    #[test]
    fn test_builder_missing_chain_id() {
        let recipient = AccountAddress::from_hex("0x123").unwrap();
        let payload = EntryFunction::apt_transfer(recipient, 1000).unwrap();

        let result = TransactionBuilder::new()
            .sender(AccountAddress::ONE)
            .sequence_number(0)
            .payload(payload.into())
            .build();

        assert!(result.is_err());
    }

    #[test]
    fn test_builder_custom_expiration() {
        let recipient = AccountAddress::from_hex("0x123").unwrap();
        let payload = EntryFunction::apt_transfer(recipient, 1000).unwrap();
        let custom_expiration = 9_999_999_999;

        let txn = TransactionBuilder::new()
            .sender(AccountAddress::ONE)
            .sequence_number(0)
            .payload(payload.into())
            .expiration_timestamp_secs(custom_expiration)
            .chain_id(ChainId::testnet())
            .build()
            .unwrap();

        assert_eq!(txn.expiration_timestamp_secs, custom_expiration);
    }

    #[test]
    fn test_default_expiration() {
        // Default expiration should be set to about DEFAULT_EXPIRATION_SECONDS from now
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();

        let recipient = AccountAddress::from_hex("0x123").unwrap();
        let payload = EntryFunction::apt_transfer(recipient, 1000).unwrap();

        let txn = TransactionBuilder::new()
            .sender(AccountAddress::ONE)
            .sequence_number(0)
            .payload(payload.into())
            .chain_id(ChainId::testnet())
            .build()
            .unwrap();

        // Should be approximately now + DEFAULT_EXPIRATION_SECONDS (give or take a second)
        let expected_min = now + DEFAULT_EXPIRATION_SECONDS - 5;
        let expected_max = now + DEFAULT_EXPIRATION_SECONDS + 5;
        assert!(txn.expiration_timestamp_secs >= expected_min);
        assert!(txn.expiration_timestamp_secs <= expected_max);
    }

    #[cfg(feature = "ed25519")]
    #[test]
    fn test_sign_transaction() {
        use crate::account::Ed25519Account;

        let account = Ed25519Account::generate();
        let recipient = AccountAddress::from_hex("0x123").unwrap();
        let payload = EntryFunction::apt_transfer(recipient, 1000).unwrap();

        let txn = TransactionBuilder::new()
            .sender(account.address())
            .sequence_number(0)
            .payload(payload.into())
            .chain_id(ChainId::testnet())
            .build()
            .unwrap();

        let signed = sign_transaction(&txn, &account).unwrap();
        assert_eq!(signed.sender(), account.address());
        signed.verify_signature().unwrap();
    }

    #[cfg(feature = "ed25519")]
    #[test]
    fn test_sign_transaction_with_ed25519_single_key_account() {
        use crate::account::Ed25519SingleKeyAccount;
        use crate::transaction::authenticator::{AccountAuthenticator, TransactionAuthenticator};

        let account = Ed25519SingleKeyAccount::generate();
        let recipient = AccountAddress::from_hex("0x123").unwrap();
        let payload = EntryFunction::apt_transfer(recipient, 1000).unwrap();

        let txn = TransactionBuilder::new()
            .sender(account.address())
            .sequence_number(0)
            .payload(payload.into())
            .chain_id(ChainId::testnet())
            .build()
            .unwrap();

        let signed = sign_transaction(&txn, &account).unwrap();
        match &signed.authenticator {
            TransactionAuthenticator::SingleSender { sender } => {
                assert!(matches!(sender, AccountAuthenticator::SingleKey { .. }));
            }
            _ => panic!("expected SingleSender authenticator"),
        }
        signed.verify_signature().unwrap();
    }

    #[cfg(feature = "slh-dsa-sha2-128s")]
    #[test]
    fn test_sign_transaction_with_slh_dsa_sha2_128s_account() {
        use crate::account::SlhDsaSha2128sAccount;
        use crate::transaction::authenticator::{AccountAuthenticator, TransactionAuthenticator};

        let account = SlhDsaSha2128sAccount::generate();
        let recipient = AccountAddress::from_hex("0x123").unwrap();
        let payload = EntryFunction::apt_transfer(recipient, 1000).unwrap();

        let txn = TransactionBuilder::new()
            .sender(account.address())
            .sequence_number(0)
            .payload(payload.into())
            .chain_id(ChainId::testnet())
            .build()
            .unwrap();

        let signed = sign_transaction(&txn, &account).unwrap();
        assert_eq!(signed.sender(), account.address());
        match &signed.authenticator {
            TransactionAuthenticator::SingleSender { sender } => {
                assert!(matches!(sender, AccountAuthenticator::SingleKey { .. }));
            }
            _ => panic!("expected SingleSender authenticator"),
        }
        signed.verify_signature().unwrap();
        // The signed transaction must BCS-serialize (7,856-byte signature).
        assert!(signed.to_bcs().is_ok());
    }

    #[cfg(feature = "slh-dsa-sha2-128s")]
    #[test]
    fn test_sign_multi_agent_with_slh_dsa_sha2_128s_account() {
        use crate::account::SlhDsaSha2128sAccount;
        use crate::transaction::authenticator::TransactionAuthenticator;

        // Fixed seeds avoid fresh SLH keygens; signing still happens for
        // real (sender + secondary), but full cryptographic verification of
        // the authenticator type is already proven by the single-sender SLH
        // test above and the Ed25519 multi-agent tests, so here we assert
        // the authenticator structure + BCS serialization instead of paying
        // for two more SLH verifies per test.
        let sender = SlhDsaSha2128sAccount::from_private_key_bytes(&[11u8; 48]).unwrap();
        let secondary = SlhDsaSha2128sAccount::from_private_key_bytes(&[12u8; 48]).unwrap();
        let recipient = AccountAddress::from_hex("0x123").unwrap();
        let payload = EntryFunction::apt_transfer(recipient, 1000).unwrap();

        let raw_txn = TransactionBuilder::new()
            .sender(sender.address())
            .sequence_number(0)
            .payload(payload.into())
            .chain_id(ChainId::testnet())
            .build()
            .unwrap();

        let multi_agent = MultiAgentRawTransaction {
            raw_txn,
            secondary_signer_addresses: vec![secondary.address()],
        };
        let secondary_signers: Vec<&dyn crate::account::Account> = vec![&secondary];
        let signed =
            sign_multi_agent_transaction(&multi_agent, &sender, &secondary_signers).unwrap();
        assert!(matches!(
            signed.authenticator,
            TransactionAuthenticator::MultiAgent { .. }
        ));
        assert!(signed.to_bcs().is_ok());
    }

    #[cfg(feature = "slh-dsa-sha2-128s")]
    #[test]
    fn test_sign_fee_payer_with_slh_dsa_sha2_128s_account() {
        use crate::account::SlhDsaSha2128sAccount;
        use crate::transaction::authenticator::TransactionAuthenticator;

        let sender = SlhDsaSha2128sAccount::from_private_key_bytes(&[13u8; 48]).unwrap();
        let fee_payer = SlhDsaSha2128sAccount::from_private_key_bytes(&[14u8; 48]).unwrap();
        let recipient = AccountAddress::from_hex("0x123").unwrap();
        let payload = EntryFunction::apt_transfer(recipient, 1000).unwrap();

        let raw_txn = TransactionBuilder::new()
            .sender(sender.address())
            .sequence_number(0)
            .payload(payload.into())
            .chain_id(ChainId::testnet())
            .build()
            .unwrap();

        let fee_payer_txn = FeePayerRawTransaction {
            raw_txn,
            secondary_signer_addresses: vec![],
            fee_payer_address: fee_payer.address(),
        };
        let signed = sign_fee_payer_transaction(&fee_payer_txn, &sender, &[], &fee_payer).unwrap();
        assert!(matches!(
            signed.authenticator,
            TransactionAuthenticator::FeePayer { .. }
        ));
        assert!(signed.to_bcs().is_ok());
    }

    #[cfg(feature = "ml-dsa-44")]
    #[test]
    fn test_sign_transaction_with_ml_dsa_44_account() {
        use crate::account::MlDsa44Account;
        use crate::transaction::authenticator::{AccountAuthenticator, TransactionAuthenticator};

        let account = MlDsa44Account::generate();
        let recipient = AccountAddress::from_hex("0x123").unwrap();
        let payload = EntryFunction::apt_transfer(recipient, 1000).unwrap();

        let txn = TransactionBuilder::new()
            .sender(account.address())
            .sequence_number(0)
            .payload(payload.into())
            .chain_id(ChainId::testnet())
            .build()
            .unwrap();

        let signed = sign_transaction(&txn, &account).unwrap();
        assert_eq!(signed.sender(), account.address());
        match &signed.authenticator {
            TransactionAuthenticator::SingleSender { sender } => {
                assert!(matches!(sender, AccountAuthenticator::SingleKey { .. }));
            }
            _ => panic!("expected SingleSender authenticator"),
        }
        signed.verify_signature().unwrap();
        let bcs = signed.to_bcs().unwrap();
        let decoded: SignedTransaction = aptos_bcs::from_bytes(&bcs).unwrap();
        decoded.verify_signature().unwrap();
    }

    #[cfg(feature = "ml-dsa-44")]
    #[test]
    fn test_sign_multi_agent_with_ml_dsa_44_account() {
        use crate::account::MlDsa44Account;
        use crate::transaction::authenticator::TransactionAuthenticator;

        let sender = MlDsa44Account::from_private_key_bytes(&[11u8; 32]).unwrap();
        let secondary = MlDsa44Account::from_private_key_bytes(&[12u8; 32]).unwrap();
        let recipient = AccountAddress::from_hex("0x123").unwrap();
        let payload = EntryFunction::apt_transfer(recipient, 1000).unwrap();

        let raw_txn = TransactionBuilder::new()
            .sender(sender.address())
            .sequence_number(0)
            .payload(payload.into())
            .chain_id(ChainId::testnet())
            .build()
            .unwrap();

        let multi_agent = MultiAgentRawTransaction {
            raw_txn,
            secondary_signer_addresses: vec![secondary.address()],
        };
        let secondary_signers: Vec<&dyn crate::account::Account> = vec![&secondary];
        let signed =
            sign_multi_agent_transaction(&multi_agent, &sender, &secondary_signers).unwrap();
        assert!(matches!(
            signed.authenticator,
            TransactionAuthenticator::MultiAgent { .. }
        ));
        signed.verify_signature().unwrap();
        assert!(signed.to_bcs().is_ok());
    }

    #[cfg(feature = "ml-dsa-44")]
    #[test]
    fn test_sign_fee_payer_with_ml_dsa_44_account() {
        use crate::account::MlDsa44Account;
        use crate::transaction::authenticator::TransactionAuthenticator;

        let sender = MlDsa44Account::from_private_key_bytes(&[13u8; 32]).unwrap();
        let fee_payer = MlDsa44Account::from_private_key_bytes(&[14u8; 32]).unwrap();
        let recipient = AccountAddress::from_hex("0x123").unwrap();
        let payload = EntryFunction::apt_transfer(recipient, 1000).unwrap();

        let raw_txn = TransactionBuilder::new()
            .sender(sender.address())
            .sequence_number(0)
            .payload(payload.into())
            .chain_id(ChainId::testnet())
            .build()
            .unwrap();

        let fee_payer_txn = FeePayerRawTransaction {
            raw_txn,
            secondary_signer_addresses: vec![],
            fee_payer_address: fee_payer.address(),
        };
        let signed = sign_fee_payer_transaction(&fee_payer_txn, &sender, &[], &fee_payer).unwrap();
        assert!(matches!(
            signed.authenticator,
            TransactionAuthenticator::FeePayer { .. }
        ));
        signed.verify_signature().unwrap();
        assert!(signed.to_bcs().is_ok());
    }

    #[cfg(all(feature = "ed25519", feature = "secp256k1"))]
    #[test]
    fn test_sign_transaction_with_mixed_multi_key_account() {
        use crate::account::{AnyPrivateKey, MultiKeyAccount};
        use crate::crypto::{Ed25519PrivateKey, Secp256k1PrivateKey};

        let account = MultiKeyAccount::new(
            vec![
                AnyPrivateKey::ed25519(Ed25519PrivateKey::generate()),
                AnyPrivateKey::secp256k1(Secp256k1PrivateKey::generate()),
                AnyPrivateKey::ed25519(Ed25519PrivateKey::generate()),
            ],
            2,
        )
        .unwrap();
        let recipient = AccountAddress::from_hex("0x123").unwrap();
        let payload = EntryFunction::apt_transfer(recipient, 1000).unwrap();

        let txn = TransactionBuilder::new()
            .sender(account.address())
            .sequence_number(0)
            .payload(payload.into())
            .chain_id(ChainId::testnet())
            .build()
            .unwrap();

        let signed = sign_transaction(&txn, &account).unwrap();
        assert_eq!(signed.sender(), account.address());
        signed.verify_signature().unwrap();
    }

    #[cfg(feature = "ed25519")]
    #[test]
    fn test_sign_multi_agent_transaction() {
        use crate::account::{Account, Ed25519Account};

        let sender = Ed25519Account::generate();
        let secondary = Ed25519Account::generate();
        let recipient = AccountAddress::from_hex("0x123").unwrap();
        let payload = EntryFunction::apt_transfer(recipient, 1000).unwrap();

        let raw_txn = TransactionBuilder::new()
            .sender(sender.address())
            .sequence_number(0)
            .payload(payload.into())
            .chain_id(ChainId::testnet())
            .build()
            .unwrap();

        let multi_agent = MultiAgentRawTransaction {
            raw_txn,
            secondary_signer_addresses: vec![secondary.address()],
        };

        let secondary_signers: Vec<&dyn Account> = vec![&secondary];
        let signed =
            sign_multi_agent_transaction(&multi_agent, &sender, &secondary_signers).unwrap();
        assert_eq!(signed.sender(), sender.address());
        signed.verify_signature().unwrap();
    }

    #[cfg(feature = "ed25519")]
    #[test]
    fn test_sign_multi_agent_transaction_with_single_key_accounts() {
        use crate::account::{Account, Ed25519SingleKeyAccount};
        use crate::transaction::authenticator::{AccountAuthenticator, TransactionAuthenticator};

        let sender = Ed25519SingleKeyAccount::generate();
        let secondary = Ed25519SingleKeyAccount::generate();
        let recipient = AccountAddress::from_hex("0x123").unwrap();
        let payload = EntryFunction::apt_transfer(recipient, 1000).unwrap();

        let raw_txn = TransactionBuilder::new()
            .sender(sender.address())
            .sequence_number(0)
            .payload(payload.into())
            .chain_id(ChainId::testnet())
            .build()
            .unwrap();

        let multi_agent = MultiAgentRawTransaction {
            raw_txn,
            secondary_signer_addresses: vec![secondary.address()],
        };

        let secondary_signers: Vec<&dyn Account> = vec![&secondary];
        let signed =
            sign_multi_agent_transaction(&multi_agent, &sender, &secondary_signers).unwrap();
        match &signed.authenticator {
            TransactionAuthenticator::MultiAgent {
                sender,
                secondary_signers,
                ..
            } => {
                assert!(matches!(sender, AccountAuthenticator::SingleKey { .. }));
                assert!(matches!(
                    secondary_signers[0],
                    AccountAuthenticator::SingleKey { .. }
                ));
            }
            _ => panic!("expected MultiAgent authenticator"),
        }
        signed.verify_signature().unwrap();
    }

    #[cfg(feature = "ed25519")]
    #[test]
    fn test_multi_agent_verify_signature_rejects_secondary_signer_length_mismatch() {
        use crate::account::{Account, Ed25519Account};
        use crate::transaction::authenticator::{AccountAuthenticator, TransactionAuthenticator};

        let sender = Ed25519Account::generate();
        let secondary = Ed25519Account::generate();
        let recipient = AccountAddress::from_hex("0x123").unwrap();
        let payload = EntryFunction::apt_transfer(recipient, 1000).unwrap();

        let raw_txn = TransactionBuilder::new()
            .sender(sender.address())
            .sequence_number(0)
            .payload(payload.into())
            .chain_id(ChainId::testnet())
            .build()
            .unwrap();

        let multi_agent = MultiAgentRawTransaction {
            raw_txn,
            secondary_signer_addresses: vec![secondary.address()],
        };

        let secondary_signers: Vec<&dyn Account> = vec![&secondary];
        let signed =
            sign_multi_agent_transaction(&multi_agent, &sender, &secondary_signers).unwrap();
        signed.verify_signature().unwrap();

        let mut missing_secondary_signer = signed.clone();
        if let TransactionAuthenticator::MultiAgent {
            secondary_signers, ..
        } = &mut missing_secondary_signer.authenticator
        {
            secondary_signers.clear();
        } else {
            panic!("expected MultiAgent authenticator");
        }
        assert!(missing_secondary_signer.verify_signature().is_err());

        let mut extra_secondary_signer = signed;
        if let TransactionAuthenticator::MultiAgent {
            secondary_signers, ..
        } = &mut extra_secondary_signer.authenticator
        {
            secondary_signers.push(AccountAuthenticator::NoAccountAuthenticator);
        } else {
            panic!("expected MultiAgent authenticator");
        }
        assert!(extra_secondary_signer.verify_signature().is_err());
    }

    #[cfg(feature = "ed25519")]
    #[test]
    fn test_sign_fee_payer_transaction() {
        use crate::account::Ed25519Account;

        let sender = Ed25519Account::generate();
        let fee_payer = Ed25519Account::generate();
        let recipient = AccountAddress::from_hex("0x123").unwrap();
        let payload = EntryFunction::apt_transfer(recipient, 1000).unwrap();

        let raw_txn = TransactionBuilder::new()
            .sender(sender.address())
            .sequence_number(0)
            .payload(payload.into())
            .chain_id(ChainId::testnet())
            .build()
            .unwrap();

        let fee_payer_txn = FeePayerRawTransaction {
            raw_txn,
            secondary_signer_addresses: vec![],
            fee_payer_address: fee_payer.address(),
        };

        let signed = sign_fee_payer_transaction(&fee_payer_txn, &sender, &[], &fee_payer).unwrap();
        assert_eq!(signed.sender(), sender.address());
        signed.verify_signature().unwrap();
    }

    #[cfg(feature = "ed25519")]
    #[test]
    fn test_sign_fee_payer_transaction_with_multi_key_accounts() {
        use crate::account::{AnyPrivateKey, MultiKeyAccount};
        use crate::crypto::Ed25519PrivateKey;
        use crate::transaction::authenticator::{AccountAuthenticator, TransactionAuthenticator};

        let sender = MultiKeyAccount::new(
            vec![AnyPrivateKey::ed25519(Ed25519PrivateKey::generate())],
            1,
        )
        .unwrap();
        let fee_payer = MultiKeyAccount::new(
            vec![AnyPrivateKey::ed25519(Ed25519PrivateKey::generate())],
            1,
        )
        .unwrap();
        let recipient = AccountAddress::from_hex("0x123").unwrap();
        let payload = EntryFunction::apt_transfer(recipient, 1000).unwrap();

        let raw_txn = TransactionBuilder::new()
            .sender(sender.address())
            .sequence_number(0)
            .payload(payload.into())
            .chain_id(ChainId::testnet())
            .build()
            .unwrap();

        let fee_payer_txn = FeePayerRawTransaction::new_simple(raw_txn, fee_payer.address());
        let signed = sign_fee_payer_transaction(&fee_payer_txn, &sender, &[], &fee_payer).unwrap();
        match &signed.authenticator {
            TransactionAuthenticator::FeePayer {
                sender,
                fee_payer_signer,
                ..
            } => {
                assert!(matches!(sender, AccountAuthenticator::MultiKey { .. }));
                assert!(matches!(
                    fee_payer_signer,
                    AccountAuthenticator::MultiKey { .. }
                ));
            }
            _ => panic!("expected FeePayer authenticator"),
        }
        signed.verify_signature().unwrap();
    }

    #[cfg(feature = "ed25519")]
    #[test]
    fn test_fee_payer_verify_signature_rejects_secondary_signer_length_mismatch() {
        use crate::account::{Account, Ed25519Account};
        use crate::transaction::authenticator::{AccountAuthenticator, TransactionAuthenticator};

        let sender = Ed25519Account::generate();
        let secondary = Ed25519Account::generate();
        let fee_payer = Ed25519Account::generate();
        let recipient = AccountAddress::from_hex("0x123").unwrap();
        let payload = EntryFunction::apt_transfer(recipient, 1000).unwrap();

        let raw_txn = TransactionBuilder::new()
            .sender(sender.address())
            .sequence_number(0)
            .payload(payload.into())
            .chain_id(ChainId::testnet())
            .build()
            .unwrap();

        let fee_payer_txn = FeePayerRawTransaction {
            raw_txn,
            secondary_signer_addresses: vec![secondary.address()],
            fee_payer_address: fee_payer.address(),
        };

        let secondary_signers: Vec<&dyn Account> = vec![&secondary];
        let signed =
            sign_fee_payer_transaction(&fee_payer_txn, &sender, &secondary_signers, &fee_payer)
                .unwrap();
        signed.verify_signature().unwrap();

        let mut missing_secondary_signer = signed.clone();
        if let TransactionAuthenticator::FeePayer {
            secondary_signers, ..
        } = &mut missing_secondary_signer.authenticator
        {
            secondary_signers.clear();
        } else {
            panic!("expected FeePayer authenticator");
        }
        assert!(missing_secondary_signer.verify_signature().is_err());

        let mut extra_secondary_signer = signed;
        if let TransactionAuthenticator::FeePayer {
            secondary_signers, ..
        } = &mut extra_secondary_signer.authenticator
        {
            secondary_signers.push(AccountAuthenticator::NoAccountAuthenticator);
        } else {
            panic!("expected FeePayer authenticator");
        }
        assert!(extra_secondary_signer.verify_signature().is_err());
    }

    #[test]
    fn test_build_simulation_signed_multi_agent() {
        use crate::transaction::authenticator::{AccountAuthenticator, TransactionAuthenticator};

        let recipient = AccountAddress::from_hex("0x123").unwrap();
        let payload = EntryFunction::apt_transfer(recipient, 1000).unwrap();
        let raw_txn = TransactionBuilder::new()
            .sender(AccountAddress::ONE)
            .sequence_number(0)
            .payload(payload.into())
            .chain_id(ChainId::testnet())
            .build()
            .unwrap();

        let secondary_addr = AccountAddress::from_hex("0x456").unwrap();
        let multi_agent = MultiAgentRawTransaction::new(raw_txn.clone(), vec![secondary_addr]);

        let signed = build_simulation_signed_multi_agent(&multi_agent);
        assert_eq!(signed.sender(), AccountAddress::ONE);
        assert!(signed.to_bcs().is_ok());

        match &signed.authenticator {
            TransactionAuthenticator::MultiAgent {
                sender,
                secondary_signer_addresses,
                secondary_signers,
            } => {
                assert!(matches!(
                    sender,
                    AccountAuthenticator::NoAccountAuthenticator
                ));
                assert_eq!(secondary_signer_addresses.len(), 1);
                assert_eq!(secondary_signer_addresses[0], secondary_addr);
                assert_eq!(secondary_signers.len(), 1);
                assert!(matches!(
                    &secondary_signers[0],
                    AccountAuthenticator::NoAccountAuthenticator
                ));
            }
            _ => panic!("expected MultiAgent authenticator"),
        }
    }

    #[test]
    fn test_build_simulation_signed_fee_payer() {
        use crate::transaction::authenticator::{AccountAuthenticator, TransactionAuthenticator};

        let recipient = AccountAddress::from_hex("0x123").unwrap();
        let payload = EntryFunction::apt_transfer(recipient, 1000).unwrap();
        let raw_txn = TransactionBuilder::new()
            .sender(AccountAddress::ONE)
            .sequence_number(0)
            .payload(payload.into())
            .chain_id(ChainId::testnet())
            .build()
            .unwrap();

        let fee_payer_addr = AccountAddress::from_hex("0x789").unwrap();
        let fee_payer_txn = FeePayerRawTransaction::new_simple(raw_txn.clone(), fee_payer_addr);

        let signed = build_simulation_signed_fee_payer(&fee_payer_txn);
        assert_eq!(signed.sender(), AccountAddress::ONE);
        assert!(signed.to_bcs().is_ok());

        match &signed.authenticator {
            TransactionAuthenticator::FeePayer {
                sender,
                fee_payer_address,
                fee_payer_signer,
                ..
            } => {
                assert!(matches!(
                    sender,
                    AccountAuthenticator::NoAccountAuthenticator
                ));
                assert_eq!(*fee_payer_address, fee_payer_addr);
                assert!(matches!(
                    fee_payer_signer,
                    AccountAuthenticator::NoAccountAuthenticator
                ));
            }
            _ => panic!("expected FeePayer authenticator"),
        }
    }

    #[test]
    fn test_default_impl() {
        let builder = TransactionBuilder::default();
        // Verify defaults are set
        assert!(builder.sender.is_none());
        assert!(builder.sequence_number.is_none());
        assert!(builder.payload.is_none());
        assert_eq!(builder.max_gas_amount, DEFAULT_MAX_GAS_AMOUNT);
        assert_eq!(builder.gas_unit_price, DEFAULT_GAS_UNIT_PRICE);
    }
}
