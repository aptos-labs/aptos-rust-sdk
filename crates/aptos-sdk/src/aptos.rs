//! Main Aptos client entry point.
//!
//! The [`Aptos`] struct provides a unified interface for all SDK functionality.

use crate::account::Account;
use crate::api::{AptosResponse, FullnodeClient, PendingTransaction};
use crate::config::AptosConfig;
use crate::error::{AptosError, AptosResult};
use crate::transaction::{
    FeePayerRawTransaction, MultiAgentRawTransaction, RawTransaction, SignedTransaction,
    SimulateQueryOptions, SimulationResult, TransactionBuilder, TransactionPayload,
    build_simulation_signed_fee_payer, build_simulation_signed_multi_agent,
};
use crate::types::{AccountAddress, ChainId};
use std::sync::Arc;
use std::sync::atomic::{AtomicU8, Ordering};
use std::time::Duration;

use crate::transaction::EntryFunction;
use crate::types::TypeTag;

#[cfg(feature = "faucet")]
use crate::api::FaucetClient;
#[cfg(feature = "faucet")]
use crate::types::HashValue;

#[cfg(feature = "indexer")]
use crate::api::IndexerClient;

/// The main entry point for the Aptos SDK.
///
/// This struct provides a unified interface for interacting with the Aptos blockchain,
/// including account management, transaction building and submission, and queries.
///
/// # Example
///
/// ```rust,no_run
/// use aptos_sdk::{Aptos, AptosConfig};
///
/// #[tokio::main]
/// async fn main() -> anyhow::Result<()> {
///     // Create client for testnet
///     let aptos = Aptos::new(AptosConfig::testnet())?;
///
///     // Get ledger info
///     let ledger = aptos.ledger_info().await?;
///     println!("Ledger version: {:?}", ledger.version());
///
///     Ok(())
/// }
/// ```
#[derive(Debug)]
pub struct Aptos {
    config: AptosConfig,
    fullnode: Arc<FullnodeClient>,
    /// Resolved chain ID. Initialized from config; lazily fetched from node
    /// for custom networks where the chain ID is unknown (0).
    /// Stored as `AtomicU8` to avoid lock overhead for this single-byte value.
    chain_id: AtomicU8,
    #[cfg(feature = "faucet")]
    faucet: Option<FaucetClient>,
    #[cfg(feature = "indexer")]
    indexer: Option<IndexerClient>,
}

impl Aptos {
    /// Creates a new Aptos client with the given configuration.
    ///
    /// # Errors
    ///
    /// Returns an error if the HTTP client fails to build (e.g., invalid TLS configuration).
    pub fn new(config: AptosConfig) -> AptosResult<Self> {
        let fullnode = Arc::new(FullnodeClient::new(config.clone())?);

        #[cfg(feature = "faucet")]
        let faucet = FaucetClient::new(&config).ok();

        #[cfg(feature = "indexer")]
        let indexer = IndexerClient::new(&config).ok();

        let chain_id = AtomicU8::new(config.chain_id().id());

        Ok(Self {
            config,
            fullnode,
            chain_id,
            #[cfg(feature = "faucet")]
            faucet,
            #[cfg(feature = "indexer")]
            indexer,
        })
    }

    /// Creates a client for testnet with default settings.
    ///
    /// # Errors
    ///
    /// Returns an error if the HTTP client fails to build (e.g., invalid TLS configuration).
    pub fn testnet() -> AptosResult<Self> {
        Self::new(AptosConfig::testnet())
    }

    /// Creates a client for devnet with default settings.
    ///
    /// # Errors
    ///
    /// Returns an error if the HTTP client fails to build (e.g., invalid TLS configuration).
    pub fn devnet() -> AptosResult<Self> {
        Self::new(AptosConfig::devnet())
    }

    /// Creates a client for mainnet with default settings.
    ///
    /// # Errors
    ///
    /// Returns an error if the HTTP client fails to build (e.g., invalid TLS configuration).
    pub fn mainnet() -> AptosResult<Self> {
        Self::new(AptosConfig::mainnet())
    }

    /// Creates a client for local development network.
    ///
    /// # Errors
    ///
    /// Returns an error if the HTTP client fails to build (e.g., invalid TLS configuration).
    pub fn local() -> AptosResult<Self> {
        Self::new(AptosConfig::local())
    }

    /// Returns the configuration.
    pub fn config(&self) -> &AptosConfig {
        &self.config
    }

    /// Returns the fullnode client.
    pub fn fullnode(&self) -> &FullnodeClient {
        &self.fullnode
    }

    /// Returns the faucet client, if available.
    #[cfg(feature = "faucet")]
    pub fn faucet(&self) -> Option<&FaucetClient> {
        self.faucet.as_ref()
    }

    /// Returns the indexer client, if available.
    #[cfg(feature = "indexer")]
    pub fn indexer(&self) -> Option<&IndexerClient> {
        self.indexer.as_ref()
    }

    /// Returns an Aptos Names Service (ANS) client bound to this client's
    /// fullnode and network.
    ///
    /// ANS is only deployed on mainnet, testnet, and localnet; on other
    /// networks the returned client's methods error unless you instead build
    /// one with [`crate::api::AnsClient::with_router_address`].
    pub fn ans(&self) -> crate::api::AnsClient {
        crate::api::AnsClient::new((*self.fullnode).clone())
    }

    // === Ledger Info ===

    /// Gets the current ledger information.
    ///
    /// As a side effect, this also resolves the chain ID if it was unknown
    /// (e.g., for custom network configurations).
    ///
    /// # Errors
    ///
    /// Returns an error if the HTTP request fails, the API returns an error status code,
    /// or the response cannot be parsed.
    pub async fn ledger_info(&self) -> AptosResult<crate::api::response::LedgerInfo> {
        let response = self.fullnode.get_ledger_info().await?;
        let info = response.into_inner();

        // Update chain_id if it was unknown (custom network).
        // NOTE: The load-then-store pattern has a benign TOCTOU race: multiple
        // threads may concurrently see chain_id == 0 and all store the same
        // value from the ledger info response. This is safe because they always
        // store the identical chain_id value returned by the node.
        if self.chain_id.load(Ordering::Relaxed) == 0 && info.chain_id > 0 {
            self.chain_id.store(info.chain_id, Ordering::Relaxed);
        }

        Ok(info)
    }

    /// Returns the current chain ID.
    ///
    /// For networks with a fixed, well-known chain ID (mainnet = 1,
    /// testnet = 2, local = 4), this returns it immediately. For **devnet** and
    /// **custom** networks the chain ID is not fixed, so this returns
    /// `ChainId(0)` until it is resolved via [`ensure_chain_id`](Self::ensure_chain_id)
    /// or any method that makes a request to the node (e.g., [`build_transaction`](Self::build_transaction),
    /// [`ledger_info`](Self::ledger_info)). Devnet is included here because it is
    /// wiped and re-genesised regularly, so its chain ID changes over time and
    /// must be discovered from the node rather than hardcoded.
    ///
    pub fn chain_id(&self) -> ChainId {
        ChainId::new(self.chain_id.load(Ordering::Relaxed))
    }

    /// Resolves the chain ID from the node if it is unknown.
    ///
    /// For networks with a fixed chain ID (mainnet, testnet, local), this
    /// returns it immediately without making a network request. For devnet and
    /// custom networks (chain ID 0 until resolved), this fetches the ledger
    /// info from the node to discover the actual chain ID and caches it for
    /// future use.
    ///
    /// This is called automatically by [`build_transaction`](Self::build_transaction)
    /// and other transaction methods, so you typically don't need to call it
    /// directly unless you need the chain ID before building a transaction.
    ///
    /// # Errors
    ///
    /// Returns an error if the HTTP request to fetch ledger info fails.
    ///
    pub async fn ensure_chain_id(&self) -> AptosResult<ChainId> {
        let id = self.chain_id.load(Ordering::Relaxed);
        if id > 0 {
            return Ok(ChainId::new(id));
        }
        // Chain ID is unknown; fetch from node
        let response = self.fullnode.get_ledger_info().await?;
        let info = response.into_inner();
        self.chain_id.store(info.chain_id, Ordering::Relaxed);
        Ok(ChainId::new(info.chain_id))
    }

    // === Account ===

    /// Gets the sequence number for an account.
    ///
    /// # Errors
    ///
    /// Returns an error if the HTTP request fails, the API returns an error status code
    /// (e.g., account not found 404), or the response cannot be parsed.
    pub async fn get_sequence_number(&self, address: AccountAddress) -> AptosResult<u64> {
        self.fullnode.get_sequence_number(address).await
    }

    /// Gets the APT balance for an account.
    ///
    /// # Errors
    ///
    /// Returns an error if the HTTP request fails, the API returns an error status code,
    /// or the response cannot be parsed.
    pub async fn get_balance(&self, address: AccountAddress) -> AptosResult<u64> {
        self.fullnode.get_account_balance(address).await
    }

    /// Checks if an account exists.
    ///
    /// # Errors
    ///
    /// Returns an error if the HTTP request fails or the API returns an error status code
    /// other than 404 (not found). A 404 error is handled gracefully and returns `Ok(false)`.
    pub async fn account_exists(&self, address: AccountAddress) -> AptosResult<bool> {
        match self.fullnode.get_account(address).await {
            Ok(_) => Ok(true),
            Err(AptosError::Api {
                status_code: 404, ..
            }) => Ok(false),
            Err(e) => Err(e),
        }
    }

    // === Transactions ===

    /// Builds a transaction for the given account.
    ///
    /// This automatically fetches the sequence number and gas price.
    ///
    /// # Errors
    ///
    /// Returns an error if fetching the sequence number fails, fetching the gas price fails,
    /// or if the transaction builder fails to construct a valid transaction (e.g., missing
    /// required fields).
    pub async fn build_transaction<A: Account>(
        &self,
        sender: &A,
        payload: TransactionPayload,
    ) -> AptosResult<RawTransaction> {
        // Fetch sequence number, gas price, and chain ID in parallel
        let (sequence_number, gas_estimation, chain_id) = tokio::join!(
            self.get_sequence_number(sender.address()),
            self.fullnode.estimate_gas_price(),
            self.ensure_chain_id()
        );
        let sequence_number = sequence_number?;
        let gas_estimation = gas_estimation?;
        let chain_id = chain_id?;

        TransactionBuilder::new()
            .sender(sender.address())
            .sequence_number(sequence_number)
            .payload(payload)
            .gas_unit_price(gas_estimation.data.recommended())
            .chain_id(chain_id)
            .expiration_from_now(600)
            .build()
    }

    /// Signs and submits a transaction.
    ///
    /// # Errors
    ///
    /// Returns an error if building the transaction fails, signing fails (e.g., invalid key),
    /// the transaction cannot be serialized to BCS, the HTTP request fails, or the API returns
    /// an error status code.
    pub async fn sign_and_submit<A: Account>(
        &self,
        account: &A,
        payload: TransactionPayload,
    ) -> AptosResult<AptosResponse<PendingTransaction>> {
        let raw_txn = self.build_transaction(account, payload).await?;
        let signed = crate::transaction::builder::sign_transaction(&raw_txn, account)?;
        self.fullnode.submit_transaction(&signed).await
    }

    /// Signs, submits, and waits for a transaction to complete.
    ///
    /// # Errors
    ///
    /// Returns an error if building the transaction fails, signing fails, submission fails,
    /// the transaction times out waiting for commitment, the transaction execution fails,
    /// or any HTTP/API errors occur.
    pub async fn sign_submit_and_wait<A: Account>(
        &self,
        account: &A,
        payload: TransactionPayload,
        timeout: Option<Duration>,
    ) -> AptosResult<AptosResponse<serde_json::Value>> {
        let raw_txn = self.build_transaction(account, payload).await?;
        let signed = crate::transaction::builder::sign_transaction(&raw_txn, account)?;
        self.fullnode.submit_and_wait(&signed, timeout).await
    }

    /// Builds an orderless transaction for `sender`.
    ///
    /// Orderless transactions use a random replay-protection **nonce** instead
    /// of the account's sequence number, so they can be submitted in any order
    /// (or concurrently) within a short expiration window. On the wire the chain
    /// encodes this by setting the transaction's sequence number to
    /// [`u64::MAX`] and carrying the nonce in a
    /// [`TransactionPayload::Payload`](crate::transaction::TransactionPayload::Payload)
    /// (see [`TransactionPayload::into_orderless`](crate::transaction::TransactionPayload::into_orderless)).
    ///
    /// `payload` must be an entry-function or script payload. Pass `nonce` to
    /// reuse a specific nonce or `None` to generate a fresh random one. The
    /// expiration defaults to 60 seconds, the recommended short window for
    /// nonce-based replay protection.
    ///
    /// # Errors
    ///
    /// Returns an error if fetching the gas price or chain ID fails, if
    /// `payload` is not an entry-function or script payload, or if the
    /// transaction builder fails.
    pub async fn build_orderless_transaction<A: Account>(
        &self,
        sender: &A,
        payload: TransactionPayload,
        nonce: Option<u64>,
    ) -> AptosResult<RawTransaction> {
        // Orderless transactions do not consume a sequence number, so only the
        // gas price and chain ID need to be fetched.
        let (gas_estimation, chain_id) =
            tokio::join!(self.fullnode.estimate_gas_price(), self.ensure_chain_id());
        let gas_estimation = gas_estimation?;
        let chain_id = chain_id?;

        let nonce = nonce.unwrap_or_else(|| {
            rand::rand_core::Rng::next_u64(&mut rand::rand_core::UnwrapErr(rand::rngs::SysRng))
        });
        let orderless_payload = payload.into_orderless(nonce)?;

        TransactionBuilder::new()
            .sender(sender.address())
            .sequence_number(u64::MAX)
            .payload(orderless_payload)
            .gas_unit_price(gas_estimation.data.recommended())
            .chain_id(chain_id)
            .expiration_from_now(60)
            .build()
    }

    /// Builds, signs, and submits an orderless transaction.
    ///
    /// See [`build_orderless_transaction`](Self::build_orderless_transaction)
    /// for the meaning of `payload` and `nonce`.
    ///
    /// # Errors
    ///
    /// Returns an error if building the transaction fails, signing fails, the
    /// transaction cannot be serialized to BCS, the HTTP request fails, or the
    /// API returns an error status code.
    pub async fn sign_and_submit_orderless<A: Account>(
        &self,
        account: &A,
        payload: TransactionPayload,
        nonce: Option<u64>,
    ) -> AptosResult<AptosResponse<PendingTransaction>> {
        let raw_txn = self
            .build_orderless_transaction(account, payload, nonce)
            .await?;
        let signed = crate::transaction::builder::sign_transaction(&raw_txn, account)?;
        self.fullnode.submit_transaction(&signed).await
    }

    /// Builds, signs, submits, and waits for an orderless transaction.
    ///
    /// See [`build_orderless_transaction`](Self::build_orderless_transaction)
    /// for the meaning of `payload` and `nonce`.
    ///
    /// # Errors
    ///
    /// Returns an error if building the transaction fails, signing fails,
    /// submission fails, the transaction times out waiting for commitment, the
    /// transaction execution fails, or any HTTP/API errors occur.
    pub async fn sign_submit_and_wait_orderless<A: Account>(
        &self,
        account: &A,
        payload: TransactionPayload,
        nonce: Option<u64>,
        timeout: Option<Duration>,
    ) -> AptosResult<AptosResponse<serde_json::Value>> {
        let raw_txn = self
            .build_orderless_transaction(account, payload, nonce)
            .await?;
        let signed = crate::transaction::builder::sign_transaction(&raw_txn, account)?;
        self.fullnode.submit_and_wait(&signed, timeout).await
    }

    /// Submits a pre-signed transaction.
    ///
    /// # Errors
    ///
    /// Returns an error if the transaction cannot be serialized to BCS, the HTTP request fails,
    /// or the API returns an error status code.
    pub async fn submit_transaction(
        &self,
        signed_txn: &SignedTransaction,
    ) -> AptosResult<AptosResponse<PendingTransaction>> {
        self.fullnode.submit_transaction(signed_txn).await
    }

    /// Submits and waits for a pre-signed transaction.
    ///
    /// # Errors
    ///
    /// Returns an error if transaction submission fails, the transaction times out waiting
    /// for commitment, the transaction execution fails (`vm_status` indicates failure),
    /// or any HTTP/API errors occur.
    pub async fn submit_and_wait(
        &self,
        signed_txn: &SignedTransaction,
        timeout: Option<Duration>,
    ) -> AptosResult<AptosResponse<serde_json::Value>> {
        self.fullnode.submit_and_wait(signed_txn, timeout).await
    }

    /// Simulates a transaction.
    ///
    /// # Errors
    ///
    /// Returns an error if the transaction cannot be serialized to BCS, the HTTP request fails,
    /// the API returns an error status code, or the response cannot be parsed as JSON.
    ///
    /// Note: [`FullnodeClient::simulate_transaction`] rewrites authenticators for the simulate
    /// endpoint before sending; callers may pass a normally signed transaction.
    pub async fn simulate_transaction(
        &self,
        signed_txn: &SignedTransaction,
    ) -> AptosResult<AptosResponse<Vec<serde_json::Value>>> {
        self.fullnode.simulate_transaction(signed_txn).await
    }

    /// Simulates a transaction and returns a parsed result.
    ///
    /// This method provides a more ergonomic way to simulate transactions
    /// with detailed result parsing.
    ///
    /// # Example
    ///
    /// ```rust,ignore
    /// let result = aptos.simulate(&account, payload).await?;
    /// if result.success() {
    ///     println!("Gas estimate: {}", result.gas_used());
    /// } else {
    ///     println!("Would fail: {}", result.error_message().unwrap_or_default());
    /// }
    /// ```
    ///
    /// # Errors
    ///
    /// Returns an error if building the transaction fails, signing fails, simulation fails,
    /// or the simulation response cannot be parsed.
    pub async fn simulate<A: Account>(
        &self,
        account: &A,
        payload: TransactionPayload,
    ) -> AptosResult<crate::transaction::SimulationResult> {
        use crate::transaction::SignedTransaction;

        let raw_txn = self.build_transaction(account, payload).await?;

        // The simulation endpoint *rejects* valid signatures
        // (it returns 400 "Simulated transactions must not have a valid
        // signature") because its job is gas estimation, not actual
        // execution. We attach the account's real public key (the simulator
        // still uses it to walk the signing-message hash) and a zeroed
        // signature of the appropriate shape for the account's
        // signature scheme.
        let auth = build_zero_signed_authenticator(account)?;
        let signed = SignedTransaction::new(raw_txn, auth);

        let response = self.fullnode.simulate_transaction(&signed).await?;
        crate::transaction::SimulationResult::from_response(response.into_inner())
    }

    /// Simulates a transaction with a pre-built signed transaction.
    ///
    /// For gas estimation options (e.g. `estimate_gas_unit_price`), use
    /// [`simulate_signed_with_options`](Self::simulate_signed_with_options).
    ///
    /// Authenticators are rewritten client-side before the HTTP request (see
    /// [`SignedTransaction::for_simulate_endpoint`]); you do not need to swap in
    /// [`AccountAuthenticator::NoAccountAuthenticator`](crate::transaction::authenticator::AccountAuthenticator::no_account_authenticator)
    /// manually to avoid the fullnode's "must not have a valid signature" error.
    ///
    /// # Errors
    ///
    /// Returns an error if simulation fails or the simulation response cannot be parsed.
    pub async fn simulate_signed(
        &self,
        signed_txn: &SignedTransaction,
    ) -> AptosResult<SimulationResult> {
        let response = self.fullnode.simulate_transaction(signed_txn).await?;
        SimulationResult::from_response(response.into_inner())
    }

    /// Simulates a signed transaction with query options for the node.
    ///
    /// Use this when you need [`SimulateQueryOptions`] (e.g. `estimate_gas_unit_price`,
    /// `estimate_max_gas_amount`). For the common case without options, use
    /// [`simulate_signed`](Self::simulate_signed) instead.
    ///
    /// Like [`simulate_signed`](Self::simulate_signed), this applies
    /// [`SignedTransaction::for_simulate_endpoint`] before calling the fullnode.
    ///
    /// # Errors
    ///
    /// Returns an error if simulation fails or the simulation response cannot be parsed.
    pub async fn simulate_signed_with_options(
        &self,
        signed_txn: &SignedTransaction,
        options: SimulateQueryOptions,
    ) -> AptosResult<SimulationResult> {
        let response = self
            .fullnode
            .simulate_transaction_with_options(signed_txn, Some(options))
            .await?;
        SimulationResult::from_response(response.into_inner())
    }

    /// Simulates a multi-agent transaction without requiring real signatures.
    ///
    /// Builds a simulation-only signed transaction (using
    /// [`crate::transaction::authenticator::AccountAuthenticator::NoAccountAuthenticator`]) and sends it to the
    /// simulate endpoint. Use this to check outcome and gas before collecting
    /// signatures from sender and secondary signers.
    ///
    /// # Example
    ///
    /// ```rust,ignore
    /// let multi_agent = MultiAgentRawTransaction::new(raw_txn, secondary_addresses);
    /// let result = aptos.simulate_multi_agent(&multi_agent, None).await?;
    /// if result.success() {
    ///     println!("Gas: {}", result.gas_used());
    /// }
    /// ```
    ///
    /// # Errors
    ///
    /// Returns an error if the simulate request fails or the response cannot be parsed.
    pub async fn simulate_multi_agent(
        &self,
        multi_agent: &MultiAgentRawTransaction,
        options: impl Into<Option<SimulateQueryOptions>>,
    ) -> AptosResult<SimulationResult> {
        let signed = build_simulation_signed_multi_agent(multi_agent);
        match options.into() {
            None => self.simulate_signed(&signed).await,
            Some(opts) => self.simulate_signed_with_options(&signed, opts).await,
        }
    }

    /// Simulates a fee-payer (sponsored) transaction without requiring real signatures.
    ///
    /// Builds a simulation-only signed transaction (using
    /// [`crate::transaction::authenticator::AccountAuthenticator::NoAccountAuthenticator`]) and sends it to the
    /// simulate endpoint. Use this to check outcome and gas before collecting
    /// signatures from sender, secondary signers, and fee payer.
    ///
    /// # Example
    ///
    /// ```rust,ignore
    /// let fee_payer_txn = FeePayerRawTransaction::new_simple(raw_txn, fee_payer_address);
    /// let result = aptos.simulate_fee_payer(&fee_payer_txn, None).await?;
    /// if result.success() {
    ///     println!("Gas: {}", result.gas_used());
    /// }
    /// ```
    ///
    /// # Errors
    ///
    /// Returns an error if the simulate request fails or the response cannot be parsed.
    pub async fn simulate_fee_payer(
        &self,
        fee_payer_txn: &FeePayerRawTransaction,
        options: impl Into<Option<SimulateQueryOptions>>,
    ) -> AptosResult<SimulationResult> {
        let signed = build_simulation_signed_fee_payer(fee_payer_txn);
        match options.into() {
            None => self.simulate_signed(&signed).await,
            Some(opts) => self.simulate_signed_with_options(&signed, opts).await,
        }
    }

    /// Estimates gas for a transaction by simulating it.
    ///
    /// Returns the estimated gas usage with a 20% safety margin.
    ///
    /// # Example
    ///
    /// ```rust,ignore
    /// let gas = aptos.estimate_gas(&account, payload).await?;
    /// println!("Estimated gas: {}", gas);
    /// ```
    ///
    /// # Errors
    ///
    /// Returns an error if simulation fails or if the simulation indicates the transaction
    /// would fail (returns [`AptosError::SimulationFailed`]).
    pub async fn estimate_gas<A: Account>(
        &self,
        account: &A,
        payload: TransactionPayload,
    ) -> AptosResult<u64> {
        let result = self.simulate(account, payload).await?;
        if result.success() {
            Ok(result.safe_gas_estimate())
        } else {
            Err(AptosError::SimulationFailed(
                result
                    .error_message()
                    .unwrap_or_else(|| result.vm_status().to_string()),
            ))
        }
    }

    /// Simulates and submits a transaction if successful.
    ///
    /// This is a "dry run" approach that first simulates the transaction
    /// to verify it will succeed before actually submitting it.
    ///
    /// # Example
    ///
    /// ```rust,ignore
    /// let result = aptos.simulate_and_submit(&account, payload).await?;
    /// println!("Transaction submitted: {}", result.hash);
    /// ```
    ///
    /// # Errors
    ///
    /// Returns an error if building the transaction fails, signing fails, simulation fails,
    /// the simulation indicates the transaction would fail (returns [`AptosError::SimulationFailed`]),
    /// or transaction submission fails.
    pub async fn simulate_and_submit<A: Account>(
        &self,
        account: &A,
        payload: TransactionPayload,
    ) -> AptosResult<AptosResponse<PendingTransaction>> {
        // First simulate with an intentionally invalid (zeroed) signature;
        // the node rejects real signatures on the simulate endpoint.
        let raw_txn = self.build_transaction(account, payload).await?;
        let sim_auth = build_zero_signed_authenticator(account)?;
        let sim_signed = SignedTransaction::new(raw_txn.clone(), sim_auth);
        let sim_response = self.fullnode.simulate_transaction(&sim_signed).await?;
        let sim_result =
            crate::transaction::SimulationResult::from_response(sim_response.into_inner())?;

        if sim_result.failed() {
            return Err(AptosError::SimulationFailed(
                sim_result
                    .error_message()
                    .unwrap_or_else(|| sim_result.vm_status().to_string()),
            ));
        }

        let signed = crate::transaction::builder::sign_transaction(&raw_txn, account)?;
        self.fullnode.submit_transaction(&signed).await
    }

    /// Simulates, submits, and waits for a transaction.
    ///
    /// Like `simulate_and_submit` but also waits for the transaction to complete.
    ///
    /// # Errors
    ///
    /// Returns an error if building the transaction fails, signing fails, simulation fails,
    /// the simulation indicates the transaction would fail (returns [`AptosError::SimulationFailed`]),
    /// submission fails, the transaction times out waiting for commitment, or the transaction
    /// execution fails.
    pub async fn simulate_submit_and_wait<A: Account>(
        &self,
        account: &A,
        payload: TransactionPayload,
        timeout: Option<Duration>,
    ) -> AptosResult<AptosResponse<serde_json::Value>> {
        // First simulate with an intentionally invalid (zeroed) signature;
        // the node rejects real signatures on the simulate endpoint.
        let raw_txn = self.build_transaction(account, payload).await?;
        let sim_auth = build_zero_signed_authenticator(account)?;
        let sim_signed = SignedTransaction::new(raw_txn.clone(), sim_auth);
        let sim_response = self.fullnode.simulate_transaction(&sim_signed).await?;
        let sim_result =
            crate::transaction::SimulationResult::from_response(sim_response.into_inner())?;

        if sim_result.failed() {
            return Err(AptosError::SimulationFailed(
                sim_result
                    .error_message()
                    .unwrap_or_else(|| sim_result.vm_status().to_string()),
            ));
        }

        let signed = crate::transaction::builder::sign_transaction(&raw_txn, account)?;
        self.fullnode.submit_and_wait(&signed, timeout).await
    }

    // === Transfers ===

    /// Transfers APT from one account to another.
    ///
    /// # Errors
    ///
    /// Returns an error if building the transfer payload fails (e.g., invalid address),
    /// signing fails, submission fails, the transaction times out, or the transaction
    /// execution fails.
    pub async fn transfer_apt<A: Account>(
        &self,
        sender: &A,
        recipient: AccountAddress,
        amount: u64,
    ) -> AptosResult<AptosResponse<serde_json::Value>> {
        let payload = EntryFunction::apt_transfer(recipient, amount)?;
        self.sign_submit_and_wait(sender, payload.into(), None)
            .await
    }

    /// Transfers a coin from one account to another.
    ///
    /// # Errors
    ///
    /// Returns an error if building the transfer payload fails (e.g., invalid type tag or address),
    /// signing fails, submission fails, the transaction times out, or the transaction
    /// execution fails.
    pub async fn transfer_coin<A: Account>(
        &self,
        sender: &A,
        recipient: AccountAddress,
        coin_type: TypeTag,
        amount: u64,
    ) -> AptosResult<AptosResponse<serde_json::Value>> {
        let payload = EntryFunction::coin_transfer(coin_type, recipient, amount)?;
        self.sign_submit_and_wait(sender, payload.into(), None)
            .await
    }

    /// Transfers a fungible asset (FA standard) from one account to another.
    ///
    /// Uses `0x1::primary_fungible_store::transfer`, moving `amount` units of
    /// the asset identified by `metadata` (the address of its
    /// `0x1::fungible_asset::Metadata` object) between the sender's and
    /// recipient's primary stores, creating the recipient's store if needed.
    /// This is the current-standard counterpart to [`transfer_coin`](Self::transfer_coin)
    /// and matches the TypeScript SDK's `transferFungibleAsset`.
    ///
    /// # Errors
    ///
    /// Returns an error if building the transfer payload fails (e.g. invalid
    /// address), signing fails, submission fails, the transaction times out, or
    /// the transaction execution fails.
    pub async fn transfer_fungible_asset<A: Account>(
        &self,
        sender: &A,
        metadata: AccountAddress,
        recipient: AccountAddress,
        amount: u64,
    ) -> AptosResult<AptosResponse<serde_json::Value>> {
        let payload = crate::transaction::InputEntryFunctionData::transfer_fungible_asset(
            metadata, recipient, amount,
        )?;
        self.sign_submit_and_wait(sender, payload, None).await
    }

    // === Objects & Digital Assets ===

    /// Transfers ownership of an object to another address
    /// (`0x1::object::transfer_call`).
    ///
    /// # Errors
    ///
    /// Returns an error if building the payload fails, signing fails, submission
    /// fails, the transaction times out, or execution fails.
    pub async fn transfer_object<A: Account>(
        &self,
        owner: &A,
        object: AccountAddress,
        to: AccountAddress,
    ) -> AptosResult<AptosResponse<serde_json::Value>> {
        let payload = crate::transaction::InputEntryFunctionData::transfer_object(object, to)?;
        self.sign_submit_and_wait(owner, payload, None).await
    }

    /// Transfers a digital asset (NFT) to another address
    /// (`0x1::object::transfer` with the `0x4::token::Token` type), matching the
    /// TypeScript SDK's `transferDigitalAsset`.
    ///
    /// # Errors
    ///
    /// Returns an error if building the payload fails, signing fails, submission
    /// fails, the transaction times out, or execution fails.
    pub async fn transfer_digital_asset<A: Account>(
        &self,
        owner: &A,
        token: AccountAddress,
        to: AccountAddress,
    ) -> AptosResult<AptosResponse<serde_json::Value>> {
        let payload =
            crate::transaction::InputEntryFunctionData::transfer_digital_asset(token, to)?;
        self.sign_submit_and_wait(owner, payload, None).await
    }

    // === Authentication key rotation ===

    /// Rotates `current`'s authentication key to `new_account`'s key.
    ///
    /// Builds and signs a [`RotationProofChallenge`](crate::account::RotationProofChallenge)
    /// with both keys (proving control of the current account and ownership of
    /// the new key), submits `0x1::account::rotate_authentication_key`, and waits
    /// for it to commit. The account address is unchanged; only its
    /// authentication key changes, so `new_account` must sign subsequent
    /// transactions from this address.
    ///
    /// The transaction is sent (and signed) by `current`, using the same
    /// sequence number embedded in the challenge.
    ///
    /// # Errors
    ///
    /// Returns an error if fetching the sequence number, gas price, or chain ID
    /// fails; if either challenge signature cannot be produced; if the payload or
    /// transaction cannot be built; or if submission/execution fails.
    pub async fn rotate_auth_key<A: Account, B: Account>(
        &self,
        current: &A,
        new_account: &B,
        timeout: Option<Duration>,
    ) -> AptosResult<AptosResponse<serde_json::Value>> {
        // The challenge's sequence number MUST match the transaction's, so fetch
        // it once and reuse it for both.
        let sequence_number = self.get_sequence_number(current.address()).await?;
        let payload =
            crate::account::build_rotate_auth_key_payload(current, new_account, sequence_number)?;

        let (gas_estimation, chain_id) =
            tokio::join!(self.fullnode.estimate_gas_price(), self.ensure_chain_id());
        let gas_estimation = gas_estimation?;
        let chain_id = chain_id?;

        let raw_txn = TransactionBuilder::new()
            .sender(current.address())
            .sequence_number(sequence_number)
            .payload(payload)
            .gas_unit_price(gas_estimation.data.recommended())
            .chain_id(chain_id)
            .expiration_from_now(600)
            .build()?;
        let signed = crate::transaction::builder::sign_transaction(&raw_txn, current)?;
        self.fullnode.submit_and_wait(&signed, timeout).await
    }

    // === Tables ===

    /// Reads an item from a Move table by its key.
    ///
    /// Thin wrapper over [`FullnodeClient::get_table_item`] returning the stored
    /// value directly. See that method for the meaning of `handle`, `key_type`,
    /// `value_type`, and `key`.
    ///
    /// # Errors
    ///
    /// Returns an error if the request fails, the API returns an error status
    /// code (including 404 when the key is absent), or the response cannot be
    /// parsed as JSON.
    pub async fn get_table_item(
        &self,
        handle: &str,
        key_type: &str,
        value_type: &str,
        key: serde_json::Value,
    ) -> AptosResult<serde_json::Value> {
        let response = self
            .fullnode
            .get_table_item(handle, key_type, value_type, key)
            .await?;
        Ok(response.into_inner())
    }

    // === View Functions ===

    /// Calls a view function using JSON encoding.
    ///
    /// For lossless serialization of large integers, use [`view_bcs`](Self::view_bcs) instead.
    ///
    /// # Errors
    ///
    /// Returns an error if the HTTP request fails, the API returns an error status code,
    /// or the response cannot be parsed as JSON.
    pub async fn view(
        &self,
        function: &str,
        type_args: Vec<String>,
        args: Vec<serde_json::Value>,
    ) -> AptosResult<Vec<serde_json::Value>> {
        let response = self.fullnode.view(function, type_args, args).await?;
        Ok(response.into_inner())
    }

    /// Calls a view function using BCS encoding for both inputs and outputs.
    ///
    /// This method provides lossless serialization by using BCS (Binary Canonical Serialization)
    /// instead of JSON, which is important for large integers (u128, u256) and other types
    /// where JSON can lose precision.
    ///
    /// # Type Parameter
    ///
    /// * `T` - The expected return type. Must implement `serde::de::DeserializeOwned`.
    ///   Use the type itself for a function with one return value, a tuple such as
    ///   `(u64, bool)` for one with several, and `()` for one with none.
    ///
    /// # Arguments
    ///
    /// * `function` - The fully qualified function name (e.g., `0x1::coin::balance`)
    /// * `type_args` - Type arguments as strings (e.g., `0x1::aptos_coin::AptosCoin`)
    /// * `args` - Pre-serialized BCS arguments as byte vectors
    ///
    /// # Example
    ///
    /// ```rust,ignore
    /// use aptos_sdk::{Aptos, AptosConfig, AccountAddress};
    ///
    /// let aptos = Aptos::new(AptosConfig::testnet())?;
    /// let owner = AccountAddress::from_hex("0x1")?;
    ///
    /// // BCS-encode the argument
    /// let args = vec![aptos_bcs::to_bytes(&owner)?];
    ///
    /// // Call view function with typed return
    /// let balance: u64 = aptos.view_bcs(
    ///     "0x1::coin::balance",
    ///     vec!["0x1::aptos_coin::AptosCoin".to_string()],
    ///     args,
    /// ).await?;
    /// ```
    ///
    /// # Errors
    ///
    /// Returns an error if the HTTP request fails, the API returns an error status code,
    /// or the BCS deserialization fails.
    pub async fn view_bcs<T: serde::de::DeserializeOwned>(
        &self,
        function: &str,
        type_args: Vec<String>,
        args: Vec<Vec<u8>>,
    ) -> AptosResult<T> {
        let response = self.fullnode.view_bcs(function, type_args, args).await?;
        crate::api::decode_view_bcs(&response.into_inner())
    }

    /// Calls a view function with BCS inputs and returns raw BCS bytes.
    ///
    /// Use this when you need to manually deserialize the response or when
    /// the return type is complex or dynamic.
    ///
    /// The bytes are the response exactly as the node sent it: the number of return
    /// values as a ULEB128 integer, followed by the BCS encoding of each value. Skip
    /// the count yourself or use [`decode_view_bcs`](crate::api::decode_view_bcs).
    ///
    /// # Errors
    ///
    /// Returns an error if a type argument is malformed, the HTTP request fails, or the
    /// API returns an error status code.
    pub async fn view_bcs_raw(
        &self,
        function: &str,
        type_args: Vec<String>,
        args: Vec<Vec<u8>>,
    ) -> AptosResult<Vec<u8>> {
        let response = self.fullnode.view_bcs(function, type_args, args).await?;
        Ok(response.into_inner())
    }

    // === Faucet ===

    /// Funds an account using the faucet.
    ///
    /// This method waits for the faucet transactions to be confirmed before returning.
    ///
    /// Some Aptos faucets (notably devnet) cap the amount delivered per request to a
    /// fixed value (typically 1 APT / 100,000,000 octas) regardless of the requested
    /// amount. This method automatically issues additional faucet requests, up to a
    /// reasonable limit, until the account's balance has been topped up by at least
    /// `amount` octas. The returned vector contains the transaction hashes from every
    /// underlying faucet call.
    ///
    /// # Errors
    ///
    /// Returns an error if the faucet feature is not enabled, the faucet request fails
    /// (e.g., rate limiting 429, server error 500), waiting for transaction confirmation
    /// times out, any HTTP/API errors occur, or if the requested amount cannot be
    /// delivered after several attempts.
    #[cfg(feature = "faucet")]
    pub async fn fund_account(
        &self,
        address: AccountAddress,
        amount: u64,
    ) -> AptosResult<Vec<String>> {
        // Hard-cap on how many faucet calls we'll make to satisfy a single
        // `fund_account` request. This prevents unbounded faucet usage if the
        // faucet is silently dropping requests.
        const MAX_FAUCET_ATTEMPTS: u32 = 16;

        let faucet = self
            .faucet
            .as_ref()
            .ok_or_else(|| AptosError::FeatureNotEnabled("faucet".into()))?;

        // Snapshot the starting balance (0 if the account doesn't yet exist).
        let starting_balance = self.get_balance(address).await.unwrap_or(0);
        let target_balance = starting_balance.saturating_add(amount);

        let mut all_hashes: Vec<String> = Vec::new();
        let mut current_balance = starting_balance;
        let mut attempts = 0u32;

        while current_balance < target_balance && attempts < MAX_FAUCET_ATTEMPTS {
            attempts += 1;
            let still_needed = target_balance.saturating_sub(current_balance);
            let txn_hashes = faucet.fund(address, still_needed).await?;

            // Parse hashes for waiting on confirmation.
            let hashes: Vec<HashValue> = txn_hashes
                .iter()
                .filter_map(|hash_str| {
                    let hash_str_clean = hash_str.strip_prefix("0x").unwrap_or(hash_str);
                    HashValue::from_hex(hash_str_clean).ok()
                })
                .collect();

            // Wait for all faucet transactions in this batch to be confirmed in parallel.
            let wait_futures: Vec<_> = hashes
                .iter()
                .map(|hash| {
                    self.fullnode
                        .wait_for_transaction(hash, Some(Duration::from_mins(1)))
                })
                .collect();
            let results = futures::future::join_all(wait_futures).await;
            for result in results {
                result?;
            }

            all_hashes.extend(txn_hashes);

            // Re-read balance; if it didn't move, the faucet isn't going to help.
            let new_balance = self.get_balance(address).await.unwrap_or(current_balance);
            if new_balance <= current_balance {
                return Err(AptosError::api(
                    400,
                    format!(
                        "faucet returned successful response but balance did not increase (\
                         attempts={attempts}, balance={new_balance}, requested top-up={amount})"
                    ),
                ));
            }
            current_balance = new_balance;
        }

        if current_balance < target_balance {
            return Err(AptosError::api(
                429,
                format!(
                    "faucet could not deliver {amount} octas in {attempts} attempts \
                     (starting balance={starting_balance}, current balance={current_balance})"
                ),
            ));
        }

        Ok(all_hashes)
    }

    #[cfg(all(feature = "faucet", feature = "ed25519"))]
    /// Creates a funded account.
    ///
    /// # Errors
    ///
    /// Returns an error if funding the account fails (see [`Self::fund_account`] for details).
    pub async fn create_funded_account(
        &self,
        amount: u64,
    ) -> AptosResult<crate::account::Ed25519Account> {
        let account = crate::account::Ed25519Account::generate();
        self.fund_account(account.address(), amount).await?;
        Ok(account)
    }

    // === Transaction Batching ===

    /// Returns a batch operations helper for submitting multiple transactions.
    ///
    /// # Example
    ///
    /// ```rust,ignore
    /// let aptos = Aptos::testnet()?;
    ///
    /// // Build and submit batch of transfers
    /// let payloads = vec![
    ///     EntryFunction::apt_transfer(addr1, 1000)?.into(),
    ///     EntryFunction::apt_transfer(addr2, 2000)?.into(),
    ///     EntryFunction::apt_transfer(addr3, 3000)?.into(),
    /// ];
    ///
    /// let results = aptos.batch().submit_and_wait(&sender, payloads, None).await?;
    /// ```
    pub fn batch(&self) -> crate::transaction::BatchOperations<'_> {
        crate::transaction::BatchOperations::new(&self.fullnode, &self.chain_id)
    }

    /// Submits multiple transactions in parallel.
    ///
    /// This is a convenience method that builds, signs, and submits
    /// multiple transactions at once.
    ///
    /// # Arguments
    ///
    /// * `account` - The account to sign with
    /// * `payloads` - The transaction payloads to submit
    ///
    /// # Returns
    ///
    /// Results for each transaction in the batch.
    ///
    /// # Errors
    ///
    /// Returns an error if building any transaction fails, signing fails, or submission fails
    /// for any transaction in the batch.
    pub async fn submit_batch<A: Account>(
        &self,
        account: &A,
        payloads: Vec<TransactionPayload>,
    ) -> AptosResult<Vec<crate::transaction::BatchTransactionResult>> {
        self.batch().submit(account, payloads).await
    }

    /// Submits multiple transactions and waits for all to complete.
    ///
    /// # Arguments
    ///
    /// * `account` - The account to sign with
    /// * `payloads` - The transaction payloads to submit
    /// * `timeout` - Optional timeout for waiting
    ///
    /// # Returns
    ///
    /// Results for each transaction in the batch.
    ///
    /// # Errors
    ///
    /// Returns an error if building or signing any transaction fails. Whether each
    /// transaction was submitted, committed, and successful is in its result; see
    /// [`SignedTransactionBatch::submit_and_wait_all`](crate::transaction::SignedTransactionBatch::submit_and_wait_all).
    pub async fn submit_batch_and_wait<A: Account>(
        &self,
        account: &A,
        payloads: Vec<TransactionPayload>,
        timeout: Option<Duration>,
    ) -> AptosResult<Vec<crate::transaction::BatchTransactionResult>> {
        self.batch()
            .submit_and_wait(account, payloads, timeout)
            .await
    }

    /// Transfers APT to multiple recipients in a batch.
    ///
    /// # Arguments
    ///
    /// * `sender` - The sending account
    /// * `transfers` - List of (recipient, amount) pairs
    ///
    /// # Example
    ///
    /// ```rust,ignore
    /// let results = aptos.batch_transfer_apt(&sender, vec![
    ///     (addr1, 1_000_000),  // 0.01 APT
    ///     (addr2, 2_000_000),  // 0.02 APT
    ///     (addr3, 3_000_000),  // 0.03 APT
    /// ]).await?;
    /// ```
    ///
    /// # Errors
    ///
    /// Returns an error if building any transfer payload fails or signing fails. The
    /// outcome of each transfer is in its result; see
    /// [`SignedTransactionBatch::submit_and_wait_all`](crate::transaction::SignedTransactionBatch::submit_and_wait_all).
    pub async fn batch_transfer_apt<A: Account>(
        &self,
        sender: &A,
        transfers: Vec<(AccountAddress, u64)>,
    ) -> AptosResult<Vec<crate::transaction::BatchTransactionResult>> {
        self.batch().transfer_apt(sender, transfers).await
    }
}

// The simulation helpers below back `Aptos::simulate` and friends. They are
// deliberately *not* gated on any signature-scheme feature: they only build
// zeroed authenticators from the account's public-key bytes, so e.g. an
// SLH-DSA-only build (`--no-default-features --features slh-dsa-sha2-128s`)
// can still simulate.

// Backticks on every identifier in this module-internal doc comment keep
// `clippy::doc_markdown` happy and make the rendering clearer too.

/// Builds a [`TransactionAuthenticator`] containing the account's real
/// public key paired with an **all-zero** signature of the correct shape
/// for the account's signature scheme.
///
/// Used by [`Aptos::simulate`] / [`Aptos::estimate_gas`]: the on-chain
/// simulation endpoint rejects transactions carrying a valid signature
/// (it is a gas-estimation tool, not an execution tool) but it does need
/// to walk the signing-message hash to estimate gas correctly. A
/// well-shaped zero-signed authenticator is exactly what it expects.
///
/// Supported schemes (everything the SDK can already produce signatures for):
/// * `ED25519_SCHEME` -- `Ed25519` 32-byte pubkey + 64-byte zero signature.
/// * `MULTI_ED25519_SCHEME` -- `MultiEd25519` pubkey/signature wrapped as
///   `TransactionAuthenticator::MultiEd25519`; signature is `64 * t` zero
///   bytes plus a 4-byte bitmap with bits `0..t` set, where `t` is the
///   account's threshold (recovered from the pubkey's last byte).
/// * `SINGLE_KEY_SCHEME` -- Wraps any single-key account (`Ed25519SingleKey`,
///   `Secp256k1`, `Secp256r1`, `WebAuthn`, `SlhDsaSha2_128s`, `MlDsa44`) by
///   emitting a zeroed `AnySignature` whose variant tag matches the account's
///   pubkey variant.
/// * `MULTI_KEY_SCHEME` -- Wraps a `MultiKey` account by emitting a zeroed
///   `MultiKeySignature` for the `threshold` pubkeys with the smallest
///   placeholder signature size (classical < ML-DSA-44 < SLH-DSA, tie-breaking
///   by ascending index), ordered by ascending index with matching bitmap bits.
fn build_zero_signed_authenticator<A: Account>(
    account: &A,
) -> AptosResult<crate::transaction::TransactionAuthenticator> {
    use crate::crypto::{
        ED25519_SCHEME, MULTI_ED25519_SCHEME, MULTI_KEY_SCHEME, SINGLE_KEY_SCHEME,
    };
    use crate::transaction::TransactionAuthenticator;
    use crate::transaction::authenticator::{
        AccountAuthenticator, Ed25519PublicKey, Ed25519Signature,
    };

    let pubkey_bytes = account.public_key_bytes();
    let scheme = account.signature_scheme();

    match scheme {
        // Single Ed25519: 32-byte pubkey, 64-byte zero signature, top-level
        // TransactionAuthenticator::Ed25519 variant.
        s if s == ED25519_SCHEME => {
            let pubkey_arr: [u8; 32] = pubkey_bytes.as_slice().try_into().map_err(|_| {
                crate::error::AptosError::transaction(
                    "simulate(): Ed25519 account exposed a non-32-byte public key",
                )
            })?;
            Ok(TransactionAuthenticator::Ed25519 {
                public_key: Ed25519PublicKey(pubkey_arr),
                signature: Ed25519Signature([0u8; 64]),
            })
        }

        // MultiEd25519: the pubkey blob is `pk_0 || pk_1 || ... || pk_{n-1} || threshold`
        // where each `pk_i` is 32 bytes. We can recover `n` and `t`, then emit
        // `t` zero signatures plus a bitmap with bits 0..t set (MSB-first
        // ordering, matching `MultiEd25519Signature::new`).
        s if s == MULTI_ED25519_SCHEME => {
            const PK_LEN: usize = 32;
            const SIG_LEN: usize = 64;
            if pubkey_bytes.is_empty() || !(pubkey_bytes.len() - 1).is_multiple_of(PK_LEN) {
                return Err(crate::error::AptosError::transaction(
                    "simulate(): MultiEd25519 public_key_bytes has invalid length",
                ));
            }
            let threshold = *pubkey_bytes.last().unwrap() as usize;
            if threshold == 0 {
                return Err(crate::error::AptosError::transaction(
                    "simulate(): MultiEd25519 threshold cannot be zero",
                ));
            }
            // MSB-first bitmap, threshold bits set starting at index 0.
            let mut bitmap = [0u8; 4];
            for i in 0..threshold {
                let byte = i / 8;
                let bit = i % 8;
                bitmap[byte] |= 0b1000_0000_u8 >> bit;
            }
            let mut signature = Vec::with_capacity(threshold * SIG_LEN + 4);
            signature.extend(std::iter::repeat_n(0u8, threshold * SIG_LEN));
            signature.extend_from_slice(&bitmap);
            Ok(TransactionAuthenticator::MultiEd25519 {
                public_key: pubkey_bytes,
                signature,
            })
        }

        // SingleKey: pubkey is already `BCS(AnyPublicKey)` (variant + ULEB128(len) + bytes).
        // We mirror the variant tag in a matching zero AnySignature and wrap
        // in a SingleSender top-level TransactionAuthenticator.
        s if s == SINGLE_KEY_SCHEME => {
            let zero_sig = zero_any_signature_for_pubkey(&pubkey_bytes).ok_or_else(|| {
                crate::error::AptosError::transaction(
                    "simulate(): unsupported AnyPublicKey variant in SingleKey account",
                )
            })?;
            Ok(TransactionAuthenticator::single_sender(
                AccountAuthenticator::single_key(pubkey_bytes, zero_sig),
            ))
        }

        // MultiKey: pubkey is `num_keys || (variant || ULEB128(len) || bytes) * n || threshold`.
        // Emit a zeroed MultiKeySignature for the `threshold` keys with the
        // smallest placeholder signature size (classical < ML-DSA-44 < SLH-DSA,
        // tie-breaking by ascending index), ordered by ascending key index,
        // matching `MultiKeyAccount::default_signing_keys()`, plus the BCS
        // BitVec length prefix and a bitmap with those exact index bits set
        // (MSB-first).
        s if s == MULTI_KEY_SCHEME => {
            let (variants, threshold) = parse_multi_key_pubkey(&pubkey_bytes)?;
            let num_keys = variants.len();
            if threshold == 0 || (threshold as usize) > num_keys || num_keys > 32 {
                return Err(crate::error::AptosError::transaction(
                    "simulate(): invalid MultiKey threshold",
                ));
            }
            let mut chosen: Vec<(usize, u8)> = variants.into_iter().enumerate().collect();
            chosen.sort_by_key(|&(i, variant)| {
                (zero_any_signature_len(variant).unwrap_or(usize::MAX), i)
            });
            chosen.truncate(threshold as usize);
            chosen.sort_by_key(|&(i, _)| i);

            let bitmap_len = num_keys.div_ceil(8).max(1);
            let total_sig_bytes: usize = chosen
                .iter()
                .map(|&(_, variant)| zero_any_signature_len(variant).unwrap_or(0))
                .sum();
            let mut sig_bytes = Vec::with_capacity(1 + total_sig_bytes + 1 + bitmap_len);
            sig_bytes.push(threshold); // ULEB128(num_sigs); fits in 1 byte for n <= 32.
            let mut bitmap = [0u8; 4];
            for (i, variant) in chosen {
                let zero_sig = zero_any_signature_for_variant(variant).ok_or_else(|| {
                    crate::error::AptosError::transaction(
                        "simulate(): unsupported AnyPublicKey variant in MultiKey account",
                    )
                })?;
                sig_bytes.extend_from_slice(&zero_sig);
                let byte = i / 8;
                let bit = i % 8;
                bitmap[byte] |= 0b1000_0000_u8 >> bit;
            }
            // Canonical BitVec length prefix + bitmap bytes (MSB-first), matching
            // `MultiKeySignature::new_for_num_keys`.
            #[allow(clippy::cast_possible_truncation)] // num_keys <= 32 => bitmap_len <= 4
            sig_bytes.push(bitmap_len as u8);
            sig_bytes.extend_from_slice(&bitmap[..bitmap_len]);
            Ok(TransactionAuthenticator::single_sender(
                AccountAuthenticator::multi_key(pubkey_bytes, sig_bytes),
            ))
        }

        _ => Err(crate::error::AptosError::transaction(format!(
            "simulate(): unsupported signature scheme {scheme}; \
             use simulate_signed() with a hand-built zero-signed transaction"
        ))),
    }
}

/// Builds a BCS-encoded zero `AnySignature` whose variant tag matches the
/// `AnyPublicKey` carried by the given `SingleKey` pubkey blob. Returns
/// `None` for unknown variants.
fn zero_any_signature_for_pubkey(any_public_key_bcs: &[u8]) -> Option<Vec<u8>> {
    let variant = *any_public_key_bcs.first()?;
    zero_any_signature_for_variant(variant)
}

/// BCS byte length of an `AnySignature` for the given `AnyPublicKey` variant tag,
/// used to pick the same signers as `MultiKeyAccount`. For secp256r1 (2) this is a
/// lower bound, as it is there.
fn zero_any_signature_len(variant: u8) -> Option<usize> {
    match variant {
        0..=2 => Some(1 + 1 + 64),
        5 => Some(1 + 2 + 7856),
        6 => Some(1 + 2 + 2420),
        _ => None,
    }
}

/// Builds a BCS-encoded zero `AnySignature` for the given variant tag.
fn zero_any_signature_for_variant(variant: u8) -> Option<Vec<u8>> {
    match variant {
        // A secp256r1 key pairs with AnySignature::WebAuthn, a struct the node
        // has to be able to parse. Only its signature is zero.
        2 => {
            let mut out = vec![2];
            out.extend(crate::crypto::webauthn::placeholder_assertion());
            Some(out)
        }
        0..=1 => {
            let mut out = Vec::with_capacity(1 + 1 + 64);
            out.push(variant);
            out.push(64);
            out.extend(std::iter::repeat_n(0u8, 64));
            Some(out)
        }
        // AnyPublicKey::SlhDsa_Sha2_128s (5) pairs with
        // AnySignature::SlhDsa_Sha2_128s (4) and a 7,856-byte zero payload.
        5 => {
            let mut out = Vec::with_capacity(1 + 2 + 7856);
            out.push(4);
            out.extend_from_slice(&[0xB0, 0x3D]); // ULEB128(7856)
            out.extend(std::iter::repeat_n(0u8, 7856));
            Some(out)
        }
        // AnyPublicKey::MlDsa44 (6) pairs with
        // AnySignature::MlDsa44 (5) and a 2,420-byte zero payload.
        6 => {
            let mut out = Vec::with_capacity(1 + 2 + 2420);
            out.push(5);
            out.extend_from_slice(&[0xF4, 0x12]); // ULEB128(2420)
            out.extend(std::iter::repeat_n(0u8, 2420));
            Some(out)
        }
        _ => None,
    }
}

/// Parses a `BCS(MultiKeyPublicKey)` blob into its variant tags and threshold.
///
/// Wire layout: `num_keys || (variant || ULEB128(len) || bytes) * n || threshold`.
fn parse_multi_key_pubkey(bytes: &[u8]) -> AptosResult<(Vec<u8>, u8)> {
    if bytes.is_empty() {
        return Err(crate::error::AptosError::transaction(
            "simulate(): MultiKey public_key_bytes is empty",
        ));
    }
    let num_keys = bytes[0] as usize;
    let mut offset = 1;
    let mut variants = Vec::with_capacity(num_keys);
    for _ in 0..num_keys {
        if offset >= bytes.len() {
            return Err(crate::error::AptosError::transaction(
                "simulate(): MultiKey public_key truncated at variant tag",
            ));
        }
        let variant = bytes[offset];
        variants.push(variant);
        offset += 1;
        // ULEB128(len)
        let (len, len_bytes) = decode_uleb128_internal(&bytes[offset..])?;
        offset += len_bytes;
        offset = offset.checked_add(len).ok_or_else(|| {
            crate::error::AptosError::transaction("simulate(): MultiKey public_key overflow")
        })?;
        if offset > bytes.len() {
            return Err(crate::error::AptosError::transaction(
                "simulate(): MultiKey public_key truncated at key bytes",
            ));
        }
    }
    if offset >= bytes.len() {
        return Err(crate::error::AptosError::transaction(
            "simulate(): MultiKey public_key missing threshold byte",
        ));
    }
    let threshold = bytes[offset];
    Ok((variants, threshold))
}

/// Minimal ULEB128 decoder local to the simulation helper.
fn decode_uleb128_internal(bytes: &[u8]) -> AptosResult<(usize, usize)> {
    let mut value: usize = 0;
    let mut shift = 0;
    for (i, &b) in bytes.iter().enumerate() {
        value |= ((b & 0x7F) as usize) << shift;
        if (b & 0x80) == 0 {
            return Ok((value, i + 1));
        }
        shift += 7;
        if shift >= 64 {
            break;
        }
    }
    Err(crate::error::AptosError::transaction(
        "simulate(): malformed ULEB128 in public key",
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::transaction::authenticator::{
        Ed25519PublicKey, Ed25519Signature, TransactionAuthenticator,
    };
    use crate::transaction::payload::{EntryFunction, TransactionPayload};
    use crate::transaction::simulation::SimulateQueryOptions;
    use crate::transaction::types::{
        FeePayerRawTransaction, MultiAgentRawTransaction, RawTransaction, SignedTransaction,
    };
    use crate::types::ChainId;
    use wiremock::{
        Mock, MockServer, ResponseTemplate,
        matchers::{method, path, path_regex},
    };

    #[test]
    fn test_aptos_client_creation() {
        let aptos = Aptos::testnet();
        assert!(aptos.is_ok());
    }

    #[test]
    fn test_chain_id() {
        let aptos = Aptos::testnet().unwrap();
        assert_eq!(aptos.chain_id(), ChainId::testnet());

        let aptos = Aptos::mainnet().unwrap();
        assert_eq!(aptos.chain_id(), ChainId::mainnet());
    }

    #[test]
    fn test_ans_accessor() {
        // ans() returns a client bound to this client's network; mainnet has a
        // built-in router contract address, so resolution succeeds.
        let aptos = Aptos::mainnet().unwrap();
        assert!(aptos.ans().router_address().is_ok());
    }

    fn create_mock_aptos(server: &MockServer) -> Aptos {
        let url = format!("{}/v1", server.uri());
        let config = AptosConfig::custom(&url).unwrap().without_retry();
        Aptos::new(config).unwrap()
    }

    fn create_minimal_signed_transaction() -> SignedTransaction {
        let raw = RawTransaction::new(
            AccountAddress::ONE,
            0,
            TransactionPayload::EntryFunction(
                EntryFunction::apt_transfer(AccountAddress::ONE, 0).unwrap(),
            ),
            100_000,
            100,
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_secs()
                .saturating_add(600),
            ChainId::testnet(),
        );
        SignedTransaction::new(
            raw,
            TransactionAuthenticator::Ed25519 {
                public_key: Ed25519PublicKey([0u8; 32]),
                signature: Ed25519Signature([0u8; 64]),
            },
        )
    }

    fn simulate_response_json() -> serde_json::Value {
        serde_json::json!([{
            "success": true,
            "vm_status": "Executed successfully",
            "gas_used": "1500",
            "max_gas_amount": "200000",
            "gas_unit_price": "100",
            "hash": "0xabc",
            "changes": [],
            "events": []
        }])
    }

    #[tokio::test]
    async fn test_get_sequence_number() {
        let server = MockServer::start().await;

        Mock::given(method("GET"))
            .and(path_regex(r"/v1/accounts/0x[0-9a-f]+"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "sequence_number": "42",
                "authentication_key": "0x0000000000000000000000000000000000000000000000000000000000000001"
            })))
            .expect(1)
            .mount(&server)
            .await;

        let aptos = create_mock_aptos(&server);
        let seq = aptos
            .get_sequence_number(AccountAddress::ONE)
            .await
            .unwrap();
        assert_eq!(seq, 42);
    }

    #[tokio::test]
    async fn test_get_balance() {
        let server = MockServer::start().await;

        // get_balance now uses view function instead of CoinStore resource
        Mock::given(method("POST"))
            .and(path("/v1/view"))
            .respond_with(
                ResponseTemplate::new(200).set_body_json(serde_json::json!(["5000000000"])),
            )
            .expect(1)
            .mount(&server)
            .await;

        let aptos = create_mock_aptos(&server);
        let balance = aptos.get_balance(AccountAddress::ONE).await.unwrap();
        assert_eq!(balance, 5_000_000_000);
    }

    #[tokio::test]
    async fn test_get_resources_via_fullnode() {
        let server = MockServer::start().await;

        Mock::given(method("GET"))
            .and(path_regex(r"/v1/accounts/0x[0-9a-f]+/resources"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!([
                {"type": "0x1::account::Account", "data": {}},
                {"type": "0x1::coin::CoinStore<0x1::aptos_coin::AptosCoin>", "data": {}}
            ])))
            .expect(1)
            .mount(&server)
            .await;

        let aptos = create_mock_aptos(&server);
        let resources = aptos
            .fullnode()
            .get_account_resources(AccountAddress::ONE)
            .await
            .unwrap();
        assert_eq!(resources.data.len(), 2);
    }

    #[tokio::test]
    async fn test_ledger_info() {
        let server = MockServer::start().await;

        Mock::given(method("GET"))
            .and(path("/v1"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "chain_id": 2,
                "epoch": "100",
                "ledger_version": "12345",
                "oldest_ledger_version": "0",
                "ledger_timestamp": "1000000",
                "node_role": "full_node",
                "oldest_block_height": "0",
                "block_height": "5000"
            })))
            .expect(1)
            .mount(&server)
            .await;

        let aptos = create_mock_aptos(&server);
        let info = aptos.ledger_info().await.unwrap();
        assert_eq!(info.version().unwrap(), 12345);
    }

    #[tokio::test]
    async fn test_config_builder() {
        let config = AptosConfig::testnet().with_timeout(Duration::from_mins(1));

        let aptos = Aptos::new(config).unwrap();
        assert_eq!(aptos.chain_id(), ChainId::testnet());
    }

    #[tokio::test]
    async fn test_fullnode_accessor() {
        let server = MockServer::start().await;
        let aptos = create_mock_aptos(&server);

        // Can access fullnode client directly
        let fullnode = aptos.fullnode();
        assert!(fullnode.base_url().as_str().contains(&server.uri()));
    }

    #[cfg(feature = "ed25519")]
    #[tokio::test]
    async fn test_build_transaction() {
        let server = MockServer::start().await;

        // Mock for getting account
        Mock::given(method("GET"))
            .and(path_regex(r"/v1/accounts/0x[0-9a-f]+"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "sequence_number": "0",
                "authentication_key": "0x0000000000000000000000000000000000000000000000000000000000000001"
            })))
            .expect(1)
            .mount(&server)
            .await;

        // Mock for gas price
        Mock::given(method("GET"))
            .and(path("/v1/estimate_gas_price"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "gas_estimate": 100
            })))
            .expect(1)
            .mount(&server)
            .await;

        // Mock for ledger info (needed for chain_id resolution on custom networks)
        Mock::given(method("GET"))
            .and(path("/v1"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "chain_id": 4,
                "epoch": "1",
                "ledger_version": "100",
                "oldest_ledger_version": "0",
                "ledger_timestamp": "1000000",
                "node_role": "full_node",
                "oldest_block_height": "0",
                "block_height": "50"
            })))
            .expect(1)
            .mount(&server)
            .await;

        let aptos = create_mock_aptos(&server);
        let account = crate::account::Ed25519Account::generate();
        let recipient = AccountAddress::from_hex("0x123").unwrap();
        let payload = crate::transaction::EntryFunction::apt_transfer(recipient, 1000).unwrap();

        let raw_txn = aptos
            .build_transaction(&account, payload.into())
            .await
            .unwrap();
        assert_eq!(raw_txn.sender, account.address());
        assert_eq!(raw_txn.sequence_number, 0);
    }

    #[cfg(feature = "indexer")]
    #[tokio::test]
    async fn test_indexer_accessor() {
        let aptos = Aptos::testnet().unwrap();
        let indexer = aptos.indexer();
        assert!(indexer.is_some());
    }

    #[tokio::test]
    async fn test_account_exists_true() {
        let server = MockServer::start().await;

        Mock::given(method("GET"))
            .and(path_regex(r"^/v1/accounts/0x[0-9a-f]+$"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "sequence_number": "10",
                "authentication_key": "0x0000000000000000000000000000000000000000000000000000000000000001"
            })))
            .expect(1)
            .mount(&server)
            .await;

        let aptos = create_mock_aptos(&server);
        let exists = aptos.account_exists(AccountAddress::ONE).await.unwrap();
        assert!(exists);
    }

    #[tokio::test]
    async fn test_account_exists_false() {
        let server = MockServer::start().await;

        Mock::given(method("GET"))
            .and(path_regex(r"^/v1/accounts/0x[0-9a-f]+$"))
            .respond_with(ResponseTemplate::new(404).set_body_json(serde_json::json!({
                "message": "Account not found",
                "error_code": "account_not_found"
            })))
            .expect(1)
            .mount(&server)
            .await;

        let aptos = create_mock_aptos(&server);
        let exists = aptos.account_exists(AccountAddress::ONE).await.unwrap();
        assert!(!exists);
    }

    #[tokio::test]
    async fn test_view_function() {
        let server = MockServer::start().await;

        Mock::given(method("POST"))
            .and(path("/v1/view"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!(["1000000"])))
            .expect(1)
            .mount(&server)
            .await;

        let aptos = create_mock_aptos(&server);
        let result: Vec<serde_json::Value> = aptos
            .view(
                "0x1::coin::balance",
                vec!["0x1::aptos_coin::AptosCoin".to_string()],
                vec![serde_json::json!("0x1")],
            )
            .await
            .unwrap();

        assert_eq!(result.len(), 1);
        assert_eq!(result[0].as_str().unwrap(), "1000000");
    }

    #[tokio::test]
    async fn test_chain_id_from_config() {
        let aptos = Aptos::mainnet().unwrap();
        assert_eq!(aptos.chain_id(), ChainId::mainnet());

        // Devnet's chain ID is intentionally reported as 0 (unknown) at
        // construction time -- the value is reset whenever devnet itself
        // is reset, so any hardcoded value would go stale. The Aptos client
        // populates the live chain ID lazily via `ensure_chain_id`, which is
        // exercised on the network and not in this offline unit test.
        let aptos = Aptos::devnet().unwrap();
        assert_eq!(aptos.chain_id(), ChainId::new(0));
    }

    #[tokio::test]
    async fn test_custom_config() {
        let server = MockServer::start().await;
        let url = format!("{}/v1", server.uri());
        let config = AptosConfig::custom(&url).unwrap();
        let aptos = Aptos::new(config).unwrap();

        // Custom config should have unknown chain ID
        assert_eq!(aptos.chain_id(), ChainId::new(0));
    }

    // ---------------------------------------------------------------
    // build_zero_signed_authenticator: cover every signature scheme
    // the SDK can sign for and confirm the helper does NOT fall back to
    // the Ed25519 path for non-Ed25519 accounts. This was the subject
    // of a Copilot review comment and now has explicit regression
    // coverage.
    // ---------------------------------------------------------------

    #[cfg(feature = "ed25519")]
    #[test]
    fn test_zero_signed_authenticator_ed25519() {
        use crate::account::Ed25519Account;
        use crate::transaction::TransactionAuthenticator;

        let account = Ed25519Account::generate();
        let auth = super::build_zero_signed_authenticator(&account).unwrap();
        match auth {
            TransactionAuthenticator::Ed25519 {
                public_key,
                signature,
            } => {
                assert_eq!(public_key.0, account.public_key().to_bytes());
                assert_eq!(signature.0, [0u8; 64]);
            }
            other => panic!("expected TransactionAuthenticator::Ed25519, got {other:?}"),
        }
    }

    #[cfg(all(feature = "ed25519", feature = "secp256k1"))]
    #[test]
    fn test_zero_signed_authenticator_single_key_secp256k1() {
        use crate::account::Secp256k1Account;
        use crate::transaction::TransactionAuthenticator;
        use crate::transaction::authenticator::AccountAuthenticator;

        let account = Secp256k1Account::generate();
        let auth = super::build_zero_signed_authenticator(&account).unwrap();
        // Secp256k1Account is a SingleKey, so it must wrap in SingleSender +
        // SingleKey. No Ed25519 variant must appear anywhere.
        let TransactionAuthenticator::SingleSender { sender } = auth else {
            panic!("expected SingleSender, got {auth:?}");
        };
        let AccountAuthenticator::SingleKey {
            public_key,
            signature,
        } = sender
        else {
            panic!("expected AccountAuthenticator::SingleKey");
        };
        // Public key bytes are passed through unchanged.
        assert_eq!(public_key, account.public_key_bytes());
        // Signature is a zeroed BCS-encoded `AnySignature::Secp256k1Ecdsa`
        // (variant=1, len=64, 64 zero bytes).
        assert_eq!(signature.len(), 1 + 1 + 64);
        assert_eq!(signature[0], 0x01, "variant tag must match secp256k1");
        assert_eq!(signature[1], 64, "ULEB128(64)");
        assert!(signature[2..].iter().all(|b| *b == 0), "all-zero signature");
    }

    #[cfg(feature = "ed25519")]
    #[test]
    fn test_zero_signed_authenticator_single_key_ed25519() {
        use crate::account::Ed25519SingleKeyAccount;
        use crate::transaction::TransactionAuthenticator;
        use crate::transaction::authenticator::AccountAuthenticator;

        // Ed25519SingleKeyAccount uses scheme SINGLE_KEY_SCHEME and exposes
        // `public_key_bytes` as BCS(AnyPublicKey::Ed25519), not the raw 32-byte
        // pubkey, so the previous Ed25519-only fast path would have rejected
        // this account.
        let account = Ed25519SingleKeyAccount::generate();
        let auth = super::build_zero_signed_authenticator(&account).unwrap();
        let TransactionAuthenticator::SingleSender { sender } = auth else {
            panic!("expected SingleSender for Ed25519SingleKey, got {auth:?}");
        };
        let AccountAuthenticator::SingleKey {
            public_key,
            signature,
        } = sender
        else {
            panic!("expected AccountAuthenticator::SingleKey");
        };
        assert_eq!(public_key, account.public_key_bytes());
        assert_eq!(signature[0], 0x00, "AnySignature::Ed25519 variant");
        assert_eq!(signature[1], 64, "ULEB128(64)");
        assert!(signature[2..].iter().all(|b| *b == 0));
    }

    #[cfg(feature = "ed25519")]
    #[test]
    fn test_zero_signed_authenticator_multi_ed25519() {
        use crate::account::MultiEd25519Account;
        use crate::crypto::Ed25519PrivateKey;
        use crate::transaction::TransactionAuthenticator;

        // 2-of-3 multi-ed25519.
        let keys: Vec<_> = (0..3).map(|_| Ed25519PrivateKey::generate()).collect();
        let account = MultiEd25519Account::new(keys, 2).unwrap();
        let auth = super::build_zero_signed_authenticator(&account).unwrap();
        let TransactionAuthenticator::MultiEd25519 {
            public_key,
            signature,
        } = auth
        else {
            panic!("expected MultiEd25519, got {auth:?}");
        };
        assert_eq!(public_key, account.public_key_bytes());
        // signature = 2 * 64 zero bytes + 4-byte bitmap, MSB-first bits 0+1 set.
        assert_eq!(signature.len(), 2 * 64 + 4);
        assert!(signature[..128].iter().all(|b| *b == 0));
        assert_eq!(signature[128], 0b1100_0000, "bits 0 and 1 set (MSB-first)");
        assert_eq!(&signature[129..], &[0u8, 0u8, 0u8]);
    }

    #[cfg(all(feature = "ed25519", feature = "secp256k1"))]
    #[test]
    fn test_zero_signed_authenticator_multi_key() {
        use crate::account::{AnyPrivateKey, MultiKeyAccount};
        use crate::crypto::{Ed25519PrivateKey, Secp256k1PrivateKey};
        use crate::transaction::TransactionAuthenticator;
        use crate::transaction::authenticator::AccountAuthenticator;

        let keys = vec![
            AnyPrivateKey::ed25519(Ed25519PrivateKey::generate()),
            AnyPrivateKey::secp256k1(Secp256k1PrivateKey::generate()),
            AnyPrivateKey::ed25519(Ed25519PrivateKey::generate()),
        ];
        let account = MultiKeyAccount::new(keys, 2).unwrap();
        let auth = super::build_zero_signed_authenticator(&account).unwrap();
        let TransactionAuthenticator::SingleSender { sender } = auth else {
            panic!("expected SingleSender for MultiKey, got {auth:?}");
        };
        let AccountAuthenticator::MultiKey {
            public_key,
            signature,
        } = sender
        else {
            panic!("expected AccountAuthenticator::MultiKey");
        };
        assert_eq!(public_key, account.public_key_bytes());
        // signature = ULEB128(2) || two zero AnySignatures || ULEB128(1) || 1-byte bitmap.
        // First zero AnySignature is for the Ed25519 key at index 0 (variant 0).
        // Second is for the Secp256k1 key at index 1 (variant 1).
        // No reason for them to share variants; this regression-guards
        // the bug-prone assumption that all single-key accounts are Ed25519.
        assert_eq!(signature[0], 2, "num_sigs ULEB128");
        assert_eq!(signature[1], 0x00, "first AnySignature variant (Ed25519)");
        assert_eq!(
            signature[1 + 1 + 1 + 64],
            0x01,
            "second AnySignature variant (Secp256k1)"
        );
        let signed = account.sign_message(b"wire length parity").unwrap();
        assert_eq!(
            signature.len(),
            signed.to_bytes().len(),
            "simulated and signed MultiKeySignature must have identical wire byte length"
        );
    }

    #[tokio::test]
    async fn test_simulate_signed_with_options() {
        let server = MockServer::start().await;

        Mock::given(method("POST"))
            .and(path("/v1/transactions/simulate"))
            .and(|req: &wiremock::Request| {
                req.url
                    .query()
                    .is_some_and(|q| q.contains("estimate_gas_unit_price=true"))
            })
            .respond_with(
                ResponseTemplate::new(200).set_body_json(serde_json::json!([{
                    "success": true,
                    "vm_status": "Executed successfully",
                    "gas_used": "1500",
                    "max_gas_amount": "200000",
                    "gas_unit_price": "100",
                    "hash": "0xabc",
                    "changes": [],
                    "events": []
                }])),
            )
            .expect(1)
            .mount(&server)
            .await;

        let raw = RawTransaction::new(
            AccountAddress::ONE,
            0,
            TransactionPayload::EntryFunction(
                EntryFunction::apt_transfer(AccountAddress::ONE, 0).unwrap(),
            ),
            100_000,
            100,
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_secs()
                .saturating_add(600),
            ChainId::testnet(),
        );
        let signed = SignedTransaction::new(
            raw,
            TransactionAuthenticator::Ed25519 {
                public_key: Ed25519PublicKey([0u8; 32]),
                signature: Ed25519Signature([0u8; 64]),
            },
        );

        let aptos = create_mock_aptos(&server);
        let options = SimulateQueryOptions::new().estimate_gas_unit_price(true);
        let result = aptos
            .simulate_signed_with_options(&signed, options)
            .await
            .unwrap();

        assert!(result.success());
        assert_eq!(result.gas_used(), 1500);
        assert_eq!(result.gas_unit_price(), 100);
    }

    #[tokio::test]
    async fn test_simulate_signed_without_options() {
        let server = MockServer::start().await;

        Mock::given(method("POST"))
            .and(path("/v1/transactions/simulate"))
            .and(|req: &wiremock::Request| {
                req.url.query().is_none_or(|q| {
                    !q.contains("estimate_gas_unit_price=")
                        && !q.contains("estimate_max_gas_amount=")
                        && !q.contains("estimate_prioritized_gas_unit_price=")
                })
            })
            .respond_with(ResponseTemplate::new(200).set_body_json(simulate_response_json()))
            .expect(1)
            .mount(&server)
            .await;

        let aptos = create_mock_aptos(&server);
        let signed = create_minimal_signed_transaction();
        let result = aptos.simulate_signed(&signed).await.unwrap();
        assert!(result.success());
    }

    #[tokio::test]
    async fn test_simulate_multi_agent_without_options() {
        let server = MockServer::start().await;

        Mock::given(method("POST"))
            .and(path("/v1/transactions/simulate"))
            .and(|req: &wiremock::Request| {
                req.url.query().is_none_or(|q| {
                    !q.contains("estimate_gas_unit_price=")
                        && !q.contains("estimate_max_gas_amount=")
                        && !q.contains("estimate_prioritized_gas_unit_price=")
                })
            })
            .respond_with(ResponseTemplate::new(200).set_body_json(simulate_response_json()))
            .expect(1)
            .mount(&server)
            .await;

        let aptos = create_mock_aptos(&server);
        let multi_agent = MultiAgentRawTransaction::new(
            create_minimal_signed_transaction().raw_txn,
            vec![AccountAddress::from_hex("0x2").unwrap()],
        );
        let result = aptos
            .simulate_multi_agent(&multi_agent, None)
            .await
            .unwrap();
        assert!(result.success());
    }

    #[tokio::test]
    async fn test_simulate_multi_agent_with_options() {
        let server = MockServer::start().await;

        Mock::given(method("POST"))
            .and(path("/v1/transactions/simulate"))
            .and(|req: &wiremock::Request| {
                req.url
                    .query()
                    .is_some_and(|q| q.contains("estimate_max_gas_amount=true"))
            })
            .respond_with(ResponseTemplate::new(200).set_body_json(simulate_response_json()))
            .expect(1)
            .mount(&server)
            .await;

        let aptos = create_mock_aptos(&server);
        let multi_agent = MultiAgentRawTransaction::new(
            create_minimal_signed_transaction().raw_txn,
            vec![AccountAddress::from_hex("0x2").unwrap()],
        );
        let options = SimulateQueryOptions::new().estimate_max_gas_amount(true);
        let result = aptos
            .simulate_multi_agent(&multi_agent, Some(options))
            .await
            .unwrap();
        assert!(result.success());
    }

    #[tokio::test]
    async fn test_simulate_fee_payer_without_options() {
        let server = MockServer::start().await;

        Mock::given(method("POST"))
            .and(path("/v1/transactions/simulate"))
            .and(|req: &wiremock::Request| {
                req.url.query().is_none_or(|q| {
                    !q.contains("estimate_gas_unit_price=")
                        && !q.contains("estimate_max_gas_amount=")
                        && !q.contains("estimate_prioritized_gas_unit_price=")
                })
            })
            .respond_with(ResponseTemplate::new(200).set_body_json(simulate_response_json()))
            .expect(1)
            .mount(&server)
            .await;

        let aptos = create_mock_aptos(&server);
        let fee_payer_txn = FeePayerRawTransaction::new_simple(
            create_minimal_signed_transaction().raw_txn,
            AccountAddress::THREE,
        );
        let result = aptos
            .simulate_fee_payer(&fee_payer_txn, None)
            .await
            .unwrap();
        assert!(result.success());
    }

    #[tokio::test]
    async fn test_simulate_fee_payer_with_options() {
        let server = MockServer::start().await;

        Mock::given(method("POST"))
            .and(path("/v1/transactions/simulate"))
            .and(|req: &wiremock::Request| {
                req.url
                    .query()
                    .is_some_and(|q| q.contains("estimate_prioritized_gas_unit_price=true"))
            })
            .respond_with(ResponseTemplate::new(200).set_body_json(simulate_response_json()))
            .expect(1)
            .mount(&server)
            .await;

        let aptos = create_mock_aptos(&server);
        let fee_payer_txn = FeePayerRawTransaction::new_simple(
            create_minimal_signed_transaction().raw_txn,
            AccountAddress::THREE,
        );
        let options = SimulateQueryOptions::new().estimate_prioritized_gas_unit_price(true);
        let result = aptos
            .simulate_fee_payer(&fee_payer_txn, options)
            .await
            .unwrap();
        assert!(result.success());
    }

    // ---------------------------------------------------------------
    // Shared mock helpers for the transaction build / submit / wait
    // flow. Each mounts one fullnode endpoint on the given server.
    // ---------------------------------------------------------------

    /// A full 32-byte transaction hash used across submit/wait mocks.
    const TEST_TXN_HASH: &str =
        "0x0000000000000000000000000000000000000000000000000000000000000001";

    // Only the account-signing tests (Ed25519 / SLH-DSA / ML-DSA-44) exercise the full
    // build flow; gate the helpers identically so no feature set sees them
    // as dead code.
    #[cfg(any(
        feature = "ed25519",
        feature = "slh-dsa-sha2-128s",
        feature = "ml-dsa-44"
    ))]
    async fn mount_seq_number(server: &MockServer, seq: u64) {
        Mock::given(method("GET"))
            .and(path_regex(r"^/v1/accounts/0x[0-9a-f]+$"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "sequence_number": seq.to_string(),
                "authentication_key": "0x0000000000000000000000000000000000000000000000000000000000000001"
            })))
            .mount(server)
            .await;
    }

    #[cfg(any(
        feature = "ed25519",
        feature = "slh-dsa-sha2-128s",
        feature = "ml-dsa-44"
    ))]
    async fn mount_gas_price(server: &MockServer) {
        Mock::given(method("GET"))
            .and(path("/v1/estimate_gas_price"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_json(serde_json::json!({ "gas_estimate": 100 })),
            )
            .mount(server)
            .await;
    }

    async fn mount_ledger(server: &MockServer, chain_id: u8) {
        Mock::given(method("GET"))
            .and(path("/v1"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "chain_id": chain_id,
                "epoch": "1",
                "ledger_version": "100",
                "oldest_ledger_version": "0",
                "ledger_timestamp": "1000000",
                "node_role": "full_node",
                "oldest_block_height": "0",
                "block_height": "50"
            })))
            .mount(server)
            .await;
    }

    fn pending_txn_json() -> serde_json::Value {
        serde_json::json!({
            "hash": TEST_TXN_HASH,
            "sender": "0x1",
            "sequence_number": "0",
            "max_gas_amount": "200000",
            "gas_unit_price": "100",
            "expiration_timestamp_secs": "1000000000"
        })
    }

    fn committed_txn_json() -> serde_json::Value {
        serde_json::json!({
            "type": "user_transaction",
            "version": "12345",
            "hash": TEST_TXN_HASH,
            "success": true,
            "vm_status": "Executed successfully"
        })
    }

    async fn mount_submit(server: &MockServer) {
        Mock::given(method("POST"))
            .and(path("/v1/transactions"))
            .respond_with(ResponseTemplate::new(202).set_body_json(pending_txn_json()))
            .mount(server)
            .await;
    }

    async fn mount_wait(server: &MockServer) {
        Mock::given(method("GET"))
            .and(path_regex(r"^/v1/transactions/by_hash/0x[0-9a-f]+$"))
            .respond_with(ResponseTemplate::new(200).set_body_json(committed_txn_json()))
            .mount(server)
            .await;
    }

    async fn mount_simulate(server: &MockServer) {
        Mock::given(method("POST"))
            .and(path("/v1/transactions/simulate"))
            .respond_with(ResponseTemplate::new(200).set_body_json(simulate_response_json()))
            .mount(server)
            .await;
    }

    /// Mounts every endpoint required for `build_transaction` on a custom
    /// (chain-id 0) network: sequence number, gas price, and ledger info.
    #[cfg(any(
        feature = "ed25519",
        feature = "slh-dsa-sha2-128s",
        feature = "ml-dsa-44"
    ))]
    async fn mount_build_flow(server: &MockServer, seq: u64, chain_id: u8) {
        mount_seq_number(server, seq).await;
        mount_gas_price(server).await;
        mount_ledger(server, chain_id).await;
    }

    // ---------------------------------------------------------------
    // ensure_chain_id
    // ---------------------------------------------------------------

    #[tokio::test]
    async fn test_ensure_chain_id_known_no_request() {
        // Testnet has a fixed chain ID, so ensure_chain_id must not touch the
        // network. Point at a server with no mounted routes: any request would
        // fail, proving no request was made.
        let server = MockServer::start().await;
        let aptos = Aptos::testnet().unwrap();
        // (server is unused on purpose; keep it alive to mirror the harness)
        let _ = &server;
        let id = aptos.ensure_chain_id().await.unwrap();
        assert_eq!(id, ChainId::testnet());
    }

    #[tokio::test]
    async fn test_ensure_chain_id_fetches_from_node() {
        let server = MockServer::start().await;
        mount_ledger(&server, 7).await;

        let aptos = create_mock_aptos(&server);
        // Custom config starts unknown.
        assert_eq!(aptos.chain_id(), ChainId::new(0));

        let id = aptos.ensure_chain_id().await.unwrap();
        assert_eq!(id, ChainId::new(7));
        // Cached for subsequent calls.
        assert_eq!(aptos.chain_id(), ChainId::new(7));
    }

    #[tokio::test]
    async fn test_ledger_info_populates_chain_id() {
        let server = MockServer::start().await;
        mount_ledger(&server, 9).await;

        let aptos = create_mock_aptos(&server);
        assert_eq!(aptos.chain_id(), ChainId::new(0));
        let info = aptos.ledger_info().await.unwrap();
        assert_eq!(info.chain_id, 9);
        // ledger_info() resolves the previously-unknown chain ID as a side effect.
        assert_eq!(aptos.chain_id(), ChainId::new(9));
    }

    // ---------------------------------------------------------------
    // submit / wait (pre-signed)
    // ---------------------------------------------------------------

    #[tokio::test]
    async fn test_submit_transaction() {
        let server = MockServer::start().await;
        mount_submit(&server).await;

        let aptos = create_mock_aptos(&server);
        let signed = create_minimal_signed_transaction();
        let pending = aptos.submit_transaction(&signed).await.unwrap();
        assert_eq!(pending.into_inner().hash().to_string(), TEST_TXN_HASH);
    }

    #[tokio::test]
    async fn test_submit_and_wait() {
        let server = MockServer::start().await;
        mount_submit(&server).await;
        mount_wait(&server).await;

        let aptos = create_mock_aptos(&server);
        let signed = create_minimal_signed_transaction();
        let response = aptos.submit_and_wait(&signed, None).await.unwrap();
        assert_eq!(
            response
                .into_inner()
                .get("success")
                .and_then(serde_json::Value::as_bool),
            Some(true)
        );
    }

    #[tokio::test]
    async fn test_simulate_transaction_raw() {
        let server = MockServer::start().await;
        mount_simulate(&server).await;

        let aptos = create_mock_aptos(&server);
        let signed = create_minimal_signed_transaction();
        let response = aptos.simulate_transaction(&signed).await.unwrap();
        let data = response.into_inner();
        assert_eq!(data.len(), 1);
        assert_eq!(
            data[0].get("success").and_then(serde_json::Value::as_bool),
            Some(true)
        );
    }

    // ---------------------------------------------------------------
    // build_orderless_transaction
    // ---------------------------------------------------------------

    #[cfg(feature = "ed25519")]
    #[tokio::test]
    async fn test_build_orderless_transaction() {
        let server = MockServer::start().await;
        mount_gas_price(&server).await;
        mount_ledger(&server, 4).await;

        let aptos = create_mock_aptos(&server);
        let account = crate::account::Ed25519Account::generate();
        let payload = crate::transaction::EntryFunction::apt_transfer(AccountAddress::ONE, 1000)
            .unwrap()
            .into();

        let raw_txn = aptos
            .build_orderless_transaction(&account, payload, Some(99))
            .await
            .unwrap();
        // Orderless transactions encode a sentinel sequence number of u64::MAX.
        assert_eq!(raw_txn.sequence_number, u64::MAX);
        assert_eq!(raw_txn.sender, account.address());
        assert_eq!(raw_txn.chain_id, ChainId::new(4));
    }

    // ---------------------------------------------------------------
    // sign_and_submit / sign_submit_and_wait (build + submit)
    // ---------------------------------------------------------------

    #[cfg(feature = "ed25519")]
    #[tokio::test]
    async fn test_sign_and_submit() {
        let server = MockServer::start().await;
        mount_build_flow(&server, 0, 4).await;
        mount_submit(&server).await;

        let aptos = create_mock_aptos(&server);
        let account = crate::account::Ed25519Account::generate();
        let payload = crate::transaction::EntryFunction::apt_transfer(AccountAddress::ONE, 1000)
            .unwrap()
            .into();

        let pending = aptos.sign_and_submit(&account, payload).await.unwrap();
        assert_eq!(pending.into_inner().hash().to_string(), TEST_TXN_HASH);
    }

    #[cfg(feature = "ed25519")]
    #[tokio::test]
    async fn test_sign_submit_and_wait() {
        let server = MockServer::start().await;
        mount_build_flow(&server, 0, 4).await;
        mount_submit(&server).await;
        mount_wait(&server).await;

        let aptos = create_mock_aptos(&server);
        let account = crate::account::Ed25519Account::generate();
        let payload = crate::transaction::EntryFunction::apt_transfer(AccountAddress::ONE, 1000)
            .unwrap()
            .into();

        let response = aptos
            .sign_submit_and_wait(&account, payload, None)
            .await
            .unwrap();
        assert_eq!(
            response
                .into_inner()
                .get("success")
                .and_then(serde_json::Value::as_bool),
            Some(true)
        );
    }

    #[cfg(feature = "ed25519")]
    #[tokio::test]
    async fn test_sign_and_submit_orderless() {
        let server = MockServer::start().await;
        mount_gas_price(&server).await;
        mount_ledger(&server, 4).await;
        mount_submit(&server).await;

        let aptos = create_mock_aptos(&server);
        let account = crate::account::Ed25519Account::generate();
        let payload = crate::transaction::EntryFunction::apt_transfer(AccountAddress::ONE, 1000)
            .unwrap()
            .into();

        let pending = aptos
            .sign_and_submit_orderless(&account, payload, Some(7))
            .await
            .unwrap();
        assert_eq!(pending.into_inner().hash().to_string(), TEST_TXN_HASH);
    }

    // ---------------------------------------------------------------
    // simulate (account) / estimate_gas / simulate_and_submit
    // ---------------------------------------------------------------

    #[cfg(feature = "ed25519")]
    #[tokio::test]
    async fn test_simulate_with_account() {
        let server = MockServer::start().await;
        mount_build_flow(&server, 0, 4).await;
        mount_simulate(&server).await;

        let aptos = create_mock_aptos(&server);
        let account = crate::account::Ed25519Account::generate();
        let payload = crate::transaction::EntryFunction::apt_transfer(AccountAddress::ONE, 1000)
            .unwrap()
            .into();

        let result = aptos.simulate(&account, payload).await.unwrap();
        assert!(result.success());
        assert_eq!(result.gas_used(), 1500);
    }

    // Gated on `slh-dsa-sha2-128s` only (not `ed25519`): this is the test
    // that proves simulation works in an SLH-only build
    // (`--no-default-features --features slh-dsa-sha2-128s`).
    #[cfg(feature = "secp256r1")]
    #[test]
    fn test_secp256r1_simulation_placeholder_is_decodable() {
        use crate::account::{AnyPrivateKey, MultiKeyAccount, WebAuthnAccount};
        use crate::crypto::Secp256r1PrivateKey;
        use crate::transaction::TransactionAuthenticator;

        let key = Secp256r1PrivateKey::from_bytes(&[3u8; 32]).unwrap();
        let single = WebAuthnAccount::from_private_key(key.clone());
        let multi = MultiKeyAccount::new(vec![AnyPrivateKey::secp256r1(key)], 1).unwrap();
        for auth in [
            build_zero_signed_authenticator(&single).unwrap(),
            build_zero_signed_authenticator(&multi).unwrap(),
        ] {
            let bytes = aptos_bcs::to_bytes(&auth).unwrap();
            let decoded: TransactionAuthenticator = aptos_bcs::from_bytes(&bytes).unwrap();
            assert_eq!(aptos_bcs::to_bytes(&decoded).unwrap(), bytes);
        }

        // WebAuthn(2) || Secp256r1Ecdsa(0) || 64 zero bytes || two zeroed blobs.
        let zero = zero_any_signature_for_variant(2).unwrap();
        assert_eq!(&zero[..3], &[2, 0, 64]);
        assert_eq!(zero[3 + 64], 37);
        assert_eq!(&zero[3 + 64 + 1 + 37..][..2], &[0x8D, 0x01]); // ULEB128(141)
        assert_eq!(zero.len(), 3 + 64 + 1 + 37 + 2 + 141);
    }

    #[cfg(feature = "slh-dsa-sha2-128s")]
    #[tokio::test]
    async fn test_simulate_with_slh_dsa_account_includes_signature_placeholder() {
        use crate::account::Account as _;
        use crate::transaction::authenticator::{AccountAuthenticator, TransactionAuthenticator};

        let server = MockServer::start().await;
        mount_build_flow(&server, 0, 4).await;
        mount_simulate(&server).await;

        let aptos = create_mock_aptos(&server);
        let account = crate::account::SlhDsaSha2128sAccount::from_private_key(
            crate::crypto::slh_dsa_sha2_128s::test_support::fixture()
                .private_key
                .clone(),
        );
        let payload = crate::transaction::EntryFunction::apt_transfer(AccountAddress::ONE, 1000)
            .unwrap()
            .into();

        let result = aptos.simulate(&account, payload).await.unwrap();
        assert!(result.success());

        let requests = server.received_requests().await.unwrap();
        let sim_req = requests
            .iter()
            .find(|r| r.url.path() == "/v1/transactions/simulate")
            .expect("expected POST /v1/transactions/simulate");

        let mut expected_sig = Vec::with_capacity(1 + 2 + 7856);
        expected_sig.push(4);
        expected_sig.extend_from_slice(&[0xB0, 0x3D]);
        expected_sig.extend(std::iter::repeat_n(0u8, 7856));

        let expected_auth = TransactionAuthenticator::single_sender(
            AccountAuthenticator::single_key(account.public_key_bytes(), expected_sig.clone()),
        );
        let expected_auth_bytes = aptos_bcs::to_bytes(&expected_auth).unwrap();
        // Exact wire layout: SingleSender(4) || SingleKey(2) || AnyPublicKey(34) || AnySignature(7859).
        assert_eq!(expected_auth_bytes.len(), 2 + 34 + 1 + 2 + 7856);
        assert_eq!(&expected_auth_bytes[..2], &[4, 2]);
        assert_eq!(
            &expected_auth_bytes[2..36],
            account.public_key_bytes().as_slice()
        );
        assert_eq!(&expected_auth_bytes[36..], expected_sig.as_slice());

        assert!(
            sim_req.body.len() > 7856,
            "simulate request body ({} bytes) must carry the 7,856-byte SLH-DSA signature placeholder",
            sim_req.body.len()
        );
        assert!(
            sim_req.body.ends_with(&expected_auth_bytes),
            "simulate request body must end with SingleSender(SingleKey(pk, zeroed 7,856-byte SLH-DSA sig))"
        );
    }

    // Gated on `slh-dsa-sha2-128s` only (not `ed25519`): proves the
    // key-type-agnostic signing/submission helpers exist and work in an
    // SLH-only build (`--no-default-features --features slh-dsa-sha2-128s`).
    #[cfg(feature = "slh-dsa-sha2-128s")]
    #[tokio::test]
    async fn test_submit_helpers_with_slh_dsa_account_without_ed25519() {
        let server = MockServer::start().await;
        mount_build_flow(&server, 0, 4).await;
        mount_submit(&server).await;
        mount_wait(&server).await;

        let aptos = create_mock_aptos(&server);
        let account = crate::account::SlhDsaSha2128sAccount::from_private_key(
            crate::crypto::slh_dsa_sha2_128s::test_support::fixture()
                .private_key
                .clone(),
        );
        let payload: TransactionPayload =
            crate::transaction::EntryFunction::apt_transfer(AccountAddress::ONE, 1000)
                .unwrap()
                .into();

        let pending = aptos
            .sign_and_submit(&account, payload.clone())
            .await
            .unwrap();
        assert_eq!(pending.into_inner().hash().to_string(), TEST_TXN_HASH);

        let response = aptos
            .transfer_apt(&account, AccountAddress::ONE, 1000)
            .await
            .unwrap();
        assert_eq!(
            response
                .into_inner()
                .get("success")
                .and_then(serde_json::Value::as_bool),
            Some(true)
        );

        let results = aptos
            .submit_batch(&account, vec![payload.clone()])
            .await
            .unwrap();
        assert_eq!(results.len(), 1);

        // Every submitted transaction must carry a valid SLH-DSA SingleKey
        // authenticator for this account.
        let requests = server.received_requests().await.unwrap();
        let submits: Vec<_> = requests
            .iter()
            .filter(|r| r.method.as_str() == "POST" && r.url.path() == "/v1/transactions")
            .collect();
        assert_eq!(submits.len(), 3);
        for req in submits {
            let signed: SignedTransaction = aptos_bcs::from_bytes(&req.body).unwrap();
            assert_eq!(signed.sender(), account.address());
            signed.verify_signature().unwrap();
        }

        // The offline builder shortcut is likewise scheme-agnostic.
        let signed = TransactionBuilder::new()
            .sender(account.address())
            .sequence_number(0)
            .payload(payload)
            .chain_id(ChainId::new(4))
            .build_and_sign(&account)
            .unwrap();
        signed.verify_signature().unwrap();
    }

    #[cfg(all(feature = "slh-dsa-sha2-128s", feature = "ml-dsa-44"))]
    #[tokio::test]
    async fn test_simulate_with_mixed_slh_and_ml_dsa_44_multi_key_matches_signed_bitmap() {
        let server = MockServer::start().await;
        mount_build_flow(&server, 0, 4).await;
        mount_simulate(&server).await;

        let aptos = create_mock_aptos(&server);
        let slh = crate::crypto::slh_dsa_sha2_128s::test_support::fixture()
            .private_key
            .clone();
        let mldsa = crate::crypto::ml_dsa_44::test_support::fixture()
            .private_key
            .clone();

        // Registered order puts the larger SLH-DSA key first and ML-DSA-44 second
        // with threshold 1. Both signing and simulation must pick index 1 (ML-DSA-44).
        let account = crate::account::MultiKeyAccount::new(
            vec![
                crate::account::AnyPrivateKey::slh_dsa_sha2_128s(slh),
                crate::account::AnyPrivateKey::ml_dsa_44(mldsa),
            ],
            1,
        )
        .unwrap();
        let payload = crate::transaction::EntryFunction::apt_transfer(AccountAddress::ONE, 1000)
            .unwrap()
            .into();

        let result = aptos.simulate(&account, payload).await.unwrap();
        assert!(result.success());

        let requests = server.received_requests().await.unwrap();
        let sim_req = requests
            .iter()
            .find(|r| r.url.path() == "/v1/transactions/simulate")
            .expect("expected POST /v1/transactions/simulate");
        let sim_txn: SignedTransaction = aptos_bcs::from_bytes(&sim_req.body).unwrap();
        let crate::transaction::authenticator::TransactionAuthenticator::SingleSender {
            sender:
                crate::transaction::authenticator::AccountAuthenticator::MultiKey {
                    public_key,
                    signature,
                },
        } = &sim_txn.authenticator
        else {
            panic!("expected SingleSender(MultiKey) authenticator");
        };
        assert_eq!(public_key, &account.public_key_bytes());

        let sim_multi_sig = crate::crypto::MultiKeySignature::from_bytes(signature).unwrap();
        let signed_multi_sig = account.sign_message(b"bitmap parity").unwrap();
        assert_eq!(
            signature.len(),
            signed_multi_sig.to_bytes().len(),
            "simulated and signed MultiKeySignature must have identical wire byte length"
        );
        assert_eq!(
            sim_multi_sig.bitmap(),
            signed_multi_sig.bitmap(),
            "simulated and signed MultiKey bitmaps must select the same signer indices"
        );
        assert!(
            !sim_multi_sig.has_signature(0),
            "must skip SLH-DSA at index 0"
        );
        assert!(
            sim_multi_sig.has_signature(1),
            "must select ML-DSA-44 at index 1"
        );
        assert_eq!(sim_multi_sig.signatures().len(), 1);
        assert_eq!(
            sim_multi_sig.signatures()[0].1.variant,
            crate::crypto::AnySignatureVariant::MlDsa44
        );
        assert!(
            sim_multi_sig.signatures()[0]
                .1
                .bytes
                .iter()
                .all(|&b| b == 0)
        );
        assert!(
            sim_req.body.len() < 5_000,
            "simulated txn ({} bytes) must not carry a 7,856-byte SLH-DSA placeholder",
            sim_req.body.len()
        );
    }

    #[cfg(all(feature = "slh-dsa-sha2-128s", feature = "ml-dsa-44"))]
    #[test]
    fn test_zero_signed_authenticator_mixed_slh_ml_dsa_44_fits_under_64kib() {
        let slh = crate::crypto::slh_dsa_sha2_128s::test_support::fixture()
            .private_key
            .clone();
        let mldsa = crate::crypto::ml_dsa_44::test_support::fixture()
            .private_key
            .clone();

        // 9-of-11 [SLH x 9, ML-DSA-44 x 2]: picking the first 9 keys (all SLH)
        // would produce 70,731 bytes of signatures (> 64 KiB), whereas picking
        // the smallest 9 keys (7 SLH + 2 ML-DSA-44) stays under 64 KiB.
        let mut keys: Vec<_> = (0..9)
            .map(|_| crate::account::AnyPrivateKey::slh_dsa_sha2_128s(slh.clone()))
            .collect();
        keys.push(crate::account::AnyPrivateKey::ml_dsa_44(mldsa.clone()));
        keys.push(crate::account::AnyPrivateKey::ml_dsa_44(mldsa));
        let account = crate::account::MultiKeyAccount::new(keys, 9).unwrap();

        let auth = super::build_zero_signed_authenticator(&account).unwrap();
        let auth_bytes = aptos_bcs::to_bytes(&auth).unwrap();
        assert!(
            auth_bytes.len() < crate::transaction::MAX_TRANSACTION_SIZE_IN_BYTES,
            "simulated authenticator ({} bytes) must fit within 64 KiB",
            auth_bytes.len()
        );
        let crate::transaction::authenticator::TransactionAuthenticator::SingleSender {
            sender:
                crate::transaction::authenticator::AccountAuthenticator::MultiKey { signature, .. },
        } = auth
        else {
            panic!("expected MultiKey authenticator");
        };
        let sim_sig = crate::crypto::MultiKeySignature::from_bytes(&signature).unwrap();
        let expected_indices: Vec<u8> = vec![0, 1, 2, 3, 4, 5, 6, 9, 10];
        let actual_indices: Vec<u8> = sim_sig.signatures().iter().map(|(i, _)| *i).collect();
        assert_eq!(actual_indices, expected_indices);
        // 11 keys => canonical 2-byte BitVec (ULEB128(2) || 2 bitmap bytes).
        assert_eq!(
            signature.len(),
            1 + 7 * (1 + 2 + 7856) + 2 * (1 + 2 + 2420) + 1 + 2
        );
    }

    #[cfg(all(
        feature = "ed25519",
        feature = "ml-dsa-44",
        feature = "slh-dsa-sha2-128s"
    ))]
    #[test]
    fn test_zero_signed_authenticator_three_tier_multi_key_matches_signed_bitmap() {
        let slh = crate::crypto::slh_dsa_sha2_128s::test_support::fixture()
            .private_key
            .clone();
        let mldsa = crate::crypto::ml_dsa_44::test_support::fixture()
            .private_key
            .clone();
        let ed = crate::crypto::Ed25519PrivateKey::generate();

        // [SLH (0), ML-DSA-44 (1), Ed25519 (2)], threshold 2 -> both simulate
        // and sign must pick indices [1, 2] in ascending index order.
        let account = crate::account::MultiKeyAccount::new(
            vec![
                crate::account::AnyPrivateKey::slh_dsa_sha2_128s(slh),
                crate::account::AnyPrivateKey::ml_dsa_44(mldsa),
                crate::account::AnyPrivateKey::ed25519(ed),
            ],
            2,
        )
        .unwrap();

        let auth = super::build_zero_signed_authenticator(&account).unwrap();
        let crate::transaction::authenticator::TransactionAuthenticator::SingleSender {
            sender:
                crate::transaction::authenticator::AccountAuthenticator::MultiKey { signature, .. },
        } = auth
        else {
            panic!("expected MultiKey authenticator");
        };
        let sim_sig = crate::crypto::MultiKeySignature::from_bytes(&signature).unwrap();
        let signed_sig = account.sign_message(b"three-tier parity").unwrap();
        assert_eq!(
            signature.len(),
            signed_sig.to_bytes().len(),
            "simulated and signed MultiKeySignature must have identical wire byte length"
        );
        assert_eq!(sim_sig.bitmap(), signed_sig.bitmap());
        assert_eq!(
            sim_sig
                .signatures()
                .iter()
                .map(|(i, s)| (*i, s.variant))
                .collect::<Vec<_>>(),
            vec![
                (1, crate::crypto::AnySignatureVariant::MlDsa44),
                (2, crate::crypto::AnySignatureVariant::Ed25519),
            ]
        );
    }

    // Gated on `ml-dsa-44` only (not `ed25519`): proves simulation works in an
    // ML-DSA-44-only build (`--no-default-features --features ml-dsa-44`).
    #[cfg(feature = "ml-dsa-44")]
    #[tokio::test]
    async fn test_simulate_with_ml_dsa_44_account_includes_signature_placeholder() {
        use crate::account::Account as _;
        use crate::transaction::authenticator::{AccountAuthenticator, TransactionAuthenticator};

        let server = MockServer::start().await;
        mount_build_flow(&server, 0, 4).await;
        mount_simulate(&server).await;

        let aptos = create_mock_aptos(&server);
        let account = crate::account::MlDsa44Account::from_private_key(
            crate::crypto::ml_dsa_44::test_support::fixture()
                .private_key
                .clone(),
        );
        let payload = crate::transaction::EntryFunction::apt_transfer(AccountAddress::ONE, 1000)
            .unwrap()
            .into();

        let result = aptos.simulate(&account, payload).await.unwrap();
        assert!(result.success());

        let requests = server.received_requests().await.unwrap();
        let sim_req = requests
            .iter()
            .find(|r| r.url.path() == "/v1/transactions/simulate")
            .expect("expected POST /v1/transactions/simulate");

        let mut expected_sig = Vec::with_capacity(1 + 2 + 2420);
        expected_sig.push(5);
        expected_sig.extend_from_slice(&[0xF4, 0x12]);
        expected_sig.extend(std::iter::repeat_n(0u8, 2420));

        let expected_auth = TransactionAuthenticator::single_sender(
            AccountAuthenticator::single_key(account.public_key_bytes(), expected_sig.clone()),
        );
        let expected_auth_bytes = aptos_bcs::to_bytes(&expected_auth).unwrap();
        // Exact wire layout: SingleSender(4) || SingleKey(2) || AnyPublicKey(1315) || AnySignature(2423).
        assert_eq!(expected_auth_bytes.len(), 2 + 1315 + 1 + 2 + 2420);
        assert_eq!(&expected_auth_bytes[..2], &[4, 2]);
        assert_eq!(
            &expected_auth_bytes[2..1317],
            account.public_key_bytes().as_slice()
        );
        assert_eq!(&expected_auth_bytes[1317..], expected_sig.as_slice());

        assert!(
            sim_req.body.len() > 2420 + 1312,
            "simulate request body ({} bytes) must carry the 1,312-byte PK and 2,420-byte ML-DSA-44 signature placeholder",
            sim_req.body.len()
        );
        assert!(
            sim_req.body.ends_with(&expected_auth_bytes),
            "simulate request body must end with SingleSender(SingleKey(pk, zeroed 2,420-byte ML-DSA-44 sig))"
        );
    }

    // Gated on `ml-dsa-44` only (not `ed25519`): proves key-type-agnostic
    // signing/submission helpers work in an ML-DSA-44-only build
    // (`--no-default-features --features ml-dsa-44`).
    #[cfg(feature = "ml-dsa-44")]
    #[tokio::test]
    async fn test_submit_helpers_with_ml_dsa_44_account_without_ed25519() {
        let server = MockServer::start().await;
        mount_build_flow(&server, 0, 4).await;
        mount_submit(&server).await;
        mount_wait(&server).await;

        let aptos = create_mock_aptos(&server);
        let account = crate::account::MlDsa44Account::from_private_key(
            crate::crypto::ml_dsa_44::test_support::fixture()
                .private_key
                .clone(),
        );
        let payload: TransactionPayload =
            crate::transaction::EntryFunction::apt_transfer(AccountAddress::ONE, 1000)
                .unwrap()
                .into();

        let pending = aptos
            .sign_and_submit(&account, payload.clone())
            .await
            .unwrap();
        assert_eq!(pending.into_inner().hash().to_string(), TEST_TXN_HASH);

        let response = aptos
            .transfer_apt(&account, AccountAddress::ONE, 1000)
            .await
            .unwrap();
        assert_eq!(
            response
                .into_inner()
                .get("success")
                .and_then(serde_json::Value::as_bool),
            Some(true)
        );

        let results = aptos
            .submit_batch(&account, vec![payload.clone()])
            .await
            .unwrap();
        assert_eq!(results.len(), 1);

        let requests = server.received_requests().await.unwrap();
        let submits: Vec<_> = requests
            .iter()
            .filter(|r| r.method.as_str() == "POST" && r.url.path() == "/v1/transactions")
            .collect();
        assert_eq!(submits.len(), 3);
        for req in submits {
            let signed: SignedTransaction = aptos_bcs::from_bytes(&req.body).unwrap();
            assert_eq!(signed.sender(), account.address());
            signed.verify_signature().unwrap();
        }

        let signed = TransactionBuilder::new()
            .sender(account.address())
            .sequence_number(0)
            .payload(payload)
            .chain_id(ChainId::new(4))
            .build_and_sign(&account)
            .unwrap();
        signed.verify_signature().unwrap();
    }

    #[cfg(feature = "ed25519")]
    #[tokio::test]
    async fn test_estimate_gas() {
        let server = MockServer::start().await;
        mount_build_flow(&server, 0, 4).await;
        mount_simulate(&server).await;

        let aptos = create_mock_aptos(&server);
        let account = crate::account::Ed25519Account::generate();
        let payload = crate::transaction::EntryFunction::apt_transfer(AccountAddress::ONE, 1000)
            .unwrap()
            .into();

        let gas = aptos.estimate_gas(&account, payload).await.unwrap();
        // safe_gas_estimate adds a 20% margin to the simulated 1500 gas units.
        assert_eq!(gas, 1800);
    }

    #[cfg(feature = "ed25519")]
    #[tokio::test]
    async fn test_estimate_gas_simulation_failed() {
        let server = MockServer::start().await;
        mount_build_flow(&server, 0, 4).await;
        // Simulation reports failure -> estimate_gas surfaces SimulationFailed.
        Mock::given(method("POST"))
            .and(path("/v1/transactions/simulate"))
            .respond_with(
                ResponseTemplate::new(200).set_body_json(serde_json::json!([{
                    "success": false,
                    "vm_status": "Move abort in 0xabc::amm: EINSUFFICIENT_LIQUIDITY(0x10003): The pool is empty",
                    "gas_used": "10",
                    "max_gas_amount": "200000",
                    "gas_unit_price": "100",
                    "hash": "0xabc",
                    "changes": [],
                    "events": []
                }])),
            )
            .mount(&server)
            .await;

        let aptos = create_mock_aptos(&server);
        let account = crate::account::Ed25519Account::generate();
        let payload = crate::transaction::EntryFunction::apt_transfer(AccountAddress::ONE, 1000)
            .unwrap()
            .into();

        let err = aptos.estimate_gas(&account, payload).await.unwrap_err();
        let AptosError::SimulationFailed(message) = err else {
            panic!("unexpected error: {err}");
        };
        assert!(
            message.contains("0xabc::amm: EINSUFFICIENT_LIQUIDITY(0x10003)"),
            "{message}"
        );
        assert!(!message.contains("balance"), "{message}");
    }

    #[cfg(feature = "ed25519")]
    #[tokio::test]
    async fn test_simulate_and_submit() {
        let server = MockServer::start().await;
        mount_build_flow(&server, 0, 4).await;
        mount_simulate(&server).await;
        mount_submit(&server).await;

        let aptos = create_mock_aptos(&server);
        let account = crate::account::Ed25519Account::generate();
        let payload = crate::transaction::EntryFunction::apt_transfer(AccountAddress::ONE, 1000)
            .unwrap()
            .into();

        let pending = aptos.simulate_and_submit(&account, payload).await.unwrap();
        assert_eq!(pending.into_inner().hash().to_string(), TEST_TXN_HASH);
    }

    #[cfg(feature = "ed25519")]
    #[tokio::test]
    async fn test_simulate_submit_and_wait() {
        let server = MockServer::start().await;
        mount_build_flow(&server, 0, 4).await;
        mount_simulate(&server).await;
        mount_submit(&server).await;
        mount_wait(&server).await;

        let aptos = create_mock_aptos(&server);
        let account = crate::account::Ed25519Account::generate();
        let payload = crate::transaction::EntryFunction::apt_transfer(AccountAddress::ONE, 1000)
            .unwrap()
            .into();

        let response = aptos
            .simulate_submit_and_wait(&account, payload, None)
            .await
            .unwrap();
        assert_eq!(
            response
                .into_inner()
                .get("success")
                .and_then(serde_json::Value::as_bool),
            Some(true)
        );
    }

    // ---------------------------------------------------------------
    // Transfers (build + submit + wait full flow)
    // ---------------------------------------------------------------

    #[cfg(feature = "ed25519")]
    #[tokio::test]
    async fn test_transfer_apt() {
        let server = MockServer::start().await;
        mount_build_flow(&server, 0, 4).await;
        mount_submit(&server).await;
        mount_wait(&server).await;

        let aptos = create_mock_aptos(&server);
        let sender = crate::account::Ed25519Account::generate();
        let recipient = AccountAddress::from_hex("0x123").unwrap();
        let response = aptos.transfer_apt(&sender, recipient, 1000).await.unwrap();
        assert_eq!(
            response
                .into_inner()
                .get("success")
                .and_then(serde_json::Value::as_bool),
            Some(true)
        );
    }

    #[cfg(feature = "ed25519")]
    #[tokio::test]
    async fn test_transfer_coin() {
        let server = MockServer::start().await;
        mount_build_flow(&server, 0, 4).await;
        mount_submit(&server).await;
        mount_wait(&server).await;

        let aptos = create_mock_aptos(&server);
        let sender = crate::account::Ed25519Account::generate();
        let recipient = AccountAddress::from_hex("0x123").unwrap();
        let coin_type = TypeTag::aptos_coin();
        let response = aptos
            .transfer_coin(&sender, recipient, coin_type, 1000)
            .await
            .unwrap();
        assert_eq!(
            response
                .into_inner()
                .get("success")
                .and_then(serde_json::Value::as_bool),
            Some(true)
        );
    }

    #[cfg(feature = "ed25519")]
    #[tokio::test]
    async fn test_transfer_fungible_asset() {
        let server = MockServer::start().await;
        mount_build_flow(&server, 0, 4).await;
        mount_submit(&server).await;
        mount_wait(&server).await;

        let aptos = create_mock_aptos(&server);
        let sender = crate::account::Ed25519Account::generate();
        let metadata = AccountAddress::from_hex("0xa").unwrap();
        let recipient = AccountAddress::from_hex("0x123").unwrap();
        let response = aptos
            .transfer_fungible_asset(&sender, metadata, recipient, 1000)
            .await
            .unwrap();
        assert_eq!(
            response
                .into_inner()
                .get("success")
                .and_then(serde_json::Value::as_bool),
            Some(true)
        );
    }

    #[cfg(feature = "ed25519")]
    #[tokio::test]
    async fn test_transfer_object() {
        let server = MockServer::start().await;
        mount_build_flow(&server, 0, 4).await;
        mount_submit(&server).await;
        mount_wait(&server).await;

        let aptos = create_mock_aptos(&server);
        let owner = crate::account::Ed25519Account::generate();
        let object = AccountAddress::from_hex("0xb").unwrap();
        let to = AccountAddress::from_hex("0x123").unwrap();
        let response = aptos.transfer_object(&owner, object, to).await.unwrap();
        assert_eq!(
            response
                .into_inner()
                .get("success")
                .and_then(serde_json::Value::as_bool),
            Some(true)
        );
    }

    #[cfg(feature = "ed25519")]
    #[tokio::test]
    async fn test_transfer_digital_asset() {
        let server = MockServer::start().await;
        mount_build_flow(&server, 0, 4).await;
        mount_submit(&server).await;
        mount_wait(&server).await;

        let aptos = create_mock_aptos(&server);
        let owner = crate::account::Ed25519Account::generate();
        let token = AccountAddress::from_hex("0xc").unwrap();
        let to = AccountAddress::from_hex("0x123").unwrap();
        let response = aptos
            .transfer_digital_asset(&owner, token, to)
            .await
            .unwrap();
        assert_eq!(
            response
                .into_inner()
                .get("success")
                .and_then(serde_json::Value::as_bool),
            Some(true)
        );
    }

    // ---------------------------------------------------------------
    // Tables & BCS view functions
    // ---------------------------------------------------------------

    #[tokio::test]
    async fn test_get_table_item() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path_regex(r"^/v1/tables/.+/item$"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!("42")))
            .expect(1)
            .mount(&server)
            .await;

        let aptos = create_mock_aptos(&server);
        let value = aptos
            .get_table_item("0xabc", "address", "u64", serde_json::json!("0x2"))
            .await
            .unwrap();
        assert_eq!(value.as_str(), Some("42"));
    }

    #[tokio::test]
    async fn test_view_bcs_typed() {
        let server = MockServer::start().await;
        // The node prefixes the return values with their count.
        let mut body = vec![1];
        body.extend(aptos_bcs::to_bytes(&1_000_000u64).unwrap());
        Mock::given(method("POST"))
            .and(path("/v1/view"))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(body))
            .expect(1)
            .mount(&server)
            .await;

        let aptos = create_mock_aptos(&server);
        let args = vec![aptos_bcs::to_bytes(&AccountAddress::ONE).unwrap()];
        let balance: u64 = aptos
            .view_bcs("0x1::coin::balance", vec![], args)
            .await
            .unwrap();
        assert_eq!(balance, 1_000_000);
    }

    #[tokio::test]
    async fn test_view_bcs_raw() {
        let server = MockServer::start().await;
        let body = aptos_bcs::to_bytes(&7u64).unwrap();
        Mock::given(method("POST"))
            .and(path("/v1/view"))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(body.clone()))
            .expect(1)
            .mount(&server)
            .await;

        let aptos = create_mock_aptos(&server);
        let args = vec![aptos_bcs::to_bytes(&AccountAddress::ONE).unwrap()];
        let raw = aptos
            .view_bcs_raw("0x1::coin::balance", vec![], args)
            .await
            .unwrap();
        assert_eq!(raw, body);
    }

    // ---------------------------------------------------------------
    // Batch helpers
    // ---------------------------------------------------------------

    #[cfg(feature = "ed25519")]
    #[tokio::test]
    async fn test_submit_batch() {
        let server = MockServer::start().await;
        mount_build_flow(&server, 0, 4).await;
        mount_submit(&server).await;

        let aptos = create_mock_aptos(&server);
        let account = crate::account::Ed25519Account::generate();
        let payloads: Vec<TransactionPayload> = vec![
            crate::transaction::EntryFunction::apt_transfer(AccountAddress::ONE, 1000)
                .unwrap()
                .into(),
            crate::transaction::EntryFunction::apt_transfer(
                AccountAddress::from_hex("0x2").unwrap(),
                2000,
            )
            .unwrap()
            .into(),
        ];

        let results = aptos.submit_batch(&account, payloads).await.unwrap();
        assert_eq!(results.len(), 2);
    }

    #[cfg(feature = "ed25519")]
    #[tokio::test]
    async fn test_batch_transfer_apt() {
        let server = MockServer::start().await;
        mount_build_flow(&server, 0, 4).await;
        mount_submit(&server).await;
        mount_wait(&server).await;

        let aptos = create_mock_aptos(&server);
        let sender = crate::account::Ed25519Account::generate();
        let transfers = vec![
            (AccountAddress::from_hex("0x123").unwrap(), 1000u64),
            (AccountAddress::from_hex("0x456").unwrap(), 2000u64),
        ];

        let results = aptos.batch_transfer_apt(&sender, transfers).await.unwrap();
        assert_eq!(results.len(), 2);
    }
}
