//! Fullnode REST API client.

use crate::api::response::{
    AccountData, AptosResponse, GasEstimation, LedgerInfo, MoveModule, PendingTransaction, Resource,
};
use crate::config::AptosConfig;
use crate::error::{AptosError, AptosResult};
use crate::retry::{RetryConfig, RetryExecutor};
use crate::transaction::simulation::SimulateQueryOptions;
use crate::transaction::types::SignedTransaction;
use crate::types::{AccountAddress, HashValue};
use reqwest::Client;
use reqwest::header::{ACCEPT, CONTENT_TYPE};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;
use url::Url;

const BCS_CONTENT_TYPE: &str = "application/x.aptos.signed_transaction+bcs";
/// `Content-Type` of a request whose body is a BCS-serialized `ViewRequest`.
const BCS_VIEW_REQUEST_CONTENT_TYPE: &str = "application/x.aptos.view_function+bcs";
/// `Accept` value asking the node to BCS-encode the response.
const BCS_VIEW_CONTENT_TYPE: &str = "application/x-bcs";
const JSON_CONTENT_TYPE: &str = "application/json";
/// Default timeout for waiting for a transaction to be committed.
const DEFAULT_TRANSACTION_WAIT_TIMEOUT_SECS: u64 = 30;
/// First delay between polls while waiting for a transaction; doubles each time.
const INITIAL_POLL_INTERVAL: Duration = Duration::from_millis(200);
/// Longest delay between polls while waiting for a transaction.
const MAX_POLL_INTERVAL: Duration = Duration::from_secs(2);
/// How long the last poll, sent when the wait deadline is reached, may take.
const FINAL_POLL_TIMEOUT: Duration = Duration::from_secs(1);
/// How many times a transaction is looked up by hash after its submission
/// ended without a clear answer.
const SUBMISSION_LOOKUP_ATTEMPTS: u32 = 4;
/// Delay between those lookups.
const SUBMISSION_LOOKUP_INTERVAL: Duration = Duration::from_millis(250);

/// Client for the Aptos fullnode REST API.
///
/// The client supports automatic retry with exponential backoff for transient
/// failures. Configure retry behavior via [`AptosConfig::with_retry`].
///
/// # Example
///
/// ```rust,no_run
/// use aptos_sdk::api::FullnodeClient;
/// use aptos_sdk::config::AptosConfig;
/// use aptos_sdk::retry::RetryConfig;
///
/// #[tokio::main]
/// async fn main() -> anyhow::Result<()> {
///     // Default retry configuration
///     let client = FullnodeClient::new(AptosConfig::testnet())?;
///     
///     // Aggressive retry for unstable networks
///     let client = FullnodeClient::new(
///         AptosConfig::testnet().with_retry(RetryConfig::aggressive())
///     )?;
///     
///     // Disable retry for debugging
///     let client = FullnodeClient::new(
///         AptosConfig::testnet().without_retry()
///     )?;
///     
///     let ledger_info = client.get_ledger_info().await?;
///     println!("Ledger version: {:?}", ledger_info.data.version());
///     Ok(())
/// }
/// ```
#[derive(Debug, Clone)]
pub struct FullnodeClient {
    config: AptosConfig,
    client: Client,
    retry_config: Arc<RetryConfig>,
}

impl FullnodeClient {
    /// Creates a new fullnode client.
    ///
    /// # TLS Security
    ///
    /// This client uses `reqwest` with its default TLS configuration, which:
    /// - Validates server certificates against the system's certificate store
    /// - Requires valid TLS certificates for HTTPS connections
    /// - Uses secure TLS versions (TLS 1.2+)
    ///
    /// All Aptos network endpoints (mainnet, testnet, devnet) use HTTPS with
    /// valid certificates. The local configuration uses HTTP for development.
    ///
    /// For custom deployments requiring custom CA certificates, use the
    /// `REQUESTS_CA_BUNDLE` or `SSL_CERT_FILE` environment variables, or
    /// configure a custom `reqwest::Client` and use `from_client()`.
    ///
    /// # Errors
    ///
    /// Returns an error if the HTTP client fails to build (e.g., invalid TLS configuration).
    pub fn new(config: AptosConfig) -> AptosResult<Self> {
        let client = crate::config::build_http_client(
            config.timeout,
            config.pool_config(),
            config.api_key.as_deref(),
        )?;

        let retry_config = Arc::new(config.retry_config().clone());

        Ok(Self {
            config,
            client,
            retry_config,
        })
    }

    /// Returns the base URL for the fullnode.
    pub fn base_url(&self) -> &Url {
        self.config.fullnode_url()
    }

    /// Returns the configuration backing this client.
    pub fn config(&self) -> &AptosConfig {
        &self.config
    }

    /// Calls a view function whose arguments are supplied as **BCS-encoded
    /// bytes**, returning the JSON-decoded result values.
    ///
    /// This differs from [`view`](Self::view), which takes JSON arguments, and
    /// from [`view_bcs`](Self::view_bcs), which also returns the results as BCS.
    ///
    /// Here the entire request is serialized as an on-wire `ViewRequest`
    /// (identical BCS layout to [`crate::transaction::EntryFunction`]) and
    /// posted with the `application/x.aptos.view_function+bcs` content type,
    /// exactly like the TypeScript SDK's `view`. This is the only reliable way
    /// to pass typed arguments such as `Option<String>`, `vector<u8>`, or
    /// `String` to a view function. The response is requested as JSON and
    /// returned as an array of [`serde_json::Value`], one entry per declared
    /// return value.
    ///
    /// # Arguments
    ///
    /// * `function` - Fully qualified function id (e.g. `0x1::coin::balance`).
    /// * `type_args` - Type arguments for generic functions.
    /// * `args` - Each argument already BCS-encoded (e.g. via
    ///   `aptos_bcs::to_bytes`).
    ///
    /// # Errors
    ///
    /// Returns an error if the function id is malformed, the request cannot be
    /// BCS-serialized, the HTTP request fails, or the API returns an error
    /// status code.
    pub async fn view_bcs_args(
        &self,
        function: &str,
        type_args: Vec<crate::types::TypeTag>,
        args: Vec<Vec<u8>>,
    ) -> AptosResult<AptosResponse<Vec<serde_json::Value>>> {
        self.post_bcs_view(
            function,
            type_args,
            args,
            JSON_CONTENT_TYPE,
            |response, max| Self::handle_response_static(response, max),
        )
        .await
    }

    /// Posts a BCS-encoded `ViewRequest`, asking for the response as `accept` and
    /// decoding it with `handle`.
    async fn post_bcs_view<T, Fut>(
        &self,
        function: &str,
        type_args: Vec<crate::types::TypeTag>,
        args: Vec<Vec<u8>>,
        accept: &'static str,
        handle: impl Fn(reqwest::Response, usize) -> Fut,
    ) -> AptosResult<AptosResponse<T>>
    where
        Fut: Future<Output = AptosResult<AptosResponse<T>>>,
    {
        // A `ViewRequest`/`ViewFunction` is BCS-identical to an `EntryFunction`:
        // `module: ModuleId, function: Identifier, ty_args: Vec<TypeTag>,
        // args: Vec<Vec<u8>>`. Reusing `EntryFunction` keeps the wire format in
        // one place and gives us the function-id parsing for free.
        let view_fn =
            crate::transaction::EntryFunction::from_function_id(function, type_args, args)?;
        let body = aptos_bcs::to_bytes(&view_fn).map_err(AptosError::bcs)?;
        let url = self.build_url("view");
        let max_response_size = self.config.pool_config().max_response_size;

        let handle = &handle;
        let executor = RetryExecutor::from_shared(self.retry_config.clone());
        executor
            .execute(|| {
                let request = self
                    .client
                    .post(url.clone())
                    .header(CONTENT_TYPE, BCS_VIEW_REQUEST_CONTENT_TYPE)
                    .header(ACCEPT, accept)
                    .body(body.clone());
                async move { handle(request.send().await?, max_response_size).await }
            })
            .await
    }

    /// Returns the retry configuration.
    pub fn retry_config(&self) -> &RetryConfig {
        &self.retry_config
    }

    // === Ledger Info ===

    /// Gets the current ledger information.
    ///
    /// # Errors
    ///
    /// Returns an error if the HTTP request fails, the API returns an error status code,
    /// or the response cannot be parsed as JSON.
    pub async fn get_ledger_info(&self) -> AptosResult<AptosResponse<LedgerInfo>> {
        let url = self.build_url("");
        self.get_json(url).await
    }

    // === Account ===

    /// Gets account information.
    ///
    /// # Errors
    ///
    /// Returns an error if the HTTP request fails, the API returns an error status code,
    /// the response cannot be parsed as JSON, or the account is not found (404).
    pub async fn get_account(
        &self,
        address: AccountAddress,
    ) -> AptosResult<AptosResponse<AccountData>> {
        let url = self.build_url(&format!("accounts/{address}"));
        self.get_json(url).await
    }

    /// Gets the sequence number for an account.
    ///
    /// # Errors
    ///
    /// Returns an error if fetching the account fails, the account is not found (404),
    /// or the sequence number cannot be parsed from the account data.
    pub async fn get_sequence_number(&self, address: AccountAddress) -> AptosResult<u64> {
        let account = self.get_account(address).await?;
        account
            .data
            .sequence_number()
            .map_err(|e| AptosError::Internal(format!("failed to parse sequence number: {e}")))
    }

    /// Gets all resources for an account in a single page (uses the
    /// fullnode's default page size; large accounts may be truncated).
    ///
    /// For paginated access on accounts that hold many resources, use
    /// [`get_account_resources_paginated`](Self::get_account_resources_paginated).
    ///
    /// # Errors
    ///
    /// Returns an error if the HTTP request fails, the API returns an error status code,
    /// or the response cannot be parsed as JSON.
    pub async fn get_account_resources(
        &self,
        address: AccountAddress,
    ) -> AptosResult<AptosResponse<Vec<Resource>>> {
        self.get_account_resources_paginated(address, None, None)
            .await
    }

    /// Gets resources for an account with explicit pagination cursors.
    ///
    /// * `start` -- opaque cursor token returned by the previous page in
    ///   the `x-aptos-cursor` header (and surfaced as
    ///   [`AptosResponse::cursor`](super::response::AptosResponse#field.cursor)).
    ///   The type is `Option<&str>` rather than `Option<u64>` so opaque
    ///   non-numeric cursors round-trip losslessly. Pass `None` for the
    ///   first page; for subsequent pages forward
    ///   `previous_response.cursor.as_deref()`.
    /// * `limit` -- maximum number of resources to return on this page.
    ///   The fullnode caps this server-side; callers should not assume
    ///   their requested limit is honored verbatim.
    ///
    /// Matches the TypeScript SDK's `getAccountResources({ start, limit })`.
    ///
    /// # Errors
    ///
    /// Returns an error if the HTTP request fails, the API returns an error status code,
    /// or the response cannot be parsed as JSON.
    pub async fn get_account_resources_paginated(
        &self,
        address: AccountAddress,
        start: Option<&str>,
        limit: Option<u16>,
    ) -> AptosResult<AptosResponse<Vec<Resource>>> {
        let mut url = self.build_url(&format!("accounts/{address}/resources"));
        append_start_limit(&mut url, start, limit);
        self.get_json(url).await
    }

    /// Gets a specific resource for an account.
    ///
    /// # Errors
    ///
    /// Returns an error if the HTTP request fails, the API returns an error status code,
    /// the response cannot be parsed as JSON, or the resource is not found (404).
    pub async fn get_account_resource(
        &self,
        address: AccountAddress,
        resource_type: &str,
    ) -> AptosResult<AptosResponse<Resource>> {
        let url = self.build_url(&format!(
            "accounts/{}/resource/{}",
            address,
            urlencoding::encode(resource_type)
        ));
        self.get_json(url).await
    }

    /// Gets all modules for an account in a single page (uses the
    /// fullnode's default page size; accounts that publish many modules
    /// may be truncated).
    ///
    /// For paginated access, use
    /// [`get_account_modules_paginated`](Self::get_account_modules_paginated).
    ///
    /// # Errors
    ///
    /// Returns an error if the HTTP request fails, the API returns an error status code,
    /// or the response cannot be parsed as JSON.
    pub async fn get_account_modules(
        &self,
        address: AccountAddress,
    ) -> AptosResult<AptosResponse<Vec<MoveModule>>> {
        self.get_account_modules_paginated(address, None, None)
            .await
    }

    /// Gets modules for an account with explicit pagination cursors.
    ///
    /// See [`get_account_resources_paginated`](Self::get_account_resources_paginated)
    /// for `start` / `limit` semantics; they are interpreted the same way
    /// by the fullnode.
    ///
    /// # Errors
    ///
    /// Returns an error if the HTTP request fails, the API returns an error status code,
    /// or the response cannot be parsed as JSON.
    pub async fn get_account_modules_paginated(
        &self,
        address: AccountAddress,
        start: Option<&str>,
        limit: Option<u16>,
    ) -> AptosResult<AptosResponse<Vec<MoveModule>>> {
        let mut url = self.build_url(&format!("accounts/{address}/modules"));
        append_start_limit(&mut url, start, limit);
        self.get_json(url).await
    }

    /// Gets a specific module for an account.
    ///
    /// # Errors
    ///
    /// Returns an error if the HTTP request fails, the API returns an error status code,
    /// the response cannot be parsed as JSON, or the module is not found (404).
    pub async fn get_account_module(
        &self,
        address: AccountAddress,
        module_name: &str,
    ) -> AptosResult<AptosResponse<MoveModule>> {
        let url = self.build_url(&format!("accounts/{address}/module/{module_name}"));
        self.get_json(url).await
    }

    // === Balance ===

    /// Gets the APT balance for an account in octas.
    ///
    /// # Errors
    ///
    /// Returns an error if the view function call fails, the response cannot be parsed,
    /// or the balance value cannot be converted to u64.
    pub async fn get_account_balance(&self, address: AccountAddress) -> AptosResult<u64> {
        // Use the coin::balance view function which works with both legacy CoinStore
        // and the newer Fungible Asset standard
        let result = self
            .view(
                "0x1::coin::balance",
                vec!["0x1::aptos_coin::AptosCoin".to_string()],
                vec![serde_json::json!(address.to_string())],
            )
            .await?;

        // The view function returns an array with a single string value
        let balance_str = result
            .data
            .first()
            .and_then(|v| v.as_str())
            .ok_or_else(|| AptosError::Internal("failed to parse balance response".into()))?;

        balance_str
            .parse()
            .map_err(|_| AptosError::Internal("failed to parse balance as u64".into()))
    }

    // === Transactions ===

    /// Submits a signed transaction.
    ///
    /// Transient errors are retried with the same signed bytes, which is safe:
    /// a transaction can only be committed once. If an attempt ends without a
    /// clear answer (a transport error, a timeout, or a 5xx response) and no
    /// later attempt is accepted, the transaction is looked up by its locally
    /// computed hash. If the node knows it, pending or committed, it counts as
    /// submitted and is returned as such.
    ///
    /// # Errors
    ///
    /// Returns [`AptosError::SubmissionUnknown`], which carries the hash, if it is
    /// not known whether the node accepted the transaction. Check that hash before
    /// building a replacement transaction.
    ///
    /// Otherwise returns an error if the transaction cannot be serialized to BCS or
    /// the node definitely rejected it.
    pub async fn submit_transaction(
        &self,
        signed_txn: &SignedTransaction,
    ) -> AptosResult<AptosResponse<PendingTransaction>> {
        let url = self.build_url("transactions");
        let bcs_bytes = signed_txn.to_bcs()?;
        let max_response_size = self.config.pool_config().max_response_size;
        // Set once any attempt may have reached the node without us learning
        // the result. From then on even a definite rejection is suspect: a
        // retry of a transaction that was already committed is answered with
        // SEQUENCE_NUMBER_TOO_OLD.
        let outcome_unknown = AtomicBool::new(false);

        let executor = RetryExecutor::from_shared(self.retry_config.clone());
        let result = executor
            .execute(|| {
                let request = self
                    .client
                    .post(url.clone())
                    .header(CONTENT_TYPE, BCS_CONTENT_TYPE)
                    .header(ACCEPT, JSON_CONTENT_TYPE)
                    .body(bcs_bytes.clone());
                let outcome_unknown = &outcome_unknown;
                async move {
                    let result = match request.send().await {
                        Ok(response) => {
                            Self::handle_response_static(response, max_response_size).await
                        }
                        Err(e) => Err(AptosError::Http(e)),
                    };
                    if let Err(e) = &result
                        && is_ambiguous_submission_error(e)
                    {
                        outcome_unknown.store(true, Ordering::Relaxed);
                    }
                    result
                }
            })
            .await;

        match result {
            Err(error) if outcome_unknown.into_inner() => {
                self.resolve_unknown_submission(signed_txn, error).await
            }
            result => result,
        }
    }

    /// Decides what to report for a submission that may or may not have reached
    /// the node, by looking the transaction up by its locally computed hash.
    async fn resolve_unknown_submission(
        &self,
        signed_txn: &SignedTransaction,
        error: AptosError,
    ) -> AptosResult<AptosResponse<PendingTransaction>> {
        let hash = signed_txn.hash()?;
        for attempt in 0..SUBMISSION_LOOKUP_ATTEMPTS {
            if attempt > 0 {
                tokio::time::sleep(SUBMISSION_LOOKUP_INTERVAL).await;
            }
            if let Ok(found) = self.fetch_transaction_by_hash_once(&hash).await {
                let raw_txn = &signed_txn.raw_txn;
                return Ok(found.map(|_| PendingTransaction {
                    hash,
                    sender: raw_txn.sender.to_string(),
                    sequence_number: raw_txn.sequence_number.to_string(),
                    max_gas_amount: raw_txn.max_gas_amount.to_string(),
                    gas_unit_price: raw_txn.gas_unit_price.to_string(),
                    expiration_timestamp_secs: raw_txn.expiration_timestamp_secs.to_string(),
                }));
            }
        }
        Err(AptosError::SubmissionUnknown {
            hash: hash.to_string(),
            source: Box::new(error),
        })
    }

    /// Submits a transaction and waits for it to be committed.
    ///
    /// # Errors
    ///
    /// Returns an error if transaction submission fails, the transaction times out waiting
    /// for commitment, the transaction execution fails, or any HTTP/API errors occur.
    pub async fn submit_and_wait(
        &self,
        signed_txn: &SignedTransaction,
        timeout: Option<Duration>,
    ) -> AptosResult<AptosResponse<serde_json::Value>> {
        let pending = self.submit_transaction(signed_txn).await?;
        self.wait_for_transaction(&pending.data.hash, timeout).await
    }

    /// Gets a transaction by hash.
    ///
    /// # Errors
    ///
    /// Returns an error if the HTTP request fails, the API returns an error status code,
    /// the response cannot be parsed as JSON, or the transaction is not found (404).
    pub async fn get_transaction_by_hash(
        &self,
        hash: &HashValue,
    ) -> AptosResult<AptosResponse<serde_json::Value>> {
        let url = self.build_url(&format!("transactions/by_hash/{hash}"));
        self.get_json(url).await
    }

    /// Gets a committed transaction by its ledger version.
    ///
    /// # Errors
    ///
    /// Returns an error if the HTTP request fails, the API returns an error status code,
    /// the response cannot be parsed as JSON, or the transaction is not found (404).
    pub async fn get_transaction_by_version(
        &self,
        version: u64,
    ) -> AptosResult<AptosResponse<serde_json::Value>> {
        let url = self.build_url(&format!("transactions/by_version/{version}"));
        self.get_json(url).await
    }

    /// Lists committed transactions in ascending ledger-version order.
    ///
    /// `start` is the ledger version to begin at. When `None`, the fullnode
    /// returns the most recent page (the last `limit` transactions) but the
    /// transactions within that page are still ordered oldest-to-newest by
    /// version. `limit` bounds the page size (the fullnode caps this
    /// regardless of the requested value).
    ///
    /// # Errors
    ///
    /// Returns an error if the HTTP request fails, the API returns an error status code,
    /// or the response cannot be parsed as JSON.
    pub async fn get_transactions(
        &self,
        start: Option<u64>,
        limit: Option<u16>,
    ) -> AptosResult<AptosResponse<Vec<serde_json::Value>>> {
        let mut url = self.build_url("transactions");
        {
            let mut query = url.query_pairs_mut();
            if let Some(start) = start {
                query.append_pair("start", &start.to_string());
            }
            if let Some(limit) = limit {
                query.append_pair("limit", &limit.to_string());
            }
        }
        self.get_json(url).await
    }

    /// Lists transactions sent by a specific account, ordered by the account's
    /// sequence number.
    ///
    /// `start` is the sequence number to begin at (defaults to `0` when `None`);
    /// `limit` bounds the page size.
    ///
    /// # Errors
    ///
    /// Returns an error if the HTTP request fails, the API returns an error status code,
    /// or the response cannot be parsed as JSON.
    pub async fn get_account_transactions(
        &self,
        address: AccountAddress,
        start: Option<u64>,
        limit: Option<u16>,
    ) -> AptosResult<AptosResponse<Vec<serde_json::Value>>> {
        let mut url = self.build_url(&format!("accounts/{address}/transactions"));
        {
            let mut query = url.query_pairs_mut();
            if let Some(start) = start {
                query.append_pair("start", &start.to_string());
            }
            if let Some(limit) = limit {
                query.append_pair("limit", &limit.to_string());
            }
        }
        self.get_json(url).await
    }

    /// Waits for a transaction to be committed.
    ///
    /// Polls with exponential backoff, starting at 200ms and doubling up to 2s.
    /// "Not found", rate limiting (429), 408, 5xx, and transport errors are
    /// treated as transient, and polling continues until `timeout` (30 seconds by
    /// default). The timeout also bounds every request and every delay; once it
    /// is reached the transaction is polled one last time, for at most a second.
    ///
    /// # Errors
    ///
    /// Returns [`AptosError::TransactionTimeout`] if the transaction was not seen as
    /// committed in time. **It may still be committed afterwards**: transactions
    /// built by this SDK expire after 10 minutes by default, which is longer than
    /// the default wait.
    ///
    /// Returns [`AptosError::ExecutionFailed`] if the transaction was committed but
    /// failed, or an API error if the node answers with any other 4xx status.
    pub async fn wait_for_transaction(
        &self,
        hash: &HashValue,
        timeout: Option<Duration>,
    ) -> AptosResult<AptosResponse<serde_json::Value>> {
        let response = self.wait_for_commit(hash, timeout).await?;
        let success = response
            .data
            .get("success")
            .and_then(serde_json::Value::as_bool);
        if success == Some(false) {
            let vm_status = response
                .data
                .get("vm_status")
                .and_then(|v| v.as_str())
                .unwrap_or("unknown")
                .to_string();
            return Err(AptosError::ExecutionFailed { vm_status });
        }
        Ok(response)
    }

    /// Waits for a transaction to be committed and returns it whether or not its
    /// execution succeeded. See [`wait_for_transaction`](Self::wait_for_transaction).
    pub(crate) async fn wait_for_commit(
        &self,
        hash: &HashValue,
        timeout: Option<Duration>,
    ) -> AptosResult<AptosResponse<serde_json::Value>> {
        let timeout = timeout.unwrap_or(Duration::from_secs(DEFAULT_TRANSACTION_WAIT_TIMEOUT_SECS));
        let start = tokio::time::Instant::now();
        let mut interval = INITIAL_POLL_INTERVAL;
        let mut last_error;

        loop {
            let remaining = timeout.saturating_sub(start.elapsed());
            let is_last_poll = remaining.is_zero();
            let request_timeout = if is_last_poll {
                FINAL_POLL_TIMEOUT
            } else {
                remaining
            };

            let mut retry_after = None;
            match tokio::time::timeout(request_timeout, self.fetch_transaction_by_hash_once(hash))
                .await
            {
                // Committed transactions have a version, pending ones do not.
                Ok(Ok(response)) if response.data.get("version").is_some() => {
                    return Ok(response);
                }
                Ok(Ok(_)) => last_error = None,
                Ok(Err(error)) if is_transient_poll_error(&error) => {
                    if let AptosError::RateLimited { retry_after_secs } = &error {
                        retry_after = retry_after_secs.map(Duration::from_secs);
                    }
                    last_error = Some(Box::new(error));
                }
                Ok(Err(error)) => return Err(error),
                Err(_) => {
                    last_error = Some(Box::new(AptosError::Other(anyhow::anyhow!(
                        "the last request did not finish before the deadline"
                    ))));
                }
            }

            if is_last_poll {
                return Err(AptosError::TransactionTimeout {
                    hash: hash.to_string(),
                    timeout_secs: timeout.as_secs(),
                    last_error,
                });
            }

            // Respect Retry-After, but never sleep past the deadline.
            let delay = interval.max(retry_after.unwrap_or_default());
            let remaining = timeout.saturating_sub(start.elapsed());
            tokio::time::sleep(delay.min(remaining)).await;
            interval = std::cmp::min(interval * 2, MAX_POLL_INTERVAL);
        }
    }

    /// Fetches a transaction by hash with a single request and no retries, for
    /// callers that run their own polling loop.
    async fn fetch_transaction_by_hash_once(
        &self,
        hash: &HashValue,
    ) -> AptosResult<AptosResponse<serde_json::Value>> {
        let response = self
            .client
            .get(self.build_url(&format!("transactions/by_hash/{hash}")))
            .header(ACCEPT, JSON_CONTENT_TYPE)
            .send()
            .await?;
        let max_response_size = self.config.pool_config().max_response_size;
        Self::handle_response_static(response, max_response_size).await
    }

    /// Simulates a transaction.
    ///
    /// Delegates to [`simulate_transaction_with_options`](Self::simulate_transaction_with_options) with `None` for options.
    ///
    /// The request body is derived from `signed_txn` after rewriting authenticators for the
    /// simulate endpoint (see [`SignedTransaction::for_simulate_endpoint`]).
    ///
    /// # Errors
    ///
    /// Returns an error if the transaction cannot be serialized to BCS, the HTTP request fails,
    /// the API returns an error status code, or the response cannot be parsed as JSON.
    pub async fn simulate_transaction(
        &self,
        signed_txn: &SignedTransaction,
    ) -> AptosResult<AptosResponse<Vec<serde_json::Value>>> {
        self.simulate_transaction_with_options(signed_txn, None as Option<SimulateQueryOptions>)
            .await
    }

    /// Simulates a transaction with optional query parameters.
    ///
    /// Pass [`SimulateQueryOptions`] to request gas estimation behavior
    /// (e.g. `estimate_gas_unit_price`, `estimate_max_gas_amount`) as query
    /// parameters to the `/transactions/simulate` endpoint.
    ///
    /// Authenticators on `signed_txn` are rewritten client-side (via
    /// [`SignedTransaction::for_simulate_endpoint`]) before BCS serialization so the
    /// fullnode never receives a cryptographically valid signature (which it rejects with
    /// HTTP 400).
    ///
    /// # Errors
    ///
    /// Returns an error if the transaction cannot be serialized to BCS, the HTTP request fails,
    /// the API returns an error status code, or the response cannot be parsed as JSON.
    pub async fn simulate_transaction_with_options(
        &self,
        signed_txn: &SignedTransaction,
        options: impl Into<Option<SimulateQueryOptions>>,
    ) -> AptosResult<AptosResponse<Vec<serde_json::Value>>> {
        let mut url = self.build_url("transactions/simulate");
        if let Some(opts) = options.into() {
            let mut pairs = url.query_pairs_mut();
            if opts.estimate_gas_unit_price {
                pairs.append_pair("estimate_gas_unit_price", "true");
            }
            if opts.estimate_max_gas_amount {
                pairs.append_pair("estimate_max_gas_amount", "true");
            }
            if opts.estimate_prioritized_gas_unit_price {
                pairs.append_pair("estimate_prioritized_gas_unit_price", "true");
            }
        }
        let bcs_bytes = signed_txn.for_simulate_endpoint().to_bcs()?;
        let client = self.client.clone();
        let retry_config = self.retry_config.clone();
        let max_response_size = self.config.pool_config().max_response_size;

        let executor = RetryExecutor::from_shared(retry_config);
        executor
            .execute(|| {
                let client = client.clone();
                let url = url.clone();
                let bcs_bytes = bcs_bytes.clone();
                async move {
                    let response = client
                        .post(url)
                        .header(CONTENT_TYPE, BCS_CONTENT_TYPE)
                        .header(ACCEPT, JSON_CONTENT_TYPE)
                        .body(bcs_bytes)
                        .send()
                        .await?;

                    Self::handle_response_static(response, max_response_size).await
                }
            })
            .await
    }

    // === Gas ===

    /// Gets the current gas estimation.
    ///
    /// # Errors
    ///
    /// Returns an error if the HTTP request fails, the API returns an error status code,
    /// or the response cannot be parsed as JSON.
    pub async fn estimate_gas_price(&self) -> AptosResult<AptosResponse<GasEstimation>> {
        let url = self.build_url("estimate_gas_price");
        self.get_json(url).await
    }

    // === View Functions ===

    /// Calls a view function.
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
    ) -> AptosResult<AptosResponse<Vec<serde_json::Value>>> {
        let url = self.build_url("view");

        let body = serde_json::json!({
            "function": function,
            "type_arguments": type_args,
            "arguments": args,
        });

        let client = self.client.clone();
        let retry_config = self.retry_config.clone();
        let max_response_size = self.config.pool_config().max_response_size;

        let executor = RetryExecutor::from_shared(retry_config);
        executor
            .execute(|| {
                let client = client.clone();
                let url = url.clone();
                let body = body.clone();
                async move {
                    let response = client
                        .post(url)
                        .header(CONTENT_TYPE, JSON_CONTENT_TYPE)
                        .header(ACCEPT, JSON_CONTENT_TYPE)
                        .json(&body)
                        .send()
                        .await?;

                    Self::handle_response_static(response, max_response_size).await
                }
            })
            .await
    }

    /// Calls a view function using BCS encoding for both inputs and outputs.
    ///
    /// This method provides lossless serialization by using BCS (Binary Canonical Serialization)
    /// instead of JSON, which is important for large integers (u128, u256) and other types
    /// where JSON can lose precision.
    ///
    /// # Arguments
    ///
    /// * `function` - The fully qualified function name (e.g., `0x1::coin::balance`)
    /// * `type_args` - Type arguments as strings (e.g., `0x1::aptos_coin::AptosCoin`)
    /// * `args` - Pre-serialized BCS arguments as byte vectors
    ///
    /// # Returns
    ///
    /// Returns the response body exactly as the node sent it. This is **not** just
    /// the return value: it is the number of return values as a ULEB128 integer,
    /// followed by the BCS encoding of each of them. A function returning a single
    /// `u64` of 7 yields `01 0700000000000000`.
    ///
    /// Use [`decode_view_bcs`] to decode it, or
    /// [`Aptos::view_bcs`](crate::Aptos::view_bcs) to call and decode in one step.
    ///
    /// # Errors
    ///
    /// Returns an error if the function id or a type argument is malformed, the HTTP
    /// request fails, or the API returns an error status code.
    pub async fn view_bcs(
        &self,
        function: &str,
        type_args: Vec<String>,
        args: Vec<Vec<u8>>,
    ) -> AptosResult<AptosResponse<Vec<u8>>> {
        let type_args = type_args
            .iter()
            .map(|t| crate::types::TypeTag::from_str_strict(t))
            .collect::<AptosResult<Vec<_>>>()?;

        self.post_bcs_view(
            function,
            type_args,
            args,
            BCS_VIEW_CONTENT_TYPE,
            |response, max_response_size| async move {
                if !response.status().is_success() {
                    return Err(Self::error_from_response(response).await);
                }
                // SECURITY: Stream body with size limit to prevent OOM
                // from malicious responses (including chunked encoding).
                let bytes =
                    crate::config::read_response_bounded(response, max_response_size).await?;
                Ok(AptosResponse::new(bytes))
            },
        )
        .await
    }

    // === Tables ===

    /// Reads an item from a Move table by its key.
    ///
    /// Table state is not addressable as a normal account resource, so the
    /// fullnode exposes a dedicated `POST /tables/{handle}/item` endpoint that
    /// takes the table's key/value Move types and the (JSON-encoded) key, and
    /// returns the stored value. This mirrors the TypeScript SDK's
    /// `getTableItem`.
    ///
    /// # Arguments
    ///
    /// * `handle` - The table handle (the address-like `0x…` identifier of the
    ///   `Table` on chain, e.g. read from a resource field).
    /// * `key_type` - The Move type of the key (e.g. `address`, `u64`,
    ///   `0x1::string::String`).
    /// * `value_type` - The Move type of the stored value.
    /// * `key` - The key to look up, encoded as the fullnode expects it in JSON
    ///   (e.g. `serde_json::json!("0x1")` for an `address` key).
    ///
    /// # Errors
    ///
    /// Returns an error if the request cannot be serialized, the HTTP request
    /// fails, the API returns an error status code (including 404 when the key
    /// is absent from the table), or the response cannot be parsed as JSON.
    pub async fn get_table_item(
        &self,
        handle: &str,
        key_type: &str,
        value_type: &str,
        key: serde_json::Value,
    ) -> AptosResult<AptosResponse<serde_json::Value>> {
        let url = self.build_url(&format!("tables/{}/item", urlencoding::encode(handle)));
        let body = serde_json::json!({
            "key_type": key_type,
            "value_type": value_type,
            "key": key,
        });
        self.post_json(url, &body).await
    }

    // === Events ===

    /// Gets events emitted from an account by their creation number.
    ///
    /// Each `EventHandle` an account owns has a unique creation number; this
    /// endpoint returns the events for one such handle without needing to know
    /// the handle's Move struct type (unlike
    /// [`get_events_by_event_handle`](Self::get_events_by_event_handle)). Mirrors
    /// the TypeScript SDK's `getAccountEventsByCreationNumber`.
    ///
    /// # Errors
    ///
    /// Returns an error if the HTTP request fails, the API returns an error status code,
    /// or the response cannot be parsed as JSON.
    pub async fn get_events_by_creation_number(
        &self,
        address: AccountAddress,
        creation_number: u64,
        start: Option<u64>,
        limit: Option<u64>,
    ) -> AptosResult<AptosResponse<Vec<serde_json::Value>>> {
        let mut url = self.build_url(&format!("accounts/{address}/events/{creation_number}"));
        {
            let mut query = url.query_pairs_mut();
            if let Some(start) = start {
                query.append_pair("start", &start.to_string());
            }
            if let Some(limit) = limit {
                query.append_pair("limit", &limit.to_string());
            }
        }
        self.get_json(url).await
    }

    /// Gets events by event handle.
    ///
    /// # Errors
    ///
    /// Returns an error if the HTTP request fails, the API returns an error status code,
    /// or the response cannot be parsed as JSON.
    pub async fn get_events_by_event_handle(
        &self,
        address: AccountAddress,
        event_handle_struct: &str,
        field_name: &str,
        start: Option<u64>,
        limit: Option<u64>,
    ) -> AptosResult<AptosResponse<Vec<serde_json::Value>>> {
        let mut url = self.build_url(&format!(
            "accounts/{}/events/{}/{}",
            address,
            urlencoding::encode(event_handle_struct),
            field_name
        ));

        {
            let mut query = url.query_pairs_mut();
            if let Some(start) = start {
                query.append_pair("start", &start.to_string());
            }
            if let Some(limit) = limit {
                query.append_pair("limit", &limit.to_string());
            }
        }

        self.get_json(url).await
    }

    // === Blocks ===

    /// Gets block by height.
    ///
    /// # Errors
    ///
    /// Returns an error if the HTTP request fails, the API returns an error status code,
    /// the response cannot be parsed as JSON, or the block is not found (404).
    pub async fn get_block_by_height(
        &self,
        height: u64,
        with_transactions: bool,
    ) -> AptosResult<AptosResponse<serde_json::Value>> {
        let mut url = self.build_url(&format!("blocks/by_height/{height}"));
        url.query_pairs_mut()
            .append_pair("with_transactions", &with_transactions.to_string());
        self.get_json(url).await
    }

    /// Gets block by version.
    ///
    /// # Errors
    ///
    /// Returns an error if the HTTP request fails, the API returns an error status code,
    /// the response cannot be parsed as JSON, or the block is not found (404).
    pub async fn get_block_by_version(
        &self,
        version: u64,
        with_transactions: bool,
    ) -> AptosResult<AptosResponse<serde_json::Value>> {
        let mut url = self.build_url(&format!("blocks/by_version/{version}"));
        url.query_pairs_mut()
            .append_pair("with_transactions", &with_transactions.to_string());
        self.get_json(url).await
    }

    // === Helper Methods ===

    fn build_url(&self, path: &str) -> Url {
        let mut url = self.config.fullnode_url().clone();
        if !path.is_empty() {
            // Avoid format! allocations by building the path string manually
            let base_path = url.path();
            let needs_slash = !base_path.ends_with('/');
            let new_len = base_path.len() + path.len() + usize::from(needs_slash);
            let mut new_path = String::with_capacity(new_len);
            new_path.push_str(base_path);
            if needs_slash {
                new_path.push('/');
            }
            new_path.push_str(path);
            url.set_path(&new_path);
        }
        url
    }

    async fn get_json<T: for<'de> serde::Deserialize<'de>>(
        &self,
        url: Url,
    ) -> AptosResult<AptosResponse<T>> {
        let client = self.client.clone();
        let url_clone = url.clone();
        let retry_config = self.retry_config.clone();
        let max_response_size = self.config.pool_config().max_response_size;

        let executor = RetryExecutor::from_shared(retry_config);
        executor
            .execute(|| {
                let client = client.clone();
                let url = url_clone.clone();
                async move {
                    let response = client
                        .get(url)
                        .header(ACCEPT, JSON_CONTENT_TYPE)
                        .send()
                        .await?;

                    Self::handle_response_static(response, max_response_size).await
                }
            })
            .await
    }

    /// Posts a JSON body and deserializes the JSON response.
    ///
    /// Shares the retry/backoff and bounded-response handling with
    /// [`get_json`](Self::get_json); used by read endpoints that require a
    /// request body (e.g. table-item lookups). Retries are safe because these
    /// endpoints are read-only and idempotent.
    async fn post_json<B: serde::Serialize, T: for<'de> serde::Deserialize<'de>>(
        &self,
        url: Url,
        body: &B,
    ) -> AptosResult<AptosResponse<T>> {
        let body = serde_json::to_vec(body)?;
        let client = self.client.clone();
        let retry_config = self.retry_config.clone();
        let max_response_size = self.config.pool_config().max_response_size;

        let executor = RetryExecutor::from_shared(retry_config);
        executor
            .execute(|| {
                let client = client.clone();
                let url = url.clone();
                let body = body.clone();
                async move {
                    let response = client
                        .post(url)
                        .header(CONTENT_TYPE, JSON_CONTENT_TYPE)
                        .header(ACCEPT, JSON_CONTENT_TYPE)
                        .body(body)
                        .send()
                        .await?;

                    Self::handle_response_static(response, max_response_size).await
                }
            })
            .await
    }

    /// Turns a non-success response into an [`AptosError`].
    async fn error_from_response(response: reqwest::Response) -> AptosError {
        let status_code = response.status().as_u16();
        if status_code == 429 {
            // SECURITY: Return specific RateLimited error with Retry-After info
            // This allows callers to respect the server's rate limiting
            return AptosError::RateLimited {
                retry_after_secs: crate::config::retry_after_secs(&response),
            };
        }
        // SECURITY: `read_error_body` bounds how much is read, and the message is
        // truncated, to prevent OOM from servers sending huge error responses.
        // The body is parsed before truncating so that a long VM status does not
        // cost us the error codes.
        let text = crate::config::read_error_body(response).await;
        let Ok(body) = serde_json::from_str::<serde_json::Value>(&text) else {
            let message = if text.trim().is_empty() {
                "Unknown error".to_string()
            } else {
                crate::config::truncate_error_message(text)
            };
            return AptosError::api(status_code, message);
        };
        let message = body
            .get("message")
            .and_then(|v| v.as_str())
            .unwrap_or("Unknown error")
            .to_string();
        AptosError::api_with_details(
            status_code,
            crate::config::truncate_error_message(message),
            body.get("error_code")
                .and_then(|v| v.as_str())
                .map(ToString::to_string),
            body.get("vm_error_code")
                .and_then(serde_json::Value::as_u64),
        )
    }

    /// Handles an HTTP response without retry (for internal use).
    ///
    /// # Security
    ///
    /// This method enforces `max_response_size` on the actual response body,
    /// not just the Content-Length header, to prevent memory exhaustion even
    /// when the server uses chunked transfer encoding.
    async fn handle_response_static<T: for<'de> serde::Deserialize<'de>>(
        response: reqwest::Response,
        max_response_size: usize,
    ) -> AptosResult<AptosResponse<T>> {
        let status = response.status();

        // Extract headers before consuming response body
        let ledger_version = response
            .headers()
            .get("x-aptos-ledger-version")
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.parse().ok());
        let ledger_timestamp = response
            .headers()
            .get("x-aptos-ledger-timestamp")
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.parse().ok());
        let epoch = response
            .headers()
            .get("x-aptos-epoch")
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.parse().ok());
        let block_height = response
            .headers()
            .get("x-aptos-block-height")
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.parse().ok());
        let oldest_ledger_version = response
            .headers()
            .get("x-aptos-oldest-ledger-version")
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.parse().ok());
        let cursor = response
            .headers()
            .get("x-aptos-cursor")
            .and_then(|v| v.to_str().ok())
            .map(ToString::to_string);

        if status.is_success() {
            // SECURITY: Stream body with size limit to prevent OOM
            // from malicious responses (including chunked encoding).
            let bytes = crate::config::read_response_bounded(response, max_response_size).await?;
            let data: T = serde_json::from_slice(&bytes)?;
            Ok(AptosResponse {
                data,
                ledger_version,
                ledger_timestamp,
                epoch,
                block_height,
                oldest_ledger_version,
                cursor,
            })
        } else {
            Err(Self::error_from_response(response).await)
        }
    }

    /// Legacy `handle_response` - delegates to static version.
    #[allow(dead_code)]
    async fn handle_response<T: for<'de> serde::Deserialize<'de>>(
        &self,
        response: reqwest::Response,
    ) -> AptosResult<AptosResponse<T>> {
        let max_response_size = self.config.pool_config().max_response_size;
        Self::handle_response_static(response, max_response_size).await
    }
}

/// Decodes the response of a BCS view call (see [`FullnodeClient::view_bcs`]).
///
/// The response is the number of return values followed by the values themselves:
///
/// * a function with one return value decodes as `T`,
/// * a function with several decodes as a tuple, e.g. `(u64, bool)`,
/// * a function with none decodes as `()`.
///
/// # Errors
///
/// Returns an error if the bytes are not a valid response or do not match `T`
/// exactly; bytes left over after decoding `T` are an error.
pub fn decode_view_bcs<T: serde::de::DeserializeOwned>(bytes: &[u8]) -> AptosResult<T> {
    // The count is a ULEB128 u32. Its value is not needed: the length of the
    // encoding is, and a mismatch with `T` shows up as missing or extra bytes.
    let count_len = bytes
        .iter()
        .take(5)
        .position(|b| b & 0x80 == 0)
        .ok_or_else(|| AptosError::Bcs("view response has no return value count".into()))?
        + 1;
    aptos_bcs::from_bytes(&bytes[count_len..]).map_err(AptosError::bcs)
}

/// Whether a failed submission attempt may still have reached the node.
fn is_ambiguous_submission_error(error: &AptosError) -> bool {
    match error {
        // Failing to connect is the one transport error where the request is
        // known not to have been sent.
        #[cfg(not(target_arch = "wasm32"))]
        AptosError::Http(e) => !(e.is_connect() || e.is_builder()),
        #[cfg(target_arch = "wasm32")]
        AptosError::Http(_) => true,
        // A success status whose body could not be used: the node accepted it.
        AptosError::Json(_) => true,
        AptosError::Api { status_code, .. } => {
            *status_code == 408 || *status_code >= 500 || (200..300).contains(status_code)
        }
        _ => false,
    }
}

/// Whether an error while polling for a transaction is worth polling through.
fn is_transient_poll_error(error: &AptosError) -> bool {
    match error {
        AptosError::Http(_) | AptosError::RateLimited { .. } => true,
        AptosError::Api { status_code, .. } => {
            matches!(status_code, 404 | 408 | 429) || *status_code >= 500
        }
        _ => false,
    }
}

/// Appends `start` and `limit` query parameters to `url` when present.
///
/// Shared by paginated REST endpoints (`/accounts/{addr}/resources`,
/// `/accounts/{addr}/modules`, ...) so the formatting stays consistent.
/// `start` is forwarded verbatim as a string so opaque pagination cursors
/// returned in the `x-aptos-cursor` header round-trip losslessly (the
/// fullnode does not promise numeric cursors).
fn append_start_limit(url: &mut Url, start: Option<&str>, limit: Option<u16>) {
    if start.is_none() && limit.is_none() {
        return;
    }
    let mut query = url.query_pairs_mut();
    if let Some(start) = start {
        query.append_pair("start", start);
    }
    if let Some(limit) = limit {
        query.append_pair("limit", &limit.to_string());
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::transaction::authenticator::{
        Ed25519PublicKey, Ed25519Signature, TransactionAuthenticator,
    };
    use crate::transaction::simulation::SimulateQueryOptions;
    use crate::transaction::types::{RawTransaction, SignedTransaction};
    use crate::types::ChainId;
    use wiremock::{
        Mock, MockServer, ResponseTemplate,
        matchers::{method, path, path_regex, query_param},
    };

    #[test]
    fn test_build_url() {
        let client = FullnodeClient::new(AptosConfig::testnet()).unwrap();
        let url = client.build_url("accounts/0x1");
        assert!(url.as_str().contains("accounts/0x1"));
    }

    fn create_mock_client(server: &MockServer) -> FullnodeClient {
        // The mock server URL needs to include /v1 since that's part of the base URL
        let url = format!("{}/v1", server.uri());
        let config = AptosConfig::custom(&url).unwrap().without_retry();
        FullnodeClient::new(config).unwrap()
    }

    /// Creates a minimal `SignedTransaction` for use in `simulate_transaction` tests.
    fn create_minimal_signed_transaction() -> SignedTransaction {
        use crate::transaction::payload::{EntryFunction, TransactionPayload};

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
        let auth = TransactionAuthenticator::Ed25519 {
            public_key: Ed25519PublicKey([0u8; 32]),
            signature: Ed25519Signature([0u8; 64]),
        };
        SignedTransaction::new(raw, auth)
    }

    fn simulate_response_json() -> serde_json::Value {
        serde_json::json!([{
            "success": true,
            "vm_status": "Executed successfully",
            "gas_used": "100",
            "max_gas_amount": "200000",
            "gas_unit_price": "100",
            "hash": "0x1",
            "changes": [],
            "events": []
        }])
    }

    #[tokio::test]
    async fn test_get_ledger_info() {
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

        let client = create_mock_client(&server);
        let result = client.get_ledger_info().await.unwrap();

        assert_eq!(result.data.chain_id, 2);
        assert_eq!(result.data.version().unwrap(), 12345);
        assert_eq!(result.data.height().unwrap(), 5000);
    }

    #[tokio::test]
    async fn test_get_account() {
        let server = MockServer::start().await;

        Mock::given(method("GET"))
            .and(path_regex(r"^/v1/accounts/0x[0-9a-f]+$"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_json(serde_json::json!({
                        "sequence_number": "42",
                        "authentication_key": "0x0000000000000000000000000000000000000000000000000000000000000001"
                    }))
                    .insert_header("x-aptos-ledger-version", "12345"),
            )
            .expect(1)
            .mount(&server)
            .await;

        let client = create_mock_client(&server);
        let result = client.get_account(AccountAddress::ONE).await.unwrap();

        assert_eq!(result.data.sequence_number().unwrap(), 42);
        assert_eq!(result.ledger_version, Some(12345));
    }

    #[tokio::test]
    async fn test_get_account_not_found() {
        let server = MockServer::start().await;

        Mock::given(method("GET"))
            .and(path_regex(r"/v1/accounts/0x[0-9a-f]+"))
            .respond_with(ResponseTemplate::new(404).set_body_json(serde_json::json!({
                "message": "Account not found",
                "error_code": "account_not_found"
            })))
            .expect(1)
            .mount(&server)
            .await;

        let client = create_mock_client(&server);
        let result = client.get_account(AccountAddress::ONE).await;

        assert!(result.is_err());
        let err = result.unwrap_err();
        assert!(err.is_not_found());
    }

    #[tokio::test]
    async fn test_get_account_resources() {
        let server = MockServer::start().await;

        Mock::given(method("GET"))
            .and(path_regex(r"/v1/accounts/0x[0-9a-f]+/resources"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!([
                {
                    "type": "0x1::account::Account",
                    "data": {"sequence_number": "10"}
                },
                {
                    "type": "0x1::coin::CoinStore<0x1::aptos_coin::AptosCoin>",
                    "data": {"coin": {"value": "1000000"}}
                }
            ])))
            .expect(1)
            .mount(&server)
            .await;

        let client = create_mock_client(&server);
        let result = client
            .get_account_resources(AccountAddress::ONE)
            .await
            .unwrap();

        assert_eq!(result.data.len(), 2);
        assert!(result.data[0].typ.contains("Account"));
    }

    #[tokio::test]
    async fn test_get_account_resource() {
        let server = MockServer::start().await;

        Mock::given(method("GET"))
            .and(path_regex(r"/v1/accounts/0x[0-9a-f]+/resource/.*"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "type": "0x1::coin::CoinStore<0x1::aptos_coin::AptosCoin>",
                "data": {"coin": {"value": "5000000"}}
            })))
            .expect(1)
            .mount(&server)
            .await;

        let client = create_mock_client(&server);
        let result = client
            .get_account_resource(
                AccountAddress::ONE,
                "0x1::coin::CoinStore<0x1::aptos_coin::AptosCoin>",
            )
            .await
            .unwrap();

        assert!(result.data.typ.contains("CoinStore"));
    }

    #[tokio::test]
    async fn test_get_account_modules() {
        let server = MockServer::start().await;

        Mock::given(method("GET"))
            .and(path_regex(r"/v1/accounts/0x[0-9a-f]+/modules"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!([
                {
                    "bytecode": "0xabc123",
                    "abi": {
                        "address": "0x1",
                        "name": "coin",
                        "exposed_functions": [],
                        "structs": []
                    }
                }
            ])))
            .expect(1)
            .mount(&server)
            .await;

        let client = create_mock_client(&server);
        let result = client
            .get_account_modules(AccountAddress::ONE)
            .await
            .unwrap();

        assert_eq!(result.data.len(), 1);
        assert!(result.data[0].abi.is_some());
    }

    #[tokio::test]
    async fn test_get_account_resources_paginated_sends_start_and_limit() {
        let server = MockServer::start().await;

        // Verify the SDK forwards both query params verbatim.
        Mock::given(method("GET"))
            .and(path_regex(r"/v1/accounts/0x[0-9a-f]+/resources"))
            .and(query_param("start", "42"))
            .and(query_param("limit", "9"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!([])))
            .expect(1)
            .mount(&server)
            .await;

        let client = create_mock_client(&server);
        let result = client
            .get_account_resources_paginated(AccountAddress::ONE, Some("42"), Some(9))
            .await
            .unwrap();
        assert_eq!(result.data.len(), 0);
    }

    #[tokio::test]
    async fn test_get_account_resources_paginated_round_trips_opaque_cursor() {
        // The `x-aptos-cursor` header is opaque (`Option<String>` on
        // `AptosResponse`). A caller pulling page N+1 must be able to pass
        // page N's cursor verbatim, even when it's not a decimal integer.
        let server = MockServer::start().await;
        let opaque = "0x0a1b2c3d_state_key_token";
        Mock::given(method("GET"))
            .and(path_regex(r"/v1/accounts/0x[0-9a-f]+/resources"))
            .and(query_param("start", opaque))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!([])))
            .expect(1)
            .mount(&server)
            .await;

        let client = create_mock_client(&server);
        let resp = client
            .get_account_resources_paginated(AccountAddress::ONE, Some(opaque), None)
            .await
            .unwrap();
        assert!(
            resp.data.is_empty(),
            "mock returned an empty page, got {} resources",
            resp.data.len()
        );
    }

    #[tokio::test]
    async fn test_get_account_resources_no_pagination_omits_query() {
        let server = MockServer::start().await;

        // When both args are None, no `start`/`limit` query params should
        // be appended -- the fullnode default page applies.
        Mock::given(method("GET"))
            .and(path_regex(r"/v1/accounts/0x[0-9a-f]+/resources$"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!([])))
            .expect(1)
            .mount(&server)
            .await;

        let client = create_mock_client(&server);
        let resp = client
            .get_account_resources(AccountAddress::ONE)
            .await
            .unwrap();
        assert!(
            resp.data.is_empty(),
            "mock returned an empty page, got {} resources",
            resp.data.len()
        );
    }

    #[tokio::test]
    async fn test_get_account_resources_paginated_sends_start_only() {
        // Start without limit: caller is paging from a saved cursor and is
        // happy with the fullnode default page size.
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path_regex(r"/v1/accounts/0x[0-9a-f]+/resources"))
            .and(query_param("start", "1234"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!([])))
            .expect(1)
            .mount(&server)
            .await;

        let client = create_mock_client(&server);
        let resp = client
            .get_account_resources_paginated(AccountAddress::ONE, Some("1234"), None)
            .await
            .unwrap();
        assert!(
            resp.data.is_empty(),
            "mock returned an empty page, got {} resources",
            resp.data.len()
        );
    }

    #[tokio::test]
    async fn test_get_account_modules_paginated_sends_start_and_limit() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path_regex(r"/v1/accounts/0x[0-9a-f]+/modules"))
            .and(query_param("start", "7"))
            .and(query_param("limit", "100"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!([])))
            .expect(1)
            .mount(&server)
            .await;

        let client = create_mock_client(&server);
        let resp = client
            .get_account_modules_paginated(AccountAddress::ONE, Some("7"), Some(100))
            .await
            .unwrap();
        assert!(
            resp.data.is_empty(),
            "mock returned an empty page, got {} modules",
            resp.data.len()
        );
    }

    #[tokio::test]
    async fn test_get_account_modules_no_pagination_omits_query() {
        // Symmetric with the resources variant: no `start` / `limit` query
        // params should be appended when both are None.
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path_regex(r"/v1/accounts/0x[0-9a-f]+/modules$"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!([])))
            .expect(1)
            .mount(&server)
            .await;

        let client = create_mock_client(&server);
        let resp = client
            .get_account_modules(AccountAddress::ONE)
            .await
            .unwrap();
        assert!(
            resp.data.is_empty(),
            "mock returned an empty page, got {} modules",
            resp.data.len()
        );
    }

    #[tokio::test]
    async fn test_get_account_modules_paginated_sends_limit_only() {
        let server = MockServer::start().await;

        // Only `limit` is sent when `start` is omitted -- caller is fetching
        // the first page with a custom page size.
        Mock::given(method("GET"))
            .and(path_regex(r"/v1/accounts/0x[0-9a-f]+/modules"))
            .and(query_param("limit", "25"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!([])))
            .expect(1)
            .mount(&server)
            .await;

        let client = create_mock_client(&server);
        let resp = client
            .get_account_modules_paginated(AccountAddress::ONE, None, Some(25))
            .await
            .unwrap();
        assert!(
            resp.data.is_empty(),
            "mock returned an empty page, got {} modules",
            resp.data.len()
        );
    }

    #[tokio::test]
    async fn test_estimate_gas_price() {
        let server = MockServer::start().await;

        Mock::given(method("GET"))
            .and(path("/v1/estimate_gas_price"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "deprioritized_gas_estimate": 50,
                "gas_estimate": 100,
                "prioritized_gas_estimate": 150
            })))
            .expect(1)
            .mount(&server)
            .await;

        let client = create_mock_client(&server);
        let result = client.estimate_gas_price().await.unwrap();

        assert_eq!(result.data.gas_estimate, 100);
        assert_eq!(result.data.low(), 50);
        assert_eq!(result.data.high(), 150);
    }

    #[tokio::test]
    async fn test_get_transaction_by_hash() {
        let server = MockServer::start().await;

        Mock::given(method("GET"))
            .and(path_regex(r"/v1/transactions/by_hash/0x[0-9a-f]+"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "version": "12345",
                "hash": "0x0000000000000000000000000000000000000000000000000000000000000001",
                "success": true,
                "vm_status": "Executed successfully"
            })))
            .expect(1)
            .mount(&server)
            .await;

        let client = create_mock_client(&server);
        let hash = HashValue::from_hex(
            "0x0000000000000000000000000000000000000000000000000000000000000001",
        )
        .unwrap();
        let result = client.get_transaction_by_hash(&hash).await.unwrap();

        assert!(
            result
                .data
                .get("success")
                .and_then(serde_json::Value::as_bool)
                .unwrap()
        );
    }

    #[tokio::test]
    async fn test_wait_for_transaction_success() {
        let server = MockServer::start().await;

        Mock::given(method("GET"))
            .and(path_regex(r"/v1/transactions/by_hash/0x[0-9a-f]+"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "type": "user_transaction",
                "version": "12345",
                "hash": "0x0000000000000000000000000000000000000000000000000000000000000001",
                "success": true,
                "vm_status": "Executed successfully"
            })))
            .expect(1..)
            .mount(&server)
            .await;

        let client = create_mock_client(&server);
        let hash = HashValue::from_hex(
            "0x0000000000000000000000000000000000000000000000000000000000000001",
        )
        .unwrap();
        let result = client
            .wait_for_transaction(&hash, Some(Duration::from_secs(5)))
            .await
            .unwrap();

        assert!(
            result
                .data
                .get("success")
                .and_then(serde_json::Value::as_bool)
                .unwrap()
        );
    }

    #[tokio::test]
    async fn test_server_error_retryable() {
        let server = MockServer::start().await;

        Mock::given(method("GET"))
            .and(path("/v1"))
            .respond_with(ResponseTemplate::new(503).set_body_json(serde_json::json!({
                "message": "Service temporarily unavailable"
            })))
            .expect(1)
            .mount(&server)
            .await;

        let url = format!("{}/v1", server.uri());
        let config = AptosConfig::custom(&url).unwrap().without_retry();
        let client = FullnodeClient::new(config).unwrap();
        let result = client.get_ledger_info().await;

        assert!(result.is_err());
        assert!(result.unwrap_err().is_retryable());
    }

    #[tokio::test]
    async fn test_rate_limited() {
        let server = MockServer::start().await;

        Mock::given(method("GET"))
            .and(path("/v1"))
            .respond_with(
                ResponseTemplate::new(429)
                    .set_body_json(serde_json::json!({
                        "message": "Rate limited"
                    }))
                    .insert_header("retry-after", "30"),
            )
            .expect(1)
            .mount(&server)
            .await;

        let url = format!("{}/v1", server.uri());
        let config = AptosConfig::custom(&url).unwrap().without_retry();
        let client = FullnodeClient::new(config).unwrap();
        let result = client.get_ledger_info().await;

        assert!(result.is_err());
        assert!(result.unwrap_err().is_retryable());
    }

    #[tokio::test]
    async fn test_get_block_by_height() {
        let server = MockServer::start().await;

        Mock::given(method("GET"))
            .and(path_regex(r"/v1/blocks/by_height/\d+"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "block_height": "1000",
                "block_hash": "0xabc",
                "block_timestamp": "1234567890",
                "first_version": "100",
                "last_version": "200"
            })))
            .expect(1)
            .mount(&server)
            .await;

        let client = create_mock_client(&server);
        let result = client.get_block_by_height(1000, false).await.unwrap();

        assert!(result.data.get("block_height").is_some());
    }

    #[tokio::test]
    async fn test_view() {
        let server = MockServer::start().await;

        Mock::given(method("POST"))
            .and(path("/v1/view"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!(["1000000"])))
            .expect(1)
            .mount(&server)
            .await;

        let client = create_mock_client(&server);
        let result: AptosResponse<Vec<serde_json::Value>> = client
            .view(
                "0x1::coin::balance",
                vec!["0x1::aptos_coin::AptosCoin".to_string()],
                vec![serde_json::json!("0x1")],
            )
            .await
            .unwrap();

        assert_eq!(result.data.len(), 1);
    }

    #[tokio::test]
    async fn test_view_bcs_args_posts_bcs_request() {
        let server = MockServer::start().await;

        // Arguments are real BCS bytes; the request must be sent as a BCS
        // `ViewRequest` body (Content-Type application/x.aptos.view_function+bcs),
        // not JSON. Pin the exact body bytes to guard the wire format: it must
        // equal the BCS of an `EntryFunction`-shaped `ViewRequest`.
        let args = vec![aptos_bcs::to_bytes(&AccountAddress::ONE).unwrap()];
        let expected_body = aptos_bcs::to_bytes(
            &crate::transaction::EntryFunction::from_function_id(
                "0x1::coin::balance",
                vec![],
                args.clone(),
            )
            .unwrap(),
        )
        .unwrap();

        Mock::given(method("POST"))
            .and(path("/v1/view"))
            .and(wiremock::matchers::header(
                "content-type",
                "application/x.aptos.view_function+bcs",
            ))
            .and(wiremock::matchers::body_bytes(expected_body))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!(["1000000"])))
            .expect(1)
            .mount(&server)
            .await;

        let client = create_mock_client(&server);
        let result = client
            .view_bcs_args("0x1::coin::balance", vec![], args)
            .await
            .unwrap()
            .into_inner();

        assert_eq!(result.len(), 1);
        assert_eq!(result[0].as_str().unwrap(), "1000000");
    }

    #[tokio::test]
    async fn test_simulate_transaction_with_estimate_gas_unit_price() {
        let server = MockServer::start().await;

        Mock::given(method("POST"))
            .and(path("/v1/transactions/simulate"))
            .and(|req: &wiremock::Request| {
                req.url
                    .query()
                    .is_some_and(|q| q.contains("estimate_gas_unit_price=true"))
            })
            .respond_with(ResponseTemplate::new(200).set_body_json(simulate_response_json()))
            .expect(1)
            .mount(&server)
            .await;

        let client = create_mock_client(&server);
        let signed = create_minimal_signed_transaction();
        let opts = SimulateQueryOptions::new().estimate_gas_unit_price(true);
        let result = client
            .simulate_transaction_with_options(&signed, opts)
            .await
            .unwrap();
        assert!(!result.data.is_empty());
    }

    #[tokio::test]
    async fn test_simulate_transaction_with_estimate_max_gas_amount() {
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

        let client = create_mock_client(&server);
        let signed = create_minimal_signed_transaction();
        let opts = SimulateQueryOptions::new().estimate_max_gas_amount(true);
        let result = client
            .simulate_transaction_with_options(&signed, opts)
            .await
            .unwrap();
        assert!(!result.data.is_empty());
    }

    #[tokio::test]
    async fn test_simulate_transaction_with_estimate_prioritized_gas_unit_price() {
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

        let client = create_mock_client(&server);
        let signed = create_minimal_signed_transaction();
        let opts = SimulateQueryOptions::new().estimate_prioritized_gas_unit_price(true);
        let result = client
            .simulate_transaction_with_options(&signed, opts)
            .await
            .unwrap();
        assert!(!result.data.is_empty());
    }

    #[tokio::test]
    async fn test_simulate_transaction_with_all_options() {
        let server = MockServer::start().await;

        Mock::given(method("POST"))
            .and(path("/v1/transactions/simulate"))
            .and(|req: &wiremock::Request| {
                req.url.query().is_some_and(|q| {
                    q.contains("estimate_gas_unit_price=true")
                        && q.contains("estimate_max_gas_amount=true")
                        && q.contains("estimate_prioritized_gas_unit_price=true")
                })
            })
            .respond_with(ResponseTemplate::new(200).set_body_json(simulate_response_json()))
            .expect(1)
            .mount(&server)
            .await;

        let client = create_mock_client(&server);
        let signed = create_minimal_signed_transaction();
        let opts = SimulateQueryOptions::new()
            .estimate_gas_unit_price(true)
            .estimate_max_gas_amount(true)
            .estimate_prioritized_gas_unit_price(true);
        let result = client
            .simulate_transaction_with_options(&signed, opts)
            .await
            .unwrap();
        assert!(!result.data.is_empty());
    }

    #[tokio::test]
    async fn test_simulate_transaction_without_options() {
        let server = MockServer::start().await;

        // Mock must NOT match if query contains any of the simulate options (so we use path only and expect no query param)
        Mock::given(method("POST"))
            .and(path("/v1/transactions/simulate"))
            .and(|req: &wiremock::Request| {
                // URL must not contain the simulate query params when options is None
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

        let client = create_mock_client(&server);
        let signed = create_minimal_signed_transaction();
        let result = client.simulate_transaction(&signed).await.unwrap();
        assert!(!result.data.is_empty());
    }

    #[tokio::test]
    async fn test_get_table_item() {
        let server = MockServer::start().await;

        // The endpoint is POST /tables/{handle}/item with a JSON body carrying
        // the key/value Move types and the key. Pin the body so the wire format
        // is guarded.
        Mock::given(method("POST"))
            .and(path_regex(r"^/v1/tables/0x[0-9a-f]+/item$"))
            .and(wiremock::matchers::body_json(serde_json::json!({
                "key_type": "address",
                "value_type": "u64",
                "key": "0x1",
            })))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!("42")))
            .expect(1)
            .mount(&server)
            .await;

        let client = create_mock_client(&server);
        let result = client
            .get_table_item(
                "0x0000000000000000000000000000000000000000000000000000000000000abc",
                "address",
                "u64",
                serde_json::json!("0x1"),
            )
            .await
            .unwrap();

        assert_eq!(result.data, serde_json::json!("42"));
    }

    #[tokio::test]
    async fn test_get_table_item_missing_key_is_404() {
        let server = MockServer::start().await;

        Mock::given(method("POST"))
            .and(path_regex(r"^/v1/tables/0x[0-9a-f]+/item$"))
            .respond_with(ResponseTemplate::new(404).set_body_json(serde_json::json!({
                "message": "Table item not found",
                "error_code": "table_item_not_found"
            })))
            .expect(1)
            .mount(&server)
            .await;

        let client = create_mock_client(&server);
        let err = client
            .get_table_item("0xabc", "address", "u64", serde_json::json!("0x2"))
            .await
            .unwrap_err();

        assert!(matches!(
            err,
            AptosError::Api {
                status_code: 404,
                ..
            }
        ));
    }

    #[tokio::test]
    async fn test_get_transaction_by_version() {
        let server = MockServer::start().await;

        Mock::given(method("GET"))
            .and(path("/v1/transactions/by_version/100"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "version": "100",
                "hash": "0xdead",
                "success": true
            })))
            .expect(1)
            .mount(&server)
            .await;

        let client = create_mock_client(&server);
        let result = client.get_transaction_by_version(100).await.unwrap();

        assert_eq!(result.data.get("version").unwrap(), "100");
    }

    #[tokio::test]
    async fn test_get_transactions_with_pagination() {
        let server = MockServer::start().await;

        Mock::given(method("GET"))
            .and(path("/v1/transactions"))
            .and(query_param("start", "10"))
            .and(query_param("limit", "2"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!([
                {"version": "10"},
                {"version": "11"}
            ])))
            .expect(1)
            .mount(&server)
            .await;

        let client = create_mock_client(&server);
        let result = client.get_transactions(Some(10), Some(2)).await.unwrap();

        assert_eq!(result.data.len(), 2);
    }

    #[tokio::test]
    async fn test_get_account_transactions() {
        let server = MockServer::start().await;

        Mock::given(method("GET"))
            .and(path_regex(r"^/v1/accounts/0x[0-9a-f]+/transactions$"))
            .and(query_param("start", "0"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!([
                {"version": "5", "sender": "0x1"}
            ])))
            .expect(1)
            .mount(&server)
            .await;

        let client = create_mock_client(&server);
        let result = client
            .get_account_transactions(AccountAddress::ONE, Some(0), None)
            .await
            .unwrap();

        assert_eq!(result.data.len(), 1);
    }

    #[tokio::test]
    async fn test_get_events_by_creation_number() {
        let server = MockServer::start().await;

        Mock::given(method("GET"))
            .and(path_regex(r"^/v1/accounts/0x[0-9a-f]+/events/7$"))
            .and(query_param("limit", "25"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!([
                {"sequence_number": "0", "type": "0x1::coin::DepositEvent"}
            ])))
            .expect(1)
            .mount(&server)
            .await;

        let client = create_mock_client(&server);
        let result = client
            .get_events_by_creation_number(AccountAddress::ONE, 7, None, Some(25))
            .await
            .unwrap();

        assert_eq!(result.data.len(), 1);
    }

    // === Simple accessors ===

    #[test]
    fn test_base_url_and_config_accessors() {
        let config = AptosConfig::testnet();
        let expected = config.fullnode_url().clone();
        let client = FullnodeClient::new(config).unwrap();

        // `base_url` returns the configured fullnode URL.
        assert_eq!(client.base_url(), &expected);
        // `config` exposes the same URL through the backing config.
        assert_eq!(client.config().fullnode_url(), &expected);
    }

    #[test]
    fn test_retry_config_accessor() {
        // A client built with a custom max_retries should surface it verbatim.
        let config = AptosConfig::testnet().with_max_retries(7);
        let client = FullnodeClient::new(config).unwrap();
        assert_eq!(client.retry_config().max_retries, 7);

        // `without_retry` disables retries entirely.
        let client = FullnodeClient::new(AptosConfig::testnet().without_retry()).unwrap();
        assert_eq!(client.retry_config().max_retries, 0);
    }

    // === get_sequence_number ===

    #[tokio::test]
    async fn test_get_sequence_number() {
        let server = MockServer::start().await;

        Mock::given(method("GET"))
            .and(path_regex(r"^/v1/accounts/0x[0-9a-f]+$"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "sequence_number": "99",
                "authentication_key": "0x0000000000000000000000000000000000000000000000000000000000000001"
            })))
            .expect(1)
            .mount(&server)
            .await;

        let client = create_mock_client(&server);
        let seq = client
            .get_sequence_number(AccountAddress::ONE)
            .await
            .unwrap();
        assert_eq!(seq, 99);
    }

    #[tokio::test]
    async fn test_get_sequence_number_unparseable_is_internal_error() {
        let server = MockServer::start().await;

        // A non-numeric sequence number must surface as an Internal error
        // rather than panicking.
        Mock::given(method("GET"))
            .and(path_regex(r"^/v1/accounts/0x[0-9a-f]+$"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "sequence_number": "not-a-number",
                "authentication_key": "0x0000000000000000000000000000000000000000000000000000000000000001"
            })))
            .expect(1)
            .mount(&server)
            .await;

        let client = create_mock_client(&server);
        let err = client
            .get_sequence_number(AccountAddress::ONE)
            .await
            .unwrap_err();
        assert!(matches!(err, AptosError::Internal(_)));
    }

    // === get_account_module ===

    #[tokio::test]
    async fn test_get_account_module() {
        let server = MockServer::start().await;

        Mock::given(method("GET"))
            .and(path_regex(r"^/v1/accounts/0x[0-9a-f]+/module/coin$"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "bytecode": "0xdeadbeef",
                "abi": {
                    "address": "0x1",
                    "name": "coin",
                    "exposed_functions": [],
                    "structs": []
                }
            })))
            .expect(1)
            .mount(&server)
            .await;

        let client = create_mock_client(&server);
        let result = client
            .get_account_module(AccountAddress::ONE, "coin")
            .await
            .unwrap();

        assert_eq!(result.data.bytecode, "0xdeadbeef");
        assert!(result.data.abi.is_some());
    }

    #[tokio::test]
    async fn test_get_account_module_not_found() {
        let server = MockServer::start().await;

        Mock::given(method("GET"))
            .and(path_regex(r"^/v1/accounts/0x[0-9a-f]+/module/.*$"))
            .respond_with(ResponseTemplate::new(404).set_body_json(serde_json::json!({
                "message": "Module not found",
                "error_code": "module_not_found"
            })))
            .expect(1)
            .mount(&server)
            .await;

        let client = create_mock_client(&server);
        let err = client
            .get_account_module(AccountAddress::ONE, "missing")
            .await
            .unwrap_err();
        assert!(err.is_not_found());
    }

    // === get_account_balance ===

    #[tokio::test]
    async fn test_get_account_balance() {
        let server = MockServer::start().await;

        // Balance is fetched via the 0x1::coin::balance view function, which
        // returns a single-element array holding a stringified u64.
        Mock::given(method("POST"))
            .and(path("/v1/view"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!(["1234567"])))
            .expect(1)
            .mount(&server)
            .await;

        let client = create_mock_client(&server);
        let balance = client
            .get_account_balance(AccountAddress::ONE)
            .await
            .unwrap();
        assert_eq!(balance, 1_234_567);
    }

    #[tokio::test]
    async fn test_get_account_balance_unparseable_is_internal_error() {
        let server = MockServer::start().await;

        // An empty view result cannot be parsed into a balance.
        Mock::given(method("POST"))
            .and(path("/v1/view"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!([])))
            .expect(1)
            .mount(&server)
            .await;

        let client = create_mock_client(&server);
        let err = client
            .get_account_balance(AccountAddress::ONE)
            .await
            .unwrap_err();
        assert!(matches!(err, AptosError::Internal(_)));
    }

    // === submit_transaction ===

    fn pending_transaction_json() -> serde_json::Value {
        serde_json::json!({
            "hash": "0x0000000000000000000000000000000000000000000000000000000000000001",
            "sender": "0x1",
            "sequence_number": "0",
            "max_gas_amount": "100000",
            "gas_unit_price": "100",
            "expiration_timestamp_secs": "1000000"
        })
    }

    #[tokio::test]
    async fn test_submit_transaction_success() {
        let server = MockServer::start().await;

        Mock::given(method("POST"))
            .and(path("/v1/transactions"))
            .and(wiremock::matchers::header(
                "content-type",
                "application/x.aptos.signed_transaction+bcs",
            ))
            .respond_with(ResponseTemplate::new(202).set_body_json(pending_transaction_json()))
            .expect(1)
            .mount(&server)
            .await;

        let client = create_mock_client(&server);
        let signed = create_minimal_signed_transaction();
        let result = client.submit_transaction(&signed).await.unwrap();

        assert_eq!(result.data.sequence_number, "0");
        assert_eq!(result.data.sender(), "0x1");
    }

    #[tokio::test]
    async fn test_submit_transaction_rejected_is_api_error() {
        let server = MockServer::start().await;

        // A rejected submission (e.g. invalid signature) returns HTTP 400 with
        // an API error body; the SDK must surface it as a non-retryable Api error.
        Mock::given(method("POST"))
            .and(path("/v1/transactions"))
            .respond_with(ResponseTemplate::new(400).set_body_json(serde_json::json!({
                "message": "Invalid transaction",
                "error_code": "invalid_transaction_update"
            })))
            .expect(1)
            .mount(&server)
            .await;

        let client = create_mock_client(&server);
        let signed = create_minimal_signed_transaction();
        let err = client.submit_transaction(&signed).await.unwrap_err();

        match err {
            AptosError::Api {
                status_code,
                error_code,
                ..
            } => {
                assert_eq!(status_code, 400);
                assert_eq!(error_code.as_deref(), Some("invalid_transaction_update"));
            }
            other => panic!("expected Api error, got {other:?}"),
        }
        // 400 must not be treated as retryable.
        assert!(
            !AptosError::api(400, "x").is_retryable(),
            "sanity: 4xx not retryable"
        );
    }

    // === submit_and_wait ===

    #[tokio::test]
    async fn test_submit_and_wait_success() {
        let server = MockServer::start().await;

        // First the submit (POST), then wait_for_transaction polls by hash (GET).
        Mock::given(method("POST"))
            .and(path("/v1/transactions"))
            .respond_with(ResponseTemplate::new(202).set_body_json(pending_transaction_json()))
            .expect(1)
            .mount(&server)
            .await;

        Mock::given(method("GET"))
            .and(path_regex(r"^/v1/transactions/by_hash/0x[0-9a-f]+$"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "type": "user_transaction",
                "version": "555",
                "hash": "0x0000000000000000000000000000000000000000000000000000000000000001",
                "success": true,
                "vm_status": "Executed successfully"
            })))
            .expect(1..)
            .mount(&server)
            .await;

        let client = create_mock_client(&server);
        let signed = create_minimal_signed_transaction();
        let result = client
            .submit_and_wait(&signed, Some(Duration::from_secs(5)))
            .await
            .unwrap();

        assert_eq!(result.data.get("version").unwrap(), "555");
    }

    // === wait_for_transaction error paths ===

    #[tokio::test]
    async fn test_wait_for_transaction_execution_failed() {
        let server = MockServer::start().await;

        // A committed-but-failed transaction (success == false) must produce an
        // ExecutionFailed error carrying the vm_status.
        Mock::given(method("GET"))
            .and(path_regex(r"^/v1/transactions/by_hash/0x[0-9a-f]+$"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "type": "user_transaction",
                "version": "12345",
                "hash": "0x0000000000000000000000000000000000000000000000000000000000000001",
                "success": false,
                "vm_status": "Move abort: 0x1"
            })))
            .expect(1..)
            .mount(&server)
            .await;

        let client = create_mock_client(&server);
        let hash = HashValue::from_hex(
            "0x0000000000000000000000000000000000000000000000000000000000000001",
        )
        .unwrap();
        let err = client
            .wait_for_transaction(&hash, Some(Duration::from_secs(5)))
            .await
            .unwrap_err();

        match err {
            AptosError::ExecutionFailed { vm_status } => {
                assert_eq!(vm_status, "Move abort: 0x1");
            }
            other => panic!("expected ExecutionFailed, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn test_wait_for_transaction_times_out() {
        let server = MockServer::start().await;

        // The transaction never commits (perpetual 404); with a tiny timeout the
        // poll loop must give up and return a TransactionTimeout error.
        Mock::given(method("GET"))
            .and(path_regex(r"^/v1/transactions/by_hash/0x[0-9a-f]+$"))
            .respond_with(ResponseTemplate::new(404).set_body_json(serde_json::json!({
                "message": "Transaction not found",
                "error_code": "transaction_not_found"
            })))
            .expect(1..)
            .mount(&server)
            .await;

        let client = create_mock_client(&server);
        let hash = HashValue::from_hex(
            "0x0000000000000000000000000000000000000000000000000000000000000002",
        )
        .unwrap();
        let err = client
            .wait_for_transaction(&hash, Some(Duration::from_millis(1)))
            .await
            .unwrap_err();

        assert!(err.is_timeout());
        match err {
            AptosError::TransactionTimeout { timeout_secs, .. } => {
                assert_eq!(timeout_secs, 0);
            }
            other => panic!("expected TransactionTimeout, got {other:?}"),
        }
    }

    const TXN_HASH: &str = "0x0000000000000000000000000000000000000000000000000000000000000003";

    /// Answers by-hash lookups with `responses` in order, repeating the last one.
    async fn mount_lookups(server: &MockServer, responses: Vec<ResponseTemplate>) {
        let calls = std::sync::atomic::AtomicUsize::new(0);
        Mock::given(method("GET"))
            .and(path_regex(r"^/v1/transactions/by_hash/0x[0-9a-f]+$"))
            .respond_with(move |_: &wiremock::Request| {
                let i = calls.fetch_add(1, Ordering::Relaxed);
                responses[i.min(responses.len() - 1)].clone()
            })
            .mount(server)
            .await;
    }

    fn committed(success: bool) -> ResponseTemplate {
        ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "version": "1", "hash": TXN_HASH, "success": success, "vm_status": "status"
        }))
    }

    #[tokio::test]
    async fn test_wait_for_transaction_propagates_client_error() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .respond_with(ResponseTemplate::new(403))
            .expect(1)
            .mount(&server)
            .await;

        let err = create_mock_client(&server)
            .wait_for_transaction(
                &HashValue::from_hex(TXN_HASH).unwrap(),
                Some(Duration::from_secs(5)),
            )
            .await
            .unwrap_err();
        assert!(matches!(
            err,
            AptosError::Api {
                status_code: 403,
                ..
            }
        ));
    }

    #[tokio::test]
    async fn test_wait_for_transaction_polls_through_transient_errors() {
        let server = MockServer::start().await;
        mount_lookups(
            &server,
            vec![
                ResponseTemplate::new(500),
                ResponseTemplate::new(429),
                ResponseTemplate::new(408),
                committed(true),
            ],
        )
        .await;

        create_mock_client(&server)
            .wait_for_transaction(
                &HashValue::from_hex(TXN_HASH).unwrap(),
                Some(Duration::from_secs(10)),
            )
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn test_wait_for_transaction_timeout_bounds_retry_after() {
        // Retries are enabled: they must not run on top of the polling loop.
        let server = MockServer::start().await;
        mount_lookups(
            &server,
            vec![ResponseTemplate::new(429).insert_header("retry-after", "60")],
        )
        .await;
        let config = AptosConfig::custom(&format!("{}/v1", server.uri())).unwrap();
        let client = FullnodeClient::new(config).unwrap();

        let start = std::time::Instant::now();
        let err = client
            .wait_for_transaction(
                &HashValue::from_hex(TXN_HASH).unwrap(),
                Some(Duration::from_secs(1)),
            )
            .await
            .unwrap_err();
        assert!(start.elapsed() < Duration::from_millis(2500));
        let message = err.to_string();
        assert!(message.contains(TXN_HASH), "{message}");
        match err {
            AptosError::TransactionTimeout { last_error, .. } => assert!(matches!(
                last_error.as_deref(),
                Some(AptosError::RateLimited { .. })
            )),
            other => panic!("expected TransactionTimeout, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn test_wait_for_transaction_timeout_bounds_a_hung_request() {
        let server = MockServer::start().await;
        mount_lookups(
            &server,
            vec![committed(true).set_delay(Duration::from_secs(20))],
        )
        .await;

        let start = std::time::Instant::now();
        let err = create_mock_client(&server)
            .wait_for_transaction(
                &HashValue::from_hex(TXN_HASH).unwrap(),
                Some(Duration::from_millis(500)),
            )
            .await
            .unwrap_err();
        assert!(err.is_timeout());
        assert!(start.elapsed() < Duration::from_secs(3));
    }

    #[tokio::test]
    async fn test_wait_for_transaction_polls_at_the_deadline() {
        // Polls at 0, 200 and 600 ms; the next would be at 1400 ms. Without a poll
        // at the 1000 ms deadline the commit would be reported as a timeout.
        let server = MockServer::start().await;
        mount_lookups(
            &server,
            vec![
                ResponseTemplate::new(404),
                ResponseTemplate::new(404),
                ResponseTemplate::new(404),
                committed(true),
            ],
        )
        .await;

        create_mock_client(&server)
            .wait_for_transaction(
                &HashValue::from_hex(TXN_HASH).unwrap(),
                Some(Duration::from_secs(1)),
            )
            .await
            .unwrap();
    }

    // === ambiguous submissions ===

    /// Answers submissions with `responses` in order, repeating the last one.
    async fn mount_submits(server: &MockServer, responses: Vec<ResponseTemplate>) {
        let calls = std::sync::atomic::AtomicUsize::new(0);
        Mock::given(method("POST"))
            .and(path("/v1/transactions"))
            .respond_with(move |_: &wiremock::Request| {
                let i = calls.fetch_add(1, Ordering::Relaxed);
                responses[i.min(responses.len() - 1)].clone()
            })
            .mount(server)
            .await;
    }

    fn sequence_number_too_old() -> ResponseTemplate {
        ResponseTemplate::new(400).set_body_json(serde_json::json!({
            "message": "Invalid transaction: Type: Validation Code: SEQUENCE_NUMBER_TOO_OLD",
            "error_code": "vm_error",
            "vm_error_code": 3
        }))
    }

    fn retrying_client(server: &MockServer) -> FullnodeClient {
        let config = AptosConfig::custom(&format!("{}/v1", server.uri()))
            .unwrap()
            .with_retry(
                RetryConfig::builder()
                    .max_retries(2)
                    .initial_delay_ms(1)
                    .build(),
            );
        FullnodeClient::new(config).unwrap()
    }

    #[tokio::test]
    async fn test_submit_finds_transaction_committed_by_an_earlier_attempt() {
        let server = MockServer::start().await;
        mount_submits(
            &server,
            vec![ResponseTemplate::new(504), sequence_number_too_old()],
        )
        .await;
        mount_lookups(&server, vec![ResponseTemplate::new(404), committed(true)]).await;

        let signed = create_minimal_signed_transaction();
        let pending = retrying_client(&server)
            .submit_transaction(&signed)
            .await
            .unwrap()
            .into_inner();
        assert_eq!(pending.hash, signed.hash().unwrap());
        assert_eq!(
            pending.sequence_number,
            signed.raw_txn.sequence_number.to_string()
        );
    }

    #[tokio::test]
    async fn test_submit_unknown_outcome_carries_the_hash() {
        // Also with retries disabled: one 5xx is enough to be unsure.
        let server = MockServer::start().await;
        mount_submits(&server, vec![ResponseTemplate::new(502)]).await;
        mount_lookups(&server, vec![ResponseTemplate::new(404)]).await;

        let signed = create_minimal_signed_transaction();
        let err = create_mock_client(&server)
            .submit_transaction(&signed)
            .await
            .unwrap_err();
        match err {
            AptosError::SubmissionUnknown { hash, source } => {
                assert_eq!(hash, signed.hash().unwrap().to_string());
                assert!(matches!(
                    *source,
                    AptosError::Api {
                        status_code: 502,
                        ..
                    }
                ));
            }
            other => panic!("expected SubmissionUnknown, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn test_submit_accepted_with_unreadable_body_is_resolved_by_hash() {
        let server = MockServer::start().await;
        mount_submits(
            &server,
            vec![ResponseTemplate::new(202).set_body_string("<html>")],
        )
        .await;
        mount_lookups(
            &server,
            vec![
                ResponseTemplate::new(200)
                    .set_body_json(serde_json::json!({ "type": "pending_transaction" })),
            ],
        )
        .await;

        let signed = create_minimal_signed_transaction();
        let pending = create_mock_client(&server)
            .submit_transaction(&signed)
            .await
            .unwrap();
        assert_eq!(pending.data.hash, signed.hash().unwrap());
    }

    #[tokio::test]
    async fn test_submit_definite_rejection_is_not_looked_up() {
        // The first attempt is rejected outright: the sequence number was used by
        // some other transaction and this one never reached the chain.
        let server = MockServer::start().await;
        mount_submits(&server, vec![sequence_number_too_old()]).await;
        Mock::given(method("GET"))
            .respond_with(committed(true))
            .expect(0)
            .mount(&server)
            .await;

        let err = retrying_client(&server)
            .submit_transaction(&create_minimal_signed_transaction())
            .await
            .unwrap_err();
        assert!(matches!(
            err,
            AptosError::Api {
                vm_error_code: Some(3),
                ..
            }
        ));
    }

    #[tokio::test]
    async fn test_submit_connection_refused_is_not_ambiguous() {
        let config = AptosConfig::custom("http://127.0.0.1:1/v1")
            .unwrap()
            .without_retry();
        let err = FullnodeClient::new(config)
            .unwrap()
            .submit_transaction(&create_minimal_signed_transaction())
            .await
            .unwrap_err();
        assert!(matches!(err, AptosError::Http(_)), "{err:?}");
    }

    // === api key ===

    #[tokio::test]
    async fn test_api_key_is_sent() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(wiremock::matchers::header(
                "authorization",
                "Bearer test-key",
            ))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({})))
            .expect(1)
            .mount(&server)
            .await;

        let config = AptosConfig::custom(&format!("{}/v1", server.uri()))
            .unwrap()
            .with_api_key("test-key")
            .without_retry();
        FullnodeClient::new(config)
            .unwrap()
            .get_transaction_by_version(1)
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn test_long_error_body_keeps_message_and_codes() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .respond_with(ResponseTemplate::new(400).set_body_json(serde_json::json!({
                "message": format!("Move abort {}", "x".repeat(20_000)),
                "error_code": "vm_error",
                "vm_error_code": 4016
            })))
            .mount(&server)
            .await;

        match create_mock_client(&server).get_ledger_info().await {
            Err(AptosError::Api {
                message,
                error_code,
                vm_error_code,
                ..
            }) => {
                assert!(message.starts_with("Move abort"));
                assert!(message.len() <= crate::config::MAX_ERROR_MESSAGE_SIZE);
                assert_eq!(error_code.as_deref(), Some("vm_error"));
                assert_eq!(vm_error_code, Some(4016));
            }
            other => panic!("expected Api error, got {other:?}"),
        }
    }

    // === view_bcs ===

    #[tokio::test]
    async fn test_view_bcs_returns_raw_bytes() {
        let server = MockServer::start().await;

        // The response is opaque BCS bytes; view_bcs must return them verbatim
        // without JSON decoding.
        let raw = vec![1u8, 2, 3, 4, 5];
        Mock::given(method("POST"))
            .and(path("/v1/view"))
            .and(wiremock::matchers::header("accept", "application/x-bcs"))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(raw.clone()))
            .expect(1)
            .mount(&server)
            .await;

        let client = create_mock_client(&server);
        let result = client
            .view_bcs(
                "0x1::coin::balance",
                vec!["0x1::aptos_coin::AptosCoin".to_string()],
                vec![aptos_bcs::to_bytes(&AccountAddress::ONE).unwrap()],
            )
            .await
            .unwrap();

        assert_eq!(result.data, raw);
    }

    #[tokio::test]
    async fn test_view_bcs_sends_a_bcs_view_request() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/v1/view"))
            .and(wiremock::matchers::header(
                "content-type",
                "application/x.aptos.view_function+bcs",
            ))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(vec![0u8]))
            .mount(&server)
            .await;

        create_mock_client(&server)
            .view_bcs(
                "0x1::m::f",
                vec!["u64".to_string()],
                vec![aptos_bcs::to_bytes("hi").unwrap()],
            )
            .await
            .unwrap();

        let mut expected = AccountAddress::ONE.to_bytes().to_vec();
        expected.extend([1, b'm', 1, b'f']);
        expected.extend([1, 2]); // one type argument, u64
        expected.extend([1, 3, 2, b'h', b'i']); // one argument of 3 bytes
        let requests = server.received_requests().await.unwrap();
        assert_eq!(requests[0].body, expected);
    }

    #[test]
    fn test_decode_view_bcs() {
        // Captured from mainnet: 0x1::staking_config::reward_rate() -> (u64, u64).
        let reward_rate = const_hex::decode("023f420f00000000009d14173927000000").unwrap();
        assert_eq!(
            decode_view_bcs::<(u64, u64)>(&reward_rate).unwrap(),
            (999_999, 168_461_538_461)
        );
        // One value, decoded as itself and not as a one-element vector.
        assert!(decode_view_bcs::<bool>(&[1, 1]).unwrap());
        assert_eq!(decode_view_bcs::<Vec<u8>>(&[1, 2, 8, 9]).unwrap(), [8, 9]);
        decode_view_bcs::<()>(&[0]).unwrap();

        // Too few or too many bytes for the requested type.
        assert!(decode_view_bcs::<u64>(&reward_rate).is_err());
        assert!(decode_view_bcs::<(u64, u64, u64)>(&reward_rate).is_err());
        assert!(decode_view_bcs::<()>(&[]).is_err());
        assert!(decode_view_bcs::<()>(&[0x80; 8]).is_err());
    }

    #[tokio::test]
    async fn test_view_bcs_error_status_is_api_error() {
        let server = MockServer::start().await;

        // view_bcs has its own error-handling branch (it reads raw bytes on
        // success); a non-2xx status must still map to an Api error.
        Mock::given(method("POST"))
            .and(path("/v1/view"))
            .respond_with(ResponseTemplate::new(400).set_body_string("bad view request"))
            .expect(1)
            .mount(&server)
            .await;

        let client = create_mock_client(&server);
        let err = client
            .view_bcs("0x1::coin::balance", vec![], vec![])
            .await
            .unwrap_err();

        match err {
            AptosError::Api {
                status_code,
                message,
                ..
            } => {
                assert_eq!(status_code, 400);
                assert!(message.contains("bad view request"));
            }
            other => panic!("expected Api error, got {other:?}"),
        }
    }

    // === get_events_by_event_handle ===

    #[tokio::test]
    async fn test_get_events_by_event_handle() {
        let server = MockServer::start().await;

        Mock::given(method("GET"))
            .and(path_regex(
                r"^/v1/accounts/0x[0-9a-f]+/events/.+/withdraw_events$",
            ))
            .and(query_param("start", "0"))
            .and(query_param("limit", "10"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!([
                {"sequence_number": "0", "type": "0x1::coin::WithdrawEvent"}
            ])))
            .expect(1)
            .mount(&server)
            .await;

        let client = create_mock_client(&server);
        let result = client
            .get_events_by_event_handle(
                AccountAddress::ONE,
                "0x1::coin::CoinStore<0x1::aptos_coin::AptosCoin>",
                "withdraw_events",
                Some(0),
                Some(10),
            )
            .await
            .unwrap();

        assert_eq!(result.data.len(), 1);
    }

    // === get_block_by_version ===

    #[tokio::test]
    async fn test_get_block_by_version() {
        let server = MockServer::start().await;

        Mock::given(method("GET"))
            .and(path("/v1/blocks/by_version/200"))
            .and(query_param("with_transactions", "true"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "block_height": "50",
                "block_hash": "0xfeed",
                "block_timestamp": "1234567890",
                "first_version": "180",
                "last_version": "220"
            })))
            .expect(1)
            .mount(&server)
            .await;

        let client = create_mock_client(&server);
        let result = client.get_block_by_version(200, true).await.unwrap();

        assert_eq!(result.data.get("block_height").unwrap(), "50");
    }

    // === Error-body parsing in handle_response ===

    #[tokio::test]
    async fn test_api_error_parses_error_code_and_vm_error_code() {
        let server = MockServer::start().await;

        // Exercise the error branch of handle_response_static: a 400 body that
        // carries message, error_code, and vm_error_code must all be surfaced.
        Mock::given(method("GET"))
            .and(path("/v1"))
            .respond_with(ResponseTemplate::new(400).set_body_json(serde_json::json!({
                "message": "VM execution error",
                "error_code": "vm_error",
                "vm_error_code": 4004
            })))
            .expect(1)
            .mount(&server)
            .await;

        let client = create_mock_client(&server);
        let err = client.get_ledger_info().await.unwrap_err();

        match err {
            AptosError::Api {
                status_code,
                message,
                error_code,
                vm_error_code,
            } => {
                assert_eq!(status_code, 400);
                assert_eq!(message, "VM execution error");
                assert_eq!(error_code.as_deref(), Some("vm_error"));
                assert_eq!(vm_error_code, Some(4004));
            }
            other => panic!("expected Api error, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn test_api_error_non_json_body_is_the_message() {
        let server = MockServer::start().await;

        // When the error body is not valid JSON, the SDK surfaces it as the
        // message and leaves the optional fields empty.
        Mock::given(method("GET"))
            .and(path("/v1"))
            .respond_with(ResponseTemplate::new(403).set_body_string("Forbidden (plain text)"))
            .expect(1)
            .mount(&server)
            .await;

        let client = create_mock_client(&server);
        let err = client.get_ledger_info().await.unwrap_err();

        match err {
            AptosError::Api {
                status_code,
                message,
                error_code,
                vm_error_code,
            } => {
                assert_eq!(status_code, 403);
                assert_eq!(message, "Forbidden (plain text)");
                assert!(error_code.is_none());
                assert!(vm_error_code.is_none());
            }
            other => panic!("expected Api error, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn test_success_with_invalid_json_body_is_json_error() {
        let server = MockServer::start().await;

        // A 200 response whose body cannot be deserialized into the expected
        // type must surface as a Json (deserialization) error, not a panic.
        Mock::given(method("GET"))
            .and(path("/v1"))
            .respond_with(ResponseTemplate::new(200).set_body_string("this is not json"))
            .expect(1)
            .mount(&server)
            .await;

        let client = create_mock_client(&server);
        let err = client.get_ledger_info().await.unwrap_err();
        assert!(matches!(err, AptosError::Json(_)));
    }
}
