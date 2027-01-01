//! Faucet client for funding accounts on testnets.

use crate::config::AptosConfig;
use crate::error::{AptosError, AptosResult};
use crate::retry::{RetryConfig, RetryExecutor};
use crate::types::AccountAddress;
use reqwest::Client;
use serde::Deserialize;
use std::sync::Arc;
use url::Url;

/// Maximum faucet response size: 1 MB (faucet responses are typically tiny).
const MAX_FAUCET_RESPONSE_SIZE: usize = 1024 * 1024;

/// Client for the Aptos faucet service.
///
/// The faucet is only available on devnet and testnet. Requests are retried
/// with exponential backoff when they cannot have been acted on (see
/// [`fund`](Self::fund)).
///
/// # Example
///
/// ```rust,no_run
/// use aptos_sdk::api::FaucetClient;
/// use aptos_sdk::config::AptosConfig;
/// use aptos_sdk::types::AccountAddress;
///
/// #[tokio::main]
/// async fn main() -> anyhow::Result<()> {
///     let config = AptosConfig::testnet();
///     let client = FaucetClient::new(&config)?;
///     let address = AccountAddress::from_hex("0x123")?;
///     client.fund(address, 100_000_000).await?;
///     Ok(())
/// }
/// ```
#[derive(Debug, Clone)]
pub struct FaucetClient {
    faucet_url: Url,
    client: Client,
    retry_config: Arc<RetryConfig>,
}

/// Response from the faucet.
///
/// The faucet API can return different formats depending on version:
/// - Direct array: `["hash1", "hash2"]`
/// - Object: `{"txn_hashes": ["hash1", "hash2"]}`
#[derive(Debug, Clone, Deserialize)]
#[serde(untagged)]
pub(crate) enum FaucetResponse {
    /// Direct array of transaction hashes (localnet format).
    Direct(Vec<String>),
    /// Object with `txn_hashes` field (some older/alternative formats).
    Object { txn_hashes: Vec<String> },
}

impl FaucetResponse {
    pub(super) fn into_hashes(self) -> Vec<String> {
        match self {
            FaucetResponse::Direct(hashes) => hashes,
            FaucetResponse::Object { txn_hashes } => txn_hashes,
        }
    }
}

impl FaucetClient {
    /// Creates a new faucet client.
    ///
    /// # Errors
    ///
    /// Returns an error if the faucet URL is not configured in the config, or if the HTTP client
    /// fails to build (e.g., invalid TLS configuration).
    pub fn new(config: &AptosConfig) -> AptosResult<Self> {
        let faucet_url = config
            .faucet_url()
            .cloned()
            .ok_or_else(|| AptosError::Config("faucet URL not configured".into()))?;

        // No API key: the faucet does not accept fullnode API keys.
        let client = crate::config::build_http_client(config.timeout, config.pool_config(), None)?;

        let retry_config = Arc::new(config.retry_config().clone());

        Ok(Self {
            faucet_url,
            client,
            retry_config,
        })
    }

    /// Creates a faucet client with a custom URL and the default request
    /// timeout (30 seconds).
    ///
    /// # Errors
    ///
    /// Returns an error if the URL cannot be parsed or the HTTP client fails to build.
    pub fn with_url(url: &str) -> AptosResult<Self> {
        let faucet_url = Url::parse(url)?;
        // SECURITY: Validate URL scheme to prevent SSRF via dangerous protocols
        crate::config::validate_url_scheme(&faucet_url)?;
        let client = crate::config::build_http_client(
            crate::config::DEFAULT_HTTP_TIMEOUT,
            &crate::config::PoolConfig::default(),
            None,
        )?;
        Ok(Self {
            faucet_url,
            client,
            retry_config: Arc::new(RetryConfig::default()),
        })
    }

    /// Funds an account with the specified amount of octas.
    ///
    /// # Arguments
    ///
    /// * `address` - The account address to fund
    /// * `amount` - Amount in octas (1 APT = 10^8 octas)
    ///
    /// # Returns
    ///
    /// The transaction hashes of the funding transactions.
    ///
    /// Minting is not idempotent, so a request is only retried when the faucet
    /// cannot have acted on it: when it was rate limited (429) or when the
    /// connection could not be established. After a timeout or a 5xx response,
    /// check the balance before calling this again.
    ///
    /// # Errors
    ///
    /// Returns an error if the URL cannot be built, the HTTP request fails, the API returns
    /// an error status code (e.g., rate limiting 429, server error 500), or the response
    /// cannot be parsed as JSON.
    pub async fn fund(&self, address: AccountAddress, amount: u64) -> AptosResult<Vec<String>> {
        let url = self.build_url(&format!("mint?address={address}&amount={amount}"))?;
        let client = self.client.clone();
        let retry_config = self.retry_config.clone();

        let operation = || {
            let client = client.clone();
            let url = url.clone();
            async move {
                let response = client.post(url).send().await?;

                if response.status().is_success() {
                    // SECURITY: Stream body with size limit to prevent OOM
                    // from malicious responses (including chunked encoding).
                    let bytes =
                        crate::config::read_response_bounded(response, MAX_FAUCET_RESPONSE_SIZE)
                            .await?;
                    let faucet_response: FaucetResponse = serde_json::from_slice(&bytes)?;
                    Ok(faucet_response.into_hashes())
                } else {
                    Err(super::plain_error_from_response(response).await)
                }
            }
        };
        let executor = RetryExecutor::from_shared(retry_config);
        executor
            .execute_with_predicate(operation, is_safe_to_retry_mint)
            .await
    }

    /// Funds an account with a default amount (usually 1 APT).
    ///
    /// # Errors
    ///
    /// Returns an error if the funding request fails (see [`fund`](Self::fund) for details).
    pub async fn fund_default(&self, address: AccountAddress) -> AptosResult<Vec<String>> {
        self.fund(address, 100_000_000).await // 1 APT
    }

    /// Creates an account and funds it.
    ///
    /// This is useful for quickly creating test accounts.
    ///
    /// # Errors
    ///
    /// Returns an error if the funding request fails (see [`fund`](Self::fund) for details).
    #[cfg(feature = "ed25519")]
    pub async fn create_and_fund(
        &self,
        amount: u64,
    ) -> AptosResult<(crate::account::Ed25519Account, Vec<String>)> {
        let account = crate::account::Ed25519Account::generate();
        let txn_hashes = self.fund(account.address(), amount).await?;
        Ok((account, txn_hashes))
    }

    fn build_url(&self, path: &str) -> AptosResult<Url> {
        let base = self.faucet_url.as_str().trim_end_matches('/');
        Url::parse(&format!("{base}/{path}")).map_err(AptosError::Url)
    }
}

/// Whether a failed mint request is known not to have minted anything.
fn is_safe_to_retry_mint(error: &AptosError) -> bool {
    match error {
        AptosError::RateLimited { .. } => true,
        #[cfg(not(target_arch = "wasm32"))]
        AptosError::Http(e) => e.is_connect(),
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use wiremock::{
        Mock, MockServer, ResponseTemplate,
        matchers::{method, path_regex},
    };

    #[test]
    fn test_faucet_client_creation() {
        let client = FaucetClient::new(&AptosConfig::testnet());
        assert!(client.is_ok());

        // Mainnet has no faucet
        let client = FaucetClient::new(&AptosConfig::mainnet());
        assert!(client.is_err());
    }

    fn create_mock_faucet_client(server: &MockServer) -> FaucetClient {
        let config = AptosConfig::custom(&server.uri())
            .unwrap()
            .with_faucet_url(&server.uri())
            .unwrap()
            .without_retry();
        FaucetClient::new(&config).unwrap()
    }

    #[tokio::test]
    async fn test_fund_success() {
        let server = MockServer::start().await;

        Mock::given(method("POST"))
            .and(path_regex(r"^/mint$"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "txn_hashes": ["0xabc123", "0xdef456"]
            })))
            .expect(1)
            .mount(&server)
            .await;

        let client = create_mock_faucet_client(&server);
        let result = client.fund(AccountAddress::ONE, 100_000_000).await.unwrap();

        assert_eq!(result.len(), 2);
        assert_eq!(result[0], "0xabc123");
    }

    #[tokio::test]
    async fn test_fund_success_direct_array() {
        // Test the direct array format used by localnet
        let server = MockServer::start().await;

        Mock::given(method("POST"))
            .and(path_regex(r"^/mint$"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_json(serde_json::json!(["0xhash123", "0xhash456"])),
            )
            .expect(1)
            .mount(&server)
            .await;

        let client = create_mock_faucet_client(&server);
        let result = client.fund(AccountAddress::ONE, 100_000_000).await.unwrap();

        assert_eq!(result.len(), 2);
        assert_eq!(result[0], "0xhash123");
        assert_eq!(result[1], "0xhash456");
    }

    #[tokio::test]
    async fn test_fund_default() {
        let server = MockServer::start().await;

        // Note: path_regex only matches the path, not query parameters
        Mock::given(method("POST"))
            .and(path_regex(r"^/mint$"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "txn_hashes": ["0xfund123"]
            })))
            .expect(1)
            .mount(&server)
            .await;

        let client = create_mock_faucet_client(&server);
        let result = client.fund_default(AccountAddress::ONE).await.unwrap();

        assert_eq!(result.len(), 1);
    }

    #[tokio::test]
    async fn test_fund_error() {
        let server = MockServer::start().await;

        Mock::given(method("POST"))
            .and(path_regex(r"^/mint$"))
            .respond_with(ResponseTemplate::new(500).set_body_string("Faucet error"))
            .expect(1)
            .mount(&server)
            .await;

        // Create client without retry to test error handling
        let config = AptosConfig::custom(&server.uri())
            .unwrap()
            .with_faucet_url(&server.uri())
            .unwrap()
            .without_retry();
        let client = FaucetClient::new(&config).unwrap();
        let result = client.fund(AccountAddress::ONE, 100_000_000).await;

        assert!(result.is_err());
    }

    fn fast_retry_client(server: &MockServer) -> FaucetClient {
        let config = AptosConfig::custom(&server.uri())
            .unwrap()
            .with_faucet_url(&server.uri())
            .unwrap()
            .with_api_key("fullnode-key")
            .with_retry(
                RetryConfig::builder()
                    .max_retries(3)
                    .initial_delay_ms(1)
                    .build(),
            );
        FaucetClient::new(&config).unwrap()
    }

    #[tokio::test]
    async fn test_mint_is_not_retried_after_server_error() {
        // The faucet may have minted before answering 500; retrying could fund twice.
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .respond_with(ResponseTemplate::new(500).set_body_string("boom"))
            .expect(1)
            .mount(&server)
            .await;

        let err = fast_retry_client(&server)
            .fund(AccountAddress::ONE, 1)
            .await
            .unwrap_err();
        assert!(matches!(
            err,
            AptosError::Api {
                status_code: 500,
                ..
            }
        ));
    }

    #[tokio::test]
    async fn test_rate_limited_mint_is_retried_after_the_requested_delay() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .respond_with(ResponseTemplate::new(429).insert_header("retry-after", "1"))
            .up_to_n_times(1)
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!(["0xabc"])))
            .expect(1)
            .mount(&server)
            .await;

        let start = std::time::Instant::now();
        let hashes = fast_retry_client(&server)
            .fund(AccountAddress::ONE, 1)
            .await
            .unwrap();
        assert_eq!(hashes, ["0xabc"]);
        assert!(start.elapsed() >= std::time::Duration::from_secs(1));

        // The fullnode API key is not a faucet credential.
        for request in server.received_requests().await.unwrap() {
            assert!(!request.headers.contains_key("authorization"));
        }
    }

    #[tokio::test]
    async fn test_fund_rate_limited() {
        let server = MockServer::start().await;

        Mock::given(method("POST"))
            .and(path_regex(r"^/mint$"))
            .respond_with(ResponseTemplate::new(429).set_body_string("Too many requests"))
            .expect(1)
            .mount(&server)
            .await;

        let config = AptosConfig::custom(&server.uri())
            .unwrap()
            .with_faucet_url(&server.uri())
            .unwrap()
            .without_retry();
        let client = FaucetClient::new(&config).unwrap();
        let result = client.fund(AccountAddress::ONE, 100_000_000).await;

        assert!(result.is_err());
    }

    #[tokio::test]
    async fn test_fund_error_body_is_bounded() {
        let server = MockServer::start().await;

        // Error body larger than MAX_ERROR_MESSAGE_SIZE (8 KB); the fund call
        // still returns an error.
        let huge_body = "x".repeat(crate::config::MAX_ERROR_MESSAGE_SIZE * 4);
        Mock::given(method("POST"))
            .and(path_regex(r"^/mint$"))
            .respond_with(ResponseTemplate::new(500).set_body_string(huge_body))
            .expect(1)
            .mount(&server)
            .await;

        let client = create_mock_faucet_client(&server);
        let result = client.fund(AccountAddress::ONE, 100_000_000).await;

        assert!(result.is_err());
        // The surfaced message is bounded.
        if let Err(AptosError::Api { message, .. }) = result {
            assert!(message.len() <= crate::config::MAX_ERROR_MESSAGE_SIZE);
        }
    }

    #[cfg(feature = "ed25519")]
    #[tokio::test]
    async fn test_create_and_fund() {
        let server = MockServer::start().await;

        Mock::given(method("POST"))
            .and(path_regex(r"^/mint$"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "txn_hashes": ["0xnewaccount"]
            })))
            .expect(1)
            .mount(&server)
            .await;

        let client = create_mock_faucet_client(&server);
        let (account, txn_hashes) = client.create_and_fund(100_000_000).await.unwrap();

        assert!(!account.address().is_zero());
        assert_eq!(txn_hashes.len(), 1);
    }

    #[test]
    fn test_build_url() {
        let config = AptosConfig::testnet();
        let client = FaucetClient::new(&config).unwrap();
        let url = client.build_url("mint?address=0x1&amount=1000").unwrap();
        assert!(url.as_str().contains("mint"));
        assert!(url.as_str().contains("address=0x1"));
    }
}
