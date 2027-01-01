//! GraphQL indexer client.
//!
//! This module provides a client for querying the Aptos Indexer GraphQL API.
//! The indexer provides access to indexed blockchain data including tokens,
//! events, transaction history, and more.
//!
//! # Example
//!
//! ```rust,no_run
//! use aptos_sdk::api::{IndexerClient, PaginationParams};
//! use aptos_sdk::config::AptosConfig;
//! use aptos_sdk::types::AccountAddress;
//!
//! #[tokio::main]
//! async fn main() -> anyhow::Result<()> {
//!     let config = AptosConfig::testnet();
//!     let client = IndexerClient::new(&config)?;
//!     
//!     // Get fungible asset balances
//!     let balances = client.get_fungible_asset_balances(AccountAddress::ONE).await?;
//!     
//!     // Get account tokens with pagination
//!     let tokens = client.get_account_tokens_paginated(
//!         AccountAddress::ONE,
//!         Some(PaginationParams { limit: 10, offset: 0 }),
//!     ).await?;
//!     
//!     Ok(())
//! }
//! ```

use crate::config::AptosConfig;
use crate::error::{AptosError, AptosResult};
use crate::retry::{RetryConfig, RetryExecutor};
use crate::types::AccountAddress;
use reqwest::Client;
use serde::{Deserialize, Serialize};
use std::sync::Arc;
use url::Url;

/// Maximum indexer response size: 10 MB.
const MAX_INDEXER_RESPONSE_SIZE: usize = 10 * 1024 * 1024;

/// Client for the Aptos indexer GraphQL API.
///
/// The indexer provides access to indexed blockchain data including
/// tokens, events, and transaction history. Queries are automatically
/// retried with exponential backoff for transient failures.
///
/// # Example
///
/// ```rust,no_run
/// use aptos_sdk::api::IndexerClient;
/// use aptos_sdk::config::AptosConfig;
///
/// #[tokio::main]
/// async fn main() -> anyhow::Result<()> {
///     let config = AptosConfig::testnet();
///     let client = IndexerClient::new(&config)?;
///     // Use the client for GraphQL queries
///     Ok(())
/// }
/// ```
#[derive(Debug, Clone)]
pub struct IndexerClient {
    indexer_url: Url,
    client: Client,
    retry_config: Arc<RetryConfig>,
}

/// GraphQL request body.
#[derive(Debug, Serialize)]
struct GraphQLRequest {
    query: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    variables: Option<serde_json::Value>,
}

/// GraphQL response body.
#[derive(Debug, Deserialize)]
struct GraphQLResponse<T> {
    data: Option<T>,
    errors: Option<Vec<GraphQLError>>,
}

/// GraphQL error.
#[derive(Debug, Deserialize)]
struct GraphQLError {
    message: String,
}

impl IndexerClient {
    /// Creates a new indexer client.
    ///
    /// # TLS Security
    ///
    /// This client uses `reqwest` with its default TLS configuration, which
    /// validates server certificates against the system's certificate store.
    /// All Aptos indexer endpoints use HTTPS with valid certificates.
    ///
    /// # Errors
    ///
    /// Returns an error if the indexer URL is not configured in the config, or if the HTTP client
    /// fails to build (e.g., invalid TLS configuration).
    pub fn new(config: &AptosConfig) -> AptosResult<Self> {
        let indexer_url = config
            .indexer_url()
            .cloned()
            .ok_or_else(|| AptosError::Config("indexer URL not configured".into()))?;

        let client = crate::config::build_http_client(
            config.timeout,
            config.pool_config(),
            config.api_key.as_deref(),
        )?;

        let retry_config = Arc::new(config.retry_config().clone());

        Ok(Self {
            indexer_url,
            client,
            retry_config,
        })
    }

    /// Creates an indexer client with a custom URL.
    ///
    /// Uses the default request timeout (30 seconds) and sends no API key. To
    /// choose either, use [`new`](Self::new) with
    /// [`AptosConfig::with_indexer_url`].
    ///
    /// # Errors
    ///
    /// Returns an error if the URL cannot be parsed or the HTTP client fails to build.
    pub fn with_url(url: &str) -> AptosResult<Self> {
        let indexer_url = Url::parse(url)?;
        // SECURITY: Validate URL scheme to prevent SSRF via dangerous protocols
        crate::config::validate_url_scheme(&indexer_url)?;
        let client = crate::config::build_http_client(
            crate::config::DEFAULT_HTTP_TIMEOUT,
            &crate::config::PoolConfig::default(),
            None,
        )?;
        Ok(Self {
            indexer_url,
            client,
            retry_config: Arc::new(RetryConfig::default()),
        })
    }

    /// Executes a GraphQL query.
    ///
    /// # Errors
    ///
    /// Returns an error if the HTTP request fails, the API returns an error status code,
    /// the response cannot be parsed as JSON, the GraphQL query contains errors, or the
    /// response data is missing.
    pub async fn query<T: for<'de> Deserialize<'de> + Send + 'static>(
        &self,
        query: &str,
        variables: Option<serde_json::Value>,
    ) -> AptosResult<T> {
        let request = GraphQLRequest {
            query: query.to_string(),
            variables,
        };

        let client = self.client.clone();
        let url = self.indexer_url.clone();
        let retry_config = self.retry_config.clone();

        let executor = RetryExecutor::from_shared(retry_config);
        executor
            .execute(|| {
                let client = client.clone();
                let url = url.clone();
                let request = GraphQLRequest {
                    query: request.query.clone(),
                    variables: request.variables.clone(),
                };
                async move {
                    let response = client.post(url.as_str()).json(&request).send().await?;

                    if response.status().is_success() {
                        // SECURITY: Stream body with size limit to prevent OOM
                        // from malicious responses (including chunked encoding).
                        let bytes = crate::config::read_response_bounded(
                            response,
                            MAX_INDEXER_RESPONSE_SIZE,
                        )
                        .await?;
                        let graphql_response: GraphQLResponse<T> = serde_json::from_slice(&bytes)?;

                        if let Some(errors) = graphql_response.errors {
                            // Build error message directly without intermediate Vec
                            let mut message = String::new();
                            for (i, e) in errors.iter().enumerate() {
                                if i > 0 {
                                    message.push_str("; ");
                                }
                                message.push_str(&e.message);
                            }
                            return Err(AptosError::Api {
                                status_code: 400,
                                message,
                                error_code: Some("GRAPHQL_ERROR".into()),
                                vm_error_code: None,
                            });
                        }

                        graphql_response.data.ok_or_else(|| {
                            AptosError::Internal("no data in GraphQL response".into())
                        })
                    } else {
                        Err(super::plain_error_from_response(response).await)
                    }
                }
            })
            .await
    }

    /// Gets the account's fungible asset balances.
    ///
    /// # Errors
    ///
    /// Returns an error if the GraphQL query fails (see [`query`](Self::query) for details).
    pub async fn get_fungible_asset_balances(
        &self,
        address: AccountAddress,
    ) -> AptosResult<Vec<FungibleAssetBalance>> {
        #[derive(Deserialize)]
        struct Response {
            current_fungible_asset_balances: Vec<FungibleAssetBalance>,
        }

        let query = r"
            query GetFungibleAssetBalances($address: String!) {
                current_fungible_asset_balances(
                    where: { owner_address: { _eq: $address } }
                ) {
                    asset_type
                    amount
                    metadata {
                        name
                        symbol
                        decimals
                    }
                }
            }
        ";

        let variables = serde_json::json!({
            "address": address.to_long_string()
        });

        let response: Response = self.query(query, Some(variables)).await?;
        Ok(response.current_fungible_asset_balances)
    }

    /// Gets the account's token (NFT) holdings.
    ///
    /// # Errors
    ///
    /// Returns an error if the GraphQL query fails (see [`query`](Self::query) for details).
    pub async fn get_account_tokens(
        &self,
        address: AccountAddress,
    ) -> AptosResult<Vec<TokenBalance>> {
        #[derive(Deserialize)]
        struct Response {
            current_token_ownerships_v2: Vec<TokenBalance>,
        }

        let query = r"
            query GetAccountTokens($address: String!) {
                current_token_ownerships_v2(
                    where: { owner_address: { _eq: $address }, amount: { _gt: 0 } }
                ) {
                    token_data_id
                    amount
                    current_token_data {
                        token_name
                        description
                        token_uri
                        current_collection {
                            collection_name
                        }
                    }
                }
            }
        ";

        let variables = serde_json::json!({
            "address": address.to_long_string()
        });

        let response: Response = self.query(query, Some(variables)).await?;
        Ok(response.current_token_ownerships_v2)
    }

    /// Gets recent transactions for an account.
    ///
    /// # Errors
    ///
    /// Returns an error if the GraphQL query fails (see [`query`](Self::query) for details).
    pub async fn get_account_transactions(
        &self,
        address: AccountAddress,
        limit: Option<u32>,
    ) -> AptosResult<Vec<Transaction>> {
        #[derive(Deserialize)]
        struct Response {
            account_transactions: Vec<Transaction>,
        }

        let query = r"
            query GetAccountTransactions($address: String!, $limit: Int!) {
                account_transactions(
                    where: { account_address: { _eq: $address } }
                    order_by: { transaction_version: desc }
                    limit: $limit
                ) {
                    transaction_version
                    coin_activities {
                        activity_type
                        amount
                        coin_type
                    }
                }
            }
        ";

        let variables = serde_json::json!({
            "address": address.to_long_string(),
            "limit": limit.unwrap_or(25)
        });

        let response: Response = self.query(query, Some(variables)).await?;
        Ok(response.account_transactions)
    }
}

/// Deserializes a numeric column, which the indexer returns as a JSON number or,
/// depending on how it is configured, as a string.
///
/// Numbers keep all their digits, including those above `u64::MAX`, because this
/// crate enables `serde_json`'s `arbitrary_precision`.
fn optional_string_or_number<'de, D>(deserializer: D) -> Result<Option<String>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    match serde_json::Value::deserialize(deserializer)? {
        serde_json::Value::Null => Ok(None),
        serde_json::Value::String(s) => Ok(Some(s)),
        serde_json::Value::Number(n) => Ok(Some(n.to_string())),
        other => Err(serde::de::Error::custom(format!(
            "expected a string or a number, got {other}"
        ))),
    }
}

/// Like [`optional_string_or_number`], for columns that cannot be null.
fn string_or_number<'de, D>(deserializer: D) -> Result<String, D::Error>
where
    D: serde::Deserializer<'de>,
{
    optional_string_or_number(deserializer)?
        .ok_or_else(|| serde::de::Error::custom("expected a string or a number, got null"))
}

/// Fungible asset balance from the indexer.
#[derive(Debug, Clone, Deserialize)]
pub struct FungibleAssetBalance {
    /// The asset type.
    pub asset_type: String,
    /// The balance amount.
    #[serde(deserialize_with = "string_or_number")]
    pub amount: String,
    /// Asset metadata.
    pub metadata: Option<FungibleAssetMetadata>,
}

/// Fungible asset metadata from the indexer.
#[derive(Debug, Clone, Deserialize)]
pub struct FungibleAssetMetadata {
    /// Asset name.
    pub name: String,
    /// Asset symbol.
    pub symbol: String,
    /// Number of decimals.
    pub decimals: u8,
}

/// Token (NFT) balance from the indexer.
#[derive(Debug, Clone, Deserialize)]
pub struct TokenBalance {
    /// The token data ID.
    pub token_data_id: String,
    /// Amount owned.
    #[serde(deserialize_with = "string_or_number")]
    pub amount: String,
    /// Token data.
    pub current_token_data: Option<TokenData>,
}

/// Token data from the indexer.
#[derive(Debug, Clone, Deserialize)]
pub struct TokenData {
    /// Token name.
    pub token_name: String,
    /// Token description.
    pub description: String,
    /// Token URI.
    pub token_uri: String,
    /// Collection data.
    pub current_collection: Option<CollectionData>,
}

/// Collection data from the indexer.
#[derive(Debug, Clone, Deserialize)]
pub struct CollectionData {
    /// Collection name.
    pub collection_name: String,
}

/// Transaction from the indexer.
#[derive(Debug, Clone, Deserialize)]
pub struct Transaction {
    /// Transaction version.
    #[serde(deserialize_with = "string_or_number")]
    pub transaction_version: String,
    /// Coin activities in this transaction.
    pub coin_activities: Vec<CoinActivity>,
}

/// Coin activity from the indexer.
#[derive(Debug, Clone, Deserialize)]
pub struct CoinActivity {
    /// Activity type.
    pub activity_type: String,
    /// Amount.
    #[serde(default, deserialize_with = "optional_string_or_number")]
    pub amount: Option<String>,
    /// Coin type.
    pub coin_type: String,
}

/// Pagination parameters for indexer queries.
#[derive(Debug, Clone, Default)]
pub struct PaginationParams {
    /// Maximum number of items to return.
    pub limit: u32,
    /// Number of items to skip.
    pub offset: u32,
}

impl PaginationParams {
    /// Creates new pagination parameters.
    pub fn new(limit: u32, offset: u32) -> Self {
        Self { limit, offset }
    }

    /// Creates pagination for the first page.
    pub fn first(limit: u32) -> Self {
        Self { limit, offset: 0 }
    }
}

/// A paginated response.
#[derive(Debug, Clone)]
pub struct Page<T> {
    /// The items in this page.
    pub items: Vec<T>,
    /// Whether there are more items.
    pub has_more: bool,
    /// Total count if available.
    pub total_count: Option<u64>,
}

/// Event from the indexer.
#[derive(Debug, Clone, Deserialize)]
pub struct Event {
    /// Event sequence number.
    #[serde(deserialize_with = "string_or_number")]
    pub sequence_number: String,
    /// Event type.
    #[serde(rename = "type")]
    pub event_type: String,
    /// Event data.
    pub data: serde_json::Value,
    /// Transaction version that emitted this event.
    #[serde(default, deserialize_with = "optional_string_or_number")]
    pub transaction_version: Option<String>,
    /// Account address associated with the event.
    pub account_address: Option<String>,
    /// Creation number.
    #[serde(default, deserialize_with = "optional_string_or_number")]
    pub creation_number: Option<String>,
}

/// Collection data from the indexer.
#[derive(Debug, Clone, Deserialize)]
pub struct Collection {
    /// Collection address.
    pub collection_id: String,
    /// Collection name.
    pub collection_name: String,
    /// Creator address.
    pub creator_address: String,
    /// Current supply.
    #[serde(deserialize_with = "string_or_number")]
    pub current_supply: String,
    /// Maximum supply (0 = unlimited).
    #[serde(default, deserialize_with = "optional_string_or_number")]
    pub max_supply: Option<String>,
    /// Collection URI.
    pub uri: String,
    /// Description.
    pub description: String,
}

/// Coin balance from the indexer (legacy coin module).
#[derive(Debug, Clone, Deserialize)]
pub struct CoinBalance {
    /// Coin type.
    pub coin_type: String,
    /// Balance amount.
    #[serde(deserialize_with = "string_or_number")]
    pub amount: String,
}

/// Processor status from the indexer.
#[derive(Debug, Clone, Deserialize)]
pub struct ProcessorStatus {
    /// Processor name.
    pub processor: String,
    /// Last successfully processed version.
    pub last_success_version: u64,
    /// Last updated timestamp.
    pub last_updated: Option<String>,
}

impl IndexerClient {
    // ... existing methods ...

    /// Gets the account's token (NFT) holdings with pagination.
    ///
    /// # Errors
    ///
    /// Returns an error if the GraphQL query fails (see [`query`](Self::query) for details).
    pub async fn get_account_tokens_paginated(
        &self,
        address: AccountAddress,
        pagination: Option<PaginationParams>,
    ) -> AptosResult<Page<TokenBalance>> {
        #[derive(Deserialize)]
        struct AggregateCount {
            count: u64,
        }

        #[derive(Deserialize)]
        struct Aggregate {
            aggregate: Option<AggregateCount>,
        }

        #[derive(Deserialize)]
        struct Response {
            current_token_ownerships_v2: Vec<TokenBalance>,
            current_token_ownerships_v2_aggregate: Aggregate,
        }

        let pagination = pagination.unwrap_or(PaginationParams {
            limit: 25,
            offset: 0,
        });

        let query = r"
            query GetAccountTokens($address: String!, $limit: Int!, $offset: Int!) {
                current_token_ownerships_v2(
                    where: { owner_address: { _eq: $address }, amount: { _gt: 0 } }
                    limit: $limit
                    offset: $offset
                ) {
                    token_data_id
                    amount
                    current_token_data {
                        token_name
                        description
                        token_uri
                        current_collection {
                            collection_name
                        }
                    }
                }
                current_token_ownerships_v2_aggregate(
                    where: { owner_address: { _eq: $address }, amount: { _gt: 0 } }
                ) {
                    aggregate {
                        count
                    }
                }
            }
        ";

        let variables = serde_json::json!({
            "address": address.to_long_string(),
            "limit": pagination.limit,
            "offset": pagination.offset
        });

        let response: Response = self.query(query, Some(variables)).await?;
        let total_count = response
            .current_token_ownerships_v2_aggregate
            .aggregate
            .map(|a| a.count);
        let has_more = total_count.is_some_and(|total| {
            (u64::from(pagination.offset) + response.current_token_ownerships_v2.len() as u64)
                < total
        });

        Ok(Page {
            items: response.current_token_ownerships_v2,
            has_more,
            total_count,
        })
    }

    /// Gets the account's transaction history with pagination.
    ///
    /// # Errors
    ///
    /// Returns an error if the GraphQL query fails (see [`query`](Self::query) for details).
    pub async fn get_account_transactions_paginated(
        &self,
        address: AccountAddress,
        pagination: Option<PaginationParams>,
    ) -> AptosResult<Page<Transaction>> {
        #[derive(Deserialize)]
        struct AggregateCount {
            count: u64,
        }

        #[derive(Deserialize)]
        struct Aggregate {
            aggregate: Option<AggregateCount>,
        }

        #[derive(Deserialize)]
        struct Response {
            account_transactions: Vec<Transaction>,
            account_transactions_aggregate: Aggregate,
        }

        let pagination = pagination.unwrap_or(PaginationParams {
            limit: 25,
            offset: 0,
        });

        let query = r"
            query GetAccountTransactions($address: String!, $limit: Int!, $offset: Int!) {
                account_transactions(
                    where: { account_address: { _eq: $address } }
                    order_by: { transaction_version: desc }
                    limit: $limit
                    offset: $offset
                ) {
                    transaction_version
                    coin_activities {
                        activity_type
                        amount
                        coin_type
                    }
                }
                account_transactions_aggregate(
                    where: { account_address: { _eq: $address } }
                ) {
                    aggregate {
                        count
                    }
                }
            }
        ";

        let variables = serde_json::json!({
            "address": address.to_long_string(),
            "limit": pagination.limit,
            "offset": pagination.offset
        });

        let response: Response = self.query(query, Some(variables)).await?;
        let total_count = response
            .account_transactions_aggregate
            .aggregate
            .map(|a| a.count);
        let has_more = total_count.is_some_and(|total| {
            (u64::from(pagination.offset) + response.account_transactions.len() as u64) < total
        });

        Ok(Page {
            items: response.account_transactions,
            has_more,
            total_count,
        })
    }

    /// Gets events by type.
    ///
    /// # Errors
    ///
    /// Returns an error if the GraphQL query fails (see [`query`](Self::query) for details).
    pub async fn get_events_by_type(
        &self,
        event_type: &str,
        limit: Option<u32>,
    ) -> AptosResult<Vec<Event>> {
        #[derive(Deserialize)]
        struct Response {
            events: Vec<Event>,
        }

        let query = r"
            query GetEventsByType($type: String!, $limit: Int!) {
                events(
                    where: { type: { _eq: $type } }
                    order_by: { transaction_version: desc }
                    limit: $limit
                ) {
                    sequence_number
                    type
                    data
                    transaction_version
                    account_address
                    creation_number
                }
            }
        ";

        let variables = serde_json::json!({
            "type": event_type,
            "limit": limit.unwrap_or(25)
        });

        let response: Response = self.query(query, Some(variables)).await?;
        Ok(response.events)
    }

    /// Gets events involving an account.
    ///
    /// # Errors
    ///
    /// Returns an error if the GraphQL query fails (see [`query`](Self::query) for details).
    pub async fn get_events_by_account(
        &self,
        address: AccountAddress,
        limit: Option<u32>,
    ) -> AptosResult<Vec<Event>> {
        #[derive(Deserialize)]
        struct Response {
            events: Vec<Event>,
        }

        let query = r"
            query GetEventsByAccount($address: String!, $limit: Int!) {
                events(
                    where: { account_address: { _eq: $address } }
                    order_by: { transaction_version: desc }
                    limit: $limit
                ) {
                    sequence_number
                    type
                    data
                    transaction_version
                    account_address
                    creation_number
                }
            }
        ";

        let variables = serde_json::json!({
            "address": address.to_long_string(),
            "limit": limit.unwrap_or(25)
        });

        let response: Response = self.query(query, Some(variables)).await?;
        Ok(response.events)
    }

    /// Gets a collection by its address.
    ///
    /// # Errors
    ///
    /// Returns an error if the GraphQL query fails (see [`query`](Self::query) for details),
    /// or if the collection is not found.
    pub async fn get_collection(
        &self,
        collection_address: AccountAddress,
    ) -> AptosResult<Collection> {
        #[derive(Deserialize)]
        struct Response {
            current_collections_v2: Vec<Collection>,
        }

        let query = r"
            query GetCollection($address: String!) {
                current_collections_v2(
                    where: { collection_id: { _eq: $address } }
                    limit: 1
                ) {
                    collection_id
                    collection_name
                    creator_address
                    current_supply
                    max_supply
                    uri
                    description
                }
            }
        ";

        let variables = serde_json::json!({
            "address": collection_address.to_long_string()
        });

        let response: Response = self.query(query, Some(variables)).await?;
        response
            .current_collections_v2
            .into_iter()
            .next()
            .ok_or_else(|| {
                AptosError::NotFound(format!("Collection not found: {collection_address}"))
            })
    }

    /// Gets tokens in a collection.
    ///
    /// # Errors
    ///
    /// Returns an error if the GraphQL query fails (see [`query`](Self::query) for details).
    pub async fn get_collection_tokens(
        &self,
        collection_address: AccountAddress,
        pagination: Option<PaginationParams>,
    ) -> AptosResult<Page<TokenBalance>> {
        #[derive(Deserialize)]
        struct Response {
            current_token_ownerships_v2: Vec<TokenBalance>,
        }

        let pagination = pagination.unwrap_or(PaginationParams {
            limit: 25,
            offset: 0,
        });

        let query = r"
            query GetCollectionTokens($address: String!, $limit: Int!, $offset: Int!) {
                current_token_ownerships_v2(
                    where: { 
                        current_token_data: { 
                            current_collection: { 
                                collection_id: { _eq: $address } 
                            } 
                        }
                        amount: { _gt: 0 }
                    }
                    limit: $limit
                    offset: $offset
                ) {
                    token_data_id
                    amount
                    current_token_data {
                        token_name
                        description
                        token_uri
                        current_collection {
                            collection_name
                        }
                    }
                }
            }
        ";

        let variables = serde_json::json!({
            "address": collection_address.to_long_string(),
            "limit": pagination.limit,
            "offset": pagination.offset
        });

        let response: Response = self.query(query, Some(variables)).await?;
        let items_count = response.current_token_ownerships_v2.len();

        Ok(Page {
            items: response.current_token_ownerships_v2,
            has_more: items_count == pagination.limit as usize,
            total_count: None,
        })
    }

    /// Gets coin balances for an account (legacy coin module).
    ///
    /// # Errors
    ///
    /// Returns an error if the GraphQL query fails (see [`query`](Self::query) for details).
    pub async fn get_coin_balances(
        &self,
        address: AccountAddress,
    ) -> AptosResult<Vec<CoinBalance>> {
        #[derive(Deserialize)]
        struct Response {
            current_coin_balances: Vec<CoinBalance>,
        }

        let query = r"
            query GetCoinBalances($address: String!) {
                current_coin_balances(
                    where: { owner_address: { _eq: $address } }
                ) {
                    coin_type
                    amount
                }
            }
        ";

        let variables = serde_json::json!({
            "address": address.to_long_string()
        });

        let response: Response = self.query(query, Some(variables)).await?;
        Ok(response.current_coin_balances)
    }

    /// Gets coin activities for an account.
    ///
    /// # Errors
    ///
    /// Returns an error if the GraphQL query fails (see [`query`](Self::query) for details).
    pub async fn get_coin_activities(
        &self,
        address: AccountAddress,
        limit: Option<u32>,
    ) -> AptosResult<Vec<CoinActivity>> {
        #[derive(Deserialize)]
        struct Response {
            coin_activities: Vec<CoinActivity>,
        }

        let query = r"
            query GetCoinActivities($address: String!, $limit: Int!) {
                coin_activities(
                    where: { owner_address: { _eq: $address } }
                    order_by: { transaction_version: desc }
                    limit: $limit
                ) {
                    activity_type
                    amount
                    coin_type
                }
            }
        ";

        let variables = serde_json::json!({
            "address": address.to_long_string(),
            "limit": limit.unwrap_or(25)
        });

        let response: Response = self.query(query, Some(variables)).await?;
        Ok(response.coin_activities)
    }

    /// Gets the processor status to check indexer health.
    ///
    /// # Errors
    ///
    /// Returns an error if the GraphQL query fails (see [`query`](Self::query) for details).
    pub async fn get_processor_status(&self) -> AptosResult<Vec<ProcessorStatus>> {
        #[derive(Deserialize)]
        struct Response {
            processor_status: Vec<ProcessorStatus>,
        }

        let query = r"
            query GetProcessorStatus {
                processor_status {
                    processor
                    last_success_version
                    last_updated
                }
            }
        ";

        let response: Response = self.query(query, None).await?;
        Ok(response.processor_status)
    }

    /// Gets the current indexer version (last processed transaction).
    ///
    /// This is the version of the processor that is furthest ahead. Other
    /// processors, and the tables they fill, may be behind it. Use
    /// [`check_processor_lag`](Self::check_processor_lag) for a specific one.
    ///
    /// # Errors
    ///
    /// Returns an error if the processor status cannot be fetched, or if no processor status
    /// is available.
    pub async fn get_indexer_version(&self) -> AptosResult<u64> {
        let statuses = self.get_processor_status().await?;
        statuses
            .into_iter()
            .map(|s| s.last_success_version)
            .max()
            .ok_or_else(|| AptosError::Internal("No processor status available".into()))
    }

    /// Checks if the indexer is healthy by comparing with a reference version.
    ///
    /// Only the processor that is furthest ahead is considered, so a stalled
    /// processor goes unnoticed. Use
    /// [`check_processor_lag`](Self::check_processor_lag) to check the processor
    /// behind the data you are about to read.
    ///
    /// # Errors
    ///
    /// Returns an error if the indexer version cannot be fetched (see [`get_indexer_version`](Self::get_indexer_version) for details).
    pub async fn check_indexer_lag(
        &self,
        reference_version: u64,
        max_lag: u64,
    ) -> AptosResult<bool> {
        let indexer_version = self.get_indexer_version().await?;
        Ok(reference_version.saturating_sub(indexer_version) <= max_lag)
    }

    /// Checks if one processor (e.g. `fungible_asset_processor`) is at most
    /// `max_lag` versions behind a reference version.
    ///
    /// # Errors
    ///
    /// Returns an error if the processor status cannot be fetched, or
    /// [`AptosError::NotFound`] if the indexer does not run that processor.
    pub async fn check_processor_lag(
        &self,
        processor: &str,
        reference_version: u64,
        max_lag: u64,
    ) -> AptosResult<bool> {
        let status = self
            .get_processor_status()
            .await?
            .into_iter()
            .find(|s| s.processor == processor)
            .ok_or_else(|| AptosError::NotFound(format!("indexer processor {processor}")))?;
        Ok(reference_version.saturating_sub(status.last_success_version) <= max_lag)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use wiremock::{Mock, MockServer, ResponseTemplate, matchers::method};

    /// Builds an [`IndexerClient`] pointed at a wiremock server.
    fn mock_client(server: &MockServer) -> IndexerClient {
        IndexerClient::with_url(&server.uri()).unwrap()
    }

    /// Mounts a single mock returning `body` as a 200 JSON response to any POST.
    async fn mount_json(server: &MockServer, body: serde_json::Value) {
        Mock::given(method("POST"))
            .respond_with(ResponseTemplate::new(200).set_body_json(body))
            .expect(1)
            .mount(server)
            .await;
    }

    #[tokio::test]
    async fn test_get_fungible_asset_balances() {
        let server = MockServer::start().await;
        mount_json(
            &server,
            serde_json::json!({
                "data": {
                    "current_fungible_asset_balances": [
                        {
                            "asset_type": "0x1::aptos_coin::AptosCoin",
                            "amount": "1000000",
                            "metadata": {
                                "name": "Aptos Coin",
                                "symbol": "APT",
                                "decimals": 8
                            }
                        }
                    ]
                }
            }),
        )
        .await;

        let client = mock_client(&server);
        let balances = client
            .get_fungible_asset_balances(AccountAddress::ONE)
            .await
            .unwrap();

        assert_eq!(balances.len(), 1);
        assert_eq!(balances[0].asset_type, "0x1::aptos_coin::AptosCoin");
        assert_eq!(balances[0].amount, "1000000");
        let metadata = balances[0].metadata.as_ref().unwrap();
        assert_eq!(metadata.name, "Aptos Coin");
        assert_eq!(metadata.symbol, "APT");
        assert_eq!(metadata.decimals, 8);
    }

    /// Matches requests whose `$address` variable is exactly `address`.
    fn address_variable(address: &str) -> impl wiremock::Match + use<> {
        wiremock::matchers::body_partial_json(serde_json::json!({
            "variables": { "address": address }
        }))
    }

    #[tokio::test]
    async fn test_numeric_columns_accept_json_numbers() {
        // Hasura returns `numeric` and `bigint` columns as JSON numbers. Balances
        // can exceed u64 and must keep every digit.
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .respond_with(ResponseTemplate::new(200).set_body_raw(
                r#"{"data": {
                    "current_fungible_asset_balances": [
                        {"asset_type": "0xa", "amount": 1000, "metadata": null},
                        {"asset_type": "0xb", "amount": 340282366920938463463374607431768211455, "metadata": null}
                    ],
                    "current_collections_v2": [{
                        "collection_id": "0xc", "collection_name": "n", "creator_address": "0x1",
                        "current_supply": 10, "max_supply": 100, "uri": "", "description": ""
                    }],
                    "account_transactions": [{
                        "transaction_version": 12345,
                        "coin_activities": [
                            {"activity_type": "t", "amount": 5, "coin_type": "c"},
                            {"activity_type": "t", "amount": null, "coin_type": "c"}
                        ]
                    }],
                    "events": [{
                        "sequence_number": 1, "type": "t", "data": {},
                        "transaction_version": 2, "account_address": "0x1", "creation_number": 3
                    }]
                }}"#,
                "application/json",
            ))
            .mount(&server)
            .await;
        let client = mock_client(&server);

        let balances = client
            .get_fungible_asset_balances(AccountAddress::ONE)
            .await
            .unwrap();
        assert_eq!(balances[0].amount, "1000");
        assert_eq!(
            balances[1].amount,
            "340282366920938463463374607431768211455"
        );

        let collection = client.get_collection(AccountAddress::ONE).await.unwrap();
        assert_eq!(collection.current_supply, "10");
        assert_eq!(collection.max_supply.as_deref(), Some("100"));

        let txns = client
            .get_account_transactions(AccountAddress::ONE, None)
            .await
            .unwrap();
        assert_eq!(txns[0].transaction_version, "12345");
        assert_eq!(txns[0].coin_activities[0].amount.as_deref(), Some("5"));
        assert_eq!(txns[0].coin_activities[1].amount, None);

        let events = client.get_events_by_type("t", None).await.unwrap();
        assert_eq!(events[0].sequence_number, "1");
        assert_eq!(events[0].transaction_version.as_deref(), Some("2"));
        assert_eq!(events[0].creation_number.as_deref(), Some("3"));
    }

    #[tokio::test]
    async fn test_addresses_are_sent_in_long_form() {
        // The indexer stores full-length addresses, so the AIP-40 short form of a
        // special address such as 0xa matches nothing.
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(address_variable(
                "0x000000000000000000000000000000000000000000000000000000000000000a",
            ))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "data": { "current_coin_balances": [] }
            })))
            .expect(1)
            .mount(&server)
            .await;

        mock_client(&server)
            .get_coin_balances(AccountAddress::from_hex("0xa").unwrap())
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn test_error_body_is_bounded() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .respond_with(ResponseTemplate::new(400).set_body_string("x".repeat(1024 * 1024)))
            .mount(&server)
            .await;

        let err = mock_client(&server)
            .get_processor_status()
            .await
            .unwrap_err();
        match err {
            AptosError::Api {
                status_code,
                message,
                ..
            } => {
                assert_eq!(status_code, 400);
                assert!(message.starts_with("xxx"));
                assert!(message.len() <= crate::config::MAX_ERROR_MESSAGE_SIZE);
            }
            other => panic!("expected Api error, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn test_rate_limit_keeps_retry_after() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .respond_with(ResponseTemplate::new(429).insert_header("retry-after", "7"))
            .mount(&server)
            .await;

        let config = AptosConfig::custom(&server.uri())
            .unwrap()
            .with_indexer_url(&server.uri())
            .unwrap()
            .without_retry();
        let err = IndexerClient::new(&config)
            .unwrap()
            .get_processor_status()
            .await
            .unwrap_err();
        assert!(matches!(
            err,
            AptosError::RateLimited {
                retry_after_secs: Some(7)
            }
        ));
    }

    #[tokio::test]
    async fn test_api_key_is_sent() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(wiremock::matchers::header(
                "authorization",
                "Bearer test-key",
            ))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "data": { "processor_status": [] }
            })))
            .expect(1)
            .mount(&server)
            .await;

        let config = AptosConfig::custom(&server.uri())
            .unwrap()
            .with_indexer_url(&server.uri())
            .unwrap()
            .with_api_key("test-key")
            .without_retry();
        IndexerClient::new(&config)
            .unwrap()
            .get_processor_status()
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn test_check_processor_lag_sees_a_stalled_processor() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "data": { "processor_status": [
                    {"processor": "events_processor", "last_success_version": 1000, "last_updated": null},
                    {"processor": "token_v2_processor", "last_success_version": 10, "last_updated": null}
                ]}
            })))
            .mount(&server)
            .await;

        let client = mock_client(&server);
        // The furthest processor hides the stalled one.
        assert!(client.check_indexer_lag(1000, 50).await.unwrap());
        assert!(
            client
                .check_processor_lag("events_processor", 1000, 50)
                .await
                .unwrap()
        );
        assert!(
            !client
                .check_processor_lag("token_v2_processor", 1000, 50)
                .await
                .unwrap()
        );
        assert!(
            client
                .check_processor_lag("no_such_processor", 1000, 50)
                .await
                .unwrap_err()
                .is_not_found()
        );
    }

    #[tokio::test]
    async fn test_get_account_tokens() {
        let server = MockServer::start().await;
        mount_json(
            &server,
            serde_json::json!({
                "data": {
                    "current_token_ownerships_v2": [
                        {
                            "token_data_id": "0xabc",
                            "amount": "1",
                            "current_token_data": {
                                "token_name": "Cool NFT",
                                "description": "A cool token",
                                "token_uri": "https://example.com/1",
                                "current_collection": {
                                    "collection_name": "Cool Collection"
                                }
                            }
                        }
                    ]
                }
            }),
        )
        .await;

        let client = mock_client(&server);
        let tokens = client
            .get_account_tokens(AccountAddress::ONE)
            .await
            .unwrap();

        assert_eq!(tokens.len(), 1);
        assert_eq!(tokens[0].token_data_id, "0xabc");
        assert_eq!(tokens[0].amount, "1");
        let data = tokens[0].current_token_data.as_ref().unwrap();
        assert_eq!(data.token_name, "Cool NFT");
        assert_eq!(data.description, "A cool token");
        assert_eq!(data.token_uri, "https://example.com/1");
        assert_eq!(
            data.current_collection.as_ref().unwrap().collection_name,
            "Cool Collection"
        );
    }

    #[tokio::test]
    async fn test_get_account_transactions() {
        let server = MockServer::start().await;
        mount_json(
            &server,
            serde_json::json!({
                "data": {
                    "account_transactions": [
                        {
                            "transaction_version": "12345",
                            "coin_activities": [
                                {
                                    "activity_type": "0x1::coin::WithdrawEvent",
                                    "amount": "500",
                                    "coin_type": "0x1::aptos_coin::AptosCoin"
                                }
                            ]
                        }
                    ]
                }
            }),
        )
        .await;

        let client = mock_client(&server);
        let txns = client
            .get_account_transactions(AccountAddress::ONE, Some(10))
            .await
            .unwrap();

        assert_eq!(txns.len(), 1);
        assert_eq!(txns[0].transaction_version, "12345");
        assert_eq!(txns[0].coin_activities.len(), 1);
        let activity = &txns[0].coin_activities[0];
        assert_eq!(activity.activity_type, "0x1::coin::WithdrawEvent");
        assert_eq!(activity.amount.as_deref(), Some("500"));
        assert_eq!(activity.coin_type, "0x1::aptos_coin::AptosCoin");
    }

    #[tokio::test]
    async fn test_get_account_tokens_paginated_has_more() {
        let server = MockServer::start().await;
        mount_json(
            &server,
            serde_json::json!({
                "data": {
                    "current_token_ownerships_v2": [
                        {
                            "token_data_id": "0x1",
                            "amount": "1",
                            "current_token_data": null
                        },
                        {
                            "token_data_id": "0x2",
                            "amount": "1",
                            "current_token_data": null
                        }
                    ],
                    "current_token_ownerships_v2_aggregate": {
                        "aggregate": { "count": 5 }
                    }
                }
            }),
        )
        .await;

        let client = mock_client(&server);
        let page = client
            .get_account_tokens_paginated(AccountAddress::ONE, Some(PaginationParams::new(2, 0)))
            .await
            .unwrap();

        assert_eq!(page.items.len(), 2);
        assert_eq!(page.total_count, Some(5));
        // offset 0 + 2 items < 5 => more pages remain.
        assert!(page.has_more);
    }

    #[tokio::test]
    async fn test_get_account_tokens_paginated_no_more() {
        let server = MockServer::start().await;
        mount_json(
            &server,
            serde_json::json!({
                "data": {
                    "current_token_ownerships_v2": [
                        {
                            "token_data_id": "0x1",
                            "amount": "1",
                            "current_token_data": null
                        }
                    ],
                    "current_token_ownerships_v2_aggregate": {
                        "aggregate": { "count": 1 }
                    }
                }
            }),
        )
        .await;

        let client = mock_client(&server);
        // Default pagination (None) is used here.
        let page = client
            .get_account_tokens_paginated(AccountAddress::ONE, None)
            .await
            .unwrap();

        assert_eq!(page.items.len(), 1);
        assert_eq!(page.total_count, Some(1));
        assert!(!page.has_more);
    }

    #[tokio::test]
    async fn test_get_account_transactions_paginated() {
        let server = MockServer::start().await;
        mount_json(
            &server,
            serde_json::json!({
                "data": {
                    "account_transactions": [
                        {
                            "transaction_version": "100",
                            "coin_activities": []
                        }
                    ],
                    "account_transactions_aggregate": {
                        "aggregate": { "count": 3 }
                    }
                }
            }),
        )
        .await;

        let client = mock_client(&server);
        let page = client
            .get_account_transactions_paginated(
                AccountAddress::ONE,
                Some(PaginationParams::first(1)),
            )
            .await
            .unwrap();

        assert_eq!(page.items.len(), 1);
        assert_eq!(page.items[0].transaction_version, "100");
        assert_eq!(page.total_count, Some(3));
        assert!(page.has_more);
    }

    #[tokio::test]
    async fn test_get_events_by_type() {
        let server = MockServer::start().await;
        mount_json(
            &server,
            serde_json::json!({
                "data": {
                    "events": [
                        {
                            "sequence_number": "7",
                            "type": "0x1::coin::DepositEvent",
                            "data": { "amount": "42" },
                            "transaction_version": "9001",
                            "account_address": "0x1",
                            "creation_number": "3"
                        }
                    ]
                }
            }),
        )
        .await;

        let client = mock_client(&server);
        let events = client
            .get_events_by_type("0x1::coin::DepositEvent", Some(5))
            .await
            .unwrap();

        assert_eq!(events.len(), 1);
        assert_eq!(events[0].sequence_number, "7");
        assert_eq!(events[0].event_type, "0x1::coin::DepositEvent");
        assert_eq!(events[0].data["amount"], "42");
        assert_eq!(events[0].transaction_version.as_deref(), Some("9001"));
        assert_eq!(events[0].account_address.as_deref(), Some("0x1"));
        assert_eq!(events[0].creation_number.as_deref(), Some("3"));
    }

    #[tokio::test]
    async fn test_get_events_by_account() {
        let server = MockServer::start().await;
        mount_json(
            &server,
            serde_json::json!({
                "data": {
                    "events": [
                        {
                            "sequence_number": "1",
                            "type": "0x1::account::CoinRegisterEvent",
                            "data": {},
                            "transaction_version": null,
                            "account_address": null,
                            "creation_number": null
                        }
                    ]
                }
            }),
        )
        .await;

        let client = mock_client(&server);
        let events = client
            .get_events_by_account(AccountAddress::ONE, None)
            .await
            .unwrap();

        assert_eq!(events.len(), 1);
        assert_eq!(events[0].event_type, "0x1::account::CoinRegisterEvent");
        assert!(events[0].transaction_version.is_none());
        assert!(events[0].account_address.is_none());
        assert!(events[0].creation_number.is_none());
    }

    #[tokio::test]
    async fn test_get_collection() {
        let server = MockServer::start().await;
        mount_json(
            &server,
            serde_json::json!({
                "data": {
                    "current_collections_v2": [
                        {
                            "collection_id": "0xcol",
                            "collection_name": "My Collection",
                            "creator_address": "0x1",
                            "current_supply": "10",
                            "max_supply": "100",
                            "uri": "https://example.com/collection",
                            "description": "A test collection"
                        }
                    ]
                }
            }),
        )
        .await;

        let client = mock_client(&server);
        let collection = client.get_collection(AccountAddress::ONE).await.unwrap();

        assert_eq!(collection.collection_id, "0xcol");
        assert_eq!(collection.collection_name, "My Collection");
        assert_eq!(collection.creator_address, "0x1");
        assert_eq!(collection.current_supply, "10");
        assert_eq!(collection.max_supply.as_deref(), Some("100"));
        assert_eq!(collection.uri, "https://example.com/collection");
        assert_eq!(collection.description, "A test collection");
    }

    #[tokio::test]
    async fn test_get_collection_not_found() {
        let server = MockServer::start().await;
        mount_json(
            &server,
            serde_json::json!({
                "data": { "current_collections_v2": [] }
            }),
        )
        .await;

        let client = mock_client(&server);
        let result = client.get_collection(AccountAddress::ONE).await;

        assert!(result.is_err());
        assert!(result.unwrap_err().is_not_found());
    }

    #[tokio::test]
    async fn test_get_collection_tokens() {
        let server = MockServer::start().await;
        mount_json(
            &server,
            serde_json::json!({
                "data": {
                    "current_token_ownerships_v2": [
                        {
                            "token_data_id": "0xt1",
                            "amount": "1",
                            "current_token_data": null
                        },
                        {
                            "token_data_id": "0xt2",
                            "amount": "1",
                            "current_token_data": null
                        }
                    ]
                }
            }),
        )
        .await;

        let client = mock_client(&server);
        let page = client
            .get_collection_tokens(AccountAddress::ONE, Some(PaginationParams::new(2, 0)))
            .await
            .unwrap();

        assert_eq!(page.items.len(), 2);
        assert_eq!(page.total_count, None);
        // items_count == limit => there may be more pages.
        assert!(page.has_more);
    }

    #[tokio::test]
    async fn test_get_coin_balances() {
        let server = MockServer::start().await;
        mount_json(
            &server,
            serde_json::json!({
                "data": {
                    "current_coin_balances": [
                        {
                            "coin_type": "0x1::aptos_coin::AptosCoin",
                            "amount": "9999"
                        }
                    ]
                }
            }),
        )
        .await;

        let client = mock_client(&server);
        let balances = client.get_coin_balances(AccountAddress::ONE).await.unwrap();

        assert_eq!(balances.len(), 1);
        assert_eq!(balances[0].coin_type, "0x1::aptos_coin::AptosCoin");
        assert_eq!(balances[0].amount, "9999");
    }

    #[tokio::test]
    async fn test_get_coin_activities() {
        let server = MockServer::start().await;
        mount_json(
            &server,
            serde_json::json!({
                "data": {
                    "coin_activities": [
                        {
                            "activity_type": "0x1::coin::DepositEvent",
                            "amount": "250",
                            "coin_type": "0x1::aptos_coin::AptosCoin"
                        }
                    ]
                }
            }),
        )
        .await;

        let client = mock_client(&server);
        let activities = client
            .get_coin_activities(AccountAddress::ONE, Some(50))
            .await
            .unwrap();

        assert_eq!(activities.len(), 1);
        assert_eq!(activities[0].activity_type, "0x1::coin::DepositEvent");
        assert_eq!(activities[0].amount.as_deref(), Some("250"));
        assert_eq!(activities[0].coin_type, "0x1::aptos_coin::AptosCoin");
    }

    #[tokio::test]
    async fn test_get_processor_status() {
        let server = MockServer::start().await;
        mount_json(
            &server,
            serde_json::json!({
                "data": {
                    "processor_status": [
                        {
                            "processor": "default_processor",
                            "last_success_version": 12345,
                            "last_updated": "2024-01-01T00:00:00Z"
                        }
                    ]
                }
            }),
        )
        .await;

        let client = mock_client(&server);
        let statuses = client.get_processor_status().await.unwrap();

        assert_eq!(statuses.len(), 1);
        assert_eq!(statuses[0].processor, "default_processor");
        assert_eq!(statuses[0].last_success_version, 12345);
        assert_eq!(
            statuses[0].last_updated.as_deref(),
            Some("2024-01-01T00:00:00Z")
        );
    }

    #[tokio::test]
    async fn test_get_indexer_version() {
        let server = MockServer::start().await;
        mount_json(
            &server,
            serde_json::json!({
                "data": {
                    "processor_status": [
                        { "processor": "a", "last_success_version": 100, "last_updated": null },
                        { "processor": "b", "last_success_version": 250, "last_updated": null }
                    ]
                }
            }),
        )
        .await;

        let client = mock_client(&server);
        let version = client.get_indexer_version().await.unwrap();

        // Returns the maximum last_success_version across processors.
        assert_eq!(version, 250);
    }

    #[tokio::test]
    async fn test_check_indexer_lag() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "data": {
                    "processor_status": [
                        { "processor": "a", "last_success_version": 900, "last_updated": null }
                    ]
                }
            })))
            .mount(&server)
            .await;

        let client = mock_client(&server);
        // reference 1000, indexer at 900 => lag of 100.
        assert!(client.check_indexer_lag(1000, 200).await.unwrap());
        assert!(!client.check_indexer_lag(1000, 50).await.unwrap());
    }

    #[tokio::test]
    async fn test_query_graphql_error() {
        let server = MockServer::start().await;
        mount_json(
            &server,
            serde_json::json!({
                "errors": [
                    { "message": "field not found" },
                    { "message": "syntax error" }
                ]
            }),
        )
        .await;

        let client = mock_client(&server);
        let result = client.get_coin_balances(AccountAddress::ONE).await;

        assert!(result.is_err());
        match result.unwrap_err() {
            AptosError::Api {
                status_code,
                message,
                error_code,
                ..
            } => {
                assert_eq!(status_code, 400);
                assert_eq!(error_code.as_deref(), Some("GRAPHQL_ERROR"));
                // Multiple errors are joined with "; ".
                assert_eq!(message, "field not found; syntax error");
            }
            other => panic!("expected Api error, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn test_query_missing_data() {
        let server = MockServer::start().await;
        // Neither `data` nor `errors` present => Internal error.
        mount_json(&server, serde_json::json!({})).await;

        let client = mock_client(&server);
        let result = client.get_coin_balances(AccountAddress::ONE).await;

        assert!(result.is_err());
        assert!(matches!(result.unwrap_err(), AptosError::Internal(_)));
    }

    #[test]
    fn test_indexer_client_creation() {
        let client = IndexerClient::new(&AptosConfig::testnet());
        assert!(client.is_ok());
    }

    #[test]
    fn test_pagination_params() {
        let params = PaginationParams::new(10, 20);
        assert_eq!(params.limit, 10);
        assert_eq!(params.offset, 20);

        let first_page = PaginationParams::first(50);
        assert_eq!(first_page.limit, 50);
        assert_eq!(first_page.offset, 0);
    }

    #[test]
    fn test_page_has_more() {
        let page: Page<u32> = Page {
            items: vec![1, 2, 3],
            has_more: true,
            total_count: Some(100),
        };
        assert!(page.has_more);
        assert_eq!(page.items.len(), 3);
        assert_eq!(page.total_count, Some(100));
    }

    #[test]
    fn test_custom_url() {
        let client = IndexerClient::with_url("https://custom-indexer.example.com/v1/graphql");
        assert!(client.is_ok());
    }
}
