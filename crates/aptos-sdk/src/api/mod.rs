//! API clients for the Aptos blockchain.
//!
//! This module provides clients for interacting with the Aptos network:
//!
//! - [`FullnodeClient`] - REST API client for fullnode operations
//! - [`FaucetClient`] - Client for funding accounts on testnets (feature-gated)
//! - [`IndexerClient`] - GraphQL client for indexed data (feature-gated)
//! - [`AnsClient`] - Aptos Names Service client (name resolution + records)

pub mod ans;
pub mod fullnode;
pub mod response;

#[cfg(feature = "faucet")]
mod faucet;

#[cfg(feature = "indexer")]
mod indexer;

pub use ans::{AnsClient, AnsName};
pub use fullnode::{FullnodeClient, decode_view_bcs};
pub use response::{AptosResponse, GasEstimation, LedgerInfo, PendingTransaction};

#[cfg(feature = "faucet")]
pub use faucet::FaucetClient;

#[cfg(feature = "indexer")]
pub use indexer::{
    CoinActivity, CoinBalance, Collection, CollectionData, Event, FungibleAssetBalance,
    FungibleAssetMetadata, IndexerClient, Page, PaginationParams, ProcessorStatus, TokenBalance,
    TokenData, Transaction,
};

/// Turns a non-success response from a service whose error bodies have no fixed
/// format (faucet, indexer) into an error carrying the body as its message.
#[cfg(any(feature = "faucet", feature = "indexer"))]
async fn plain_error_from_response(response: reqwest::Response) -> crate::error::AptosError {
    use crate::error::AptosError;

    let status_code = response.status().as_u16();
    if status_code == 429 {
        return AptosError::RateLimited {
            retry_after_secs: crate::config::retry_after_secs(&response),
        };
    }
    // SECURITY: both the read and the resulting message are bounded, so that a
    // misbehaving server cannot exhaust memory through an error response.
    let body = crate::config::read_error_body(response).await;
    AptosError::api(status_code, crate::config::truncate_error_message(body))
}
