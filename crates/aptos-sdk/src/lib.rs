//! # Aptos Rust SDK v2
//!
//! A user-friendly, idiomatic Rust SDK for the Aptos blockchain.
//!
//! This SDK provides a complete interface for interacting with the Aptos blockchain,
//! including account management, transaction building and signing, and API clients
//! for both the fullnode REST API and the indexer GraphQL API.
//!
//! ## Quick Start
//!
//! ```rust,ignore
//! use aptos_sdk::{Aptos, AptosConfig};
//! use aptos_sdk::account::{Account, Ed25519Account};
//!
//! #[tokio::main]
//! async fn main() -> anyhow::Result<()> {
//!     // Connect to testnet
//!     let aptos = Aptos::new(AptosConfig::testnet())?;
//!
//!     // Create a new account
//!     let account = Ed25519Account::generate();
//!     println!("Address: {}", account.address());
//!
//!     // Get balance (after funding)
//!     let balance = aptos.get_balance(account.address()).await?;
//!     println!("Balance: {} octas", balance);
//!
//!     Ok(())
//! }
//! ```
//!
//! ## Feature Flags
//!
//! The SDK uses feature flags to allow you to include only the functionality you need:
//!
//! | Feature | Default | Description |
//! |---------|---------|-------------|
//! | `ed25519` | Yes | Ed25519 signature scheme |
//! | `secp256k1` | Yes | Secp256k1 ECDSA signatures |
//! | `secp256r1` | Yes | Secp256r1 (P-256) ECDSA signatures |
//! | `ml-dsa-44` | Yes | FIPS 204 ML-DSA-44 post-quantum signatures |
//! | `mnemonic` | Yes | BIP-39 mnemonic phrase support for key derivation |
//! | `indexer` | Yes | GraphQL indexer client |
//! | `faucet` | Yes | Faucet integration for testnets |
//! | `bls` | No | BLS12-381 signatures |
//! | `slh-dsa-sha2-128s` | No | SLH-DSA-SHA2-128s post-quantum signatures |
//! | `macros` | No | Proc macros for type-safe contract bindings |
//! | `cli` | No | Enables the `aptos-codegen` binary for Move ABI codegen |
//!
//! ## Modules
//!
//! - [`account`] - Account management and key generation
//! - [`crypto`] - Cryptographic primitives and signature schemes
//! - [`transaction`] - Transaction building and signing
//! - [`api`] - REST and GraphQL API clients
//! - [`types`] - Core Aptos types
//! - [`codegen`] - Code generation from Move ABIs
//! - [`config`] - Network and client configuration ([`AptosConfig`])
//! - [`error`] - Error types ([`AptosError`], [`AptosResult`])
//! - [`retry`] - Retry / backoff configuration for network requests

// docs.rs parity: stabilise the `doc_cfg` feature so feature-gated items
// render as such on docs.rs. All other lint configuration now lives in
// `[workspace.lints]` in the root `Cargo.toml`.
#![cfg_attr(docsrs, feature(doc_cfg))]

// Install the `ring` crypto provider for `rustls` when the SDK is built with
// the `rustls-no-provider` reqwest backend. This makes HTTPS clients work on
// both native targets and `wasm32-unknown-unknown` without callers needing to
// initialise the provider themselves. The provider is only installed if no
// default has already been set (e.g. by an application that prefers
// `aws-lc-rs`).
#[cfg(not(target_arch = "wasm32"))]
mod rustls_provider {
    use rustls::crypto::CryptoProvider;

    /// Installs `ring` as the default `rustls` crypto provider if none is set.
    pub(crate) fn install_default() {
        if CryptoProvider::get_default().is_none() {
            let _ = rustls::crypto::ring::default_provider().install_default();
        }
    }
}

pub mod account;
pub mod api;
pub mod codegen;
pub mod config;
pub mod crypto;
pub mod error;
pub mod retry;
pub mod transaction;
pub mod types;

mod aptos;

// Re-export main entry points
pub use aptos::Aptos;
pub use config::AptosConfig;
pub use error::{AptosError, AptosResult};

// Re-export commonly used types
pub use types::{AccountAddress, ChainId, HashValue};

// Re-export proc macros when the feature is enabled
#[cfg(feature = "macros")]
pub use aptos_sdk_macros::{MoveStruct, aptos_contract, aptos_contract_file};

// Re-export aptos_bcs for use by the MoveStruct derive macro
// This allows downstream users to use the derive macro without adding aptos-bcs as a dependency
#[doc(hidden)]
pub use aptos_bcs;

// Re-export const_hex for use by generated code (codegen and proc macros)
// This allows downstream users to use generated code without adding const-hex as a dependency
#[doc(hidden)]
pub use const_hex;

#[cfg(test)]
mod tests;
