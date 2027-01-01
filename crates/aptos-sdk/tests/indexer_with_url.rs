//! `IndexerClient::with_url` has to work as the first thing a process does.
//!
//! `reqwest` panics when no TLS crypto provider is installed. Installing one is
//! process-wide, so this is the only test in its binary: any other test creating a
//! client first would hide the problem.
#![cfg(feature = "indexer")]

use aptos_sdk::api::IndexerClient;

#[test]
fn with_url_in_a_fresh_process() {
    IndexerClient::with_url("http://127.0.0.1:1").unwrap();
}
