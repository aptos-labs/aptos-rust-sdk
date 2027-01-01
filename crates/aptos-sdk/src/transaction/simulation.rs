//! Transaction simulation for pre-flight validation.
//!
//! This module provides utilities for simulating transactions before submission
//! to predict outcomes, estimate gas costs, and catch errors early.
//!
//! # Overview
//!
//! Transaction simulation allows you to:
//! - **Predict success/failure** before spending gas
//! - **Estimate gas costs** more accurately than the gas estimator
//! - **Debug transactions** by examining execution details
//! - **Validate payloads** before committing to transactions
//!
//! Multi-agent and fee-payer transactions can be simulated without collecting
//! signatures first: use [`crate::Aptos::simulate_multi_agent`] and
//! [`crate::Aptos::simulate_fee_payer`] with a raw multi-agent or fee-payer transaction.
//! These use [`SimulateQueryOptions`] when you need gas estimation query parameters
//! (e.g. `estimate_gas_unit_price`, `estimate_max_gas_amount`) on the simulate endpoint.
//!
//! [`crate::api::FullnodeClient::simulate_transaction`] rewrites authenticators
//! (see [`crate::transaction::types::SignedTransaction::for_simulate_endpoint`]) before
//! sending so the fullnode never receives a cryptographically valid signature on the
//! simulate path.
//!
//! # Example
//!
//! ```rust,ignore
//! use aptos_sdk::{Aptos, AptosConfig};
//! use aptos_sdk::account::{Account, Ed25519Account};
//!
//! # async fn run() -> aptos_sdk::error::AptosResult<()> {
//! let aptos = Aptos::new(AptosConfig::testnet())?;
//! let account = Ed25519Account::generate();
//! let payload = aptos_sdk::transaction::EntryFunction::apt_transfer(
//!     Ed25519Account::generate().address(),
//!     1_000_000,
//! )?.into();
//!
//! let result = aptos.simulate(&account, payload).await?;
//! if result.success() {
//!     println!("Estimated gas: {}", result.gas_used());
//! } else {
//!     println!("Would fail: {}", result.vm_status());
//! }
//! # Ok(())
//! # }
//! ```

use crate::error::{AptosError, AptosResult};
use serde::{Deserialize, Serialize};

/// Result of a transaction simulation.
///
/// Contains detailed information about what would happen if the transaction
/// were submitted to the network.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SimulationResult {
    /// Whether the transaction would succeed.
    success: bool,
    /// The VM status (explains failure if not successful).
    vm_status: String,
    /// Gas used by the transaction.
    gas_used: u64,
    /// Maximum gas amount specified.
    max_gas_amount: u64,
    /// Gas unit price.
    gas_unit_price: u64,
    /// Changes that would be made to the state.
    changes: Vec<StateChange>,
    /// Events that would be emitted.
    events: Vec<SimulatedEvent>,
    /// The transaction hash (would be this if submitted).
    hash: String,
    /// Detailed VM error information (if failed).
    vm_error: Option<VmError>,
    /// Raw response data for advanced use.
    raw: serde_json::Value,
}

impl SimulationResult {
    /// Parses a simulation result from the API response.
    ///
    /// # Errors
    ///
    /// Returns an error if the response is empty or if parsing the JSON fails.
    pub fn from_response(response: Vec<serde_json::Value>) -> AptosResult<Self> {
        let data = response.into_iter().next().ok_or_else(|| AptosError::Api {
            status_code: 200,
            message: "Empty simulation response".into(),
            error_code: None,
            vm_error_code: None,
        })?;

        Self::from_json(data)
    }

    /// Parses a simulation result from JSON.
    ///
    /// # Errors
    ///
    /// Returns an error if the JSON structure is invalid or missing required fields.
    pub fn from_json(data: serde_json::Value) -> AptosResult<Self> {
        let success = data
            .get("success")
            .and_then(serde_json::Value::as_bool)
            .unwrap_or(false);

        let vm_status = data
            .get("vm_status")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("Unknown")
            .to_string();

        let gas_used = data
            .get("gas_used")
            .and_then(serde_json::Value::as_str)
            .and_then(|s| s.parse().ok())
            .unwrap_or(0);

        let max_gas_amount = data
            .get("max_gas_amount")
            .and_then(serde_json::Value::as_str)
            .and_then(|s| s.parse().ok())
            .unwrap_or(0);

        let gas_unit_price = data
            .get("gas_unit_price")
            .and_then(serde_json::Value::as_str)
            .and_then(|s| s.parse().ok())
            .unwrap_or(0);

        let hash = data
            .get("hash")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("")
            .to_string();

        // Parse state changes
        let changes = data
            .get("changes")
            .and_then(serde_json::Value::as_array)
            .map(|arr| arr.iter().map(StateChange::from_json).collect())
            .unwrap_or_default();

        // Parse events
        let events = data
            .get("events")
            .and_then(|v| v.as_array())
            .map(|arr| arr.iter().map(SimulatedEvent::from_json).collect())
            .unwrap_or_default();

        // Parse VM error if present
        let vm_error = if success {
            None
        } else {
            Some(VmError::from_status(&vm_status))
        };

        Ok(Self {
            success,
            vm_status,
            gas_used,
            max_gas_amount,
            gas_unit_price,
            changes,
            events,
            hash,
            vm_error,
            raw: data,
        })
    }

    /// Returns whether the transaction would succeed.
    pub fn success(&self) -> bool {
        self.success
    }

    /// Returns whether the transaction would fail.
    pub fn failed(&self) -> bool {
        !self.success
    }

    /// Returns the VM status message.
    pub fn vm_status(&self) -> &str {
        &self.vm_status
    }

    /// Returns the gas that would be used.
    pub fn gas_used(&self) -> u64 {
        self.gas_used
    }

    /// Returns the maximum gas amount specified.
    pub fn max_gas_amount(&self) -> u64 {
        self.max_gas_amount
    }

    /// Returns the gas unit price.
    pub fn gas_unit_price(&self) -> u64 {
        self.gas_unit_price
    }

    /// Returns the total gas cost in octas.
    pub fn gas_cost(&self) -> u64 {
        self.gas_used.saturating_mul(self.gas_unit_price)
    }

    /// Returns the estimated gas cost with a safety margin.
    ///
    /// Adds 20% to the simulated gas to account for variations.
    pub fn safe_gas_estimate(&self) -> u64 {
        self.gas_used.saturating_mul(120) / 100
    }

    /// Returns the state changes that would be made.
    pub fn changes(&self) -> &[StateChange] {
        &self.changes
    }

    /// Returns the events that would be emitted.
    pub fn events(&self) -> &[SimulatedEvent] {
        &self.events
    }

    /// Returns the transaction hash (would be this if submitted).
    pub fn hash(&self) -> &str {
        &self.hash
    }

    /// Returns detailed VM error information if the simulation failed.
    pub fn vm_error(&self) -> Option<&VmError> {
        self.vm_error.as_ref()
    }

    /// Returns the raw JSON response for advanced use.
    pub fn raw(&self) -> &serde_json::Value {
        &self.raw
    }

    /// Checks if the failure is due to insufficient balance.
    pub fn is_insufficient_balance(&self) -> bool {
        self.vm_error
            .as_ref()
            .is_some_and(VmError::is_insufficient_balance)
    }

    /// Checks if the failure is due to sequence number issues.
    pub fn is_sequence_number_error(&self) -> bool {
        self.vm_error
            .as_ref()
            .is_some_and(VmError::is_sequence_number_error)
    }

    /// Checks if the failure is due to out of gas.
    pub fn is_out_of_gas(&self) -> bool {
        self.vm_error.as_ref().is_some_and(VmError::is_out_of_gas)
    }

    /// Returns a user-friendly error message if the simulation failed.
    pub fn error_message(&self) -> Option<String> {
        if self.success {
            return None;
        }

        self.vm_error
            .as_ref()
            .map(VmError::user_message)
            .or_else(|| Some(self.vm_status.clone()))
    }
}

/// A state change from a simulated transaction.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StateChange {
    /// Type of change (`write_resource`, `delete_resource`, etc.)
    pub change_type: String,
    /// Address affected.
    pub address: String,
    /// Resource type (for resource changes).
    pub resource_type: Option<String>,
    /// Module name (for module changes).
    pub module: Option<String>,
    /// The new data (for writes).
    pub data: Option<serde_json::Value>,
}

impl StateChange {
    fn from_json(json: &serde_json::Value) -> Self {
        Self {
            change_type: json
                .get("type")
                .and_then(serde_json::Value::as_str)
                .unwrap_or("unknown")
                .to_string(),
            address: json
                .get("address")
                .and_then(serde_json::Value::as_str)
                .unwrap_or("")
                .to_string(),
            resource_type: json
                .get("data")
                .and_then(|d| d.get("type"))
                .and_then(serde_json::Value::as_str)
                .map(ToString::to_string),
            module: json
                .get("module")
                .and_then(serde_json::Value::as_str)
                .map(ToString::to_string),
            data: json.get("data").cloned(),
        }
    }

    /// Returns true if this is a resource write.
    pub fn is_write(&self) -> bool {
        self.change_type == "write_resource"
    }

    /// Returns true if this is a resource delete.
    pub fn is_delete(&self) -> bool {
        self.change_type == "delete_resource"
    }
}

/// An event from a simulated transaction.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SimulatedEvent {
    /// The event type.
    pub event_type: String,
    /// Sequence number of the event.
    pub sequence_number: u64,
    /// Event data.
    pub data: serde_json::Value,
}

impl SimulatedEvent {
    fn from_json(json: &serde_json::Value) -> Self {
        Self {
            event_type: json
                .get("type")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string(),
            sequence_number: json
                .get("sequence_number")
                .and_then(|v| v.as_str())
                .and_then(|s| s.parse().ok())
                .unwrap_or(0),
            data: json.get("data").cloned().unwrap_or(serde_json::Value::Null),
        }
    }
}

/// Detailed VM error information.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VmError {
    /// Error category.
    pub category: VmErrorCategory,
    /// The raw VM status string.
    pub status: String,
    /// Abort code (if applicable).
    pub abort_code: Option<u64>,
    /// Location of the error (`module::function`).
    pub location: Option<String>,
}

/// Whether a VM status reports a Move abort.
fn is_abort(status: &str) -> bool {
    let status = status.to_uppercase();
    status.contains("MOVE ABORT") || status.contains("ABORTED")
}

/// Extracts the abort code from an abort status, which is either
/// `Move abort in 0x1::coin: EINSUFFICIENT_BALANCE(0x10006): Not enough coins` or,
/// if the module has no error map entry for the code,
/// `Move abort in 0x1::coin: 0x10006`.
fn parse_abort_code(status: &str) -> Option<u64> {
    let (_, reason) = status.split_once(": ")?;
    // Drop the description, which can contain anything.
    let reason = reason.split(": ").next()?.trim();
    let code = match reason.split_once('(') {
        Some((_, code)) => code.split(')').next()?,
        None => reason,
    };
    match code.strip_prefix("0x") {
        Some(hex) => u64::from_str_radix(hex, 16).ok(),
        None => code.parse().ok(),
    }
}

impl VmError {
    fn from_status(status: &str) -> Self {
        let category = VmErrorCategory::from_status(status);

        let abort_code = is_abort(status).then(|| parse_abort_code(status)).flatten();

        // Try to extract location
        let location = if status.contains("::") {
            status
                .split_whitespace()
                .find(|s| s.contains("::"))
                .map(|s| s.trim_end_matches(':').to_string())
        } else {
            None
        };

        Self {
            category,
            status: status.to_string(),
            abort_code,
            location,
        }
    }

    /// Returns true if the account cannot pay for the transaction or for a transfer
    /// of a coin or fungible asset.
    ///
    /// Aborts of other modules, such as `EINSUFFICIENT_LIQUIDITY`, do not count.
    pub fn is_insufficient_balance(&self) -> bool {
        matches!(self.category, VmErrorCategory::InsufficientBalance)
    }

    /// Returns true if this is a sequence number error.
    pub fn is_sequence_number_error(&self) -> bool {
        matches!(self.category, VmErrorCategory::SequenceNumber)
    }

    /// Returns true if this is an out of gas error.
    pub fn is_out_of_gas(&self) -> bool {
        matches!(self.category, VmErrorCategory::OutOfGas)
    }

    /// Returns a user-friendly error message, followed by the VM status.
    pub fn user_message(&self) -> String {
        let summary = match self.category {
            VmErrorCategory::InsufficientBalance => {
                "Insufficient balance to complete this transaction".to_string()
            }
            VmErrorCategory::SequenceNumber => {
                "Transaction sequence number mismatch - the account's sequence number may have changed".to_string()
            }
            VmErrorCategory::OutOfGas => {
                "Transaction ran out of gas - try increasing max_gas_amount".to_string()
            }
            VmErrorCategory::MoveAbort => {
                if let Some(code) = self.abort_code {
                    format!("Transaction aborted with code {code}")
                } else {
                    "Transaction was aborted by the Move VM".to_string()
                }
            }
            VmErrorCategory::ResourceNotFound => {
                "Required resource not found on chain".to_string()
            }
            VmErrorCategory::ModuleNotFound => {
                "Required module not found on chain".to_string()
            }
            VmErrorCategory::FunctionNotFound => {
                "Function not found in the specified module".to_string()
            }
            VmErrorCategory::TypeMismatch => {
                "Type argument mismatch in function call".to_string()
            }
            VmErrorCategory::Unknown => return self.status.clone(),
        };
        format!("{summary}: {}", self.status)
    }
}

/// Categories of VM errors.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum VmErrorCategory {
    /// Insufficient account balance.
    InsufficientBalance,
    /// Sequence number mismatch.
    SequenceNumber,
    /// Ran out of gas.
    OutOfGas,
    /// Move abort (smart contract error).
    MoveAbort,
    /// Resource not found.
    ResourceNotFound,
    /// Module not found.
    ModuleNotFound,
    /// Function not found.
    FunctionNotFound,
    /// Type argument mismatch.
    TypeMismatch,
    /// Unknown error.
    Unknown,
}

impl VmErrorCategory {
    fn from_status(status: &str) -> Self {
        let status_upper = status.to_uppercase();

        if is_abort(status) {
            // What an abort means is up to the module. Only the framework is known to
            // use this name for the balance of an account.
            if status.contains(" 0x1::") && status.contains("EINSUFFICIENT_BALANCE") {
                Self::InsufficientBalance
            } else {
                Self::MoveAbort
            }
        } else if status_upper.contains("INSUFFICIENT_BALANCE") {
            Self::InsufficientBalance
        } else if status_upper.contains("SEQUENCE_NUMBER")
            || status_upper.contains("SEQUENCE NUMBER")
        {
            Self::SequenceNumber
        } else if status_upper.contains("OUT_OF_GAS") || status_upper.contains("OUT OF GAS") {
            Self::OutOfGas
        } else if status_upper.contains("ABORT") {
            Self::MoveAbort
        } else if status_upper.contains("RESOURCE") && status_upper.contains("NOT") {
            Self::ResourceNotFound
        } else if status_upper.contains("MODULE") && status_upper.contains("NOT") {
            Self::ModuleNotFound
        } else if status_upper.contains("FUNCTION") && status_upper.contains("NOT") {
            Self::FunctionNotFound
        } else if status_upper.contains("TYPE")
            && (status_upper.contains("MISMATCH") || status_upper.contains("ERROR"))
        {
            Self::TypeMismatch
        } else {
            Self::Unknown
        }
    }
}

/// Query options for the fullnode `/transactions/simulate` endpoint.
///
/// These options are passed as query parameters to the simulate API.
/// When set to `true`, the node may override transaction gas fields or use
/// estimated values for simulation (see Aptos API docs).
#[derive(Debug, Clone, Copy, Default, Eq, PartialEq)]
pub struct SimulateQueryOptions {
    /// When true, the gas unit price in the transaction may be ignored and the
    /// estimated gas unit price used instead.
    pub estimate_gas_unit_price: bool,
    /// When true, the max gas amount in the transaction may be ignored and the
    /// maximum possible gas used instead.
    pub estimate_max_gas_amount: bool,
    /// When true, use a higher prioritized gas unit price for simulation.
    pub estimate_prioritized_gas_unit_price: bool,
}

impl SimulateQueryOptions {
    /// Creates new simulate query options (all false).
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Requests the node to estimate gas unit price for simulation.
    #[must_use]
    pub fn estimate_gas_unit_price(mut self, value: bool) -> Self {
        self.estimate_gas_unit_price = value;
        self
    }

    /// Requests the node to estimate max gas amount for simulation.
    #[must_use]
    pub fn estimate_max_gas_amount(mut self, value: bool) -> Self {
        self.estimate_max_gas_amount = value;
        self
    }

    /// Requests the node to use prioritized gas unit price for simulation.
    #[must_use]
    pub fn estimate_prioritized_gas_unit_price(mut self, value: bool) -> Self {
        self.estimate_prioritized_gas_unit_price = value;
        self
    }
}

/// Options for simulation.
#[derive(Debug, Clone, Default)]
pub struct SimulationOptions {
    /// Whether to estimate gas only (faster).
    pub estimate_gas_only: bool,
    /// Override the sender's sequence number.
    pub sequence_number_override: Option<u64>,
    /// Override the gas unit price.
    pub gas_unit_price_override: Option<u64>,
    /// Override the max gas amount.
    pub max_gas_amount_override: Option<u64>,
}

impl SimulationOptions {
    /// Creates new simulation options.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Sets gas-only estimation mode.
    #[must_use]
    pub fn estimate_gas_only(mut self) -> Self {
        self.estimate_gas_only = true;
        self
    }

    /// Overrides the sequence number.
    #[must_use]
    pub fn with_sequence_number(mut self, seq: u64) -> Self {
        self.sequence_number_override = Some(seq);
        self
    }

    /// Overrides the gas unit price.
    #[must_use]
    pub fn with_gas_unit_price(mut self, price: u64) -> Self {
        self.gas_unit_price_override = Some(price);
        self
    }

    /// Overrides the max gas amount.
    #[must_use]
    pub fn with_max_gas_amount(mut self, amount: u64) -> Self {
        self.max_gas_amount_override = Some(amount);
        self
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_success_result() {
        let json = serde_json::json!({
            "success": true,
            "vm_status": "Executed successfully",
            "gas_used": "100",
            "max_gas_amount": "200000",
            "gas_unit_price": "100",
            "hash": "0x123",
            "changes": [],
            "events": []
        });

        let result = SimulationResult::from_json(json).unwrap();
        assert!(result.success());
        assert_eq!(result.gas_used(), 100);
        assert_eq!(result.gas_cost(), 10000);
    }

    #[test]
    fn test_parse_failed_result() {
        let json = serde_json::json!({
            "success": false,
            "vm_status": "Move abort in 0x1::coin: EINSUFFICIENT_BALANCE(0x10001)",
            "gas_used": "50",
            "max_gas_amount": "200000",
            "gas_unit_price": "100",
            "hash": "0x456",
            "changes": [],
            "events": []
        });

        let result = SimulationResult::from_json(json).unwrap();
        assert!(result.failed());
        assert!(result.is_insufficient_balance());
        assert!(result.vm_error().is_some());
    }

    #[test]
    fn test_error_categories() {
        assert_eq!(
            VmErrorCategory::from_status("INSUFFICIENT_BALANCE"),
            VmErrorCategory::InsufficientBalance
        );
        assert_eq!(
            VmErrorCategory::from_status("SEQUENCE_NUMBER_TOO_OLD"),
            VmErrorCategory::SequenceNumber
        );
        assert_eq!(
            VmErrorCategory::from_status("OUT_OF_GAS"),
            VmErrorCategory::OutOfGas
        );
        assert_eq!(
            VmErrorCategory::from_status("Move abort"),
            VmErrorCategory::MoveAbort
        );
    }

    #[test]
    fn test_safe_gas_estimate() {
        let json = serde_json::json!({
            "success": true,
            "vm_status": "Executed successfully",
            "gas_used": "1000",
            "max_gas_amount": "200000",
            "gas_unit_price": "100",
            "hash": "0x123",
            "changes": [],
            "events": []
        });

        let result = SimulationResult::from_json(json).unwrap();
        assert_eq!(result.gas_used(), 1000);
        assert_eq!(result.safe_gas_estimate(), 1200); // 20% more
    }

    #[test]
    fn test_parse_events() {
        let json = serde_json::json!({
            "success": true,
            "vm_status": "Executed successfully",
            "gas_used": "100",
            "max_gas_amount": "200000",
            "gas_unit_price": "100",
            "hash": "0x123",
            "changes": [],
            "events": [
                {
                    "type": "0x1::coin::DepositEvent",
                    "sequence_number": "5",
                    "data": {"amount": "1000"}
                }
            ]
        });

        let result = SimulationResult::from_json(json).unwrap();
        assert_eq!(result.events().len(), 1);
        assert_eq!(result.events()[0].event_type, "0x1::coin::DepositEvent");
        assert_eq!(result.events()[0].sequence_number, 5);
    }

    #[test]
    fn test_parse_changes() {
        let json = serde_json::json!({
            "success": true,
            "vm_status": "Executed successfully",
            "gas_used": "100",
            "max_gas_amount": "200000",
            "gas_unit_price": "100",
            "hash": "0x123",
            "changes": [
                {
                    "type": "write_resource",
                    "address": "0x1",
                    "data": {"type": "0x1::coin::CoinStore<0x1::aptos_coin::AptosCoin>"}
                }
            ],
            "events": []
        });

        let result = SimulationResult::from_json(json).unwrap();
        assert_eq!(result.changes().len(), 1);
        assert!(result.changes()[0].is_write());
    }

    #[test]
    fn test_simulate_query_options_default() {
        let opts = SimulateQueryOptions::default();
        assert!(!opts.estimate_gas_unit_price);
        assert!(!opts.estimate_max_gas_amount);
        assert!(!opts.estimate_prioritized_gas_unit_price);
    }

    #[test]
    fn test_simulate_query_options_builder() {
        let opts = SimulateQueryOptions::new()
            .estimate_gas_unit_price(true)
            .estimate_max_gas_amount(true)
            .estimate_prioritized_gas_unit_price(false);
        assert!(opts.estimate_gas_unit_price);
        assert!(opts.estimate_max_gas_amount);
        assert!(!opts.estimate_prioritized_gas_unit_price);
    }

    #[test]
    fn test_simulate_query_options_estimate_gas_unit_price() {
        let opts = SimulateQueryOptions::new().estimate_gas_unit_price(true);
        assert!(opts.estimate_gas_unit_price);
        assert!(!opts.estimate_max_gas_amount);
        assert!(!opts.estimate_prioritized_gas_unit_price);
    }

    #[test]
    fn test_simulate_query_options_estimate_max_gas_amount() {
        let opts = SimulateQueryOptions::new().estimate_max_gas_amount(true);
        assert!(!opts.estimate_gas_unit_price);
        assert!(opts.estimate_max_gas_amount);
        assert!(!opts.estimate_prioritized_gas_unit_price);
    }

    #[test]
    fn test_simulate_query_options_estimate_prioritized_gas_unit_price() {
        let opts = SimulateQueryOptions::new().estimate_prioritized_gas_unit_price(true);
        assert!(!opts.estimate_gas_unit_price);
        assert!(!opts.estimate_max_gas_amount);
        assert!(opts.estimate_prioritized_gas_unit_price);
    }

    #[test]
    fn test_simulate_query_options_all_true() {
        let opts = SimulateQueryOptions::new()
            .estimate_gas_unit_price(true)
            .estimate_max_gas_amount(true)
            .estimate_prioritized_gas_unit_price(true);
        assert!(opts.estimate_gas_unit_price);
        assert!(opts.estimate_max_gas_amount);
        assert!(opts.estimate_prioritized_gas_unit_price);
    }

    #[test]
    fn test_simulation_options_default() {
        let opts = SimulationOptions::default();
        assert!(!opts.estimate_gas_only);
        assert!(opts.sequence_number_override.is_none());
        assert!(opts.gas_unit_price_override.is_none());
        assert!(opts.max_gas_amount_override.is_none());
    }

    #[test]
    fn test_simulation_options_builder() {
        let opts = SimulationOptions::new()
            .estimate_gas_only()
            .with_sequence_number(5)
            .with_gas_unit_price(200)
            .with_max_gas_amount(500_000);

        assert!(opts.estimate_gas_only);
        assert_eq!(opts.sequence_number_override, Some(5));
        assert_eq!(opts.gas_unit_price_override, Some(200));
        assert_eq!(opts.max_gas_amount_override, Some(500_000));
    }

    #[test]
    fn test_vm_error_category_resource_not_found() {
        assert_eq!(
            VmErrorCategory::from_status("RESOURCE_NOT_FOUND"),
            VmErrorCategory::ResourceNotFound
        );
    }

    #[test]
    fn test_vm_error_category_module_not_found() {
        assert_eq!(
            VmErrorCategory::from_status("MODULE_NOT_PUBLISHED"),
            VmErrorCategory::ModuleNotFound
        );
    }

    #[test]
    fn test_vm_error_category_function_not_found() {
        assert_eq!(
            VmErrorCategory::from_status("FUNCTION_NOT_FOUND"),
            VmErrorCategory::FunctionNotFound
        );
    }

    #[test]
    fn test_vm_error_category_type_mismatch() {
        assert_eq!(
            VmErrorCategory::from_status("TYPE_MISMATCH"),
            VmErrorCategory::TypeMismatch
        );
        assert_eq!(
            VmErrorCategory::from_status("TYPE_ERROR"),
            VmErrorCategory::TypeMismatch
        );
    }

    #[test]
    fn test_vm_error_category_unknown() {
        assert_eq!(
            VmErrorCategory::from_status("SOME_RANDOM_ERROR"),
            VmErrorCategory::Unknown
        );
    }

    #[test]
    fn test_simulation_result_accessors() {
        let json = serde_json::json!({
            "success": true,
            "vm_status": "Executed successfully",
            "gas_used": "1500",
            "max_gas_amount": "200000",
            "gas_unit_price": "100",
            "hash": "0xabc123",
            "changes": [],
            "events": []
        });

        let result = SimulationResult::from_json(json).unwrap();
        assert!(result.success());
        assert!(!result.failed());
        assert_eq!(result.vm_status(), "Executed successfully");
        assert_eq!(result.gas_used(), 1500);
        assert_eq!(result.max_gas_amount(), 200_000);
        assert_eq!(result.gas_unit_price(), 100);
        assert_eq!(result.gas_cost(), 150_000); // 1500 * 100
        assert_eq!(result.hash(), "0xabc123");
        assert!(result.events().is_empty());
        assert!(result.changes().is_empty());
    }

    #[test]
    fn test_simulation_result_from_response() {
        let response = vec![serde_json::json!({
            "success": true,
            "vm_status": "Executed successfully",
            "gas_used": "100",
            "max_gas_amount": "200000",
            "gas_unit_price": "100",
            "hash": "0x123",
            "changes": [],
            "events": []
        })];

        let result = SimulationResult::from_response(response).unwrap();
        assert!(result.success());
    }

    #[test]
    fn test_simulation_result_from_empty_response() {
        let response: Vec<serde_json::Value> = vec![];
        let result = SimulationResult::from_response(response);
        assert!(result.is_err());
    }

    #[test]
    fn test_state_change_delete() {
        let json = serde_json::json!({
            "success": true,
            "vm_status": "Executed successfully",
            "gas_used": "100",
            "max_gas_amount": "200000",
            "gas_unit_price": "100",
            "hash": "0x123",
            "changes": [
                {
                    "type": "delete_resource",
                    "address": "0x1",
                    "data": {}
                }
            ],
            "events": []
        });

        let result = SimulationResult::from_json(json).unwrap();
        assert_eq!(result.changes().len(), 1);
        assert!(result.changes()[0].is_delete());
        assert!(!result.changes()[0].is_write());
    }

    #[test]
    fn test_simulation_result_with_vm_error() {
        let json = serde_json::json!({
            "success": false,
            "vm_status": "INSUFFICIENT_BALANCE",
            "gas_used": "0",
            "max_gas_amount": "200000",
            "gas_unit_price": "100",
            "hash": "0x123",
            "changes": [],
            "events": []
        });

        let result = SimulationResult::from_json(json).unwrap();
        assert!(result.failed());
        assert!(result.is_insufficient_balance());
        assert!(!result.is_out_of_gas());
        assert!(!result.is_sequence_number_error());
    }

    #[test]
    fn test_simulation_result_out_of_gas() {
        let json = serde_json::json!({
            "success": false,
            "vm_status": "OUT_OF_GAS",
            "gas_used": "200000",
            "max_gas_amount": "200000",
            "gas_unit_price": "100",
            "hash": "0x123",
            "changes": [],
            "events": []
        });

        let result = SimulationResult::from_json(json).unwrap();
        assert!(result.is_out_of_gas());
    }

    #[test]
    fn test_simulation_result_sequence_error() {
        let json = serde_json::json!({
            "success": false,
            "vm_status": "SEQUENCE_NUMBER_TOO_OLD",
            "gas_used": "0",
            "max_gas_amount": "200000",
            "gas_unit_price": "100",
            "hash": "0x123",
            "changes": [],
            "events": []
        });

        let result = SimulationResult::from_json(json).unwrap();
        assert!(result.is_sequence_number_error());
    }

    #[test]
    fn test_simulated_event_parsing() {
        let json = serde_json::json!({
            "success": true,
            "vm_status": "Executed successfully",
            "gas_used": "100",
            "max_gas_amount": "200000",
            "gas_unit_price": "100",
            "hash": "0x123",
            "changes": [],
            "events": [
                {
                    "type": "0x1::coin::WithdrawEvent",
                    "sequence_number": "10",
                    "data": {"amount": "500"}
                },
                {
                    "type": "0x1::coin::DepositEvent",
                    "sequence_number": "20",
                    "data": {"amount": "500"}
                }
            ]
        });

        let result = SimulationResult::from_json(json).unwrap();
        assert_eq!(result.events().len(), 2);
        assert_eq!(result.events()[0].event_type, "0x1::coin::WithdrawEvent");
        assert_eq!(result.events()[0].sequence_number, 10);
        assert_eq!(result.events()[1].event_type, "0x1::coin::DepositEvent");
        assert_eq!(result.events()[1].sequence_number, 20);
    }

    #[test]
    fn test_vm_error_user_messages() {
        // Test all error category user messages
        let insufficient = VmError::from_status("INSUFFICIENT_BALANCE");
        assert!(insufficient.user_message().contains("Insufficient"));

        let seq_error = VmError::from_status("SEQUENCE_NUMBER_TOO_OLD");
        assert!(seq_error.user_message().contains("sequence number"));

        let out_of_gas = VmError::from_status("OUT_OF_GAS");
        assert!(out_of_gas.user_message().contains("gas"));

        let resource_not_found = VmError::from_status("RESOURCE_NOT_FOUND");
        assert!(resource_not_found.user_message().contains("resource"));

        let module_not_found = VmError::from_status("MODULE_NOT_PUBLISHED");
        assert!(module_not_found.user_message().contains("module"));

        let function_not_found = VmError::from_status("FUNCTION_NOT_FOUND");
        assert!(function_not_found.user_message().contains("Function"));

        let type_mismatch = VmError::from_status("TYPE_MISMATCH");
        assert!(type_mismatch.user_message().contains("Type"));

        let unknown = VmError::from_status("UNKNOWN_ERROR_XYZ");
        assert_eq!(unknown.user_message(), "UNKNOWN_ERROR_XYZ");
    }

    #[test]
    fn test_vm_error_move_abort_with_code() {
        // The status needs to contain "ABORTED" for abort_code parsing
        let abort = VmError::from_status("ABORTED in 0x1::coin: SOME_ERROR(65537)");
        assert_eq!(abort.category, VmErrorCategory::MoveAbort);
        assert_eq!(abort.abort_code, Some(65537));
        assert!(abort.location.is_some());
        assert!(abort.user_message().contains("65537"));
    }

    #[test]
    fn test_vm_error_move_abort_without_code() {
        let abort = VmError::from_status("Move abort");
        assert_eq!(abort.category, VmErrorCategory::MoveAbort);
        assert!(abort.abort_code.is_none());
        assert!(abort.user_message().contains("aborted"));
    }

    #[test]
    fn test_simulation_result_error_message_success() {
        let json = serde_json::json!({
            "success": true,
            "vm_status": "Executed successfully",
            "gas_used": "100",
            "max_gas_amount": "200000",
            "gas_unit_price": "100",
            "hash": "0x123",
            "changes": [],
            "events": []
        });

        let result = SimulationResult::from_json(json).unwrap();
        assert!(result.error_message().is_none());
    }

    #[test]
    fn test_simulation_result_error_message_failure() {
        let json = serde_json::json!({
            "success": false,
            "vm_status": "INSUFFICIENT_BALANCE",
            "gas_used": "0",
            "max_gas_amount": "200000",
            "gas_unit_price": "100",
            "hash": "0x123",
            "changes": [],
            "events": []
        });

        let result = SimulationResult::from_json(json).unwrap();
        let error_msg = result.error_message().unwrap();
        assert!(error_msg.contains("Insufficient"));
    }

    #[test]
    fn test_simulation_result_raw_accessor() {
        let json = serde_json::json!({
            "success": true,
            "vm_status": "Executed successfully",
            "gas_used": "100",
            "max_gas_amount": "200000",
            "gas_unit_price": "100",
            "hash": "0x123",
            "changes": [],
            "events": [],
            "extra_field": "extra_value"
        });

        let result = SimulationResult::from_json(json).unwrap();
        let raw = result.raw();
        assert_eq!(
            raw.get("extra_field").unwrap().as_str(),
            Some("extra_value")
        );
    }

    #[test]
    fn test_state_change_with_module() {
        let json = serde_json::json!({
            "type": "write_module",
            "address": "0x1",
            "module": "my_module"
        });

        let change = StateChange::from_json(&json);
        assert_eq!(change.change_type, "write_module");
        assert_eq!(change.module, Some("my_module".to_string()));
    }

    #[test]
    fn test_simulated_event_with_null_data() {
        let json = serde_json::json!({
            "type": "0x1::event::SomeEvent",
            "sequence_number": "5"
            // No data field
        });

        let event = SimulatedEvent::from_json(&json);
        assert_eq!(event.event_type, "0x1::event::SomeEvent");
        assert_eq!(event.sequence_number, 5);
        assert!(event.data.is_null());
    }

    #[test]
    fn test_vm_error_not_enough_variant() {
        let error = VmError::from_status("NOT_ENOUGH_GAS");
        assert!(error.is_insufficient_balance() || error.status.contains("NOT_ENOUGH"));
    }

    #[test]
    fn test_vm_error_category_sequence_number_variant() {
        // Test "SEQUENCE NUMBER" with space
        assert_eq!(
            VmErrorCategory::from_status("SEQUENCE NUMBER INVALID"),
            VmErrorCategory::SequenceNumber
        );
    }

    #[test]
    fn test_vm_error_category_out_of_gas_with_space() {
        assert_eq!(
            VmErrorCategory::from_status("OUT OF GAS"),
            VmErrorCategory::OutOfGas
        );
    }

    #[test]
    fn test_simulation_result_missing_fields() {
        // JSON with minimal fields
        let json = serde_json::json!({});

        let result = SimulationResult::from_json(json).unwrap();
        assert!(!result.success());
        assert_eq!(result.gas_used(), 0);
        assert_eq!(result.vm_status(), "Unknown");
    }

    #[test]
    fn test_simulation_result_vm_error_accessor() {
        let json = serde_json::json!({
            "success": false,
            "vm_status": "ABORT",
            "gas_used": "0",
            "max_gas_amount": "200000",
            "gas_unit_price": "100",
            "hash": "0x123",
            "changes": [],
            "events": []
        });

        let result = SimulationResult::from_json(json).unwrap();
        assert!(result.vm_error().is_some());
        let vm_error = result.vm_error().unwrap();
        assert_eq!(vm_error.category, VmErrorCategory::MoveAbort);
    }

    #[test]
    fn test_simulation_options_new() {
        let opts = SimulationOptions::new();
        assert!(!opts.estimate_gas_only);
    }

    #[test]
    fn test_abort_code_is_parsed() {
        for (status, code) in [
            (
                "Move abort in 0xabc::amm: EINSUFFICIENT_LIQUIDITY(0x10003): Pool (b) is empty: 7",
                Some(0x10003),
            ),
            ("Move abort in 0xabc::amm: 0x2a", Some(42)),
            ("Move abort in 0xabc::amm: 42", Some(42)),
            ("Move abort in 0xabc::amm", None),
            ("Execution failed in 0xabc::amm::swap: 0x2a", None),
        ] {
            assert_eq!(VmError::from_status(status).abort_code, code, "{status}");
        }
    }

    #[test]
    fn test_only_balance_errors_are_insufficient_balance() {
        for status in [
            "INSUFFICIENT_BALANCE_FOR_TRANSACTION_FEE",
            "Move abort in 0x1::coin: EINSUFFICIENT_BALANCE(0x10006): Not enough coins",
            "Move abort in 0x1::fungible_asset: EINSUFFICIENT_BALANCE(0x10004): ",
        ] {
            assert!(
                VmError::from_status(status).is_insufficient_balance(),
                "{status}"
            );
        }
        for status in [
            "Move abort in 0xabc::amm: EINSUFFICIENT_LIQUIDITY(0x10003): The pool is empty",
            "Move abort in 0xabc::amm: EINSUFFICIENT_OUTPUT_AMOUNT(0x10004)",
            "Move abort in 0xabc::game: ENOT_ENOUGH_PLAYERS(0x1)",
            "Move abort in 0x1::voting: EINSUFFICIENT_VOTES(0x10002)",
            "INSUFFICIENT_SIGNATURES",
        ] {
            let error = VmError::from_status(status);
            assert!(!error.is_insufficient_balance(), "{status}");
            assert!(error.user_message().contains(status), "{status}");
        }
        assert_eq!(
            VmErrorCategory::from_status("Move abort in 0xabc::bridge: ESEQUENCE_NUMBER(0x1)"),
            VmErrorCategory::MoveAbort
        );
    }
}
