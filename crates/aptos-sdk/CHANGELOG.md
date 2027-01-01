# Changelog

All notable changes to `aptos-sdk` will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [unreleased]

### Added
- `IndexerClient::check_processor_lag`, which checks one indexer processor.
  `check_indexer_lag` and `get_indexer_version` only look at the processor that
  is furthest ahead, so they cannot see a stalled one; this is now documented.
- `AptosError::SubmissionUnknown { hash, source }`, returned by the submit
  methods when it is not known whether the node accepted the transaction. Look
  up `hash` before building a replacement, or the action may happen twice.
- `api::decode_view_bcs`, which decodes the response of a BCS view call.
- `MoveValue::to_address`, which also parses addresses that came from JSON.
  `as_address` always returns `None` for those.
- `TypeTag::Function` and `FunctionTag`. Function types are not supported, but
  the variant is needed for the indexes below; decoding one is a clear error.
- `types::move_json`, which reads Rust values from the JSON form of the API, in
  which for example a `u64` is a string and an option is `{"vec": [...]}`.

### Changed
- `FaucetClient::fund` no longer retries after a 5xx response or a timeout. The
  faucet may already have minted, so a retry could fund the account twice. It
  still retries when rate limited or when the connection was never established.
- The indexer and faucet clients report a 429 as `AptosError::RateLimited`
  instead of `AptosError::Api { status_code: 429, .. }`, and now wait for the
  delay given in `Retry-After` before retrying.
- `RetryConfigBuilder::add_retryable_status_code` adds to the default codes
  instead of replacing them. Adding one code used to turn off retries for 429,
  503 and the rest. Use `retryable_status_codes` to replace the set.
- **Breaking**: `AptosError::TransactionTimeout` has a new `last_error` field and
  `AptosError` a new `SubmissionUnknown` variant. Add `..` to patterns on the
  former and an arm for the latter.
- **Breaking**: `Aptos::view_bcs::<T>` takes `T` to be the return value itself, or
  a tuple if there are several. Code that worked around the bug below by asking
  for a one-element `Vec<T>` has to ask for `T`. The raw variants
  (`Aptos::view_bcs_raw`, `FullnodeClient::view_bcs`) still return the response
  unchanged, including the leading count of return values.
- `wait_for_transaction` keeps polling through 408, 429, 5xx and transport errors
  until its timeout instead of returning them.
- Error responses that are not JSON are reported with their text as the message
  instead of "Unknown error".
- **Breaking**: `TypeTag` has a new `Function` variant. Exhaustive matches need an
  arm; as `FunctionTag` has no values, `TypeTag::Function(f) => match *f {}` does.
- Private keys in AIP-80 format, e.g. `ed25519-priv-0x...`, are accepted by
  `from_hex` of every private key type and by `from_private_key_hex` of every
  account type. A key with the prefix of another type is rejected.
- **Breaking:** `MultiKeySignature::new` rejects a bare 64-byte secp256r1
  signature, and transaction and multi-key verification no longer accept one.
  The chain only accepts secp256r1 signatures inside a `WebAuthn` assertion.
  `AnyPublicKey::verify` still accepts both, for off-chain use.
- **Breaking:** a batch transaction that was committed but failed is reported as
  `Ok(BatchTransactionStatus::Confirmed { success: false, .. })` instead of
  `Err(AptosError::ExecutionFailed)`, which had lost its hash, version and gas.
  Use `is_success()` or `BatchSummary` to check for failures, not `is_err()`; look
  up the hash for the reason.
- `submit_sequential` stops at the first transaction that cannot be submitted, as
  `submit_and_wait_sequential` does. The later ones could not execute without it.
  The results then have fewer entries than the batch.
- `submit_all` and `submit_and_wait_all` have at most 32 transactions in flight
  (`transaction::batch::MAX_CONCURRENT_TRANSACTIONS`) instead of all of them.

### Fixed
- `AptosConfig::with_api_key` had no effect: requests were sent without the key
  and counted against the anonymous rate limit. It is now sent as
  `Authorization: Bearer <key>` to the fullnode and the indexer.
- `IndexerClient::with_url` and `FaucetClient::with_url` panicked with "No
  rustls crypto provider is configured" when called before any other client was
  created, and set no request timeout. They now use the default of 30 seconds.
- `IndexerClient` methods failed with "invalid type: integer, expected a string"
  when the indexer returned amounts, supplies or versions as JSON numbers.
- `IndexerClient` methods found nothing for special addresses such as `0x1` or
  `0xa`, because they were sent in short form.
- Small responses no longer allocate a 1 MiB buffer.
- `submit_transaction` and `submit_and_wait` could report a committed transaction
  as failed with `SEQUENCE_NUMBER_TOO_OLD`, when the first attempt reached the
  node but its response was lost and the retry was rejected. The transaction is
  now looked up by hash, and reported as submitted if the node knows it.
- `wait_for_transaction` could run far past its timeout, because retries and
  `Retry-After` delays were not counted. The timeout now bounds every request
  and delay, followed by one last poll of at most a second. The error includes
  the transaction hash and the last error seen.
- `view_bcs` failed with "remaining input" on every result, and sent arguments
  other than addresses in a form the node rejects or misreads. This also
  affected the `view_*` functions generated by `aptos_contract!`.
- API errors with a body over 8 KiB lost their message and error codes.
- Signed integer type tags were encoded one index too low, so a transaction or
  view call with type argument `i64` was executed with `i32`, and `i8` was read as
  a function type. `i8` to `i256` are now variants 12 to 17, as on mainnet.
- `MultiKeyAccount` with a secp256r1 key now signs with a `WebAuthn` assertion.
  It produced a bare signature, which the chain cannot decode, so every
  transaction signed with such a key was rejected.
- `WebAuthn` signatures can be verified: `SignedTransaction::verify_signature`
  always failed for transactions signed by a `WebAuthnAccount`.
- `MultiKeySignature::from_bytes` decodes `WebAuthn` signatures, and simulating
  a transaction from a secp256r1 signer sends a decodable placeholder.
- Failed simulations report the VM status. `estimate_gas`, `simulate_and_submit`
  and `simulate_submit_and_wait` replaced it with a generic sentence, and every
  status containing `INSUFFICIENT` or `NOT_ENOUGH`, such as an AMM's
  `EINSUFFICIENT_LIQUIDITY`, was reported as an insufficient balance.
- `VmError::abort_code` is filled in. It was always `None` for real aborts.
- `BatchSummary::total_gas_used` includes the gas of failed transactions.
- Bindings generated by `ModuleGenerator` and `aptos_contract!`:
  - They compile for modules with several unnamed parameters of the same type, with
    fields or functions named like a Rust keyword, and with fields of types from
    other modules. The latter are now `serde_json::Value` in `ModuleGenerator`
    output.
  - `Option<String>` arguments were encoded as `String` by `aptos_contract!`.
  - JSON view arguments were all sent as strings, which the API rejects for `bool`
    and `u8` to `u32`, and large integers inside vectors were sent as numbers.
  - `parse_event` and the generated structs accept the JSON form of the API. They
    rejected every `u64` because it is a string there.

### Security
- Error responses from the indexer are read with a size limit. They were missed
  when F-17 in `SECURITY_AUDIT.md` was fixed.
- `Debug` output of `AptosConfig`, and of the clients holding one, no longer
  includes the API key.
- Parsing an address of the form `0x0x` followed by 62 hex digits panicked,
  including when the address came from JSON returned by a server. It is now an
  error.
- `Ed25519PublicKey::verify` rejects keys and signatures containing a point of
  small order, for which a single signature can be valid for every message.

## [0.10.0] - 2026-12-29

### Added
- FIPS 204 ML-DSA-44 post-quantum signature support behind the `ml-dsa-44`
  feature (enabled in `default` and `full`), matching `aptos-core`'s wire
  format (`AnyPublicKey::MlDsa44 = 6`, `AnySignature::MlDsa44 = 5`, 32-byte
  seed private key, 1,312-byte public key, 2,420-byte signature, AIP-80
  `ml-dsa-44-{priv,pub,sig}-0x...` prefixes with strict lowercase `0x`
  validation):
  - `MlDsa44PrivateKey`, `MlDsa44PublicKey`, `MlDsa44Signature`,
    `MlDsa44Account` (SingleKey), `AnyAccount::MlDsa44`, and
    `AnyPrivateKey::MlDsa44` inside `MultiKeyAccount`.
  - Hedged (randomized) FIPS 204 signing with empty context (`b""`) via OS
    CSPRNG (`RandomizedSigner::sign_with_rng`), zeroed 2,420-byte simulation
    signature placeholder in `Aptos::simulate` and
    `AccountAuthenticator::for_simulate_endpoint`, strict BCS length
    validation, and 64 KiB `MultiKeyAccount` transaction size guard (17-of-17
    ML-DSA-44 fits; 18-of-18 is rejected).
  - SLIP-0010 / BIP-44 HD key derivation (`ML_DSA_44_SLIP0010_SEED = "ML-DSA-44 seed"`,
    `DerivationPath::aptos_ml_dsa_44`, `Mnemonic::derive_ml_dsa_44_key`,
    `Mnemonic::derive_ml_dsa_44_key_at_path`, `MlDsa44Account::from_mnemonic`,
    and `MlDsa44Account::from_mnemonic_with_path`, enforcing strict 5-segment
    hardened `m/44'/637'/a'/c'/i'` paths without leading-zero indices).

### Changed
- **Breaking**: Added `AnyAccount::MlDsa44` and `AnyPrivateKey::MlDsa44` behind
  the default-enabled `ml-dsa-44` feature. Downstream callers matching
  exhaustively on `AnyAccount` or `AnyPrivateKey` with default features must
  handle the new `MlDsa44` variant (or opt out of `ml-dsa-44` via
  `default-features = false`). `AnyPublicKeyVariant::MlDsa44` and
  `AnySignatureVariant::MlDsa44` are added to `#[non_exhaustive]` enums.
- `MultiKeyAccount` signer selection and `Aptos::simulate` now both select the
  `threshold` keys with the smallest signature size (`classical < ML-DSA-44 <
  SLH-DSA`, tie-breaking by ascending index) and emit canonical `BitVec` length
  (`ceil(num_keys / 8)`), and the 64 KiB `MultiKeyAccount` size guard accounts
  for exact 66-byte classical `AnySignature` BCS sizes and `BitVec` framing.

## [0.9.0] - 2026-12-16

### Added
- `MultiKeySignature::new_for_num_keys(signatures, num_keys)`, which
  encodes the signer `BitVec` with `ceil(num_keys / 8)` bytes like
  aptos-core.
- SLH-DSA-SHA2-128s post-quantum signature support (AIP-137), modeled on
  `aptos-ts-sdk` PR #802 / PR #1000 and matching `aptos-core`'s on-chain
  types: `SlhDsaSha2128sPrivateKey` / `SlhDsaSha2128sPublicKey` /
  `SlhDsaSha2128sSignature` (48-byte three-seed private key, 32-byte public
  key, 7,856-byte signature), `SlhDsaSha2128sAccount` (SingleKey), and SLH
  keys inside `MultiKeyAccount`. Behind the new opt-in `slh-dsa-sha2-128s`
  feature (also in `full`), mirroring the TS SDK's optional
  `@noble/post-quantum` dependency. On-chain verification of these
  transactions is feature-gated (Aptos feature flag 107), so they only
  verify on networks where that feature is enabled.
- SLIP-0010/BIP-44 mnemonic key derivation for SLH-DSA-SHA2-128s
  post-quantum accounts, matching `aptos-ts-sdk` PR #1003:
  `SLH_DSA_SHA2_128S_SLIP0010_SEED`, `DerivationPath::aptos_slh_dsa_sha2_128s`,
  `Mnemonic::derive_slh_dsa_sha2_128s_key`,
  `Mnemonic::derive_slh_dsa_sha2_128s_key_at_path` (enforcing a 5-segment
  fully hardened Aptos path `m/44'/637'/a'/c'/i'`), and
  `SlhDsaSha2128sAccount::from_mnemonic`. `Mnemonic::from_phrase` strictly
  validates against the BIP-39 English wordlist and checksum (normalizing
  whitespace) without leaking the phrase in errors. Intermediate derivation
  buffers and the derived 48-byte seed buffer are wiped on drop via
  `Zeroizing`.
- `AnyPublicKeyVariant::FederatedKeyless` (4) and
  `AnyPublicKeyVariant::SlhDsaSha2_128s` (5), matching the on-chain
  `AnyPublicKey` enum.
- `SlhDsaSha2128sPrivateKey::to_bytes_zeroizing()`, returning the 48 seed
  bytes in a `zeroize::Zeroizing` wrapper that wipes the copy on drop
  (`to_bytes()` / `to_hex()` / `to_aip80()` keep returning plain values
  for API compatibility; their docs now note that the copies are not wiped).
- `SlhDsaSha2128sSignature::to_aip80()` / `from_aip80()` with the
  `slh-dsa-sha2-128s-sig-` prefix `aptos-crypto` defines for SLH-DSA
  signatures.
- `transaction::MAX_TRANSACTION_SIZE_IN_BYTES` (64 KiB, mirroring
  aptos-core's `max_transaction_size_in_bytes`).

### Changed
- `MultiKeyAccount::sign_message` / `sign_with_indices` (and so
  `Account::sign`, `sign_transaction` and every high-level signing helper)
  now encode the MultiKey signer `BitVec` with `ceil(num_keys / 8)` bytes
  (e.g. 1 byte for up to 8 keys), the canonical layout aptos-core's
  `MultiKeyAuthenticator` produces, instead of always 4 bytes. Both forms
  are accepted on chain and the signatures themselves are unchanged, but
  MultiKey transactions signed by this SDK are now byte- and hash-identical
  to aptos-core's and the other Aptos SDKs' (previously the transaction
  hash differed from the one those compute for the same transaction).
  `MultiKeySignature::new` / `MultiKeyAccount::aggregate_signatures`, which
  do not know the key count, still write 4 bytes.
- `MultiKeyAccount` now enforces the 64 KiB maximum transaction size for
  SLH-DSA-SHA2-128s signatures, which are ~7.9 KB each so at most 8 fit.
  `MultiKeyAccount::new` / `from_keys` return `InvalidPublicKey` when every
  threshold-sized signing set would need more than 8 SLH signatures.
  `sign_message` / `sign_with_indices` (and so `Account::sign` and
  `sign_transaction`) return `AptosError::Transaction` when the chosen
  signing set's signature is too large, and they check this *before*
  running the slow SLH signing. Previously such transactions were signed
  and then rejected on submission with `EXCEEDED_MAX_TRANSACTION_SIZE`.
  `MultiKeyAccount::view_only` is not restricted.
- `slh-dsa` dependency (behind the `slh-dsa-sha2-128s` feature) bumped from
  `=0.2.0-rc.5` to the stable `=0.2.0` release. The FIPS 205 algorithm code
  is unchanged between the two (upstream only moved to stable `signature` 3 /
  `shake` 0.1 / `digest` 0.11 and added `Hash` impls), so keys, addresses and
  deterministic signatures are byte-identical; the shared cross-SDK vector
  file still passes unchanged. The upstream crate's MSRV is now 1.87 (below
  this crate's 1.95).
- **Breaking**: `AnySignature.variant` is
  now typed as the new `AnySignatureVariant` enum instead of
  `AnyPublicKeyVariant`, and both `AnyPublicKeyVariant` and
  `AnySignatureVariant` are marked `#[non_exhaustive]`. `AnyPublicKey` and
  `AnySignature` are different on-chain enums whose indices diverge
  (SLH-DSA-SHA2-128s is public-key variant 5 but signature variant 4), so
  sharing one enum made the SLH wire format unrepresentable, and marking
  both enums `#[non_exhaustive]` allows adding future on-chain variants
  without another breaking change. Callers constructing or matching on
  `AnySignature::new(...)` / `sig.variant` must use `AnySignatureVariant`
  and include a wildcard `_` arm when matching either enum; BCS bytes for
  all previously supported schemes are unchanged.
- `AccountAuthenticator::for_simulate_endpoint` now preserves `SingleKey`
  authenticators for SLH-DSA-SHA2-128s accounts with a BCS-encoded
  7,856-byte zeroed `AnySignature` instead of rewriting them to
  `NoAccountAuthenticator`. Collapsing SLH-DSA `SingleKey` authenticators
  dropped ~7.9 KB from the simulated transaction payload and caused
  `Aptos::simulate` / `Aptos::estimate_gas` to under-estimate gas; other
  `SingleKey` variants continue to collapse to `NoAccountAuthenticator`.
- `DerivationPath::from_str` now rejects signed numeric segments such as
  `+0'` in addition to `-1'`.
- Updated all dependencies to their latest versions, including the
  breaking (major / 0.x) upgrades `rand` 0.8 → 0.10, `ed25519-dalek`
  2.2 → 3.0, `bip39` 2.2 → 3.0, `sha2` 0.10 → 0.11, `sha3` 0.10 → 0.12,
  `hmac` 0.12 → 0.13, `getrandom` 0.2 → 0.4 (feature `js` renamed to
  `wasm_js`), and `proptest-derive` 0.5 → 0.9. Internal call sites were
  adapted (`rand::rngs::OsRng` → `SysRng` via `TryRng`/`UnwrapErr`,
  `hmac::KeyInit` import, dropped `ed25519-dalek`'s removed `std`
  feature and `bip39`'s unused `rand` feature, which pins `rand` < 0.9;
  the SDK supplies its own entropy). **The SDK's public API is
  unchanged**: none of the upgraded crates are re-exported, and all
  wrappers keep their existing signatures. `Mnemonic::generate` now
  returns its documented error instead of panicking if OS entropy
  generation fails. Held back: `trybuild` stays at 1.0.121 (see the
  macros changelog).
- Development toolchain pinned to Rust 1.99.1 (in `rust-toolchain.toml`
  and every toolchain-following CI/release/e2e job), matching
  `aptos-labs/aptos-core`. The MSRV is unchanged at Rust 1.95
  (workspace `rust-version`, verified by the MSRV CI job, which stays
  pinned to 1.95), so downstream consumers on Rust 1.95+ are
  unaffected; contributors will pick up 1.99.1 automatically via
  rustup on their next build.
- Raised the workspace `serde` floor to `1.0.230` (and updated `serde`,
  `serde_core`, `serde_derive`, and `ecdsa` `0.17.1` in `Cargo.lock`) to
  move off yanked upstream releases.

### Fixed
- Decoding a `SingleKey` (or `MultiKey`) `AccountAuthenticator` from BCS now
  enforces aptos-core's exact key/signature lengths: Ed25519 32 / 64 bytes,
  secp256k1 65 / 64, secp256r1 public key 65 and `WebAuthn` ECDSA signature
  64, SLH-DSA-SHA2-128s 32 / 7,856. Wrong-length material used to decode
  successfully even though the chain cannot parse it.
- `MultiKeyAccount::sign_message` (and so `Account::sign`,
  `sign_transaction` and the high-level signing helpers) now signs with the
  owned non-SLH-DSA keys first, then SLH-DSA keys (signers sorted by index),
  instead of the first `threshold` owned keys. Accounts that
  `MultiKeyAccount::new` accepts because *some* signing set fits in 64 KiB
  (e.g. 9 SLH keys + 1 Ed25519 key, threshold 9) can now actually sign, and
  signatures are smaller and faster when cheaper keys are available.
- `AccountAuthenticator::for_simulate_endpoint` (MultiKey) now keeps the
  original `BitVec` length when zeroing signatures, so simulated
  transactions are the same size as the real ones (a 1-of-2 Ed25519
  signature used to grow from 69 to 72 bytes).
- `Aptos::sign_and_submit`, `sign_submit_and_wait`,
  `sign_and_submit_orderless`, `sign_submit_and_wait_orderless`,
  `transfer_apt`, `transfer_coin`, `transfer_fungible_asset`,
  `transfer_object`, `transfer_digital_asset`, `rotate_auth_key`,
  `submit_batch`, `submit_batch_and_wait`, `batch_transfer_apt` and
  `TransactionBuilder::build_and_sign` were gated on the `ed25519` feature
  although they are generic over `Account`, so they did not exist ("no
  method named `sign_and_submit`") in builds without it, e.g.
  `--no-default-features --features slh-dsa-sha2-128s`. They are now
  available with any (or no) key feature. Genuinely Ed25519-specific APIs
  (`Aptos::create_funded_account`, `FaucetClient::create_and_fund`, which
  generate an `Ed25519Account`) stay gated.
- `AccountAuthenticator`'s `Deserialize` (and therefore deserializing a
  `TransactionAuthenticator` or `SignedTransaction` with
  `aptos_bcs::from_bytes`) now reads the on-chain BCS layout for the
  `SingleKey` and `MultiKey` variants, i.e. exactly what the SDK's own
  `Serialize` / `SignedTransaction::to_bcs` writes. Previously it expected a
  private length-prefixed layout, so parsing any SingleKey/MultiKey signed
  transaction (from the SDK itself, aptos-core or another SDK) failed with
  `RemainingInput` or similar BCS errors. Keyless public keys/signatures and
  bare (non-WebAuthn) secp256r1 `AnySignature`s are rejected, as they are
  not valid/supported on-chain forms.
- `Aptos::simulate`, `estimate_gas`, `simulate_and_submit` and
  `simulate_submit_and_wait` (and their zero-signature helpers, including
  the SLH-DSA-SHA2-128s placeholder) were gated on the `ed25519` feature
  even though they need no Ed25519 code, so they did not exist in builds
  without it, e.g. `--no-default-features --features slh-dsa-sha2-128s`.
  They are now available in every feature combination.
- `MultiKeySignature::from_bytes` now parses strictly like the chain's BCS
  decoder. Before, it read the bitmap from the end of the buffer and
  silently ignored stray bytes between the last signature and the `BitVec`,
  and it rejected chain-produced signatures whose `BitVec` is shorter than
  4 bytes (aptos-core encodes `ceil(num_keys / 8)` bytes, e.g. 1 byte for
  <= 8 keys) with "expected BCS BitVec length prefix = 4". It now parses
  forward, accepts `BitVec`s of up to 8,192 bytes like aptos-core (provided
  no bit at index 32 or above is set) and re-serializes them byte-for-byte,
  and rejects trailing bytes and SLH-DSA-SHA2-128s signatures that are not
  exactly 7,856 bytes. `MultiKeySignature::new` still writes a 4-byte
  `BitVec` (unchanged bytes); `MultiKeyAccount` signing now writes
  `ceil(num_keys / 8)` bytes (see "Changed" above).
- `ULEB128` lengths in `AnyPublicKey::from_bcs_bytes`,
  `AnySignature::from_bcs_bytes`, `MultiKeyPublicKey::from_bytes` and
  `MultiKeySignature::from_bytes` must now be canonical (minimal) and fit
  in a `u32`, matching BCS. Non-canonical encodings such as `[0x80, 0x00]`
  used to be accepted, even though the chain rejects them.
- `MultiKeyPublicKey::from_bytes` now rejects trailing bytes after the
  threshold, and `MultiKeyPublicKey::new` rejects SLH-DSA-SHA2-128s keys
  that are not exactly 32 bytes. Such keys used to be accepted and then
  produced an address that could never authenticate on-chain.

### Security
- Raised the `serde_json` dependency floor in `Cargo.toml` (and synced
  `Cargo.lock`) from `1.0.154` to `1.0.157`, clearing
  [RUSTSEC-2026-0649](https://rustsec.org/advisories/RUSTSEC-2026-0649) and
  [RUSTSEC-2026-0650](https://rustsec.org/advisories/RUSTSEC-2026-0650).
- Bumped `curve25519-dalek` from 5.0.0 to 5.1.0, clearing
  [RUSTSEC-2026-0620](https://rustsec.org/advisories/RUSTSEC-2026-0620), and
  bumped `pin-project-lite` from 0.2.18 to 0.2.19 in `Cargo.lock`.
  `curve25519-dalek` is transitive via `ed25519-dalek`; library consumers
  still resolve their own copy, but this repo's `Cargo.lock` (CI, examples,
  and git checkouts) is no longer flagged by `cargo audit` / `cargo deny`.
- SLH-DSA-SHA2-128s private-key construction no longer leaves unzeroized
  copies of the secret seeds behind: the stack buffer in
  `SlhDsaSha2128sPrivateKey::generate` / `from_bytes`, the decoded buffer in
  `from_hex` (and so `from_aip80`), and the intermediate hex string in
  `to_aip80` are now wiped on drop.

## [0.8.1] - 2026-11-05

### Security
- Bumped `k256` / `p256` from 0.13 to 0.14 (pulling `elliptic-curve` 0.14,
  `ecdsa` 0.17, and `crypto-bigint` 0.7), `rustls-webpki` to 0.103.16,
  `webpki-root-certs` to 1.0.11, and `tokio` to 1.53.3, clearing
  [RUSTSEC-2026-0387](https://rustsec.org/advisories/RUSTSEC-2026-0387)
  (`crypto-bigint` 0.5 timing variability in constant-time operations),
  [RUSTSEC-2026-0382](https://rustsec.org/advisories/RUSTSEC-2026-0382)
  (`rustls-webpki` could accept distrusted intermediates),
  [RUSTSEC-2026-0383](https://rustsec.org/advisories/RUSTSEC-2026-0383)
  (`webpki-root-certs` bundled distrusted emSign intermediates), and
  [RUSTSEC-2026-0386](https://rustsec.org/advisories/RUSTSEC-2026-0386)
  (`tokio` `AsyncFd` I/O-safety unsoundness). These advisories were
  pre-existing on `main`; the SDK's public API is unchanged, with the
  secp256k1/secp256r1 internals adapted to the `ecdsa` 0.17 API
  (`normalize_s` now returns the normalized signature, `to_sec1_point`
  replaces `to_encoded_point`, and key generation uses the `Generate`
  trait). `cargo audit` and `cargo deny check` are now clean.
- Bumped `rustls` from 0.23.45 to 0.23.46, clearing
  [RUSTSEC-2026-0346](https://rustsec.org/advisories/RUSTSEC-2026-0346)
  (`Debug` impls for client session values could expose TLS secrets in logs),
  [RUSTSEC-2026-0347](https://rustsec.org/advisories/RUSTSEC-2026-0347)
  (buffered application data sent to the outer server after ECH rejection),
  [RUSTSEC-2026-0348](https://rustsec.org/advisories/RUSTSEC-2026-0348)
  (Brotli certificate decompression could allocate up to 1 GiB before
  authentication), and
  [RUSTSEC-2026-0349](https://rustsec.org/advisories/RUSTSEC-2026-0349)
  (unauthenticated ServerHello could downgrade later connections to classical
  key exchange). `rustls` is transitive via `reqwest`; library consumers still
  resolve their own copy, but this repo's `Cargo.lock` (CI, examples, and git
  checkouts) is no longer flagged by `cargo audit` / `cargo deny`.

## [0.8.0] - 2026-10-09

### Fixed
- `AnsClient::new` on testnet now targets the redeployed ANS `router` at
  `0xb1ae61606dfbe0ea5b5c45ffdb4fb08da0dba18c5125182ff63ab280a450ecf4`. The
  previous router
  (`0x5f8fd2347449685cf41d4db97926ec3a096eaf381332be4f1318ad4d16a8497c`) was
  wiped in the testnet reset, so testnet reads failed with
  `API error (400): Linker Error: Module <old router>::router doesn't exist`,
  `get_expiration` returned `Ok(None)` for every name, and transactions built
  from the `*_payload` helpers targeted a module that no longer exists. On
  0.6.0 through 0.7.2, work around it by building the client with
  `AnsClient::with_router_address` and the new address instead of
  `AnsClient::new` or `Aptos::ans`.

## [0.7.2] - 2026-10-05

### Added
- WASM build support for `wasm32-unknown-unknown`. The SDK now compiles for
  WASM targets when the `aws-lc-sys`-based TLS stack is replaced with a
  `ring`-based `rustls` backend. Callers targeting WASM should disable default
  features and enable only the cryptographic schemes they need (e.g.
  `--no-default-features --features ed25519`).

### Changed
- Switched `reqwest` to `default-features = false` with `rustls-no-provider`,
  `json`, and `stream` features. This removes the default `aws-lc-rs` TLS
  provider (which contains C code that cannot compile to WASM) and replaces it
  with explicit `ring` / `rustls` / `getrandom` / `rustls-pki-types`
  dependencies configured for WASM compatibility.
- Added `tokio` features `time`, `sync`, and `rt` to the SDK's runtime
  dependency so `tokio::time::sleep` and related APIs are available on all
  targets.
- `FullnodeClient`, `FaucetClient`, and `IndexerClient` now install `ring` as
  the default `rustls` crypto provider when built for native targets, so the
  switch to `rustls-no-provider` remains transparent to callers.

### Fixed
- Native builds no longer fail with "No rustls crypto provider is configured"
  after moving `reqwest` to `rustls-no-provider`.
- WASM builds no longer fail on `aws-lc-sys` C compilation errors.

## [0.7.1] - 2026-09-18

### Security
- Bumped the HTTP/2 stack's `h2` crate from 0.4.13 to 0.4.19, clearing
  [RUSTSEC-2026-0258](https://rustsec.org/advisories/RUSTSEC-2026-0258)
  (unbounded memory growth or a panic when empty DATA frames are queued
  faster than the stream is drained). `h2` is transitive via `reqwest` /
  `hyper`; library consumers still resolve their own copy, but this repo's
  `Cargo.lock` (CI, examples, and git checkouts) is no longer flagged by
  `cargo audit` / `cargo deny`.
- Bumped `rustls` from 0.23.44 to 0.23.45, clearing
  [RUSTSEC-2026-0285](https://rustsec.org/advisories/RUSTSEC-2026-0285)
  (TLS 1.3 handshake messages accepted across encryption-level
  boundaries). `rustls` is transitive via `reqwest`; library consumers
  still resolve their own copy.

### Changed
- Refreshed direct dependency floors to the latest compatible crates.io
  releases. Notable pins: `reqwest` 0.13.2 → 0.13.5, `tokio` 1.44.1 →
  1.53.1, `aws-lc-sys` 0.39.0 → 0.45.0 (keeps a single AWS-LC copy in
  lockstep with `aws-lc-rs` 1.18, used by `reqwest`'s rustls TLS backend),
  `anyhow` 1.0.103 → 1.0.104, `thiserror` 2.0.18 → 2.0.20, `serde`
  1.0.219 → 1.0.229, `serde_json` 1.0.140 → 1.0.151, `clap` 4.5 → 4.6,
  `zeroize` 1.8 → 1.9, `const-hex` 1.17.0 → 1.19.1. Cryptographic
  scheme crates stay on their current major lines (`ed25519-dalek` 2.x,
  `k256`/`p256` 0.13, `rand` 0.8, `sha2`/`sha3` 0.10) so on-wire
  signatures are unchanged.

## [0.7.0] - 2026-07-13

### Removed
- The `keyless` feature and the entire keyless (OIDC) account surface have been
  removed because the previous implementation was chain-incompatible on every
  axis. Removed items:
  - the `keyless` Cargo feature (and its entry in the `full` feature set), plus
    the now-unused `jsonwebtoken` dependency;
  - the `account::keyless` module and everything it re-exported:
    `KeylessAccount`, `KeylessSignature`, `EphemeralKeyPair`,
    `EphemeralKeyPairSnapshot`, `HttpPepperService`, `HttpProverService`,
    `PepperService`, `ProverService`, `Pepper`, `OidcProvider`, `JwkSet`, and
    `ZkProof`;
  - the `AnyAccount::Keyless` variant and its `From<KeylessAccount>` conversion;
  - `crypto::KEYLESS_SCHEME` (the constant was wrong -- aptos-core has no auth-key
    scheme `5`; scheme `5` is `Abstraction`);
  - the `AccountAuthenticator::Keyless` variant (it used variant tag `5`, which
    the chain parses as `Abstraction`) and its `AccountAuthenticator::keyless`
    constructor;
  - `Network::pepper_url` and `Network::prover_url`;
  - the `keyless_account` example.

  Rationale: the implementation used a non-existent auth-key scheme byte (`5`
  instead of the SingleKey scheme `2`), a wrong top-level authenticator variant
  tag, a non-AIP-61 address derivation, an incorrect on-chain `KeylessSignature`
  struct, and pepper/prover service request/response shapes that did not match
  the real Aptos services. None of it could have produced transactions the chain
  would accept. Keyless will be re-added correctly per the re-implementation
  guide in `crates/aptos-sdk/feature-plans/09-keyless-accounts.md`. The
  protocol-level `AnyPublicKey::Keyless` tag (variant `3`), used only for MultiKey
  parsing, is retained and unaffected.

### Security
- `AptosError::sanitized_message()` now redacts **all** URLs carrying query
  strings in an error message, not just the first per scheme. A second URL with
  a query string (e.g. `?api_key=...`) was previously left unredacted and could
  leak credentials into logs.
- `FaucetClient::fund` now bounds the error-response body read (8 KiB cap),
  matching the success path and the fullnode client. Previously a misbehaving or
  malicious faucet could return an unbounded error body and exhaust client
  memory.

### Fixed
- `Secp256r1PrivateKey::sign_prehashed` / `Secp256r1PublicKey::verify_prehashed`
  double-hashed their input: they went through `p256`'s ordinary `Signer`/
  `Verifier`, which applies SHA-256 internally, so a signature was produced over
  `SHA-256(digest)` rather than over the supplied 32-byte `digest`. Such
  signatures never verified against the digest by any external or on-chain
  verifier (only the SDK's own equally-wrong verifier accepted them). Both now
  use the `PrehashSigner`/`PrehashVerifier` hazmat API and operate on the digest
  directly, matching the `secp256k1` equivalents.
- `crypto::signing_message` produced a chain-incompatible message: it hashed
  `SHA3-256(domain || bcs_bytes)` (a single digest returning `[u8; 32]`) instead
  of the real Aptos construction `SHA3-256(domain) || bcs_bytes`. Signing with
  the old output would have been rejected on-chain with `INVALID_SIGNATURE`. The
  helper now returns the correct `Vec<u8>` message.
- The simulate-endpoint authenticator rewrite (`for_simulate_endpoint`) now
  produces node-parseable BCS for MultiEd25519 and MultiKey authenticators.
  Previously the entire signature blob was zeroed, destroying the MultiEd25519
  bitmap and the MultiKey signature count / per-signature variant tags / `BitVec`
  framing, so `/transactions/simulate` requests were rejected at deserialization
  instead of being accepted as an invalid signature. Signature bytes are now
  zeroed while the signer count and bitmap framing are preserved.
- `types::resources` and `types::events` now deserialize real Aptos fullnode
  (REST) JSON. Deserializing an account/coin-store resource or event previously
  failed with `invalid type: string "42", expected u64` because the API encodes
  every u64/u128 as a JSON string; these fields now parse the string shape (and
  a plain number) and round-trip back to strings. The on-chain event-handle GUID
  is now read from its actual `{"id":{"addr","creation_num"}}` shape.
- `TypeTag::from_str_strict` now rejects malformed generic type arguments
  (`<>`, `<,>`, `0x1::a::B<u8,,u16>`, leading/trailing commas) which previously
  parsed successfully with the empty arguments silently dropped. Whitespace
  inside generics and `vector<...>` is now trimmed consistently.
- BLS12-381 private keys now clear their secret on `Zeroize::zeroize()` (the
  inner `blst::SecretKey` field was previously `#[zeroize(skip)]`, making
  `.zeroize()` a silent no-op).
- `SponsoredTransactionBuilder::expiration_from_now` now uses saturating
  addition, matching `TransactionBuilder` and avoiding a potential debug-mode
  overflow panic.
- Code generation (`ModuleGenerator` and the `aptos-codegen` CLI) now emits
  compilable bindings for generic Move structs (adds a skipped `PhantomData`
  marker instead of leaving type parameters unused, which failed with E0392),
  escapes the `self`/`Self`/`crate`/`super` keywords with a trailing underscore
  (previously emitted the invalid `r#self`), and fully-qualifies BCS calls
  through `::aptos_sdk::aptos_bcs` so generated code compiles in downstream
  crates.
- Move `u256` in generated bindings now maps to `MoveU256` (round-trips as a
  32-byte little-endian value in BCS and as a decimal string in JSON) instead of
  the nonexistent `aptos_sdk::types::U256` (which did not compile) or a plain
  `String` (which produced wrong on-wire bytes for `u256` entry-function
  arguments).
- Documentation: corrected the MIGRATION.md BCS example (public `aptos_sdk::types`
  import path) and indexer example (`IndexerClient::query(&str, Option<Value>)`
  arity), the `FullnodeClient::get_transactions` ordering note (ascending
  ledger-version order), the `AnyAccount` and `Secp256r1Account` docs, and the
  stale `Secp256r1Account` migration guidance (now points at `WebAuthnAccount`).

### Added
- `MoveU256` now implements `Deserialize` and `Display`, its `parse` accepts the
  full unsigned 256-bit range (previously only values up to `u128`), and
  `to_decimal_string` returns the canonical decimal form. `Serialize`/`Deserialize`
  are format-aware: 32-byte little-endian in BCS, decimal string in JSON.

### Changed
- `AccountAddress` now treats the zero address (`0x0`) as a special address per
  AIP-40: `is_special()` returns `true` for it and `Display`/`to_standard_string`
  render it as `"0x0"` (short form) instead of the full 64-character long form.
  This matches aptos-core's `AccountAddress::is_special` and the TypeScript SDK.
  BCS and JSON serialization are unchanged (JSON still uses the long hex form).
- `RetryExt` is now a usable extension trait: a blanket impl for
  `Fn() -> Future<Output = AptosResult<T>>` operation factories was added, so
  `.with_retry(&config)` actually runs the operation under the retry executor.
  Previously the trait had no implementations and could not be called.
- `AptosConfig::with_max_retries` now modifies only `max_retries`, preserving any
  customized `retryable_status_codes` and `jitter_factor`. Previously it silently
  reset those fields to defaults.
- Corrected numerous `crypto` doc comments to match behaviour (key-material
  zeroization guarantees, Secp256k1/Secp256r1 `from_bytes` accepted encodings,
  Multi* bitmap bit-order, `SECP256K1_SIGNATURE_LENGTH`, `MultiKeySignature`
  minimum length, `LENGTH = 0` variable-length sentinel, Ed25519 `from_bytes`
  length-only validation, the BLS aggregate note, and the SHA2/SHA3 comments) and
  various `types` docs (`AccountAddress::is_special`, signed-integer `TypeTag`
  variants, identifier/type-tag length units, `ChainId` known-network values).
- `aptos-codegen` docs: removed the nonexistent `--input-dir` flag (directory
  generation is `build_helper::generate_from_directory`); `--builder` is
  documented as not-yet-implemented. README/`lib.rs`/`REQUIRED_FEATURES.md`
  updated for the previously-omitted examples, the `cli` feature, the `config`/
  `error`/`retry` modules, and the orderless `TransactionPayload::Payload`
  variant.
- `Aptos::chain_id` / `Aptos::ensure_chain_id` docs corrected: devnet does **not**
  have a fixed, immediately-known chain ID (it is `0` until resolved from the
  node, like a custom network), because devnet is re-genesised regularly. Only
  mainnet (1), testnet (2), and local (4) return their chain ID without a
  network request.

## [0.6.0] - 2026-07-08

### Security
- Bumped transitive dependencies to clear `cargo audit` advisories:
  `quinn-proto` (RUSTSEC-2026-0185, remote memory exhaustion),
  `anyhow` (RUSTSEC-2026-0190, unsound `Error::downcast_mut()`), and
  `rand` 0.9.x (RUSTSEC-2026-0097, unsound with custom loggers).

### Added
- Object & digital-asset (NFT) write helpers for TypeScript-SDK parity:
  `InputEntryFunctionData::transfer_object` (`0x1::object::transfer_call`),
  `transfer_digital_asset`, `create_collection` (with a `CollectionConfig`
  builder), `mint_digital_asset`, `mint_soul_bound_digital_asset`,
  `burn_digital_asset`, `freeze_digital_asset_transfer`,
  `unfreeze_digital_asset_transfer`, plus the high-level
  `Aptos::transfer_object` and `Aptos::transfer_digital_asset`.
- Staking (delegation pool) payload builders:
  `InputEntryFunctionData::{delegation_add_stake, delegation_unlock,
  delegation_reactivate_stake, delegation_withdraw}`
  (`0x1::delegation_pool::*`).
- Account Abstraction (AIP-113) payload builders:
  `InputEntryFunctionData::{add_authentication_function,
  remove_authentication_function, remove_authenticator}`
  (`0x1::account_abstraction::*`).
- Authentication-key rotation: `account::RotationProofChallenge` (BCS layout
  pinned to `0x1::account::RotationProofChallenge`),
  `account::build_rotate_auth_key_payload` (signs the challenge with both the
  current and new keys), and the high-level `Aptos::rotate_auth_key`. Also
  added `Ed25519Account::with_address` to build a signer for an account whose
  on-chain address no longer matches its key (e.g. after a rotation).
- Fullnode table-item reads: `FullnodeClient::get_table_item(handle, key_type,
  value_type, key)` and the convenience wrapper `Aptos::get_table_item(...)`
  call `POST /tables/{handle}/item`, matching the TypeScript SDK's
  `getTableItem`. This unblocks reading Move `Table` state, which is not exposed
  as a normal account resource.
- Additional fullnode read endpoints for TypeScript-SDK parity:
  `FullnodeClient::get_transaction_by_version(version)`,
  `get_transactions(start, limit)` (list committed transactions),
  `get_account_transactions(address, start, limit)`, and
  `get_events_by_creation_number(address, creation_number, start, limit)`
  (`getAccountEventsByCreationNumber`).
- Fungible Asset (FA standard) transfers:
  `InputEntryFunctionData::transfer_fungible_asset(metadata, recipient, amount)`
  (payload builder for `0x1::primary_fungible_store::transfer`) and the
  high-level `Aptos::transfer_fungible_asset(sender, metadata, recipient,
  amount)`, the current-standard counterpart to `transfer_coin` and match for
  the TypeScript SDK's `transferFungibleAsset`.
- Chain-compatible **orderless transactions** (replay protection via a nonce
  instead of a sequence number). New `TransactionPayload::Payload` variant
  (BCS index 4) with `TransactionPayloadInner`, `TransactionExecutable`, and
  `TransactionExtraConfig`, plus `TransactionPayload::into_orderless(nonce)` and
  the `Aptos` helpers `build_orderless_transaction`,
  `sign_and_submit_orderless`, and `sign_submit_and_wait_orderless`. These
  produce an ordinary `RawTransaction` with `sequence_number = u64::MAX` and a
  `TransactionExtraConfig::V1 { replay_protection_nonce: Some(nonce), .. }`,
  matching aptos-core's on-wire format (pinned by a BCS wire-format test).
- Keyless (OIDC) documentation: expanded module-level docs on
  [`account::keyless`](https://docs.rs/aptos-sdk/latest/aptos_sdk/account/keyless/index.html),
  a `keyless_account` example, and [`Network::pepper_url`] /
  [`Network::prover_url`] helpers that return the default Aptos-hosted service
  endpoints (matching the TypeScript SDK). Added
  [`EphemeralKeyPairSnapshot`] with [`EphemeralKeyPair::to_snapshot`],
  [`EphemeralKeyPair::from_snapshot`], [`EphemeralKeyPair::save_to_file`], and
  [`EphemeralKeyPair::load_from_file`] for persisting ephemeral keys across an
  OAuth redirect. Corrected the outdated `KeylessAccount::new` snippet in
  `MIGRATION.md`.
- `api::AnsClient` is now a working Aptos Names Service client instead of a
  scaffold. It talks to the on-chain `router` module on mainnet / testnet /
  localnet (router contract addresses are built in; use
  `AnsClient::with_router_address` for devnet, custom, or privately deployed
  ANS). New surface:
  - Reads: `get_target_address(name)`, `get_owner_address(name)`,
    `get_primary_name(address)`, `get_expiration(name)` (epoch **seconds**),
    plus the convenience wrappers `lookup(name)` (errors with
    `AptosError::NotFound` when a name does not resolve) and
    `reverse_lookup(address)`. Previously `lookup` / `reverse_lookup` always
    returned `AptosError::Internal("...not yet implemented...")`.
  - Entry-function payload builders: `register_domain_payload`,
    `set_primary_name_payload`, `clear_primary_name_payload`,
    `set_target_address_payload`, `clear_target_address_payload`.
  - `api::ans::AnsName` -- parses and validates `.apt` names (domain +
    optional subdomain) per the ANS naming rules.
  - `Aptos::ans()` returns an `AnsClient` bound to the client's fullnode and
    network.
- `FullnodeClient::view_bcs_args(function, type_args, args)` -- calls a view
  function whose arguments are supplied as real BCS bytes (serialized as an
  on-wire `ViewRequest`, like the TypeScript SDK's `view`) and returns the
  JSON-decoded result values. Unlike `view_bcs`, this round-trips non-trivial
  Move argument types such as `Option<String>` correctly, not just addresses.
- `FullnodeClient::config()` -- exposes the `AptosConfig` backing the client.

### Deprecated
- `transaction::RawTransactionOrderless` and
  `transaction::SignedTransactionOrderless` are deprecated. They are a
  non-standard, homegrown orderless representation (32-byte nonce plus an
  `APTOS::RawTransactionOrderless` signing-domain separator) that the Aptos
  fullnode does **not** accept, so any transaction built with them would be
  rejected. Use the chain-compatible orderless support added in this release:
  `TransactionPayload::into_orderless` or the `Aptos::*_orderless` helpers.

## [0.5.0] - 2026-05-21

### Added
- `api::AnsClient` scaffold (`api/ans.rs`) -- exposes `lookup(name)` and
  `reverse_lookup(address)` method signatures so future ANS work has an
  obvious landing spot. Both methods currently return
  `AptosError::Internal("...not yet implemented...")` so callers fail
  fast rather than silently treating placeholder addresses as real.
  Reconciles the previous `AGENTS.md` reference to `api/ans.rs` with
  reality (the file did not exist before this commit).
- New behavioral test module `tests/behavioral/wire_format.rs` -- pins the
  exact BCS / signing-message byte layout for `RawTransaction` (sequenced
  full-hex pin and orderless prefix), `AccountAuthenticator::Ed25519`,
  `AccountAuthenticator::SingleKey(AnyPublicKey::Ed25519)`,
  `AccountAuthenticator::MultiEd25519` (variant 1, with bitmap layout),
  `AccountAuthenticator::MultiKey` (variant 3, mixed Ed25519+Secp256k1
  with BitVec bitmap), and a nested generic `TypeTag`. Inputs are fully
  deterministic (fixed Ed25519 / Secp256k1 keys, fixed expiration, fixed
  nonce) so the resulting bytes can be cross-checked against the
  TypeScript SDK constructed with identical inputs.
- `FullnodeClient::get_account_resources_paginated(address, start, limit)`
  and `FullnodeClient::get_account_modules_paginated(address, start, limit)`
  -- forward `start` / `limit` query parameters to the REST API so callers
  can page through accounts that publish more resources / modules than the
  default page size. `start` is `Option<&str>` so opaque cursor tokens
  surfaced through the `x-aptos-cursor` header (`AptosResponse::cursor`)
  round-trip losslessly. The previous one-shot `get_account_resources` /
  `get_account_modules` methods are preserved and delegate to the new
  pagination methods with `None` for both arguments.
- `account::DerivationPath` and `account::PathComponent` -- parse BIP-32 /
  BIP-44 derivation path strings (`m/44'/637'/0'/0/0`, lowercase `h` also
  accepted as a hardened marker) and expose
  `aptos_ed25519(address_index) -> AptosResult<Self>` /
  `aptos_secp256k1(address_index) -> AptosResult<Self>` builders for the
  canonical Aptos paths. `address_index` lives in the BIP-44 5th
  component to match the pre-existing `Mnemonic::derive_ed25519_key`
  behavior; callers needing TS-SDK-style account-level indexing must
  build the path explicitly via `DerivationPath::from_str`.
  `PathComponent` fields are private; construct via
  `PathComponent::try_new(index, hardened)` which rejects `index >= 2^31`
  (the BIP-32 hardened bit).
- `Mnemonic::derive_secp256k1_key(index)` — derives an Aptos Secp256k1 private
  key via BIP-32 along the canonical Aptos path. Cross-validated against the
  Bitcoin reference vector for the `abandon × 11 about` mnemonic at
  `m/44'/0'/0'/0/0` so hardened + non-hardened child derivation are both
  exercised by tests.
- `Mnemonic::derive_ed25519_key_at_path(&path)` and
  `Mnemonic::derive_secp256k1_key_at_path(&path)` — derive at a caller-supplied
  derivation path. Ed25519 paths must be fully hardened (SLIP-0010) and a
  non-hardened component returns `AptosError::KeyDerivation` instead of
  producing an invalid key.
- `FullnodeClient::simulate_transaction_with_options` — simulate with optional query parameters (`estimate_max_gas_amount`, `estimate_gas_unit_price`, `estimate_prioritized_gas_unit_price`). Existing `simulate_transaction` is unchanged (single-arg) and delegates to the new method with `None` for backward compatibility.
- `Aptos::simulate_signed_with_options`, plus option-aware multi-signer simulation (`Aptos::simulate_multi_agent`, `Aptos::simulate_fee_payer`) for consistent high-level simulation APIs while preserving no-options usage.
- `build_simulation_signed_multi_agent` and `build_simulation_signed_fee_payer` for constructing simulation-only signed transactions using `NoAccountAuthenticator` placeholders.
- `SignedTransaction::for_simulate_endpoint`, `TransactionAuthenticator::for_simulate_endpoint`, and `AccountAuthenticator::for_simulate_endpoint` — strip signing material for `/transactions/simulate` when serializing manually; `FullnodeClient::simulate_transaction` / `simulate_transaction_with_options` apply the same transform automatically.
- `AnyPublicKey::from_bcs_bytes` and `AnySignature::from_bcs_bytes` — parse raw BCS `AnyPublicKey` / `AnySignature` bytes for `SingleKey` validation, `AccountAuthenticator::verify`, and related builder paths.
- `WebAuthnAccount` for on-chain `secp256r1` transaction signing. Wraps a
  `Secp256r1PrivateKey` and emits the on-chain `AnySignature::WebAuthn`
  envelope (synthetic `PartialAuthenticatorAssertionResponse` carrying
  `SHA3-256(signing_message)` as the base64url challenge, a configurable
  `rp_id` / `origin`, and a 37-byte `authenticatorData`). End-to-end
  verified against devnet via `e2e_webauthn_account_transfer`.
- `DEFAULT_WEBAUTHN_RP_ID` / `DEFAULT_WEBAUTHN_ORIGIN` constants and
  `WebAuthnAccount::from_parts(...)` for callers that need to pin the
  relying-party identity for off-chain auditing.
- `Secp256k1PublicKey::to_raw_bytes()` and
  `Secp256r1PublicKey::to_raw_bytes()` return the 64-byte raw `(X || Y)`
  encoding that `aptos-stdlib::secp256k1::ecdsa_raw_public_key_from_64_bytes`
  expects (in addition to the existing 65-byte SEC1 uncompressed form).
- New end-to-end tests in `tests/e2e/`: real transfer flows for
  `Ed25519SingleKeyAccount`, `Secp256k1Account`, `WebAuthnAccount`,
  `MultiEd25519Account`, and `MultiKeyAccount`; gas-estimation tests;
  sponsored-builder transfer; sequence-number progression; batch
  submission; and an `e2e_account_not_found` regression test that
  pins the AIP-42 implicit-account contract.
- New regression unit tests pin the on-chain BCS wire layout of
  `TransactionAuthenticator::SingleSender(AccountAuthenticator::SingleKey)`
  and `AccountAuthenticator::MultiKey`, plus the per-scheme behaviour of
  the zero-signed authenticator built by `Aptos::simulate`.

### Changed
- **MSRV bumped from 1.90 to 1.95**. Both `rust-toolchain.toml` and the
  workspace `rust-version = "1.95.0"` field in the root `Cargo.toml`
  now require Rust 1.95+; every CI job (Test, Lint, MSRV, Format,
  Documentation, Security Audit, Code Coverage) is pinned to 1.95.
  Downstream consumers building against the SDK need at least Rust
  1.95.0 -- released 2026-04-14, well under the typical "last six
  months" support window.
- **Cargo manifest modernised.** Switched from `resolver = "2"` to
  `resolver = "3"` (the recommended resolver for edition-2024 packages,
  with tighter `--no-default-features` unification). Lint configuration
  moved into `[workspace.lints]` in the root `Cargo.toml` (stabilised
  in Rust 1.74); both member crates now declare `[lints] workspace = true`.
  The previous per-crate `#![warn(...)]` / `#![allow(...)]` block in
  `crates/aptos-sdk/src/lib.rs` has been retired -- workspace lints
  cover the same surface and additionally apply to examples, tests,
  and the proc-macros crate.
- Increased default max gas amount from 200,000 to 2,000,000 (10x).
- `Aptos::fund_account` now keeps issuing faucet requests until the
  on-chain balance has grown by the requested amount (max 16 attempts),
  so devnet -- whose `/mint` endpoint caps each response at 1 APT --
  actually delivers the requested amount instead of silently
  short-funding the caller.
- `Aptos::simulate` and `Aptos::estimate_gas` now build a zero-signed
  `SignedTransaction` whose authenticator shape matches the account's
  signature scheme (Ed25519, MultiEd25519, SingleKey, MultiKey). The
  simulation endpoint rejects valid signatures since it is a
  gas-estimation tool, not an execution tool; previously the helper only
  worked for `Ed25519Account`.
- `Network::Devnet.chain_id()` now returns `0` ("unknown") instead of a
  hardcoded value. The `Aptos` client treats `0` as a signal to fetch
  the live chain ID from the configured fullnode via
  `Aptos::ensure_chain_id`, so devnet transactions automatically pick up
  the correct chain ID across devnet resets.
- All `examples/*.rs` programs switched from `AptosConfig::testnet()`
  to `AptosConfig::devnet()`. The Aptos testnet faucet now requires a
  JWT-authenticated API key (`x-is-jwt: true`) and rejects
  unauthenticated requests with HTTP 500.
- `Secp256k1PublicKey::from_bytes` and `Secp256r1PublicKey::from_bytes`
  now also accept the 64-byte raw `(X || Y)` encoding (in addition to
  the SEC1 compressed/uncompressed forms).
- Published crate excludes precompiled Move bytecode under `tests/e2e/move/**/*.mv`.

### Deprecated
- `Secp256r1Account` for on-chain transaction signing. The on-chain
  `AnySignature` variant 2 is `WebAuthn` (a
  `PartialAuthenticatorAssertionResponse`), not bare `Secp256r1Ecdsa`,
  so transactions signed by `Secp256r1Account` are rejected by every
  Aptos validator with a deserialization-level error. Use
  `WebAuthnAccount` instead. `Secp256r1Account` is retained for
  off-chain P-256 sign/verify and as a public-key source for
  `MultiKeyAccount`.

### Fixed
- **Simulate endpoint** — `FullnodeClient::simulate_transaction` / `simulate_transaction_with_options` now serialize `signed_txn.for_simulate_endpoint()` so authenticators are rewritten client-side (e.g. `SingleKey` → `NoAccountAuthenticator`, legacy `Ed25519` signatures zeroed) before calling `/transactions/simulate`, avoiding the fullnode 400 "Simulated transactions must not have a valid signature" when passing a normally signed transaction to `Aptos::simulate_signed` or the raw client.
- BCS wire format of `AccountAuthenticator::{SingleKey, MultiKey, Keyless}`.
  Previously the derived `Serialize` impl added a ULEB128 length prefix
  in front of each pre-BCS-encoded inner field, so the chain's
  `bcs::from_bytes::<MultiKeyAuthenticator>` rejected the bytes with
  `DeserializationError`. The hand-rolled `Serialize` now emits the
  `AnyPublicKey` / `AnySignature` payloads inline after the variant tag,
  matching the on-chain `SingleKeyAuthenticator` / `MultiKeyAuthenticator`
  struct layout.
- `Secp256k1PrivateKey::sign` no longer double-hashes. The previous
  implementation pre-hashed the message with SHA-256 and then called
  `k256::ecdsa::SigningKey::sign`, which *also* applies SHA-256
  internally, producing a signature over `SHA-256(SHA-256(msg))`. Sign
  and verify both double-hashed so unit tests passed, but the chain's
  `aptos-crypto::secp256k1_ecdsa::Signature::verify` hashes the
  signing message with **SHA-3-256** -- so every transaction was rejected
  with `INVALID_SIGNATURE`. `sign` and `verify` now compute the SHA-3-256
  digest themselves and route through `signature::hazmat::PrehashSigner` /
  `PrehashVerifier`.
- `Ed25519SingleKeyAccount` / `Secp256k1Account` / `Secp256r1Account` /
  `WebAuthnAccount` -- `Account::sign` now wraps the produced signature
  in the BCS-encoded `AnySignature::*` framing expected by the on-chain
  `SingleKeyAuthenticator.signature` field. Previously the bare 64-byte
  signature was emitted, which the chain rejected.
- `MultiEd25519Signature` and `MultiKeySignature` signer-bitmaps are now
  MSB-first within each byte (matches `aptos-crypto::multi_ed25519::bitmap_set_bit`
  -- `128u8 >> bucket_pos` -- and `aptos_bitvec::BitVec::set`). The SDK
  was LSB-first, so the chain looked up the wrong public key for each
  signature and rejected every multi-signature transaction with
  `INVALID_SIGNATURE`.
- `MultiKeySignature::to_bytes` now emits the BCS `BitVec` ULEB128 length
  prefix in front of the 4-byte bitmap, matching the on-chain
  `BCS((Vec<AnySignature>, BitVec))` layout. Previously the bitmap was
  appended raw and the chain's deserializer rejected the bytes.
- `Secp256k1PublicKey::to_address` and `Secp256r1PublicKey::to_address`
  now derive the auth key from 65-byte SEC1 uncompressed encoding
  (matching the chain's canonicalisation through
  `libsecp256k1::PublicKey::serialize()` / `p256::ecdsa::VerifyingKey::to_sec1_bytes()`).
  Previously the SDK and the chain disagreed on the address for the same
  key, so a SDK-derived address could not actually receive funds the
  chain would let the same key spend.
- Devnet end-to-end submission. The combination of the
  `fund_account` looping, the devnet chain-ID auto-resolve, the
  zero-signed simulator, the deprecation of `Secp256r1Account`, and the
  on-wire fixes above means every account type the SDK can sign for
  (Ed25519, Ed25519SingleKey, Secp256k1, MultiEd25519, MultiKey, WebAuthn)
  now successfully submits transactions on devnet.
- **Script payload BCS** — Reordered `ScriptArgument` enum variants to match chain/TS SDK (`ScriptTransactionArgumentVariants`), and added `Serialized` plus signed-integer variants (`I8`–`I256`). Script transactions now serialize correctly and can be submitted successfully.
- `SignedTransaction::verify_signature` now rejects `MultiAgent` / `FeePayer` authenticators when `secondary_signer_addresses.len() != secondary_signers.len()` (previous `zip` truncation could hide missing or extra signers).
- no-default-features feature-combination compatibility: verification/parsing paths are now correctly gated so `ed25519`-disabled builds do not reference unavailable Ed25519 types.

### Security
- New 2026-05 security review (`SECURITY_REVIEW_2026-05.md`) confirms
  every Feb-2026 finding remains remediated. Three new informational /
  low-severity items are tracked (S-23 example prints private key,
  S-24 fuzz targets still missing, S-25 `secp256r1` `S == ORDER_HALF`
  regression test). The audit's correctness fixes either preserve or
  improve the prior security posture (e.g. `secp256k1` SHA-3-256
  alignment improves domain separation from other ECDSA-over-SHA-256
  protocols; `Aptos::simulate` no longer routes private-key material
  through the gas-estimation path).
- BIP-32 secp256k1 derivation now zeroizes the per-step HMAC input buffer
  for hardened components, which transiently contains the parent private
  key (`0x00 || ser_256(k_par) || ser_32(i)`). Previously that buffer
  was dropped without scrubbing, leaving secret material on the heap
  until reused.
- Documented the deliberate deviation from BIP-32's "advance to index
  i+1" retry rule when an intermediate `I_L` is `>= n` or the derived
  child scalar is `0`. We return an error instead of silently producing
  a key at a different path; the failure probability per component is
  ~2^-127.
- Hardened MultiKey decoding: `MultiKeyPublicKey`, `MultiKeySignature`, `AnyPublicKey`, and `AnySignature` now enforce bounded element counts and exact key/signature length checks during deserialization to reduce memory-amplification DoS risk.
- Hardened authenticator address checks: multi-agent and fee-payer verification now enforces sender, secondary signer, and fee payer derived-address consistency.
- Keyless variants continue to be rejected from MultiKey-only decoding paths (`AnyPublicKey` / `AnySignature`) where they are not valid inputs.
- Patched five RUSTSEC advisories surfaced by `cargo audit`:
  - `aws-lc-sys < 0.39.0`: RUSTSEC-2026-0044 (X.509 name-constraints
    bypass via wildcard / Unicode CN) and RUSTSEC-2026-0048 (CRL
    distribution-point scope-check logic error). Bumped to 0.41.0.
  - `rustls-webpki < 0.103.13`: RUSTSEC-2026-0098 (URI-name name
    constraints incorrectly accepted), RUSTSEC-2026-0099 (name
    constraints accepted for wildcard certificates), and
    RUSTSEC-2026-0104 (reachable panic in CRL parsing). Bumped to
    0.103.13.

## [0.4.1] - 2026-03-04

### Changed
- Upgraded `aws-lc-sys` from 0.37.1 to 0.38.0 (pinned as direct dependency)
- Upgraded `aws-lc-rs` from 1.16.0 to 1.16.1

## [0.4.0] - 2026-02-25

### Security
- Comprehensive security audit remediating 21 findings across the SDK
- Second-pass audit fixes across crypto, keyless, and API client modules
- Enforced low-S normalization for ECDSA (secp256k1/secp256r1) signatures to match aptos-core
- Hardened keyless account JWT verification
- Improved input validation across API clients and codegen

### Changed
- Upgraded `reqwest` from v0.12 to v0.13
- Replaced `hex` crate with `const-hex` for improved performance
- Removed `async-trait` dependency in favor of native async trait support
- Audited and cleaned up dependency tree
- Bumped `keccak` from 0.1.5 to 0.1.6
- Improved dependency feature selection for reduced compile times
- Configured `docs.rs` metadata for release builds

### Fixed
- Resolved rustdoc warnings breaking CI documentation check
- Fixed clippy `needless_borrows_for_generic_args` warnings

### Performance
- Reduced allocations and lock overhead in hot paths

### Removed
- Unnecessary feature-flags

## [0.1.0] - 2026-01-06

### Added

#### Core Types
- `AccountAddress` - 32-byte account addresses with hex parsing/formatting
- `ChainId` - Network chain identifiers (mainnet, testnet, devnet, custom)
- `HashValue` - 32-byte hashes with SHA3-256 computation
- `TypeTag` - Move type representations for generics

#### Cryptography (Feature-Gated)
- **Ed25519** (`ed25519` feature, default): Standard Ed25519 signatures
- **Secp256k1** (`secp256k1` feature, default): Bitcoin-style ECDSA signatures
- **Secp256r1** (`secp256r1` feature): P-256/WebAuthn/Passkey support
- **BLS12-381** (`bls` feature): Aggregate signature support
- Multi-Ed25519 and Multi-Key support for M-of-N multisig

#### Account Management
- `Ed25519Account` - Single-key Ed25519 accounts
- `Secp256k1Account` - Single-key Secp256k1 accounts
- `Secp256r1Account` - Passkey/WebAuthn accounts
- `MultiEd25519Account` - M-of-N Ed25519 multisig
- `MultiKeyAccount` - M-of-N mixed key types
- `KeylessAccount` (`keyless` feature) - OIDC-based authentication
- BIP-39 mnemonic phrase support
- BIP-44 HD derivation paths

#### Transaction Building
- `TransactionBuilder` - Fluent API for constructing transactions
- `EntryFunction` payloads for Move entry function calls
- Multi-agent transaction support
- Fee payer (sponsored) transaction support
- `InputEntryFunctionData` - Type-safe entry function builders

#### API Clients
- `FullnodeClient` - REST API for blockchain interaction
- `FaucetClient` (`faucet` feature) - Testnet account funding
- `IndexerClient` (`indexer` feature) - GraphQL queries for indexed data
- `AnsClient` - Aptos Names Service integration

#### High-Level Client
- `Aptos` - Unified client combining all APIs
- `AptosConfig` - Network configuration with presets
- Automatic retry with exponential backoff
- Connection pooling for improved performance
- Local transaction simulation

#### Transaction Features
- Transaction batching for multiple transactions
- Sponsored transaction helpers
- Gas estimation with safety margins

#### Code Generation
- `ModuleGenerator` - Generate Rust code from Move ABIs
- `MoveSourceParser` - Extract parameter names from Move source
- Type-safe contract bindings via proc macros (`macros` feature)
- CLI tool for code generation (`cli` feature)

#### Developer Experience
- Comprehensive Rustdoc documentation
- Working examples for common use cases
- Unit, behavioral, and E2E test suites
- GitHub Actions CI/CD pipeline
- Code coverage with tarpaulin

### Security
- Private keys are zeroized on drop
- No unsafe code (`#![forbid(unsafe_code)]`)
- Feature-gated cryptographic implementations

### Notes
- This SDK is independent of `aptos-core` for faster compilation
- Minimum Supported Rust Version (MSRV): 1.90

[0.10.0]: https://github.com/aptos-labs/aptos-rust-sdk/releases/tag/sdk-v0.10.0
[0.9.0]: https://github.com/aptos-labs/aptos-rust-sdk/releases/tag/sdk-v0.9.0
[0.8.1]: https://github.com/aptos-labs/aptos-rust-sdk/releases/tag/sdk-v0.8.1
[0.8.0]: https://github.com/aptos-labs/aptos-rust-sdk/releases/tag/sdk-v0.8.0
[0.7.2]: https://github.com/aptos-labs/aptos-rust-sdk/releases/tag/sdk-v0.7.2
[0.7.1]: https://github.com/aptos-labs/aptos-rust-sdk/releases/tag/sdk-v0.7.1
[0.7.0]: https://github.com/aptos-labs/aptos-rust-sdk/releases/tag/sdk-v0.7.0
[0.6.0]: https://github.com/aptos-labs/aptos-rust-sdk/releases/tag/sdk-v0.6.0
[0.5.0]: https://github.com/aptos-labs/aptos-rust-sdk/releases/tag/sdk-v0.5.0
[0.4.1]: https://github.com/aptos-labs/aptos-rust-sdk/releases/tag/sdk-v0.4.1
[0.4.0]: https://github.com/aptos-labs/aptos-rust-sdk/releases/tag/sdk-v0.4.0
[0.1.0]: https://github.com/aptos-labs/aptos-rust-sdk/releases/tag/sdk-v0.1.0
