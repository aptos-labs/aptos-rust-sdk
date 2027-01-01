# Changelog

All notable changes to `aptos-sdk-macros` will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [unreleased]

### Changed
- Bumped `syn` from 2.0 to 3.0.10 (major). Generated bindings are
  unchanged and the crate's public API is unaffected; the macro's
  internal parser/codegen uses only `syn` APIs that carried over.
- Held back `trybuild` at 1.0.121: 1.0.125 mis-serializes the
  workspace `Cargo.toml` profile section (`codegen-units` becomes a
  `$serde_json::private::Number` map, an interaction with
  `serde_json`'s `arbitrary_precision` feature), which makes the
  trybuild UI tests fail before compilation. Revisit once upstream
  fixes the manifest round-trip.
- The structs in generated bindings use `aptos_sdk::types::move_json`, which is
  new in the `aptos-sdk` release that follows 0.10.0. **Release this as an
  incompatible version**, so that Cargo does not combine it with an older SDK.

### Fixed
- Parameters of the same type without a name from Move source got the same name,
  so `aptos_contract!` bindings did not compile. They are now numbered (`amount`,
  `amount_2`), as are parameters named `aptos` or `type_args`.
- Functions with type parameters but no other parameters did not compile.
- `Option<String>` was treated as `String`, so the argument was encoded wrongly.
- JSON view arguments have the types the API expects: numbers for `u8` to `u32`,
  `true` or `false` for `bool`, strings for larger integers inside vectors, and
  `{"vec": [...]}` for options.
- Structs can be deserialized from API JSON, where `u64` is a string.

## [0.3.2] - 2026-09-18

### Changed
- Raised the `syn` dependency floor from 2.0 to 2.0.119 (still the 2.x
  line; generated bindings are unchanged). Workspace pins used by this
  crate (`proc-macro2`, `quote`, `serde`, `serde_json`) were refreshed
  in lockstep with `aptos-sdk`.

## [0.3.1] - 2026-07-13

### Fixed
- `aptos_contract!` no longer emits uncompilable code for generic Move structs
  (E0392 "parameter is never used"); a skipped `PhantomData` marker is now
  generated for each unused type parameter.
- Move `u256` now maps to `aptos_sdk::transaction::MoveU256` (which round-trips
  as 32-byte little-endian in BCS and as a decimal string in JSON) instead of
  the nonexistent `aptos_sdk::types::U256`, which failed to compile.
- Generated entry-function code now uses fully-qualified paths
  (`::aptos_sdk::aptos_bcs`, `::aptos_sdk::error`, `::aptos_sdk::transaction`,
  `::aptos_sdk::types`) so it compiles in crates depending only on `aptos-sdk`.
- Parameter/struct/function names equal to `self`/`Self`/`crate`/`super` no
  longer panic the macro (`Ident::new_raw` panics on them); they are escaped
  with a trailing underscore.

## [0.3.0] - 2026-05-21

### Changed
- **MSRV bumped from 1.90 to 1.95** (via workspace `rust-version`). Aligns
  with `aptos-sdk` 0.5.0; downstream consumers need at least Rust 1.95.0
  (released 2026-04-14).

## [0.2.1] - 2026-03-04

### Changed
- Patch version bump to align with `aptos-sdk` 0.4.1 release

## [0.2.0] - 2026-02-25

### Security
- Made path traversal check in `aptos_contract_file!` non-bypassable via path canonicalization
- Added input validation for Rust identifiers generated from Move ABI to prevent panics on malformed input
- Added Rust keyword detection with automatic raw identifier (`r#`) fallback

### Changed
- Updated generated code to use `const-hex` instead of `hex` crate (aligns with aptos-sdk 0.4.0)
- Removed unused `extra-traits` feature from `syn` dependency
- Configured `docs.rs` publishing metadata

## [0.1.0] - 2026-01-06

### Added
- `aptos_contract!` procedural macro for inline ABI-based contract bindings
- `aptos_contract_file!` procedural macro for file-based ABI contract bindings
- Type-safe Rust code generation from Move module ABIs
- Support for entry functions, view functions, and struct definitions
- Move-to-Rust type mapping (primitives, vectors, options, objects)

[0.3.2]: https://github.com/aptos-labs/aptos-rust-sdk/releases/tag/macros-v0.3.2
[0.3.1]: https://github.com/aptos-labs/aptos-rust-sdk/releases/tag/macros-v0.3.1
[0.3.0]: https://github.com/aptos-labs/aptos-rust-sdk/releases/tag/macros-v0.3.0
[0.2.1]: https://github.com/aptos-labs/aptos-rust-sdk/releases/tag/macros-v0.2.1
[0.2.0]: https://github.com/aptos-labs/aptos-rust-sdk/releases/tag/macros-v0.2.0
[0.1.0]: https://github.com/aptos-labs/aptos-rust-sdk/releases/tag/macros-v0.1.0
