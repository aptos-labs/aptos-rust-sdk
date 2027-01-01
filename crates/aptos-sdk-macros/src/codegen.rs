//! Code generation for contract bindings.

use crate::abi::{MoveFunction, MoveModuleABI, MoveStructDef};
use crate::parser::MoveSourceInfo;
use proc_macro2::TokenStream;
use quote::{format_ident, quote};
use std::collections::HashSet;
use syn::Ident;

/// Validates that a string is a valid Rust identifier before using it with `format_ident!`.
///
/// # Security
///
/// Prevents panics from `proc_macro2::Ident::new` when ABI contains names with
/// invalid characters (e.g., `::`, newlines, Unicode).
fn validate_rust_ident(name: &str) -> Result<(), String> {
    if name.is_empty() {
        return Err("identifier cannot be empty".to_string());
    }
    let first = name.chars().next().unwrap();
    if !first.is_ascii_alphabetic() && first != '_' {
        return Err(format!(
            "identifier '{name}' must start with a letter or underscore"
        ));
    }
    if !name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
        return Err(format!(
            "identifier '{name}' contains invalid characters (only ASCII alphanumeric and underscore allowed)"
        ));
    }
    Ok(())
}

/// Returns true if `name` is a Rust keyword that would panic in `Ident::new`.
fn is_rust_keyword(name: &str) -> bool {
    matches!(
        name,
        "as" | "break"
            | "const"
            | "continue"
            | "crate"
            | "else"
            | "enum"
            | "extern"
            | "false"
            | "fn"
            | "for"
            | "if"
            | "impl"
            | "in"
            | "let"
            | "loop"
            | "match"
            | "mod"
            | "move"
            | "mut"
            | "pub"
            | "ref"
            | "return"
            | "self"
            | "Self"
            | "static"
            | "struct"
            | "super"
            | "trait"
            | "true"
            | "type"
            | "unsafe"
            | "use"
            | "where"
            | "while"
            | "async"
            | "await"
            | "dyn"
            | "abstract"
            | "become"
            | "box"
            | "do"
            | "final"
            | "gen"
            | "macro"
            | "override"
            | "priv"
            | "try"
            | "typeof"
            | "unsized"
            | "virtual"
            | "yield"
    )
}

/// Returns true for keywords that cannot be turned into raw identifiers.
///
/// `proc_macro2::Ident::new_raw` (and Rust's `r#` syntax) reject `self`,
/// `Self`, `crate`, and `super`, so these must be escaped with a trailing
/// underscore instead of being wrapped as raw identifiers.
fn is_non_raw_keyword(name: &str) -> bool {
    matches!(name, "crate" | "self" | "Self" | "super")
}

/// Safely creates an `Ident` from a string, returning a compile error if invalid.
///
/// Uses raw identifiers (`r#name`) for most Rust keywords to avoid panics, and
/// falls back to a trailing-underscore suffix for the keywords that cannot be
/// expressed as raw identifiers (`self`, `Self`, `crate`, `super`).
fn safe_format_ident(name: &str) -> Result<proc_macro2::Ident, TokenStream> {
    if let Err(e) = validate_rust_ident(name) {
        return Err(syn::Error::new(proc_macro2::Span::call_site(), e).to_compile_error());
    }
    if is_non_raw_keyword(name) {
        Ok(format_ident!("{}_", name))
    } else if is_rust_keyword(name) {
        Ok(proc_macro2::Ident::new_raw(
            name,
            proc_macro2::Span::call_site(),
        ))
    } else {
        Ok(format_ident!("{}", name))
    }
}

/// Generates the contract implementation.
pub(crate) fn generate_contract_impl(
    name: &Ident,
    abi: &MoveModuleABI,
    source_info: Option<&MoveSourceInfo>,
) -> TokenStream {
    let address = &abi.address;
    let module_name = &abi.name;

    // Generate struct definitions
    let structs = generate_structs(&abi.structs);

    // Generate entry functions (now instance methods)
    let entry_fns: Vec<_> = abi
        .exposed_functions
        .iter()
        .filter(|f| f.is_entry)
        .map(|f| generate_entry_function(f, module_name, source_info))
        .collect();

    // Generate view functions (now instance methods)
    let view_fns: Vec<_> = abi
        .exposed_functions
        .iter()
        .filter(|f| f.is_view)
        .map(|f| generate_view_function(f, module_name, source_info))
        .collect();

    // Constants
    let address_const = address.clone();
    let module_const = module_name.clone();

    quote! {
        /// Generated contract bindings for `#address_const::#module_const`.
        ///
        /// This struct provides type-safe methods for interacting with the contract.
        /// You can optionally override the deployment address when creating an instance.
        ///
        /// # Example
        ///
        /// ```rust,ignore
        /// // Use default address from ABI
        /// let contract = #name::new();
        ///
        /// // Override for different deployment address
        /// let contract = #name::with_address("0xabcd...");
        /// ```
        #[derive(Debug, Clone)]
        pub struct #name {
            address: Option<String>,
        }

        impl Default for #name {
            fn default() -> Self {
                Self::new()
            }
        }

        impl #name {
            /// The default address where this module is deployed (from ABI).
            pub const DEFAULT_ADDRESS: &'static str = #address_const;

            /// The module name.
            pub const MODULE: &'static str = #module_const;

            /// Create contract bindings using the default address from the ABI.
            pub fn new() -> Self {
                Self { address: None }
            }

            /// Create contract bindings with a custom deployment address.
            ///
            /// Use this when the contract is deployed at a different address
            /// than specified in the ABI (e.g., different networks).
            pub fn with_address(address: impl Into<String>) -> Self {
                Self { address: Some(address.into()) }
            }

            /// Returns the effective module address (override or default).
            pub fn address(&self) -> &str {
                self.address.as_deref().unwrap_or(Self::DEFAULT_ADDRESS)
            }

            /// Returns the full module ID (address::module).
            pub fn module_id(&self) -> String {
                format!("{}::{}", self.address(), Self::MODULE)
            }

            #(#entry_fns)*

            #(#view_fns)*
        }

        #structs
    }
}

/// Generates struct definitions.
fn generate_structs(structs: &[MoveStructDef]) -> TokenStream {
    let struct_defs: Vec<_> = structs
        .iter()
        .filter(|s| !s.is_native)
        .map(generate_struct)
        .collect();

    quote! {
        #(#struct_defs)*
    }
}

/// Generates a single struct definition.
fn generate_struct(struct_def: &MoveStructDef) -> TokenStream {
    let pascal_name = to_pascal_case(&struct_def.name);
    // SECURITY: Validate identifier before format_ident! to prevent panics on malformed ABI
    let name = match safe_format_ident(&pascal_name) {
        Ok(ident) => ident,
        Err(err) => return err,
    };
    let abilities = struct_def.abilities.join(", ");
    let doc = format!("Move struct with abilities: {abilities}");

    let fields: Vec<_> = struct_def
        .fields
        .iter()
        .map(|f| {
            let snake_name = to_snake_case(&f.name);
            // SECURITY: Validate field name before format_ident!
            let field_name = match safe_format_ident(&snake_name) {
                Ok(ident) => ident,
                Err(err) => return err,
            };
            let field_type = move_type_to_rust(&f.typ);
            // Accept the JSON form of the API, in which e.g. a `u64` is a string.
            quote! {
                #[serde(deserialize_with = "::aptos_sdk::types::move_json::deserialize")]
                pub #field_name: #field_type
            }
        })
        .collect();

    // Generate generic type params if any
    let type_params: Vec<_> = struct_def
        .generic_type_params
        .iter()
        .enumerate()
        .map(|(i, _)| format_ident!("T{}", i))
        .collect();

    if type_params.is_empty() {
        quote! {
            #[doc = #doc]
            #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
            pub struct #name {
                #(#fields),*
            }
        }
    } else {
        // Move generic parameters do not always map onto a Rust field (the
        // field types resolve to concrete Rust types), so without a marker the
        // generated `struct Name<T0, ..>` fails to compile with E0392
        // ("parameter is never used"). A skipped `PhantomData` field ties every
        // type parameter into the struct while staying invisible to serde/BCS.
        // A single parameter must not be wrapped in parentheses (`unused_parens`).
        let phantom_ty = if type_params.len() == 1 {
            let only = &type_params[0];
            quote! { ::core::marker::PhantomData<#only> }
        } else {
            quote! { ::core::marker::PhantomData<(#(#type_params),*)> }
        };
        quote! {
            #[doc = #doc]
            #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
            pub struct #name<#(#type_params),*> {
                #(#fields,)*
                #[serde(skip)]
                _phantom: #phantom_ty,
            }
        }
    }
}

/// Generates an entry function.
fn generate_entry_function(
    func: &MoveFunction,
    module: &str,
    source_info: Option<&MoveSourceInfo>,
) -> TokenStream {
    let snake_fn = to_snake_case(&func.name);
    // SECURITY: Validate function name before format_ident!
    let fn_name = match safe_format_ident(&snake_fn) {
        Ok(ident) => ident,
        Err(err) => return err,
    };
    let func_name_str = &func.name;

    // Get enriched param info
    let source_func = source_info.and_then(|s| s.functions.get(&func.name));

    // Filter out signer params and get names
    let params: Vec<_> = param_idents(func, source_func)
        .into_iter()
        .zip(&func.params)
        .filter(|(_, p)| !is_signer_param(p))
        .map(|(name, move_type)| (name, move_type_to_rust(move_type), move_type.clone()))
        .collect();

    // Build param list for function signature
    let param_defs: Vec<_> = params
        .iter()
        .map(|(name, rust_type, _)| {
            quote! { #name: #rust_type }
        })
        .collect();

    // Build BCS encoding for args.
    // Fully-qualified paths (`::aptos_sdk::...`) so the generated code compiles
    // in any downstream crate that depends only on `aptos-sdk`.
    let arg_encodings: Vec<_> = params
        .iter()
        .map(|(name, _, _)| {
            quote! {
                ::aptos_sdk::aptos_bcs::to_bytes(&#name)
                    .map_err(|e| ::aptos_sdk::error::AptosError::Bcs(e.to_string()))?
            }
        })
        .collect();

    // Type arguments
    let has_type_params = !func.generic_type_params.is_empty();
    let _type_param_names: Vec<_> = source_func
        .map(|f| f.type_param_names.clone())
        .unwrap_or_default();

    let type_args_param = if has_type_params {
        quote! { type_args: Vec<::aptos_sdk::types::TypeTag> }
    } else {
        quote! {}
    };

    let type_args_use = if has_type_params {
        quote! { type_args }
    } else {
        quote! { vec![] }
    };

    // Documentation
    let doc = source_func
        .and_then(|f| f.doc.as_ref())
        .map(|d| format!("{d}\n\n"))
        .unwrap_or_default();
    let full_doc = format!("{doc}Entry function: `{module}::{func_name_str}`");

    quote! {
        #[doc = #full_doc]
        pub fn #fn_name(&self, #(#param_defs,)* #type_args_param) -> ::aptos_sdk::error::AptosResult<::aptos_sdk::transaction::TransactionPayload> {
            let args = vec![
                #(#arg_encodings),*
            ];

            let function_id = format!("{}::{}::{}", self.address(), Self::MODULE, #func_name_str);
            let entry_fn = ::aptos_sdk::transaction::EntryFunction::from_function_id(
                &function_id,
                #type_args_use,
                args,
            )?;

            Ok(::aptos_sdk::transaction::TransactionPayload::EntryFunction(entry_fn))
        }
    }
}

/// Generates view functions (both BCS and JSON variants).
fn generate_view_function(
    func: &MoveFunction,
    module: &str,
    source_info: Option<&MoveSourceInfo>,
) -> TokenStream {
    let snake_fn = to_snake_case(&func.name);
    let view_name = format!("view_{snake_fn}");
    let view_json_name = format!("view_{snake_fn}_json");
    // SECURITY: Validate function names before format_ident!
    let fn_name = match safe_format_ident(&view_name) {
        Ok(ident) => ident,
        Err(err) => return err,
    };
    let fn_name_json = match safe_format_ident(&view_json_name) {
        Ok(ident) => ident,
        Err(err) => return err,
    };
    let func_name_str = &func.name;

    // Get enriched param info
    let source_func = source_info.and_then(|s| s.functions.get(&func.name));

    // View functions can have any params
    let params: Vec<_> = param_idents(func, source_func)
        .into_iter()
        .zip(&func.params)
        .map(|(name, move_type)| (name, move_type_to_rust(move_type), move_type.clone()))
        .collect();

    // Build param list for function signature
    let param_defs: Vec<_> = params
        .iter()
        .map(|(name, rust_type, _)| {
            quote! { #name: #rust_type }
        })
        .collect();

    // Build JSON encoding for args (for JSON variant)
    let arg_encodings_json: Vec<_> = params
        .iter()
        .map(|(name, _, move_type)| view_arg_encoding(&quote! { #name }, move_type, false))
        .collect();

    // Build BCS encoding for args (for BCS variant)
    let arg_encodings_bcs: Vec<_> = params
        .iter()
        .map(|(name, _, _)| {
            quote! {
                ::aptos_sdk::aptos_bcs::to_bytes(&#name)
                    .map_err(|e| ::aptos_sdk::error::AptosError::Bcs(e.to_string()))?
            }
        })
        .collect();

    // Type arguments
    let has_type_params = !func.generic_type_params.is_empty();

    let type_args_param = if has_type_params {
        quote! { type_args: Vec<String> }
    } else {
        quote! {}
    };

    let type_args_use = if has_type_params {
        quote! { type_args }
    } else {
        quote! { vec![] }
    };

    // Determine return type from the function's return values
    let return_type = if func.returns.is_empty() {
        quote! { () }
    } else if func.returns.len() == 1 {
        move_type_to_rust(&func.returns[0])
    } else {
        // Multiple return values become a tuple
        let types: Vec<_> = func.returns.iter().map(|t| move_type_to_rust(t)).collect();
        quote! { (#(#types),*) }
    };

    // Documentation
    let doc = source_func
        .and_then(|f| f.doc.as_ref())
        .map(|d| format!("{d}\n\n"))
        .unwrap_or_default();
    let full_doc_bcs = format!(
        "{doc}View function: `{module}::{func_name_str}` (BCS - recommended for type safety)"
    );
    let full_doc_json = format!(
        "{doc}View function: `{module}::{func_name_str}` (JSON - for debugging/compatibility)"
    );

    quote! {
        #[doc = #full_doc_bcs]
        pub async fn #fn_name(
            &self,
            aptos: &::aptos_sdk::Aptos,
            #(#param_defs,)*
            #type_args_param
        ) -> ::aptos_sdk::error::AptosResult<#return_type> {
            let args = vec![
                #(#arg_encodings_bcs),*
            ];

            let function_id = format!("{}::{}::{}", self.address(), Self::MODULE, #func_name_str);
            aptos.view_bcs(&function_id, #type_args_use, args).await
        }

        #[doc = #full_doc_json]
        pub async fn #fn_name_json(
            &self,
            aptos: &::aptos_sdk::Aptos,
            #(#param_defs,)*
            #type_args_param
        ) -> ::aptos_sdk::error::AptosResult<Vec<serde_json::Value>> {
            let args = vec![
                #(#arg_encodings_json),*
            ];

            let function_id = format!("{}::{}::{}", self.address(), Self::MODULE, #func_name_str);
            aptos.view(&function_id, #type_args_use, args).await
        }
    }
}

/// Generates an expression for the JSON form of a view function argument.
///
/// The API takes integers from `u64` up as strings and smaller ones as numbers. An
/// object is its address, except as part of another value (`nested`).
fn view_arg_encoding(value: &TokenStream, move_type: &str, nested: bool) -> TokenStream {
    let item = |inner| view_arg_encoding(&quote! { v }, inner, true);
    let (base, type_args) = split_type_args(move_type);
    match (base, type_args) {
        ("address" | "u64" | "u128", _) => {
            quote! { serde_json::json!(#value.to_string()) }
        }
        ("vector", Some("u8")) => {
            quote! { serde_json::json!(::aptos_sdk::const_hex::encode(&#value)) }
        }
        ("vector", Some(inner)) => {
            let item = item(inner);
            quote! { serde_json::Value::Array(#value.iter().map(|v| #item).collect()) }
        }
        (_, Some(inner)) if base.ends_with("::option::Option") => {
            let item = item(inner);
            quote! {
                serde_json::json!({ "vec": #value.iter().map(|v| #item).collect::<Vec<_>>() })
            }
        }
        _ if nested && base.ends_with("::object::Object") => {
            quote! { serde_json::json!({ "inner": #value.to_string() }) }
        }
        _ => quote! { serde_json::json!(#value) },
    }
}

/// Splits `0x1::m::S<A, B>` into `0x1::m::S` and `A, B`.
fn split_type_args(move_type: &str) -> (&str, Option<&str>) {
    match move_type.split_once('<') {
        Some((base, args)) => (base, args.strip_suffix('>')),
        None => (move_type, None),
    }
}

/// Returns a distinct identifier for every parameter of a function.
fn param_idents(
    func: &MoveFunction,
    source_func: Option<&crate::parser::MoveFunctionInfo>,
) -> Vec<Ident> {
    // Names that the generated functions use themselves.
    let mut used: HashSet<String> = ["aptos", "type_args"].map(String::from).into();
    func.params
        .iter()
        .enumerate()
        .map(|(i, move_type)| {
            let name = safe_ident(&get_param_name(i, move_type, source_func));
            let mut unique = name.clone();
            let mut n = 2;
            while !used.insert(unique.clone()) {
                unique = format!("{name}_{n}");
                n += 1;
            }
            format_ident!("{}", unique)
        })
        .collect()
}

/// Gets a parameter name from source info or generates one.
fn get_param_name(
    index: usize,
    move_type: &str,
    source_func: Option<&crate::parser::MoveFunctionInfo>,
) -> String {
    // Try to get from source
    if let Some(func) = source_func
        && let Some(name) = func.param_names.get(index)
        && name != "_"
    {
        return name.clone();
    }

    // Generate from type
    match move_type {
        "&signer" | "signer" => "account".to_string(),
        "address" => "addr".to_string(),
        "u8" | "u16" | "u32" | "u64" | "u128" | "u256" => "amount".to_string(),
        "bool" => "flag".to_string(),
        t if t.starts_with("vector<u8>") => "bytes".to_string(),
        t if t.starts_with("vector<") => "items".to_string(),
        t if t.contains("::string::String") => "name".to_string(),
        t if t.contains("::object::Object") => "object".to_string(),
        _ => format!("arg{index}"),
    }
}

/// Converts a Move type to a Rust type token.
fn move_type_to_rust(move_type: &str) -> TokenStream {
    match move_type {
        "bool" => quote! { bool },
        "u8" => quote! { u8 },
        "u16" => quote! { u16 },
        "u32" => quote! { u32 },
        "u64" => quote! { u64 },
        "u128" => quote! { u128 },
        // Move `u256` has no primitive Rust counterpart, so it maps to the SDK's
        // `MoveU256` value type, which round-trips correctly in both BCS (32-byte
        // little-endian, for entry-function arguments) and JSON (decimal string,
        // matching the Aptos API encoding).
        "u256" => quote! { ::aptos_sdk::transaction::MoveU256 },
        "address" | "&signer" | "signer" => quote! { ::aptos_sdk::types::AccountAddress },
        _ => {
            // Compare the type itself, not its arguments: `Option<String>` is no
            // `String`.
            let (base, type_args) = split_type_args(move_type);
            let inner = type_args.map(move_type_to_rust);
            match (base, inner) {
                ("vector", Some(inner)) => quote! { Vec<#inner> },
                (_, Some(inner)) if base.ends_with("::option::Option") => {
                    quote! { Option<#inner> }
                }
                _ if base.ends_with("::string::String") => quote! { String },
                (_, Some(_)) if base.ends_with("::object::Object") => {
                    quote! { ::aptos_sdk::types::AccountAddress }
                }
                _ => quote! { serde_json::Value },
            }
        }
    }
}

/// Checks if a parameter is a signer type.
fn is_signer_param(move_type: &str) -> bool {
    move_type == "&signer" || move_type == "signer"
}

/// Converts `snake_case` to `PascalCase`.
fn to_pascal_case(s: &str) -> String {
    let mut result = String::new();
    let mut capitalize_next = true;

    for c in s.chars() {
        if c == '_' || c == '-' || c == ' ' {
            capitalize_next = true;
        } else if capitalize_next {
            result.push(c.to_ascii_uppercase());
            capitalize_next = false;
        } else {
            result.push(c);
        }
    }

    result
}

/// Converts `PascalCase` to `snake_case`.
fn to_snake_case(s: &str) -> String {
    let mut result = String::new();

    for (i, c) in s.chars().enumerate() {
        if c.is_ascii_uppercase() {
            if i > 0 {
                result.push('_');
            }
            result.push(c.to_ascii_lowercase());
        } else {
            result.push(c);
        }
    }

    result
}

/// Makes an identifier safe for Rust.
///
/// The result is fed to `format_ident!`, which cannot build raw identifiers, so
/// every Rust keyword is escaped with a trailing underscore (`type` -> `type_`,
/// `self` -> `self_`) rather than a `r#` prefix. This also avoids panicking on
/// the keywords that cannot be raw identifiers at all (`self`, `crate`, ...).
fn safe_ident(name: &str) -> String {
    let snake = to_snake_case(name);
    if is_rust_keyword(&snake) {
        format!("{snake}_")
    } else {
        snake
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn safe_ident_suffixes_keywords() {
        // Non-raw-able keywords must be suffixed (never `r#`).
        assert_eq!(safe_ident("self"), "self_");
        assert_eq!(safe_ident("crate"), "crate_");
        assert_eq!(safe_ident("super"), "super_");
        assert_eq!(safe_ident("Self"), "self_");
        // Regular keywords are also suffixed (format_ident! cannot build raw idents).
        assert_eq!(safe_ident("type"), "type_");
        assert_eq!(safe_ident("move"), "move_");
        // Non-keywords pass through unchanged.
        assert_eq!(safe_ident("amount"), "amount");
    }

    #[test]
    fn safe_format_ident_never_panics_on_non_raw_keywords() {
        // These would panic in `Ident::new_raw`; they must be suffixed instead.
        for kw in ["self", "Self", "crate", "super"] {
            let ident = safe_format_ident(kw).expect("should not error");
            assert_eq!(ident.to_string(), format!("{kw}_"));
        }
        // A raw-able keyword becomes a raw identifier.
        let ident = safe_format_ident("type").expect("should not error");
        assert_eq!(ident.to_string(), "r#type");
    }

    fn parse_abi(json: &str) -> MoveModuleABI {
        serde_json::from_str(json).expect("valid ABI")
    }

    #[test]
    fn generated_contract_impl_is_valid_rust() {
        // Generic struct + u256 field/arg/return, previously uncompilable.
        let abi = parse_abi(
            r#"{
                "address": "0x1",
                "name": "test_mod",
                "exposed_functions": [
                    {"name": "deposit", "visibility": "public", "is_entry": true,
                     "is_view": false, "generic_type_params": [],
                     "params": ["&signer", "address", "u256"], "return": []},
                    {"name": "supply", "visibility": "public", "is_entry": false,
                     "is_view": true, "generic_type_params": [],
                     "params": [], "return": ["u256"]}
                ],
                "structs": [
                    {"name": "Coin", "is_native": false, "abilities": ["store"],
                     "generic_type_params": [{"constraints": []}],
                     "fields": [{"name": "value", "type": "u256"}]},
                    {"name": "Pair", "is_native": false, "abilities": ["store"],
                     "generic_type_params": [{"constraints": []}, {"constraints": []}],
                     "fields": [{"name": "amount", "type": "u64"}]}
                ]
            }"#,
        );

        let name = format_ident!("TestModule");
        let tokens = generate_contract_impl(&name, &abi, None);
        let code = tokens.to_string();

        // Must parse as valid Rust items.
        syn::parse2::<syn::File>(tokens)
            .unwrap_or_else(|e| panic!("generated code is not valid Rust: {e}\n---\n{code}"));

        // Generic structs are marked with PhantomData (fixes E0392).
        assert!(
            code.contains("PhantomData"),
            "expected PhantomData:\n{code}"
        );
        // u256 maps to the real `MoveU256` value type, not the nonexistent
        // `types::U256` the macro used to emit.
        assert!(
            !code.contains("types :: U256"),
            "u256 must not map to the nonexistent types::U256:\n{code}"
        );
        assert!(
            code.contains(":: aptos_sdk :: transaction :: MoveU256"),
            "u256 must map to MoveU256:\n{code}"
        );
        // BCS paths are fully qualified.
        assert!(
            code.contains(":: aptos_sdk :: aptos_bcs :: to_bytes"),
            "BCS calls must be fully qualified:\n{code}"
        );
    }
}
