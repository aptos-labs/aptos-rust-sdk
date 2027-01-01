//! Type mapping between Move and Rust types.

use std::collections::HashMap;

/// A Rust type representation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RustType {
    /// The full type path (e.g., "`Vec<u8>`", "`AccountAddress`").
    pub path: String,
    /// Whether this type requires BCS serialization as an argument.
    pub needs_bcs: bool,
    /// Whether this type is a reference.
    pub is_ref: bool,
    /// Documentation for this type.
    pub doc: Option<String>,
}

impl RustType {
    /// Creates a new Rust type.
    #[must_use]
    pub fn new(path: impl Into<String>) -> Self {
        Self {
            path: path.into(),
            needs_bcs: true,
            is_ref: false,
            doc: None,
        }
    }

    /// Creates a type that doesn't need BCS serialization.
    #[must_use]
    pub fn primitive(path: impl Into<String>) -> Self {
        Self {
            path: path.into(),
            needs_bcs: false,
            is_ref: false,
            doc: None,
        }
    }

    /// Creates a reference type.
    #[must_use]
    pub fn reference(mut self) -> Self {
        self.is_ref = true;
        self
    }

    /// Adds documentation.
    #[must_use]
    pub fn with_doc(mut self, doc: impl Into<String>) -> Self {
        self.doc = Some(doc.into());
        self
    }

    /// Returns the type as a function argument type.
    pub fn as_arg_type(&self) -> String {
        if self.is_ref {
            format!("&{}", self.path)
        } else {
            self.path.clone()
        }
    }

    /// Returns the type as a return type.
    pub fn as_return_type(&self) -> String {
        self.path.clone()
    }
}

/// Maps Move types to Rust types.
#[derive(Debug, Clone)]
pub struct MoveTypeMapper {
    /// Custom type mappings.
    custom_mappings: HashMap<String, RustType>,
    /// Structs that exist in the generated module: the Move type without type
    /// arguments, and the number of type parameters. If unset, every struct is
    /// assumed to exist.
    generated_structs: Option<HashMap<String, usize>>,
}

impl Default for MoveTypeMapper {
    fn default() -> Self {
        Self::new()
    }
}

impl MoveTypeMapper {
    /// Creates a new type mapper with default mappings.
    pub fn new() -> Self {
        Self {
            custom_mappings: HashMap::new(),
            generated_structs: None,
        }
    }

    /// Adds a custom type mapping.
    pub fn add_mapping(&mut self, move_type: impl Into<String>, rust_type: RustType) {
        self.custom_mappings.insert(move_type.into(), rust_type);
    }

    /// Limits struct types to the given ones. Others map to `serde_json::Value`, as
    /// there is no definition the generated code could refer to.
    pub(crate) fn set_generated_structs(&mut self, structs: HashMap<String, usize>) {
        self.generated_structs = Some(structs);
    }

    /// Maps a Move type string to a Rust type.
    pub fn map_type(&self, move_type: &str) -> RustType {
        // Check custom mappings first
        if let Some(rust_type) = self.custom_mappings.get(move_type) {
            return rust_type.clone();
        }

        // Handle primitive types
        match move_type {
            "bool" => RustType::primitive("bool"),
            "u8" => RustType::primitive("u8"),
            "u16" => RustType::primitive("u16"),
            "u32" => RustType::primitive("u32"),
            "u64" => RustType::primitive("u64"),
            "u128" => RustType::primitive("u128"),
            // Move `u256` has no primitive Rust counterpart, so it maps to the
            // SDK's `MoveU256` value type (imported from `aptos_sdk::transaction`),
            // which round-trips in both BCS (32-byte little-endian) and JSON
            // (decimal string, matching the Aptos API encoding).
            "u256" => RustType::new("MoveU256"),
            "address" => RustType::new("AccountAddress"),
            "signer" | "&signer" => RustType::new("AccountAddress")
                .with_doc("Signer address (automatically set to sender)"),
            _ => self.map_complex_type(move_type),
        }
    }

    /// Maps complex Move types (vectors, structs, etc.)
    fn map_complex_type(&self, move_type: &str) -> RustType {
        // Handle vector types
        if move_type.starts_with("vector<") && move_type.ends_with('>') {
            let inner = &move_type[7..move_type.len() - 1];
            let inner_type = self.map_type(inner);

            // Special case: `vector<u8>` -> `Vec<u8>` (bytes)
            if inner == "u8" {
                return RustType::new("Vec<u8>").with_doc("Bytes");
            }

            return RustType::new(format!("Vec<{}>", inner_type.path));
        }

        // Compare the type itself, not its arguments: `Option<String>` is no `String`.
        let (base, type_args) = split_type_args(move_type);

        // Handle Option types (0x1::option::Option<T>)
        if base.ends_with("::option::Option")
            && let Some(inner) = type_args
        {
            return RustType::new(format!("Option<{}>", self.map_type(inner).path));
        }

        // Handle String type
        if base.ends_with("::string::String") {
            return RustType::new("String");
        }

        // Handle Object types
        if base.ends_with("::object::Object") && type_args.is_some() {
            return RustType::new("AccountAddress").with_doc("Object address");
        }

        if let Some(structs) = &self.generated_structs {
            let Some(type_params) = structs.get(base) else {
                return RustType::new("serde_json::Value")
                    .with_doc(format!("Move type: {move_type}"));
            };
            if *type_params > 0 {
                // The type parameters are only markers in the generated structs.
                let name = to_pascal_case(base.rsplit("::").next().unwrap_or(base));
                let args = vec!["()"; *type_params].join(", ");
                return RustType::new(format!("{name}<{args}>"))
                    .with_doc(format!("Move type: {move_type}"));
            }
        }

        // Handle generic struct types (e.g., 0x1::coin::Coin<0x1::aptos_coin::AptosCoin>)
        if move_type.contains("::") {
            // Use rsplit to avoid collecting into Vec - we only need the last part
            let part_count = move_type.matches("::").count() + 1;
            if part_count >= 3 {
                // Get the base struct name (without generics) using rsplit
                if let Some(struct_name) = move_type.rsplit("::").next() {
                    let base_name = struct_name.split('<').next().unwrap_or(struct_name);

                    // Create a pascal case name
                    let rust_name = to_pascal_case(base_name);
                    return RustType::new(rust_name).with_doc(format!("Move type: {move_type}"));
                }
            }
        }

        // Default: use serde_json::Value for unknown types
        RustType::new("serde_json::Value").with_doc(format!("Unknown Move type: {move_type}"))
    }

    /// Maps a Move type to a BCS argument encoding expression.
    pub fn to_bcs_arg(&self, move_type: &str, var_name: &str) -> String {
        let rust_type = self.map_type(move_type);

        if !rust_type.needs_bcs {
            // Primitives that don't need special handling
            return format!(
                "::aptos_sdk::aptos_bcs::to_bytes(&{var_name}).map_err(|e| AptosError::Bcs(e.to_string()))?"
            );
        }

        // SECURITY: Use error propagation instead of .unwrap() to prevent
        // panics in generated code if BCS serialization fails.
        format!(
            "::aptos_sdk::aptos_bcs::to_bytes(&{var_name}).map_err(|e| AptosError::Bcs(e.to_string()))?"
        )
    }

    /// Determines if a parameter should be excluded from the function signature.
    /// (e.g., &signer is always the sender)
    pub fn is_signer_param(&self, move_type: &str) -> bool {
        move_type == "&signer" || move_type == "signer"
    }
}

/// Splits `0x1::m::S<A, B>` into `0x1::m::S` and `A, B`.
pub(crate) fn split_type_args(move_type: &str) -> (&str, Option<&str>) {
    match move_type.split_once('<') {
        Some((base, args)) => (base, args.strip_suffix('>')),
        None => (move_type, None),
    }
}

/// Converts a `snake_case` or other string to `PascalCase`.
pub fn to_pascal_case(s: &str) -> String {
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

/// Converts a `PascalCase` or other string to `snake_case`.
pub fn to_snake_case(s: &str) -> String {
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_primitive_mapping() {
        let mapper = MoveTypeMapper::new();

        assert_eq!(mapper.map_type("bool").path, "bool");
        assert_eq!(mapper.map_type("u8").path, "u8");
        assert_eq!(mapper.map_type("u64").path, "u64");
        assert_eq!(mapper.map_type("u128").path, "u128");
        assert_eq!(mapper.map_type("address").path, "AccountAddress");
    }

    #[test]
    fn test_vector_mapping() {
        let mapper = MoveTypeMapper::new();

        assert_eq!(mapper.map_type("vector<u8>").path, "Vec<u8>");
        assert_eq!(
            mapper.map_type("vector<address>").path,
            "Vec<AccountAddress>"
        );
        assert_eq!(mapper.map_type("vector<u64>").path, "Vec<u64>");
    }

    #[test]
    fn test_string_mapping() {
        let mapper = MoveTypeMapper::new();

        assert_eq!(mapper.map_type("0x1::string::String").path, "String");
    }

    #[test]
    fn test_to_pascal_case() {
        assert_eq!(to_pascal_case("hello_world"), "HelloWorld");
        assert_eq!(to_pascal_case("coin"), "Coin");
        assert_eq!(to_pascal_case("aptos_coin"), "AptosCoin");
    }

    #[test]
    fn test_to_snake_case() {
        assert_eq!(to_snake_case("HelloWorld"), "hello_world");
        assert_eq!(to_snake_case("Coin"), "coin");
        assert_eq!(to_snake_case("AptosCoin"), "aptos_coin");
    }

    #[test]
    fn test_rust_type_new() {
        let rt = RustType::new("MyType");
        assert_eq!(rt.path, "MyType");
        assert!(rt.needs_bcs);
        assert!(!rt.is_ref);
        assert!(rt.doc.is_none());
    }

    #[test]
    fn test_rust_type_primitive() {
        let rt = RustType::primitive("u64");
        assert_eq!(rt.path, "u64");
        assert!(!rt.needs_bcs);
    }

    #[test]
    fn test_rust_type_reference() {
        let rt = RustType::new("MyType").reference();
        assert!(rt.is_ref);
        assert_eq!(rt.as_arg_type(), "&MyType");
    }

    #[test]
    fn test_rust_type_with_doc() {
        let rt = RustType::new("MyType").with_doc("My documentation");
        assert_eq!(rt.doc, Some("My documentation".to_string()));
    }

    #[test]
    fn test_rust_type_as_return_type() {
        let rt = RustType::new("MyType").reference();
        assert_eq!(rt.as_return_type(), "MyType"); // References don't affect return type
    }

    #[test]
    fn test_mapper_default() {
        let mapper = MoveTypeMapper::default();
        assert_eq!(mapper.map_type("bool").path, "bool");
    }

    #[test]
    fn test_mapper_custom_mapping() {
        let mut mapper = MoveTypeMapper::new();
        mapper.add_mapping("MyCustomType", RustType::new("CustomRustType"));
        assert_eq!(mapper.map_type("MyCustomType").path, "CustomRustType");
    }

    #[test]
    fn test_mapper_u256() {
        // Move u256 has no primitive Rust counterpart, so it maps to the SDK's
        // `MoveU256` value type, which round-trips in both BCS and JSON.
        let mapper = MoveTypeMapper::new();
        assert_eq!(mapper.map_type("u256").path, "MoveU256");
    }

    #[test]
    fn test_mapper_signer() {
        let mapper = MoveTypeMapper::new();
        assert_eq!(mapper.map_type("&signer").path, "AccountAddress");
        assert_eq!(mapper.map_type("signer").path, "AccountAddress");
    }

    #[test]
    fn test_mapper_nested_vector() {
        let mapper = MoveTypeMapper::new();
        let result = mapper.map_type("vector<vector<u8>>");
        assert_eq!(result.path, "Vec<Vec<u8>>");
    }

    #[test]
    fn test_mapper_option_type() {
        let mapper = MoveTypeMapper::new();
        let result = mapper.map_type("0x1::option::Option<u64>");
        assert_eq!(result.path, "Option<u64>");
    }

    #[test]
    fn test_mapper_looks_at_the_outer_type() {
        let mapper = MoveTypeMapper::new();
        for (move_type, rust_type) in [
            ("0x1::option::Option<0x1::string::String>", "Option<String>"),
            (
                "0x1::option::Option<0x1::object::Object<0x1::coin::Coin>>",
                "Option<AccountAddress>",
            ),
            (
                "vector<0x1::option::Option<vector<u8>>>",
                "Vec<Option<Vec<u8>>>",
            ),
            (
                "0x1::object::Object<0x1::option::Option<u64>>",
                "AccountAddress",
            ),
        ] {
            assert_eq!(mapper.map_type(move_type).path, rust_type);
        }
    }

    #[test]
    fn test_mapper_object_type() {
        let mapper = MoveTypeMapper::new();
        let result = mapper.map_type("0x1::object::Object<Token>");
        assert_eq!(result.path, "AccountAddress");
    }

    #[test]
    fn test_mapper_unknown_struct() {
        let mapper = MoveTypeMapper::new();
        let result = mapper.map_type("0x1::module::SomeStruct");
        assert!(result.doc.is_some());
    }

    #[test]
    fn test_mapper_unknown_type() {
        let mapper = MoveTypeMapper::new();
        let result = mapper.map_type("some_completely_unknown_thing");
        assert_eq!(result.path, "serde_json::Value");
    }

    #[test]
    fn test_to_bcs_arg_address() {
        let mapper = MoveTypeMapper::new();
        let result = mapper.to_bcs_arg("address", "my_addr");
        assert!(result.contains("aptos_bcs::to_bytes"));
        assert!(result.contains("my_addr"));
    }

    #[test]
    fn test_to_bcs_arg_vector_u8() {
        let mapper = MoveTypeMapper::new();
        let result = mapper.to_bcs_arg("vector<u8>", "my_bytes");
        assert!(result.contains("aptos_bcs::to_bytes"));
    }

    #[test]
    fn test_to_bcs_arg_vector_other() {
        let mapper = MoveTypeMapper::new();
        let result = mapper.to_bcs_arg("vector<u64>", "my_vec");
        assert!(result.contains("aptos_bcs::to_bytes"));
    }

    #[test]
    fn test_to_bcs_arg_string() {
        let mapper = MoveTypeMapper::new();
        let result = mapper.to_bcs_arg("0x1::string::String", "my_string");
        assert!(result.contains("aptos_bcs::to_bytes"));
    }

    #[test]
    fn test_to_bcs_arg_other_string() {
        let mapper = MoveTypeMapper::new();
        let result = mapper.to_bcs_arg("0xabc::my_module::string::String", "s");
        assert!(result.contains("aptos_bcs::to_bytes"));
    }

    #[test]
    fn test_is_signer_param() {
        let mapper = MoveTypeMapper::new();
        assert!(mapper.is_signer_param("&signer"));
        assert!(mapper.is_signer_param("signer"));
        assert!(!mapper.is_signer_param("address"));
        assert!(!mapper.is_signer_param("u64"));
    }

    #[test]
    fn test_to_pascal_case_with_spaces() {
        assert_eq!(to_pascal_case("hello world"), "HelloWorld");
    }

    #[test]
    fn test_to_pascal_case_with_dashes() {
        assert_eq!(to_pascal_case("hello-world"), "HelloWorld");
    }

    #[test]
    fn test_to_snake_case_single_word() {
        assert_eq!(to_snake_case("hello"), "hello");
    }

    #[test]
    fn test_to_snake_case_already_lowercase() {
        assert_eq!(to_snake_case("helloworld"), "helloworld");
    }
}
