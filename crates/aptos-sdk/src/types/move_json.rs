//! Reading Move values in the JSON form of the Aptos REST API.
//!
//! The API represents some Move types differently from what `serde` expects of the
//! matching Rust types:
//!
//! | Move | Rust | JSON |
//! |---|---|---|
//! | `u64`, `u128`, `u256` | `u64`, `u128`, ... | `"42"` |
//! | `vector<u8>` | `Vec<u8>` | `"0x0102"` |
//! | `0x1::option::Option<T>` | `Option<T>` | `{"vec": []}` or `{"vec": [value]}` |
//! | `0x1::object::Object<T>` | `AccountAddress` | `{"inner": "0x1"}` |
//!
//! [`from_value`] accepts both forms at any depth. Generated contract bindings use
//! [`deserialize`] on the fields of their structs, so that events and resources from
//! the API can be read into them.
//!
//! ```rust
//! use aptos_sdk::types::move_json;
//!
//! #[derive(serde::Deserialize)]
//! struct Deposit {
//!     #[serde(deserialize_with = "move_json::deserialize")]
//!     amount: u64,
//! }
//!
//! let deposit: Deposit = serde_json::from_str(r#"{"amount": "42"}"#).unwrap();
//! assert_eq!(deposit.amount, 42);
//! ```

use serde::de::value::{MapDeserializer, SeqDeserializer};
use serde::de::{DeserializeOwned, Error as _, IntoDeserializer, Visitor};
use serde::{Deserialize, Deserializer};
use serde_json::{Error, Value};

/// Converts a JSON value from the Aptos REST API into `T`.
///
/// # Errors
///
/// Returns an error if the value does not have the shape of `T`.
pub fn from_value<T: DeserializeOwned>(value: Value) -> Result<T, Error> {
    T::deserialize(MoveJson(value))
}

/// Deserializes a struct field like [`from_value`], for use with
/// `#[serde(deserialize_with = "...")]`. Binary formats such as BCS are unaffected.
///
/// # Errors
///
/// Returns an error if the value does not have the shape of `T`.
pub fn deserialize<'de, T, D>(deserializer: D) -> Result<T, D::Error>
where
    T: DeserializeOwned,
    D: Deserializer<'de>,
{
    if !deserializer.is_human_readable() {
        return T::deserialize(deserializer);
    }
    from_value(Value::deserialize(deserializer)?).map_err(D::Error::custom)
}

struct MoveJson(Value);

impl IntoDeserializer<'_, Error> for MoveJson {
    type Deserializer = Self;

    fn into_deserializer(self) -> Self {
        self
    }
}

/// Integers may be decimal strings.
macro_rules! deserialize_integers {
    ($($method:ident => $visit:ident($ty:ty),)*) => {$(
        fn $method<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Error> {
            match &self.0 {
                Value::String(s) => visitor.$visit(s.parse::<$ty>().map_err(Error::custom)?),
                _ => self.0.$method(visitor),
            }
        }
    )*};
}

impl<'de> Deserializer<'de> for MoveJson {
    type Error = Error;

    fn deserialize_any<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Error> {
        match self.0 {
            Value::Array(items) => {
                visitor.visit_seq(SeqDeserializer::new(items.into_iter().map(MoveJson)))
            }
            Value::Object(fields) => visitor.visit_map(MapDeserializer::new(
                fields
                    .into_iter()
                    .map(|(name, value)| (name, MoveJson(value))),
            )),
            value => value.deserialize_any(visitor),
        }
    }

    deserialize_integers! {
        deserialize_u8 => visit_u8(u8),
        deserialize_u16 => visit_u16(u16),
        deserialize_u32 => visit_u32(u32),
        deserialize_u64 => visit_u64(u64),
        deserialize_u128 => visit_u128(u128),
        deserialize_i8 => visit_i8(i8),
        deserialize_i16 => visit_i16(i16),
        deserialize_i32 => visit_i32(i32),
        deserialize_i64 => visit_i64(i64),
        deserialize_i128 => visit_i128(i128),
    }

    /// Sequences of bytes may be hex strings.
    fn deserialize_seq<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Error> {
        match &self.0 {
            Value::String(hex) => {
                let bytes = const_hex::decode(hex).map_err(Error::custom)?;
                visitor.visit_seq(SeqDeserializer::new(bytes.into_iter()))
            }
            _ => self.deserialize_any(visitor),
        }
    }

    fn deserialize_option<V: Visitor<'de>>(mut self, visitor: V) -> Result<V::Value, Error> {
        if self.0.is_null() {
            return visitor.visit_none();
        }
        if let Value::Object(fields) = &mut self.0
            && fields.len() == 1
            && let Some(Value::Array(items)) = fields.get_mut("vec")
            && items.len() <= 1
        {
            return match items.pop() {
                Some(value) => visitor.visit_some(Self(value)),
                None => visitor.visit_none(),
            };
        }
        visitor.visit_some(self)
    }

    /// Addresses are read as strings, and objects are a struct around one.
    fn deserialize_str<V: Visitor<'de>>(mut self, visitor: V) -> Result<V::Value, Error> {
        if let Value::Object(fields) = &mut self.0
            && fields.len() == 1
            && let Some(inner) = fields.get_mut("inner")
        {
            return inner.take().deserialize_str(visitor);
        }
        self.0.deserialize_str(visitor)
    }

    fn deserialize_string<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Error> {
        self.deserialize_str(visitor)
    }

    fn deserialize_newtype_struct<V: Visitor<'de>>(
        self,
        _name: &'static str,
        visitor: V,
    ) -> Result<V::Value, Error> {
        visitor.visit_newtype_struct(self)
    }

    fn deserialize_enum<V: Visitor<'de>>(
        self,
        name: &'static str,
        variants: &'static [&'static str],
        visitor: V,
    ) -> Result<V::Value, Error> {
        self.0.deserialize_enum(name, variants, visitor)
    }

    serde::forward_to_deserialize_any! {
        bool f32 f64 char bytes byte_buf unit unit_struct tuple tuple_struct map struct
        identifier ignored_any
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::transaction::MoveU256;
    use crate::types::AccountAddress;
    use serde::Serialize;
    use serde_json::json;

    #[derive(Debug, PartialEq, Serialize, Deserialize)]
    struct Inner {
        #[serde(deserialize_with = "deserialize")]
        value: u64,
    }

    #[derive(Debug, PartialEq, Serialize, Deserialize)]
    struct Outer {
        #[serde(deserialize_with = "deserialize")]
        small: u8,
        #[serde(deserialize_with = "deserialize")]
        big: u128,
        #[serde(deserialize_with = "deserialize")]
        huge: MoveU256,
        #[serde(deserialize_with = "deserialize")]
        amounts: Vec<u64>,
        #[serde(deserialize_with = "deserialize")]
        bytes: Vec<Vec<u8>>,
        #[serde(deserialize_with = "deserialize")]
        some: Option<String>,
        #[serde(deserialize_with = "deserialize")]
        none: Option<u64>,
        #[serde(deserialize_with = "deserialize")]
        object: AccountAddress,
        #[serde(deserialize_with = "deserialize")]
        owner: AccountAddress,
        #[serde(deserialize_with = "deserialize")]
        inner: Vec<Inner>,
    }

    fn outer() -> Outer {
        Outer {
            small: 7,
            big: u128::MAX,
            huge: MoveU256::from_u128(9),
            amounts: vec![1, u64::MAX],
            bytes: vec![vec![1, 2], vec![]],
            some: Some("hi".into()),
            none: None,
            object: AccountAddress::ONE,
            owner: AccountAddress::ONE,
            inner: vec![Inner { value: 5 }],
        }
    }

    #[test]
    fn test_reads_api_json() {
        let value = json!({
            "small": 7,
            "big": u128::MAX.to_string(),
            "huge": "9",
            "amounts": ["1", "18446744073709551615"],
            "bytes": ["0x0102", "0x"],
            "some": {"vec": ["hi"]},
            "none": {"vec": []},
            "object": {"inner": "0x1"},
            "owner": "0x1",
            "inner": [{"value": "5"}],
        });
        assert_eq!(
            serde_json::from_value::<Outer>(value.clone()).unwrap(),
            outer()
        );
        assert_eq!(
            serde_json::from_str::<Outer>(&value.to_string()).unwrap(),
            outer()
        );
    }

    #[test]
    fn test_reads_what_serde_writes() {
        let value = serde_json::to_value(outer()).unwrap();
        assert_eq!(serde_json::from_value::<Outer>(value).unwrap(), outer());

        let bytes = aptos_bcs::to_bytes(&outer()).unwrap();
        assert_eq!(aptos_bcs::from_bytes::<Outer>(&bytes).unwrap(), outer());
    }

    #[test]
    fn test_keeps_untyped_values() {
        let value = json!({"a": ["1", {"vec": []}, null, 2], "b": {"inner": "0x1"}});
        assert_eq!(from_value::<Value>(value.clone()).unwrap(), value);
    }

    #[test]
    fn test_rejects_wrong_values() {
        assert!(from_value::<u64>(json!("-1")).is_err());
        assert!(from_value::<u8>(json!("256")).is_err());
        assert!(from_value::<u64>(json!("x")).is_err());
        assert!(from_value::<Vec<u8>>(json!("0xzz")).is_err());
        assert!(from_value::<AccountAddress>(json!({"outer": "0x1"})).is_err());
    }
}
