//! Native schemas for capability inputs and structured outputs.
//!
//! The model is deliberately small and maps directly to the JSON Schema shapes
//! required by protocol adapters without making `serde_json` part of the core
//! public trait surface. It is the one schema model for tool parameters: the
//! MCP surface, input validation and plan validation all read it
//! (`docs/adr/0003-one-schema-model.md`). With the `serde` feature,
//! `ValueSchema::to_json_schema` renders it as JSON Schema.
//!
//! ```
//! use forensic_rs::capabilities::{CapabilityValue, ValueSchema, ValueType};
//!
//! let schema: ValueSchema = ValueSchema::object()
//!     .property(
//!         "severity",
//!         ValueSchema::Type(ValueType::Text)
//!             .description("Lowest severity to report")
//!             .one_of(["low", "medium", "high"].map(CapabilityValue::from))
//!             .default_value(CapabilityValue::from("medium")),
//!     )
//!     .property(
//!         "limit",
//!         ValueSchema::Type(ValueType::Integer).minimum(1.0).maximum(10_000.0),
//!     )
//!     .into();
//! # let _ = schema;
//! ```

use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet};

use super::value::CapabilityValue;

/// The scalar or container type accepted by a [`ValueSchema`].
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ValueType {
    Null,
    Boolean,
    Integer,
    Number,
    Text,
    Timestamp,
    Bytes,
    Array,
    Object,
}

/// Schema for a capability value.
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[derive(Debug, Clone, PartialEq, Default)]
pub enum ValueSchema {
    /// Accepts any value.
    #[default]
    Any,
    /// Accepts a concrete scalar or container value type.
    Type(ValueType),
    /// Accepts an array whose items match `items`.
    Array { items: Box<ValueSchema> },
    /// Accepts an object with declared properties.
    Object(ObjectSchema),
    /// A schema with documentation, a default, and constraints on the values
    /// it accepts. Built with [`ValueSchema::description`],
    /// [`ValueSchema::default_value`], [`ValueSchema::one_of`],
    /// [`ValueSchema::minimum`] and [`ValueSchema::maximum`].
    Constrained(Box<Constrained>),
}

/// Documentation and value constraints layered over a [`ValueSchema`].
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[derive(Debug, Clone, PartialEq, Default)]
pub struct Constrained {
    /// The schema a value must match first.
    pub schema: ValueSchema,
    /// What the value means, for a human or a model choosing it.
    pub description: Option<String>,
    /// The value a caller gets when it leaves the property out. Advisory:
    /// validation does not fill it in.
    pub default: Option<CapabilityValue>,
    /// The only values accepted. Empty means no restriction. Integers compare
    /// by value, so `U64(3)` matches an allowed `I64(3)`.
    pub allowed: Vec<CapabilityValue>,
    /// Inclusive lower bound, checked on numeric values only.
    pub minimum: Option<f64>,
    /// Inclusive upper bound, checked on numeric values only.
    pub maximum: Option<f64>,
}

impl ValueSchema {
    /// Start building an object schema. Convert it into `ValueSchema` after
    /// declaring the allowed properties.
    pub fn object() -> ObjectSchema {
        ObjectSchema::default()
    }

    pub fn array(items: ValueSchema) -> Self {
        Self::Array {
            items: Box::new(items),
        }
    }

    /// Document what this value means.
    pub fn description(self, text: impl Into<String>) -> Self {
        self.constrain(|c| c.description = Some(text.into()))
    }

    /// Declare the value a caller gets when it leaves this one out.
    pub fn default_value(self, value: CapabilityValue) -> Self {
        self.constrain(|c| c.default = Some(value))
    }

    /// Accept only these values.
    pub fn one_of(self, values: impl IntoIterator<Item = CapabilityValue>) -> Self {
        self.constrain(|c| c.allowed.extend(values))
    }

    /// Reject numbers below `bound` (inclusive bound).
    pub fn minimum(self, bound: f64) -> Self {
        self.constrain(|c| c.minimum = Some(bound))
    }

    /// Reject numbers above `bound` (inclusive bound).
    pub fn maximum(self, bound: f64) -> Self {
        self.constrain(|c| c.maximum = Some(bound))
    }

    /// The constraints on this schema, if it has any.
    pub fn constraints(&self) -> Option<&Constrained> {
        match self {
            Self::Constrained(constrained) => Some(constrained),
            _ => None,
        }
    }

    fn constrain(self, apply: impl FnOnce(&mut Constrained)) -> Self {
        let mut constrained = match self {
            Self::Constrained(constrained) => constrained,
            schema => Box::new(Constrained {
                schema,
                ..Constrained::default()
            }),
        };
        apply(&mut constrained);
        Self::Constrained(constrained)
    }

    /// Validate a value and return a stable path-oriented failure message.
    pub fn validate(&self, value: &CapabilityValue) -> Result<(), String> {
        self.validate_at(value, "$")
    }

    fn validate_at(&self, value: &CapabilityValue, path: &str) -> Result<(), String> {
        match self {
            Self::Any => Ok(()),
            Self::Type(expected) if expected.matches(value) => Ok(()),
            Self::Type(expected) => Err(format!(
                "{} must be {}, received {}",
                path,
                expected.name(),
                value.type_name()
            )),
            Self::Array { items } => match value {
                CapabilityValue::Array(values) => {
                    for (index, item) in values.iter().enumerate() {
                        items.validate_at(item, &format!("{}[{}]", path, index))?;
                    }
                    Ok(())
                }
                _ => Err(format!(
                    "{} must be array, received {}",
                    path,
                    value.type_name()
                )),
            },
            Self::Object(schema) => schema.validate_at(value, path),
            Self::Constrained(constrained) => constrained.validate_at(value, path),
        }
    }
}

impl Constrained {
    fn validate_at(&self, value: &CapabilityValue, path: &str) -> Result<(), String> {
        self.schema.validate_at(value, path)?;
        if !self.allowed.is_empty() && !self.allowed.iter().any(|a| same_value(a, value)) {
            let allowed: Vec<String> = self.allowed.iter().map(render).collect();
            return Err(format!(
                "{} must be one of [{}], received {}",
                path,
                allowed.join(", "),
                render(value)
            ));
        }
        if let Some(minimum) = self.minimum
            && numeric_cmp(value, minimum) == Some(Ordering::Less)
        {
            return Err(format!(
                "{} must be >= {}, received {}",
                path,
                minimum,
                render(value)
            ));
        }
        if let Some(maximum) = self.maximum
            && numeric_cmp(value, maximum) == Some(Ordering::Greater)
        {
            return Err(format!(
                "{} must be <= {}, received {}",
                path,
                maximum,
                render(value)
            ));
        }
        Ok(())
    }
}

fn as_integer(value: &CapabilityValue) -> Option<i128> {
    match value {
        CapabilityValue::I64(v) => Some(i128::from(*v)),
        CapabilityValue::U64(v) => Some(i128::from(*v)),
        _ => None,
    }
}

fn same_value(a: &CapabilityValue, b: &CapabilityValue) -> bool {
    match (as_integer(a), as_integer(b)) {
        (Some(a), Some(b)) => a == b,
        _ => a == b,
    }
}

/// How `value` compares to `bound`, or `None` when it is not a number.
/// Integers compare exactly against an integral bound, without going through
/// `f64`, so a bound near `u64::MAX` is not rounded.
fn numeric_cmp(value: &CapabilityValue, bound: f64) -> Option<Ordering> {
    if let Some(integer) = as_integer(value) {
        if bound.fract() == 0.0 && bound.abs() < 1e38 {
            return Some(integer.cmp(&(bound as i128)));
        }
        return (integer as f64).partial_cmp(&bound);
    }
    match value {
        CapabilityValue::F64(v) => v.partial_cmp(&bound),
        _ => None,
    }
}

/// A short rendering of a value for an error message.
fn render(value: &CapabilityValue) -> String {
    match value {
        CapabilityValue::Null => "null".to_string(),
        CapabilityValue::Bool(v) => v.to_string(),
        CapabilityValue::I64(v) => v.to_string(),
        CapabilityValue::U64(v) => v.to_string(),
        CapabilityValue::F64(v) => v.to_string(),
        CapabilityValue::Text(v) => format!("{:?}", v.as_ref()),
        other => other.type_name().to_string(),
    }
}

impl From<ObjectSchema> for ValueSchema {
    fn from(schema: ObjectSchema) -> Self {
        Self::Object(schema)
    }
}

impl ValueType {
    fn matches(self, value: &CapabilityValue) -> bool {
        matches!(
            (self, value),
            (Self::Null, CapabilityValue::Null)
                | (Self::Boolean, CapabilityValue::Bool(_))
                | (
                    Self::Integer,
                    CapabilityValue::I64(_) | CapabilityValue::U64(_)
                )
                | (
                    Self::Number,
                    CapabilityValue::I64(_) | CapabilityValue::U64(_) | CapabilityValue::F64(_)
                )
                | (Self::Text, CapabilityValue::Text(_))
                | (Self::Timestamp, CapabilityValue::Timestamp(_))
                | (Self::Bytes, CapabilityValue::Bytes(_))
                | (Self::Array, CapabilityValue::Array(_))
                | (Self::Object, CapabilityValue::Object(_))
        )
    }

    fn name(self) -> &'static str {
        match self {
            Self::Null => "null",
            Self::Boolean => "boolean",
            Self::Integer => "integer",
            Self::Number => "number",
            Self::Text => "text",
            Self::Timestamp => "timestamp",
            Self::Bytes => "bytes",
            Self::Array => "array",
            Self::Object => "object",
        }
    }
}

/// Object-property rules for a [`ValueSchema::Object`].
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[derive(Debug, Clone, PartialEq, Default)]
pub struct ObjectSchema {
    properties: BTreeMap<String, ValueSchema>,
    required: BTreeSet<String>,
    allow_additional_properties: bool,
}

impl ObjectSchema {
    pub fn property(mut self, name: impl Into<String>, schema: ValueSchema) -> Self {
        self.properties.insert(name.into(), schema);
        self
    }

    pub fn required(mut self, name: impl Into<String>) -> Self {
        self.required.insert(name.into());
        self
    }

    pub fn allow_additional_properties(mut self) -> Self {
        self.allow_additional_properties = true;
        self
    }

    /// The declared properties, sorted by name.
    pub fn properties(&self) -> &BTreeMap<String, ValueSchema> {
        &self.properties
    }

    /// The names of the properties a value must have.
    pub fn required_properties(&self) -> &BTreeSet<String> {
        &self.required
    }

    /// Whether properties beyond the declared ones are accepted.
    pub fn allows_additional_properties(&self) -> bool {
        self.allow_additional_properties
    }

    fn validate_at(&self, value: &CapabilityValue, path: &str) -> Result<(), String> {
        let CapabilityValue::Object(values) = value else {
            return Err(format!(
                "{} must be object, received {}",
                path,
                value.type_name()
            ));
        };
        for name in &self.required {
            if !values.contains_key(name.as_str()) {
                return Err(format!("{}.{} is required", path, name));
            }
        }
        for (name, value) in values {
            let property_path = format!("{}.{}", path, name);
            match self.properties.get(name.as_ref()) {
                Some(schema) => schema.validate_at(value, &property_path)?,
                None if !self.allow_additional_properties => {
                    return Err(format!("{} is not allowed", property_path));
                }
                None => {}
            }
        }
        Ok(())
    }
}

#[cfg(feature = "serde")]
pub use json_schema::BytesEncoding;

#[cfg(feature = "serde")]
mod json_schema {
    use serde_json::{Map, Value, json};

    use super::*;

    /// How an adapter carries [`ValueType::Bytes`] as JSON text. The core has no
    /// wire format of its own, so the adapter that encodes the bytes says which.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum BytesEncoding {
        /// Lowercase hex, the form `Field::Bytes` serializes to.
        Base16,
        /// Standard base64 (RFC 4648).
        Base64,
    }

    impl BytesEncoding {
        fn content_encoding(self) -> &'static str {
            match self {
                Self::Base16 => "base16",
                Self::Base64 => "base64",
            }
        }
    }

    impl ValueSchema {
        /// This schema as a JSON Schema object, for protocol adapters such as an
        /// MCP server's `inputSchema`.
        ///
        /// Timestamps are `{"type": "string", "format": "date-time"}` and bytes a
        /// string with the `contentEncoding` the adapter uses (`bytes`): an adapter
        /// carries both as text. A `default` or allowed value that has no JSON form
        /// of its own (a timestamp or bytes) is left out of the JSON Schema; it is
        /// still enforced by [`ValueSchema::validate`].
        pub fn to_json_schema(&self, bytes: BytesEncoding) -> Value {
            match self {
                Self::Any => json!({}),
                Self::Type(value_type) => type_schema(*value_type, bytes),
                Self::Array { items } => {
                    json!({ "type": "array", "items": items.to_json_schema(bytes) })
                }
                Self::Object(object) => {
                    let properties: Map<String, Value> = object
                        .properties()
                        .iter()
                        .map(|(name, schema)| (name.clone(), schema.to_json_schema(bytes)))
                        .collect();
                    json!({
                        "type": "object",
                        "properties": properties,
                        "required": object.required_properties().iter().collect::<Vec<_>>(),
                        "additionalProperties": object.allows_additional_properties(),
                    })
                }
                Self::Constrained(constrained) => {
                    let mut schema = constrained.schema.to_json_schema(bytes);
                    let Value::Object(map) = &mut schema else {
                        return schema;
                    };
                    if let Some(description) = &constrained.description {
                        map.insert("description".into(), json!(description));
                    }
                    if let Some(default) = constrained.default.as_ref().and_then(to_json) {
                        map.insert("default".into(), default);
                    }
                    let allowed: Vec<Value> =
                        constrained.allowed.iter().filter_map(to_json).collect();
                    if !allowed.is_empty() {
                        map.insert("enum".into(), Value::Array(allowed));
                    }
                    if let Some(minimum) = constrained.minimum {
                        map.insert("minimum".into(), json!(minimum));
                    }
                    if let Some(maximum) = constrained.maximum {
                        map.insert("maximum".into(), json!(maximum));
                    }
                    schema
                }
            }
        }
    }

    fn type_schema(value_type: ValueType, bytes: BytesEncoding) -> Value {
        match value_type {
            ValueType::Null => json!({ "type": "null" }),
            ValueType::Boolean => json!({ "type": "boolean" }),
            ValueType::Integer => json!({ "type": "integer" }),
            ValueType::Number => json!({ "type": "number" }),
            ValueType::Text => json!({ "type": "string" }),
            ValueType::Timestamp => json!({ "type": "string", "format": "date-time" }),
            ValueType::Bytes => {
                json!({ "type": "string", "contentEncoding": bytes.content_encoding() })
            }
            ValueType::Array => json!({ "type": "array" }),
            ValueType::Object => json!({ "type": "object" }),
        }
    }

    /// The JSON form of a value that has one; `None` for timestamps and bytes.
    fn to_json(value: &CapabilityValue) -> Option<Value> {
        Some(match value {
            CapabilityValue::Null => Value::Null,
            CapabilityValue::Bool(v) => json!(v),
            CapabilityValue::I64(v) => json!(v),
            CapabilityValue::U64(v) => json!(v),
            CapabilityValue::F64(v) => json!(v),
            CapabilityValue::Text(v) => json!(v.as_ref()),
            CapabilityValue::Array(items) => {
                Value::Array(items.iter().map(to_json).collect::<Option<_>>()?)
            }
            CapabilityValue::Object(members) => Value::Object(
                members
                    .iter()
                    .map(|(k, v)| Some((k.to_string(), to_json(v)?)))
                    .collect::<Option<_>>()?,
            ),
            CapabilityValue::Timestamp(_) | CapabilityValue::Bytes(_) => return None,
        })
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use crate::field::Text;

    use super::*;

    #[test]
    fn validates_required_object_properties_and_types() {
        let schema: ValueSchema = ValueSchema::object()
            .property("threshold", ValueSchema::Type(ValueType::Integer))
            .required("threshold")
            .into();
        let mut input = BTreeMap::new();
        input.insert(Text::Borrowed("threshold"), CapabilityValue::U64(42));
        assert!(schema.validate(&CapabilityValue::Object(input)).is_ok());

        assert_eq!(
            schema.validate(&CapabilityValue::Object(BTreeMap::new())),
            Err("$.threshold is required".to_string())
        );
    }

    #[test]
    fn rejects_undeclared_properties_by_default() {
        let schema: ValueSchema = ValueSchema::object().into();
        let mut input = BTreeMap::new();
        input.insert(
            Text::Borrowed("private"),
            CapabilityValue::Text(Text::Borrowed("value")),
        );

        assert_eq!(
            schema.validate(&CapabilityValue::Object(input)),
            Err("$.private is not allowed".to_string())
        );
    }

    #[cfg(feature = "serde")]
    #[test]
    fn serde_round_trip_preserves_object_schema_rules() {
        let schema: ValueSchema = ValueSchema::object()
            .property("path", ValueSchema::Type(ValueType::Text))
            .required("path")
            .allow_additional_properties()
            .into();

        let encoded = serde_json::to_string(&schema).unwrap();
        let decoded: ValueSchema = serde_json::from_str(&encoded).unwrap();
        assert_eq!(decoded, schema);
    }

    fn text(value: &'static str) -> CapabilityValue {
        CapabilityValue::Text(Text::Borrowed(value))
    }

    #[test]
    fn enforces_allowed_values() {
        let schema = ValueSchema::Type(ValueType::Text).one_of([text("low"), text("high")]);
        assert!(schema.validate(&text("low")).is_ok());
        assert_eq!(
            schema.validate(&text("medium")),
            Err(r#"$ must be one of ["low", "high"], received "medium""#.to_string())
        );
        // The type check still comes first.
        assert_eq!(
            schema.validate(&CapabilityValue::U64(1)),
            Err("$ must be text, received integer".to_string())
        );
    }

    #[test]
    fn allowed_integers_compare_by_value() {
        let schema = ValueSchema::Type(ValueType::Integer)
            .one_of([CapabilityValue::I64(3), CapabilityValue::I64(5)]);
        assert!(schema.validate(&CapabilityValue::U64(5)).is_ok());
        assert!(schema.validate(&CapabilityValue::U64(4)).is_err());
    }

    #[test]
    fn enforces_inclusive_ranges_with_located_errors() {
        let schema: ValueSchema = ValueSchema::object()
            .property(
                "limit",
                ValueSchema::Type(ValueType::Integer)
                    .minimum(1.0)
                    .maximum(100.0),
            )
            .into();
        let input = |v: CapabilityValue| {
            CapabilityValue::Object(BTreeMap::from([(Text::Borrowed("limit"), v)]))
        };
        assert!(schema.validate(&input(CapabilityValue::U64(1))).is_ok());
        assert!(schema.validate(&input(CapabilityValue::U64(100))).is_ok());
        assert_eq!(
            schema.validate(&input(CapabilityValue::I64(0))),
            Err("$.limit must be >= 1, received 0".to_string())
        );
        assert_eq!(
            schema.validate(&input(CapabilityValue::U64(101))),
            Err("$.limit must be <= 100, received 101".to_string())
        );
    }

    #[test]
    fn integer_bounds_are_exact_at_the_edge_of_u64() {
        // 2^53 + 1 rounds to 2^53 as f64; the integer comparison must not.
        let schema = ValueSchema::Type(ValueType::Integer).maximum(9_007_199_254_740_992.0);
        assert!(
            schema
                .validate(&CapabilityValue::U64(9_007_199_254_740_992))
                .is_ok()
        );
        assert!(
            schema
                .validate(&CapabilityValue::U64(9_007_199_254_740_993))
                .is_err()
        );
    }

    #[test]
    fn builders_accumulate_on_one_constrained_layer() {
        let schema = ValueSchema::Type(ValueType::Number)
            .description("Score")
            .minimum(0.0)
            .default_value(CapabilityValue::F64(0.5));
        let constrained = schema.constraints().unwrap();
        assert_eq!(constrained.schema, ValueSchema::Type(ValueType::Number));
        assert_eq!(constrained.description.as_deref(), Some("Score"));
        assert_eq!(constrained.minimum, Some(0.0));
        assert_eq!(constrained.default, Some(CapabilityValue::F64(0.5)));
    }

    #[cfg(feature = "serde")]
    #[test]
    fn renders_json_schema() {
        let schema: ValueSchema = ValueSchema::object()
            .property(
                "severity",
                ValueSchema::Type(ValueType::Text)
                    .description("Lowest severity to report")
                    .one_of([text("low"), text("high")])
                    .default_value(text("low")),
            )
            .property("limit", ValueSchema::Type(ValueType::Integer).minimum(1.0))
            .property("since", ValueSchema::Type(ValueType::Timestamp))
            .property(
                "ids",
                ValueSchema::array(ValueSchema::Type(ValueType::Bytes)),
            )
            .required("severity")
            .into();
        assert_eq!(
            schema.to_json_schema(BytesEncoding::Base64),
            serde_json::json!({
                "type": "object",
                "properties": {
                    "ids": {
                        "type": "array",
                        "items": { "type": "string", "contentEncoding": "base64" }
                    },
                    "limit": { "type": "integer", "minimum": 1.0 },
                    "severity": {
                        "type": "string",
                        "description": "Lowest severity to report",
                        "default": "low",
                        "enum": ["low", "high"]
                    },
                    "since": { "type": "string", "format": "date-time" }
                },
                "required": ["severity"],
                "additionalProperties": false
            })
        );
    }

    #[cfg(feature = "serde")]
    #[test]
    fn serde_round_trip_preserves_constraints() {
        let schema = ValueSchema::Type(ValueType::Integer)
            .description("Max rows")
            .one_of([CapabilityValue::U64(10), CapabilityValue::U64(100)])
            .maximum(100.0);
        let encoded = serde_json::to_string(&schema).unwrap();
        let decoded: ValueSchema = serde_json::from_str(&encoded).unwrap();
        assert_eq!(decoded, schema);
    }
}
