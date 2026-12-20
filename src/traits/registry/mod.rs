//! Windows Registry abstraction layer.
//!
//! This module provides the core types and the [`Registry`]/[`RegistryExt`]
//! traits for decoupled, backend-agnostic registry access. An analyzer
//! written against this API works identically whether it talks to a live
//! Windows registry, a parsed hive file, or a
//! [`crate::utils::testing::TestingRegistry`] mock in a unit test — without
//! any code changes.
//!
//! # Core Types
//!
//! | Type | Role |
//! |------|------|
//! | [`PredefinedHive`] | Root hive discriminant (`HKLM`, `HKU`, …) |
//! | [`Registry`] | Low-level trait implemented by all registry backends |
//! | [`RegistryExt`] | Ergonomic, path-based API layered over [`Registry`] |
//! | [`RegKey`] | Borrowed handle to an opened key ([`RegistryExt::key`]) |
//! | [`RegValue`] | Owned registry value |
//! | [`RegString`] | A name or string as stored (raw bytes) plus its decoded text |
//! | [`RegMultiString`] | REG_MULTI_SZ data: the strings plus the stored bytes |
//!
//! # Reading Values
//!
//! ```rust
//! use forensic_rs::prelude::*;
//! use forensic_rs::utils::testing::TestingRegistry;
//!
//! let reg = TestingRegistry::new();
//! let sid = "S-1-5-21-1366093794-4292800403-1155380978-513";
//! let key = reg.key(&format!(r"HKU\{}\Volatile Environment", sid)).unwrap();
//!
//! // 1. Owned value via the opened key — simplest; allocates.
//! let val: String = key.value("USERNAME").unwrap().try_into().unwrap();
//!
//! // 2. One-shot path + value name, no intermediate `RegKey`.
//! let val2: String = reg
//!     .value(&format!(r"HKU\{}\Volatile Environment", sid), "USERNAME")
//!     .unwrap()
//!     .try_into()
//!     .unwrap();
//!
//! assert_eq!(val, val2);
//! ```
//!
//! # Path Convention
//!
//! Every path is a single string, hive-prefixed, exactly as it would be
//! typed into `regedit`'s address bar — there's no separate "hive" argument:
//!
//! ```text
//! // Correct
//! reg.key(r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion")
//! reg.key(r"HKU\S-1-5-21-...\Volatile Environment")
//!
//! // Wrong — HKLM/HKU are part of the path string, not a separate parameter
//! reg.root(PredefinedHive::LocalMachine)?.open(r"SOFTWARE\...")
//! ```

use crate::err::ForensicError;

pub mod extra;
pub mod raw;
pub mod string;
pub mod windows;
pub use raw::{
    KeyEntry, KeyInfo, KeyPath, KeySegment, Listing, MAX_LISTING_ERRORS, OwnedRegKey,
    PredefinedHive, RawKey, RecoverDeleted, RecoveredKey, RecoveredValue, RegKey, Registry,
    RegistryExt, canonical_key_path,
};
pub use string::{RegEncoding, RegMultiString, RegString};

/// Owned registry value.
///
/// String-family values carry a [`RegString`]/[`RegMultiString`]: the text,
/// and the bytes exactly as stored, so a malformed or deliberately odd string
/// is never reduced to its decode. [`RegValue::raw_bytes`] is the stored data
/// for every variant.
///
/// `#[non_exhaustive]` (RFC 0001 §4.5): a corrupt or unrecognized value is
/// evidence, not something to drop — [`RegValue::Unknown`] preserves the raw
/// type id and bytes rather than discarding them, and future variants can be
/// added without a breaking change for downstream matches (which must
/// already include a wildcard arm).
///
/// # Conversions
///
/// `TryFrom<RegValue>` is implemented for `String`, `u32`, `u64`, and
/// `Vec<u8>` (each also accepting closely-related variants, e.g. `String`
/// accepts `Link`, `u32`/`u64` accept `DWordBigEndian`). `From<&str>`,
/// `From<String>`, `From<u32>`, `From<u64>`, `From<Vec<u8>>`,
/// `From<Vec<String>>`, and slice variants build values ergonomically (their
/// "stored" bytes are what a hive would store: UTF-16LE).
#[non_exhaustive]
#[derive(Clone, PartialEq, PartialOrd, Eq, Ord, Debug)]
pub enum RegValue {
    /// No data (`REG_NONE`).
    None,
    /// Raw binary data (`REG_BINARY`).
    Binary(Vec<u8>),
    /// List of null-terminated strings (`REG_MULTI_SZ`).
    MultiSZ(RegMultiString),
    /// Expandable string containing environment-variable references (`REG_EXPAND_SZ`).
    ExpandSZ(RegString),
    /// Plain string (`REG_SZ`).
    SZ(RegString),
    /// 32-bit unsigned integer, stored little-endian (`REG_DWORD`).
    DWord(u32),
    /// 32-bit unsigned integer, stored big-endian (`REG_DWORD_BIG_ENDIAN`).
    DWordBigEndian(u32),
    /// 64-bit unsigned integer, stored little-endian (`REG_QWORD`).
    QWord(u64),
    /// Symbolic link target (`REG_LINK`).
    Link(RegString),
    /// Device driver resource list (`REG_RESOURCE_LIST`).
    ResourceList(Vec<u8>),
    /// Device driver resource descriptor (`REG_FULL_RESOURCE_DESCRIPTOR`).
    FullResourceDescriptor(Vec<u8>),
    /// Device driver resource requirements (`REG_RESOURCE_REQUIREMENTS_LIST`).
    ResourceRequirementsList(Vec<u8>),
    /// Unrecognized or corrupt value type: preserves the raw on-disk type id
    /// and bytes rather than dropping them. A corrupt value is evidence.
    Unknown { ty: u32, data: Vec<u8> },
}

/// Discriminant-only counterpart of [`RegValue`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RegValueType {
    /// No data (`REG_NONE`).
    None,
    /// Raw binary data (`REG_BINARY`).
    Binary,
    /// Multi-string value (`REG_MULTI_SZ`).
    MultiSZ,
    /// Expandable string (`REG_EXPAND_SZ`).
    ExpandSZ,
    /// Plain string (`REG_SZ`).
    SZ,
    /// 32-bit big-endian integer (`REG_DWORD_BIG_ENDIAN`).
    DWordBigEndian,
    /// Symbolic link target (`REG_LINK`).
    Link,
    /// Device driver resource list (`REG_RESOURCE_LIST`).
    ResourceList,
    /// Device driver resource descriptor (`REG_FULL_RESOURCE_DESCRIPTOR`).
    FullResourceDescriptor,
    /// Device driver resource requirements (`REG_RESOURCE_REQUIREMENTS_LIST`).
    ResourceRequirementsList,
    /// Unrecognized or corrupt value type, carrying the raw on-disk type id.
    Unknown(u32),
    /// 32-bit little-endian integer (`REG_DWORD`).
    DWord,
    /// 64-bit little-endian integer (`REG_QWORD`).
    QWord,
}

impl RegValue {
    /// Creates a `REG_SZ` value from a string slice.
    pub fn new_sz(v: &str) -> RegValue {
        RegValue::SZ(RegString::from_text(v))
    }
    /// Creates a `REG_SZ` value from an owned `String`.
    pub fn from_string(v: String) -> RegValue {
        RegValue::SZ(RegString::from_text(v))
    }
    /// Creates a `REG_EXPAND_SZ` value from a string slice.
    pub fn new_expand_sz(v: &str) -> RegValue {
        RegValue::ExpandSZ(RegString::from_text(v))
    }
    /// Creates a `REG_MULTI_SZ` value from strings.
    pub fn new_multi_sz<S: Into<String>>(v: impl IntoIterator<Item = S>) -> RegValue {
        RegValue::MultiSZ(RegMultiString::from_strings(v))
    }
    /// Creates a `REG_DWORD` value from a `u32`.
    pub fn from_u32(v: u32) -> RegValue {
        RegValue::DWord(v)
    }
    /// Creates a `REG_QWORD` value from a `u64`.
    pub fn from_u64(v: u64) -> RegValue {
        RegValue::QWord(v)
    }

    /// Returns the [`RegValueType`] discriminant for this value.
    pub fn value_type(&self) -> RegValueType {
        match self {
            RegValue::None => RegValueType::None,
            RegValue::Binary(_) => RegValueType::Binary,
            RegValue::MultiSZ(_) => RegValueType::MultiSZ,
            RegValue::ExpandSZ(_) => RegValueType::ExpandSZ,
            RegValue::SZ(_) => RegValueType::SZ,
            RegValue::DWord(_) => RegValueType::DWord,
            RegValue::DWordBigEndian(_) => RegValueType::DWordBigEndian,
            RegValue::QWord(_) => RegValueType::QWord,
            RegValue::Link(_) => RegValueType::Link,
            RegValue::ResourceList(_) => RegValueType::ResourceList,
            RegValue::FullResourceDescriptor(_) => RegValueType::FullResourceDescriptor,
            RegValue::ResourceRequirementsList(_) => RegValueType::ResourceRequirementsList,
            RegValue::Unknown { ty, .. } => RegValueType::Unknown(*ty),
        }
    }

    /// The decoded text of an `SZ`, `ExpandSZ`, or `Link` value.
    pub fn as_str(&self) -> Option<&str> {
        self.as_reg_string().map(RegString::as_str)
    }

    /// The stored string of an `SZ`, `ExpandSZ`, or `Link` value, raw bytes
    /// included.
    pub fn as_reg_string(&self) -> Option<&RegString> {
        match self {
            RegValue::SZ(s) | RegValue::ExpandSZ(s) | RegValue::Link(s) => Some(s),
            _ => None,
        }
    }

    /// `true` when a string-family value's text is not a faithful decode of
    /// its stored bytes (see [`RegString::is_lossy`]).
    pub fn is_lossy(&self) -> bool {
        match self {
            RegValue::SZ(s) | RegValue::ExpandSZ(s) | RegValue::Link(s) => s.is_lossy(),
            RegValue::MultiSZ(m) => m.is_lossy(),
            _ => false,
        }
    }

    /// Returns the `DWord` value.
    pub fn as_dword(&self) -> Option<u32> {
        match self {
            RegValue::DWord(v) => Some(*v),
            _ => None,
        }
    }

    /// Returns the `QWord` value.
    pub fn as_qword(&self) -> Option<u64> {
        match self {
            RegValue::QWord(v) => Some(*v),
            _ => None,
        }
    }

    /// Returns the raw bytes for `Binary` and every other opaque-bytes-shaped
    /// variant (`ResourceList`, `FullResourceDescriptor`,
    /// `ResourceRequirementsList`, `Unknown`).
    pub fn as_binary(&self) -> Option<&[u8]> {
        match self {
            RegValue::Binary(v)
            | RegValue::ResourceList(v)
            | RegValue::FullResourceDescriptor(v)
            | RegValue::ResourceRequirementsList(v) => Some(v),
            RegValue::Unknown { data, .. } => Some(data),
            _ => None,
        }
    }

    /// Returns the multi-string list if this is a `MultiSZ` variant.
    pub fn as_multi_sz(&self) -> Option<&[String]> {
        match self {
            RegValue::MultiSZ(v) => Some(v.strings()),
            _ => None,
        }
    }

    /// The value's data as stored, for every variant: string-family values
    /// return their stored (UTF-16LE) bytes, numbers their on-disk encoding.
    pub fn raw_bytes(&self) -> std::borrow::Cow<'_, [u8]> {
        use std::borrow::Cow;
        match self {
            RegValue::None => Cow::Borrowed(&[]),
            RegValue::Binary(v)
            | RegValue::ResourceList(v)
            | RegValue::FullResourceDescriptor(v)
            | RegValue::ResourceRequirementsList(v) => Cow::Borrowed(v),
            RegValue::Unknown { data, .. } => Cow::Borrowed(data),
            RegValue::DWord(v) => Cow::Owned(v.to_le_bytes().to_vec()),
            RegValue::DWordBigEndian(v) => Cow::Owned(v.to_be_bytes().to_vec()),
            RegValue::QWord(v) => Cow::Owned(v.to_le_bytes().to_vec()),
            RegValue::SZ(s) | RegValue::ExpandSZ(s) | RegValue::Link(s) => Cow::Borrowed(s.raw()),
            RegValue::MultiSZ(m) => Cow::Borrowed(m.raw()),
        }
    }
}

impl RegValueType {
    /// The type's name as Windows writes it (`REG_SZ`); `REG_UNKNOWN(0x<id>)` for a type id
    /// it doesn't define.
    pub fn name(&self) -> std::borrow::Cow<'static, str> {
        std::borrow::Cow::Borrowed(match self {
            RegValueType::None => "REG_NONE",
            RegValueType::Binary => "REG_BINARY",
            RegValueType::MultiSZ => "REG_MULTI_SZ",
            RegValueType::ExpandSZ => "REG_EXPAND_SZ",
            RegValueType::SZ => "REG_SZ",
            RegValueType::DWordBigEndian => "REG_DWORD_BIG_ENDIAN",
            RegValueType::Link => "REG_LINK",
            RegValueType::ResourceList => "REG_RESOURCE_LIST",
            RegValueType::FullResourceDescriptor => "REG_FULL_RESOURCE_DESCRIPTOR",
            RegValueType::ResourceRequirementsList => "REG_RESOURCE_REQUIREMENTS_LIST",
            RegValueType::DWord => "REG_DWORD",
            RegValueType::QWord => "REG_QWORD",
            RegValueType::Unknown(id) => {
                return std::borrow::Cow::Owned(format!("REG_UNKNOWN(0x{id:x})"));
            }
        })
    }
}

impl std::fmt::Display for RegValue {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            RegValue::None => Ok(()),
            RegValue::SZ(s) | RegValue::ExpandSZ(s) | RegValue::Link(s) => write!(f, "{}", s),
            RegValue::DWord(v) | RegValue::DWordBigEndian(v) => write!(f, "{}", v),
            RegValue::QWord(v) => write!(f, "{}", v),
            RegValue::Binary(v)
            | RegValue::ResourceList(v)
            | RegValue::FullResourceDescriptor(v)
            | RegValue::ResourceRequirementsList(v)
            | RegValue::Unknown { data: v, .. } => {
                for (i, b) in v.iter().enumerate() {
                    if i > 0 {
                        write!(f, " ")?;
                    }
                    write!(f, "{:02x}", b)?;
                }
                Ok(())
            }
            RegValue::MultiSZ(v) => {
                for (i, s) in v.iter().enumerate() {
                    if i > 0 {
                        writeln!(f)?;
                    }
                    write!(f, "{}", s)?;
                }
                Ok(())
            }
        }
    }
}

impl From<String> for RegValue {
    fn from(v: String) -> RegValue {
        RegValue::from_string(v)
    }
}

impl From<&str> for RegValue {
    fn from(v: &str) -> RegValue {
        RegValue::new_sz(v)
    }
}

impl From<RegString> for RegValue {
    fn from(v: RegString) -> RegValue {
        RegValue::SZ(v)
    }
}

impl From<u32> for RegValue {
    fn from(v: u32) -> RegValue {
        RegValue::DWord(v)
    }
}

impl From<u64> for RegValue {
    fn from(v: u64) -> RegValue {
        RegValue::QWord(v)
    }
}
impl From<i32> for RegValue {
    fn from(v: i32) -> RegValue {
        RegValue::DWord(v as u32)
    }
}

impl From<i64> for RegValue {
    fn from(v: i64) -> RegValue {
        RegValue::QWord(v as u64)
    }
}
impl From<usize> for RegValue {
    fn from(v: usize) -> RegValue {
        #[cfg(target_pointer_width = "32")]
        {
            RegValue::DWord(v as u32)
        }
        #[cfg(target_pointer_width = "16")]
        {
            RegValue::DWord(v as u32)
        }
        #[cfg(target_pointer_width = "64")]
        {
            RegValue::QWord(v as u64)
        }
    }
}

impl From<Vec<u8>> for RegValue {
    fn from(v: Vec<u8>) -> RegValue {
        RegValue::Binary(v)
    }
}

impl From<Vec<String>> for RegValue {
    fn from(value: Vec<String>) -> Self {
        RegValue::new_multi_sz(value)
    }
}
impl From<&[u8]> for RegValue {
    fn from(value: &[u8]) -> Self {
        RegValue::Binary(value.to_vec())
    }
}
impl From<&[String]> for RegValue {
    fn from(value: &[String]) -> Self {
        RegValue::new_multi_sz(value.iter().cloned())
    }
}
impl From<&[&String]> for RegValue {
    fn from(value: &[&String]) -> Self {
        RegValue::new_multi_sz(value.iter().map(|s| (*s).clone()))
    }
}
impl From<&[&str]> for RegValue {
    fn from(value: &[&str]) -> Self {
        RegValue::new_multi_sz(value.iter().copied())
    }
}

/// The decoded text. A `MultiSZ` joins its strings with `\n`, which is
/// ambiguous when a string itself contains one; use [`RegValue::as_multi_sz`]
/// for the list.
impl TryFrom<RegValue> for String {
    type Error = ForensicError;
    fn try_from(value: RegValue) -> Result<Self, Self::Error> {
        match value {
            RegValue::MultiSZ(v) => Ok(v.strings().join("\n")),
            RegValue::ExpandSZ(v) | RegValue::SZ(v) | RegValue::Link(v) => Ok(v.into_string()),
            _ => Err(ForensicError::cast_error(
                "RegValue",
                "String",
                compact_str::CompactString::const_new("Incompatible registry value type"),
            )),
        }
    }
}
impl TryFrom<RegValue> for u32 {
    type Error = ForensicError;
    fn try_from(value: RegValue) -> Result<Self, Self::Error> {
        match value {
            RegValue::DWord(v) | RegValue::DWordBigEndian(v) => Ok(v),
            // A QWORD converts only when it fits: truncating it would report a
            // number the hive does not hold.
            RegValue::QWord(v) => u32::try_from(v).map_err(|_| {
                ForensicError::cast_error(
                    "RegValue",
                    "u32",
                    compact_str::CompactString::const_new("QWORD value does not fit in a u32"),
                )
            }),
            _ => Err(ForensicError::cast_error(
                "RegValue",
                "u32",
                compact_str::CompactString::const_new("Incompatible registry value type"),
            )),
        }
    }
}
impl TryFrom<RegValue> for u64 {
    type Error = ForensicError;
    fn try_from(value: RegValue) -> Result<Self, Self::Error> {
        match value {
            RegValue::DWord(v) | RegValue::DWordBigEndian(v) => Ok(v as u64),
            RegValue::QWord(v) => Ok(v),
            _ => Err(ForensicError::cast_error(
                "RegValue",
                "u64",
                compact_str::CompactString::const_new("Incompatible registry value type"),
            )),
        }
    }
}
impl TryFrom<RegValue> for Vec<u8> {
    type Error = ForensicError;
    fn try_from(value: RegValue) -> Result<Self, Self::Error> {
        match value {
            RegValue::Binary(v)
            | RegValue::ResourceList(v)
            | RegValue::FullResourceDescriptor(v)
            | RegValue::ResourceRequirementsList(v) => Ok(v),
            RegValue::Unknown { data, .. } => Ok(data),
            _ => Err(ForensicError::cast_error(
                "RegValue",
                "Vec<u8>",
                compact_str::CompactString::const_new("Incompatible registry value type"),
            )),
        }
    }
}

#[cfg(test)]
mod reg_value {
    use super::{RegMultiString, RegString, RegValue, RegValueType};

    #[test]
    fn should_convert_using_try_into() {
        let _: String = RegValue::new_sz("String RegValue")
            .try_into()
            .expect("Must convert values");
        let _: String = RegValue::new_multi_sz(["String RegValue"])
            .try_into()
            .expect("Must convert values");
        let _: String = RegValue::new_expand_sz("String RegValue")
            .try_into()
            .expect("Must convert values");
        assert!(TryInto::<u32>::try_into(RegValue::new_expand_sz("x")).is_err());
        assert!(TryInto::<u64>::try_into(RegValue::new_expand_sz("x")).is_err());
        // A QWORD becomes a u32 only when it fits; it is never truncated.
        assert_eq!(TryInto::<u32>::try_into(RegValue::QWord(7)).ok(), Some(7));
        assert!(TryInto::<u32>::try_into(RegValue::QWord(1 << 32)).is_err());
        assert!(TryInto::<Vec<u8>>::try_into(RegValue::new_expand_sz("x")).is_err());
        assert_eq!(TryInto::<u32>::try_into(RegValue::DWord(123)).unwrap(), 123);
        assert_eq!(TryInto::<u64>::try_into(RegValue::DWord(123)).unwrap(), 123);
        assert!(TryInto::<String>::try_into(RegValue::DWord(123)).is_err());
        assert!(TryInto::<Vec<u8>>::try_into(RegValue::DWord(123)).is_err());
        assert_eq!(TryInto::<u32>::try_into(RegValue::QWord(123)).unwrap(), 123);
        assert!(TryInto::<String>::try_into(RegValue::QWord(123)).is_err());
        let bin: Vec<u8> = RegValue::Binary((1..255).collect()).try_into().unwrap();
        assert_eq!(bin.len(), 254);
        assert!(TryInto::<u32>::try_into(RegValue::Binary(vec![1])).is_err());
    }

    #[test]
    fn none_has_no_bytes_and_no_text() {
        let v = RegValue::None;
        assert_eq!(v.to_string(), "");
        assert!(v.raw_bytes().is_empty());
    }

    #[test]
    fn dword_big_endian_keeps_its_byte_order() {
        let v = RegValue::DWordBigEndian(0x0102_0304);
        assert_eq!(v.raw_bytes().as_ref(), &[0x01, 0x02, 0x03, 0x04]);
        assert_eq!(TryInto::<u32>::try_into(v.clone()).unwrap(), 0x0102_0304);
        assert_eq!(TryInto::<u64>::try_into(v).unwrap(), 0x0102_0304);
    }

    #[test]
    fn link_behaves_like_a_string_value() {
        let v = RegValue::Link(RegString::from_text("C:\\Target\\Path"));
        assert_eq!(v.as_str(), Some("C:\\Target\\Path"));
        assert_eq!(v.to_string(), "C:\\Target\\Path");
        let s: String = v.try_into().unwrap();
        assert_eq!(s, "C:\\Target\\Path");
    }

    #[test]
    fn resource_variants_behave_like_binary() {
        for v in [
            RegValue::ResourceList(vec![1, 2, 3]),
            RegValue::FullResourceDescriptor(vec![1, 2, 3]),
            RegValue::ResourceRequirementsList(vec![1, 2, 3]),
        ] {
            assert_eq!(v.as_binary(), Some(&[1u8, 2, 3][..]));
            let bytes: Vec<u8> = v.clone().try_into().unwrap();
            assert_eq!(bytes, vec![1, 2, 3]);
            assert_eq!(v.raw_bytes().as_ref(), &[1u8, 2, 3][..]);
        }
    }

    #[test]
    fn unknown_preserves_type_id_and_bytes() {
        let v = RegValue::Unknown {
            ty: 0xDEAD_BEEF,
            data: vec![0xAA, 0xBB],
        };
        assert_eq!(v.value_type(), RegValueType::Unknown(0xDEAD_BEEF));
        assert_eq!(v.as_binary(), Some(&[0xAA, 0xBB][..]));
        assert_eq!(v.raw_bytes().as_ref(), &[0xAA, 0xBB]);
    }

    #[test]
    fn raw_bytes_of_strings_are_the_stored_bytes() {
        let stored: Vec<u8> = vec![b'a', 0, 0x00, 0xD8, 0, 0]; // "a", lone surrogate, NUL
        let v = RegValue::SZ(RegString::utf16le_value(stored.clone()));
        assert_eq!(v.raw_bytes().as_ref(), stored.as_slice());
        assert!(v.is_lossy());
        assert_eq!(v.as_str(), Some("a\u{FFFD}"));

        let multi = RegValue::MultiSZ(RegMultiString::from_strings(["x", "y"]));
        assert_eq!(multi.as_multi_sz().unwrap(), ["x", "y"]);
        assert_eq!(
            multi.raw_bytes().as_ref(),
            &[b'x', 0, 0, 0, b'y', 0, 0, 0, 0, 0]
        );
    }
}
