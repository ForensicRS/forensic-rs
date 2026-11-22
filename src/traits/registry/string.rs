//! Registry names and string data, kept as stored.
//!
//! A hive stores key and value names as UTF-16LE or, when the "compressed"
//! flag is set, as one byte per character (Latin-1), and REG_SZ-family data
//! as UTF-16LE. Nothing guarantees either is well formed: an odd byte count,
//! an unpaired surrogate, a missing terminator or an embedded NUL are all
//! possible, and some are used on purpose to hide values from tools that
//! decode naively. [`RegString`] keeps the bytes exactly as read next to the
//! decoded text, and says when the text is not a faithful decode.

use std::fmt;
use std::ops::Deref;

/// How a [`RegString`]'s bytes are encoded.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[non_exhaustive]
pub enum RegEncoding {
    /// UTF-16 little-endian: REG_SZ data and uncompressed names.
    Utf16Le,
    /// One byte per character: "compressed" key and value names.
    Latin1,
    /// UTF-8: a backend (or a test double) that only has decoded text.
    Utf8,
}

/// A registry name or string as stored, plus its decoded text.
///
/// Derefs to the text (`&str`), compares equal to a `&str` with the same
/// text, and displays as the text, so most code reads it like a `String`.
/// [`raw`](Self::raw) is the exact bytes; [`is_lossy`](Self::is_lossy) is
/// `true` when the text is not a faithful decode of them (an odd trailing
/// byte, an unpaired surrogate, invalid UTF-8), in which case a record must
/// carry the raw bytes too.
///
/// Equality and ordering are on the text first and the raw bytes second, so
/// two names that decode alike but are stored differently stay distinct.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RegString {
    text: String,
    raw: Vec<u8>,
    encoding: RegEncoding,
    lossy: bool,
}

fn decode_utf16le(raw: &[u8]) -> (String, bool) {
    let mut lossy = !raw.len().is_multiple_of(2);
    let units = (0..raw.len() / 2).map(|i| u16::from_le_bytes([raw[2 * i], raw[2 * i + 1]]));
    let mut text = String::with_capacity(raw.len() / 2);
    for decoded in char::decode_utf16(units) {
        match decoded {
            Ok(c) => text.push(c),
            Err(_) => {
                lossy = true;
                text.push(char::REPLACEMENT_CHARACTER);
            }
        }
    }
    if !raw.len().is_multiple_of(2) {
        text.push(char::REPLACEMENT_CHARACTER);
    }
    (text, lossy)
}

impl RegString {
    /// A UTF-16LE name, decoded in full (names have no terminator).
    pub fn utf16le(raw: impl Into<Vec<u8>>) -> Self {
        let raw = raw.into();
        let (text, lossy) = decode_utf16le(&raw);
        Self {
            text,
            raw,
            encoding: RegEncoding::Utf16Le,
            lossy,
        }
    }

    /// REG_SZ / REG_EXPAND_SZ / REG_LINK data: UTF-16LE, decoded in full,
    /// with only the trailing NUL terminator(s) left out of the text. An
    /// embedded NUL stays in the text; a missing terminator loses nothing.
    pub fn utf16le_value(raw: impl Into<Vec<u8>>) -> Self {
        let mut s = Self::utf16le(raw);
        let trimmed = s.text.trim_end_matches('\0').len();
        s.text.truncate(trimmed);
        s
    }

    /// A "compressed" name: one byte per character, Latin-1 (never lossy).
    pub fn latin1(raw: impl Into<Vec<u8>>) -> Self {
        let raw = raw.into();
        let text = raw.iter().map(|&b| b as char).collect();
        Self {
            text,
            raw,
            encoding: RegEncoding::Latin1,
            lossy: false,
        }
    }

    /// UTF-8 bytes; lossy when they are not valid UTF-8.
    pub fn utf8(raw: impl Into<Vec<u8>>) -> Self {
        let raw = raw.into();
        let (text, lossy) = match std::str::from_utf8(&raw) {
            Ok(s) => (s.to_string(), false),
            Err(_) => (String::from_utf8_lossy(&raw).into_owned(), true),
        };
        Self {
            text,
            raw,
            encoding: RegEncoding::Utf8,
            lossy,
        }
    }

    /// Text that was never stored anywhere else (a test double, a caller's
    /// lookup name). Its "raw" form is the text's UTF-16LE encoding, as a
    /// hive would store it, without a terminator.
    pub fn from_text(text: impl Into<String>) -> Self {
        let text = text.into();
        let raw = text.encode_utf16().flat_map(u16::to_le_bytes).collect();
        Self {
            text,
            raw,
            encoding: RegEncoding::Utf16Le,
            lossy: false,
        }
    }

    pub fn as_str(&self) -> &str {
        &self.text
    }

    /// The bytes exactly as stored.
    pub fn raw(&self) -> &[u8] {
        &self.raw
    }

    pub fn encoding(&self) -> RegEncoding {
        self.encoding
    }

    /// `true` when the text is not a faithful decode of [`Self::raw`].
    pub fn is_lossy(&self) -> bool {
        self.lossy
    }

    pub fn into_string(self) -> String {
        self.text
    }
}

impl Deref for RegString {
    type Target = str;
    fn deref(&self) -> &str {
        &self.text
    }
}

impl AsRef<str> for RegString {
    fn as_ref(&self) -> &str {
        &self.text
    }
}

impl fmt::Display for RegString {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.text)
    }
}

impl fmt::Debug for RegString {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.lossy {
            write!(
                f,
                "{:?} (lossy {:?}: {})",
                self.text,
                self.encoding,
                crate::field::to_hex(&self.raw)
            )
        } else {
            write!(f, "{:?}", self.text)
        }
    }
}

impl PartialEq<str> for RegString {
    fn eq(&self, other: &str) -> bool {
        self.text == other
    }
}
impl PartialEq<&str> for RegString {
    fn eq(&self, other: &&str) -> bool {
        self.text == *other
    }
}
impl PartialEq<String> for RegString {
    fn eq(&self, other: &String) -> bool {
        &self.text == other
    }
}
impl PartialEq<RegString> for str {
    fn eq(&self, other: &RegString) -> bool {
        self == other.text
    }
}
impl PartialEq<RegString> for &str {
    fn eq(&self, other: &RegString) -> bool {
        *self == other.text
    }
}

impl From<&str> for RegString {
    fn from(text: &str) -> Self {
        RegString::from_text(text)
    }
}
impl From<String> for RegString {
    fn from(text: String) -> Self {
        RegString::from_text(text)
    }
}
impl From<&String> for RegString {
    fn from(text: &String) -> Self {
        RegString::from_text(text.clone())
    }
}
impl From<RegString> for String {
    fn from(s: RegString) -> String {
        s.text
    }
}

/// REG_MULTI_SZ data: the strings, plus the bytes exactly as stored.
///
/// Derefs to the list of strings. The list is the UTF-16LE data split on
/// NUL, with the trailing empty strings of the terminator left out; empty
/// strings *inside* the list are kept (they are data).
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Debug)]
pub struct RegMultiString {
    strings: Vec<String>,
    raw: Vec<u8>,
    lossy: bool,
}

impl RegMultiString {
    /// Decodes stored UTF-16LE REG_MULTI_SZ data.
    pub fn utf16le(raw: impl Into<Vec<u8>>) -> Self {
        let raw = raw.into();
        let (text, lossy) = decode_utf16le(&raw);
        let mut strings: Vec<String> = text.split('\0').map(str::to_string).collect();
        while strings.last().is_some_and(String::is_empty) {
            strings.pop();
        }
        Self {
            strings,
            raw,
            lossy,
        }
    }

    /// Strings that were never stored anywhere else; the raw form is their
    /// UTF-16LE encoding with NUL separators and the double-NUL terminator.
    pub fn from_strings<S: Into<String>>(strings: impl IntoIterator<Item = S>) -> Self {
        let strings: Vec<String> = strings.into_iter().map(Into::into).collect();
        let mut raw = Vec::new();
        for s in &strings {
            raw.extend(s.encode_utf16().flat_map(u16::to_le_bytes));
            raw.extend([0, 0]);
        }
        raw.extend([0, 0]);
        Self {
            strings,
            raw,
            lossy: false,
        }
    }

    pub fn strings(&self) -> &[String] {
        &self.strings
    }

    pub fn raw(&self) -> &[u8] {
        &self.raw
    }

    pub fn is_lossy(&self) -> bool {
        self.lossy
    }

    pub fn into_strings(self) -> Vec<String> {
        self.strings
    }
}

impl Deref for RegMultiString {
    type Target = [String];
    fn deref(&self) -> &[String] {
        &self.strings
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn utf16(s: &str) -> Vec<u8> {
        s.encode_utf16().flat_map(u16::to_le_bytes).collect()
    }

    #[test]
    fn a_clean_name_round_trips() {
        let s = RegString::utf16le(utf16("Run"));
        assert_eq!(s, "Run");
        assert!(!s.is_lossy());
        assert_eq!(s.raw(), utf16("Run").as_slice());
        assert_eq!(RegString::from_text("Run"), s);
    }

    #[test]
    fn an_unpaired_surrogate_is_lossy_and_keeps_its_bytes() {
        let mut raw = utf16("Ru");
        raw.extend(0xD800u16.to_le_bytes());
        let s = RegString::utf16le(raw.clone());
        assert!(s.is_lossy());
        assert_eq!(s.as_str(), "Ru\u{FFFD}");
        assert_eq!(s.raw(), raw.as_slice());
        // Two names that decode alike but are stored differently stay distinct.
        assert_ne!(s, RegString::from_text("Ru\u{FFFD}"));
    }

    #[test]
    fn an_odd_trailing_byte_is_lossy_not_dropped() {
        let mut raw = utf16("ab");
        raw.push(0x41);
        let s = RegString::utf16le_value(raw.clone());
        assert!(s.is_lossy());
        assert_eq!(s.raw(), raw.as_slice());
        assert_eq!(s.as_str(), "ab\u{FFFD}");
    }

    #[test]
    fn value_text_drops_only_the_terminator() {
        let s = RegString::utf16le_value(utf16("AB\0CD\0"));
        assert_eq!(s.as_str(), "AB\0CD", "an embedded NUL is data");
        let unterminated = RegString::utf16le_value(utf16("AB\0CD"));
        assert_eq!(
            unterminated.as_str(),
            "AB\0CD",
            "no terminator loses nothing"
        );
    }

    #[test]
    fn latin1_names_decode_every_byte() {
        let s = RegString::latin1(vec![b'C', 0xE9, b'u']);
        assert_eq!(s.as_str(), "C\u{e9}u");
        assert!(!s.is_lossy());
        assert_eq!(s.encoding(), RegEncoding::Latin1);
    }

    #[test]
    fn multi_sz_keeps_inner_empties_and_newlines() {
        let m = RegMultiString::utf16le(utf16("a\0\0b\nc\0\0"));
        assert_eq!(m.strings(), ["a", "", "b\nc"]);
        let built = RegMultiString::from_strings(["a", "", "b\nc"]);
        assert_eq!(built.strings(), m.strings());
        assert_eq!(built.raw(), m.raw());
    }
}
