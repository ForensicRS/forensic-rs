//! Escaped path segments: the one place a guest name (a file, a registry key, a process name read
//! out of evidence) enters a `/`-separated path. Every backend that lists guest-named entries (a
//! memory image, a disk image with hostile file names) escapes them the same way.
//!
//! A segment is the guest name with some characters percent-encoded, one `%XX` per UTF-8 byte
//! (uppercase hex on output, either case accepted):
//! - `%`, `/` and `\`;
//! - control characters, and the Unicode format characters that reorder or hide text
//!   (U+200B–U+200F, U+202A–U+202E, U+2066–U+2069, U+FEFF), so a name cannot spoof a terminal
//!   or an agent;
//! - `*` and `?`, so a name is never read as a glob;
//! - a whole name of `.` or `..` (`%2E`, `%2E%2E`).
//!
//! Everything else stays as it is. Two forms are reserved, unambiguous because `%` is otherwise
//! always followed by two hex digits:
//! - a lone `%` is the empty name;
//! - a `%~<hex>` suffix is a qualifier, a key the tree defines (the registry: the key's cell
//!   index). Names that would make a segment longer than [`MAX_SEGMENT_LEN`] are cut and
//!   qualified, and so is every name that several siblings share.

use std::fmt;

/// Bytes of one escaped segment, at most.
pub const MAX_SEGMENT_LEN: usize = 512;
/// What starts a qualifier.
pub const QUALIFIER: &str = "%~";
/// Hex digits of a qualifier, at most (a `u64`).
const MAX_QUALIFIER_DIGITS: usize = 16;

/// Why a segment is not an escaped segment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EscapeError(pub String);

impl fmt::Display for EscapeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for EscapeError {}

/// A decoded segment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GuestSegment {
    /// The name; with a qualifier, possibly only its start.
    pub name: String,
    pub qualifier: Option<u64>,
}

/// The Unicode format characters that reorder or hide text: zero-width characters and marks,
/// bidirectional embeddings, overrides and isolates, the byte-order mark.
pub fn reorders_or_hides(c: char) -> bool {
    matches!(c, '\u{200B}'..='\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}' | '\u{FEFF}')
}

fn must_encode(c: char) -> bool {
    matches!(c, '%' | '/' | '\\' | '*' | '?') || c.is_control() || reorders_or_hides(c)
}

fn push_encoded(out: &mut String, c: char) {
    if must_encode(c) {
        let mut buf = [0u8; 4];
        for b in c.encode_utf8(&mut buf).bytes() {
            out.push_str(&format!("%{b:02X}"));
        }
    } else {
        out.push(c);
    }
}

/// The segment of a guest name. It can be longer than [`MAX_SEGMENT_LEN`]; such a name is
/// listed with [`qualified`] instead.
pub fn escape_segment(raw: &str) -> String {
    match raw {
        "" => "%".into(),
        "." => "%2E".into(),
        ".." => "%2E%2E".into(),
        _ => {
            let mut out = String::with_capacity(raw.len());
            for c in raw.chars() {
                push_encoded(&mut out, c);
            }
            out
        }
    }
}

/// The qualified segment of a name: as much of it as fits in [`MAX_SEGMENT_LEN`], then
/// `%~<qualifier>`.
pub fn qualified(raw: &str, qualifier: u64) -> String {
    let suffix = format!("{QUALIFIER}{qualifier:x}");
    let budget = MAX_SEGMENT_LEN - suffix.len();
    let mut out = match raw {
        "" => "%".to_string(),
        "." | ".." => escape_segment(raw),
        _ => {
            let mut out = String::new();
            for c in raw.chars() {
                let mut piece = String::new();
                push_encoded(&mut piece, c);
                if out.len() + piece.len() > budget {
                    break;
                }
                out.push_str(&piece);
            }
            // A cut name that became empty, `.` or `..` must not read as one.
            match out.as_str() {
                "" => "%".to_string(),
                "." | ".." => escape_segment(&out),
                _ => out,
            }
        }
    };
    out.push_str(&suffix);
    out
}

/// Decodes a segment. Rejects what [`escape_segment`] never produces unencoded (a raw `/`, a
/// control character, a bare `.` or `..`), a `%` not followed by two hex digits, bytes that are
/// not UTF-8, and segments longer than [`MAX_SEGMENT_LEN`].
pub fn unescape_segment(seg: &str) -> Result<GuestSegment, EscapeError> {
    let bad = |why: &str| EscapeError(format!("segment {seg:?}: {why}"));
    if seg.len() > MAX_SEGMENT_LEN {
        return Err(bad(&format!("longer than {MAX_SEGMENT_LEN} bytes")));
    }
    let (body, qualifier) = match seg.rfind(QUALIFIER) {
        Some(at) => {
            let digits = &seg[at + QUALIFIER.len()..];
            if digits.is_empty()
                || digits.len() > MAX_QUALIFIER_DIGITS
                || !digits.bytes().all(|b| b.is_ascii_hexdigit())
            {
                return Err(bad("the qualifier is not a hex number"));
            }
            let q = u64::from_str_radix(digits, 16).map_err(|_| bad("bad qualifier"))?;
            (&seg[..at], Some(q))
        }
        None => (seg, None),
    };
    if body == "%" {
        return Ok(GuestSegment {
            name: String::new(),
            qualifier,
        });
    }
    if body.is_empty() {
        return Err(bad("empty name (the empty name is `%`)"));
    }
    if body == "." || body == ".." {
        return Err(bad("`.` and `..` are written `%2E` and `%2E%2E`"));
    }
    let mut bytes = Vec::with_capacity(body.len());
    let mut chars = body.char_indices();
    while let Some((i, c)) = chars.next() {
        if c == '%' {
            let hex = body
                .get(i + 1..i + 3)
                .filter(|h| h.bytes().all(|b| b.is_ascii_hexdigit()))
                .ok_or_else(|| bad("`%` is not followed by two hex digits"))?;
            bytes.push(u8::from_str_radix(hex, 16).map_err(|_| bad("bad escape"))?);
            chars.next();
            chars.next();
        } else if must_encode(c) {
            return Err(bad(&format!("character {c:?} must be percent-encoded")));
        } else {
            let mut buf = [0u8; 4];
            bytes.extend_from_slice(c.encode_utf8(&mut buf).as_bytes());
        }
    }
    let name = String::from_utf8(bytes).map_err(|_| bad("the escapes are not UTF-8"))?;
    Ok(GuestSegment { name, qualifier })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_that_are_not_safe_are_encoded_and_round_trip() {
        let cases = [
            ("plain.txt", "plain.txt"),
            ("a/b", "a%2Fb"),
            (r"a\b", "a%5Cb"),
            ("100%", "100%25"),
            ("*.exe", "%2A.exe"),
            ("what?", "what%3F"),
            ("", "%"),
            (".", "%2E"),
            ("..", "%2E%2E"),
            ("x\u{202e}y", "x%E2%80%AEy"),
            ("tab\there", "tab%09here"),
            ("nul\0byte", "nul%00byte"),
        ];
        for (raw, seg) in cases {
            assert_eq!(escape_segment(raw), seg, "{raw:?}");
            let back = unescape_segment(seg).unwrap();
            assert_eq!(
                back,
                GuestSegment {
                    name: raw.into(),
                    qualifier: None
                }
            );
        }
        // Ordinary text outside ASCII stays as it is.
        assert_eq!(escape_segment("ñandú"), "ñandú");
    }

    #[test]
    fn lowercase_escapes_decode() {
        assert_eq!(unescape_segment("a%2fb").unwrap().name, "a/b");
    }

    #[test]
    fn a_long_name_is_cut_and_qualified_without_splitting_an_escape() {
        let long = "k".repeat(MAX_SEGMENT_LEN * 2);
        assert!(escape_segment(&long).len() > MAX_SEGMENT_LEN);
        let q = qualified(&long, 0x2a);
        assert!(q.len() <= MAX_SEGMENT_LEN, "{}", q.len());
        let g = unescape_segment(&q).unwrap();
        assert_eq!(g.qualifier, Some(0x2a));
        assert!(long.starts_with(&g.name));
        // A cut never splits a character or a multi-byte escape.
        let wide = "\u{202e}".repeat(MAX_SEGMENT_LEN);
        let g = unescape_segment(&qualified(&wide, 1)).unwrap();
        assert!(wide.starts_with(&g.name));
        assert_eq!(g.qualifier, Some(1));
        // A cut that leaves nothing, or a dot, must not read as the empty name or a dot.
        assert_eq!(unescape_segment(&qualified("..", 3)).unwrap().name, "..");
    }

    #[test]
    fn what_the_encoder_never_writes_is_refused() {
        for bad in [
            "", ".", "..", "a/b", "a\\b", "a%zz", "a%2", "%E2", "a*b", "x%~", "x%~zz",
        ] {
            assert!(unescape_segment(bad).is_err(), "{bad:?}");
        }
        assert!(unescape_segment(&"k".repeat(MAX_SEGMENT_LEN + 1)).is_err());
    }
}
