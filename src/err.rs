/*!
# ForensicRS Error System

This module provides a comprehensive error handling system designed specifically for forensic artifact parsing.
The error system is optimized for memory efficiency and provides rich contextual information.

## Design Principles

1. **Memory Efficient**: Uses `CompactString` to avoid heap allocations for short and/or `'static` strings
2. **Contextual**: Each error provides detailed information about what went wrong and where
3. **Categorized**: Errors are grouped by their domain (Buffer, Format, Compression, etc.)
4. **Type Safe**: Strongly typed error variants prevent misuse

## Error Categories

- **Buffer**: Memory access and bounds checking errors
- **Format**: File format validation and parsing errors
- **Compression**: Compression/decompression algorithm errors
- **DataAccess**: File system and data access errors
- **Registry**: Windows registry-specific errors
- **Cast**: Type conversion and casting errors
- **Timestamp**: Time validation errors
- **Io**: Standard I/O operations
- **Other**: Generic fallback errors

## Usage Examples

```ignore
use forensic_rs::prelude::*;

// Buffer errors with detailed context
if buffer.len() < required_size {
    return Err(ForensicError::buffer_too_small(required_size, buffer.len(), "PE header"));
}

// Format errors with artifact context
if magic != b"MZ" {
    return Err(ForensicError::invalid_magic("PE", "MZ", format!("{:?}", magic)));
}

// Registry errors with path context
if let None = registry.get_value(&key_path, &value_name) {
    return Err(ForensicError::registry_value_not_found(key_path, value_name));
}

// Using helper macros
ensure_buffer_size!(buffer, offset, size_of::<u32>(), "DWORD");
ensure_format!(signature == 0x12345678, "custom_format", "invalid signature");
```

## Helper Macros

The error system includes convenient macros for common validation patterns:

- `ensure_buffer_size!`: Validates buffer bounds
- `ensure_buffer_range!`: Validates buffer ranges
- `ensure_format!`: Validates format conditions
- `ensure_version!`: Validates version numbers
- `ensure_min_length!`: Validates minimum lengths
- `ensure_max_length!`: Validates maximum lengths

## Constructor Methods Summary

### Buffer Errors
- `buffer_too_small()`: Not enough data in buffer
- `buffer_out_of_bounds()`: Position beyond buffer bounds
- `buffer_invalid_range()`: Invalid range parameters

### Format Errors
- `invalid_format()`: General format validation failure
- `invalid_version()`: Version mismatch
- `invalid_magic()`: Magic bytes/signature mismatch
- `format_corrupted()`: Data corruption at specific location

### Compression Errors
- `compression_error()`: Algorithm-specific errors
- `invalid_offset()`: Invalid offset in compressed data
- `too_big()` / `too_small()`: Size validation failures

### Data Access Errors
- `missing_data()`: Expected data not found
- `file_size_error()`: File size limit exceeded
- `path_not_found()`: Filesystem path doesn't exist
- `access_denied()`: Permission denied

### Registry Errors
- `registry_key_not_found()`: Registry key doesn't exist
- `registry_value_not_found()`: Registry value doesn't exist
- `registry_invalid_type()`: Wrong registry value type
- `registry_cell_error()`: Registry cell parsing error
- `registry_hive_error()`: Registry hive parsing error

### Cast Errors
- `cast_error()`: General type conversion failure
- `value_out_of_range()`: Value too large/small for target type

### Timestamp Errors
- `illegal_timestamp()`: Invalid timestamp value
- `timestamp_out_of_range()`: Timestamp outside valid range

### I/O Errors
- `io_error()`: Standard I/O error with context

### Generic Errors
- `other()`: Uncategorized errors (use sparingly)
- `no_more_data()`: End of iteration

See individual method documentation for detailed usage examples and parameters.
*/

use crate::core::path::{FPath, FPathBuf};

/// Type alias for Results that may return forensic parsing errors
pub type ForensicResult<T> = Result<T, ForensicError>;

#[allow(clippy::from_over_into)]
impl<T> Into<ForensicResult<T>> for ForensicError {
    fn into(self) -> ForensicResult<T> {
        Err(self)
    }
}

// Macro for creating buffer bounds checking errors
#[macro_export]
macro_rules! ensure_buffer_size {
    ($buffer:expr, $pos:expr, $size:expr, $data_type:literal) => {
        let required = ($pos).checked_add($size).unwrap_or(usize::MAX);
        if required > $buffer.len() {
            return Err($crate::err::ForensicError::buffer_too_small(
                required,
                $buffer.len(),
                $data_type,
            ));
        }
    };
}

// Macro for creating buffer range validation
#[macro_export]
macro_rules! ensure_buffer_range {
    ($buffer:expr, $start:expr, $end:expr) => {
        if $end > $buffer.len() || $start > $end {
            return Err($crate::err::ForensicError::buffer_invalid_range(
                $start,
                $end,
                $buffer.len(),
            ));
        }
    };
}

// Macro for creating format validation errors
#[macro_export]
macro_rules! ensure_format {
    ($condition:expr, $artifact:literal, $reason:literal) => {
        if !$condition {
            return Err($crate::err::ForensicError::invalid_format(
                $artifact, $reason,
            ));
        }
    };
}

/// Macro for ensuring a value is at least X size:
///
/// length >= min_length
///
/// ensure_min_length!(min_length, length, operation);
/// ```rust
/// fn test() -> forensic_rs::err::ForensicResult<()> {
///     forensic_rs::ensure_min_length!(10, 20, "20 >= 20");
///     forensic_rs::ensure_min_length!(10, 10, "10 >= 10");
///     forensic_rs::ensure_min_length!(10,  5, "5 !>= 10");
///     Ok(())
/// }
/// assert!(test().unwrap_err().to_string().contains("5 !>= 10"));
/// ```
#[macro_export]
macro_rules! ensure_min_length {
    ($min_length:expr, $length:expr, $operation:literal) => {
        if ($length as usize) < ($min_length as usize) {
            return Err($crate::err::ForensicError::too_small(
                $operation,
                $length as _,
                $min_length as _,
            ));
        }
    };
}

/// Macro for ensuring a value is less than a maximum
///
/// length < max_length
///
/// ensure_max_length!(max_length, length, operation);
/// ```rust
/// fn test() -> forensic_rs::err::ForensicResult<()> {
///     
///     forensic_rs::ensure_max_length!(10, 9, "10 > 9");
///     forensic_rs::ensure_max_length!(10,  5, "10 > 5");
///     forensic_rs::ensure_max_length!(10, 20, "10 !> 20");
///     Ok(())
/// }
/// assert!(test().unwrap_err().to_string().contains("10 !> 20"));
/// ```
#[macro_export]
macro_rules! ensure_max_length {
    ($max_length:expr, $length:expr, $operation:literal) => {
        if ($length as usize) >= ($max_length as usize) {
            return Err($crate::err::ForensicError::too_big(
                $operation,
                $length as u64,
                $max_length as u64,
            ));
        }
    };
}

// Macro for creating version validation errors
#[macro_export]
macro_rules! ensure_version {
    ($found:expr, $expected:expr, $artifact:literal) => {
        if $found != $expected {
            return Err($crate::err::ForensicError::invalid_version(
                $artifact, $expected, $found,
            ));
        }
    };
}

// Macro for creating compression errors
#[macro_export]
macro_rules! compression_error {
    ($algorithm:literal, $reason:literal) => {
        $crate::err::ForensicError::compression_error($algorithm, $reason)
    };
}

// Macro for invalid offset errors
#[macro_export]
macro_rules! invalid_offset {
    ($operation:literal, $offset:expr, $file_size:expr) => {
        $crate::err::ForensicError::invalid_offset($operation, $offset, $file_size)
    };
}

// Macro for missing data errors
#[macro_export]
macro_rules! missing_data {
    ($data_type:literal, $context:literal) => {
        $crate::err::ForensicError::missing_data(
            $data_type,
            $crate::prelude::CompactString::const_new($context),
        )
    };
    ($data_type:literal, $fmt:literal, $($arg:tt)+) => {
        $crate::err::ForensicError::missing_data(
            $data_type,
            $crate::prelude::CompactString::from(std::format!($fmt, $($arg)+)),
        )
    };
}

/// `registry_key_not_found!(hive)` or `registry_key_not_found!(hive, key_path)`.
#[macro_export]
macro_rules! registry_key_not_found {
    ($hive:expr) => {
        $crate::err::ForensicError::registry_key_not_found($hive, None)
    };
    ($hive:expr, $key_path:expr) => {
        $crate::err::ForensicError::registry_key_not_found(
            $hive,
            Some($crate::prelude::CompactString::from($key_path)),
        )
    };
}

/// `registry_value_not_found!(hive, key_path, value_name)`.
#[macro_export]
macro_rules! registry_value_not_found {
    ($hive:expr, $key_path:expr, $value_name:expr) => {
        $crate::err::ForensicError::registry_value_not_found(
            $hive,
            Some($crate::prelude::CompactString::from($key_path)),
            $value_name,
        )
    };
}

use compact_str::CompactString;

use crate::core::limits::LimitExceeded;
use crate::traits::registry::PredefinedHive;

/// What a caller should *do* about a [`ForensicError`], independent of which
/// subsystem raised it. Get it with [`ForensicError::kind`], which looks
/// through [`ForensicError::Contextualized`] wrappers.
///
/// The distinction forensic code needs most is [`ErrorKind::NotFound`]
/// (an expected absence: the key, value, file or record is just not there)
/// versus everything else (the read itself failed). Keep the two apart:
/// absence is usually not reported, a failure always is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[non_exhaustive]
pub enum ErrorKind {
    /// The requested key, value, path or data does not exist.
    NotFound,
    /// Recognized, but this build or backend cannot handle it.
    Unsupported,
    /// The evidence is malformed: truncated, bad magic, inconsistent
    /// structure, an out-of-range timestamp, a failed decompression.
    Corrupt,
    /// An I/O failure reading the evidence.
    Io,
    /// A resource budget (nesting depth, expanded bytes, entry count,
    /// expansion ratio, in-memory size) was exceeded.
    LimitExceeded,
    /// The operation was cancelled.
    Cancelled,
    /// Access was refused by the OS or by an access policy.
    Denied,
    /// Anything else: type conversions, invalid handles, uncategorized
    /// [`ForensicError::Other`] errors.
    Other,
}

impl std::fmt::Display for ErrorKind {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            ErrorKind::NotFound => "not found",
            ErrorKind::Unsupported => "unsupported",
            ErrorKind::Corrupt => "corrupt",
            ErrorKind::Io => "io",
            ErrorKind::LimitExceeded => "limit exceeded",
            ErrorKind::Cancelled => "cancelled",
            ErrorKind::Denied => "denied",
            ErrorKind::Other => "other",
        })
    }
}

/// The main error type for forensic artifact parsing operations.
///
/// `ForensicError` provides a comprehensive error handling system optimized for forensic
/// analysis workflows. Each variant contains structured information about the error
/// context, making debugging and error handling more effective.
///
/// ## Error Categories
///
/// ### Buffer Errors
/// The most common errors in binary parsing. These occur when reading data from buffers.
/// - Use `buffer_too_small()` when not enough data is available
/// - Use `buffer_out_of_bounds()` when accessing beyond buffer limits
/// - Use `buffer_invalid_range()` when range parameters are invalid
///
/// ### Format Errors  
/// Errors related to file format validation and parsing.
/// - Use `invalid_format()` for general format validation failures
/// - Use `invalid_version()` when file version doesn't match expectations
/// - Use `invalid_magic()` when magic bytes/signatures don't match
/// - Use `format_corrupted()` when data appears corrupted at a specific location
///
/// ### Compression Errors
/// Errors during compression/decompression operations.
/// - Use `compression_error()` for algorithm-specific issues
/// - Use `invalid_offset()` for offset validation in compressed data
/// - Use `too_big()`/`too_small()` for size validation
///
/// ### Data Access Errors
/// File system and data availability errors.
/// - Use `missing_data()` when expected data is not found
/// - Use `file_size_error()` when file size constraints are violated
/// - Use `path_not_found()` for missing file paths
/// - Use `access_denied()` for permission issues
///
/// ### Registry Errors
/// Windows registry-specific errors with rich context.
/// - Use `registry_key_not_found()` for missing registry keys
/// - Use `registry_value_not_found()` for missing registry values  
/// - Use `registry_invalid_value_type()` for type validation
///
/// ### Cast Errors
/// Type conversion and casting failures.
/// - Use `cast_error()` for general conversion issues
/// - Use `value_out_of_range()` when values don't fit target types
///
/// ### Timestamp Errors
/// Time validation and conversion errors.
/// - Use `illegal_timestamp()` for invalid timestamp values
/// - Use `timestamp_out_of_range()` for timestamps outside valid ranges
///
/// ## Usage Examples
///
/// ```ignore
/// use forensic_rs::prelude::*;
///
/// // Buffer validation
/// fn parse_header(data: &[u8]) -> ForensicResult<Header> {
///     if data.len() < 16 {
///         return Err(ForensicError::buffer_too_small(16, data.len(), "file_header"));
///     }
///     // ... parsing logic
/// }
///
/// // Format validation
/// fn validate_pe_signature(data: &[u8]) -> ForensicResult<()> {
///     if &data[0..2] != b"MZ" {
///         return Err(ForensicError::invalid_magic("PE", "MZ",
///             format!("{:02X}{:02X}", data[0], data[1])));
///     }
///     Ok(())
/// }
///
/// // Registry operations
/// fn get_install_date(reg: &Registry) -> ForensicResult<u32> {
///     reg.get_value("SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion", "InstallDate")
///         .ok_or_else(|| ForensicError::registry_value_not_found(
///             Some(CompactString::const_new("HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion")),
///             CompactString::const_new("InstallDate")
///         ))
/// }
/// ```
#[derive(Debug)]
#[non_exhaustive]
pub enum ForensicError {
    /// Buffer access and bounds checking errors
    ///
    /// These are the most common errors in binary parsing, occurring when there's
    /// insufficient data or invalid memory access patterns.
    Buffer(BufferError),

    /// File format validation and parsing errors
    ///
    /// Used when parsing structured data formats like PE files, registry hives, etc.
    Format(FormatError),

    /// Compression and decompression errors
    ///
    /// Errors from compression algorithms like LZNT1, Xpress, etc.
    Compression(CompressionError),

    /// File system and data access errors
    ///
    /// Issues with file availability, permissions, and data retrieval.
    DataAccess(DataAccessError),

    /// Windows registry-specific errors
    ///
    /// Specialized errors for registry operations with rich contextual information.
    Registry(RegistryError),

    /// Type conversion and casting errors
    ///
    /// Failures when converting between different data types.
    Cast(CastError),

    /// Timestamp validation and conversion errors
    ///
    /// Issues with time-related data parsing and validation.
    Timestamp(TimestampError),

    /// Standard I/O operation errors
    ///
    /// Wrapper for `std::io::Error` with additional context.
    Io {
        /// The underlying I/O error kind
        kind: std::io::ErrorKind,
        /// Additional context about the operation that failed
        context: CompactString,
        /// Original I/O error, when one is available.
        source: Option<std::sync::Arc<std::io::Error>>,
    },

    /// Generic fallback for uncategorized errors
    ///
    /// Use this sparingly - prefer specific error types when possible.
    Other {
        /// Category identifier for the error type
        category: &'static str,
        /// Human-readable error message
        message: String,
    },

    /// The operation was cancelled through a
    /// [`CancellationToken`](crate::core::cancel::CancellationToken) before it
    /// finished. Not a failure of the evidence or of the code.
    Cancelled {
        /// The component that observed the cancellation (`"MountResolver"`, ...).
        operation: &'static str,
    },

    /// A resource budget from [`Limits`](crate::core::limits::Limits) was hit
    /// while expanding hostile or oversized evidence. Reportable: a zip bomb
    /// in a collection is itself an observation.
    LimitExceeded {
        /// The component that enforced the limit.
        operation: &'static str,
        /// Which budget was exceeded, with the observed and allowed values.
        limit: LimitExceeded,
    },

    /// The input is recognized, but this build or backend cannot handle it
    /// (a compression codec compiled out, a format version or registry
    /// feature not implemented, a capability the backend lacks). Distinct
    /// from [`ErrorKind::Corrupt`]: the evidence is not known to be wrong.
    Unsupported {
        /// What is not supported (`"lz4 journal payload"`, `"REG_LINK"`).
        feature: CompactString,
        /// Where it was encountered.
        context: CompactString,
    },

    /// Wraps another error with filesystem path and/or byte-offset context,
    /// attached after construction via [`ForensicError::with_path`]/
    /// [`ForensicError::with_offset`] (RFC 0001 §6).
    ///
    /// This is how a lower-level error with no path field at origin (e.g. a
    /// `Buffer`/`Format` error deep in a parser) gets annotated by an outer
    /// frame that knows which file was being scanned, without every
    /// category needing its own path field. Registry path context is
    /// unaffected — `RegistryError::{KeyNotFound,ValueNotFound}` already
    /// carry a hive-relative `key_path`, a different grammar than a
    /// filesystem `FPath`, and keep using that mechanism instead.
    Contextualized {
        /// The underlying error.
        inner: Box<ForensicError>,
        /// Filesystem path being processed when this error occurred.
        path: Option<Box<FPathBuf>>,
        /// Byte offset into the source being processed.
        offset: Option<u64>,
    },
}

/// Buffer access and bounds checking errors
///
/// These errors occur during binary data parsing when there are memory access issues.
/// They provide detailed information about buffer sizes and access patterns to help
/// with debugging parsing logic.
///
/// ## Usage Examples
///
/// ```rust
/// use forensic_rs::prelude::*;
///
/// fn read_u32(data: &[u8], offset: usize) -> ForensicResult<u32> {
///     if offset + 4 > data.len() {
///         return Err(ForensicError::buffer_too_small(
///             offset + 4, data.len(), "u32 value"
///         ));
///     }
///     Ok(u32::from_le_bytes([data[offset], data[offset+1], data[offset+2], data[offset+3]]))
/// }
///
/// fn validate_range(data: &[u8], start: usize, end: usize) -> ForensicResult<()> {
///     if end > data.len() || start > end {
///         return Err(ForensicError::buffer_invalid_range(start, end, data.len()));
///     }
///     Ok(())
/// }
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum BufferError {
    /// Buffer doesn't contain enough data for the requested operation
    ///
    /// This is the most common buffer error, occurring when trying to read
    /// more data than is available in the buffer.
    TooSmall {
        /// Number of bytes required for the operation
        required: usize,
        /// Number of bytes actually available in the buffer
        available: usize,
        /// Description of the data type being read (e.g., "PE header", "DWORD")
        data_type: &'static str,
    },

    /// Attempted to access buffer at position beyond its bounds
    ///
    /// Used when a specific position is accessed that exceeds the buffer size.
    OutOfBounds {
        /// The position that was accessed
        position: usize,
        /// The actual size of the buffer
        buffer_size: usize,
    },

    /// Invalid range specification for buffer access
    ///
    /// Used when range parameters don't make sense (e.g., start > end,
    /// or range extends beyond buffer).
    InvalidRange {
        /// Start position of the range
        start: usize,
        /// End position of the range  
        end: usize,
        /// The actual size of the buffer
        buffer_size: usize,
    },
}

impl std::fmt::Display for BufferError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            BufferError::TooSmall {
                required,
                available,
                data_type,
            } => {
                write!(
                    f,
                    "Buffer too small for {}: need {} bytes, only {} available",
                    data_type, required, available
                )
            }
            BufferError::OutOfBounds {
                position,
                buffer_size,
            } => {
                write!(
                    f,
                    "Buffer access out of bounds: position {} exceeds buffer size {}",
                    position, buffer_size
                )
            }
            BufferError::InvalidRange {
                start,
                end,
                buffer_size,
            } => {
                write!(
                    f,
                    "Invalid buffer range [{}, {}): exceeds buffer size {}",
                    start, end, buffer_size
                )
            }
        }
    }
}

/// File format validation and parsing errors
///
/// These errors occur when parsing structured file formats. They provide context
/// about which artifact type was being parsed and what validation failed.
///
/// ## Usage Examples
///
/// ```ignore
/// use forensic_rs::prelude::*;
///
/// fn parse_pe_header(data: &[u8]) -> ForensicResult<PEHeader> {
///     // Check magic bytes
///     if &data[0..2] != b"MZ" {
///         return Err(ForensicError::invalid_magic("PE", "MZ",
///             format!("{:02X} {:02X}", data[0], data[1])));
///     }
///     
///     // Check version
///     let version = u16::from_le_bytes([data[4], data[5]]);
///     if version != 0x014C {
///         return Err(ForensicError::invalid_version("PE", 0x014C, version as u32));
///     }
///     
///     // Check for corruption
///     let checksum_pos = 64;
///     if data.len() < checksum_pos + 4 {
///         return Err(ForensicError::format_corrupted("PE", checksum_pos as u64,
///             CompactString::const_new("Missing checksum field")));
///     }
///     
///     Ok(PEHeader { /* ... */ })
/// }
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum FormatError {
    /// General format validation failure
    ///
    /// Use this for format-specific validation that doesn't fit other categories.
    Invalid {
        /// Type of artifact being parsed (e.g., "PE", "registry_hive", "prefetch")
        artifact_type: &'static str,
        /// Detailed description of what validation failed
        reason: CompactString,
    },

    /// File version doesn't match expectations
    ///
    /// Used when the file version field doesn't match what the parser expects.
    InvalidVersion {
        /// Type of artifact being parsed
        artifact_type: &'static str,
        /// The version number expected by the parser
        expected: u32,
        /// The version number found in the file
        found: u32,
    },

    /// Magic bytes/signature doesn't match expectations
    ///
    /// Used when file signatures or magic values don't match the expected format.
    InvalidMagic {
        /// Type of artifact being parsed
        artifact_type: &'static str,
        /// The expected magic bytes/signature
        expected: &'static str,
        /// The actual magic bytes found in the file
        found: CompactString,
    },

    /// Data appears corrupted at a specific location
    ///
    /// Used when the file structure suggests corruption or truncation.
    Corrupted {
        /// Type of artifact being parsed
        artifact_type: &'static str,
        /// Byte position where corruption was detected
        position: u64,
        /// Description of the corruption detected
        reason: CompactString,
    },
}

impl std::fmt::Display for FormatError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            FormatError::Invalid {
                artifact_type,
                reason,
            } => {
                write!(f, "Invalid {} format: {}", artifact_type, reason)
            }
            FormatError::InvalidVersion {
                artifact_type,
                expected,
                found,
            } => {
                write!(
                    f,
                    "Invalid {} version: expected {}, found {}",
                    artifact_type, expected, found
                )
            }
            FormatError::InvalidMagic {
                artifact_type,
                expected,
                found,
            } => {
                write!(
                    f,
                    "Invalid {} magic bytes: expected '{}', found '{}'",
                    artifact_type, expected, found
                )
            }
            FormatError::Corrupted {
                artifact_type,
                position,
                reason,
            } => {
                write!(
                    f,
                    "Corrupted {} at position {}: {}",
                    artifact_type, position, reason
                )
            }
        }
    }
}

/// Compression and decompression algorithm errors
///
/// These errors occur when working with compressed data using algorithms like
/// LZNT1, Xpress, Xpress Huffman, etc. They provide context about the specific
/// algorithm and operation that failed.
///
/// ## Usage Examples
///
/// ```ignore
/// use forensic_rs::prelude::*;
///
/// fn decompress_lznt1(compressed: &[u8], output: &mut [u8]) -> ForensicResult<usize> {
///     if compressed.len() < 4 {
///         return Err(ForensicError::too_small("LZNT1 decompression",
///             compressed.len() as u64, 4));
///     }
///     
///     let offset = read_offset_from_header(compressed)?;
///     if offset < 0 || offset as u64 > compressed.len() as u64 {
///         return Err(ForensicError::invalid_offset("LZNT1 decompression",
///             offset, compressed.len() as u64));
///     }
///     
///     // ... decompression logic
///     Ok(output.len())
/// }
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum CompressionError {
    /// Algorithm-specific error during compression/decompression
    ///
    /// Use this for errors specific to compression algorithms that don't fit
    /// other categories.
    AlgorithmError {
        /// Name of the compression algorithm (e.g., "LZNT1", "Xpress", "XpressHuff")
        algorithm: &'static str,
        /// Detailed description of the algorithm error
        reason: CompactString,
    },

    /// Invalid offset encountered during compression operations
    ///
    /// Used when offset values in compressed data are invalid or out of bounds.
    InvalidOffset {
        /// Description of the operation being performed
        operation: &'static str,
        /// The invalid offset value (can be negative)
        offset: i64,
        /// Size of the file/buffer being processed
        file_size: u64,
    },

    /// Length value exceeds maximum allowed
    ///
    /// Used when compression parameters or data lengths are too large.
    TooBig {
        /// Description of the operation being performed
        operation: &'static str,
        /// The length value that was too large
        length: u64,
        /// Maximum allowed length
        max_length: u64,
    },

    /// Length value is below minimum required
    ///
    /// Used when compression parameters or data lengths are too small.
    TooSmall {
        /// Description of the operation being performed  
        operation: &'static str,
        /// The length value that was too small
        length: u64,
        /// Minimum required length
        min_length: u64,
    },
}

impl std::fmt::Display for CompressionError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            CompressionError::AlgorithmError { algorithm, reason } => {
                write!(f, "{} compression error: {}", algorithm, reason)
            }
            CompressionError::InvalidOffset {
                operation,
                offset,
                file_size,
            } => {
                write!(
                    f,
                    "Invalid offset {} during {} (file size: {})",
                    offset, operation, file_size
                )
            }
            CompressionError::TooBig {
                operation,
                length,
                max_length,
            } => {
                write!(
                    f,
                    "Invalid length {} during {}: exceeds maximum {}",
                    length, operation, max_length
                )
            }
            CompressionError::TooSmall {
                operation,
                length,
                min_length,
            } => {
                write!(
                    f,
                    "Invalid length {} during {}: less than minimum {}",
                    length, operation, min_length
                )
            }
        }
    }
}

/// Data access and file system operation errors
///
/// These errors occur when accessing files, directories, or other data sources.
/// They provide context about what resource was being accessed and why it failed.
///
/// ## Usage Examples
///
/// ```ignore
/// use forensic_rs::prelude::*;
///
/// fn load_file(path: &str) -> ForensicResult<Vec<u8>> {
///     let metadata = std::fs::metadata(path)
///         .map_err(|_| ForensicError::path_not_found(path))?;
///     
///     if metadata.len() > 100_000_000 {
///         return Err(ForensicError::file_size_error("file_loading",
///             100_000_000, metadata.len()));
///     }
///     
///     std::fs::read(path)
///         .map_err(|_| ForensicError::access_denied(path.into(),
///             CompactString::const_new("Permission denied")))
/// }
///
/// fn parse_directory_entries(entries: &[u8]) -> ForensicResult<Vec<Entry>> {
///     if entries.is_empty() {
///         return Err(ForensicError::missing_data("directory_entries",
///             CompactString::const_new("Directory contains no entries")));
///     }
///     // ... parsing logic
/// }
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum DataAccessError {
    /// Expected data is missing or not found
    ///
    /// Use this when data that should exist is not available.
    Missing {
        /// Type of data that was expected (e.g., "file", "registry_key", "metadata")
        data_type: &'static str,
        /// Additional context about what was missing and where
        context: CompactString,
    },

    /// File size exceeds allowed limits
    ///
    /// Used when files are larger than expected or allowed by the parser.
    FileSizeExceeded {
        /// Description of the operation that has size limits
        operation: &'static str,
        /// Maximum allowed file size
        max_size: u64,
        /// Actual size of the file
        actual_size: u64,
    },

    /// File or directory path not found
    ///
    /// Used when filesystem paths don't exist.
    PathNotFound {
        /// The path that was not found
        path: String,
    },

    /// Access denied to a resource
    ///
    /// Used when permission issues prevent accessing a resource.
    AccessDenied {
        /// The resource that couldn't be accessed
        resource: CompactString,
        /// Additional context about the access denial
        context: CompactString,
    },

    /// No more data available for iteration
    ///
    /// Used when iterating over data sources and reaching the end.
    NoMoreData,
}

impl std::fmt::Display for DataAccessError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            DataAccessError::Missing { data_type, context } => {
                write!(f, "Missing {}: {}", data_type, context)
            }
            DataAccessError::FileSizeExceeded {
                operation,
                max_size,
                actual_size,
            } => {
                write!(
                    f,
                    "File size error during {}: {} bytes exceeds maximum {}",
                    operation, actual_size, max_size
                )
            }
            DataAccessError::PathNotFound { path } => {
                write!(f, "Path not found: {}", path)
            }
            DataAccessError::AccessDenied { resource, context } => {
                write!(f, "Access denied to {}: {}", resource, context)
            }
            DataAccessError::NoMoreData => {
                write!(f, "No more content/data/files")
            }
        }
    }
}

/// Windows registry-specific errors with rich contextual information
///
/// These errors provide detailed context for registry operations, including
/// hive keys, paths, and value names to make debugging easier.
///
/// ## Usage Examples
///
/// ```ignore
/// use forensic_rs::prelude::*;
///
/// fn get_windows_version(registry: &Registry) -> ForensicResult<String> {
///     let key = PredefinedHive::LocalMachine;
///     let path = "SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion";
///     let value_name = "ProductName";
///     
///     registry.get_value(key, path, value_name)
///         .ok_or_else(|| ForensicError::registry_value_not_found(
///             key, Some(path.into()), value_name.into()
///         ))
/// }
///
/// fn validate_registry_cell(data: &[u8], offset: u64) -> ForensicResult<()> {
///     if data.len() < 8 {
///         return Err(ForensicError::Registry(RegistryError::CellStructure {
///             cell_type: "key_node",
///             offset,
///             expected_type: "NK cell with minimum 8 bytes"
///         }));
///     }
///     Ok(())
/// }
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum RegistryError {
    /// Registry key not found at the specified path
    ///
    /// Used when attempting to access a registry key that doesn't exist.
    KeyNotFound {
        /// The registry hive key (e.g., HKEY_LOCAL_MACHINE), when the backend
        /// knows it. A live backend opening below a non-root handle does not.
        key: Option<PredefinedHive>,
        /// Optional sub-path within the hive
        key_path: Option<CompactString>,
    },

    /// Registry value not found within a key
    ///
    /// Used when attempting to access a registry value that doesn't exist.
    ValueNotFound {
        /// The registry hive key where the value was expected, when known.
        key: Option<PredefinedHive>,
        /// Optional sub-path within the hive  
        key_path: Option<CompactString>,
        /// Name of the value that was not found
        value_name: CompactString,
    },

    /// Registry value has wrong data type
    ///
    /// Used when a registry value exists but has a different type than expected.
    InvalidValueType {
        /// The expected registry value type (e.g., "REG_DWORD", "REG_SZ")
        expected: &'static str,
        /// The actual type found in the registry
        found: CompactString,
    },

    /// Invalid registry handle encountered
    ///
    /// Used when registry handle values are invalid or corrupted.
    InvalidHandle {
        /// The invalid handle value
        handle: i64,
    },

    /// Registry cell structure validation failed
    ///
    /// Used when parsing registry hive cells and the structure is invalid.
    CellStructure {
        /// Type of registry cell being parsed (e.g., "key_node", "value_node")
        cell_type: &'static str,
        /// Offset in the hive where the error occurred
        offset: u64,
        /// Description of the expected cell structure
        expected_type: &'static str,
    },
}

impl From<RegistryError> for ForensicError {
    fn from(value: RegistryError) -> Self {
        ForensicError::Registry(value)
    }
}
impl<T> From<RegistryError> for ForensicResult<T> {
    fn from(value: RegistryError) -> Self {
        Err(ForensicError::Registry(value))
    }
}

fn write_registry_location(
    f: &mut std::fmt::Formatter<'_>,
    key: &Option<PredefinedHive>,
    key_path: &Option<CompactString>,
) -> std::fmt::Result {
    match (key, key_path) {
        (Some(key), Some(path)) => write!(f, "{key}\\{path}"),
        (Some(key), None) => write!(f, "{key}"),
        (None, Some(path)) => write!(f, "{path}"),
        (None, None) => write!(f, "<unknown key>"),
    }
}

impl std::fmt::Display for RegistryError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            RegistryError::KeyNotFound { key, key_path } => {
                write!(f, "Registry key not found: ")?;
                write_registry_location(f, key, key_path)
            }
            RegistryError::ValueNotFound {
                key,
                key_path,
                value_name,
            } => {
                write!(f, "Registry value {} not found: ", value_name)?;
                write_registry_location(f, key, key_path)
            }
            RegistryError::InvalidValueType { expected, found } => {
                write!(
                    f,
                    "Invalid registry value type: expected {}, found {}",
                    expected, found
                )
            }
            RegistryError::InvalidHandle { handle } => {
                write!(f, "Invalid handle {}", handle)
            }
            RegistryError::CellStructure {
                cell_type,
                offset,
                expected_type,
            } => {
                write!(
                    f,
                    "Invalid {} type at offset={}. Expected {}",
                    cell_type, offset, expected_type
                )
            }
        }
    }
}

/// Type conversion and casting errors
///
/// These errors occur when converting between different data types, especially
/// when parsing binary data or converting registry values.
///
/// ## Usage Examples
///
/// ```ignore
/// use forensic_rs::prelude::*;
///
/// fn registry_value_to_u32(value: &RegistryValue) -> ForensicResult<u32> {
///     match value {
///         RegistryValue::DWord(val) => Ok(*val),
///         RegistryValue::QWord(val) => {
///             if *val > u32::MAX as u64 {
///                 Err(ForensicError::value_out_of_range(val.to_string().into(), "u32"))
///             } else {
///                 Ok(*val as u32)
///             }
///         },
///         other => Err(ForensicError::cast_error("RegistryValue", "u32",
///             format!("Cannot convert {:?} to u32", other).into()))
///     }
/// }
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum CastError {
    /// General type conversion failure
    ///
    /// Used when types are fundamentally incompatible for conversion.
    InvalidConversion {
        /// The source type name
        from_type: &'static str,
        /// The target type name
        to_type: &'static str,
        /// Explanation of why the conversion failed
        reason: CompactString,
    },

    /// Value is outside the valid range for the target type
    ///
    /// Used when the value could theoretically be converted but is too large/small.
    ValueOutOfRange {
        /// The value that couldn't be converted (as string)
        value: CompactString,
        /// The target type that couldn't accommodate the value
        target_type: &'static str,
    },
}

impl std::fmt::Display for CastError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            CastError::InvalidConversion {
                from_type,
                to_type,
                reason,
            } => {
                write!(
                    f,
                    "Cannot cast from {} to {}: {}",
                    from_type, to_type, reason
                )
            }
            CastError::ValueOutOfRange { value, target_type } => {
                write!(
                    f,
                    "Value '{}' is out of range for type {}",
                    value, target_type
                )
            }
        }
    }
}

/// Timestamp validation and conversion errors
///
/// These errors occur when working with time-related data in forensic artifacts.
/// Timestamps are common in many file formats and registry entries.
///
/// ## Usage Examples
///
/// ```ignore
/// use forensic_rs::prelude::*;
///
/// fn parse_filetime(filetime: u64) -> ForensicResult<SystemTime> {
///     // FILETIME epoch is January 1, 1601
///     let filetime_epoch = 116444736000000000u64; // 100-nanosecond intervals
///     
///     if filetime < filetime_epoch {
///         return Err(ForensicError::illegal_timestamp(filetime,
///             CompactString::const_new("FILETIME before epoch (1601-01-01)")));
///     }
///     
///     let unix_timestamp = (filetime - filetime_epoch) / 10_000_000;
///     if unix_timestamp > i64::MAX as u64 {
///         return Err(ForensicError::timestamp_out_of_range(
///             unix_timestamp, 0, i64::MAX as u64));
///     }
///     
///     // ... conversion logic
/// }
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum TimestampError {
    /// Timestamp value is invalid or malformed
    ///
    /// Used when timestamp values don't make sense or are corrupted.
    Invalid {
        /// The invalid timestamp value
        timestamp: u64,
        /// Explanation of why the timestamp is invalid
        reason: CompactString,
    },

    /// Timestamp is outside acceptable range
    ///
    /// Used when timestamp values are too large or small for the context.
    OutOfRange {
        /// The out-of-range timestamp value
        timestamp: u64,
        /// Minimum acceptable timestamp value
        min: u64,
        /// Maximum acceptable timestamp value  
        max: u64,
    },
}

impl std::fmt::Display for TimestampError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            TimestampError::Invalid { timestamp, reason } => {
                write!(f, "Invalid timestamp {}: {}", timestamp, reason)
            }
            TimestampError::OutOfRange {
                timestamp,
                min,
                max,
            } => {
                write!(f, "Timestamp {} out of range [{}, {}]", timestamp, min, max)
            }
        }
    }
}

impl ForensicError {
    /// Creates a "no more data" error for iteration scenarios
    ///
    /// Use this when iterating over data sources and reaching the end.
    ///
    /// # Examples
    /// ```ignore
    /// use forensic_rs::prelude::*;
    ///
    /// fn next_entry(&mut self) -> ForensicResult<Entry> {
    ///     if self.position >= self.data.len() {
    ///         return Err(ForensicError::no_more_data());
    ///     }
    ///     // ... return next entry
    /// }
    /// ```
    pub fn no_more_data() -> Self {
        Self::DataAccess(DataAccessError::NoMoreData)
    }

    // ========================================================================
    // Buffer Error Constructors
    // ========================================================================

    /// Creates a buffer too small error
    ///
    /// Use this when attempting to read more data than is available in a buffer.
    ///
    /// # Parameters
    /// - `required`: Number of bytes needed for the operation
    /// - `available`: Number of bytes actually available
    /// - `data_type`: Description of what was being read (e.g., "PE header", "u32")
    ///
    /// # Examples
    /// ```ignore
    /// use forensic_rs::prelude::*;
    ///
    /// fn read_header(data: &[u8]) -> ForensicResult<Header> {
    ///     if data.len() < 64 {
    ///         return Err(ForensicError::buffer_too_small(64, data.len(), "file header"));
    ///     }
    ///     // ... parse header
    /// }
    /// ```
    pub fn buffer_too_small(required: usize, available: usize, data_type: &'static str) -> Self {
        Self::Buffer(BufferError::TooSmall {
            required,
            available,
            data_type,
        })
    }

    /// Creates a buffer out of bounds error
    ///
    /// Use this when accessing a specific position beyond the buffer's bounds.
    ///
    /// # Parameters
    /// - `position`: The position that was accessed
    /// - `buffer_size`: The actual size of the buffer
    ///
    /// # Examples
    /// ```rust
    /// use forensic_rs::prelude::*;
    ///
    /// fn read_at_offset(data: &[u8], offset: usize) -> ForensicResult<u8> {
    ///     if offset >= data.len() {
    ///         return Err(ForensicError::buffer_out_of_bounds(offset, data.len()));
    ///     }
    ///     Ok(data[offset])
    /// }
    /// ```
    pub fn buffer_out_of_bounds(position: usize, buffer_size: usize) -> Self {
        Self::Buffer(BufferError::OutOfBounds {
            position,
            buffer_size,
        })
    }

    /// Creates a buffer invalid range error
    ///
    /// Use this when range parameters don't make sense (start > end, range too large, etc.).
    ///
    /// # Parameters
    /// - `start`: Start position of the invalid range
    /// - `end`: End position of the invalid range
    /// - `buffer_size`: The actual size of the buffer
    ///
    /// # Examples
    /// ```rust
    /// use forensic_rs::prelude::*;
    ///
    /// fn read_range(data: &[u8], start: usize, end: usize) -> ForensicResult<&[u8]> {
    ///     if end > data.len() || start > end {
    ///         return Err(ForensicError::buffer_invalid_range(start, end, data.len()));
    ///     }
    ///     Ok(&data[start..end])
    /// }
    /// ```
    pub fn buffer_invalid_range(start: usize, end: usize, buffer_size: usize) -> Self {
        Self::Buffer(BufferError::InvalidRange {
            start,
            end,
            buffer_size,
        })
    }

    // ========================================================================
    // Format Error Constructors
    // ========================================================================

    /// Creates a general format validation error
    ///
    /// Use this for format-specific validation that doesn't fit other categories.
    ///
    /// # Parameters
    /// - `artifact_type`: Type of artifact being parsed (e.g., "PE", "prefetch")
    /// - `reason`: Detailed description of the validation failure
    ///
    /// # Examples
    /// ```ignore
    /// use forensic_rs::prelude::*;
    ///
    /// fn validate_pe_sections(sections: &[Section]) -> ForensicResult<()> {
    ///     if sections.is_empty() {
    ///         return Err(ForensicError::invalid_format("PE", "No sections found"));
    ///     }
    ///     Ok(())
    /// }
    /// ```
    pub fn invalid_format(artifact_type: &'static str, reason: impl Into<CompactString>) -> Self {
        Self::Format(FormatError::Invalid {
            artifact_type,
            reason: reason.into(),
        })
    }

    /// Creates a version mismatch error
    ///
    /// Use this when file versions don't match parser expectations.
    ///
    /// # Parameters
    /// - `artifact_type`: Type of artifact being parsed
    /// - `expected`: The version number expected by the parser
    /// - `found`: The version number found in the file
    ///
    /// # Examples  
    /// ```ignore
    /// use forensic_rs::prelude::*;
    ///
    /// fn parse_prefetch(data: &[u8]) -> ForensicResult<Prefetch> {
    ///     let version = u32::from_le_bytes([data[0], data[1], data[2], data[3]]);
    ///     if version != 30 {
    ///         return Err(ForensicError::invalid_version("prefetch", 30, version));
    ///     }
    ///     // ... continue parsing
    /// }
    /// ```
    pub fn invalid_version(artifact_type: &'static str, expected: u32, found: u32) -> Self {
        Self::Format(FormatError::InvalidVersion {
            artifact_type,
            expected,
            found,
        })
    }

    /// Creates a magic bytes/signature mismatch error
    ///
    /// Use this when file signatures don't match expected values.
    ///
    /// # Parameters
    /// - `artifact_type`: Type of artifact being parsed
    /// - `expected`: The expected magic bytes/signature
    /// - `found`: The actual magic bytes found
    ///
    /// # Examples
    /// ```rust
    /// use forensic_rs::prelude::*;
    ///
    /// fn validate_pe_signature(data: &[u8]) -> ForensicResult<()> {
    ///     if &data[0..2] != b"MZ" {
    ///         return Err(ForensicError::invalid_magic("PE", "MZ",
    ///             format!("{:02X}{:02X}", data[0], data[1])));
    ///     }
    ///     Ok(())
    /// }
    /// ```
    pub fn invalid_magic(
        artifact_type: &'static str,
        expected: &'static str,
        found: impl Into<CompactString>,
    ) -> Self {
        Self::Format(FormatError::InvalidMagic {
            artifact_type,
            expected,
            found: found.into(),
        })
    }

    /// Creates a format corruption error at a specific location
    ///
    /// Use this when data appears corrupted or truncated.
    ///
    /// # Parameters
    /// - `artifact_type`: Type of artifact being parsed
    /// - `position`: Byte position where corruption was detected
    /// - `reason`: Description of the corruption
    ///
    /// # Examples
    /// ```ignore
    /// use forensic_rs::prelude::*;
    ///
    /// fn parse_section_table(data: &[u8], offset: u64) -> ForensicResult<Vec<Section>> {
    ///     if (offset as usize + 40) > data.len() {
    ///         return Err(ForensicError::format_corrupted("PE", offset,
    ///             CompactString::const_new("Section table extends beyond file")));
    ///     }
    ///     // ... parse sections
    /// }
    /// ```
    pub fn format_corrupted(
        artifact_type: &'static str,
        position: u64,
        reason: CompactString,
    ) -> Self {
        Self::Format(FormatError::Corrupted {
            artifact_type,
            position,
            reason,
        })
    }

    // ========================================================================
    // Registry Error Constructors (Simplified)
    // ========================================================================

    /// Creates a registry cell parsing error
    ///
    /// Use this when parsing individual registry cells (nodes) fails.
    ///
    /// # Parameters  
    /// - `cell_type`: Type of registry cell (e.g., "key_node", "value_node")
    /// - `reason`: Description of why the cell parsing failed
    ///
    /// # Examples
    /// ```ignore
    /// use forensic_rs::prelude::*;
    ///
    /// fn parse_key_node(data: &[u8]) -> ForensicResult<KeyNode> {
    ///     if data.len() < 20 {
    ///         return Err(ForensicError::registry_cell_error("key_node",
    ///             "Cell too small for key node header"));
    ///     }
    ///     // ... parse key node
    /// }
    /// ```
    pub fn registry_cell_error(cell_type: &'static str, reason: impl Into<CompactString>) -> Self {
        Self::Format(FormatError::Invalid {
            artifact_type: cell_type,
            reason: reason.into(),
        })
    }

    /// Creates a registry hive parsing error  
    ///
    /// Use this when parsing registry hive structures fails.
    ///
    /// # Parameters
    /// - `hive_type`: Type of hive (e.g., "SYSTEM", "SAM", "SOFTWARE")
    /// - `reason`: Description of why the hive parsing failed
    ///
    /// # Examples
    /// ```ignore
    /// use forensic_rs::prelude::*;
    ///
    /// fn parse_hive_header(data: &[u8]) -> ForensicResult<HiveHeader> {
    ///     if &data[0..4] != b"regf" {
    ///         return Err(ForensicError::registry_hive_error("registry_hive",
    ///             "Invalid hive signature"));
    ///     }
    ///     // ... parse hive header  
    /// }
    /// ```
    pub fn registry_hive_error(hive_type: &'static str, reason: impl Into<CompactString>) -> Self {
        Self::Format(FormatError::Invalid {
            artifact_type: hive_type,
            reason: reason.into(),
        })
    }

    // ========================================================================
    // Compression Error Constructors
    // ========================================================================

    /// Creates a compression algorithm error
    ///
    /// Use this for algorithm-specific errors during compression/decompression.
    ///
    /// # Parameters
    /// - `algorithm`: Name of the compression algorithm (e.g., "LZNT1", "Xpress")
    /// - `reason`: Description of the algorithm error
    ///
    /// # Examples
    /// ```ignore
    /// use forensic_rs::prelude::*;
    ///
    /// fn decompress_lznt1(data: &[u8]) -> ForensicResult<Vec<u8>> {
    ///     if data[0] & 0x8000 == 0 {
    ///         return Err(ForensicError::compression_error("LZNT1",
    ///             "Invalid compression flag in header"));
    ///     }
    ///     // ... decompression logic
    /// }
    /// ```
    pub fn compression_error(algorithm: &'static str, reason: impl Into<CompactString>) -> Self {
        Self::Compression(CompressionError::AlgorithmError {
            algorithm,
            reason: reason.into(),
        })
    }

    /// Creates an invalid offset error for compression operations
    ///
    /// Use this when offset values in compressed data are invalid.
    ///
    /// # Parameters
    /// - `operation`: Description of the compression operation
    /// - `offset`: The invalid offset value (can be negative)
    /// - `file_size`: Size of the file/buffer being processed
    ///
    /// # Examples  
    /// ```rust
    /// use forensic_rs::prelude::*;
    ///
    /// fn validate_compression_offset(offset: i64, data_size: u64) -> ForensicResult<()> {
    ///     if offset < 0 || offset as u64 >= data_size {
    ///         return Err(ForensicError::invalid_offset("decompression", offset, data_size));
    ///     }
    ///     Ok(())
    /// }
    /// ```
    pub fn invalid_offset(operation: &'static str, offset: i64, file_size: u64) -> Self {
        Self::Compression(CompressionError::InvalidOffset {
            operation,
            offset,
            file_size,
        })
    }

    /// Creates a "length too big" error for compression operations
    ///
    /// Use this when length values exceed maximum allowed sizes.
    ///
    /// # Parameters
    /// - `operation`: Description of the compression operation
    /// - `length`: The length value that was too large
    /// - `max_length`: Maximum allowed length
    ///
    /// # Examples
    /// ```rust  
    /// use forensic_rs::prelude::*;
    ///
    /// fn validate_decompressed_size(size: u64) -> ForensicResult<()> {
    ///     const MAX_DECOMPRESSED_SIZE: u64 = 100_000_000; // 100MB
    ///     if size > MAX_DECOMPRESSED_SIZE {
    ///         return Err(ForensicError::too_big("decompression", size, MAX_DECOMPRESSED_SIZE));
    ///     }
    ///     Ok(())
    /// }
    /// ```
    pub fn too_big(operation: &'static str, length: u64, max_length: u64) -> Self {
        Self::Compression(CompressionError::TooBig {
            operation,
            length,
            max_length,
        })
    }

    /// Creates a "length too small" error for compression operations
    ///
    /// Use this when length values are below minimum requirements.
    ///
    /// # Parameters
    /// - `operation`: Description of the compression operation
    /// - `length`: The length value that was too small
    /// - `min_length`: Minimum required length
    ///
    /// # Examples
    /// ```rust
    /// use forensic_rs::prelude::*;
    ///
    /// fn validate_compressed_data(data: &[u8]) -> ForensicResult<()> {
    ///     const MIN_COMPRESSED_SIZE: u64 = 16; // Minimum for headers
    ///     if (data.len() as u64) < MIN_COMPRESSED_SIZE {
    ///         return Err(ForensicError::too_small("compression parsing",
    ///             data.len() as u64, MIN_COMPRESSED_SIZE));
    ///     }
    ///     Ok(())
    /// }
    /// ```
    pub fn too_small(operation: &'static str, length: u64, min_length: u64) -> Self {
        Self::Compression(CompressionError::TooSmall {
            operation,
            length,
            min_length,
        })
    }

    // ========================================================================
    // Data Access Error Constructors
    // ========================================================================

    /// Creates a missing data error
    ///
    /// Use this when expected data is not available or not found.
    ///
    /// # Parameters
    /// - `data_type`: Type of data that was missing (e.g., "file", "metadata")
    /// - `context`: Additional context about what was missing
    ///
    /// # Examples
    /// ```ignore
    /// use forensic_rs::prelude::*;
    ///
    /// fn get_file_metadata(path: &str) -> ForensicResult<Metadata> {
    ///     std::fs::metadata(path)
    ///         .map_err(|_| ForensicError::missing_data("file_metadata",
    ///             format!("Could not read metadata for {}", path).into()))
    /// }
    /// ```
    pub fn missing_data(data_type: &'static str, context: CompactString) -> Self {
        Self::DataAccess(DataAccessError::Missing { data_type, context })
    }

    /// Creates a file size error
    ///
    /// Use this when files exceed allowed size limits.
    ///
    /// # Parameters
    /// - `operation`: Description of the operation with size limits
    /// - `max_size`: Maximum allowed file size
    /// - `actual_size`: Actual size of the file
    ///
    /// # Examples
    /// ```rust
    /// use forensic_rs::prelude::*;
    ///
    /// fn load_small_file(path: &str) -> ForensicResult<Vec<u8>> {
    ///     let metadata = std::fs::metadata(path)?;
    ///     const MAX_SIZE: u64 = 10_000_000; // 10MB
    ///     
    ///     if metadata.len() > MAX_SIZE {
    ///         return Err(ForensicError::file_size_error("small_file_loading",
    ///             MAX_SIZE, metadata.len()));
    ///     }
    ///     std::fs::read(path).map_err(Into::into)
    /// }
    /// ```
    pub fn file_size_error(operation: &'static str, max_size: u64, actual_size: u64) -> Self {
        Self::DataAccess(DataAccessError::FileSizeExceeded {
            operation,
            max_size,
            actual_size,
        })
    }

    /// Creates a path not found error
    ///
    /// Use this when filesystem paths don't exist.
    ///
    /// # Parameters
    /// - `path`: The path that was not found
    ///
    /// # Examples
    /// ```rust
    /// use forensic_rs::prelude::*;
    ///
    /// fn ensure_path_exists(path: &str) -> ForensicResult<()> {
    ///     if !std::path::Path::new(path).exists() {
    ///         return Err(ForensicError::path_not_found(path.to_string()));
    ///     }
    ///     Ok(())
    /// }
    /// ```
    pub fn path_not_found(path: impl Into<FPathBuf>) -> Self {
        let path = path.into();
        Self::DataAccess(DataAccessError::PathNotFound {
            path: path.to_string(),
        })
        .with_path(path)
    }

    /// Creates an access denied error
    ///
    /// Use this when permission issues prevent accessing resources.
    ///
    /// # Parameters
    /// - `resource`: The resource that couldn't be accessed
    /// - `context`: Additional context about the access denial
    ///
    /// # Examples
    /// ```ignore
    /// use forensic_rs::prelude::*;
    ///
    /// fn read_protected_file(path: &str) -> ForensicResult<Vec<u8>> {
    ///     std::fs::read(path)
    ///         .map_err(|e| match e.kind() {
    ///             std::io::ErrorKind::PermissionDenied =>
    ///                 ForensicError::access_denied(path, "Permission denied"),
    ///             _ => ForensicError::from(e)
    ///         })
    /// }
    /// ```
    pub fn access_denied(
        resource: impl Into<CompactString>,
        context: impl Into<CompactString>,
    ) -> Self {
        Self::DataAccess(DataAccessError::AccessDenied {
            resource: resource.into(),
            context: context.into(),
        })
    }

    // ========================================================================
    // Registry Error Constructors (High-Level)
    // ========================================================================

    /// Creates a registry key not found error
    ///
    /// Use this when attempting to access a registry key that doesn't exist.
    ///
    /// # Parameters
    /// - `key`: The registry hive key (e.g., HKEY_LOCAL_MACHINE)
    /// - `key_path`: Optional sub-path within the hive
    ///
    /// # Examples
    /// ```ignore
    /// use forensic_rs::prelude::*;
    ///
    /// fn get_registry_key(hive: PredefinedHive, path: &str) -> ForensicResult<RegistryKey> {
    ///     // ... attempt to find key
    ///     Err(ForensicError::registry_key_not_found(hive, Some(path.into())))
    /// }
    /// ```
    pub fn registry_key_not_found(
        key: impl Into<Option<PredefinedHive>>,
        key_path: Option<CompactString>,
    ) -> Self {
        Self::Registry(RegistryError::KeyNotFound {
            key: key.into(),
            key_path,
        })
    }

    /// Creates a registry value not found error
    ///
    /// Use this when attempting to access a registry value that doesn't exist.
    ///
    /// # Parameters
    /// - `key`: The registry hive key where the value was expected
    /// - `key_path`: Optional sub-path within the hive
    /// - `value_name`: Name of the value that was not found
    ///
    /// # Examples
    /// ```ignore
    /// use forensic_rs::prelude::*;
    ///
    /// fn get_windows_version() -> ForensicResult<String> {
    ///     // ... attempt to read ProductName value
    ///     Err(ForensicError::registry_value_not_found(
    ///         PredefinedHive::LocalMachine,
    ///         Some(CompactString::const_new("SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion")),
    ///         CompactString::const_new("ProductName")
    ///     ))
    /// }
    /// ```
    pub fn registry_value_not_found(
        key: impl Into<Option<PredefinedHive>>,
        key_path: Option<CompactString>,
        value_name: impl Into<CompactString>,
    ) -> Self {
        Self::Registry(RegistryError::ValueNotFound {
            key: key.into(),
            key_path,
            value_name: value_name.into(),
        })
    }

    /// Whether this is a registry key or value that doesn't exist: "absent", which a caller
    /// usually tolerates, as opposed to a read that failed. Looks through
    /// [`with_path`](Self::with_path)/[`with_offset`](Self::with_offset) context.
    pub fn is_registry_not_found(&self) -> bool {
        match self {
            Self::Registry(
                RegistryError::KeyNotFound { .. } | RegistryError::ValueNotFound { .. },
            ) => true,
            Self::Contextualized { inner, .. } => inner.is_registry_not_found(),
            _ => false,
        }
    }

    /// Whether the source or backend does not provide or handle this at all
    /// ([`ForensicError::Unsupported`]), as opposed to failing to read it. Looks through context
    /// wrappers.
    pub fn is_unsupported(&self) -> bool {
        match self {
            Self::Unsupported { .. } => true,
            Self::Contextualized { inner, .. } => inner.is_unsupported(),
            _ => false,
        }
    }

    /// Whether this is a filesystem path that doesn't exist: either
    /// [`DataAccessError::PathNotFound`] or an I/O error of kind
    /// [`std::io::ErrorKind::NotFound`]. Looks through
    /// [`with_path`](Self::with_path)/[`with_offset`](Self::with_offset) context.
    pub fn is_path_not_found(&self) -> bool {
        match self {
            Self::DataAccess(DataAccessError::PathNotFound { .. }) => true,
            Self::Io { kind, .. } => *kind == std::io::ErrorKind::NotFound,
            Self::Contextualized { inner, .. } => inner.is_path_not_found(),
            _ => false,
        }
    }

    /// `true` when this is an expected absence of any kind (registry key or
    /// value, path, missing data), looking through `Contextualized`. Use it
    /// to tell "not there" from "failed to read"; see [`ErrorKind`].
    pub fn is_not_found(&self) -> bool {
        self.kind() == ErrorKind::NotFound
    }

    /// What a caller should do about this error, independent of the
    /// subsystem that raised it. Looks through `Contextualized`.
    pub fn kind(&self) -> ErrorKind {
        match self {
            Self::Buffer(_) => ErrorKind::Corrupt,
            Self::Format(FormatError::InvalidVersion { .. }) => ErrorKind::Unsupported,
            Self::Format(_) => ErrorKind::Corrupt,
            Self::Compression(CompressionError::TooBig { .. }) => ErrorKind::LimitExceeded,
            Self::Compression(_) => ErrorKind::Corrupt,
            Self::DataAccess(e) => match e {
                DataAccessError::Missing { .. } | DataAccessError::PathNotFound { .. } => {
                    ErrorKind::NotFound
                }
                DataAccessError::FileSizeExceeded { .. } => ErrorKind::LimitExceeded,
                DataAccessError::AccessDenied { .. } => ErrorKind::Denied,
                _ => ErrorKind::Other,
            },
            Self::Registry(e) => match e {
                RegistryError::KeyNotFound { .. } | RegistryError::ValueNotFound { .. } => {
                    ErrorKind::NotFound
                }
                RegistryError::CellStructure { .. } => ErrorKind::Corrupt,
                _ => ErrorKind::Other,
            },
            Self::Cast(_) => ErrorKind::Other,
            Self::Timestamp(_) => ErrorKind::Corrupt,
            Self::Io { kind, .. } => match kind {
                std::io::ErrorKind::NotFound => ErrorKind::NotFound,
                std::io::ErrorKind::PermissionDenied => ErrorKind::Denied,
                std::io::ErrorKind::UnexpectedEof | std::io::ErrorKind::InvalidData => {
                    ErrorKind::Corrupt
                }
                std::io::ErrorKind::Unsupported => ErrorKind::Unsupported,
                _ => ErrorKind::Io,
            },
            Self::Other { .. } => ErrorKind::Other,
            Self::Cancelled { .. } => ErrorKind::Cancelled,
            Self::LimitExceeded { .. } => ErrorKind::LimitExceeded,
            Self::Unsupported { .. } => ErrorKind::Unsupported,
            Self::Contextualized { inner, .. } => inner.kind(),
        }
    }

    /// The operation was cancelled through a cancellation token.
    pub fn cancelled(operation: &'static str) -> Self {
        Self::Cancelled { operation }
    }

    /// A [`Limits`](crate::core::limits::Limits) budget was exceeded.
    pub fn limit_exceeded(operation: &'static str, limit: LimitExceeded) -> Self {
        Self::LimitExceeded { operation, limit }
    }

    /// The input is recognized but cannot be handled by this build/backend, or the source does
    /// not provide this kind of data at all (a memory backend without handles). Distinct from
    /// missing data: nothing is missing from the evidence. Test for it with
    /// [`Self::is_unsupported`].
    pub fn unsupported(
        feature: impl Into<CompactString>,
        context: impl Into<CompactString>,
    ) -> Self {
        Self::Unsupported {
            feature: feature.into(),
            context: context.into(),
        }
    }

    /// The [`LimitExceeded`] carried by this error, looking through `Contextualized`.
    pub fn limit(&self) -> Option<&LimitExceeded> {
        match self {
            Self::LimitExceeded { limit, .. } => Some(limit),
            Self::Contextualized { inner, .. } => inner.limit(),
            _ => None,
        }
    }

    /// Creates a registry value type validation error
    ///
    /// Use this when a registry value exists but has the wrong data type.
    ///
    /// # Parameters
    /// - `expected`: The expected registry value type (e.g., "REG_DWORD")
    /// - `found`: The actual type found in the registry
    ///
    /// # Examples
    /// ```ignore
    /// use forensic_rs::prelude::*;
    ///
    /// fn get_dword_value(value: &RegistryValue) -> ForensicResult<u32> {
    ///     match value {
    ///         RegistryValue::DWord(val) => Ok(*val),
    ///         other => Err(ForensicError::registry_invalid_type("REG_DWORD",
    ///             format!("{:?}", other)))
    ///     }
    /// }
    /// ```
    pub fn registry_invalid_type(expected: &'static str, found: impl Into<CompactString>) -> Self {
        Self::Registry(RegistryError::InvalidValueType {
            expected,
            found: found.into(),
        })
    }

    /// Creates an invalid registry handle error
    ///
    /// Use this when registry handle values are invalid or corrupted.
    ///
    /// # Parameters
    /// - `handle`: The invalid handle value
    ///
    /// # Examples
    /// ```rust
    /// use forensic_rs::prelude::*;
    ///
    /// fn validate_registry_handle(handle: i64) -> ForensicResult<()> {
    ///     if handle < 0 || handle > i32::MAX as i64 {
    ///         return Err(ForensicError::registry_invalid_handle(handle));
    ///     }
    ///     Ok(())
    /// }
    /// ```
    pub fn registry_invalid_handle(handle: i64) -> Self {
        Self::Registry(RegistryError::InvalidHandle { handle })
    }

    /// Creates a registry cell structure error
    ///
    /// Use this when parsing registry hive cells and the structure is invalid.
    ///
    /// # Parameters
    /// - `cell_type`: Type of registry cell being parsed
    /// - `offset`: Offset in the hive where the error occurred
    /// - `expected_type`: Description of expected cell structure
    ///
    /// # Examples
    /// ```ignore
    /// use forensic_rs::prelude::*;
    ///
    /// fn parse_registry_cell(data: &[u8], offset: u64) -> ForensicResult<Cell> {
    ///     if data.len() < 8 {
    ///         return Err(ForensicError::registry_cell_structure_error(
    ///             "key_node", offset, "NK cell with minimum 8 bytes"));
    ///     }
    ///     // ... parse cell
    /// }
    /// ```
    pub fn registry_cell_structure_error(
        cell_type: &'static str,
        offset: u64,
        expected_type: &'static str,
    ) -> Self {
        Self::Registry(RegistryError::CellStructure {
            cell_type,
            offset,
            expected_type,
        })
    }

    // ========================================================================
    // Cast Error Constructors
    // ========================================================================

    /// Creates a type conversion error
    ///
    /// Use this for general type conversion failures.
    ///
    /// # Parameters
    /// - `from_type`: The source type name
    /// - `to_type`: The target type name
    /// - `reason`: Explanation of why the conversion failed
    ///
    /// # Examples
    /// ```ignore
    /// use forensic_rs::prelude::*;
    ///
    /// fn convert_registry_value(value: &RegistryValue) -> ForensicResult<String> {
    ///     match value {
    ///         RegistryValue::String(s) => Ok(s.clone()),
    ///         RegistryValue::DWord(_) => Err(ForensicError::cast_error(
    ///             "REG_DWORD", "String", CompactString::const_new("DWORD values cannot be converted to strings"))),
    ///         // ... other variants
    ///     }
    /// }
    /// ```
    pub fn cast_error(
        from_type: &'static str,
        to_type: &'static str,
        reason: CompactString,
    ) -> Self {
        Self::Cast(CastError::InvalidConversion {
            from_type,
            to_type,
            reason,
        })
    }

    /// Creates a value out of range error
    ///
    /// Use this when values are too large/small for the target type.
    ///
    /// # Parameters
    /// - `value`: The value that couldn't be converted (as string)
    /// - `target_type`: The target type that couldn't accommodate the value
    ///
    /// # Examples
    /// ```rust
    /// use forensic_rs::prelude::*;
    ///
    /// fn u64_to_u32(value: u64) -> ForensicResult<u32> {
    ///     if value > u32::MAX as u64 {
    ///         return Err(ForensicError::value_out_of_range(value.to_string(), "u32"));
    ///     }
    ///     Ok(value as u32)
    /// }
    /// ```
    pub fn value_out_of_range(value: impl Into<CompactString>, target_type: &'static str) -> Self {
        Self::Cast(CastError::ValueOutOfRange {
            value: value.into(),
            target_type,
        })
    }

    // ========================================================================
    // Timestamp Error Constructors
    // ========================================================================

    /// Creates an invalid timestamp error
    ///
    /// Use this when timestamp values are malformed or don't make sense.
    ///
    /// # Parameters
    /// - `timestamp`: The invalid timestamp value
    /// - `reason`: Explanation of why the timestamp is invalid
    ///
    /// # Examples
    /// ```ignore
    /// use forensic_rs::prelude::*;
    ///
    /// fn parse_filetime(filetime: u64) -> ForensicResult<SystemTime> {
    ///     const FILETIME_EPOCH: u64 = 116444736000000000;
    ///     if filetime < FILETIME_EPOCH {
    ///         return Err(ForensicError::illegal_timestamp(filetime,
    ///             CompactString::const_new("FILETIME before epoch (1601-01-01)")));
    ///     }
    ///     // ... conversion logic
    /// }
    /// ```
    pub fn illegal_timestamp(timestamp: u64, reason: CompactString) -> Self {
        Self::Timestamp(TimestampError::Invalid { timestamp, reason })
    }

    /// Creates a timestamp out of range error
    ///
    /// Use this when timestamps are outside acceptable bounds.
    ///
    /// # Parameters
    /// - `timestamp`: The out-of-range timestamp value
    /// - `min`: Minimum acceptable timestamp value
    /// - `max`: Maximum acceptable timestamp value
    ///
    /// # Examples
    /// ```rust
    /// use forensic_rs::prelude::*;
    ///
    /// fn validate_unix_timestamp(timestamp: u64) -> ForensicResult<()> {
    ///     const MIN_UNIX: u64 = 0; // 1970-01-01
    ///     const MAX_UNIX: u64 = 2147483647; // 2038-01-19 (32-bit limit)
    ///     
    ///     if timestamp < MIN_UNIX || timestamp > MAX_UNIX {
    ///         return Err(ForensicError::timestamp_out_of_range(timestamp, MIN_UNIX, MAX_UNIX));
    ///     }
    ///     Ok(())
    /// }
    /// ```
    pub fn timestamp_out_of_range(timestamp: u64, min: u64, max: u64) -> Self {
        Self::Timestamp(TimestampError::OutOfRange {
            timestamp,
            min,
            max,
        })
    }

    // ========================================================================
    // I/O Error Constructors
    // ========================================================================

    /// Creates an I/O error with additional context
    ///
    /// Use this to wrap standard I/O errors with forensic-specific context.
    ///
    /// # Parameters
    /// - `kind`: The I/O error kind from `std::io::ErrorKind`
    /// - `context`: Additional context about the failed operation
    ///
    /// # Examples
    /// ```rust
    /// use forensic_rs::prelude::*;
    ///
    /// fn read_evidence_file(path: &str) -> ForensicResult<Vec<u8>> {
    ///     std::fs::read(path)
    ///         .map_err(|e| ForensicError::io_error(e.kind(),
    ///             format!("Failed to read evidence file: {}", path)))
    /// }
    /// ```
    pub fn io_error(kind: std::io::ErrorKind, context: impl Into<CompactString>) -> Self {
        Self::Io {
            kind,
            context: context.into(),
            source: None,
        }
    }

    /// Creates an I/O error while preserving the original source error.
    ///
    /// Prefer this constructor, or `From<std::io::Error>`, when an I/O
    /// operation has already produced an error. The source remains available
    /// through [`std::error::Error::source`].
    pub fn io_error_with_source(error: std::io::Error, context: impl Into<CompactString>) -> Self {
        Self::Io {
            kind: error.kind(),
            context: context.into(),
            source: Some(std::sync::Arc::new(error)),
        }
    }

    // ========================================================================
    // Generic Error Constructors
    // ========================================================================

    /// Creates a generic error for uncategorized cases
    ///
    /// Use this sparingly - prefer specific error types when possible.
    ///
    /// # Parameters
    /// - `category`: Category identifier for the error type
    /// - `message`: Human-readable error message
    ///
    /// # Examples
    /// ```rust
    /// use forensic_rs::prelude::*;
    ///
    /// fn some_operation() -> ForensicResult<()> {
    ///     // Only use this when no specific error type fits
    ///     Err(ForensicError::other("custom_operation",
    ///         "Something unexpected happened".to_string()))
    /// }
    /// ```
    pub fn other(category: &'static str, message: String) -> Self {
        Self::Other { category, message }
    }

    // ========================================================================
    // Context attachment (RFC 0001 §6) — filesystem-only. Registry path
    // context stays on `RegistryError::{KeyNotFound,ValueNotFound}.key_path`
    // (a different, hive-relative grammar); `.with_path()`/`.path()` do not
    // apply to it.
    // ========================================================================

    /// Attaches (or replaces) filesystem path context. Chainable at the call
    /// site: `some_op().map_err(|e| e.with_path(&path))?`.
    pub fn with_path(self, path: impl Into<FPathBuf>) -> Self {
        let path = Some(Box::new(path.into()));
        match self {
            Self::Contextualized { inner, offset, .. } => Self::Contextualized {
                inner,
                path,
                offset,
            },
            other => Self::Contextualized {
                inner: Box::new(other),
                path,
                offset: None,
            },
        }
    }

    /// Attaches (or replaces) a byte-offset into the source being processed.
    pub fn with_offset(self, offset: u64) -> Self {
        match self {
            Self::Contextualized { inner, path, .. } => Self::Contextualized {
                inner,
                path,
                offset: Some(offset),
            },
            other => Self::Contextualized {
                inner: Box::new(other),
                path: None,
                offset: Some(offset),
            },
        }
    }

    /// The filesystem path attached via [`Self::with_path`] (or
    /// [`Self::path_not_found`]'s auto-populated one), if any.
    pub fn path(&self) -> Option<&FPath> {
        match self {
            Self::Contextualized { path: Some(p), .. } => Some(p.as_path()),
            _ => None,
        }
    }

    /// The byte offset attached via [`Self::with_offset`], if any.
    pub fn offset(&self) -> Option<u64> {
        match self {
            Self::Contextualized { offset, .. } => *offset,
            _ => None,
        }
    }
}

impl Clone for ForensicError {
    fn clone(&self) -> Self {
        match self {
            Self::Buffer(e) => Self::Buffer(e.clone()),
            Self::Format(e) => Self::Format(e.clone()),
            Self::Compression(e) => Self::Compression(e.clone()),
            Self::DataAccess(e) => Self::DataAccess(e.clone()),
            Self::Registry(e) => Self::Registry(e.clone()),
            Self::Cast(e) => Self::Cast(e.clone()),
            Self::Timestamp(e) => Self::Timestamp(e.clone()),
            Self::Io {
                kind,
                context,
                source,
            } => Self::Io {
                kind: *kind,
                context: context.clone(),
                source: source.clone(),
            },
            Self::Other { category, message } => Self::Other {
                category,
                message: message.clone(),
            },
            Self::Cancelled { operation } => Self::Cancelled { operation },
            Self::LimitExceeded { operation, limit } => Self::LimitExceeded {
                operation,
                limit: *limit,
            },
            Self::Unsupported { feature, context } => Self::Unsupported {
                feature: feature.clone(),
                context: context.clone(),
            },
            Self::Contextualized {
                inner,
                path,
                offset,
            } => Self::Contextualized {
                inner: inner.clone(),
                path: path.clone(),
                offset: *offset,
            },
        }
    }
}

impl PartialEq for ForensicError {
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::Buffer(e1), Self::Buffer(e2)) => e1 == e2,
            (Self::Format(e1), Self::Format(e2)) => e1 == e2,
            (Self::Compression(e1), Self::Compression(e2)) => e1 == e2,
            (Self::DataAccess(e1), Self::DataAccess(e2)) => e1 == e2,
            (Self::Registry(e1), Self::Registry(e2)) => e1 == e2,
            (Self::Cast(e1), Self::Cast(e2)) => e1 == e2,
            (Self::Timestamp(e1), Self::Timestamp(e2)) => e1 == e2,
            (
                Self::Io {
                    kind: k1,
                    context: c1,
                    ..
                },
                Self::Io {
                    kind: k2,
                    context: c2,
                    ..
                },
            ) => k1 == k2 && c1 == c2,
            (
                Self::Other {
                    category: c1,
                    message: m1,
                },
                Self::Other {
                    category: c2,
                    message: m2,
                },
            ) => c1 == c2 && m1 == m2,
            (Self::Cancelled { operation: o1 }, Self::Cancelled { operation: o2 }) => o1 == o2,
            (
                Self::LimitExceeded {
                    operation: o1,
                    limit: l1,
                },
                Self::LimitExceeded {
                    operation: o2,
                    limit: l2,
                },
            ) => o1 == o2 && l1 == l2,
            (
                Self::Unsupported {
                    feature: f1,
                    context: c1,
                },
                Self::Unsupported {
                    feature: f2,
                    context: c2,
                },
            ) => f1 == f2 && c1 == c2,
            (
                Self::Contextualized {
                    inner: i1,
                    path: p1,
                    offset: o1,
                },
                Self::Contextualized {
                    inner: i2,
                    path: p2,
                    offset: o2,
                },
            ) => i1 == i2 && p1 == p2 && o1 == o2,
            _ => false,
        }
    }
}

impl Eq for ForensicError {}

impl From<std::io::Error> for ForensicError {
    fn from(e: std::io::Error) -> Self {
        ForensicError::io_error_with_source(e, CompactString::const_new("IO operation failed"))
    }
}

impl From<String> for ForensicError {
    fn from(value: String) -> Self {
        ForensicError::Other {
            category: "generic",
            message: value,
        }
    }
}

impl From<&str> for ForensicError {
    fn from(value: &str) -> Self {
        ForensicError::Other {
            category: "generic",
            message: value.to_string(),
        }
    }
}

impl From<&String> for ForensicError {
    fn from(value: &String) -> Self {
        ForensicError::Other {
            category: "generic",
            message: value.clone(),
        }
    }
}

impl std::fmt::Display for ForensicError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ForensicError::Buffer(err) => err.fmt(f),
            ForensicError::Format(err) => err.fmt(f),
            ForensicError::Compression(err) => err.fmt(f),
            ForensicError::DataAccess(err) => err.fmt(f),
            ForensicError::Registry(err) => err.fmt(f),
            ForensicError::Cast(err) => err.fmt(f),
            ForensicError::Timestamp(err) => err.fmt(f),
            ForensicError::Io { kind, context, .. } => {
                write!(f, "IO error ({:?}): {}", kind, context)
            }
            ForensicError::Other { category, message } => {
                write!(f, "{} error: {}", category, message)
            }
            ForensicError::Cancelled { operation } => write!(f, "{operation}: cancelled"),
            ForensicError::LimitExceeded { operation, limit } => {
                write!(f, "{operation}: limit exceeded: {limit}")
            }
            ForensicError::Unsupported { feature, context } => {
                write!(f, "unsupported: {feature} ({context})")
            }
            ForensicError::Contextualized {
                inner,
                path,
                offset,
            } => {
                inner.fmt(f)?;
                if let Some(path) = path {
                    write!(f, " (path: {path})")?;
                }
                if let Some(offset) = offset {
                    write!(f, " (offset: {offset:#x})")?;
                }
                Ok(())
            }
        }
    }
}

impl std::error::Error for ForensicError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            ForensicError::Io {
                source: Some(source),
                ..
            } => Some(source.as_ref()),
            ForensicError::Contextualized { inner, .. } => {
                std::error::Error::source(inner.as_ref())
            }
            _ => None,
        }
    }
}

#[test]
fn error_compatible_with_anyhow() {
    fn this_returns_error() -> anyhow::Result<u64> {
        let value = second_function()?;
        Ok(value)
    }
    fn second_function() -> ForensicResult<u64> {
        Err(ForensicError::invalid_format(
            "prefetch",
            "Invalid prefetch format",
        ))
    }

    let error = this_returns_error().unwrap_err();
    let frns_err = error.downcast_ref::<ForensicError>().unwrap();
    assert_eq!(
        &ForensicError::invalid_format("prefetch", "Invalid prefetch format"),
        frns_err
    );
}

#[test]
fn io_error_preserves_source() {
    let error = ForensicError::io_error_with_source(
        std::io::Error::from(std::io::ErrorKind::PermissionDenied),
        "reading evidence file",
    );

    let source = std::error::Error::source(&error).expect("I/O source must be retained");
    assert_eq!(source.to_string(), "permission denied");
    assert_eq!(
        error.to_string(),
        "IO error (PermissionDenied): reading evidence file"
    );
}

#[test]
fn with_path_attaches_context_and_is_retrievable() {
    let err = ForensicError::buffer_too_small(4, 2, "u32").with_path("C:\\evidence\\file.bin");
    assert_eq!(err.path().unwrap().as_str(), "C:/evidence/file.bin");
    assert!(err.to_string().contains("path: C:/evidence/file.bin"));
}

#[test]
fn with_offset_attaches_context_and_is_retrievable() {
    let err = ForensicError::buffer_too_small(4, 2, "u32").with_offset(0x1a3);
    assert_eq!(err.offset(), Some(0x1a3));
    assert!(err.to_string().contains("offset: 0x1a3"));
}

#[test]
fn with_path_then_with_offset_accumulates_both() {
    let err = ForensicError::no_more_data()
        .with_path("C:\\evidence\\file.bin")
        .with_offset(16);
    assert_eq!(err.path().unwrap().as_str(), "C:/evidence/file.bin");
    assert_eq!(err.offset(), Some(16));
}

#[test]
fn path_without_context_is_none() {
    let err = ForensicError::no_more_data();
    assert_eq!(err.path(), None);
    assert_eq!(err.offset(), None);
}

#[test]
fn path_not_found_auto_populates_path_context() {
    let err = ForensicError::path_not_found("C:\\missing\\file.txt");
    assert_eq!(err.path().unwrap().as_str(), "C:/missing/file.txt");
}

#[test]
fn contextualized_error_clones_and_compares_equal() {
    let a = ForensicError::no_more_data()
        .with_path("C:\\a")
        .with_offset(1);
    let b = ForensicError::no_more_data()
        .with_path("C:\\a")
        .with_offset(1);
    assert_eq!(a, a.clone());
    assert_eq!(a, b);
}

#[cfg(test)]
mod kind_and_macro_tests {
    use super::*;
    use crate::core::limits::LimitExceeded;

    #[test]
    fn kind_looks_through_context() {
        let err = ForensicError::missing_data("SRUM table", CompactString::const_new("absent"))
            .with_path("C:/Windows/System32/sru/SRUDB.dat")
            .with_offset(4);
        assert_eq!(err.kind(), ErrorKind::NotFound);
        assert!(err.is_not_found());
    }

    #[test]
    fn kind_classifies_every_family() {
        let cases = [
            (
                ForensicError::buffer_too_small(4, 2, "u32"),
                ErrorKind::Corrupt,
            ),
            (
                ForensicError::invalid_format("hive", "bad"),
                ErrorKind::Corrupt,
            ),
            (
                ForensicError::invalid_version("hive", 1, 2),
                ErrorKind::Unsupported,
            ),
            (
                ForensicError::too_big("lznt1", 10, 5),
                ErrorKind::LimitExceeded,
            ),
            (
                ForensicError::registry_key_not_found(PredefinedHive::LocalMachine, None),
                ErrorKind::NotFound,
            ),
            (ForensicError::path_not_found("C:/x"), ErrorKind::NotFound),
            (
                ForensicError::access_denied("C:/x", "read"),
                ErrorKind::Denied,
            ),
            (
                ForensicError::from(std::io::Error::from(std::io::ErrorKind::UnexpectedEof)),
                ErrorKind::Corrupt,
            ),
            (
                ForensicError::from(std::io::Error::from(std::io::ErrorKind::Interrupted)),
                ErrorKind::Io,
            ),
            (
                ForensicError::cancelled("MountResolver"),
                ErrorKind::Cancelled,
            ),
            (
                ForensicError::limit_exceeded(
                    "MountResolver",
                    LimitExceeded::NestingDepth { at: 9, max: 8 },
                ),
                ErrorKind::LimitExceeded,
            ),
            (
                ForensicError::unsupported("lz4", "journal"),
                ErrorKind::Unsupported,
            ),
            (ForensicError::other("x", "y".into()), ErrorKind::Other),
        ];
        for (err, kind) in cases {
            assert_eq!(err.kind(), kind, "{err}");
            assert_eq!(err.clone(), err);
        }
    }

    #[test]
    fn limit_is_retrievable_through_context() {
        let err = ForensicError::limit_exceeded(
            "SplitRawFactory",
            LimitExceeded::EntriesPerContainer { at: 5, max: 4 },
        )
        .with_path("case.001");
        assert_eq!(
            err.limit(),
            Some(&LimitExceeded::EntriesPerContainer { at: 5, max: 4 })
        );
        assert!(
            err.to_string()
                .contains("container entry count 5 exceeds limit 4")
        );
    }

    #[test]
    fn error_macros_build_the_documented_errors() {
        fn max_len(len: usize) -> ForensicResult<()> {
            let max = 10usize;
            crate::ensure_max_length!(max, len, "record");
            Ok(())
        }
        assert!(max_len(3).is_ok());
        assert_eq!(max_len(10).unwrap_err().kind(), ErrorKind::LimitExceeded);

        let missing = crate::missing_data!("value", "not present");
        assert!(missing.is_not_found());
        let formatted = crate::missing_data!("value", "{} not present", "Run");
        assert!(formatted.to_string().contains("Run not present"));

        let key = crate::registry_key_not_found!(PredefinedHive::LocalMachine, "SOFTWARE\\X");
        assert!(key.is_registry_not_found());
        let bare = crate::registry_key_not_found!(PredefinedHive::CurrentUser);
        assert!(bare.is_registry_not_found());
        let value =
            crate::registry_value_not_found!(PredefinedHive::LocalMachine, "SOFTWARE", "Name");
        assert!(value.is_registry_not_found());
    }
}
