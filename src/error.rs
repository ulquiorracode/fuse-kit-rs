//! Fail-fast error types for `fuse-kit` container mounting and builder peeling.

use core::fmt;

/// Errors returned by `fuse-kit` builders and zero-copy container readers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FuseError {
    /// Input buffer is smaller than the 64-byte container header or declared payload length.
    BufferTooSmall {
        /// Minimum bytes required.
        expected: usize,
        /// Actual bytes supplied.
        actual: usize,
    },
    /// Container magic bytes did not match `b"FUSE"`.
    InvalidMagic([u8; 4]),
    /// Unsupported container format version.
    UnsupportedVersion(u32),
    /// Container kind tag did not match the requested view type.
    KindMismatch {
        /// Expected kind tag.
        expected: u8,
        /// Actual kind tag in header.
        actual: u8,
    },
    /// Header geometry (`segment_length`, `segment_count`, `array_len`) failed invariant checks.
    CorruptedGeometry,
    /// Payload FNV-1a 64-bit checksum did not match the header checksum.
    ChecksumMismatch {
        /// Checksum recorded in the header.
        expected: u64,
        /// Computed checksum over payload bytes.
        actual: u64,
    },
    /// Duplicate keys were detected during static retrieval map construction.
    DuplicateKey(u64),
    /// The 3-wise peeling solver did not converge within the maximum seed retry limit.
    BuildFailed {
        /// Number of seeds attempted.
        attempts: u32,
    },
}

impl fmt::Display for FuseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            Self::BufferTooSmall { expected, actual } => {
                write!(
                    f,
                    "buffer too small: expected at least {expected} bytes, got {actual}"
                )
            }
            Self::InvalidMagic(m) => write!(f, "invalid magic: expected b\"FUSE\", got {m:?}"),
            Self::UnsupportedVersion(v) => write!(f, "unsupported fuse-kit format version: {v}"),
            Self::KindMismatch { expected, actual } => {
                write!(f, "fuse kind mismatch: expected {expected}, got {actual}")
            }
            Self::CorruptedGeometry => write!(f, "corrupted fuse segment geometry in header"),
            Self::ChecksumMismatch { expected, actual } => {
                write!(
                    f,
                    "payload checksum mismatch: expected 0x{expected:016x}, got 0x{actual:016x}"
                )
            }
            Self::DuplicateKey(k) => write!(f, "duplicate key 0x{k:016x} in static fuse map"),
            Self::BuildFailed { attempts } => {
                write!(
                    f,
                    "3-wise binary fuse peeling failed after {attempts} seeds"
                )
            }
        }
    }
}

impl core::error::Error for FuseError {}
