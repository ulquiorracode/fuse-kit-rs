//! Zero-copy `#![no_std]` views over serialized 64-byte-header Binary Fuse containers.
//!
//! All `u16` reads use little-endian byte pair decoding (`from_le_bytes`), ensuring 100% UB-free
//! operation even if a caller supplies an unaligned `&[u8]` slice.

use crate::error::FuseError;
use crate::hash::{
    crc32c_header_payload, fingerprint8, fingerprint16, fnv1a_64_pair, fuse3_hashes, fuse4_hashes,
    mix64,
};
use silicon_kit::streaming::prefetch_read_l1;

/// Container magic bytes: `b"FUSE"`.
pub const FUSE_MAGIC: [u8; 4] = *b"FUSE";
/// Current container format version (`2` = hardware CRC32C checksum; `1` = legacy FNV-1a).
pub const FUSE_VERSION: u32 = 2;
/// Fixed header size in bytes (1 CPU cache line).
pub const FUSE_HEADER_SIZE: usize = 64;

/// Discriminant identifying the structure stored in a serialized container.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FuseKind {
    /// 8-bit approximate membership filter.
    BinaryFuse8 = 1,
    /// 16-bit approximate membership filter.
    BinaryFuse16 = 2,
    /// 8-bit keyless static retrieval map (`u64 -> u8`).
    StaticFuseU8 = 3,
    /// 16-bit keyless static retrieval map (`u64 -> u16`).
    StaticFuseU16 = 4,
    /// 32-bit keyless static retrieval map (`u64 -> u32`).
    StaticFuseU32 = 5,
    /// 4-wise 16-bit approximate membership filter (`~1.075x` memory overhead).
    BinaryFuse4_16 = 6,
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct ParsedHeader {
    pub(crate) segment_length: u32,
    pub(crate) segment_length_mask: u32,
    pub(crate) segment_count: u32,
    pub(crate) array_len: usize,
    pub(crate) seed: u64,
    pub(crate) key_count: u64,
}

fn read_u32_le(bytes: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([bytes[off], bytes[off + 1], bytes[off + 2], bytes[off + 3]])
}

fn read_u64_le(bytes: &[u8], off: usize) -> u64 {
    u64::from_le_bytes([
        bytes[off],
        bytes[off + 1],
        bytes[off + 2],
        bytes[off + 3],
        bytes[off + 4],
        bytes[off + 5],
        bytes[off + 6],
        bytes[off + 7],
    ])
}

pub(crate) fn parse_and_validate(
    bytes: &[u8],
    expected_kind: FuseKind,
    elem_bytes: usize,
) -> Result<(ParsedHeader, &[u8]), FuseError> {
    if bytes.len() < FUSE_HEADER_SIZE {
        return Err(FuseError::BufferTooSmall {
            expected: FUSE_HEADER_SIZE,
            actual: bytes.len(),
        });
    }

    let magic = [bytes[0], bytes[1], bytes[2], bytes[3]];
    if magic != FUSE_MAGIC {
        return Err(FuseError::InvalidMagic(magic));
    }

    let version = read_u32_le(bytes, 4);
    if version != 1 && version != FUSE_VERSION {
        return Err(FuseError::UnsupportedVersion(version));
    }

    let kind = bytes[8];
    if kind != expected_kind as u8 {
        return Err(FuseError::KindMismatch {
            expected: expected_kind as u8,
            actual: kind,
        });
    }

    let segment_length = read_u32_le(bytes, 12);
    let segment_count = read_u32_le(bytes, 16);
    let array_len = read_u32_le(bytes, 20) as usize;
    let seed = read_u64_le(bytes, 24);
    let key_count = read_u64_le(bytes, 32);
    let expected_checksum = read_u64_le(bytes, 40);

    // Validate segment geometry strictly before any indexing.
    if segment_length == 0 || !segment_length.is_power_of_two() || segment_count == 0 {
        return Err(FuseError::CorruptedGeometry);
    }
    let extra_segments = if matches!(expected_kind, FuseKind::BinaryFuse4_16) {
        3
    } else {
        2
    };
    let expected_len = (segment_count as usize)
        .checked_add(extra_segments)
        .and_then(|s| s.checked_mul(segment_length as usize))
        .ok_or(FuseError::CorruptedGeometry)?;
    if array_len != expected_len {
        return Err(FuseError::CorruptedGeometry);
    }

    let payload_bytes = array_len
        .checked_mul(elem_bytes)
        .ok_or(FuseError::CorruptedGeometry)?;
    let total_needed = FUSE_HEADER_SIZE
        .checked_add(payload_bytes)
        .ok_or(FuseError::CorruptedGeometry)?;
    if bytes.len() < total_needed {
        return Err(FuseError::BufferTooSmall {
            expected: total_needed,
            actual: bytes.len(),
        });
    }

    if bytes[9..12] != [0, 0, 0] || bytes[48..64] != [0u8; 16] {
        return Err(FuseError::CorruptedGeometry);
    }

    let payload = &bytes[FUSE_HEADER_SIZE..total_needed];
    let actual_checksum = if version == 2 {
        crc32c_header_payload(&bytes[0..40], payload)
    } else {
        fnv1a_64_pair(&bytes[0..40], payload)
    };
    if actual_checksum != expected_checksum {
        return Err(FuseError::ChecksumMismatch {
            expected: expected_checksum,
            actual: actual_checksum,
        });
    }

    Ok((
        ParsedHeader {
            segment_length,
            segment_length_mask: segment_length - 1,
            segment_count,
            array_len,
            seed,
            key_count,
        },
        payload,
    ))
}

#[inline(always)]
fn read_u16_at(payload: &[u8], idx: usize) -> u16 {
    let off = idx * 2;
    u16::from_le_bytes([payload[off], payload[off + 1]])
}

#[inline(always)]
fn read_u32_at(payload: &[u8], idx: usize) -> u32 {
    let off = idx * 4;
    u32::from_le_bytes([
        payload[off],
        payload[off + 1],
        payload[off + 2],
        payload[off + 3],
    ])
}

/// Zero-copy `#![no_std]` view over a serialized 8-bit Binary Fuse membership filter.
#[derive(Debug, Clone, Copy)]
pub struct BinaryFuse8<'a> {
    hdr: ParsedHeader,
    fingerprints: &'a [u8],
}

impl<'a> BinaryFuse8<'a> {
    #[cfg(feature = "alloc")]
    #[inline(always)]
    pub(crate) const fn from_validated_parts(hdr: ParsedHeader, fingerprints: &'a [u8]) -> Self {
        Self { hdr, fingerprints }
    }

    /// Validates header, geometry, bounds, and checksum in `O(n)` once on mount.
    pub fn from_bytes(bytes: &'a [u8]) -> Result<Self, FuseError> {
        let (hdr, fingerprints) = parse_and_validate(bytes, FuseKind::BinaryFuse8, 1)?;
        Ok(Self { hdr, fingerprints })
    }

    /// Returns the number of keys encoded in this filter.
    #[inline(always)]
    pub const fn key_count(&self) -> u64 {
        self.hdr.key_count
    }

    /// Returns the backing array length in bytes.
    #[inline(always)]
    pub const fn array_len(&self) -> usize {
        self.hdr.array_len
    }

    /// Tests set membership in `O(1)` via 3 parallel byte reads and XOR.
    ///
    /// Zero false negatives; ~0.39% false positive rate on unknown keys.
    #[inline(always)]
    pub fn contains(&self, key: u64) -> bool {
        if self.hdr.key_count == 0 {
            return false;
        }
        let hash = mix64(key, self.hdr.seed);
        let f = fingerprint8(hash);
        let (h0, h1, h2) = fuse3_hashes(
            hash,
            self.hdr.segment_length,
            self.hdr.segment_length_mask,
            self.hdr.segment_count,
        );
        // SAFETY: `parse_and_validate` guarantees `fingerprints.len() == (segment_count + 2) * segment_length`,
        // and `fuse3_hashes` produces indices strictly `< (segment_count + 2) * segment_length`.
        let xor = unsafe {
            *self.fingerprints.get_unchecked(h0)
                ^ *self.fingerprints.get_unchecked(h1)
                ^ *self.fingerprints.get_unchecked(h2)
        };
        xor == f
    }
}

/// Zero-copy `#![no_std]` view over a serialized 16-bit Binary Fuse membership filter.
#[derive(Debug, Clone, Copy)]
pub struct BinaryFuse16<'a> {
    hdr: ParsedHeader,
    payload: &'a [u8],
}

impl<'a> BinaryFuse16<'a> {
    #[cfg(feature = "alloc")]
    #[inline(always)]
    pub(crate) const fn from_validated_parts(hdr: ParsedHeader, payload: &'a [u8]) -> Self {
        Self { hdr, payload }
    }

    /// Validates header, geometry, bounds, and checksum once on mount.
    pub fn from_bytes(bytes: &'a [u8]) -> Result<Self, FuseError> {
        let (hdr, payload) = parse_and_validate(bytes, FuseKind::BinaryFuse16, 2)?;
        Ok(Self { hdr, payload })
    }

    /// Returns the number of keys encoded in this filter.
    #[inline(always)]
    pub const fn key_count(&self) -> u64 {
        self.hdr.key_count
    }

    /// Tests set membership in `O(1)` via 3 parallel `u16` reads and XOR.
    ///
    /// Zero false negatives; ~0.0015% false positive rate on unknown keys.
    #[inline(always)]
    pub fn contains(&self, key: u64) -> bool {
        if self.hdr.key_count == 0 {
            return false;
        }
        let hash = mix64(key, self.hdr.seed);
        let f = fingerprint16(hash);
        let (h0, h1, h2) = fuse3_hashes(
            hash,
            self.hdr.segment_length,
            self.hdr.segment_length_mask,
            self.hdr.segment_count,
        );
        let xor = read_u16_at(self.payload, h0)
            ^ read_u16_at(self.payload, h1)
            ^ read_u16_at(self.payload, h2);
        xor == f
    }

    /// Tests 4 keys in lockstep with L1 read prefetching to exploit CPU Memory-Level Parallelism.
    #[inline]
    pub fn contains_batch4(&self, keys: [u64; 4]) -> [bool; 4] {
        if self.hdr.key_count == 0 {
            return [false; 4];
        }
        let mut slots = [(0usize, 0usize, 0usize, 0u16); 4];
        let base = self.payload.as_ptr();
        for i in 0..4 {
            let h = mix64(keys[i], self.hdr.seed);
            let f = fingerprint16(h);
            let (h0, h1, h2) = fuse3_hashes(
                h,
                self.hdr.segment_length,
                self.hdr.segment_length_mask,
                self.hdr.segment_count,
            );
            // SAFETY: `h0/h1/h2 < array_len` guaranteed by `parse_and_validate`; prefetch is non-faulting.
            unsafe {
                prefetch_read_l1(base.add(h0 * 2));
                prefetch_read_l1(base.add(h1 * 2));
                prefetch_read_l1(base.add(h2 * 2));
            }
            slots[i] = (h0, h1, h2, f);
        }
        let mut out = [false; 4];
        for i in 0..4 {
            let (h0, h1, h2, f) = slots[i];
            out[i] = (read_u16_at(self.payload, h0)
                ^ read_u16_at(self.payload, h1)
                ^ read_u16_at(self.payload, h2))
                == f;
        }
        out
    }

    /// Tests 8 keys in lockstep with L1 read prefetching for DRAM-bound filter tables.
    #[inline]
    pub fn contains_batch8(&self, keys: [u64; 8]) -> [bool; 8] {
        if self.hdr.key_count == 0 {
            return [false; 8];
        }
        let mut slots = [(0usize, 0usize, 0usize, 0u16); 8];
        let base = self.payload.as_ptr();
        for i in 0..8 {
            let h = mix64(keys[i], self.hdr.seed);
            let f = fingerprint16(h);
            let (h0, h1, h2) = fuse3_hashes(
                h,
                self.hdr.segment_length,
                self.hdr.segment_length_mask,
                self.hdr.segment_count,
            );
            unsafe {
                prefetch_read_l1(base.add(h0 * 2));
                prefetch_read_l1(base.add(h1 * 2));
                prefetch_read_l1(base.add(h2 * 2));
            }
            slots[i] = (h0, h1, h2, f);
        }
        let mut out = [false; 8];
        for i in 0..8 {
            let (h0, h1, h2, f) = slots[i];
            out[i] = (read_u16_at(self.payload, h0)
                ^ read_u16_at(self.payload, h1)
                ^ read_u16_at(self.payload, h2))
                == f;
        }
        out
    }
}

/// Zero-copy `#![no_std]` view over a keyless static retrieval map (`u64 -> u8`).
#[derive(Debug, Clone, Copy)]
pub struct StaticFuseU8<'a> {
    hdr: ParsedHeader,
    values: &'a [u8],
}

impl<'a> StaticFuseU8<'a> {
    #[cfg(feature = "alloc")]
    #[inline(always)]
    pub(crate) const fn from_validated_parts(hdr: ParsedHeader, values: &'a [u8]) -> Self {
        Self { hdr, values }
    }

    /// Validates header, geometry, bounds, and checksum once on mount.
    pub fn from_bytes(bytes: &'a [u8]) -> Result<Self, FuseError> {
        let (hdr, values) = parse_and_validate(bytes, FuseKind::StaticFuseU8, 1)?;
        Ok(Self { hdr, values })
    }

    /// Returns the number of key-value pairs encoded in this map.
    #[inline(always)]
    pub const fn key_count(&self) -> u64 {
        self.hdr.key_count
    }

    /// Retrieves the exact `u8` value associated with `key` (for any key present during build).
    ///
    /// For keys not in the build set, returns an arbitrary `u8`; pair with an authoritative
    /// key/hash check when querying untrusted/unknown keys.
    #[inline(always)]
    pub fn query(&self, key: u64) -> u8 {
        if self.hdr.key_count == 0 {
            return 0;
        }
        let hash = mix64(key, self.hdr.seed);
        let (h0, h1, h2) = fuse3_hashes(
            hash,
            self.hdr.segment_length,
            self.hdr.segment_length_mask,
            self.hdr.segment_count,
        );
        // SAFETY: `parse_and_validate` guarantees `values.len() == (segment_count + 2) * segment_length`.
        unsafe {
            *self.values.get_unchecked(h0)
                ^ *self.values.get_unchecked(h1)
                ^ *self.values.get_unchecked(h2)
        }
    }
}

/// Zero-copy `#![no_std]` view over a keyless static retrieval map (`u64 -> u16`).
#[derive(Debug, Clone, Copy)]
pub struct StaticFuseU16<'a> {
    hdr: ParsedHeader,
    payload: &'a [u8],
}

impl<'a> StaticFuseU16<'a> {
    #[cfg(feature = "alloc")]
    #[inline(always)]
    pub(crate) const fn from_validated_parts(hdr: ParsedHeader, payload: &'a [u8]) -> Self {
        Self { hdr, payload }
    }

    /// Validates header, geometry, bounds, and checksum once on mount.
    pub fn from_bytes(bytes: &'a [u8]) -> Result<Self, FuseError> {
        let (hdr, payload) = parse_and_validate(bytes, FuseKind::StaticFuseU16, 2)?;
        Ok(Self { hdr, payload })
    }

    /// Returns the number of key-value pairs encoded in this map.
    #[inline(always)]
    pub const fn key_count(&self) -> u64 {
        self.hdr.key_count
    }

    /// Retrieves the exact `u16` value associated with `key` (for any key present during build).
    ///
    /// For keys not in the build set, returns an arbitrary `u16`; verify against the target
    /// descriptor's stored key/hash for 0% false positives.
    #[inline(always)]
    pub fn query(&self, key: u64) -> u16 {
        if self.hdr.key_count == 0 {
            return 0;
        }
        let hash = mix64(key, self.hdr.seed);
        let (h0, h1, h2) = fuse3_hashes(
            hash,
            self.hdr.segment_length,
            self.hdr.segment_length_mask,
            self.hdr.segment_count,
        );
        read_u16_at(self.payload, h0)
            ^ read_u16_at(self.payload, h1)
            ^ read_u16_at(self.payload, h2)
    }

    /// Queries 4 keys in lockstep with L1 read prefetching.
    #[inline]
    pub fn query_batch4(&self, keys: [u64; 4]) -> [u16; 4] {
        if self.hdr.key_count == 0 {
            return [0; 4];
        }
        let mut slots = [(0usize, 0usize, 0usize); 4];
        let base = self.payload.as_ptr();
        for i in 0..4 {
            let h = mix64(keys[i], self.hdr.seed);
            let (h0, h1, h2) = fuse3_hashes(
                h,
                self.hdr.segment_length,
                self.hdr.segment_length_mask,
                self.hdr.segment_count,
            );
            unsafe {
                prefetch_read_l1(base.add(h0 * 2));
                prefetch_read_l1(base.add(h1 * 2));
                prefetch_read_l1(base.add(h2 * 2));
            }
            slots[i] = (h0, h1, h2);
        }
        let mut out = [0u16; 4];
        for i in 0..4 {
            let (h0, h1, h2) = slots[i];
            out[i] = read_u16_at(self.payload, h0)
                ^ read_u16_at(self.payload, h1)
                ^ read_u16_at(self.payload, h2);
        }
        out
    }

    /// Queries 8 keys in lockstep with L1 read prefetching for DRAM-bound tables.
    #[inline]
    pub fn query_batch8(&self, keys: [u64; 8]) -> [u16; 8] {
        if self.hdr.key_count == 0 {
            return [0; 8];
        }
        let mut slots = [(0usize, 0usize, 0usize); 8];
        let base = self.payload.as_ptr();
        for i in 0..8 {
            let h = mix64(keys[i], self.hdr.seed);
            let (h0, h1, h2) = fuse3_hashes(
                h,
                self.hdr.segment_length,
                self.hdr.segment_length_mask,
                self.hdr.segment_count,
            );
            unsafe {
                prefetch_read_l1(base.add(h0 * 2));
                prefetch_read_l1(base.add(h1 * 2));
                prefetch_read_l1(base.add(h2 * 2));
            }
            slots[i] = (h0, h1, h2);
        }
        let mut out = [0u16; 8];
        for i in 0..8 {
            let (h0, h1, h2) = slots[i];
            out[i] = read_u16_at(self.payload, h0)
                ^ read_u16_at(self.payload, h1)
                ^ read_u16_at(self.payload, h2);
        }
        out
    }
}

/// Zero-copy `#![no_std]` view over a keyless static retrieval map (`u64 -> u32`).
#[derive(Debug, Clone, Copy)]
pub struct StaticFuseU32<'a> {
    hdr: ParsedHeader,
    payload: &'a [u8],
}

impl<'a> StaticFuseU32<'a> {
    #[cfg(feature = "alloc")]
    #[inline(always)]
    pub(crate) const fn from_validated_parts(hdr: ParsedHeader, payload: &'a [u8]) -> Self {
        Self { hdr, payload }
    }

    /// Validates header, geometry, bounds, and checksum once on mount.
    pub fn from_bytes(bytes: &'a [u8]) -> Result<Self, FuseError> {
        let (hdr, payload) = parse_and_validate(bytes, FuseKind::StaticFuseU32, 4)?;
        Ok(Self { hdr, payload })
    }

    /// Returns the number of key-value pairs encoded in this map.
    #[inline(always)]
    pub const fn key_count(&self) -> u64 {
        self.hdr.key_count
    }

    /// Retrieves the exact `u32` value associated with `key` (for any key present during build).
    #[inline(always)]
    pub fn query(&self, key: u64) -> u32 {
        if self.hdr.key_count == 0 {
            return 0;
        }
        let hash = mix64(key, self.hdr.seed);
        let (h0, h1, h2) = fuse3_hashes(
            hash,
            self.hdr.segment_length,
            self.hdr.segment_length_mask,
            self.hdr.segment_count,
        );
        read_u32_at(self.payload, h0)
            ^ read_u32_at(self.payload, h1)
            ^ read_u32_at(self.payload, h2)
    }

    /// Queries 4 keys in lockstep with L1 read prefetching.
    #[inline]
    pub fn query_batch4(&self, keys: [u64; 4]) -> [u32; 4] {
        if self.hdr.key_count == 0 {
            return [0; 4];
        }
        let mut slots = [(0usize, 0usize, 0usize); 4];
        let base = self.payload.as_ptr();
        for i in 0..4 {
            let h = mix64(keys[i], self.hdr.seed);
            let (h0, h1, h2) = fuse3_hashes(
                h,
                self.hdr.segment_length,
                self.hdr.segment_length_mask,
                self.hdr.segment_count,
            );
            unsafe {
                prefetch_read_l1(base.add(h0 * 4));
                prefetch_read_l1(base.add(h1 * 4));
                prefetch_read_l1(base.add(h2 * 4));
            }
            slots[i] = (h0, h1, h2);
        }
        let mut out = [0u32; 4];
        for i in 0..4 {
            let (h0, h1, h2) = slots[i];
            out[i] = read_u32_at(self.payload, h0)
                ^ read_u32_at(self.payload, h1)
                ^ read_u32_at(self.payload, h2);
        }
        out
    }
}

/// Zero-copy `#![no_std]` view over a 4-wise 16-bit Binary Fuse membership filter (`~1.075x` overhead).
#[derive(Debug, Clone, Copy)]
pub struct BinaryFuse4_16<'a> {
    hdr: ParsedHeader,
    payload: &'a [u8],
}

impl<'a> BinaryFuse4_16<'a> {
    #[cfg(feature = "alloc")]
    #[inline(always)]
    pub(crate) const fn from_validated_parts(hdr: ParsedHeader, payload: &'a [u8]) -> Self {
        Self { hdr, payload }
    }

    /// Validates header, geometry, bounds, and checksum once on mount.
    pub fn from_bytes(bytes: &'a [u8]) -> Result<Self, FuseError> {
        let (hdr, payload) = parse_and_validate(bytes, FuseKind::BinaryFuse4_16, 2)?;
        Ok(Self { hdr, payload })
    }

    /// Returns the number of keys encoded in this filter.
    #[inline(always)]
    pub const fn key_count(&self) -> u64 {
        self.hdr.key_count
    }

    /// Tests set membership in `O(1)` via 4 parallel `u16` reads and XOR.
    #[inline(always)]
    pub fn contains(&self, key: u64) -> bool {
        if self.hdr.key_count == 0 {
            return false;
        }
        let hash = mix64(key, self.hdr.seed);
        let f = fingerprint16(hash);
        let (h0, h1, h2, h3) = fuse4_hashes(
            hash,
            self.hdr.segment_length,
            self.hdr.segment_length_mask,
            self.hdr.segment_count,
        );
        let xor = read_u16_at(self.payload, h0)
            ^ read_u16_at(self.payload, h1)
            ^ read_u16_at(self.payload, h2)
            ^ read_u16_at(self.payload, h3);
        xor == f
    }
}
