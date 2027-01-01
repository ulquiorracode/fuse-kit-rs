//! `#![no_std]` hashing, 3-wise & 4-wise segment indexing, and hardware CRC32C checksumming
//! powered by `silicon-kit`.

use silicon_kit::crc32::{crc32c, crc32c_append};
use silicon_kit::hash::{fnv1a64, fnv1a64_append, splitmix64};

/// SplitMix64 avalanche mixer (delegated to `silicon-kit::hash::splitmix64`).
#[inline(always)]
pub const fn mix64(k: u64, seed: u64) -> u64 {
    splitmix64(k, seed)
}

/// Computes the upper 64 bits of `a * b` (`(a as u128 * b as u128) >> 64`).
#[inline(always)]
pub const fn mulhi64(a: u64, b: u64) -> u64 {
    (((a as u128) * (b as u128)) >> 64) as u64
}

/// Computes 3 guaranteed-disjoint, strictly-in-bounds indices `(h0, h1, h2)` into a segmented
/// 3-wise Binary Fuse array of length `(segment_count + 2) * segment_length`.
#[inline(always)]
pub const fn fuse3_hashes(
    hash: u64,
    segment_length: u32,
    segment_length_mask: u32,
    segment_count: u32,
) -> (usize, usize, usize) {
    let seg_idx = mulhi64(hash, segment_count as u64) as usize;
    let seg_len = segment_length as usize;
    let mask = segment_length_mask as usize;
    let base = seg_idx * seg_len;

    let h0 = base + ((hash as usize) & mask);
    let h1 = base + seg_len + (((hash >> 18) as usize) & mask);
    let h2 = base + 2 * seg_len + (((hash >> 36) as usize) & mask);
    (h0, h1, h2)
}

/// Computes 4 guaranteed-disjoint, strictly-in-bounds indices `(h0, h1, h2, h3)` into a segmented
/// 4-wise Binary Fuse array of length `(segment_count + 3) * segment_length`.
#[inline(always)]
pub const fn fuse4_hashes(
    hash: u64,
    segment_length: u32,
    segment_length_mask: u32,
    segment_count: u32,
) -> (usize, usize, usize, usize) {
    let seg_idx = mulhi64(hash, segment_count as u64) as usize;
    let seg_len = segment_length as usize;
    let mask = segment_length_mask as usize;
    let base = seg_idx * seg_len;

    let h_extra = splitmix64(hash, 0x9E37_79B9_7F4A_7C15);
    let h0 = base + ((hash as usize) & mask);
    let h1 = base + seg_len + (((hash >> 16) as usize) & mask);
    let h2 = base + 2 * seg_len + ((h_extra as usize) & mask);
    let h3 = base + 3 * seg_len + (((h_extra >> 16) as usize) & mask);
    (h0, h1, h2, h3)
}

/// Extracts an 8-bit fingerprint from a mixed 64-bit hash.
#[inline(always)]
pub const fn fingerprint8(hash: u64) -> u8 {
    (hash ^ (hash >> 32)) as u8
}

/// Extracts a 16-bit fingerprint from a mixed 64-bit hash.
#[inline(always)]
pub const fn fingerprint16(hash: u64) -> u16 {
    (hash ^ (hash >> 32)) as u16
}

/// Hardware-accelerated CRC32-C checksum over header metadata `[0..40]` and `payload` (v2 format).
#[inline]
pub fn crc32c_header_payload(header_prefix: &[u8], payload: &[u8]) -> u64 {
    crc32c_append(crc32c(header_prefix), payload) as u64
}

/// Legacy v1 FNV-1a 64-bit checksum over header metadata `[0..40]` and `payload`.
#[inline]
pub const fn fnv1a_64_pair(header_prefix: &[u8], payload: &[u8]) -> u64 {
    fnv1a64_append(fnv1a64(header_prefix), payload)
}
