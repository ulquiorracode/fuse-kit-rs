//! Fast `#![no_std]` SplitMix64 mixing, segment hashing, and FNV-1a payload checksumming.

/// SplitMix64 avalanche mixer.
#[inline(always)]
pub const fn mix64(mut k: u64, seed: u64) -> u64 {
    k = k.wrapping_add(seed);
    k = (k ^ (k >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    k = (k ^ (k >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    k ^ (k >> 31)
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

/// Computes a fast 64-bit FNV-1a checksum over header metadata `[0..40]` and `payload`.
#[inline]
pub fn fnv1a_64_pair(header_prefix: &[u8], payload: &[u8]) -> u64 {
    let mut h: u64 = 0xCBF2_9CE4_8422_2325;
    for &b in header_prefix {
        h ^= b as u64;
        h = h.wrapping_mul(0x0100_0000_01B3);
    }
    for &b in payload {
        h ^= b as u64;
        h = h.wrapping_mul(0x0100_0000_01B3);
    }
    h
}
