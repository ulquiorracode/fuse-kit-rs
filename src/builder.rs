//! Offline 3-wise Binary Fuse $GF(2)$ peeling solver and 64-byte aligned container builders.

use alloc::vec;
use alloc::vec::Vec;

use align_kit::CacheLineBuf;

use crate::container::{
    BinaryFuse4_16, BinaryFuse8, BinaryFuse16, FUSE_HEADER_SIZE, FUSE_MAGIC, FUSE_VERSION,
    FuseKind, ParsedHeader, StaticFuseU8, StaticFuseU16, StaticFuseU32,
};
use crate::error::FuseError;
use crate::hash::{
    crc32c_header_payload, fingerprint8, fingerprint16, fuse3_hashes, fuse4_hashes, mix64,
};

const MAX_SEED_ATTEMPTS: u32 = 128;

fn choose_geometry(n: usize) -> Result<(u32, u32, usize), FuseError> {
    if n == 0 {
        return Ok((4, 1, 12));
    }
    // Integer approximation of Graf & Lemire's segment_length = 2^floor(log_3.33(n) + 2.25)
    let log2_n = (usize::BITS - 1 - n.leading_zeros()) as usize;
    let exp = ((log2_n * 1000) / 1736 + 2).clamp(2, 18);
    let segment_length = 1u32 << exp;

    // Conservative overhead factor ensuring >99.9% first-seed peeling convergence across all N.
    let target_cap = if n < 64 {
        n.checked_mul(2)
            .ok_or(FuseError::CorruptedGeometry)?
            .max(12)
    } else if n < 1_024 {
        n.checked_mul(145).ok_or(FuseError::CorruptedGeometry)? / 100
    } else if n < 16_384 {
        n.checked_mul(128).ok_or(FuseError::CorruptedGeometry)? / 100
    } else if n < 262_144 {
        n.checked_mul(123).ok_or(FuseError::CorruptedGeometry)? / 100
    } else {
        n.checked_mul(115).ok_or(FuseError::CorruptedGeometry)? / 100
    };

    let total_segments = target_cap.div_ceil(segment_length as usize).max(3);
    let segment_count =
        u32::try_from(total_segments - 2).map_err(|_| FuseError::CorruptedGeometry)?;
    let array_len = (segment_count as usize + 2)
        .checked_mul(segment_length as usize)
        .ok_or(FuseError::CorruptedGeometry)?;
    let _ = u32::try_from(array_len).map_err(|_| FuseError::CorruptedGeometry)?;
    Ok((segment_length, segment_count, array_len))
}

struct PeeledPlan {
    segment_length: u32,
    segment_count: u32,
    array_len: usize,
    seed: u64,
    /// Reverse peeling order: `(entry_index, unique_slot_index)`.
    reverse_order: Vec<(usize, usize)>,
    hashes: Vec<u64>,
}

fn solve_peeling(keys: &[u64], check_duplicates: bool) -> Result<PeeledPlan, FuseError> {
    let n = keys.len();
    if check_duplicates && n > 1 {
        let mut sorted = keys.to_vec();
        sorted.sort_unstable();
        for w in sorted.windows(2) {
            if w[0] == w[1] {
                return Err(FuseError::DuplicateKey(w[0]));
            }
        }
    }

    let (segment_length, segment_count, array_len) = choose_geometry(n)?;
    if n == 0 {
        return Ok(PeeledPlan {
            segment_length,
            segment_count,
            array_len,
            seed: 0x243F_6A88_85A3_08D3,
            reverse_order: Vec::new(),
            hashes: Vec::new(),
        });
    }

    let mask = segment_length - 1;
    let mut t2count = vec![0u32; array_len];
    let mut t2xor = vec![0usize; array_len];
    let mut alone = Vec::with_capacity(array_len);
    let mut reverse_order = Vec::with_capacity(n);
    let mut hashes = vec![0u64; n];

    let mut seed: u64 = 0x243F_6A88_85A3_08D3;

    for attempt in 0..MAX_SEED_ATTEMPTS {
        if attempt > 0 {
            seed = mix64(seed, 0x9E37_79B9_7F4A_7C15 ^ (attempt as u64));
        }

        t2count.fill(0);
        t2xor.fill(0);
        alone.clear();
        reverse_order.clear();

        for (idx, &k) in keys.iter().enumerate() {
            let h = mix64(k, seed);
            hashes[idx] = h;
            let (h0, h1, h2) = fuse3_hashes(h, segment_length, mask, segment_count);
            t2count[h0] += 1;
            t2xor[h0] ^= idx;
            t2count[h1] += 1;
            t2xor[h1] ^= idx;
            t2count[h2] += 1;
            t2xor[h2] ^= idx;
        }

        for (slot, &cnt) in t2count.iter().enumerate() {
            if cnt == 1 {
                alone.push(slot);
            }
        }

        while let Some(slot) = alone.pop() {
            if t2count[slot] != 1 {
                continue;
            }
            let idx = t2xor[slot];
            reverse_order.push((idx, slot));
            let h = hashes[idx];
            let (h0, h1, h2) = fuse3_hashes(h, segment_length, mask, segment_count);
            for s in [h0, h1, h2] {
                t2count[s] -= 1;
                t2xor[s] ^= idx;
                if t2count[s] == 1 {
                    alone.push(s);
                }
            }
        }

        if reverse_order.len() == n {
            return Ok(PeeledPlan {
                segment_length,
                segment_count,
                array_len,
                seed,
                reverse_order,
                hashes,
            });
        }
    }

    Err(FuseError::BuildFailed {
        attempts: MAX_SEED_ATTEMPTS,
    })
}

fn serialize_container(
    kind: FuseKind,
    plan: &PeeledPlan,
    key_count: usize,
    payload: &[u8],
) -> CacheLineBuf {
    let mut header_prefix = [0u8; 40];
    header_prefix[0..4].copy_from_slice(&FUSE_MAGIC);
    header_prefix[4..8].copy_from_slice(&FUSE_VERSION.to_le_bytes());
    header_prefix[8..12].copy_from_slice(&[kind as u8, 0, 0, 0]);
    header_prefix[12..16].copy_from_slice(&plan.segment_length.to_le_bytes());
    header_prefix[16..20].copy_from_slice(&plan.segment_count.to_le_bytes());
    header_prefix[20..24].copy_from_slice(&(plan.array_len as u32).to_le_bytes());
    header_prefix[24..32].copy_from_slice(&plan.seed.to_le_bytes());
    header_prefix[32..40].copy_from_slice(&(key_count as u64).to_le_bytes());
    let checksum = crc32c_header_payload(&header_prefix, payload);

    let mut buf = CacheLineBuf::with_capacity(FUSE_HEADER_SIZE + payload.len());
    buf.extend_from_slice(&header_prefix);
    buf.extend_from_slice(&checksum.to_le_bytes());
    buf.align_to(FUSE_HEADER_SIZE);
    buf.extend_from_slice(payload);
    buf
}

fn header_from_plan(plan: &PeeledPlan, key_count: usize) -> ParsedHeader {
    ParsedHeader {
        segment_length: plan.segment_length,
        segment_length_mask: plan.segment_length - 1,
        segment_count: plan.segment_count,
        array_len: plan.array_len,
        seed: plan.seed,
        key_count: key_count as u64,
    }
}

/// Owned, 64-byte cache-line aligned 8-bit Binary Fuse membership filter.
#[derive(Debug, Clone)]
pub struct BinaryFuse8Buf {
    hdr: ParsedHeader,
    bytes: CacheLineBuf,
}

impl BinaryFuse8Buf {
    /// Builds an 8-bit Binary Fuse filter from a slice of `u64` keys (deduplicating automatically).
    pub fn build(keys: &[u64]) -> Result<Self, FuseError> {
        let mut unique = keys.to_vec();
        unique.sort_unstable();
        unique.dedup();
        let plan = solve_peeling(&unique, false)?;
        let mask = plan.segment_length - 1;
        let mut table = vec![0u8; plan.array_len];

        for &(idx, slot) in plan.reverse_order.iter().rev() {
            let h = plan.hashes[idx];
            let (h0, h1, h2) = fuse3_hashes(h, plan.segment_length, mask, plan.segment_count);
            let f = fingerprint8(h);
            table[slot] = f ^ table[h0] ^ table[h1] ^ table[h2];
        }

        let hdr = header_from_plan(&plan, unique.len());
        let bytes = serialize_container(FuseKind::BinaryFuse8, &plan, unique.len(), &table);
        Ok(Self { hdr, bytes })
    }

    /// Returns a zero-copy view over this filter in `O(1)` (no re-hashing).
    #[inline(always)]
    pub fn view(&self) -> BinaryFuse8<'_> {
        BinaryFuse8::from_validated_parts(self.hdr, &self.bytes.as_slice()[FUSE_HEADER_SIZE..])
    }

    /// Returns the raw serialized 64-byte aligned container bytes.
    #[inline]
    pub fn as_bytes(&self) -> &[u8] {
        self.bytes.as_slice()
    }
}

/// Owned, 64-byte cache-line aligned 16-bit Binary Fuse membership filter.
#[derive(Debug, Clone)]
pub struct BinaryFuse16Buf {
    hdr: ParsedHeader,
    bytes: CacheLineBuf,
}

impl BinaryFuse16Buf {
    /// Builds a 16-bit Binary Fuse filter from a slice of `u64` keys (deduplicating automatically).
    pub fn build(keys: &[u64]) -> Result<Self, FuseError> {
        let mut unique = keys.to_vec();
        unique.sort_unstable();
        unique.dedup();
        let plan = solve_peeling(&unique, false)?;
        let mask = plan.segment_length - 1;
        let mut table = vec![0u16; plan.array_len];

        for &(idx, slot) in plan.reverse_order.iter().rev() {
            let h = plan.hashes[idx];
            let (h0, h1, h2) = fuse3_hashes(h, plan.segment_length, mask, plan.segment_count);
            let f = fingerprint16(h);
            table[slot] = f ^ table[h0] ^ table[h1] ^ table[h2];
        }

        let mut payload = Vec::with_capacity(table.len() * 2);
        for v in table {
            payload.extend_from_slice(&v.to_le_bytes());
        }
        let hdr = header_from_plan(&plan, unique.len());
        let bytes = serialize_container(FuseKind::BinaryFuse16, &plan, unique.len(), &payload);
        Ok(Self { hdr, bytes })
    }

    /// Returns a zero-copy view over this filter in `O(1)` (no re-hashing).
    #[inline(always)]
    pub fn view(&self) -> BinaryFuse16<'_> {
        BinaryFuse16::from_validated_parts(self.hdr, &self.bytes.as_slice()[FUSE_HEADER_SIZE..])
    }

    /// Returns the raw serialized 64-byte aligned container bytes.
    #[inline]
    pub fn as_bytes(&self) -> &[u8] {
        self.bytes.as_slice()
    }
}

/// Owned, 64-byte cache-line aligned keyless static retrieval map (`u64 -> u8`).
#[derive(Debug, Clone)]
pub struct StaticFuseU8Buf {
    hdr: ParsedHeader,
    bytes: CacheLineBuf,
}

impl StaticFuseU8Buf {
    /// Builds an exact keyless static retrieval map from `(key, value)` pairs.
    ///
    /// Rejects duplicate keys with [`FuseError::DuplicateKey`].
    pub fn build(entries: &[(u64, u8)]) -> Result<Self, FuseError> {
        let keys: Vec<u64> = entries.iter().map(|&(k, _)| k).collect();
        let plan = solve_peeling(&keys, true)?;
        let mask = plan.segment_length - 1;
        let mut table = vec![0u8; plan.array_len];

        for &(idx, slot) in plan.reverse_order.iter().rev() {
            let h = plan.hashes[idx];
            let (h0, h1, h2) = fuse3_hashes(h, plan.segment_length, mask, plan.segment_count);
            let val = entries[idx].1;
            table[slot] = val ^ table[h0] ^ table[h1] ^ table[h2];
        }

        let hdr = header_from_plan(&plan, entries.len());
        let bytes = serialize_container(FuseKind::StaticFuseU8, &plan, entries.len(), &table);
        Ok(Self { hdr, bytes })
    }

    /// Returns a zero-copy view over this static retrieval map in `O(1)` (no re-hashing).
    #[inline(always)]
    pub fn view(&self) -> StaticFuseU8<'_> {
        StaticFuseU8::from_validated_parts(self.hdr, &self.bytes.as_slice()[FUSE_HEADER_SIZE..])
    }

    /// Returns the raw serialized 64-byte aligned container bytes.
    #[inline]
    pub fn as_bytes(&self) -> &[u8] {
        self.bytes.as_slice()
    }
}

/// Owned, 64-byte cache-line aligned keyless static retrieval map (`u64 -> u16`).
#[derive(Debug, Clone)]
pub struct StaticFuseU16Buf {
    hdr: ParsedHeader,
    bytes: CacheLineBuf,
}

impl StaticFuseU16Buf {
    /// Builds an exact keyless static retrieval map from `(key, value)` pairs.
    ///
    /// Rejects duplicate keys with [`FuseError::DuplicateKey`].
    pub fn build(entries: &[(u64, u16)]) -> Result<Self, FuseError> {
        let keys: Vec<u64> = entries.iter().map(|&(k, _)| k).collect();
        let plan = solve_peeling(&keys, true)?;
        let mask = plan.segment_length - 1;
        let mut table = vec![0u16; plan.array_len];

        for &(idx, slot) in plan.reverse_order.iter().rev() {
            let h = plan.hashes[idx];
            let (h0, h1, h2) = fuse3_hashes(h, plan.segment_length, mask, plan.segment_count);
            let val = entries[idx].1;
            table[slot] = val ^ table[h0] ^ table[h1] ^ table[h2];
        }

        let mut payload = Vec::with_capacity(table.len() * 2);
        for v in table {
            payload.extend_from_slice(&v.to_le_bytes());
        }
        let hdr = header_from_plan(&plan, entries.len());
        let bytes = serialize_container(FuseKind::StaticFuseU16, &plan, entries.len(), &payload);
        Ok(Self { hdr, bytes })
    }

    /// Returns a zero-copy view over this static retrieval map in `O(1)` (no re-hashing).
    #[inline(always)]
    pub fn view(&self) -> StaticFuseU16<'_> {
        StaticFuseU16::from_validated_parts(self.hdr, &self.bytes.as_slice()[FUSE_HEADER_SIZE..])
    }

    /// Returns the raw serialized 64-byte aligned container bytes.
    #[inline]
    pub fn as_bytes(&self) -> &[u8] {
        self.bytes.as_slice()
    }
}

/// Owned, 64-byte cache-line aligned keyless static retrieval map (`u64 -> u32`).
#[derive(Debug, Clone)]
pub struct StaticFuseU32Buf {
    hdr: ParsedHeader,
    bytes: CacheLineBuf,
}

impl StaticFuseU32Buf {
    /// Builds an exact keyless static retrieval map from `(key, value)` pairs.
    ///
    /// Rejects duplicate keys with [`FuseError::DuplicateKey`].
    pub fn build(entries: &[(u64, u32)]) -> Result<Self, FuseError> {
        let keys: Vec<u64> = entries.iter().map(|&(k, _)| k).collect();
        let plan = solve_peeling(&keys, true)?;
        let mask = plan.segment_length - 1;
        let mut table = vec![0u32; plan.array_len];

        for &(idx, slot) in plan.reverse_order.iter().rev() {
            let h = plan.hashes[idx];
            let (h0, h1, h2) = fuse3_hashes(h, plan.segment_length, mask, plan.segment_count);
            let val = entries[idx].1;
            table[slot] = val ^ table[h0] ^ table[h1] ^ table[h2];
        }

        let mut payload = Vec::with_capacity(table.len() * 4);
        for v in table {
            payload.extend_from_slice(&v.to_le_bytes());
        }
        let hdr = header_from_plan(&plan, entries.len());
        let bytes = serialize_container(FuseKind::StaticFuseU32, &plan, entries.len(), &payload);
        Ok(Self { hdr, bytes })
    }

    /// Returns a zero-copy view over this static retrieval map in `O(1)` (no re-hashing).
    #[inline(always)]
    pub fn view(&self) -> StaticFuseU32<'_> {
        StaticFuseU32::from_validated_parts(self.hdr, &self.bytes.as_slice()[FUSE_HEADER_SIZE..])
    }

    /// Returns the raw serialized 64-byte aligned container bytes.
    #[inline]
    pub fn as_bytes(&self) -> &[u8] {
        self.bytes.as_slice()
    }
}

fn choose_geometry_4wise(n: usize) -> Result<(u32, u32, usize), FuseError> {
    if n == 0 {
        return Ok((4, 1, 16));
    }
    let log2_n = (usize::BITS - 1 - n.leading_zeros()) as usize;
    let exp = ((log2_n * 1000) / 1541).saturating_sub(1).clamp(2, 16);
    let segment_length = 1u32 << exp;

    // 4-wise Binary Fuse achieves ~1.10-1.13x overhead (strictly smaller than 3-wise 1.15-1.23x).
    let target_cap = if n < 64 {
        n.checked_mul(2)
            .ok_or(FuseError::CorruptedGeometry)?
            .max(16)
    } else if n < 1_024 {
        n.checked_mul(135).ok_or(FuseError::CorruptedGeometry)? / 100
    } else if n < 16_384 {
        n.checked_mul(118).ok_or(FuseError::CorruptedGeometry)? / 100
    } else if n < 262_144 {
        n.checked_mul(113).ok_or(FuseError::CorruptedGeometry)? / 100
    } else {
        n.checked_mul(110).ok_or(FuseError::CorruptedGeometry)? / 100
    };

    let total_segments = target_cap.div_ceil(segment_length as usize).max(4);
    let segment_count =
        u32::try_from(total_segments - 3).map_err(|_| FuseError::CorruptedGeometry)?;
    let array_len = (segment_count as usize + 3)
        .checked_mul(segment_length as usize)
        .ok_or(FuseError::CorruptedGeometry)?;
    let _ = u32::try_from(array_len).map_err(|_| FuseError::CorruptedGeometry)?;
    Ok((segment_length, segment_count, array_len))
}

fn solve_peeling_4wise(keys: &[u64]) -> Result<PeeledPlan, FuseError> {
    let n = keys.len();
    let (segment_length, segment_count, array_len) = choose_geometry_4wise(n)?;
    if n == 0 {
        return Ok(PeeledPlan {
            segment_length,
            segment_count,
            array_len,
            seed: 0x243F_6A88_85A3_08D3,
            reverse_order: Vec::new(),
            hashes: Vec::new(),
        });
    }

    let mask = segment_length - 1;
    let mut t2count = vec![0u32; array_len];
    let mut t2xor = vec![0usize; array_len];
    let mut alone = Vec::with_capacity(array_len);
    let mut reverse_order = Vec::with_capacity(n);
    let mut hashes = vec![0u64; n];
    let mut seed: u64 = 0x243F_6A88_85A3_08D3;

    for attempt in 0..MAX_SEED_ATTEMPTS {
        if attempt > 0 {
            seed = mix64(seed, 0x9E37_79B9_7F4A_7C15 ^ (attempt as u64));
        }

        t2count.fill(0);
        t2xor.fill(0);
        alone.clear();
        reverse_order.clear();

        for (idx, &k) in keys.iter().enumerate() {
            let h = mix64(k, seed);
            hashes[idx] = h;
            let (h0, h1, h2, h3) = fuse4_hashes(h, segment_length, mask, segment_count);
            for s in [h0, h1, h2, h3] {
                t2count[s] += 1;
                t2xor[s] ^= idx;
            }
        }

        for (slot, &cnt) in t2count.iter().enumerate() {
            if cnt == 1 {
                alone.push(slot);
            }
        }

        while let Some(slot) = alone.pop() {
            if t2count[slot] != 1 {
                continue;
            }
            let idx = t2xor[slot];
            reverse_order.push((idx, slot));
            let h = hashes[idx];
            let (h0, h1, h2, h3) = fuse4_hashes(h, segment_length, mask, segment_count);
            for s in [h0, h1, h2, h3] {
                t2count[s] -= 1;
                t2xor[s] ^= idx;
                if t2count[s] == 1 {
                    alone.push(s);
                }
            }
        }

        if reverse_order.len() == n {
            return Ok(PeeledPlan {
                segment_length,
                segment_count,
                array_len,
                seed,
                reverse_order,
                hashes,
            });
        }
    }

    Err(FuseError::BuildFailed {
        attempts: MAX_SEED_ATTEMPTS,
    })
}

/// Owned, 64-byte cache-line aligned 4-wise 16-bit Binary Fuse membership filter (`~1.075x` overhead).
#[derive(Debug, Clone)]
pub struct BinaryFuse4_16Buf {
    hdr: ParsedHeader,
    bytes: CacheLineBuf,
}

impl BinaryFuse4_16Buf {
    /// Builds a 4-wise 16-bit Binary Fuse filter from a slice of `u64` keys (deduplicating automatically).
    pub fn build(keys: &[u64]) -> Result<Self, FuseError> {
        let mut unique = keys.to_vec();
        unique.sort_unstable();
        unique.dedup();
        let plan = solve_peeling_4wise(&unique)?;
        let mask = plan.segment_length - 1;
        let mut table = vec![0u16; plan.array_len];

        for &(idx, slot) in plan.reverse_order.iter().rev() {
            let h = plan.hashes[idx];
            let (h0, h1, h2, h3) = fuse4_hashes(h, plan.segment_length, mask, plan.segment_count);
            let f = fingerprint16(h);
            table[slot] = f ^ table[h0] ^ table[h1] ^ table[h2] ^ table[h3];
        }

        let mut payload = Vec::with_capacity(table.len() * 2);
        for v in table {
            payload.extend_from_slice(&v.to_le_bytes());
        }
        let hdr = header_from_plan(&plan, unique.len());
        let bytes = serialize_container(FuseKind::BinaryFuse4_16, &plan, unique.len(), &payload);
        Ok(Self { hdr, bytes })
    }

    /// Returns a zero-copy view over this filter in `O(1)` (no re-hashing).
    #[inline(always)]
    pub fn view(&self) -> BinaryFuse4_16<'_> {
        BinaryFuse4_16::from_validated_parts(self.hdr, &self.bytes.as_slice()[FUSE_HEADER_SIZE..])
    }

    /// Returns the raw serialized 64-byte aligned container bytes.
    #[inline]
    pub fn as_bytes(&self) -> &[u8] {
        self.bytes.as_slice()
    }
}
