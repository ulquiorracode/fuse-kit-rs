use fuse_kit::{
    BinaryFuse4_16, BinaryFuse4_16Buf, BinaryFuse8, BinaryFuse8Buf, BinaryFuse16, BinaryFuse16Buf,
    FuseError, StaticFuseU8, StaticFuseU8Buf, StaticFuseU16, StaticFuseU16Buf, StaticFuseU32,
    StaticFuseU32Buf,
};
use proptest::prelude::*;
use std::collections::HashSet;

fn deterministic_keys(count: usize, seed: u64) -> Vec<u64> {
    let mut keys = Vec::with_capacity(count);
    let mut seen = HashSet::with_capacity(count);
    let mut x = seed ^ 0x9E37_79B9_7F4A_7C15;
    while keys.len() < count {
        x = x.wrapping_mul(0xBF58_476D_1CE4_E5B9).wrapping_add(1);
        let k = x ^ (x >> 31);
        if seen.insert(k) {
            keys.push(k);
        }
    }
    keys
}

#[test]
fn test_binary_fuse_sizes_zero_false_negatives_and_fp_rate() {
    for &n in &[0usize, 1, 2, 15, 64, 1_000, 10_000] {
        let keys = deterministic_keys(n, 0x1111_2222 ^ (n as u64));

        let bf8 = BinaryFuse8Buf::build(&keys).expect("bf8 build");
        let v8 = bf8.view();
        assert_eq!(v8.key_count() as usize, n);
        for &k in &keys {
            assert!(v8.contains(k), "BinaryFuse8 false negative for n={n}");
        }

        let bf16 = BinaryFuse16Buf::build(&keys).expect("bf16 build");
        let v16 = bf16.view();
        assert_eq!(v16.key_count() as usize, n);
        for &k in &keys {
            assert!(v16.contains(k), "BinaryFuse16 false negative for n={n}");
        }

        if n == 10_000 {
            let key_set: HashSet<u64> = keys.iter().copied().collect();
            let probes = deterministic_keys(50_000, 0xDEAD_BEEF_CAFE_BABE);
            let mut fp8 = 0usize;
            let mut fp16 = 0usize;
            let mut tested = 0usize;
            for &p in &probes {
                if !key_set.contains(&p) {
                    tested += 1;
                    if v8.contains(p) {
                        fp8 += 1;
                    }
                    if v16.contains(p) {
                        fp16 += 1;
                    }
                }
            }
            // Theoretical FP: 8-bit ~0.39% (1/256), 16-bit ~0.0015% (1/65536)
            let rate8 = (fp8 as f64) / (tested as f64);
            let rate16 = (fp16 as f64) / (tested as f64);
            assert!(rate8 < 0.01, "BinaryFuse8 FP rate too high: {rate8}");
            assert!(rate16 < 0.001, "BinaryFuse16 FP rate too high: {rate16}");
        }
    }
}

#[test]
fn test_static_fuse_exact_retrieval_across_sizes() {
    for &n in &[0usize, 1, 2, 15, 64, 1_000, 10_000] {
        let keys = deterministic_keys(n, 0x5555_AAAA ^ (n as u64));
        let pairs8: Vec<(u64, u8)> = keys
            .iter()
            .enumerate()
            .map(|(i, &k)| (k, ((i * 37 + 13) & 0xFF) as u8))
            .collect();
        let pairs16: Vec<(u64, u16)> = keys
            .iter()
            .enumerate()
            .map(|(i, &k)| (k, ((i * 733 + 19) & 0xFFFF) as u16))
            .collect();

        let sf8 = StaticFuseU8Buf::build(&pairs8).expect("sf8 build");
        let v8 = sf8.view();
        assert_eq!(v8.key_count() as usize, n);
        for &(k, expected) in &pairs8 {
            assert_eq!(v8.query(k), expected, "StaticFuseU8 mismatch for n={n}");
        }

        let sf16 = StaticFuseU16Buf::build(&pairs16).expect("sf16 build");
        let v16 = sf16.view();
        assert_eq!(v16.key_count() as usize, n);
        for &(k, expected) in &pairs16 {
            assert_eq!(v16.query(k), expected, "StaticFuseU16 mismatch for n={n}");
        }
    }
}

#[test]
fn test_duplicate_key_rejected_for_static_maps() {
    let dup8 = [(42u64, 1u8), (99, 2), (42, 3)];
    assert_eq!(
        StaticFuseU8Buf::build(&dup8).unwrap_err(),
        FuseError::DuplicateKey(42)
    );

    let dup16 = [(100u64, 10u16), (100, 20)];
    assert_eq!(
        StaticFuseU16Buf::build(&dup16).unwrap_err(),
        FuseError::DuplicateKey(100)
    );
}

#[test]
fn test_unaligned_byte_slice_views_are_safe() {
    let keys = deterministic_keys(128, 0xCAFE_0001);
    let pairs: Vec<(u64, u16)> = keys
        .iter()
        .enumerate()
        .map(|(i, &k)| (k, i as u16))
        .collect();
    let sf16 = StaticFuseU16Buf::build(&pairs).unwrap();

    // Shift by 1 byte so payload is guaranteed unaligned for u16/u64.
    let mut unaligned = Vec::with_capacity(sf16.as_bytes().len() + 1);
    unaligned.push(0xAA);
    unaligned.extend_from_slice(sf16.as_bytes());

    let view = StaticFuseU16::from_bytes(&unaligned[1..]).expect("unaligned view must work");
    for &(k, expected) in &pairs {
        assert_eq!(view.query(k), expected);
    }
}

#[test]
fn test_corrupted_truncated_and_adversarial_headers_rejected() {
    let keys = deterministic_keys(64, 0x1234_5678);
    let bf16 = BinaryFuse16Buf::build(&keys).unwrap();
    let valid = bf16.as_bytes();

    // 1. Truncated header
    assert!(matches!(
        BinaryFuse16::from_bytes(&valid[..16]),
        Err(FuseError::BufferTooSmall { .. })
    ));

    // 2. Wrong magic
    let mut bad_magic = valid.to_vec();
    bad_magic[0] ^= 0xFF;
    assert!(matches!(
        BinaryFuse16::from_bytes(&bad_magic),
        Err(FuseError::InvalidMagic(_))
    ));

    // 3. Wrong kind (open BinaryFuse16 bytes as BinaryFuse8)
    assert!(matches!(
        BinaryFuse8::from_bytes(valid),
        Err(FuseError::KindMismatch { .. })
    ));

    // 4. Bit flip in payload detected by FNV-1a checksum
    let mut bitflip = valid.to_vec();
    let last = bitflip.len() - 1;
    bitflip[last] ^= 0x01;
    assert!(matches!(
        BinaryFuse16::from_bytes(&bitflip),
        Err(FuseError::ChecksumMismatch { .. })
    ));

    // 5. Truncated payload
    assert!(matches!(
        BinaryFuse16::from_bytes(&valid[..valid.len() - 2]),
        Err(FuseError::BufferTooSmall { .. })
    ));

    // 6. Adversarial u32::MAX geometry header (no panic, no OOM)
    let mut oom_header = valid.to_vec();
    // segment_length = u32::MAX (not power of two), segment_count = u32::MAX, array_len = u32::MAX
    oom_header[12..16].copy_from_slice(&u32::MAX.to_le_bytes());
    oom_header[16..20].copy_from_slice(&u32::MAX.to_le_bytes());
    oom_header[20..24].copy_from_slice(&u32::MAX.to_le_bytes());
    assert!(matches!(
        BinaryFuse16::from_bytes(&oom_header),
        Err(FuseError::CorruptedGeometry)
    ));

    // 7. 1-bit flip in header `seed` (offset 24) and `key_count` (offset 32) detected by checksum
    let mut bad_seed = valid.to_vec();
    bad_seed[24] ^= 0x01;
    assert!(matches!(
        BinaryFuse16::from_bytes(&bad_seed),
        Err(FuseError::ChecksumMismatch { .. })
    ));

    let mut bad_count = valid.to_vec();
    bad_count[32] ^= 0x01;
    assert!(matches!(
        BinaryFuse16::from_bytes(&bad_count),
        Err(FuseError::ChecksumMismatch { .. })
    ));

    // 8. Duplicate keys in BinaryFuse8/16 deduplicated safely (no 128-seed DoS)
    let dedup_bf = BinaryFuse16Buf::build(&[42, 42, 99, 42]).expect("dedup build");
    assert_eq!(dedup_bf.view().key_count(), 2);
    assert!(dedup_bf.view().contains(42));
    assert!(dedup_bf.view().contains(99));
}

#[test]
fn test_v020_static_fuse_u32_batch_and_4wise() {
    let keys = deterministic_keys(16_384, 0xABCD_1234);
    let pairs32: Vec<(u64, u32)> = keys
        .iter()
        .enumerate()
        .map(|(i, &k)| (k, (i as u32).wrapping_mul(2654435761)))
        .collect();
    let sf32 = StaticFuseU32Buf::build(&pairs32).expect("build StaticFuseU32");
    let v32 = StaticFuseU32::from_bytes(sf32.as_bytes()).expect("mount StaticFuseU32");
    assert_eq!(v32.key_count(), 16_384);
    for chunk in pairs32.chunks_exact(4) {
        let got = v32.query_batch4([chunk[0].0, chunk[1].0, chunk[2].0, chunk[3].0]);
        assert_eq!(got, [chunk[0].1, chunk[1].1, chunk[2].1, chunk[3].1]);
    }

    let bf4 = BinaryFuse4_16Buf::build(&keys).expect("build BinaryFuse4_16");
    let v4 = BinaryFuse4_16::from_bytes(bf4.as_bytes()).expect("mount BinaryFuse4_16");
    assert_eq!(v4.key_count(), 16_384);
    for &k in &keys {
        assert!(v4.contains(k), "BinaryFuse4_16 false negative");
    }

    let bf3 = BinaryFuse16Buf::build(&keys).expect("build BinaryFuse16");
    assert!(
        bf4.as_bytes().len() <= bf3.as_bytes().len(),
        "4-wise ({}) should be <= 3-wise ({})",
        bf4.as_bytes().len(),
        bf3.as_bytes().len()
    );
}

proptest! {
    #[test]
    fn proptest_static_fuse_u16_roundtrip(entries in prop::collection::hash_map(any::<u64>(), any::<u16>(), 0..512)) {
        let pairs: Vec<(u64, u16)> = entries.into_iter().collect();
        let buf = StaticFuseU16Buf::build(&pairs).expect("build must succeed");
        let view = StaticFuseU16::from_bytes(buf.as_bytes()).expect("valid view");
        for &(k, v) in &pairs {
            prop_assert_eq!(view.query(k), v);
        }
    }

    #[test]
    fn proptest_arbitrary_bytes_never_panic(data in prop::collection::vec(any::<u8>(), 0..256)) {
        let _ = BinaryFuse8::from_bytes(&data);
        let _ = BinaryFuse16::from_bytes(&data);
        let _ = StaticFuseU8::from_bytes(&data);
        let _ = StaticFuseU16::from_bytes(&data);
    }
}
