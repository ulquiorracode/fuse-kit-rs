use std::collections::{BTreeMap, HashMap, HashSet};
use std::hint::black_box;

use criterion::{Criterion, Throughput, criterion_group, criterion_main};
use fuse_kit::{BinaryFuse4_16Buf, BinaryFuse16Buf, StaticFuseU16, StaticFuseU16Buf};

fn generate_realistic_asset_keys(count: usize, seed: u64) -> Vec<u64> {
    let mut keys = Vec::with_capacity(count);
    let mut seen = HashSet::with_capacity(count);
    let mut state = seed ^ 0xA076_1D64_78BD_642F;
    while keys.len() < count {
        state = state
            .wrapping_mul(0xE703_7ED1_A0B4_28DB)
            .wrapping_add(0x8EBC_6AF0_9C88_C6E3);
        let h = state ^ (state >> 32);
        if seen.insert(h) {
            keys.push(h);
        }
    }
    keys
}

fn bench_static_retrieval_100k(c: &mut Criterion) {
    const N: usize = 100_000;
    const QUERIES: usize = 16_384;

    let keys = generate_realistic_asset_keys(N, 0x1000_2000);
    let pairs: Vec<(u64, u16)> = keys
        .iter()
        .enumerate()
        .map(|(i, &k)| (k, (i & 0xFFFF) as u16))
        .collect();

    let fuse_buf = StaticFuseU16Buf::build(&pairs).expect("build StaticFuseU16");
    let fuse_view = fuse_buf.view();

    let hash_map: HashMap<u64, u16> = pairs.iter().copied().collect();
    let btree_map: BTreeMap<u64, u16> = pairs.iter().copied().collect();
    let mut sorted_vec = pairs.clone();
    sorted_vec.sort_unstable_by_key(|&(k, _)| k);

    // Non-sequential, pseudo-random lookup schedule across the 100k key set
    let mut queries = Vec::with_capacity(QUERIES);
    let mut idx = 0x1357_9BDFusize;
    for _ in 0..QUERIES {
        idx = idx.wrapping_mul(6364136223846793005).wrapping_add(1);
        queries.push(keys[idx % N]);
    }

    // Verify exact parity before timing
    for &q in &queries {
        assert_eq!(fuse_view.query(q), hash_map[&q]);
        assert_eq!(btree_map[&q], hash_map[&q]);
        let pos = sorted_vec.binary_search_by_key(&q, |&(k, _)| k).unwrap();
        assert_eq!(sorted_vec[pos].1, hash_map[&q]);
    }

    eprintln!(
        "\n[fuse-kit 100k memory] StaticFuseU16 = {} bytes ({:.2} B/key) | sorted Vec<(u64,u16)> = {} bytes (16.00 B/key)",
        fuse_buf.as_bytes().len(),
        fuse_buf.as_bytes().len() as f64 / N as f64,
        sorted_vec.len() * core::mem::size_of::<(u64, u16)>()
    );

    let mut group = c.benchmark_group("static_retrieval_100k_16384q");
    group.throughput(Throughput::Elements(QUERIES as u64));

    group.bench_function("fuse_kit_static_fuse_u16", |b| {
        b.iter(|| {
            let mut acc = 0u64;
            for &q in black_box(&queries) {
                acc = acc.wrapping_add(fuse_view.query(q) as u64);
            }
            black_box(acc)
        })
    });

    group.bench_function("std_hashmap_u64_u16", |b| {
        b.iter(|| {
            let mut acc = 0u64;
            for &q in black_box(&queries) {
                acc = acc.wrapping_add(hash_map.get(&q).copied().unwrap_or(0) as u64);
            }
            black_box(acc)
        })
    });

    group.bench_function("sorted_vec_binary_search", |b| {
        b.iter(|| {
            let mut acc = 0u64;
            for &q in black_box(&queries) {
                if let Ok(pos) = sorted_vec.binary_search_by_key(&q, |&(k, _)| k) {
                    acc = acc.wrapping_add(sorted_vec[pos].1 as u64);
                }
            }
            black_box(acc)
        })
    });

    group.bench_function("std_btreemap_u64_u16", |b| {
        b.iter(|| {
            let mut acc = 0u64;
            for &q in black_box(&queries) {
                acc = acc.wrapping_add(btree_map.get(&q).copied().unwrap_or(0) as u64);
            }
            black_box(acc)
        })
    });

    group.finish();
}

fn bench_membership_95pct_negative(c: &mut Criterion) {
    const N: usize = 50_000;
    const QUERIES: usize = 16_384;

    let blocked = generate_realistic_asset_keys(N, 0xFACE_B00C);
    let clean = generate_realistic_asset_keys(QUERIES, 0xC1EA_0000);

    let bf16 = BinaryFuse16Buf::build(&blocked).expect("build BinaryFuse16");
    let bf_view = bf16.view();
    let hash_set: HashSet<u64> = blocked.iter().copied().collect();

    // Realistic skewed traffic: 95% clean, 5% blocked
    let mut traffic = Vec::with_capacity(QUERIES);
    for i in 0..QUERIES {
        if i % 20 == 0 {
            traffic.push(blocked[(i * 97) % N]);
        } else {
            traffic.push(clean[i]);
        }
    }

    let mut group = c.benchmark_group("membership_50k_95pct_negative_16384q");
    group.throughput(Throughput::Elements(QUERIES as u64));

    group.bench_function("fuse_kit_binary_fuse16_prefilter", |b| {
        b.iter(|| {
            let mut hits = 0usize;
            for &q in black_box(&traffic) {
                if bf_view.contains(q) && hash_set.contains(&q) {
                    hits += 1;
                }
            }
            black_box(hits)
        })
    });

    group.bench_function("std_hashset_direct", |b| {
        b.iter(|| {
            let mut hits = 0usize;
            for &q in black_box(&traffic) {
                if hash_set.contains(&q) {
                    hits += 1;
                }
            }
            black_box(hits)
        })
    });

    group.finish();
}

fn bench_v020_optimizations(c: &mut Criterion) {
    // 1. Mount checksum A/B: 250k keys (~580 KiB) v2 hardware CRC32C vs v1 FNV-1a
    let keys_250k = generate_realistic_asset_keys(250_000, 0x2500_0000);
    let pairs_250k: Vec<(u64, u16)> = keys_250k
        .iter()
        .enumerate()
        .map(|(i, &k)| (k, (i & 0xFFFF) as u16))
        .collect();
    let v2_buf = StaticFuseU16Buf::build(&pairs_250k).expect("build v2");
    let v2_bytes = v2_buf.as_bytes();

    // Synthesize equivalent v1 container (version=1, FNV-1a checksum) for fair A/B comparison
    let mut v1_bytes = v2_bytes.to_vec();
    v1_bytes[4..8].copy_from_slice(&1u32.to_le_bytes());
    let v1_csum = fuse_kit::hash::fnv1a_64_pair(&v1_bytes[0..40], &v1_bytes[64..]);
    v1_bytes[40..48].copy_from_slice(&v1_csum.to_le_bytes());
    assert!(StaticFuseU16::from_bytes(&v1_bytes).is_ok());
    assert!(StaticFuseU16::from_bytes(v2_bytes).is_ok());

    let mut mgroup = c.benchmark_group("v020_mount_checksum_250k");
    mgroup.throughput(Throughput::Bytes(v2_bytes.len() as u64));
    mgroup.bench_function("v1_fnv1a_mount", |b| {
        b.iter(|| {
            black_box(
                StaticFuseU16::from_bytes(black_box(&v1_bytes))
                    .unwrap()
                    .key_count(),
            )
        })
    });
    mgroup.bench_function("v2_hw_crc32c_mount", |b| {
        b.iter(|| {
            black_box(
                StaticFuseU16::from_bytes(black_box(v2_bytes))
                    .unwrap()
                    .key_count(),
            )
        })
    });
    mgroup.finish();

    // 2. DRAM-bound 1M-key (~2.3 MB) batch8 prefetch MLP vs scalar
    let keys_1m = generate_realistic_asset_keys(1_000_000, 0x1000_0001);
    let pairs_1m: Vec<(u64, u16)> = keys_1m
        .iter()
        .enumerate()
        .map(|(i, &k)| (k, (i & 0xFFFF) as u16))
        .collect();
    let sf_1m = StaticFuseU16Buf::build(&pairs_1m).expect("build 1M");
    let v_1m = sf_1m.view();

    const Q: usize = 16_384;
    let mut queries = Vec::with_capacity(Q);
    let mut idx = 0x7777_1111usize;
    for _ in 0..Q {
        idx = idx.wrapping_mul(6364136223846793005).wrapping_add(1);
        queries.push(keys_1m[idx % 1_000_000]);
    }

    let mut bgroup = c.benchmark_group("v020_1m_dram_batch8_vs_scalar");
    bgroup.throughput(Throughput::Elements(Q as u64));
    bgroup.bench_function("scalar_query", |b| {
        b.iter(|| {
            let mut acc = 0u64;
            for &q in black_box(&queries) {
                acc = acc.wrapping_add(v_1m.query(q) as u64);
            }
            black_box(acc)
        })
    });
    bgroup.bench_function("batch8_prefetch_mlp", |b| {
        b.iter(|| {
            let mut acc = 0u64;
            for chunk in black_box(&queries).chunks_exact(8) {
                let res = v_1m.query_batch8([
                    chunk[0], chunk[1], chunk[2], chunk[3], chunk[4], chunk[5], chunk[6], chunk[7],
                ]);
                for v in res {
                    acc = acc.wrapping_add(v as u64);
                }
            }
            black_box(acc)
        })
    });
    bgroup.finish();

    // 3. 4-wise vs 3-wise Binary Fuse on 100k keys
    let keys_100k = &keys_250k[..100_000];
    let bf3 = BinaryFuse16Buf::build(keys_100k).expect("build 3-wise");
    let bf4 = BinaryFuse4_16Buf::build(keys_100k).expect("build 4-wise");
    eprintln!(
        "\n[fuse-kit v0.2.0 100k footprint] 3-wise BinaryFuse16 = {} B ({:.2} B/key) vs 4-wise BinaryFuse4_16 = {} B ({:.2} B/key)",
        bf3.as_bytes().len(),
        bf3.as_bytes().len() as f64 / 100_000.0,
        bf4.as_bytes().len(),
        bf4.as_bytes().len() as f64 / 100_000.0
    );
}

criterion_group!(
    benches,
    bench_static_retrieval_100k,
    bench_membership_95pct_negative,
    bench_v020_optimizations
);
criterion_main!(benches);
