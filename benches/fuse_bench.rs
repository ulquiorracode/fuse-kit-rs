use std::collections::{BTreeMap, HashMap, HashSet};
use std::hint::black_box;

use criterion::{Criterion, Throughput, criterion_group, criterion_main};
use fuse_kit::{BinaryFuse16Buf, StaticFuseU16Buf};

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

criterion_group!(
    benches,
    bench_static_retrieval_100k,
    bench_membership_95pct_negative
);
criterion_main!(benches);
