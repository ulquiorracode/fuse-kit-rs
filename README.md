# fuse-kit

[![CI](https://github.com/ulquiorracode/fuse-kit-rs/actions/workflows/ci.yml/badge.svg)](https://github.com/ulquiorracode/fuse-kit-rs/actions/workflows/ci.yml)
[![License](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue.svg)](LICENSE)
[![no_std](https://img.shields.io/badge/no__std-compatible-brightgreen.svg)](#feature-flags)
[![MSRV](https://img.shields.io/badge/MSRV-1.85-orange.svg)](#)

**Zero-copy `#![no_std]` algebraic $GF(2)$ 3-wise Binary Fuse filters and keyless static retrieval maps.**

`fuse-kit` encodes an entire static key set (or key-to-value map) jointly into a single flat table via 3-wise XOR equations:

```text
value(key) = B[h0(key)] ^ B[h1(key)] ^ B[h2(key)]
```

No keys are stored in the container. Lookups execute 3 independent memory reads (exploiting CPU Memory-Level Parallelism) and 2 XOR instructions in `O(1)` time, serialized into a 64-byte cache-line aligned zero-copy container via [`align-kit`](https://github.com/ulquiorracode/align-kit-rs).

## Primitives

| Type | Kind | Footprint | Semantics |
| :--- | :--- | :--- | :--- |
| `BinaryFuse8` / `BinaryFuse8Buf` | Approximate Set | ~1.14–1.25 B/key | 0% false negatives, ~0.39% FP |
| `BinaryFuse16` / `BinaryFuse16Buf` | Approximate Set | ~2.28–2.50 B/key | 0% false negatives, ~0.0015% FP |
| `StaticFuseU8` / `StaticFuseU8Buf` | Exact Static Map (`u64 -> u8`) | ~1.14–1.25 B/entry | 100% exact for all build keys; arbitrary `u8` for unknown keys |
| `StaticFuseU16` / `StaticFuseU16Buf` | Exact Static Map (`u64 -> u16`) | ~2.28–2.50 B/entry | 100% exact for all build keys; arbitrary `u16` for unknown keys |

## Quick Start

```rust
use fuse_kit::{BinaryFuse16Buf, StaticFuseU16, StaticFuseU16Buf};

// 1. Keyless static retrieval (e.g., asset name_hash -> bundle item index)
let entries = [(0x1001u64, 0u16), (0x2002, 1), (0x3003, 2)];
let map_buf = StaticFuseU16Buf::build(&entries).expect("build static fuse");
let map_view = StaticFuseU16::from_bytes(map_buf.as_bytes()).expect("zero-copy view");
assert_eq!(map_view.query(0x2002), 1);

// 2. Approximate membership pre-filter (e.g., sparse IP blocklist)
let filter_buf = BinaryFuse16Buf::build(&[0x1001, 0x2002, 0x3003]).expect("build filter");
assert!(filter_buf.view().contains(0x2002));
```

## Benchmarks

Measured via Criterion (`cargo bench --bench fuse_bench`, release LTO):

### Exact Static Retrieval (`100,000` keys, `16,384` random queries)

| Structure | Memory Footprint | Time (`16,384` q) | Per-Query | Throughput | vs `StaticFuseU16` |
| :--- | :---: | :---: | :---: | :---: | :---: |
| **`StaticFuseU16`** | **`237,632 B` (`2.38 B/key`)** | **`83.13 µs`** | **`5.07 ns`** | **`197.1 Melem/s`** | **Baseline** |
| `std::collections::HashMap<u64, u16>` | `~2.4 MB` | `141.03 µs` | `8.61 ns` | `116.2 Melem/s` | `1.70x` slower |
| Sorted `Vec<(u64, u16)>` binary search | `1,600,000 B` (`16.00 B/key`) | `465.00 µs` | `28.38 ns` | `35.2 Melem/s` | `5.59x` slower, `6.73x` larger |
| `std::collections::BTreeMap<u64, u16>` | `~2.6 MB` | `1,052.1 µs` | `64.22 ns` | `15.6 Melem/s` | `12.66x` slower |

### Skewed Membership Pre-Filter (`50,000` blocked keys, 95% clean / 5% flagged, `16,384` queries)

| Strategy | Time (`16,384` q) | Per-Query | Throughput | Speedup |
| :--- | :---: | :---: | :---: | :---: |
| `std::collections::HashSet<u64>` direct | `161.62 µs` | `9.86 ns` | `101.4 Melem/s` | Baseline |
| **`BinaryFuse16` pre-filter + `HashSet` confirm** | **`91.98 µs`** | **`5.61 ns`** | **`178.1 Melem/s`** | **`1.76x` faster** |

## Feature Flags

- `default = ["std", "alloc", "zerocopy"]`
- `no_std` (with `--no-default-features`): zero-copy read-only views (`BinaryFuse8`, `BinaryFuse16`, `StaticFuseU8`, `StaticFuseU16`) require zero heap allocations.
- `alloc`: enables offline `build()` constructors backed by `align_kit::CacheLineBuf`.

## Ecosystem

Part of the `ulquiorracode` systems stack:
- [`align-kit`](https://github.com/ulquiorracode/align-kit-rs) — 64-byte cache-line aligned buffers for zero-copy containers
- [`pack-kit`](https://github.com/ulquiorracode/pack-kit-rs) — word-level multi-field packing (`Bounded<MAX>`, mixed-radix, Chen-Ho DPD, Morton)
- [`silicon-kit`](https://github.com/ulquiorracode/silicon-kit-rs) — SIMD intrinsics, NT stores, CPU caps

See [ARCHITECTURE.md](ARCHITECTURE.md) for the binary container format, peeling solver invariants, and security boundaries.
