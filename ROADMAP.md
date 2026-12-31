# Roadmap

## v0.1.0 (Initial Release)
- `#![no_std]` zero-copy views: `BinaryFuse8`, `BinaryFuse16`, `StaticFuseU8`, `StaticFuseU16`.
- Offline `O(N)` 3-wise Binary Fuse peeling solver with deterministic seed retry.
- 64-byte cache-line aligned container format via `align-kit` with FNV-1a integrity verification.
- Property-based tests (`proptest`), corruption/adversarial header tests, and Criterion benchmarks.

## v0.2.0 (Planned)
- `StaticFuseU32` for 32-bit static payloads.
- Optional 4-wise Binary Fuse (`~1.07x` overhead) for large (`> 1M` keys) static dictionaries.
- Batched 4-way / 8-way prefetching lookup helpers for DRAM-bound tables.
