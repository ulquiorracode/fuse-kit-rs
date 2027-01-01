# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.2.0] - 2027-01-01

### Performance

- **Hardware CRC32-C Container Checksum (`FUSE_VERSION = 2`)**: replaced byte-by-byte FNV-1a with `silicon_kit::crc32::crc32c_append` (retaining backward-compatible `v1` FNV-1a verification on read).
  - Criterion A/B (`250k` keys, `~580 KiB` mount): `516.02 µs` (`1.12 GiB/s`) → **`17.32 µs`** (**`33.26 GiB/s`**, **`29.79×` faster**).
- **Batched MLP Lookups with L1 Prefetch**: added `contains_batch4`, `contains_batch8`, `query_batch4`, and `query_batch8` using `silicon_kit::streaming::prefetch_read_l1`.
  - Criterion A/B (`1M` keys DRAM-bound, `16,384` queries): `92.57 µs` (`177.0 Melem/s`) → **`84.14 µs`** (**`194.7 Melem/s`**, **`1.10×` faster**).

### Added

- **`StaticFuseU32` / `StaticFuseU32Buf`**: zero-copy `#![no_std]` keyless static retrieval map (`u64 -> u32`).
- **`BinaryFuse4_16` / `BinaryFuse4_16Buf`**: 4-wise 16-bit Binary Fuse filter (`100k` keys: `249,920 B` [`2.50 B/key`] → **`226,368 B`** [`2.26 B/key`], **−9.4% smaller**).

### Changed

- Unified `mix64` via `silicon_kit::hash::splitmix64` and pinned `align-kit` (`v0.1.0`) and `silicon-kit` (`v0.4.0`) SemVer tags.

## [0.1.0] - 2026-12-31

### Added
- Zero-copy `#![no_std]` `BinaryFuse8`, `BinaryFuse16`, `StaticFuseU8`, and `StaticFuseU16` views.
- Offline 3-wise Binary Fuse $GF(2)$ peeling solver and 64-byte aligned `align-kit` builders (`BinaryFuse8Buf`, `BinaryFuse16Buf`, `StaticFuseU8Buf`, `StaticFuseU16Buf`).
- Strict header geometry validation, FNV-1a payload integrity verification, and duplicate-key rejection for static maps.
- Comprehensive `proptest` invariants, adversarial header tests, and Criterion 100k-key retrieval & 95%-negative membership benchmarks.
