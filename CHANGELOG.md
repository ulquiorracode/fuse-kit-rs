# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.1.0] - 2026-12-31

### Added
- Zero-copy `#![no_std]` `BinaryFuse8`, `BinaryFuse16`, `StaticFuseU8`, and `StaticFuseU16` views.
- Offline 3-wise Binary Fuse $GF(2)$ peeling solver and 64-byte aligned `align-kit` builders (`BinaryFuse8Buf`, `BinaryFuse16Buf`, `StaticFuseU8Buf`, `StaticFuseU16Buf`).
- Strict header geometry validation, FNV-1a payload integrity verification, and duplicate-key rejection for static maps.
- Comprehensive `proptest` invariants, adversarial header tests, and Criterion 100k-key retrieval & 95%-negative membership benchmarks.
