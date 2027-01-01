//! # fuse-kit
//!
//! Zero-copy `#![no_std]` algebraic $GF(2)$ 3-wise Binary Fuse structures:
//! - [`BinaryFuse8`] / [`BinaryFuse8Buf`] — keyless approximate set membership (~1.13–1.25 B/key, ~0.39% FP)
//! - [`BinaryFuse16`] / [`BinaryFuse16Buf`] — keyless approximate set membership (~2.26–2.5 B/key, ~0.0015% FP)
//! - [`StaticFuseU8`] / [`StaticFuseU8Buf`] — keyless exact static retrieval (`u64 -> u8`, 100% exact for all build keys)
//! - [`StaticFuseU16`] / [`StaticFuseU16Buf`] — keyless exact static retrieval (`u64 -> u16`, 100% exact for all build keys)
//!
//! Every structure encodes all entries jointly via `B[h0(k)] ^ B[h1(k)] ^ B[h2(k)]` without storing
//! any keys, supports `O(1)` branchless 3-read MLP lookups, and serializes into 64-byte aligned
//! zero-copy containers via `align-kit`.

#![no_std]

#[cfg(feature = "alloc")]
extern crate alloc;
#[cfg(feature = "std")]
extern crate std;

pub mod container;
pub mod error;
pub mod hash;

#[cfg(feature = "alloc")]
pub mod builder;

pub use container::{
    BinaryFuse4_16, BinaryFuse8, BinaryFuse16, FuseKind, StaticFuseU8, StaticFuseU16, StaticFuseU32,
};
pub use error::FuseError;

#[cfg(feature = "alloc")]
pub use builder::{
    BinaryFuse4_16Buf, BinaryFuse8Buf, BinaryFuse16Buf, StaticFuseU8Buf, StaticFuseU16Buf,
    StaticFuseU32Buf,
};
