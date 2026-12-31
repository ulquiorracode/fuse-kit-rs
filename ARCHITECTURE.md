# Architecture

## 1. Algebraic Foundation

`fuse-kit` implements Graf & Lemire's 3-wise Binary Fuse construction over $GF(2)$:

- A table `B` of length `array_len = (segment_count + 2) * segment_length` is partitioned into overlapping 3-segment windows.
- Each 64-bit key `k` is mixed with a 64-bit `seed` via `mix64(k, seed)` and mapped to 3 distinct slots `(h0, h1, h2)` spanning 3 consecutive segments:
  - `seg = fast_range(h, segment_count)`
  - `h0 = seg * segment_length + (h & mask)`
  - `h1 = (seg + 1) * segment_length + ((h >> 16) & mask)`
  - `h2 = (seg + 2) * segment_length + ((h >> 32) & mask)`
- Offline construction peels degree-1 slots from the 3-uniform hypergraph in `O(N)` time, then back-substitutes in reverse peeling order so `B[h0] ^ B[h1] ^ B[h2] == target(k)` holds identically for every build key.
- If a seed fails to peel, the builder deterministically rotates the seed up to 128 attempts (`FuseError::BuildFailed`).

## 2. Binary Container Layout

All containers are serialized into a 64-byte cache-line aligned header (`FUSE_HEADER_SIZE = 64`) followed immediately by the little-endian payload array:

| Offset | Size | Field | Description |
| :--- | :--- | :--- | :--- |
| `0..4` | 4 B | `magic` | `b"FUSE"` |
| `4..8` | 4 B | `version` | `1u32` (LE) |
| `8..9` | 1 B | `kind` | `1=BinaryFuse8`, `2=BinaryFuse16`, `3=StaticFuseU8`, `4=StaticFuseU16` |
| `9..12` | 3 B | `reserved` | Zero bytes |
| `12..16` | 4 B | `segment_length` | Power of two (`>= 4`) |
| `16..20` | 4 B | `segment_count` | `>= 1` |
| `20..24` | 4 B | `array_len` | Must equal `(segment_count + 2) * segment_length` (checked arithmetic) |
| `24..32` | 8 B | `seed` | 64-bit hash seed |
| `32..40` | 8 B | `key_count` | Number of keys encoded |
| `40..48` | 8 B | `checksum` | FNV-1a 64-bit checksum over the payload slice |
| `48..64` | 16 B | `padding` | Zero-padded to 64-byte cache-line boundary |
| `64..` | `array_len * elem_size` | `payload` | Flat little-endian `u8` or `u16` array |

## 3. Safety & Security Invariants

- **Bounded, audited memory access**: 2-byte views decode via safe unaligned `u16::from_le_bytes` (working even on `&buf[1..]` without UB); 1-byte views use audited `get_unchecked` backed by `parse_and_validate` geometry invariants and `// SAFETY:` proofs.
- **No OOM / overflow on hostile headers**: `from_bytes` validates `segment_length.is_power_of_two()`, checked multiplication `(segment_count + 2) * segment_length == array_len`, exact payload byte length, and FNV-1a checksum before returning a view.
- **Exactness contract for `StaticFuseU8`/`StaticFuseU16`**: Lookups return the exact stored value for every key present at build time. For keys NOT in the build set, the XOR sum returns an arbitrary value; callers requiring 0% false positives on untrusted keys MUST verify against the target record's stored key/hash (e.g., `item.name_hash == query_hash`).
