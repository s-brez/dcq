# UI-007 io_uring FFI

Purpose
- Bind to io_uring syscalls and access SQ/CQ rings for barrier I/O.

Unsafe operations
- FFI calls and raw pointer access to shared rings.
- Ring-memory `mmap`/`mlock`/`munlock`/`munmap` for certified io_uring profiles.

Safety contract
- Ring sizes, offsets, and feature flags are validated before use.
- Only required opcodes are issued, with correct ordering and drain semantics.
- Fixed-file indices are validated against registration tables.
- Ring mapping/locking lengths are derived from kernel-reported offsets/sizes only.
- All locked mappings are retained for ring lifetime and released in `Exclude`.

Preconditions
- io_uring is enabled and required flags/opcodes are supported.

Invariants
- SQ/CQ pointers remain valid for the ring lifetime.
- No concurrent mutation outside the barrier lane.
- Locked ring mappings are never reused across ring instances.

Failure handling
- Any io_uring setup or submission error fails closed in certified runs.

Testing and audit
- `src/dcq/tests/barrier/apply_barrier_io.rs`
- Certified preflight checks

Unsafe creep guard
- Module-local `#[allow(unsafe_code)]` in `src/dcq/src/barrier.rs` only for io_uring setup/submission and ring lock lifecycle.
