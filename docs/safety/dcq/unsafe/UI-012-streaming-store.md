# UI-012 streaming store and fences

Purpose
- Use non-temporal stores and fences for hot-path copy and CRC fusion.

Audited implementation scope
- `src/dcq/src/append.rs` (non-temporal store path + post-store ordering fence on the append hot path)

Unsafe operations
- Non-temporal store intrinsics and explicit fences.

Safety contract
- Stores are bounded and do not overlap destination buffers.
- A fence is issued after non-temporal writes before visibility.

Preconditions
- Destination buffers are aligned and sized for the selected kernel.

Invariants
- Dispatch is fixed at startup and does not change at runtime.

Failure handling
- Any kernel mismatch triggers fallback to safe copy paths.

Testing and audit
- `src/dcq/tests/append/seal_homogeneous_block_into_streaming_store_requires_runtime_verification_expected.rs`
- `src/dcq/tests/append/seal_homogeneous_block_into_streaming_store_verified_expected.rs`
- `src/dcq/tests/block_crc.rs`

Unsafe creep guard
- Unsafe streaming-store intrinsics and ordering fences are confined to the audited blocks in `src/dcq/src/append.rs`.
