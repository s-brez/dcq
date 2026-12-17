# UI-006 CRC32C intrinsics

Purpose
- Use hardware CRC32C instructions for block and record checksums.
- Fuse record-payload copies with CRC32C extension so append hot paths do not
  reread mapped destination bytes after writing them.

Audited implementation scope
- `src/dcq/src/append.rs` (startup-selected CRC dispatch, fused
  copy+CRC32C record writer, and target-feature-gated intrinsic kernels)
- `src/dcq/src/runtime/durability/appender/raw/stage.rs` (raw staging caller)
- In the pinned FastQueue repository, `src/fastqueue/src/atomic_copy.rs` and `src/fastqueue/src/consumer/*.rs`
  (bounded FastQueue payload copy into DCQ-owned writer spans)

Unsafe operations
- CPU intrinsics with target-feature gating and raw loads.
- Raw non-overlapping payload copy into caller-provided record slots.
- Raw zero-fill of validated record padding.

Safety contract
- Intrinsics are only used when the CPU feature is detected.
- All loads stay within validated buffer bounds.
- A portable fallback is used when features are missing.
- Source and destination payload spans must not overlap.
- Record slots must be pre-sized to the DCS record stride before the fused
  writer is called.
- Incremental raw staging uses `RuntimeRawPayloadWriter`. Callers can advance
  CRC only by copying through the writer or by letting the writer checksum the
  exact destination range just filled. Arbitrary public CRC extension over an
  unrelated byte slice is not exposed.
- The observed-source incremental API is `unsafe`. Callers must observe exactly
  the bytes copied into the DCQ-owned destination range, in order, and must not
  mutate already-observed bytes before returning.
- Single-pass-certified raw staging rejects copy-only callbacks.

Preconditions
- Input slices are validated for length before checksum computation.
- Append sizing has already checked `payload_len <= max_record_bytes` or
  `payload_len <= max_raw_record_bytes`.
- The destination span is an append buffer or mapped segment window already
  bounds-checked by the caller.

Invariants
- No out-of-bounds reads and no aliasing of mutable buffers.
- The CRC state is extended in DCS byte order: RecordHeader, payload, zero
  record padding.
- Streaming stores, when selected, are followed by the existing ordering fence
  before the block footer is published.
- Incremental raw append blocks carry a `used_non_temporal_store` bit so the
  flush path cannot drop the required ordering fence.

Failure handling
- Any CRC mismatch is treated as corruption and handled per spec.
- Overlapping source/destination spans fail closed before unsafe copy.

Testing and audit
- `src/dcq/tests/block_crc.rs`
- `src/dcq/tests/append/crc*_expected.rs`
- `src/dcq/src/runtime/durability/tests/runtime_raw_stage.rs`
- In the pinned FastQueue repository, `src/fastqueue/tests/api.rs`
- `src/dcq/tests/append/crc32c_startup_throughput_gate_enforced_expected.rs`

Unsafe creep guard
- Unsafe CRC32C/copy intrinsics are confined to the audited blocks in
  `src/dcq/src/append.rs` and the existing FastQueue atomic-copy code. Raw
  staging may call the sealed helper but must not add its own payload-copy
  unsafe block.
