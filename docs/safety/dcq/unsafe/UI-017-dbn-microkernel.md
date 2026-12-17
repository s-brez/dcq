# UI-017 DBN microkernel

Purpose
- Use SIMD and fused copy+CRC kernels for DBN normalization.
- Validate upstream DBN payload structure, derive record metadata, and emit
  NORMALIZED_DBN records directly into a mapped segment when the input is a
  byte-preserving upstream DBN stream.

Audited implementation scope
- `src/dcq/src/append.rs`
  - `derive_upstream_dbn_payload_metadata`
  - `seal_normalized_dbn_payload_batch_into_segment_strict_upstream_dbn`
- `src/dcq/src/runtime/durability/appender/submission.rs` (candidate runtime
  fast-path selection and strict runtime rejection)

Unsafe operations
- SIMD loads/stores with explicit bounds checks and alignment handling.
- Unaligned DBN fixed-header loads for `publisher_id`, `instrument_id`, and
  `ts_event`.
- Fused copy+CRC record emission through UI-006.

Safety contract
- All loads are bounds-checked before execution.
- Output spans do not alias input spans.
- Dispatch is fixed at startup based on CPU features.
- The direct path is selected only after every payload validates as supported
  upstream DBN. The runtime NORMALIZED_DBN batch path rejects malformed or
  unsupported upstream DBN instead of silently falling back after the caller has
  selected the direct path.
- Runtime segment emission prevalidates every upstream DBN payload before the
  first byte is written to the reserved segment window, including trusted
  metadata count/length checks.
- Runtime segment writes occur only after the projected block range has been
  bounds-checked and pretouched.

Preconditions
- Kernel pack identity matches the selected `payload_lineage_id` and
  `normalization_profile_id`.
- DBN record length is encoded in 4-byte words, is non-zero, is at least the
  fixed 16-byte DBN header size, and does not exceed the configured
  `max_record_bytes`.
- Supported fixed-size DBN rtypes must match their exact schema byte length.
  Market-data rtypes must carry non-zero `publisher_id`, non-zero
  `instrument_id`, and a defined non-zero `ts_event`.
- Caller-supplied NORMALIZED_DBN record counts must match both the candidate
  sequence delta and the record count derived by parsing upstream DBN bytes.
- The direct upstream path validates multi-DBN upstream frames on DBN record
  boundaries while preserving each caller-provided upstream frame as one DCS
  `NORMALIZED_DBN` payload.

Invariants
- Kernel outputs are deterministic for identical inputs.
- `BlockHeader.record_count` is the sum of logical DBN records derived from
  payload structure; it can exceed the physical DCS record count when one
  caller payload carries multiple DBN records.
- The committed DCS payload bytes are byte-for-byte the validated upstream DBN
  records, preserving DBN record order.

Failure handling
- Any mismatch or missing kernel triggers fail-closed in certified runs.
- Malformed upstream DBN input, unsupported rtypes, fixed-size length
  mismatches, or caller/derived record-count mismatches are rejected by the
  strict runtime microkernel.

Testing and audit
- `src/dcq/tests/append/upstream_dbn_*_expected.rs`
- `src/dcq/tests/cert.rs`
- `src/dcq/tests/runtime/startup/barrier.rs`
- Certified preflight checks

Unsafe creep guard
- DBN-specific unsafe code is confined to the append microkernel helpers.
