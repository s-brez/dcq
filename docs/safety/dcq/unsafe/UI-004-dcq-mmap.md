# UI-004 dcq mmap

Purpose
- Map segment files for append, read-only committed tailers, and recovery scans.
- Lock active-segment CommitMarker pages for certified runs.

Unsafe operations
- mmap/VirtualAlloc mappings and raw pointer casts to access mapped bytes.
- Volatile read/write pretouching over validated mutable mapping ranges.
- `mlock`/`munlock` (Unix) and `VirtualLock`/`VirtualUnlock` (Windows) over active CommitMarker mappings.

Safety contract
- Mapping length equals the file length at the time of mapping.
- Runtime append opens verify the segment backing file length equals the
  SegmentHeader capacity before creating the mutable mapping.
- Runtime append data writes are restricted to `DATA_START..capacity -
  SEGMENT_FOOTER_BYTES`; header, CommitMarker, and footer-reserved bytes are
  not writable through the append-window helpers.
- Append mappings are read-write; tailer and recovery scan mappings are read-only.
- Pointers derived from mappings are not used after unmap.
- Committed tailers and recovery scan backends range-check every borrowed mapped slice against the mapping length before constructing a byte view.
- Write-prefaulting validates non-empty in-mapping ranges and positive strides
  before raw pointer arithmetic. Each touched byte is volatile-read and
  volatile-written with the same value so prepared segment contents are
  preserved while write-side page population is forced.
- Marker pinning locks only the two active CommitMarker slot pages for a segment and keeps the mapping alive for runtime use.

Preconditions
- File is opened with the correct access and sharing mode.
- Mapping size is page-aligned.
- Marker pinning range is exactly `2 * COMMIT_MARKER_SLOT_BYTES` at `SEGMENT_HEADER_BYTES`.

Invariants
- No writes occur through read-only tailer or recovery mappings.
- `TailerCommitted` and `RecoveryScanIoBackend::MmapPrefault` keep at most one persistent read-only mapping per opened segment view; they do not remap per read.
- Recovery read-only mappings are lazy; the implementation does not use
  full-file `MAP_POPULATE` because that can pre-fault unscanned bytes and
  dominate restart latency.
- Write-prefaulting may fault or dirty future append pages by design and must
  run only inside the configured pretouch runway, before the writer needs those
  pages on the append hot path.
- If read-only mapping setup fails, or a requested committed range is outside the mapped view, the implementation falls back to positioned reads without weakening committed-byte corruption semantics.
- Alignment and bounds are validated before constructing typed views.
- Pin/unpin operations use identical address and length pairs and unpin only on explicit replacement/drop.

Failure handling
- Append mapping failures remain fail-closed. Read-only tailer or recovery mapping setup failure may degrade to positioned reads; committed-byte read faults, SIGBUS, EXCEPTION_IN_PAGE_ERROR, EIO, or EOF inside committed bytes are treated as corruption and hard stop the partition.
- The current mmap implementation does not install an in-process SIGBUS/SEH range classifier. A mapped-file fault after successful read-only mapping is therefore process-fatal fail-stop behavior until UI-010 grows platform fault classification and child-process crash coverage; positioned-read faults remain classifiable as `CORRUPT_COMMITTED`.
- A mapped-file fault during write-prefaulting is likewise fail-stop today; the
  partition must not advance committed state for a range whose append mapping
  faulted.
- Any marker page-lock failure in certified mode is fail-closed.

Testing and audit
- `src/dcq/tests/marker.rs`
- `src/dcq/tests/tailer.rs`
- `src/dcq/src/runtime/durability/tests/runtime_mapped_segment.rs`
- Existing read-fault tests cover positioned-read and pre-mapping truncation behavior. Child-process SIGBUS/SEH crash tests are required before claiming in-process `CORRUPT_COMMITTED` classification for mapped-file faults.

Unsafe creep guard
- Unsafe is limited to explicit mapping, marker page-pin boundary shims, and
  the audited write-prefaulting island in `RuntimeMappedSegment`.
