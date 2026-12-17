# UI-005 commit marker writes

Purpose
- Write CommitMarker slots directly into mapped pages with explicit ordering.

Unsafe operations
- Raw pointer writes into mapped CommitMarker slots.
- Explicit memory fences around slot publication.

Safety contract
- All slot writes remain within the 4096-byte CommitMarker slot.
- Fields are written before CRC32C, and a Release fence occurs before barrier submission.
- Padding bytes are zeroed before publishing.

Preconditions
- Slot address is page-aligned and fully mapped.
- Caller holds the CommitMarker lane ownership.

Invariants
- Slot size and layout match the spec exactly.
- CRC32C is computed over the correct range.

Failure handling
- Any write failure or mismatch is treated as corruption and hard stops the partition.

Testing and audit
- `src/dcq/tests/commit_marker.rs`
- Crash tests CP-001/CP-002

Unsafe creep guard
- Unsafe writes are confined to commit_marker writer functions.
