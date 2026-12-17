# UI-014 working set probes

Purpose
- Query working set and dirty-page state for CommitMarker self-tests.

Unsafe operations
- mincore/QueryWorkingSet calls with raw buffers.

Safety contract
- Probe buffers are page-aligned and sized to the mapping.
- Probes do not write through the mapping.

Preconditions
- Mapping is valid and stable for the probe duration.

Invariants
- Probe results are treated as hints and never extend durability boundaries.

Failure handling
- Any probe failure is recorded and may fail certification when required.

Testing and audit
- `src/dcq/tests/marker.rs`
- Certified preflight checks

Unsafe creep guard
- Unsafe code is confined to the working_set module.
