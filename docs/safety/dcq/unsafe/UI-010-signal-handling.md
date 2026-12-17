# UI-010 signal and SEH handling

Purpose
- Classify SIGBUS/SEH faults on mapped DCQ files and hard stop safely.
- Status: not implemented in the production runtime yet; current read-only mmap faults after a successful map are process-fatal fail-stop events rather than recoverable in-process classifications.

Unsafe operations
- Signal/SEH handler registration and raw access to fault context.

Safety contract
- Handlers only claim faults originating from DCQ mappings.
- Handlers are minimal, reentrancy-safe, and do not allocate.

Preconditions
- Handler installed once per process and guarded by a global flag.
- Until the handler exists, production code must not claim in-process recovery from mapped-file faults; only positioned-read failures and pre-mapping failures are classified in-process.

Invariants
- Unexpected faults abort the process to avoid undefined behavior.

Failure handling
- Any SIGBUS/EXCEPTION_IN_PAGE_ERROR in committed ranges triggers CORRUPT_COMMITTED and hard stop.
- Current behavior before this unsafe island is implemented is process abort/fail-stop on mapped-file faults. Adding in-process classification requires a range registry, platform handler install/verify, async-signal-safe handling, and child-process crash tests.

Testing and audit
- `src/dcq/tests/dcq/mmap_faults.rs`
- Existing tests cover proxy fault paths that do not execute a real mapped-file SIGBUS/SEH recovery. Child-process crash tests are mandatory before enabling this island.

Unsafe creep guard
- Signal/SEH-specific unsafe is limited to platform fault-classification shims when present.
- Startup-only append-thread seccomp install+verify is tracked separately under UI-011 via `src/dcq/src/runtime/gates/startup/seccomp.rs`.
