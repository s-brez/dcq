# UI-011 POSIX OS FFI

Purpose
- Invoke OS primitives for memory, IO, and scheduling controls.

Unsafe operations
- FFI calls to mlock/mlock2, madvise, posix_fadvise, posix_fallocate, ioprio, seccomp, and prctl.

Safety contract
- Arguments are validated and lengths are page-aligned where required.
- No OS calls are issued on the hot append path unless explicitly permitted.
- Mapping pointers passed to `mlock`/`munlock`/`munmap` originate from successful `mmap` calls and are released exactly once.

Preconditions
- The OS supports the requested syscall or a safe fallback is used.

Invariants
- Errors are surfaced deterministically and fail closed in certified runs.

Failure handling
- Any required syscall failure in certified runs hard stops the partition.

Testing and audit
- `src/dcq/tests/dcq/pretouch.rs`
- `src/dcq/tests/barrier/linux_sync_file.rs`
- `src/dcq/tests/marker.rs`
- `src/dcq/src/runtime/gates/startup/seccomp.rs` (certified Linux seccomp install/verify behavior)
- Certified preflight checks

Unsafe creep guard
- Only designated DCQ modules permit POSIX OS unsafe FFI:
  - `src/dcq/src/barrier.rs`
  - `src/dcq/src/cert.rs` (Linux `prctl` timerslack preflight)
  - `src/dcq/src/marker.rs`
  - `src/dcq/src/recovery.rs` (`posix_fadvise` recovery hints)
  - `src/dcq/src/runtime/gates/startup/seccomp.rs` (startup-only Linux seccomp install+verify path)
  - platform FFI wrappers.
