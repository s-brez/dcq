# UI-013 scheduling and affinity FFI

Purpose
- Configure thread priorities, affinities, and IRQ/kthread isolation.

Unsafe operations
- FFI calls to sched_setaffinity, sched_setscheduler, and Windows thread affinity APIs.

Safety contract
- Affinity masks are validated against available CPUs.
- RT priority values are bounded and validated.

Preconditions
- Required privileges are present for RT scheduling when requested.

Invariants
- No blocking or allocation in affinity setters for hot paths.

Failure handling
- Any required scheduling failure in certified runs fails closed.

Testing and audit
- `src/dcq/tests/scheduler.rs`
- `src/dcq/tests/runtime/lifecycle/scheduler.rs`
- Certified preflight checks

Unsafe creep guard
- Unsafe code is confined to the scheduling module.
