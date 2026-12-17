# UI-009 cacheline alignment

Purpose
- Track cacheline-sensitive hot-path layout assumptions and the certification evidence that bounds cacheline-driven regressions.

Unsafe operations
- No dedicated DCQ cacheline unsafe helper is live today; cacheline-sensitive behavior is validated through benchmark and certification evidence instead of a standalone unsafe layout module.

Safety contract
- Cacheline-related bounds are treated as performance evidence only and never as an authority boundary.
- Any future manual cacheline padding or raw layout conversion must be centralized behind this contract before it lands in production code.

Preconditions
- Benchmark and certification evidence capture cacheline-bound regressions before certified closeout.

Invariants
- Cacheline-bound telemetry stays advisory and cannot silently relax fail-closed runtime gates.

Failure handling
- Cacheline-bound regressions fail certification review and must not be waived by stale benchmark artifacts.

Testing and audit
- `src/dcq/tests/cert.rs`

Unsafe creep guard
- DCQ currently has no dedicated cacheline unsafe island; any future cacheline-specific unsafe helper must be introduced in one audited location and documented here first.
