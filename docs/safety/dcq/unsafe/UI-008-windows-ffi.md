# UI-008 windows FFI

Purpose
- Windows-specific FFI for file, memory, and durability operations.

Unsafe operations
- Calls to VirtualLock, CreateFile, SetFileInformationByHandle, SetEndOfFile, FlushFileBuffers, and handle-based final-path resolution.

Safety contract
- Handles are validated and closed on all paths.
- Directory handles use correct flags for flush semantics.
- Memory regions are aligned and sized correctly for VirtualLock.

Preconditions
- Windows APIs are available for the target version.
- Required privileges are present for requested operations.

Invariants
- Handle-based final-path resolution uses final path + volume/file IDs and case-insensitive comparisons.
- Errors are mapped deterministically to fail-closed behavior in certified runs.

Failure handling
- Any failure in durability-critical calls fails closed in certified runs.

Testing and audit
- `src/dcq/tests/marker.rs` (marker page pinning capability gate)
- `src/dcq/tests/segment_prepare.rs::dir_flush_windows`
- `src/dcq/src/windows_fs.rs` cross-target compile check (`cargo check -p dcq --target x86_64-pc-windows-gnu`)

Unsafe creep guard
- Unsafe code is confined to `src/dcq/src/windows_fs.rs` and `src/dcq/src/marker.rs`.
