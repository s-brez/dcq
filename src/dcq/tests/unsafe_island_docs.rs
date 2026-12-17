use std::path::PathBuf;

fn read_doc(path: &str) -> String {
    let full = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../")
        .join(path);
    std::fs::read_to_string(full).expect("unsafe-island contract doc must be readable")
}

#[test]
fn ui010_signal_contract_covers_runtime_signal_surface_expected() {
    let doc = read_doc("docs/safety/dcq/unsafe/UI-010-signal-handling.md");
    assert!(
        !doc.contains("`src/dcq/src/runtime.rs`"),
        "UI-010 must not reference stale runtime.rs signal-surface paths"
    );
    assert!(
        doc.contains("platform fault-classification shims when present"),
        "UI-010 must describe current signal/SEH ownership without pointing at deleted runtime.rs"
    );
    assert!(
        !doc.contains("signal module only"),
        "UI-010 must not claim signal-module-only isolation"
    );
}

#[test]
fn ui011_os_ffi_contract_covers_runtime_seccomp_surface_expected() {
    let doc = read_doc("docs/safety/dcq/unsafe/UI-011-os-ffi.md");
    assert!(
        doc.contains("`src/dcq/src/runtime/gates/startup/seccomp.rs`"),
        "UI-011 must explicitly include runtime/gates/startup/seccomp.rs audited seccomp FFI surface"
    );
    assert!(
        !doc.contains("`src/dcq/src/runtime.rs`"),
        "UI-011 must not reference stale runtime.rs seccomp/signal FFI paths"
    );
    assert!(
        doc.contains("startup-only Linux seccomp install+verify path"),
        "UI-011 must document runtime/gates/startup/seccomp.rs scope as the startup-only seccomp surface"
    );
}

#[test]
fn ui006_crc_contract_covers_append_crc_surface_expected() {
    let doc = read_doc("docs/safety/dcq/unsafe/UI-006-crc32c.md");
    assert!(
        doc.contains("`src/dcq/src/append.rs`"),
        "UI-006 must explicitly include append.rs audited CRC unsafe surface"
    );
    assert!(
        doc.contains("`src/dcq/tests/block_crc.rs`"),
        "UI-006 must reference the in-crate block CRC tests"
    );
    assert!(
        doc.contains("`src/dcq/tests/append/crc*_expected.rs`"),
        "UI-006 must reference in-crate append CRC dispatch tests"
    );
    assert!(
        !doc.contains("tests/dcq/block_crc.rs"),
        "UI-006 must not reference stale workspace-level block_crc test paths"
    );
    assert!(
        !doc.contains("CRC module only"),
        "UI-006 must not claim module-only isolation when append.rs owns audited unsafe"
    );
}

#[test]
fn ui012_streaming_store_contract_covers_append_surface_expected() {
    let doc = read_doc("docs/safety/dcq/unsafe/UI-012-streaming-store.md");
    assert!(
        doc.contains("`src/dcq/src/append.rs`"),
        "UI-012 must explicitly include append.rs audited streaming-store unsafe surface"
    );
    assert!(
        doc.contains(
            "`src/dcq/tests/append/seal_homogeneous_block_into_streaming_store_requires_runtime_verification_expected.rs`"
        ),
        "UI-012 must reference in-crate append streaming-store tests"
    );
    assert!(
        doc.contains("`src/dcq/tests/block_crc.rs`"),
        "UI-012 must reference in-crate block CRC tests"
    );
    assert!(
        !doc.contains("tests/dcq/streaming_store.rs"),
        "UI-012 must not reference stale workspace-level streaming_store test paths"
    );
    assert!(
        !doc.contains("streaming_store module"),
        "UI-012 must not claim module-only isolation when append.rs owns audited unsafe"
    );
}
