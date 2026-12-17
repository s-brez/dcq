use super::*;

#[test]
fn resolve_barrier_backend_fallback_rules_expected() {
    let backend = resolve_barrier_backend(BarrierBackendConfig {
        io_uring_requested: true,
        io_uring_supported: false,
        io_uring_backend_available: false,
        certified: false,
    })
    .expect("fallback");
    assert_eq!(backend, BarrierBackend::Syscall);

    let err = resolve_barrier_backend(BarrierBackendConfig {
        io_uring_requested: true,
        io_uring_supported: false,
        io_uring_backend_available: false,
        certified: true,
    })
    .expect_err("must fail closed");
    assert!(err.to_string().contains("fail-closed"));

    let backend = resolve_barrier_backend(BarrierBackendConfig {
        io_uring_requested: true,
        io_uring_supported: true,
        io_uring_backend_available: true,
        certified: false,
    })
    .expect("io_uring selected");
    assert_eq!(backend, BarrierBackend::IoUring);

    let err = resolve_barrier_backend(BarrierBackendConfig {
        io_uring_requested: true,
        io_uring_supported: true,
        io_uring_backend_available: false,
        certified: false,
    })
    .expect("non-certified falls back when backend unavailable");
    assert_eq!(err, BarrierBackend::Syscall);
}
