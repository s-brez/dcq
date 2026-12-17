use dcq::{validate_io_path_policy, IoPathPolicyInput};

#[test]
fn mmap_only_no_direct() {
    validate_io_path_policy(IoPathPolicyInput {
        append_mode: Some("mmap_shared_async"),
        explicit_operator_override: false,
        direct_io_requested: false,
        file_flag_no_buffering_requested: false,
        tailer_read_only_mmap: true,
        tailer_pread_fallback: true,
        runtime_backend_switching: false,
        certified: true,
    })
    .expect("mmap-shared-async policy");

    assert!(validate_io_path_policy(IoPathPolicyInput {
        append_mode: Some("mmap_shared_async"),
        explicit_operator_override: false,
        direct_io_requested: true,
        file_flag_no_buffering_requested: false,
        tailer_read_only_mmap: true,
        tailer_pread_fallback: true,
        runtime_backend_switching: false,
        certified: true,
    })
    .is_err());
    assert!(validate_io_path_policy(IoPathPolicyInput {
        append_mode: Some("mmap_shared_async"),
        explicit_operator_override: false,
        direct_io_requested: false,
        file_flag_no_buffering_requested: false,
        tailer_read_only_mmap: true,
        tailer_pread_fallback: true,
        runtime_backend_switching: true,
        certified: true,
    })
    .is_err());
}
