use dcq::{validate_mmap_write_policy, DcqError, MmapWritePolicyInput};

#[test]
fn sigbus_fail_stop() {
    let err = validate_mmap_write_policy(MmapWritePolicyInput {
        msync_used: false,
        durability_boundary_is_sync_only: true,
        committed_mapping_fault_observed: true,
    })
    .expect_err("committed mapping fault must hard-stop");
    assert!(matches!(err, DcqError::HardStop(_)));
}
