use dcq::{validate_pruner_batch_policy, DcqError, PrunerBatchInput};

#[test]
fn metadata_barrier_only() {
    validate_pruner_batch_policy(PrunerBatchInput {
        transition_count: 2,
        metadata_barrier_enabled: true,
        metadata_barrier_only: true,
        directory_ops_outside_header_barrier: false,
    })
    .expect("metadata barrier only");

    let err = validate_pruner_batch_policy(PrunerBatchInput {
        transition_count: 2,
        metadata_barrier_enabled: true,
        metadata_barrier_only: false,
        directory_ops_outside_header_barrier: false,
    })
    .expect_err("metadata lane must be barrier only");
    assert!(matches!(err, DcqError::FailClosed(_)));
}
