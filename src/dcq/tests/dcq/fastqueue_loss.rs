use dcq::{evaluate_fastqueue_loss_policy, DcqError, FastQueueLossPolicyInput};

#[test]
fn lossless_hard_stop() {
    let err = evaluate_fastqueue_loss_policy(FastQueueLossPolicyInput {
        certified: false,
        lossless_required: true,
        data_loss_detected: true,
        lossless_before: true,
    })
    .expect_err("lossless mode must hard-stop on fastqueue data-loss");
    assert!(matches!(err, DcqError::HardStop(_)));

    let err = evaluate_fastqueue_loss_policy(FastQueueLossPolicyInput {
        certified: true,
        lossless_required: false,
        data_loss_detected: true,
        lossless_before: true,
    })
    .expect_err("certified mode must hard-stop on fastqueue data-loss");
    assert!(matches!(err, DcqError::HardStop(_)));

    let decision = evaluate_fastqueue_loss_policy(FastQueueLossPolicyInput {
        certified: false,
        lossless_required: false,
        data_loss_detected: true,
        lossless_before: true,
    })
    .expect("best-effort mode may degrade");
    assert!(!decision.lossless_after);
}
