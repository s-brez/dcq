use super::*;

#[test]
fn ready_commit_ring_starved_preserves_ordered_completion_and_committed_state_expected() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let identity = test_identity();
    let partition_dir = tmp
        .path()
        .join(identity.node_id.as_str())
        .join(DcqKind::Raw.as_str())
        .join(identity.subject.as_str())
        .join(identity.payload_lineage_id.as_str())
        .join(identity.normalization_profile_id.as_str());
    let prepared = crate::prepare::prepare_new_segment(
        &partition_dir,
        DcqKind::Raw,
        1,
        0,
        1,
        2 * 1024 * 1024,
        identity,
    )
    .expect("prepare raw segment");
    let mut durability = RuntimeDurabilityAppender::new(
        &prepared.path,
        test_append_limits(),
        BarrierBackend::Syscall,
        RuntimeDurabilityState::default(),
    )
    .expect("durability appender");
    while durability.ready_commits.len() < durability.ready_commits.capacity() {
        let group_id = 10_000 + durability.ready_commits.len() as u64;
        durability
            .ready_commits
            .push_back(commit_completion_for_test(group_id));
    }
    durability
        .ordered_completions
        .push_back(RuntimeBarrierCompletion {
            submitted: submitted_commit_for_test(1),
            result: Ok(()),
            timing: RuntimeDurabilityCommitTiming::default(),
            completed_at: RuntimeTimingStart::capture(),
        });
    let state_before = durability.state();
    let next_completion_before = durability.next_completion_group_id;

    let err = durability
        .wait_for_commit_group(1)
        .expect_err("full ready commit ring must fail before advancing ordered cursor");

    assert!(matches!(
        err,
        DcqError::ResourceExhausted(
            "RAW_BARRIER_READY_COMMIT_RING_STARVED: runtime ready commit queue would grow"
        )
    ));
    assert_eq!(durability.state(), state_before);
    assert_eq!(durability.next_completion_group_id, next_completion_before);
    assert_eq!(durability.ordered_completions.len(), 1);
}
