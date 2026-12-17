use super::*;

#[test]
fn staged_raw_commit_uses_submitted_cursor_with_async_inflight_expected() {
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

    let first = durability
        .submit_raw_payload_async(b"first")
        .expect("submit first async raw payload");
    assert_eq!(first.group_id, 1);
    assert_eq!(durability.state().raw_disposition_seq_next, 0);

    let mut sink = RuntimeRawCaptureSink::new(1024).expect("raw sink");
    sink.stage_raw_payload(b"second").expect("stage second raw");
    let second = durability
        .commit_staged_raw(&mut sink)
        .expect("commit staged raw behind in-flight async raw");

    assert_eq!(second.committed_group_id, 2);
    assert_eq!(durability.state().raw_disposition_seq_next, 2);
    assert_eq!(durability.state().committed_candidate_seq, 0);
    let recovered = crate::recovery::recover_segment_with_config(
        &prepared.path,
        crate::recovery::RecoveryScanConfig {
            replay_index_checkpoint_required: false,
            ..crate::recovery::RecoveryScanConfig::default()
        },
    )
    .expect("recover raw segment");
    assert_eq!(recovered.committed_group_id, 2);
    assert_eq!(recovered.committed_candidate_seq, 0);
}
