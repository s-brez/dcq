use super::*;

#[test]
fn runtime_replay_admission_metadata_batch_above_stack_uses_preallocated_scratch_expected() {
    let metadata_records = 17usize;
    let limits = replay_admission_metadata_test_limits(24);
    let (_tmp, mut durability, segment_path) =
        candidate_appender_for_replay_admission_test(limits, 0);
    let scratch_capacity_before = durability.replay_admission_payloads.capacity();
    let records_region_capacity_before = durability.records_region.capacity();
    let block_bytes_capacity_before = durability.block_bytes.capacity();
    assert!(scratch_capacity_before >= metadata_records);

    for index in 0..metadata_records {
        let payload = test_dbn_record(0, 1, index as u32 + 1, index as u64 + 1);
        durability
            .commit_normalized_dbn_payload(&payload)
            .expect("commit candidate extent");
    }
    assert_eq!(
        durability.state().committed_candidate_seq,
        metadata_records as u64
    );

    let emitted = replay_admit_metadata(metadata_records);
    let pending = durability
        .submit_replay_admission_metadata_batch_async(&emitted, metadata_records as u64)
        .expect("submit replay admission metadata");

    assert_eq!(
        durability.replay_admission_payloads.capacity(),
        scratch_capacity_before
    );
    assert_eq!(durability.replay_admission_payloads.len(), 0);
    assert_eq!(
        durability.records_region.capacity(),
        records_region_capacity_before
    );
    assert_eq!(
        durability.block_bytes.capacity(),
        block_bytes_capacity_before
    );
    assert_eq!(
        durability.submitted_candidate_disposition_seq_next,
        metadata_records as u64
    );
    assert_eq!(durability.submitted_replay_seq, metadata_records as u64);
    assert_eq!(
        durability.submitted_raw_disposition_seq_next,
        metadata_records as u64
    );

    let completion = durability
        .wait_for_commit_group(pending.group_id)
        .expect("wait replay admission metadata group");
    assert_eq!(completion.committed_group_id, pending.group_id);
    assert_eq!(completion.committed_candidate_seq, metadata_records as u64);
    assert_eq!(
        completion.candidate_disposition_seq_next,
        metadata_records as u64
    );
    assert_eq!(
        completion.committed_replay_seq_next,
        metadata_records as u64
    );
    assert_eq!(completion.raw_disposition_seq_next, metadata_records as u64);

    let recovered = crate::recovery::recover_segment_with_config(
        &segment_path,
        crate::recovery::RecoveryScanConfig {
            replay_index_checkpoint_required: false,
            ..crate::recovery::RecoveryScanConfig::default()
        },
    )
    .expect("recover replay metadata segment");
    assert_eq!(
        recovered.committed_end_bytes,
        completion.committed_end_bytes
    );
    assert_eq!(recovered.committed_candidate_seq, metadata_records as u64);
    assert_eq!(
        recovered.candidate_disposition_seq_next,
        metadata_records as u64
    );
    assert_eq!(recovered.committed_replay_seq_next, metadata_records as u64);
}

#[test]
fn runtime_replay_admission_metadata_batch_over_scratch_fails_closed_expected() {
    let scratch_records = 16usize;
    let metadata_records = scratch_records + 1;
    let limits = replay_admission_metadata_test_limits(scratch_records);
    let (_tmp, mut durability, _segment_path) =
        candidate_appender_for_replay_admission_test(limits, 0);
    assert_eq!(
        durability.replay_admission_payloads.capacity(),
        scratch_records
    );

    let emitted = replay_admit_metadata(metadata_records);
    let error = durability
        .submit_replay_admission_metadata_batch_async(&emitted, metadata_records as u64)
        .expect_err("oversized replay metadata batch must fail closed before scratch growth");

    assert!(
        error
            .to_string()
            .contains("REPLAY_ADMISSION_METADATA_BATCH_SCRATCH_STARVED"),
        "unexpected oversized replay metadata error: {error}"
    );
    assert_eq!(durability.submitted_candidate_disposition_seq_next, 0);
    assert_eq!(durability.submitted_replay_seq, 0);
    assert_eq!(durability.submitted_raw_disposition_seq_next, 0);
    assert_eq!(
        durability.replay_admission_payloads.capacity(),
        scratch_records
    );
}
