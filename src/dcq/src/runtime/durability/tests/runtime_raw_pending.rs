use super::*;

fn raw_writer(single_pass: bool) -> (tempfile::TempDir, RuntimeDurabilityAppender) {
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
        512 * 1024,
        identity,
    )
    .expect("prepare raw segment");
    let durability = RuntimeDurabilityAppender::new(
        &prepared.path,
        AppendLimits {
            require_single_pass_crc32c: single_pass,
            ..test_append_limits()
        },
        BarrierBackend::Syscall,
        RuntimeDurabilityState::default(),
    )
    .expect("durability appender");

    (tmp, durability)
}

pub(super) fn fill(
    writer: &mut RuntimeDurabilityAppender,
    byte: u8,
    reject: bool,
) -> std::result::Result<crate::RuntimeRawPayloadPendingStage, RuntimeRawPayloadStageFillError<()>>
{
    let payload = [byte; 64];
    writer
        .ensure_raw_payload_stage_pretouched(payload.len())
        .unwrap();
    let (projected, ready) = writer.raw_payload_stage_projection(payload.len()).unwrap();
    assert!(ready);
    let stride = crate::constants::align_up(
        crate::DCS_RECORD_HEADER_BYTES + payload.len(),
        crate::constants::RECORD_ALIGN_BYTES,
    );
    let region = stride * (writer.open_raw_block_record_count() as usize + 1);
    writer.prepare_raw_payload_into_open_block_with_prevalidated_crc(
        payload.len(),
        region as u64,
        projected,
        stride,
        |w| {
            w.copy_from_slice(&payload).unwrap();
            if reject {
                Err(())
            } else {
                Ok(())
            }
        },
    )
}

fn assert_stale(
    writer: &mut RuntimeDurabilityAppender,
    token: crate::RuntimeRawPayloadPendingStage,
) {
    let state = writer.state();
    let count = writer.open_raw_block_record_count();
    assert!(matches!(
        writer.finish_raw_payload_pending_stage(token),
        Err(DcqError::FailClosed(
            "raw pending payload stage is stale or out of order"
        ))
    ));
    assert_eq!(writer.state(), state);
    assert_eq!(writer.open_raw_block_record_count(), count);
}

#[test]
fn failed_seal_invalidates_pending_fill_after_footer_write() {
    let (_tmp, mut writer) = raw_writer(true);
    writer
        .activate_empty_segment_state(RuntimeDurabilityState {
            next_group_id: u64::MAX,
            ..RuntimeDurabilityState::default()
        })
        .unwrap();
    writer.stage_raw_payload_into_open_block(&[1; 64]).unwrap();
    let pending = fill(&mut writer, 2, false).unwrap();
    let initial = writer.state();
    assert!(matches!(
        writer.flush_open_raw_block_async(),
        Err(DcqError::HardStop("committed_group_id overflow"))
    ));
    assert_eq!(writer.state(), initial);
    assert_stale(&mut writer, pending);
    assert_eq!(writer.open_raw_block_record_count(), 1);
}

#[test]
fn candidate_submissions_preserve_an_open_raw_fill() {
    let (_tmp, mut writer) = raw_writer(true);
    let pending = fill(&mut writer, 7, false).unwrap();
    let initial = writer.state();
    let dbn = writer.commit_normalized_dbn_payload(&test_dbn_record(0, 7, 42, 1));
    let checkpoint = writer.submit_next_replay_index_checkpoint_async();
    for result in [dbn.map(|_| ()), checkpoint.map(|_| ())] {
        assert!(
            matches!(
                result,
                Err(DcqError::FailClosed(
                    "cannot submit another block while an incremental raw append unit is open"
                ))
            ),
            "{result:?}"
        );
    }
    assert_eq!(writer.state(), initial);
    assert_eq!(writer.open_raw_block_record_count(), 0);
    writer.finish_raw_payload_pending_stage(pending).unwrap();
    flush_and_verify_one(writer, 7);
}

fn flush_and_verify_one(mut writer: RuntimeDurabilityAppender, byte: u8) {
    let group = writer.flush_open_raw_block_async().unwrap();
    let commit = writer.wait_for_commit_group(group.group_id).unwrap();
    let path = writer.segment_path.clone();
    drop(writer);
    let recovered = crate::recover_segment(&path).unwrap();
    assert_eq!(recovered.committed_end_bytes, commit.committed_end_bytes);
    let mut reader = crate::TailerCommitted::new(&path);
    let block = reader
        .next_committed_block(commit.committed_end_bytes)
        .unwrap()
        .unwrap();
    let start = crate::BLOCK_HEADER_BYTES + crate::DCS_RECORD_HEADER_BYTES;
    assert_eq!(&block[start..start + 64], &[byte; 64]);
    assert!(reader
        .next_committed_block(commit.committed_end_bytes)
        .unwrap()
        .is_none());
}

#[test]
fn runtime_raw_pending_stage_rejects_stale_out_of_order_finish_expected() {
    for single_pass in [true, false] {
        for replacement in [9, 42] {
            let (_tmp, mut writer) = raw_writer(single_pass);
            let stale = fill(&mut writer, 9, false).unwrap();
            let current = fill(&mut writer, replacement, false).unwrap();
            assert_stale(&mut writer, stale);
            writer.finish_raw_payload_pending_stage(current).unwrap();
            flush_and_verify_one(writer, replacement);
        }
    }
}

#[test]
fn raw_stage_from_another_writer_or_before_failed_fill_is_stale_expected() {
    let (_tmp, mut writer) = raw_writer(true);
    let (_other_tmp, mut other) = raw_writer(true);
    let old = fill(&mut writer, 1, false).unwrap();
    let foreign = fill(&mut other, 2, false).unwrap();
    assert_stale(&mut writer, foreign);
    assert!(matches!(
        fill(&mut writer, 2, true),
        Err(RuntimeRawPayloadStageFillError::Fill(()))
    ));
    assert_stale(&mut writer, old);
    assert!(writer.flush_open_raw_block_async().is_err());
    let valid = fill(&mut writer, 3, false).unwrap();
    writer.finish_raw_payload_pending_stage(valid).unwrap();
    assert_eq!(writer.open_raw_block_record_count(), 1);
}

#[test]
fn pending_raw_fill_cannot_cross_an_abandoned_block_expected() {
    let (_tmp, mut writer) = raw_writer(true);
    let old = fill(&mut writer, 1, false).unwrap();
    let stride = crate::align_up(
        crate::DCS_RECORD_HEADER_BYTES + 64,
        crate::RECORD_ALIGN_BYTES,
    );
    // Reject an oversized projection, then reuse that space for a batch.
    let result = writer.prepare_raw_payload_into_open_block_with_prevalidated_crc(
        64,
        stride as u64,
        writer.segment_capacity_bytes,
        stride,
        |_| -> std::result::Result<(), ()> { unreachable!() },
    );
    assert!(matches!(
        result,
        Err(RuntimeRawPayloadStageFillError::Stage(
            DcqError::ResourceExhausted(_)
        ))
    ));
    let batch = writer.submit_raw_payload_async(&[2; 64]).unwrap();
    let commit = writer.wait_for_commit_group(batch.group_id).unwrap();
    // An invalid stride opens another empty block without copying anything.
    let result = writer.prepare_raw_payload_into_open_block_with_prevalidated_crc(
        64,
        stride as u64,
        128,
        0,
        |_| -> std::result::Result<(), ()> { unreachable!() },
    );
    assert!(matches!(
        result,
        Err(RuntimeRawPayloadStageFillError::Stage(
            DcqError::FailClosed("prevalidated raw record stride mismatch")
        ))
    ));
    assert_stale(&mut writer, old);
    assert_eq!(writer.state().raw_disposition_seq_next, 1);
    let path = writer.segment_path.clone();
    drop(writer);
    let recovered = crate::recover_segment(&path).unwrap();
    assert_eq!(recovered.committed_end_bytes, commit.committed_end_bytes);
    let mut reader = crate::TailerCommitted::new(&path);
    let block = reader
        .next_committed_block(commit.committed_end_bytes)
        .unwrap()
        .unwrap();
    let start = crate::BLOCK_HEADER_BYTES + crate::DCS_RECORD_HEADER_BYTES;
    assert_eq!(&block[start..start + 64], &[2; 64]);
    assert!(reader
        .next_committed_block(commit.committed_end_bytes)
        .unwrap()
        .is_none());
}

#[test]
fn raw_fill_revision_cannot_wrap_expected() {
    let (_tmp, mut writer) = raw_writer(true);
    writer.raw_fill_revision = u64::MAX - 2;
    let valid = fill(&mut writer, 1, false).unwrap();
    assert!(matches!(
        writer.stage_raw_payload_into_open_block(&[2; 64]),
        Err(DcqError::HardStop("raw fill revision exhausted"))
    ));
    assert!(matches!(
        fill(&mut writer, 3, false),
        Err(RuntimeRawPayloadStageFillError::Stage(DcqError::HardStop(
            "raw fill revision exhausted"
        )))
    ));
    writer.finish_raw_payload_pending_stage(valid).unwrap();
    flush_and_verify_one(writer, 1);
}

#[test]
fn runtime_raw_pending_stage_drop_keeps_raw_stage_invisible_expected() {
    let (_tmp, mut durability) = raw_writer(true);
    let source = [9u8; 64];
    let record_stride_bytes = crate::constants::align_up(
        crate::constants::DCS_RECORD_HEADER_BYTES + source.len(),
        crate::constants::RECORD_ALIGN_BYTES,
    );
    let next_records_region_len = record_stride_bytes as u64;
    let projected_block_bytes = (crate::constants::BLOCK_HEADER_BYTES
        + record_stride_bytes
        + crate::constants::BLOCK_FOOTER_BYTES) as u64;

    let pending = durability
        .prepare_raw_payload_into_open_block_with_prevalidated_crc(
            source.len(),
            next_records_region_len,
            projected_block_bytes,
            record_stride_bytes,
            |writer| {
                writer.copy_from_slice(&source).expect("copy aborted");
                Ok::<(), std::convert::Infallible>(())
            },
        )
        .expect("prepare pending stage");
    drop(pending);

    assert_eq!(durability.staged_raw_disposition_seq_next(), 0);
    assert_eq!(durability.submitted_raw_disposition_seq_next(), 0);
    assert_eq!(durability.state().raw_disposition_seq_next, 0);

    let pending = durability
        .prepare_raw_payload_into_open_block_with_prevalidated_crc(
            source.len(),
            next_records_region_len,
            projected_block_bytes,
            record_stride_bytes,
            |writer| {
                writer.copy_from_slice(&source).expect("copy discarded");
                Ok::<(), std::convert::Infallible>(())
            },
        )
        .expect("prepare discard pending stage");
    pending.discard();

    assert_eq!(durability.staged_raw_disposition_seq_next(), 0);
    assert_eq!(durability.submitted_raw_disposition_seq_next(), 0);
    assert_eq!(durability.state().raw_disposition_seq_next, 0);

    let accepted = durability
        .prepare_raw_payload_into_open_block_with_prevalidated_crc(
            source.len(),
            next_records_region_len,
            projected_block_bytes,
            record_stride_bytes,
            |writer| {
                writer.copy_from_slice(&source).expect("copy accepted");
                Ok::<(), std::convert::Infallible>(())
            },
        )
        .expect("prepare accepted pending stage");
    let stage = durability
        .finish_raw_payload_pending_stage(accepted)
        .expect("finish accepted stage");

    assert_eq!(stage.open_record_count, 1);
    assert_eq!(durability.staged_raw_disposition_seq_next(), 1);
    assert_eq!(durability.submitted_raw_disposition_seq_next(), 0);
    assert_eq!(durability.state().raw_disposition_seq_next, 0);
}
