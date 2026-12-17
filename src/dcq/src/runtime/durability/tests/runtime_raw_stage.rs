use super::*;

#[test]
fn runtime_raw_stage_maintains_pretouch_runway_before_direct_payload_fill_expected() {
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
    let mut durability = RuntimeDurabilityAppender::new(
        &prepared.path,
        test_append_limits(),
        BarrierBackend::Syscall,
        RuntimeDurabilityState::default(),
    )
    .expect("durability appender");

    let extended = durability
        .maintain_raw_max_payload_stage_pretouch()
        .expect("maintain raw pretouch runway");
    let before = durability.mapped_segment.pretouch_stats();
    let source = [7u8; 64];
    let _stage = durability
        .stage_raw_payload_into_open_block_with_pretouched_crc(64, |writer| {
            writer.copy_from_slice(&source).expect("copy payload");
            Ok::<(), std::convert::Infallible>(())
        })
        .expect("stage direct raw payload");
    let after = durability.mapped_segment.pretouch_stats();

    assert!(!extended || before.pretouched_end_bytes > DATA_START as u64);
    assert_eq!(
        after.pretouched_end_bytes, before.pretouched_end_bytes,
        "direct payload fill should not discover additional page-residency debt"
    );
}

#[test]
fn runtime_raw_stage_crc_callback_must_cover_payload_span_expected() {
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
    let mut durability = RuntimeDurabilityAppender::new(
        &prepared.path,
        test_append_limits(),
        BarrierBackend::Syscall,
        RuntimeDurabilityState::default(),
    )
    .expect("durability appender");

    let source = [7u8; 64];
    let err = durability
        .stage_raw_payload_into_open_block_with_crc(64, |writer| {
            writer.copy_from_slice(&source[..32]).expect("copy payload");
            Ok::<(), std::convert::Infallible>(())
        })
        .expect_err("CRC callback must report the full copied payload span");
    match err {
        RuntimeRawPayloadStageFillError::Stage(error) => {
            assert!(error.to_string().contains("writer did not cover"));
        }
        RuntimeRawPayloadStageFillError::Fill(error) => match error {},
    }
}
