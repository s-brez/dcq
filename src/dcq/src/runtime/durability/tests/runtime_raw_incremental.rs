use super::*;

#[test]
fn runtime_raw_incremental_single_pass_crc_dispatch_fail_closed_expected() {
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
    let append_limits = test_append_limits();

    let pretouch_config = RuntimeMappedSegmentPretouchConfig::from_append_limits(append_limits)
        .expect("pretouch config");
    let k0_policy =
        SealRuntimePolicy::cold_path().with_selected_crc_kernel_family(CrcKernelFamily::K0);
    assert!(
        RuntimeDurabilityAppender::new_with_pretouch_config_and_runtime_policy(
            &prepared.path,
            append_limits,
            BarrierBackend::Syscall,
            RuntimeDurabilityState::default(),
            pretouch_config,
            k0_policy,
        )
        .is_err()
    );

    let pretouch_config = RuntimeMappedSegmentPretouchConfig::from_append_limits(append_limits)
        .expect("pretouch config");
    let mut certified_without_dispatch = SealRuntimePolicy::cold_path();
    certified_without_dispatch.certified = true;
    assert!(
        RuntimeDurabilityAppender::new_with_pretouch_config_and_runtime_policy(
            &prepared.path,
            append_limits,
            BarrierBackend::Syscall,
            RuntimeDurabilityState::default(),
            pretouch_config,
            certified_without_dispatch,
        )
        .is_err()
    );
}
