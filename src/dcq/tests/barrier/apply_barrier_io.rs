use super::*;

#[test]
fn apply_barrier_io_uring_runtime_path_expected() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let prepared = prepare_new_segment(
        tmp.path(),
        DcqKind::Candidate,
        1,
        0,
        123,
        2 * 1024 * 1024,
        identity(),
    )
    .expect("prepare");
    let publisher = register_tailer_checkpoint_state(&prepared.path, TAILER_ID_PUBLISHER)
        .expect("register publisher");
    let raw = register_tailer_checkpoint_state(&prepared.path, TAILER_ID_RAW_TERMINAL)
        .expect("register raw");
    publisher
        .publish(1, 3, 16_384, &encode_publisher_checkpoint_payload(1, 7))
        .expect("publish publisher");
    raw.publish(1, 3, 16_384, &encode_raw_terminal_checkpoint_payload(7))
        .expect("publish raw");
    let marker = CommitMarker {
        committed_group_id: 3,
        committed_end_bytes: 16_384,
        committed_candidate_seq: 7,
        committed_replay_seq_next: 5,
        last_unit_crc32c: 1,
        checkpoint_entry_bytes: 320,
        checkpoint_entry_count: 0,
        checkpoint_snapshot: Vec::new(),
    };
    let progress = CommitProgress::new(0, dcq::DATA_START as u64);
    record_writeback_completed_end(&prepared.path, marker.committed_end_bytes)
        .expect("record completed-end cursor");
    let result = apply_barrier(
        &prepared.path,
        &BarrierOperation {
            marker,
            backend: BarrierBackend::IoUring,
        },
        &progress,
    );

    #[cfg(target_os = "linux")]
    match result {
        Ok(()) => {
            let (group, end) = progress.snapshot_acquire();
            assert_eq!(group, 3);
            assert_eq!(end, 16_384);
        }
        Err(dcq::DcqError::FailClosed(msg)) => {
            assert!(
                !msg.contains("unsupported in this build"),
                "io_uring branch must execute runtime setup, not compile-time hard-fail"
            );
            assert!(
                !msg.contains("NOT_CERTIFIED_IORING_OPTIONAL_FLAG_MISSING"),
                "optional io_uring setup flags must downgrade instead of fail-closing"
            );
        }
        Err(other) => panic!("unexpected io_uring barrier result: {other}"),
    }

    #[cfg(not(target_os = "linux"))]
    assert!(matches!(result, Err(dcq::DcqError::FailClosed(_))));
}
