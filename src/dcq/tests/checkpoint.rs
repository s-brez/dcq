use dcq::{
    decode_checkpoint_snapshot, decode_checkpoint_snapshot_valid_entries,
    decode_publisher_checkpoint_payload, decode_raw_terminal_checkpoint_payload,
    encode_checkpoint_snapshot, encode_publisher_checkpoint_payload,
    encode_raw_terminal_checkpoint_payload, register_tailer_checkpoint_state,
    register_tailer_checkpoint_state_with_allowed_tailer_ids,
    resolve_allowed_checkpoint_tailer_ids, resolve_required_checkpoint_tailer_ids,
    snapshot_tailer_checkpoint_entries,
    snapshot_tailer_checkpoint_entries_with_required_tailer_ids,
    snapshot_tailer_checkpoint_snapshot_bytes_with_required_tailer_ids,
    validate_marker_checkpoint_snapshot_with_required_tailer_ids, validate_required_tailer_ids,
    write_checkpoint_entries, write_checkpoint_snapshot_bytes, CheckpointEntry, CommitMarker,
    DcqError, TAILER_ID_PUBLISHER, TAILER_ID_RAW_TERMINAL,
};

#[test]
fn checkpoint_snapshot_roundtrip_expected() {
    let entries = vec![
        CheckpointEntry {
            tailer_id: 1,
            flags: 0,
            epoch: 2,
            seq: 10,
            end_bytes_at_emit: 100,
            payload: b"{\"record_seq\":10}".to_vec(),
        },
        CheckpointEntry {
            tailer_id: 2,
            flags: 0,
            epoch: 2,
            seq: 11,
            end_bytes_at_emit: 120,
            payload: b"{\"record_seq\":12}".to_vec(),
        },
    ];
    let snapshot = encode_checkpoint_snapshot(&entries).expect("encode");
    let decoded = decode_checkpoint_snapshot(&snapshot).expect("decode");
    assert_eq!(decoded, entries);
}

#[test]
fn checkpoint_required_tailer_ids_enforced_expected() {
    let entries = vec![
        CheckpointEntry {
            tailer_id: 1,
            flags: 0,
            epoch: 1,
            seq: 1,
            end_bytes_at_emit: 100,
            payload: vec![1],
        },
        CheckpointEntry {
            tailer_id: 3,
            flags: 0,
            epoch: 1,
            seq: 2,
            end_bytes_at_emit: 110,
            payload: vec![2],
        },
    ];
    assert!(validate_required_tailer_ids(&entries, &[1, 2, 3]).is_err());
    validate_required_tailer_ids(&entries, &[1, 3]).expect("present");
}

#[test]
fn profile_required_tailer_ids_resolved_expected() {
    let required =
        resolve_required_checkpoint_tailer_ids(&[TAILER_ID_PUBLISHER, 42]).expect("required ids");
    assert!(required.contains(&TAILER_ID_PUBLISHER));
    assert!(required.contains(&TAILER_ID_RAW_TERMINAL));
    assert!(required.contains(&42));
    assert_eq!(
        required
            .iter()
            .filter(|tailer_id| **tailer_id == 42)
            .count(),
        1
    );

    let allowed = resolve_allowed_checkpoint_tailer_ids(&[42]).expect("allowed ids");
    assert!(allowed.contains(&TAILER_ID_PUBLISHER));
    assert!(allowed.contains(&TAILER_ID_RAW_TERMINAL));
    assert!(allowed.contains(&3));
    assert!(allowed.contains(&42));

    assert!(resolve_required_checkpoint_tailer_ids(&[0]).is_err());
    assert!(resolve_allowed_checkpoint_tailer_ids(&[0]).is_err());
}

#[test]
fn write_checkpoint_entries_into_marker_expected() {
    let mut marker = CommitMarker::empty();
    write_checkpoint_entries(
        &mut marker,
        &[CheckpointEntry {
            tailer_id: 1,
            flags: 0,
            epoch: 1,
            seq: 1,
            end_bytes_at_emit: 100,
            payload: vec![1, 2, 3],
        }],
    )
    .expect("write");
    assert_eq!(marker.checkpoint_entry_count, 1);
    assert!(!marker.checkpoint_snapshot.is_empty());
}

#[test]
fn snapshot_encoded_checkpoint_bytes_into_marker_expected() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let segment_path = tmp.path().join("seg.000000000001");
    std::fs::write(&segment_path, b"segment").expect("segment file");
    let publisher =
        register_tailer_checkpoint_state(&segment_path, TAILER_ID_PUBLISHER).expect("register");
    let raw =
        register_tailer_checkpoint_state(&segment_path, TAILER_ID_RAW_TERMINAL).expect("register");
    publisher
        .publish(1, 1, 16_384, &encode_publisher_checkpoint_payload(7, 1))
        .expect("publisher publish");
    raw.publish(1, 1, 16_384, &encode_raw_terminal_checkpoint_payload(1))
        .expect("raw publish");

    let mut snapshot_bytes = [0u8; 4096 - 64];
    let encoding = snapshot_tailer_checkpoint_snapshot_bytes_with_required_tailer_ids(
        &segment_path,
        16_384,
        &[TAILER_ID_PUBLISHER, TAILER_ID_RAW_TERMINAL],
        &mut snapshot_bytes,
    )
    .expect("encode snapshot")
    .expect("registered entries");
    assert_eq!(encoding.checkpoint_entry_count, 2);
    assert_eq!(
        encoding.checkpoint_snapshot_len,
        2 * encoding.checkpoint_entry_bytes as usize
    );

    let mut marker = CommitMarker::empty();
    marker.committed_group_id = 1;
    marker.committed_end_bytes = 16_384;
    write_checkpoint_snapshot_bytes(&mut marker, encoding, &snapshot_bytes).expect("write marker");
    validate_marker_checkpoint_snapshot_with_required_tailer_ids(
        &marker,
        &[TAILER_ID_PUBLISHER, TAILER_ID_RAW_TERMINAL],
    )
    .expect("validate marker snapshot");
}

#[test]
fn publisher_checkpoint_payload_roundtrip_expected() {
    let bytes = encode_publisher_checkpoint_payload(9, 42);
    let decoded = decode_publisher_checkpoint_payload(&bytes).expect("decode");
    assert_eq!(decoded.downstream_epoch, 9);
    assert_eq!(decoded.accepted_replay_seq_next, 42);
}

#[test]
fn raw_terminal_checkpoint_payload_roundtrip_expected() {
    let bytes = encode_raw_terminal_checkpoint_payload(17);
    let decoded = decode_raw_terminal_checkpoint_payload(&bytes).expect("decode");
    assert_eq!(decoded, 17);
}

#[test]
fn lenient_decode_skips_invalid_entries_expected() {
    let valid_entries = [
        CheckpointEntry {
            tailer_id: TAILER_ID_PUBLISHER,
            flags: 0,
            epoch: 1,
            seq: 1,
            end_bytes_at_emit: 100,
            payload: encode_publisher_checkpoint_payload(1, 7).to_vec(),
        },
        CheckpointEntry {
            tailer_id: TAILER_ID_RAW_TERMINAL,
            flags: 0,
            epoch: 1,
            seq: 1,
            end_bytes_at_emit: 100,
            payload: encode_raw_terminal_checkpoint_payload(99).to_vec(),
        },
    ];
    let mut snapshot = encode_checkpoint_snapshot(&valid_entries).expect("encode");
    // Corrupt payload CRC for first entry; strict decode should fail while
    // lenient decode keeps the valid second entry.
    snapshot[36] ^= 0xFF;
    assert!(decode_checkpoint_snapshot(&snapshot).is_err());

    let lenient = decode_checkpoint_snapshot_valid_entries(&snapshot).expect("lenient");
    assert_eq!(lenient.len(), 1);
    assert_eq!(lenient[0].tailer_id, TAILER_ID_RAW_TERMINAL);
}

#[test]
fn checkpoint_state_non_monotonic_publish_hard_stop_expected() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let segment_path = tmp.path().join("seg.000000000001");
    std::fs::write(&segment_path, b"segment").expect("segment file");
    let publisher =
        register_tailer_checkpoint_state(&segment_path, TAILER_ID_PUBLISHER).expect("register");
    publisher
        .publish(2, 10, 4096, &encode_publisher_checkpoint_payload(1, 10))
        .expect("initial publish");
    let err = publisher
        .publish(2, 9, 4096, &encode_publisher_checkpoint_payload(1, 9))
        .expect_err("regression must hard-stop");
    assert!(matches!(err, DcqError::HardStop(_)));
}

#[test]
fn snapshot_copy_off_hot_path_expected() {
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Arc;

    let tmp = tempfile::tempdir().expect("tempdir");
    let segment_path = tmp.path().join("seg.000000000001");
    std::fs::write(&segment_path, b"segment").expect("segment file");
    let publisher =
        register_tailer_checkpoint_state(&segment_path, TAILER_ID_PUBLISHER).expect("register");
    let raw =
        register_tailer_checkpoint_state(&segment_path, TAILER_ID_RAW_TERMINAL).expect("register");

    publisher
        .publish(1, 1, 16_384, &encode_publisher_checkpoint_payload(7, 1))
        .expect("publisher bootstrap publish");
    raw.publish(1, 1, 16_384, &encode_raw_terminal_checkpoint_payload(1))
        .expect("raw bootstrap publish");

    let done = Arc::new(AtomicBool::new(false));
    let done_writer = Arc::clone(&done);
    let publisher_writer = publisher.clone();
    let raw_writer = raw.clone();
    let writer = std::thread::spawn(move || {
        for seq in 2..=10_000u64 {
            publisher_writer
                .publish(
                    seq,
                    seq,
                    16_384,
                    &encode_publisher_checkpoint_payload(7, seq),
                )
                .expect("publisher publish");
            raw_writer
                .publish(
                    seq,
                    seq,
                    16_384,
                    &encode_raw_terminal_checkpoint_payload(seq),
                )
                .expect("raw publish");
        }
        done_writer.store(true, Ordering::Release);
    });

    while !done.load(Ordering::Acquire) {
        let entries = snapshot_tailer_checkpoint_entries(&segment_path, 16_384)
            .expect("snapshot")
            .expect("registered");
        assert!(
            entries
                .iter()
                .any(|entry| entry.tailer_id == TAILER_ID_PUBLISHER),
            "publisher state must remain visible to barrier snapshot copy"
        );
        assert!(
            entries
                .iter()
                .any(|entry| entry.tailer_id == TAILER_ID_RAW_TERMINAL),
            "raw state must remain visible to barrier snapshot copy"
        );
    }

    writer.join().expect("writer join");
    let final_entries = snapshot_tailer_checkpoint_entries(&segment_path, 16_384)
        .expect("snapshot")
        .expect("registered");
    assert_eq!(final_entries.len(), 2);
}

#[test]
fn snapshot_profile_required_tailer_ids_missing_fail_closed_expected() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let segment_path = tmp.path().join("seg.000000000001");
    std::fs::write(&segment_path, b"segment").expect("segment file");
    let publisher =
        register_tailer_checkpoint_state(&segment_path, TAILER_ID_PUBLISHER).expect("register");
    let raw =
        register_tailer_checkpoint_state(&segment_path, TAILER_ID_RAW_TERMINAL).expect("register");
    publisher
        .publish(1, 1, 16_384, &encode_publisher_checkpoint_payload(7, 1))
        .expect("publisher publish");
    raw.publish(1, 1, 16_384, &encode_raw_terminal_checkpoint_payload(1))
        .expect("raw publish");

    let err = snapshot_tailer_checkpoint_entries_with_required_tailer_ids(
        &segment_path,
        16_384,
        &[TAILER_ID_PUBLISHER, TAILER_ID_RAW_TERMINAL, 42],
    )
    .expect_err("missing profile-required tailer id must fail closed");
    assert!(matches!(err, DcqError::FailClosed(_)));
}

#[test]
fn register_profile_required_tailer_id_with_allowset_expected() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let segment_path = tmp.path().join("seg.000000000001");
    std::fs::write(&segment_path, b"segment").expect("segment file");
    let publisher =
        register_tailer_checkpoint_state(&segment_path, TAILER_ID_PUBLISHER).expect("register");
    let raw =
        register_tailer_checkpoint_state(&segment_path, TAILER_ID_RAW_TERMINAL).expect("register");
    let profile = register_tailer_checkpoint_state_with_allowed_tailer_ids(
        &segment_path,
        42,
        &[TAILER_ID_PUBLISHER, TAILER_ID_RAW_TERMINAL, 42],
    )
    .expect("register profile tailer");

    publisher
        .publish(1, 1, 16_384, &encode_publisher_checkpoint_payload(7, 1))
        .expect("publisher publish");
    raw.publish(1, 1, 16_384, &encode_raw_terminal_checkpoint_payload(1))
        .expect("raw publish");
    profile
        .publish(1, 1, 16_384, b"profile")
        .expect("profile publish");

    let entries = snapshot_tailer_checkpoint_entries_with_required_tailer_ids(
        &segment_path,
        16_384,
        &[TAILER_ID_PUBLISHER, TAILER_ID_RAW_TERMINAL, 42],
    )
    .expect("snapshot")
    .expect("registered entries");
    assert_eq!(entries.len(), 3);
    assert!(entries.iter().any(|entry| entry.tailer_id == 42));
}

#[test]
fn raw_checkpoint_must_match_the_acknowledged_prefix() -> dcq::Result<()> {
    let group = 2;
    let end = 8 << 20;
    let count = 64;
    for (seq, offset, cursor) in [
        (group, end, count),
        (group - 1, end, count),
        (group, end - 1, count),
        (group, end, count - 1),
        (group, end, count + 1),
    ] {
        // Recompute the checksum even for the incorrect cursors.
        let snapshot = dcq::encode_checkpoint_snapshot(&[dcq::CheckpointEntry {
            tailer_id: dcq::TAILER_ID_RAW_TERMINAL,
            flags: 0,
            epoch: 0,
            seq,
            end_bytes_at_emit: offset,
            payload: dcq::encode_raw_terminal_checkpoint_payload(cursor).to_vec(),
        }])?;
        let entries = dcq::decode_checkpoint_snapshot(&snapshot)?;
        assert_eq!(
            entries.iter().any(|entry| {
                entry.tailer_id == TAILER_ID_RAW_TERMINAL
                    && entry.seq == group
                    && entry.end_bytes_at_emit == end
                    && decode_raw_terminal_checkpoint_payload(&entry.payload) == Some(count)
            }),
            (seq, offset, cursor) == (group, end, count)
        );
    }
    Ok(())
}
