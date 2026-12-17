use super::*;

fn prepare(dir: &Path, kind: DcqKind) -> PathBuf {
    prepare_new_segment(
        &partition(dir, kind),
        kind,
        1,
        0,
        1,
        CAPACITY as u64,
        identity(),
    )
    .unwrap()
    .path
}

fn seal(
    path: &Path,
    committed_end_bytes: u64,
    record_count: u64,
    data_record_count: u64,
    candidate_seq_max: u64,
) {
    publish_sealed_segment(PublishSealedSegmentInput {
        path,
        current_header: &read_segment_header(path).unwrap(),
        committed_end_bytes,
        record_count,
        data_record_count,
        candidate_seq_max,
        has_in_flight_commits: false,
    })
    .unwrap();
}

fn open_writer(path: &Path) -> RuntimeDurabilityAppender {
    let limits = AppendLimits {
        max_record_bytes: 1024,
        max_raw_record_bytes: 1024,
        records_bytes_max: 8192,
        block_bytes_total_max: 65536,
        require_single_pass_crc32c: true,
        page_size: 0,
    };
    RuntimeDurabilityAppender::new(
        path,
        limits,
        BarrierBackend::Syscall,
        RuntimeDurabilityState::default(),
    )
    .unwrap()
}

#[test]
fn writer_preserves_v1_segments_and_marker_snapshots_expected() {
    let tmp = tempfile::tempdir().unwrap();
    let path = prepare(tmp.path(), DcqKind::Raw);
    assert_bytes(&fs::read(&path).unwrap(), &fixture("prepared.prefix"));
    let mut writer = open_writer(&path);
    for (payload, group, end) in [
        (b"first raw group", 1, FIRST_END),
        (b"other raw group", 2, SECOND_END),
    ] {
        let receipt = writer.commit_raw_payload(payload).unwrap();
        assert_eq!(
            (receipt.committed_group_id, receipt.committed_end_bytes),
            (group, end)
        );
    }
    drop(writer);
    let raw = fixture("raw.prefix");
    assert_bytes(&fs::read(&path).unwrap(), &raw);
    let slots = read_commit_marker_slots(&path).unwrap();
    assert!(slots.slot0_parse_ok && slots.slot1_parse_ok);
    for (slot, offset, g, end, crc) in [
        (slots.slot0, 4096, 2, SECOND_END, 0xf04eca38),
        (slots.slot1, 8192, 1, FIRST_END, 0x7620628e),
    ] {
        assert_eq!(
            (
                slot.committed_group_id,
                slot.committed_end_bytes,
                slot.last_unit_crc32c
            ),
            (g, end, crc)
        );
        assert_eq!(slot.checkpoint_entry_count, 2);
        assert_bytes(&slot.checkpoint_snapshot, &raw[offset + 64..offset + 704]);
        assert_bytes(&slot.to_bytes().unwrap(), &raw[offset..offset + 4096]);
        let entries = decode_checkpoint_snapshot(&slot.checkpoint_snapshot).unwrap();
        assert_eq!(entries.len(), 2);
        for (entry, id, payload) in [
            (&entries[0], 1, vec![0; 16]),
            (&entries[1], 2, g.to_le_bytes().to_vec()),
        ] {
            assert_eq!(
                (
                    entry.tailer_id,
                    entry.epoch,
                    entry.seq,
                    entry.end_bytes_at_emit
                ),
                (id, 0, g, end)
            );
            assert_eq!(entry.payload, payload);
        }
    }
    seal(&path, SECOND_END, 2, 0, DCQ_U64_UNDEF);
    assert_bytes(&fs::read(&path).unwrap(), &fixture("sealed.prefix"));
}

#[test]
fn candidate_writer_preserves_partial_and_sealed_history_expected() {
    let tmp = tempfile::tempdir().unwrap();
    let path = prepare(tmp.path(), DcqKind::Candidate);
    let mut writer = open_writer(&path);
    let trades = [1001u64, 1002, 1003].map(|ts| {
        let mut trade = [0; 48];
        trade[..8].copy_from_slice(&[12, 0, 7, 0, 42, 0, 0, 0]);
        trade[8..16].copy_from_slice(&ts.to_le_bytes());
        trade
    });
    let records = trades.each_ref().map(|payload| AppendRecordRef {
        kind: RecordKind::NormalizedDbn,
        payload,
        metadata: Some(AppendRecordMetadata::default()),
    });
    writer.commit_normalized_dbn_record_refs(&records).unwrap();
    let admit = |start| {
        ReplayAdmissionMetadata::Admit(ReplayAdmitRange {
            candidate_seq_begin: start,
            candidate_seq_end: start + 1,
        })
    };
    writer
        .commit_replay_admission_metadata(&[admit(0)])
        .unwrap();
    assert_bytes(&fs::read(&path).unwrap(), &fixture("partial.prefix"));
    writer
        .commit_replay_admission_metadata(&[
            ReplayAdmissionMetadata::Exclude(ReplayExcludeRange {
                candidate_seq_begin: 1,
                candidate_seq_end: 2,
            }),
            admit(2),
        ])
        .unwrap();
    // Replay the writer's actual output on both sides of the checkpoint.
    let check_history = |groups: usize| {
        let blocks = &super::recovery::CANDIDATE_BLOCKS[..groups];
        let expected = fixture("candidate.prefix");
        let end = blocks.last().unwrap().0;
        for backend in BACKENDS {
            let recovered = inspect_segment_read_only_with_config(&path, scan(backend)).unwrap();
            super::recovery::assert_boundary(&recovered, groups as u64, end as u64);
            super::recovery::assert_cursors(&recovered, 3, 3, 2);
            super::recovery::assert_blocks(&path, &expected, &recovered, blocks);
        }
    };
    check_history(4);
    let commit = writer.commit_replay_index_checkpoint().unwrap();
    drop(writer);
    assert_eq!(
        (commit.committed_group_id, commit.committed_end_bytes),
        (5, 13_176)
    );
    seal(&path, commit.committed_end_bytes, 7, 3, 2);
    check_history(5);
    assert_bytes(&fs::read(path).unwrap(), &fixture("candidate.prefix"));
}

#[test]
fn single_entry_checkpoint_codec_expected() {
    // A codec specimen only. Committed snapshots require both mandatory tailers.
    let bytes = fixture("checkpoint.bin");
    let entries = decode_checkpoint_snapshot(&bytes).unwrap();
    assert_eq!(
        entries,
        [CheckpointEntry {
            tailer_id: 1,
            flags: 0,
            epoch: 3,
            seq: 2,
            end_bytes_at_emit: SECOND_END,
            payload: vec![9, 7, 8]
        }]
    );
    assert_bytes(&encode_checkpoint_snapshot(&entries).unwrap(), &bytes);
    for cut in [1, 39, 319] {
        assert!(decode_checkpoint_snapshot(&bytes[..cut]).is_err());
    }
}

#[test]
fn manifest_writer_and_torn_suffix_repair_expected() {
    let tmp = tempfile::tempdir().unwrap();
    let path = tmp.path().join("segments.manifest");
    let entry = ManifestEntry {
        file_id: 1,
        segment_gen: 0,
        segment_id: 65536,
        created_ns: 1,
        closed_end_bytes: SECOND_END,
    };
    let bytes = fixture("manifest.bin");
    append_manifest_entry(&path, entry).unwrap();
    assert_bytes(&fs::read(&path).unwrap(), &bytes);
    for cut in [1, 39, 43, 44] {
        let mut damaged = bytes.clone();
        damaged.extend_from_slice(&bytes[64..64 + cut]);
        *damaged.last_mut().unwrap() ^= 1;
        fs::write(&path, damaged).unwrap();
        assert_eq!(read_manifest_entries(&path).unwrap(), [entry]);
        assert_bytes(&fs::read(&path).unwrap(), &bytes);
    }
}

#[test]
fn incident_framing_and_decisions_expected() {
    let tmp = tempfile::tempdir().unwrap();
    let path = tmp.path().join("incident.log");
    let bytes = fixture("incident.bin");
    let rows = inspect_incident_ledger(&bytes).unwrap();
    assert_eq!(rows.len(), 1);
    let row = &rows[0];
    assert_eq!((row.expected_seq, row.observed_seq), (Some(4), Some(5)));
    assert_eq!(row.reason, IncidentLedgerReason::ValidationFailure);
    assert_eq!(row.recovery_state, IncidentRecoveryState::OperatorRequired);
    assert_eq!(
        row.response_class,
        incident::FailureResponseClass::IsolateScopeHardStop
    );
    assert_eq!(
        row.closed_authority,
        incident::ClosedAuthority::CaptureAdmission
    );
    append_ledger_entry(&path, &serde_json::to_vec(row).unwrap()).unwrap();
    assert_bytes(&fs::read(&path).unwrap(), &bytes);
    for i in [0, 8, bytes.len() - 1] {
        let mut damaged = bytes.clone();
        damaged[i] ^= 1;
        assert!(
            inspect_incident_ledger(&damaged).is_err(),
            "ledger byte {i}"
        );
    }
}

#[test]
fn signed_cursor_log_preserves_the_valid_prefix_expected() {
    let tmp = tempfile::tempdir().unwrap();
    let path = tmp.path().join("cursor.log");
    let payload = fixture("cursor.bin");
    let update = serde_json::from_slice(&payload).unwrap();
    let frame = [
        464u32.to_le_bytes().as_slice(),
        &payload,
        &0x759d_e642u32.to_le_bytes(),
    ]
    .concat();
    append_acceptance_cursor_log_entry(&path, &update).unwrap();
    assert_bytes(&fs::read(&path).unwrap(), &frame);
    let expected = [update];
    assert_eq!(read_acceptance_cursor_log(&path).unwrap(), expected);
    for cut in [1, 4, frame.len() - 4, frame.len() - 1, frame.len()] {
        let mut damaged = [&frame[..], &frame[..cut]].concat();
        if cut == frame.len() {
            *damaged.last_mut().unwrap() ^= 1;
            damaged.extend_from_slice(&frame);
        }
        fs::write(&path, &damaged).unwrap();
        assert_eq!(read_acceptance_cursor_log(&path).unwrap(), expected);
        assert_bytes(&fs::read(&path).unwrap(), &damaged);
    }
}

#[test]
fn signed_cursor_and_identity_bytes_expected() {
    let bytes = fixture("cursor.bin");
    let mut update: AcceptanceCursorUpdate = serde_json::from_slice(&bytes).unwrap();
    assert_bytes(&serde_json::to_vec(&update).unwrap(), &bytes);
    let policy = AcceptanceCursorAuthConfig {
        signer_public_key_ed25519: "6kpsY+KcUgq+9VB7Ey7F+ZVHdq6+vnuSQh7qaRRG0iw=".into(),
        tls_required: true,
        expected_account_pubkey: "acct-pub".into(),
        expected_issuer: "issuer-a".into(),
        acceptance_cursor_acl_enforced: true,
    };
    let tuple = AcceptanceCursorIdentityTuple {
        node_id: "node-a",
        subject: "md.EXAMPLE.market",
        payload_lineage_id: "mv2-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        normalization_profile_id: "nv2-bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
    };
    let subject = encode_acceptance_cursor_subject(
        tuple.node_id,
        tuple.subject,
        tuple.payload_lineage_id,
        tuple.normalization_profile_id,
    );
    let verify = |update: &AcceptanceCursorUpdate| {
        evaluate_acceptance_cursor_update_authorization(&policy, &subject, update, tuple).unwrap()
    };
    assert_eq!(update.accepted_replay_seq_next, 100);
    assert_eq!(verify(&update), AcceptanceCursorAuthDecision::Accept);
    update.accepted_replay_seq_next += 1;
    assert_eq!(
        verify(&update),
        AcceptanceCursorAuthDecision::IgnoreUnauthorized {
            reason: "SIGNATURE_INVALID",
            emit_gap_ledger: true
        }
    );
    assert_eq!(
        encode_msg_id_hex(&compute_payload_identity_hash(
            "md.EXAMPLE.market",
            "map-v1",
            b"first raw group"
        )),
        "c23fbc10496dc43f689f1ff0b6599afd999dba01a44bd8e7bfa527aff2dbbb78"
    );
    assert_eq!(
        encode_msg_id_hex(&identity().partition_hash()),
        "124b468d61554531e49a72bb486b0e365bb5b6dcae779ca68c830bf76bb72980"
    );
}

#[test]
fn quarantine_writer_preserves_diagnostic_frame_expected() {
    let tmp = tempfile::tempdir().unwrap();
    let path = prepare(tmp.path(), DcqKind::Quarantine);
    let bytes = fixture("quarantine.prefix");
    let mut writer = open_writer(&path);
    let payload = encode_quarantine_payload(
        RecordKind::QuarRaw,
        b"bad",
        QuarantineDiagCode::FrameMalformed,
        QuarantineDiagStage::Ingest,
        5,
    )
    .unwrap();
    writer
        .commit_quarantine_payload(RecordKind::QuarRaw, &payload)
        .unwrap();
    drop(writer);
    assert_bytes(&fs::read(path).unwrap(), &bytes);
}

#[test]
fn retained_index_read_only_rejection_and_explicit_repair_expected() {
    let tmp = tempfile::tempdir().unwrap();
    let path = tmp.path().join("replay_candidate_index.v1.log");
    let entry = ReplayCandidateIndexEntry {
        entry_version: 1,
        file_id: 1,
        segment_gen: 0,
        segment_id: 65_536,
        candidate_seq_start: 0,
        candidate_seq_end: 3,
        replay_seq_end: 2,
        sealed_end_bytes: 13_176,
        created_ns: 1,
        finalized_ns: 2,
        flags: 1,
    };
    let bytes = fixture("index.bin");
    append_replay_candidate_index_entry(&path, entry).unwrap();
    assert_bytes(&fs::read(&path).unwrap(), &bytes);
    let expected = std::collections::HashMap::from([(65_536, entry)]);
    assert_eq!(read_replay_candidate_index(&path).unwrap(), expected);
    for cut in [1, 4, 92, 96] {
        let mut damaged = bytes.clone();
        damaged.extend_from_slice(&bytes[..cut]);
        *damaged.last_mut().unwrap() ^= 1;
        fs::write(&path, &damaged).unwrap();
        assert!(read_replay_candidate_index(&path).is_err());
        assert_bytes(&fs::read(&path).unwrap(), &damaged);
        assert_eq!(rebuild_replay_candidate_index(&path).unwrap(), expected);
        assert_bytes(&fs::read(&path).unwrap(), &bytes);
    }
}
