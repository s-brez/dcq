use super::*;
use RecordKind::*;

pub(super) fn assert_boundary(result: &RecoveryScanResult, group: u64, end: u64) {
    assert_eq!(result.committed_group_id, group);
    assert_eq!(result.durable_committed_end_bytes, end);
    assert_eq!(result.committed_end_bytes, end);
}

pub(super) fn assert_cursors(
    result: &RecoveryScanResult,
    candidate: u64,
    disposed: u64,
    replay: u64,
) {
    assert_eq!(result.committed_candidate_seq, candidate);
    assert_eq!(result.candidate_disposition_seq_next, disposed);
    assert_eq!(result.committed_replay_seq_next, replay);
}

fn tailers(path: &Path) -> [TailerCommitted; 2] {
    [
        TailerCommitted::new(path),
        TailerCommitted::new_positioned_read_for_test(path),
    ]
}

#[test]
fn tailer_advances_only_after_validating_the_next_block_expected() {
    for damaged in [false, true] {
        let mut bytes = fixture("raw.prefix");
        if damaged {
            bytes[FIRST_END as usize + 72] ^= 1;
        }
        let tmp = tempfile::tempdir().unwrap();
        let path = install(tmp.path(), DcqKind::Raw, 1, &bytes);
        for mut reader in tailers(&path) {
            let first = reader.next_committed_block(FIRST_END).unwrap().unwrap();
            assert_bytes(first, &bytes[12_288..12_424]);
            assert!(reader.next_committed_block(FIRST_END).unwrap().is_none());
            assert_eq!(reader.next_block_offset(), FIRST_END);
            let second = reader.next_committed_block(SECOND_END);
            if damaged {
                assert!(matches!(
                    second,
                    Err(DcqError::HardStop(
                        "committed-only tailer observed record-region CRC mismatch"
                    ))
                ));
                assert_eq!(reader.next_block_offset(), FIRST_END);
            } else {
                assert_bytes(second.unwrap().unwrap(), &bytes[12_424..12_560]);
                assert_eq!(reader.next_block_offset(), SECOND_END);
                assert!(reader.next_committed_block(SECOND_END).unwrap().is_none());
            }
        }
    }
}

// Only feed the recovered durable limit to either tailer, even when more bytes validate.
pub(super) fn assert_blocks(
    path: &Path,
    bytes: &[u8],
    result: &RecoveryScanResult,
    blocks: &[(usize, RecordKind, u32)],
) {
    let limit = result.committed_end_bytes;
    for mut reader in tailers(path) {
        let mut start = 12_288;
        for &(end, kind, count) in blocks {
            let block = reader.next_committed_block(limit).unwrap().unwrap();
            assert_bytes(block, &bytes[start..end]);
            let header = BlockHeader::from_bytes(block[..64].try_into().unwrap()).unwrap();
            assert_eq!((header.record_kind, header.record_count), (kind, count));
            assert_bytes(&header.to_bytes().unwrap(), &block[..64]);
            let records =
                parse_dcs_record_region(&block[64..block.len() - 48], kind, header.tail_pad_bytes)
                    .unwrap();
            assert_eq!(
                (records.framed_record_count, records.logical_record_count),
                (count, count)
            );
            assert_eq!(records.payloads.len(), count as usize);
            match kind {
                RawCapture if count == 7 => {
                    for (payload, n) in records.payloads.iter().zip([0, 1, 7, 8, 9, 56, 1024]) {
                        assert_bytes(payload, &vec![(n % 251) as u8; n]);
                    }
                }
                RawCapture => assert_bytes(
                    records.payloads[0],
                    if start == 12_288 {
                        b"first raw group"
                    } else {
                        b"other raw group"
                    },
                ),
                NormalizedDbn => {
                    // Each example trade occupies 48 bytes after its 8-byte frame header.
                    for (i, payload) in records.payloads.iter().enumerate() {
                        let offset = start + 64 + 56 * i + 8;
                        assert_bytes(payload, &bytes[offset..offset + 48]);
                    }
                }
                _ => {
                    // The metadata and quarantine examples each carry one frame.
                    assert_eq!(count, 1);
                    let frame = &bytes[start + 64..end - 48];
                    let len = u32::from_le_bytes(frame[..4].try_into().unwrap()) as usize;
                    assert_bytes(records.payloads[0], &frame[8..8 + len]);
                }
            }
            start = end;
            assert_eq!(reader.next_block_offset(), end as u64);
        }
        assert_eq!(start as u64, limit);
        assert!(reader.next_committed_block(limit).unwrap().is_none());
    }
}

fn check_scan(path: &Path, bytes: &[u8], backend: RecoveryScanIoBackend) -> RecoveryScanResult {
    let result = inspect_segment_read_only_with_config(path, scan(backend)).unwrap();
    assert_bytes(&fs::read(path).unwrap(), bytes);
    let trace = &result.audit_trace;
    let effective = if cfg!(target_os = "linux") {
        backend
    } else {
        RecoveryScanIoBackend::MmapPrefault
    };
    assert_eq!(trace.scan_backend_requested, backend);
    match trace.scan_backend_fallback_reason {
        None => {
            assert_eq!(effective, backend);
            assert_eq!(trace.scan_backend_effective, backend);
        }
        Some(reason) => {
            assert!(trace.read_hints_degraded);
            assert_eq!(
                trace.scan_backend_effective,
                RecoveryScanIoBackend::MmapPrefault
            );
            match reason {
                "backend_unsupported_platform_fallback" => assert_ne!(effective, backend),
                "hint_unsupported_fallback" => {
                    assert_eq!(effective, RecoveryScanIoBackend::PreadDontcache)
                }
                "mmap_setup_failed_positioned_read_fallback"
                | "mmap_range_unavailable_positioned_read_fallback" => {
                    assert_eq!(effective, RecoveryScanIoBackend::MmapPrefault)
                }
                _ => panic!("unexpected fallback {reason}"),
            }
        }
    }
    assert_eq!(
        result,
        recover_segment_with_config(path, scan(backend)).unwrap()
    );
    assert_bytes(&fs::read(path).unwrap(), bytes);
    result
}

pub(super) const RAW_BLOCKS: [(usize, RecordKind, u32); 2] =
    [(12_424, RawCapture, 1), (12_560, RawCapture, 1)];

#[test]
fn active_and_sealed_raw_have_identical_committed_records_expected() {
    for (name, state) in [
        ("raw.prefix", SegmentState::Active),
        ("sealed.prefix", SegmentState::Sealed),
    ] {
        let bytes = fixture(name);
        let tmp = tempfile::tempdir().unwrap();
        let path = install(tmp.path(), DcqKind::Raw, 1, &bytes);
        let header = read_segment_header(&path).unwrap();
        assert_eq!(header.segment_state, state);
        validate_header_partition_path(
            &header,
            &PartitionKey::new(identity(), DcqKind::Raw),
            &path,
        )
        .unwrap();
        if state == SegmentState::Sealed {
            validate_sealed_segment_footer(&path, &header).unwrap();
        }
        for backend in BACKENDS {
            let result = check_scan(&path, &bytes, backend);
            assert_boundary(&result, 2, SECOND_END);
            assert_cursors(&result, 0, 0, 0);
            assert_eq!(result.raw_record_range, Some(0..2));
            assert_eq!(result.checkpoint_snapshot_entries.len(), 2);
            assert_blocks(&path, &bytes, &result, &RAW_BLOCKS);
        }
    }
}

#[test]
fn mixed_lengths_and_record_alignment_expected() {
    let bytes = fixture("mixed.prefix");
    let tmp = tempfile::tempdir().unwrap();
    let path = install(tmp.path(), DcqKind::Raw, 1, &bytes);
    for backend in BACKENDS {
        let result = check_scan(&path, &bytes, backend);
        assert_boundary(&result, 1, 13_576);
        assert_eq!(result.raw_record_range, Some(0..7));
        assert_blocks(&path, &bytes, &result, &[(13_576, RawCapture, 7)]);
    }
}

#[test]
fn quarantine_never_advances_raw_or_replay_expected() {
    let bytes = fixture("quarantine.prefix");
    let tmp = tempfile::tempdir().unwrap();
    let path = install(tmp.path(), DcqKind::Quarantine, 1, &bytes);
    for backend in BACKENDS {
        let result = check_scan(&path, &bytes, backend);
        assert_boundary(&result, 1, 12_456);
        assert_cursors(&result, 1, 0, 0);
        assert_eq!(result.raw_record_range, None);
        assert_blocks(&path, &bytes, &result, &[(12_456, QuarRaw, 1)]);
    }
}

pub(super) const CANDIDATE_BLOCKS: [(usize, RecordKind, u32); 5] = [
    (12_568, NormalizedDbn, 3),
    (12_720, ReplayAdmitRange, 1),
    (12_872, ReplayExcludeRange, 1),
    (13_024, ReplayAdmitRange, 1),
    (13_176, ReplayIndexCheckpoint, 1),
];

#[test]
fn committed_candidates_survive_partial_disposition_expected() {
    let bytes = fixture("partial.prefix");
    let tmp = tempfile::tempdir().unwrap();
    let path = install(tmp.path(), DcqKind::Candidate, 1, &bytes);
    for backend in BACKENDS {
        let result = check_scan(&path, &bytes, backend);
        assert_boundary(&result, 2, 12_720);
        assert_cursors(&result, 3, 1, 1);
        assert_blocks(&path, &bytes, &result, &CANDIDATE_BLOCKS[..2]);
    }
}

#[test]
fn admit_exclude_admit_with_checkpoint_expected() {
    let mut bytes = fixture("candidate.prefix");
    for seed in [RecoveryReplaySeed::Scan, RecoveryReplaySeed::Hint] {
        if seed == RecoveryReplaySeed::Hint {
            bytes[8192..12_288].copy_from_slice(&fixture("hint.bin"));
        }
        let tmp = tempfile::tempdir().unwrap();
        let path = install(tmp.path(), DcqKind::Candidate, 1, &bytes);
        validate_sealed_segment_footer(&path, &read_segment_header(&path).unwrap()).unwrap();
        for backend in BACKENDS {
            let result = check_scan(&path, &bytes, backend);
            assert_boundary(&result, 5, 13_176);
            assert_cursors(&result, 3, 3, 2);
            assert_eq!(result.audit_trace.replay_seed_source, seed);
            assert_eq!(result.audit_trace.hint_reject_reason, None);
            assert_blocks(&path, &bytes, &result, &CANDIDATE_BLOCKS);
        }
    }
}

#[test]
fn replay_from_records_agrees_with_checkpoint_expected() {
    // Use the active header and group four alone to force replay without a checkpoint.
    let mut bytes = fixture("candidate.prefix");
    let partial = fixture("partial.prefix");
    bytes[..4096].copy_from_slice(&partial[..4096]);
    bytes[8192..12_288].fill(0);
    bytes[13_024..].fill(0);
    let tmp = tempfile::tempdir().unwrap();
    let path = install(tmp.path(), DcqKind::Candidate, 1, &bytes);
    for backend in BACKENDS {
        let result = check_scan(&path, &bytes, backend);
        assert_boundary(&result, 4, 13_024);
        assert_cursors(&result, 3, 3, 2);
        assert_eq!(
            result.audit_trace.replay_seed_source,
            RecoveryReplaySeed::None
        );
        assert_eq!(result.audit_trace.replay_scan_bytes_total, 736);
        assert_blocks(&path, &bytes, &result, &CANDIDATE_BLOCKS[..4]);
    }
}

#[test]
fn rollover_requires_preceding_partition_state_expected() {
    let prior = fixture("candidate.prefix");
    let bytes = fixture("successor.prefix");
    let floor = RecoveryCursorFloor {
        committed_candidate_seq: 3,
        candidate_disposition_seq_next: 3,
        committed_replay_seq_next: 2,
    };
    for backend in BACKENDS {
        let tmp = tempfile::tempdir().unwrap();
        install(tmp.path(), DcqKind::Candidate, 1, &prior);
        let path = install(tmp.path(), DcqKind::Candidate, 2, &bytes);
        assert!(matches!(
            inspect_segment_read_only_with_config(&path, scan(backend)),
            Err(DcqError::HardStop(
                "CommitMarker committed_replay_seq_next mismatch with scan truth"
            ))
        ));
        let result =
            inspect_segment_read_only_with_config_and_cursor_floor(&path, scan(backend), floor)
                .unwrap();
        assert_boundary(&result, 6, 12_456);
        assert_cursors(&result, 4, 3, 2);
        assert_eq!(
            result.audit_trace.replay_seed_source,
            RecoveryReplaySeed::PartitionFloor
        );
        let dir = path.parent().unwrap();
        assert!(matches!(
            recover_partition(dir, scan(backend)),
            Err(DcqError::HardStop(
                "candidate retained history is missing replay_candidate_index coverage"
            ))
        ));
        fs::write(
            dir.join("replay_candidate_index.v1.log"),
            fixture("index.bin"),
        )
        .unwrap();
        let chain = recover_partition(dir, scan(backend)).unwrap();
        assert_eq!(chain.len(), 2);
        assert_eq!((chain[0].segment_id, chain[1].segment_id), (65536, 131072));
        assert_cursors(&chain[0].result, 3, 3, 2);
        assert_eq!(chain[1].result, result);
        assert_blocks(&path, &bytes, &result, &[(12_456, NormalizedDbn, 1)]);
    }
}

#[test]
fn pruned_raw_terminal_survives_missing_record_bytes_expected() {
    let mut bytes = fixture("sealed.prefix");
    bytes[26..28].copy_from_slice(&4u16.to_le_bytes());
    let crc = crc32c_of(&bytes[..4092]);
    bytes[4092..4096].copy_from_slice(&crc.to_le_bytes());
    bytes[12_288..12_560].fill(0);
    let tmp = tempfile::tempdir().unwrap();
    let path = install(tmp.path(), DcqKind::Raw, 1, &bytes);
    let header = read_segment_header(&path).unwrap();
    let terminal = inspect_pruned_raw_terminal(&path, &header)
        .unwrap()
        .unwrap();
    assert_eq!((terminal.raw_seq_next, terminal.committed_group_id), (2, 2));
    assert!(recover_partition(path.parent().unwrap(), scan(BACKENDS[0]))
        .unwrap()
        .is_empty());
    assert_bytes(&fs::read(&path).unwrap(), &bytes);
}
