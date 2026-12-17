use super::recovery::{assert_blocks, assert_boundary, assert_cursors, RAW_BLOCKS};
use super::*;

const NEWEST_RAW: usize = 4096;
const OLDER_RAW: usize = 8192;
const MARKER_CRC: usize = 44;

// Repair outer checksums only in deliberately inconsistent test images.
fn refresh_crc(region: &mut [u8], offset: usize) {
    let crc = crc32c_of_excluding(region, offset..offset + 4).unwrap();
    region[offset..offset + 4].copy_from_slice(&crc.to_le_bytes());
}

#[test]
fn torn_slots_limit_visibility_even_when_both_blocks_validate_expected() {
    let bytes = fixture("raw.prefix");
    for (bad_slots, group, end) in [
        (&[OLDER_RAW][..], 2, SECOND_END),
        (&[NEWEST_RAW][..], 1, FIRST_END),
        (&[NEWEST_RAW, OLDER_RAW][..], 0, 12_288),
    ] {
        let mut damaged = bytes.clone();
        for slot in bad_slots {
            damaged[slot + MARKER_CRC] ^= 1;
        }
        let tmp = tempfile::tempdir().unwrap();
        let path = install(tmp.path(), DcqKind::Raw, 1, &damaged);
        for backend in BACKENDS {
            let result = recover_segment_with_config(&path, scan(backend)).unwrap();
            assert_boundary(&result, group, end);
            assert_eq!(result.scan_validated_end, SECOND_END);
            if group < 2 {
                assert_eq!(result.corruption, Some(CorruptionClass::TailUncommitted));
            }
            assert_eq!(result.raw_record_range, (group > 0).then_some(0..group));
            assert_blocks(&path, &bytes, &result, &RAW_BLOCKS[..group as usize]);
        }
    }
}

#[test]
fn incomplete_speculative_block_cannot_revoke_first_commit_expected() {
    let mut damaged = fixture("raw.prefix");
    damaged[NEWEST_RAW..OLDER_RAW].fill(0);
    damaged[12_500..12_560].fill(0);
    let tmp = tempfile::tempdir().unwrap();
    let path = install(tmp.path(), DcqKind::Raw, 1, &damaged);
    for backend in BACKENDS {
        let result = recover_segment_with_config(&path, scan(backend)).unwrap();
        assert_boundary(&result, 1, FIRST_END);
        assert_eq!(result.scan_validated_end, FIRST_END);
        assert_eq!(result.corruption, Some(CorruptionClass::TailIncomplete));
        assert_blocks(&path, &damaged, &result, &RAW_BLOCKS[..1]);
    }
}

#[test]
fn uncommitted_admission_does_not_expose_candidates_expected() {
    let mut bytes = fixture("partial.prefix");
    bytes[4096 + MARKER_CRC] ^= 1;
    let tmp = tempfile::tempdir().unwrap();
    let path = install(tmp.path(), DcqKind::Candidate, 1, &bytes);
    for backend in BACKENDS {
        let result = recover_segment_with_config(&path, scan(backend)).unwrap();
        assert_boundary(&result, 1, 12_568);
        assert_eq!(result.scan_validated_end, 12_720);
        assert_cursors(&result, 3, 0, 0);
        assert_blocks(
            &path,
            &bytes,
            &result,
            &[(12_568, RecordKind::NormalizedDbn, 3)],
        );
    }
}

fn assert_hard_stop(bytes: &[u8], kind: DcqKind, reason: &str, at: usize) {
    for backend in BACKENDS {
        let tmp = tempfile::tempdir().unwrap();
        let path = install(tmp.path(), kind, 1, bytes);
        for read_only in [true, false] {
            let err = if read_only {
                inspect_segment_read_only_with_config(&path, scan(backend))
            } else {
                recover_segment_with_config(&path, scan(backend))
            }
            .unwrap_err();
            assert!(
                matches!(err, DcqError::HardStop(msg) if msg == reason),
                "offset {at}, {backend:?}, read_only={read_only}, expected {reason}, got {err}"
            );
            if read_only {
                assert_bytes(&fs::read(&path).unwrap(), bytes);
            } else {
                assert_eq!(
                    read_segment_header(&path).unwrap().segment_state,
                    SegmentState::CorruptChecksum
                );
                // Only the state and header checksum may change.
                let persisted = fs::read(&path).unwrap();
                assert_bytes(&persisted[..26], &bytes[..26]);
                assert_bytes(&persisted[28..4092], &bytes[28..4092]);
                assert_bytes(&persisted[4096..], &bytes[4096..]);
            }
        }
    }
}

#[test]
fn candidate_cannot_use_raw_blocks_as_disposition_evidence_expected() {
    let mut bytes = fixture("raw.prefix");
    bytes[..SEGMENT_HEADER_BYTES]
        .copy_from_slice(&fixture("partial.prefix")[..SEGMENT_HEADER_BYTES]);
    assert_hard_stop(
        &bytes,
        DcqKind::Candidate,
        "record kind is invalid for selected DCQ tier",
        DATA_START,
    );
}

#[test]
fn damage_in_either_committed_block_is_terminal_expected() {
    let mut bytes = fixture("raw.prefix");
    for start in [12_288, 12_424] {
        for (offsets, reason) in [
            (
                [0, 4, 8, 48, 63],
                "valid CommitMarker referenced block header is malformed",
            ),
            (
                [64, 71, 72, 86, 87],
                "valid CommitMarker referenced block recomputed CRC mismatch",
            ),
            (
                [88, 92, 104, 108, 135],
                "valid CommitMarker referenced block footer is malformed",
            ),
        ] {
            for at in offsets.map(|offset| start + offset) {
                bytes[at] ^= 1;
                assert_hard_stop(&bytes, DcqKind::Raw, reason, at);
                bytes[at] ^= 1;
            }
        }
    }
}

#[test]
fn committed_records_must_match_both_stored_checksums_expected() {
    let bytes = fixture("raw.prefix");
    for (slot, end) in [
        (OLDER_RAW, FIRST_END as usize),
        (NEWEST_RAW, SECOND_END as usize),
    ] {
        // Keep the enclosing marker or footer valid to isolate each comparison.
        for (start, len, record_crc, outer_crc) in
            [(slot, 4096, 40, MARKER_CRC), (end - 48, 48, 16, 20)]
        {
            let mut damaged = bytes.clone();
            let at = start + record_crc;
            damaged[at] ^= 1;
            refresh_crc(&mut damaged[start..start + len], outer_crc);
            assert_hard_stop(
                &damaged,
                DcqKind::Raw,
                "valid CommitMarker referenced block recomputed CRC mismatch",
                at,
            );
        }
    }
}

#[test]
fn checksum_valid_block_header_rejects_nonzero_final_reserved_word_expected() {
    let mut bytes = fixture("raw.prefix");
    let at = 12_288 + 60;
    bytes[at] = 1;
    refresh_crc(&mut bytes[12_288..12_352], 48);
    assert!(matches!(
        BlockHeader::from_bytes(bytes[12_288..12_352].try_into().unwrap()),
        Err(DcqError::NonZeroPadding {
            field: "block_header.reserved"
        })
    ));
    assert_hard_stop(
        &bytes,
        DcqKind::Raw,
        "valid CommitMarker referenced block header is malformed",
        at,
    );
}

#[test]
fn checksum_valid_raw_sequence_gap_is_terminal_expected() {
    let mut bytes = fixture("raw.prefix");
    let at = 12_424 + 36;
    bytes[at] = 2;
    refresh_crc(&mut bytes[12_424..12_488], 48);
    assert_hard_stop(
        &bytes,
        DcqKind::Raw,
        "raw committed records are not contiguous",
        at,
    );
}

#[test]
fn checksum_valid_marker_cannot_invent_committed_cursors_expected() {
    for (offset, reason) in [
        (
            24,
            "CommitMarker committed_candidate_seq mismatch with scan truth",
        ),
        (
            32,
            "CommitMarker committed_replay_seq_next mismatch with scan truth",
        ),
    ] {
        let mut bytes = fixture("partial.prefix");
        bytes[4096 + offset] += 1;
        refresh_crc(&mut bytes[4096..8192], MARKER_CRC);
        assert_hard_stop(&bytes, DcqKind::Candidate, reason, 4096 + offset);
    }
}

#[test]
fn required_checkpoint_beyond_commit_is_rejected_expected() {
    for at in [NEWEST_RAW + 64 + 24, NEWEST_RAW + 64 + 320 + 24] {
        let mut bytes = fixture("raw.prefix");
        bytes[at..at + 8].copy_from_slice(&(SECOND_END + 1).to_le_bytes());
        refresh_crc(&mut bytes[NEWEST_RAW..OLDER_RAW], MARKER_CRC);
        assert_hard_stop(
            &bytes,
            DcqKind::Raw,
            "required checkpoint end_bytes_at_emit exceeds committed_end_bytes",
            at,
        );
    }
}

#[test]
fn optional_checkpoint_beyond_commit_still_allows_scan_expected() {
    let mut bytes = fixture("candidate.prefix");
    bytes[8192..12_288].copy_from_slice(&fixture("hint.bin"));
    let at = 8192 + 64 + 2 * 320 + 24;
    bytes[at..at + 8].copy_from_slice(&13_177u64.to_le_bytes());
    refresh_crc(&mut bytes[8192..12_288], MARKER_CRC);
    let tmp = tempfile::tempdir().unwrap();
    let path = install(tmp.path(), DcqKind::Candidate, 1, &bytes);
    for backend in BACKENDS {
        let result = recover_segment_with_config(&path, scan(backend)).unwrap();
        assert_boundary(&result, 5, 13_176);
        assert_cursors(&result, 3, 3, 2);
        assert_eq!(
            result.audit_trace.replay_seed_source,
            RecoveryReplaySeed::Scan
        );
    }
    assert_bytes(&fs::read(path).unwrap(), &bytes);
}

#[test]
fn stale_optional_hint_falls_back_to_scanned_checkpoint_expected() {
    let mut bytes = fixture("candidate.prefix");
    bytes[8192..12_288].copy_from_slice(&fixture("hint.bin"));
    // The third entry's stored checkpoint CRC is wrong. Its payload and slot CRCs are valid.
    let entry = 8192 + 64 + 2 * 320;
    bytes[entry + 40 + 32] ^= 1;
    let crc = crc32c_of(&bytes[entry + 40..entry + 80]);
    bytes[entry + 36..entry + 40].copy_from_slice(&crc.to_le_bytes());
    refresh_crc(&mut bytes[8192..12_288], MARKER_CRC);
    let tmp = tempfile::tempdir().unwrap();
    let path = install(tmp.path(), DcqKind::Candidate, 1, &bytes);
    for backend in BACKENDS {
        let result = recover_segment_with_config(&path, scan(backend)).unwrap();
        assert_boundary(&result, 5, 13_176);
        assert_cursors(&result, 3, 3, 2);
        assert_eq!(
            result.audit_trace.replay_seed_source,
            RecoveryReplaySeed::Scan
        );
        assert_eq!(
            result.audit_trace.hint_reject_reason,
            Some("invalid_hint_reference")
        );
    }
}

#[test]
fn sealed_segment_cannot_fall_back_behind_its_footer_expected() {
    let mut bytes = fixture("sealed.prefix");
    for slot in [NEWEST_RAW, OLDER_RAW] {
        bytes[slot + MARKER_CRC] ^= 1;
        assert_hard_stop(
            &bytes,
            DcqKind::Raw,
            "sealed segment footer mismatch during recovery",
            slot + MARKER_CRC,
        );
    }
}

#[test]
fn matching_footer_and_checkpoint_cannot_hide_a_committed_raw_block_expected() {
    let mut bytes = fixture("sealed.prefix");
    let control = tempfile::tempdir().unwrap();
    let valid = install(control.path(), DcqKind::Raw, 1, &bytes);
    mark_validated_sealed_segment_pruned(&valid).unwrap();
    let header = read_segment_header(&valid).unwrap();
    let terminal = inspect_pruned_raw_terminal(&valid, &header)
        .unwrap()
        .unwrap();
    assert_eq!(terminal.raw_seq_next, 2);

    let end = SECOND_END as usize;
    let footer = &mut bytes[end..end + SEGMENT_FOOTER_BYTES];
    footer[16..24].copy_from_slice(&1u64.to_le_bytes());
    refresh_crc(footer, 48);
    assert_hard_stop(
        &bytes,
        DcqKind::Raw,
        "sealed segment footer mismatch during recovery",
        end + 16,
    );

    // Even a matching checkpoint cannot erase the second block.
    let mut marker =
        CommitMarker::from_bytes(bytes[NEWEST_RAW..OLDER_RAW].try_into().unwrap()).unwrap();
    let mut entries = decode_checkpoint_snapshot(&marker.checkpoint_snapshot).unwrap();
    assert_eq!(entries[1].tailer_id, TAILER_ID_RAW_TERMINAL);
    entries[1].payload = encode_raw_terminal_checkpoint_payload(1).to_vec();
    marker.checkpoint_snapshot = encode_checkpoint_snapshot(&entries).unwrap();
    bytes[NEWEST_RAW..OLDER_RAW].copy_from_slice(&marker.to_bytes().unwrap());
    let tmp = tempfile::tempdir().unwrap();
    let path = install(tmp.path(), DcqKind::Raw, 1, &bytes);
    assert!(matches!(
        mark_validated_sealed_segment_pruned(&path),
        Err(DcqError::FailClosed(_))
    ));
    assert_bytes(&fs::read(path).unwrap(), &bytes);
}

#[test]
fn sealed_footer_damage_is_terminal_expected() {
    let mut bytes = fixture("sealed.prefix");
    let at = 12_560 + 48;
    bytes[at] ^= 1;
    assert_hard_stop(
        &bytes,
        DcqKind::Raw,
        "sealed segment footer mismatch during recovery",
        at,
    );
}

#[test]
fn checksum_valid_unknown_format_and_wrong_partition_rejected_expected() {
    let bytes = fixture("raw.prefix");
    let tmp = tempfile::tempdir().unwrap();
    let path = install(tmp.path(), DcqKind::Raw, 1, &bytes);
    let header = read_segment_header(&path).unwrap();
    let wrong = PartitionKey::new(identity(), DcqKind::Candidate);
    assert!(validate_header_partition_path(&header, &wrong, &path).is_err());
    for (at, field) in [
        (0, "segment_header.magic"),
        (4, "segment_header.version"),
        (6, "segment_header.header_len"),
    ] {
        let mut damaged = bytes.clone();
        damaged[at] ^= 1;
        refresh_crc(&mut damaged[..4096], 4092);
        fs::write(&path, &damaged).unwrap();
        assert!(
            matches!(read_segment_header(&path), Err(DcqError::InvalidFixed {field: actual, ..}) if actual == field)
        );
    }
}
