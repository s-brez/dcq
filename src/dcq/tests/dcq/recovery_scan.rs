use std::fs::OpenOptions;
use std::io::{Seek, SeekFrom, Write};

use dcq::{
    alias_normalization_profile_id, alias_payload_lineage_id, prepare_new_segment,
    recover_partition, recover_segment_with_config, resolve_startup_scan_pipeline,
    seal_homogeneous_block, AppendLimits, AppendRecord, BlockFooter, CommitMarker, DcqIdentity,
    DcqKind, RecordKind, RecoveryScanConfig, RecoveryScanIoBackend, SegmentHeader,
    SegmentHeaderInput, SegmentState, BLOCK_FOOTER_BYTES, BLOCK_HEADER_BYTES,
    COMMIT_MARKER_SLOT_BYTES, DATA_START, SEGMENT_HEADER_BYTES,
};

fn identity() -> DcqIdentity {
    DcqIdentity::new(
        "node-1",
        "md.EXAMPLE.market",
        alias_payload_lineage_id(b"map-v1"),
        alias_normalization_profile_id(b"norm-v1"),
    )
    .expect("identity")
}

fn partition_dir(root: &std::path::Path) -> std::path::PathBuf {
    let id = identity();
    root.join(id.node_id)
        .join(DcqKind::Candidate.as_str())
        .join(id.subject)
        .join(id.payload_lineage_id)
        .join(id.normalization_profile_id)
}

#[test]
fn segment_ordering_enforced() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let partition_dir = partition_dir(tmp.path());

    prepare_new_segment(
        &partition_dir,
        DcqKind::Candidate,
        3,
        0,
        100,
        2 * 1024 * 1024,
        identity(),
    )
    .expect("prepare file 3");
    prepare_new_segment(
        &partition_dir,
        DcqKind::Candidate,
        1,
        0,
        100,
        2 * 1024 * 1024,
        identity(),
    )
    .expect("prepare file 1");
    prepare_new_segment(
        &partition_dir,
        DcqKind::Candidate,
        2,
        0,
        100,
        2 * 1024 * 1024,
        identity(),
    )
    .expect("prepare file 2");

    let recovered = recover_partition(
        &partition_dir,
        RecoveryScanConfig {
            replay_index_checkpoint_required: false,
            scan_io_backend: RecoveryScanIoBackend::MmapPrefault,
            ..RecoveryScanConfig::default()
        },
    )
    .expect("partition recovery");
    let ids: Vec<u64> = recovered.iter().map(|entry| entry.segment_id).collect();
    assert_eq!(ids, vec![1 << 16, 2 << 16, 3 << 16]);
}

#[test]
fn segment_gap_hard_stop() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let partition_dir = partition_dir(tmp.path());

    prepare_new_segment(
        &partition_dir,
        DcqKind::Candidate,
        1,
        0,
        100,
        2 * 1024 * 1024,
        identity(),
    )
    .expect("prepare file 1");
    prepare_new_segment(
        &partition_dir,
        DcqKind::Candidate,
        3,
        0,
        100,
        2 * 1024 * 1024,
        identity(),
    )
    .expect("prepare file 3");

    let err = recover_partition(&partition_dir, RecoveryScanConfig::default())
        .expect_err("unexpected segment-id gaps must fail closed");
    match err {
        dcq::DcqError::HardStop(message) => {
            assert!(
                message.contains("segment_id sequence"),
                "unexpected hard-stop message: {message}"
            );
        }
        other => panic!("expected hard-stop, got {other:?}"),
    }
}

fn prepare_terminal_segment_with_reclaimed_committed_block(
    partition_dir: &std::path::Path,
    file_id: u64,
    segment_state: SegmentState,
) {
    let prepared = prepare_new_segment(
        partition_dir,
        DcqKind::Candidate,
        file_id,
        0,
        100,
        2 * 1024 * 1024,
        identity(),
    )
    .expect("prepare terminal segment");
    let sealed = seal_homogeneous_block(
        1,
        1,
        &[AppendRecord {
            kind: RecordKind::NormalizedDbn,
            payload: vec![0xAB; 128],
            metadata: Some(Default::default()),
        }],
        AppendLimits {
            max_record_bytes: 2048,
            max_raw_record_bytes: 2048,
            records_bytes_max: 8 * 1024,
            block_bytes_total_max: 64 * 1024,
            require_single_pass_crc32c: true,
            page_size: 0,
        },
    )
    .expect("seal terminal segment block");
    let committed_end_bytes = DATA_START as u64 + sealed.bytes.len() as u64;
    let marker = CommitMarker {
        committed_group_id: 1,
        committed_end_bytes,
        committed_candidate_seq: 2,
        committed_replay_seq_next: 0,
        last_unit_crc32c: sealed.footer.block_crc32c,
        checkpoint_entry_bytes: 320,
        checkpoint_entry_count: 0,
        checkpoint_snapshot: Vec::new(),
    };
    let terminal_header = SegmentHeader::new(SegmentHeaderInput {
        dcq_kind: prepared.header.dcq_kind,
        file_id: prepared.header.file_id,
        segment_gen: prepared.header.segment_gen,
        segment_state,
        created_ns: prepared.header.created_ns,
        capacity_bytes: prepared.header.capacity_bytes,
        committed_end_bytes,
        identity: prepared.header.identity.clone(),
    })
    .expect("terminal header");

    let mut file = OpenOptions::new()
        .write(true)
        .open(&prepared.path)
        .expect("open terminal segment");
    file.seek(SeekFrom::Start(DATA_START as u64))
        .expect("seek block");
    file.write_all(&sealed.bytes).expect("write block");
    file.seek(SeekFrom::Start(
        (SEGMENT_HEADER_BYTES + COMMIT_MARKER_SLOT_BYTES) as u64,
    ))
    .expect("seek active marker");
    file.write_all(&marker.to_bytes().expect("marker bytes"))
        .expect("write active marker");
    file.seek(SeekFrom::Start(0)).expect("seek header");
    file.write_all(&terminal_header.to_bytes())
        .expect("write terminal header");
    file.seek(SeekFrom::Start(
        committed_end_bytes - BLOCK_FOOTER_BYTES as u64,
    ))
    .expect("seek reclaimed block footer");
    file.write_all(&[0; BLOCK_FOOTER_BYTES])
        .expect("deallocate committed block footer");
    file.sync_all().expect("sync terminal segment");
    if segment_state == SegmentState::Pruned {
        // Reclaimed candidate history retains its durable cursor floor even
        // though its committed record region is no longer a recovery input.
        dcq::append_replay_candidate_index_entry(
            &partition_dir.join("replay_candidate_index.v1.log"),
            dcq::ReplayCandidateIndexEntry {
                entry_version: 1,
                file_id,
                segment_gen: 0,
                segment_id: terminal_header.segment_id,
                candidate_seq_start: 1,
                candidate_seq_end: marker.committed_candidate_seq,
                replay_seq_end: marker.committed_replay_seq_next,
                sealed_end_bytes: committed_end_bytes,
                created_ns: terminal_header.created_ns,
                finalized_ns: 101,
                flags: 1,
            },
        )
        .expect("retain reclaimed candidate index floor");
    }
}

#[test]
fn partition_recovery_skips_durable_terminal_segment_data_expected() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let partition_dir = partition_dir(tmp.path());
    for (file_id, segment_state) in [
        (1, SegmentState::Pruned),
        (2, SegmentState::InvalidatedGap),
        (3, SegmentState::CorruptChecksum),
    ] {
        prepare_terminal_segment_with_reclaimed_committed_block(
            &partition_dir,
            file_id,
            segment_state,
        );
    }
    prepare_new_segment(
        &partition_dir,
        DcqKind::Candidate,
        4,
        0,
        100,
        2 * 1024 * 1024,
        identity(),
    )
    .expect("prepare live segment");

    let recovered = recover_partition(
        &partition_dir,
        RecoveryScanConfig {
            replay_index_checkpoint_required: false,
            ..RecoveryScanConfig::default()
        },
    )
    .expect("terminal segment data must not be recovered");
    let segment_ids = recovered
        .iter()
        .map(|entry| entry.segment_id)
        .collect::<Vec<_>>();
    assert_eq!(segment_ids, vec![4 << 16]);
}

#[test]
fn tail_scan_bound() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let partition_dir = partition_dir(tmp.path());
    let prepared = prepare_new_segment(
        &partition_dir,
        DcqKind::Candidate,
        1,
        0,
        100,
        2 * 1024 * 1024,
        identity(),
    )
    .expect("prepare");

    let sealed = seal_homogeneous_block(
        7,
        1,
        &[AppendRecord {
            kind: RecordKind::NormalizedDbn,
            payload: vec![0xAB; 1024],
            metadata: Some(Default::default()),
        }],
        AppendLimits {
            max_record_bytes: 2048,
            max_raw_record_bytes: 2048,
            records_bytes_max: 8 * 1024,
            block_bytes_total_max: 64 * 1024,
            require_single_pass_crc32c: true,
            page_size: 0,
        },
    )
    .expect("block");
    let mut file = OpenOptions::new()
        .write(true)
        .open(&prepared.path)
        .expect("open");
    file.seek(SeekFrom::Start(DATA_START as u64)).expect("seek");
    file.write_all(&sealed.bytes).expect("write block");
    file.sync_all().expect("sync");

    let config = RecoveryScanConfig {
        max_uncommitted_bytes_resolved: 64,
        block_bytes_total_max: 64,
        page_size: 64,
        replay_recovery_scan_bytes_max: 4096,
        replay_index_checkpoint_required: false,
        scan_io_backend: RecoveryScanIoBackend::MmapPrefault,
        startup_scan_window_bytes: 0,
        startup_scan_pipeline_depth: 1,
    };
    let recovered = recover_segment_with_config(&prepared.path, config).expect("recover");
    let tail_scan_bytes_max = 64 + (2 * 64) + 64;
    assert_eq!(
        recovered.scan_validated_end,
        DATA_START as u64 + tail_scan_bytes_max
    );
    assert_eq!(recovered.committed_end_bytes, DATA_START as u64);
}

#[test]
fn tail_scan_rejects_nonzero_tail_padding_with_matching_crc() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let partition_dir = partition_dir(tmp.path());
    let prepared = prepare_new_segment(
        &partition_dir,
        DcqKind::Candidate,
        1,
        0,
        100,
        2 * 1024 * 1024,
        identity(),
    )
    .expect("prepare");

    let mut sealed = seal_homogeneous_block(
        7,
        1,
        &[AppendRecord {
            kind: RecordKind::NormalizedDbn,
            payload: vec![0xAB; 128],
            metadata: Some(Default::default()),
        }],
        AppendLimits {
            max_record_bytes: 2048,
            max_raw_record_bytes: 2048,
            records_bytes_max: 8 * 1024,
            block_bytes_total_max: 64 * 1024,
            require_single_pass_crc32c: true,
            page_size: 4096,
        },
    )
    .expect("block");
    assert!(sealed.header.tail_pad_bytes > 0);
    let records_start = BLOCK_HEADER_BYTES;
    let records_end = records_start + sealed.header.records_bytes as usize;
    let tail_start = records_end - sealed.header.tail_pad_bytes as usize;
    sealed.bytes[tail_start] = 0xA5;
    sealed.footer = BlockFooter {
        block_crc32c: dcq::crc32c_of(&sealed.bytes[records_start..records_end]),
        ..sealed.footer
    };
    let footer_start = sealed.header.block_bytes_total as usize - BLOCK_FOOTER_BYTES;
    let footer_end = footer_start + BLOCK_FOOTER_BYTES;
    sealed.bytes[footer_start..footer_end]
        .copy_from_slice(&sealed.footer.to_bytes().expect("footer bytes"));

    let mut file = OpenOptions::new()
        .write(true)
        .open(&prepared.path)
        .expect("open");
    file.seek(SeekFrom::Start(DATA_START as u64)).expect("seek");
    file.write_all(&sealed.bytes).expect("write block");
    file.sync_all().expect("sync");

    let recovered = recover_segment_with_config(
        &prepared.path,
        RecoveryScanConfig {
            max_uncommitted_bytes_resolved: 64 * 1024,
            block_bytes_total_max: 64 * 1024,
            page_size: 4096,
            replay_recovery_scan_bytes_max: 4096,
            replay_index_checkpoint_required: false,
            scan_io_backend: RecoveryScanIoBackend::MmapPrefault,
            startup_scan_window_bytes: 0,
            startup_scan_pipeline_depth: 1,
        },
    )
    .expect("recover");
    assert_eq!(recovered.scan_validated_end, DATA_START as u64);
    assert_eq!(recovered.committed_end_bytes, DATA_START as u64);
}

#[test]
fn startup_pipeline_windows() {
    let config = RecoveryScanConfig {
        max_uncommitted_bytes_resolved: 4096,
        block_bytes_total_max: 4096,
        page_size: 4096,
        replay_recovery_scan_bytes_max: 8192,
        replay_index_checkpoint_required: false,
        scan_io_backend: RecoveryScanIoBackend::MmapPrefault,
        startup_scan_window_bytes: 16384,
        startup_scan_pipeline_depth: 3,
    };
    let resolved = resolve_startup_scan_pipeline(config).expect("resolve startup pipeline");
    assert!(resolved.enabled);
    assert_eq!(resolved.pipeline_depth, 3);
    assert_eq!(resolved.window_bytes, 8192);
    assert_eq!(resolved.page_size, 4096);
    assert_eq!(resolved.window_bytes % 4096, 0);
}

#[test]
fn scan_backend_records_effective_backend_in_audit_trace() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let partition_dir = partition_dir(tmp.path());
    let prepared = prepare_new_segment(
        &partition_dir,
        DcqKind::Candidate,
        1,
        0,
        100,
        2 * 1024 * 1024,
        identity(),
    )
    .expect("prepare");

    let config = RecoveryScanConfig {
        max_uncommitted_bytes_resolved: 4096,
        block_bytes_total_max: 4096,
        page_size: 4096,
        replay_recovery_scan_bytes_max: 8192,
        replay_index_checkpoint_required: false,
        scan_io_backend: RecoveryScanIoBackend::Pread,
        startup_scan_window_bytes: 0,
        startup_scan_pipeline_depth: 1,
    };
    let recovered = recover_segment_with_config(&prepared.path, config).expect("recover");
    assert_eq!(
        recovered.audit_trace.scan_backend_requested,
        RecoveryScanIoBackend::Pread
    );
    #[cfg(target_os = "linux")]
    {
        assert_eq!(
            recovered.audit_trace.scan_backend_effective,
            RecoveryScanIoBackend::Pread
        );
        assert!(recovered.audit_trace.scan_backend_fallback_reason.is_none());
    }
    #[cfg(not(target_os = "linux"))]
    {
        assert_eq!(
            recovered.audit_trace.scan_backend_effective,
            RecoveryScanIoBackend::MmapPrefault
        );
        assert_eq!(
            recovered.audit_trace.scan_backend_fallback_reason,
            Some("backend_unsupported_platform_fallback")
        );
    }
}
