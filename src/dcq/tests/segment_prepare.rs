use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use dcq::incident::{ClosedAuthority, FailureResponseClass};
use dcq::{
    alias_normalization_profile_id, alias_payload_lineage_id, decode_incident_ledger_entry,
    prepare_new_segment, prepare_new_segment_batch_with_barrier, prepare_new_segment_with_barrier,
    read_ledger_entries, standalone_metadata_barrier_grant, CommitMarker, DcqError, DcqIdentity,
    DcqKind, IncidentLedgerReason, MetadataBarrier, MetadataBarrierGrant,
    PrepareSegmentBatchPolicy, PrepareSegmentRequest, SegmentHeader, COMMIT_MARKER_SLOT_BYTES,
    DATA_START, SEGMENT_HEADER_BYTES,
};

#[derive(Clone, Default)]
struct CountingBarrier {
    calls: Arc<AtomicU64>,
}

impl MetadataBarrier for CountingBarrier {
    fn flush_parent_dir(
        &self,
        _partition_dir: &Path,
        _grant: &MetadataBarrierGrant,
    ) -> dcq::Result<()> {
        self.calls.fetch_add(1, Ordering::Relaxed);
        Ok(())
    }
}

#[derive(Clone, Default)]
struct FailingBarrier;

impl MetadataBarrier for FailingBarrier {
    fn flush_parent_dir(
        &self,
        _partition_dir: &Path,
        _grant: &MetadataBarrierGrant,
    ) -> dcq::Result<()> {
        Err(DcqError::Io(std::io::Error::other(
            "forced dir fsync failure",
        )))
    }
}

#[test]
fn prepare_new_segment_sequence_expected() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let partition_dir = tmp.path().join("node-1/candidate/md.EXAMPLE.market/mv2-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/nv2-bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb");
    let identity = DcqIdentity::new(
        "node-1",
        "md.EXAMPLE.market",
        alias_payload_lineage_id(b"map-v1"),
        alias_normalization_profile_id(b"norm-v1"),
    )
    .expect("identity");

    let prepared = prepare_new_segment(
        &partition_dir,
        DcqKind::Candidate,
        0x2a,
        0,
        42,
        2 * 1024 * 1024,
        identity,
    )
    .expect("prepare");

    let metadata = std::fs::metadata(&prepared.path).expect("metadata");
    assert_eq!(metadata.len(), 2 * 1024 * 1024);

    let mut f = File::open(&prepared.path).expect("open");
    let mut header_bytes = [0u8; SEGMENT_HEADER_BYTES];
    f.read_exact(&mut header_bytes).expect("header read");
    let parsed = SegmentHeader::from_bytes(&header_bytes).expect("header parse");
    assert_eq!(parsed, prepared.header);
    assert_eq!(parsed.committed_end_bytes, DATA_START as u64);

    let mut marker0 = [0u8; COMMIT_MARKER_SLOT_BYTES];
    f.seek(SeekFrom::Start(SEGMENT_HEADER_BYTES as u64))
        .expect("seek marker0");
    f.read_exact(&mut marker0).expect("marker0 read");
    let parsed_marker = CommitMarker::from_bytes(&marker0).expect("marker0 parse");
    assert_eq!(parsed_marker, CommitMarker::empty());

    let mut marker1 = [0u8; COMMIT_MARKER_SLOT_BYTES];
    f.seek(SeekFrom::Start(
        (SEGMENT_HEADER_BYTES + COMMIT_MARKER_SLOT_BYTES) as u64,
    ))
    .expect("seek marker1");
    f.read_exact(&mut marker1).expect("marker1 read");
    assert!(marker1.iter().all(|b| *b == 0));
}

#[test]
fn prepare_new_segment_never_replaces_published_path() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let partition_dir = tmp.path().join(
        "node-1/raw/md.EXAMPLE.market/mv2-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/nv2-bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
    );
    let identity = DcqIdentity::new(
        "node-1",
        "md.EXAMPLE.market",
        alias_payload_lineage_id(b"map-v1"),
        alias_normalization_profile_id(b"norm-v1"),
    )
    .expect("identity");
    let prepared = prepare_new_segment(
        &partition_dir,
        DcqKind::Raw,
        7,
        0,
        42,
        2 * 1024 * 1024,
        identity.clone(),
    )
    .expect("first prepare");
    let mut header_before = [0_u8; SEGMENT_HEADER_BYTES];
    File::open(&prepared.path)
        .expect("open published segment")
        .read_exact(&mut header_before)
        .expect("read published header");

    prepare_new_segment(
        &partition_dir,
        DcqKind::Raw,
        7,
        0,
        43,
        2 * 1024 * 1024,
        identity,
    )
    .expect_err("published immutable name must not be replaced");

    let mut header_after = [0_u8; SEGMENT_HEADER_BYTES];
    File::open(&prepared.path)
        .expect("reopen published segment")
        .read_exact(&mut header_after)
        .expect("reread published header");
    assert_eq!(header_after, header_before);
    assert!(!partition_dir.join(".seg.prepare.000000000007").exists());
}

#[test]
fn dir_fsync_scheduled_expected() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let partition_dir = tmp.path().join(
        "node-1/candidate/md.EXAMPLE.market/mv2-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/nv2-bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
    );
    let identity = DcqIdentity::new(
        "node-1",
        "md.EXAMPLE.market",
        alias_payload_lineage_id(b"map-v1"),
        alias_normalization_profile_id(b"norm-v1"),
    )
    .expect("identity");
    let barrier = CountingBarrier::default();
    let calls = barrier.calls.clone();
    let metadata_grant = standalone_metadata_barrier_grant(&partition_dir).expect("grant");

    let _prepared = prepare_new_segment_with_barrier(
        &partition_dir,
        PrepareSegmentRequest {
            dcq_kind: DcqKind::Candidate,
            file_id: 0x2b,
            segment_gen: 0,
            created_ns: 42,
            capacity_bytes: 2 * 1024 * 1024,
            identity,
        },
        &barrier,
        &metadata_grant,
    )
    .expect("prepare");

    assert_eq!(calls.load(Ordering::Relaxed), 1);
}

#[test]
fn dir_fsync_rejects_append_or_barrier_lane_thread_expected() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let partition_dir = tmp.path().join(
        "node-1/candidate/md.EXAMPLE.market/mv2-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/nv2-bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
    );
    let wrong_partition_dir = tmp.path().join(
        "node-1/candidate/md.EXAMPLE.market/mv2-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/nv2-cccccccccccccccccccccccccccccccc",
    );
    std::fs::create_dir_all(&wrong_partition_dir).expect("mkdir wrong");
    let wrong_grant = standalone_metadata_barrier_grant(&wrong_partition_dir).expect("grant");
    let identity = DcqIdentity::new(
        "node-1",
        "md.EXAMPLE.market",
        alias_payload_lineage_id(b"map-v1"),
        alias_normalization_profile_id(b"norm-v1"),
    )
    .expect("identity");
    let err = prepare_new_segment_with_barrier(
        &partition_dir,
        PrepareSegmentRequest {
            dcq_kind: DcqKind::Candidate,
            file_id: 0x2d,
            segment_gen: 0,
            created_ns: 42,
            capacity_bytes: 2 * 1024 * 1024,
            identity,
        },
        &CountingBarrier::default(),
        &wrong_grant,
    )
    .expect_err("mismatched metadata grant must fail");
    assert!(matches!(err, dcq::DcqError::FailClosed(_)));
}

#[test]
fn dir_fsync_failure_records_ledger_and_hard_stop_expected() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let partition_dir = tmp.path().join(
        "node-1/candidate/md.EXAMPLE.market/mv2-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/nv2-bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
    );
    let identity = DcqIdentity::new(
        "node-1",
        "md.EXAMPLE.market",
        alias_payload_lineage_id(b"map-v1"),
        alias_normalization_profile_id(b"norm-v1"),
    )
    .expect("identity");
    let metadata_grant = standalone_metadata_barrier_grant(&partition_dir).expect("grant");

    let err = prepare_new_segment_with_barrier(
        &partition_dir,
        PrepareSegmentRequest {
            dcq_kind: DcqKind::Candidate,
            file_id: 0x2e,
            segment_gen: 0,
            created_ns: 42,
            capacity_bytes: 2 * 1024 * 1024,
            identity,
        },
        &FailingBarrier,
        &metadata_grant,
    )
    .expect_err("dir fsync failure must hard-stop");
    assert!(matches!(err, DcqError::HardStop(_)));

    let ledger_path = partition_dir.join("ledger.log");
    let entries = read_ledger_entries(&ledger_path).expect("ledger read");
    assert_eq!(entries.len(), 1);
    let incident = decode_incident_ledger_entry(&entries[0]).expect("decode incident");
    assert_eq!(incident.reason, IncidentLedgerReason::FsyncFail);
    assert_eq!(
        incident.response_class,
        FailureResponseClass::IsolateScopeHardStop
    );
    assert_eq!(incident.closed_authority, ClosedAuthority::PartitionWriter);
    assert_eq!(incident.detail, "INV:SEGMENT_PREP_DIR_FSYNC");
}

#[test]
fn prepare_k_batch_single_directory_flush_expected() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let partition_dir = tmp.path().join(
        "node-1/candidate/md.EXAMPLE.market/mv2-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/nv2-bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
    );
    let identity = DcqIdentity::new(
        "node-1",
        "md.EXAMPLE.market",
        alias_payload_lineage_id(b"map-v1"),
        alias_normalization_profile_id(b"norm-v1"),
    )
    .expect("identity");
    let barrier = CountingBarrier::default();
    let calls = barrier.calls.clone();
    let metadata_grant = standalone_metadata_barrier_grant(&partition_dir).expect("grant");

    let requests = vec![
        PrepareSegmentRequest {
            dcq_kind: DcqKind::Candidate,
            file_id: 0x41,
            segment_gen: 0,
            created_ns: 100,
            capacity_bytes: 2 * 1024 * 1024,
            identity: identity.clone(),
        },
        PrepareSegmentRequest {
            dcq_kind: DcqKind::Candidate,
            file_id: 0x42,
            segment_gen: 0,
            created_ns: 101,
            capacity_bytes: 2 * 1024 * 1024,
            identity: identity.clone(),
        },
        PrepareSegmentRequest {
            dcq_kind: DcqKind::Candidate,
            file_id: 0x43,
            segment_gen: 0,
            created_ns: 102,
            capacity_bytes: 2 * 1024 * 1024,
            identity,
        },
    ];
    let prepared = prepare_new_segment_batch_with_barrier(
        &partition_dir,
        &requests,
        PrepareSegmentBatchPolicy {
            fixed_batch_size_k: 3,
            prepared_segments_max: 8,
        },
        &barrier,
        &metadata_grant,
    )
    .expect("prepare batch");

    assert_eq!(prepared.len(), 3);
    assert_eq!(calls.load(Ordering::Relaxed), 1);
}

#[test]
fn prepare_k_batch_policy_validation_expected() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let partition_dir = tmp.path().join(
        "node-1/candidate/md.EXAMPLE.market/mv2-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/nv2-bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
    );
    let identity = DcqIdentity::new(
        "node-1",
        "md.EXAMPLE.market",
        alias_payload_lineage_id(b"map-v1"),
        alias_normalization_profile_id(b"norm-v1"),
    )
    .expect("identity");
    let metadata_grant = standalone_metadata_barrier_grant(&partition_dir).expect("grant");
    let requests = vec![
        PrepareSegmentRequest {
            dcq_kind: DcqKind::Candidate,
            file_id: 0x51,
            segment_gen: 0,
            created_ns: 42,
            capacity_bytes: 2 * 1024 * 1024,
            identity: identity.clone(),
        },
        PrepareSegmentRequest {
            dcq_kind: DcqKind::Candidate,
            file_id: 0x52,
            segment_gen: 0,
            created_ns: 43,
            capacity_bytes: 2 * 1024 * 1024,
            identity,
        },
    ];

    let err = prepare_new_segment_batch_with_barrier(
        &partition_dir,
        &requests,
        PrepareSegmentBatchPolicy {
            fixed_batch_size_k: 3,
            prepared_segments_max: 8,
        },
        &CountingBarrier::default(),
        &metadata_grant,
    )
    .expect_err("batch must contain exactly K requests");
    assert!(matches!(err, DcqError::InvalidFormat(_, _)));
}

#[cfg(windows)]
#[test]
fn dir_flush_windows_expected() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let partition_dir = tmp.path().join(
        "node-1/candidate/md.EXAMPLE.market/mv2-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/nv2-bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
    );
    let identity = DcqIdentity::new(
        "node-1",
        "md.EXAMPLE.market",
        alias_payload_lineage_id(b"map-v1"),
        alias_normalization_profile_id(b"norm-v1"),
    )
    .expect("identity");

    let _prepared = prepare_new_segment(
        &partition_dir,
        DcqKind::Candidate,
        0x2c,
        0,
        42,
        2 * 1024 * 1024,
        identity,
    )
    .expect("prepare");
}
