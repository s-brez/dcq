#![cfg(feature = "failpoints")]

use std::fs::{create_dir_all, OpenOptions};
use std::io::Write;
use std::path::PathBuf;

use dcq::{
    alias_normalization_profile_id, alias_payload_lineage_id, append_manifest_entry,
    append_replay_candidate_index_entry, append_scrub_ledger_entry, apply_barrier,
    classify_recovery_failure, encode_checkpoint_snapshot, format_segment_file_name,
    prepare_new_segment, quarantine_pruning_enabled_v1, recover_segment, seal_homogeneous_block,
    validate_partition_metadata_namespace, AppendLimits, AppendRecord, BarrierBackend,
    BarrierOperation, CommitMarker, CommitProgress, CorruptionClass, DcqError, DcqIdentity,
    DcqKind, ManifestEntry, RecordKind, ReplayCandidateIndexEntry, ScrubLedgerEntry,
    TailerCommitted, DATA_START,
};

#[path = "support/crash_support.rs"]
mod crash_support;

const CRASH_POINTS: [&str; 20] = [
    "CP-001", "CP-002", "CP-003", "CP-004", "CP-005", "CP-006", "CP-007", "CP-008", "CP-009",
    "CP-010", "CP-011", "CP-012", "CP-013", "CP-014", "CP-015", "CP-016", "CP-017", "CP-018",
    "CP-019", "CP-020",
];

fn artifact_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/crash_artifacts")
}

fn default_identity() -> DcqIdentity {
    DcqIdentity::new(
        "node-1",
        "md.EXAMPLE.market",
        alias_payload_lineage_id(b"map-v1"),
        alias_normalization_profile_id(b"norm-v1"),
    )
    .expect("identity")
}

fn marker(committed_group_id: u64, committed_end_bytes: u64) -> CommitMarker {
    CommitMarker {
        committed_group_id,
        committed_end_bytes,
        committed_candidate_seq: committed_group_id,
        committed_replay_seq_next: committed_group_id,
        last_unit_crc32c: 1,
        checkpoint_entry_bytes: 320,
        checkpoint_entry_count: 0,
        checkpoint_snapshot: Vec::new(),
    }
}

fn with_failpoint<T>(name: &'static str, run: impl FnOnce() -> T) -> T {
    fail::cfg(name, "return").expect("configure failpoint");
    let out = run();
    fail::remove(name);
    out
}

fn execute_crash_point(crash_point: &'static str) -> String {
    match crash_point {
        "CP-001" => {
            let err = with_failpoint(crash_point, || marker(1, DATA_START as u64 + 64).to_bytes())
                .expect_err("CP-001 must fail before marker CRC");
            assert!(matches!(err, DcqError::HardStop(_)));
            "marker before crc rejected".to_string()
        }
        "CP-002" => {
            let err = with_failpoint(crash_point, || marker(2, DATA_START as u64 + 64).to_bytes())
                .expect_err("CP-002 must fail after marker CRC before barrier");
            assert!(matches!(err, DcqError::HardStop(_)));
            "marker after crc before barrier rejected".to_string()
        }
        "CP-003" | "CP-004" | "CP-011" | "CP-012" | "CP-014" | "CP-018" => {
            let temp = tempfile::tempdir().expect("tempdir");
            let fixture = crash_support::prepare_committed_segment(temp.path());
            let progress = CommitProgress::new(0, DATA_START as u64);
            let err = with_failpoint(crash_point, || {
                apply_barrier(
                    &fixture.path,
                    &BarrierOperation {
                        marker: marker(4, fixture.committed_end_bytes),
                        backend: BarrierBackend::Syscall,
                    },
                    &progress,
                )
            })
            .expect_err("barrier failpoint must hard-stop");
            assert!(matches!(err, DcqError::HardStop(_)));
            format!("barrier failpoint {crash_point} triggered")
        }
        "CP-005" | "CP-006" | "CP-007" => {
            let temp = tempfile::tempdir().expect("tempdir");
            let partition_dir = temp.path().join("partition");
            let err = with_failpoint(crash_point, || {
                prepare_new_segment(
                    &partition_dir,
                    DcqKind::Candidate,
                    1,
                    0,
                    1,
                    2 * 1024 * 1024,
                    default_identity(),
                )
            })
            .expect_err("segment prepare failpoint must hard-stop");
            assert!(matches!(err, DcqError::HardStop(_)));
            let final_path = partition_dir.join(format_segment_file_name(1).expect("file name"));
            let staging_path = partition_dir.join(".seg.prepare.000000000001");
            assert!(!final_path.exists());
            assert!(staging_path.exists());
            validate_partition_metadata_namespace(&partition_dir, true, true, true, true)
                .expect("typed unpublished staging residue is admissible");
            let prepared = prepare_new_segment(
                &partition_dir,
                DcqKind::Candidate,
                1,
                0,
                1,
                2 * 1024 * 1024,
                default_identity(),
            )
            .expect("retry removes unpublished residue and publishes exact final");
            assert_eq!(prepared.path, final_path);
            assert!(!staging_path.exists());
            format!("segment prepare failpoint {crash_point} triggered")
        }
        "CP-008" | "CP-009" | "CP-017" => {
            let err = with_failpoint(crash_point, || {
                seal_homogeneous_block(
                    1,
                    1,
                    &[AppendRecord {
                        kind: RecordKind::NormalizedDbn,
                        payload: b"payload".to_vec(),
                        metadata: Some(Default::default()),
                    }],
                    AppendLimits {
                        max_record_bytes: 1024,
                        max_raw_record_bytes: 1024,
                        records_bytes_max: 8192,
                        block_bytes_total_max: 65536,
                        require_single_pass_crc32c: true,
                        page_size: 0,
                    },
                )
            })
            .expect_err("append failpoint must hard-stop");
            assert!(matches!(err, DcqError::HardStop(_)));
            format!("append failpoint {crash_point} triggered")
        }
        "CP-010" => {
            let err = with_failpoint(crash_point, || {
                encode_checkpoint_snapshot(&[dcq::CheckpointEntry {
                    tailer_id: 1,
                    flags: 0,
                    epoch: 1,
                    seq: 1,
                    end_bytes_at_emit: 64,
                    payload: b"checkpoint".to_vec(),
                }])
            })
            .expect_err("checkpoint failpoint must hard-stop");
            assert!(matches!(err, DcqError::HardStop(_)));
            "checkpoint snapshot before crc rejected".to_string()
        }
        "CP-013" => {
            let temp = tempfile::tempdir().expect("tempdir");
            let path = temp.path().join("segments.manifest");
            let err = with_failpoint(crash_point, || {
                append_manifest_entry(
                    &path,
                    ManifestEntry {
                        file_id: 1,
                        segment_gen: 0,
                        segment_id: 1 << 16,
                        created_ns: 1,
                        closed_end_bytes: 64,
                    },
                )
            })
            .expect_err("manifest failpoint must hard-stop");
            assert!(matches!(err, DcqError::HardStop(_)));
            "manifest rotation before directory fsync rejected".to_string()
        }
        "CP-015" => {
            let temp = tempfile::tempdir().expect("tempdir");
            let path = temp.path().join("replay_candidate_index.v1.log");
            let err = with_failpoint(crash_point, || {
                append_replay_candidate_index_entry(
                    &path,
                    ReplayCandidateIndexEntry {
                        entry_version: 1,
                        file_id: 1,
                        segment_gen: 0,
                        segment_id: 1,
                        candidate_seq_start: 0,
                        candidate_seq_end: 1,
                        replay_seq_end: 1,
                        sealed_end_bytes: 64,
                        created_ns: 1,
                        finalized_ns: 2,
                        flags: 1,
                    },
                )
            })
            .expect_err("prune transition failpoint must hard-stop");
            assert!(matches!(err, DcqError::HardStop(_)));
            assert!(!quarantine_pruning_enabled_v1());
            "prune transition before barrier rejected".to_string()
        }
        "CP-016" => {
            let temp = tempfile::tempdir().expect("tempdir");
            let fixture = crash_support::prepare_committed_segment(temp.path());
            let err = with_failpoint(crash_point, || recover_segment(&fixture.path))
                .expect_err("recovery failpoint must hard-stop");
            assert!(matches!(err, DcqError::HardStop(_)));
            "recovery scan committed-byte fault hard-stop".to_string()
        }
        "CP-019" => {
            let temp = tempfile::tempdir().expect("tempdir");
            let path = temp.path().join("scrub_ledger.log");
            let err = with_failpoint(crash_point, || {
                append_scrub_ledger_entry(
                    &path,
                    ScrubLedgerEntry {
                        segment_id: 1,
                        segment_gen: 0,
                        bytes_committed: 4096,
                        scrub_completed_ns: 1,
                    },
                )
            })
            .expect_err("scrub failpoint must hard-stop");
            assert!(matches!(err, DcqError::HardStop(_)));
            "scrub lane committed-byte fault hard-stop".to_string()
        }
        "CP-020" => {
            let temp = tempfile::tempdir().expect("tempdir");
            let fixture = crash_support::prepare_committed_segment(temp.path());
            let mut tailer = TailerCommitted::new(&fixture.path);
            let err = with_failpoint(crash_point, || {
                tailer.next_committed_block(fixture.committed_end_bytes)
            })
            .expect_err("publisher tailer failpoint must hard-stop");
            assert!(matches!(err, DcqError::HardStop(_)));
            "publisher tailer committed-byte fault hard-stop".to_string()
        }
        _ => unreachable!("unknown crash point"),
    }
}

#[test]
#[ignore]
fn crash_point_matrix_failpoint_injection_expected() {
    let _scenario = fail::FailScenario::setup();
    create_dir_all(artifact_dir()).expect("artifact dir");

    for crash_point in CRASH_POINTS {
        let summary = execute_crash_point(crash_point);
        let mut artifact = OpenOptions::new()
            .create(true)
            .truncate(true)
            .write(true)
            .open(artifact_dir().join(format!("{crash_point}.log")))
            .expect("artifact open");
        writeln!(artifact, "{crash_point}: pass {summary}").expect("artifact write");
    }
}

#[test]
#[ignore]
fn corruption_classification_boundaries_expected() {
    assert_eq!(
        classify_recovery_failure(10, 20),
        CorruptionClass::CorruptCommitted
    );
    assert_eq!(
        classify_recovery_failure(20, 20),
        CorruptionClass::TailIncomplete
    );
    assert_eq!(
        classify_recovery_failure(21, 20),
        CorruptionClass::TailUncommitted
    );
}
