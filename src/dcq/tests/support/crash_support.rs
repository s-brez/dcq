#![allow(dead_code)]

use std::fs::OpenOptions;
use std::io::{Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

use dcq::{
    alias_normalization_profile_id, alias_payload_lineage_id, apply_barrier,
    encode_checkpoint_snapshot, encode_publisher_checkpoint_payload,
    encode_raw_terminal_checkpoint_payload, prepare_new_segment, record_writeback_completed_end,
    seal_homogeneous_block, AppendLimits, AppendRecord, BarrierBackend, BarrierOperation,
    CheckpointEntry, CommitMarker, CommitProgress, DcqIdentity, DcqKind, RecordKind, DATA_START,
    TAILER_ID_PUBLISHER, TAILER_ID_RAW_TERMINAL,
};

pub(crate) struct SegmentFixture {
    pub(crate) path: PathBuf,
    pub(crate) committed_end_bytes: u64,
}

pub(crate) fn default_identity() -> DcqIdentity {
    DcqIdentity::new(
        "node-1",
        "md.EXAMPLE.market",
        alias_payload_lineage_id(b"map-v1"),
        alias_normalization_profile_id(b"norm-v1"),
    )
    .expect("identity")
}

pub(crate) fn prepare_committed_segment(root: &Path) -> SegmentFixture {
    let prepared = prepare_new_segment(
        root,
        DcqKind::Candidate,
        1,
        0,
        1,
        2 * 1024 * 1024,
        default_identity(),
    )
    .expect("prepare segment");

    let sealed = seal_homogeneous_block(
        1,
        1,
        &[AppendRecord {
            kind: RecordKind::NormalizedDbn,
            payload: b"committed".to_vec(),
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
    .expect("seal");

    let committed_end = DATA_START as u64 + sealed.bytes.len() as u64;
    let mut file = OpenOptions::new()
        .write(true)
        .open(&prepared.path)
        .expect("open segment");
    file.seek(SeekFrom::Start(DATA_START as u64)).expect("seek");
    file.write_all(&sealed.bytes).expect("write block");
    file.sync_all().expect("sync");

    let marker = CommitMarker {
        committed_group_id: 1,
        committed_end_bytes: committed_end,
        committed_candidate_seq: 2,
        committed_replay_seq_next: 0,
        last_unit_crc32c: sealed.footer.block_crc32c,
        checkpoint_entry_bytes: 320,
        checkpoint_entry_count: 2,
        checkpoint_snapshot: encode_checkpoint_snapshot(&[
            CheckpointEntry {
                tailer_id: TAILER_ID_PUBLISHER,
                flags: 0,
                epoch: 1,
                seq: 1,
                end_bytes_at_emit: committed_end,
                payload: encode_publisher_checkpoint_payload(1, 2).to_vec(),
            },
            CheckpointEntry {
                tailer_id: TAILER_ID_RAW_TERMINAL,
                flags: 0,
                epoch: 1,
                seq: 1,
                end_bytes_at_emit: committed_end,
                payload: encode_raw_terminal_checkpoint_payload(2).to_vec(),
            },
        ])
        .expect("checkpoint snapshot"),
    };
    record_writeback_completed_end(&prepared.path, marker.committed_end_bytes)
        .expect("record writeback completed-end cursor");
    let progress = CommitProgress::new(0, 0);
    apply_barrier(
        &prepared.path,
        &BarrierOperation {
            marker,
            backend: BarrierBackend::Syscall,
        },
        &progress,
    )
    .expect("apply barrier");

    SegmentFixture {
        path: prepared.path,
        committed_end_bytes: committed_end,
    }
}

pub(crate) fn append_uncommitted_bytes(path: &Path, committed_end_bytes: u64, bytes: &[u8]) {
    let mut file = OpenOptions::new()
        .write(true)
        .open(path)
        .expect("open segment");
    file.seek(SeekFrom::Start(committed_end_bytes))
        .expect("seek uncommitted");
    file.write_all(bytes).expect("write uncommitted");
    file.sync_all().expect("sync");
}
