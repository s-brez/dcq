use std::fs::OpenOptions;
use std::io::{Seek, SeekFrom, Write};

use dcq::{
    alias_normalization_profile_id, alias_payload_lineage_id, apply_barrier,
    apply_barrier_with_required_tailer_ids, classify_recovery_failure, decode_checkpoint_snapshot,
    encode_checkpoint_snapshot, encode_publisher_checkpoint_payload,
    encode_raw_terminal_checkpoint_payload, inspect_segment_read_only_with_config,
    inspect_segment_read_only_with_config_and_cursor_floor, prepare_new_segment,
    read_commit_marker_slots, read_segment_header, record_writeback_completed_end, recover_segment,
    recover_segment_with_config, recover_segment_with_config_and_required_tailer_ids,
    register_tailer_checkpoint_state, register_tailer_checkpoint_state_with_allowed_tailer_ids,
    resolve_external_side_effect_boundary, resolve_mmap_shared_async_committed_boundary,
    seal_homogeneous_block, AppendLimits, AppendRecord, AppendRecordMetadata, BarrierBackend,
    BarrierOperation, CheckpointEntry, CommitMarker, CommitProgress, CorruptionClass, DcqIdentity,
    DcqKind, RecordKind, RecoveryCursorFloor, RecoveryReplaySeed, RecoveryScanConfig,
    RecoveryScanIoBackend, SegmentFooter, SegmentHeader, SegmentHeaderInput, SegmentState,
    BLOCK_HEADER_BYTES, COMMIT_MARKER_SLOT_BYTES, DATA_START, SEGMENT_HEADER_BYTES,
    TAILER_ID_PUBLISHER, TAILER_ID_RAW_TERMINAL,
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

fn valid_normalized_dbn_payload(ts_event_ns: u64) -> Vec<u8> {
    let len = 48usize;
    let mut record = vec![0u8; len];
    record[0] = (len / 4) as u8;
    record[1] = 0x00;
    record[2..4].copy_from_slice(&7u16.to_le_bytes());
    record[4..8].copy_from_slice(&42u32.to_le_bytes());
    record[8..16].copy_from_slice(&ts_event_ns.to_le_bytes());
    record
}

fn permissive_recovery_config() -> RecoveryScanConfig {
    RecoveryScanConfig {
        replay_index_checkpoint_required: false,
        scan_io_backend: RecoveryScanIoBackend::MmapPrefault,
        ..RecoveryScanConfig::default()
    }
}

fn apply_syscall_barrier_with_writeback(
    segment_path: &std::path::Path,
    marker: CommitMarker,
    progress: &CommitProgress,
    label: &str,
) {
    publish_required_checkpoint_states(segment_path, &marker);
    record_writeback_completed_end(segment_path, marker.committed_end_bytes)
        .expect("record writeback completion");
    apply_barrier(
        segment_path,
        &BarrierOperation {
            marker,
            backend: BarrierBackend::Syscall,
        },
        progress,
    )
    .expect(label);
}

fn publish_required_checkpoint_states(segment_path: &std::path::Path, marker: &CommitMarker) {
    let epoch = marker.committed_group_id.max(1);
    let seq = marker.committed_group_id.max(1);
    let publisher =
        register_tailer_checkpoint_state(segment_path, TAILER_ID_PUBLISHER).expect("publisher");
    let raw = register_tailer_checkpoint_state(segment_path, TAILER_ID_RAW_TERMINAL).expect("raw");
    publisher
        .publish(
            epoch,
            seq,
            marker.committed_end_bytes,
            &encode_publisher_checkpoint_payload(1, marker.committed_candidate_seq),
        )
        .expect("publish publisher");
    raw.publish(
        epoch,
        seq,
        marker.committed_end_bytes,
        &encode_raw_terminal_checkpoint_payload(marker.committed_candidate_seq),
    )
    .expect("publish raw");
}

fn overwrite_marker_slot(segment_path: &std::path::Path, marker: &CommitMarker) {
    let marker_bytes = marker.to_bytes().expect("marker bytes");
    let slot_offset = SEGMENT_HEADER_BYTES as u64
        + (marker.slot_index() as u64 * COMMIT_MARKER_SLOT_BYTES as u64);
    let mut file = OpenOptions::new()
        .write(true)
        .open(segment_path)
        .expect("open marker slot");
    file.seek(SeekFrom::Start(slot_offset))
        .expect("seek marker slot");
    file.write_all(&marker_bytes).expect("write marker slot");
    file.sync_all().expect("sync marker slot");
}
#[path = "recovery/classify_recovery_failure.rs"]
mod classify_recovery_failure;
#[path = "recovery/external_side_effect.rs"]
mod external_side_effect;
#[path = "recovery/mmap_shared_async.rs"]
mod mmap_shared_async;
#[path = "recovery/recover_sealed_segment.rs"]
mod recover_sealed_segment;
#[path = "recovery/recover_segment_block_limit.rs"]
mod recover_segment_block_limit;
#[path = "recovery/recover_segment_candidate.rs"]
mod recover_segment_candidate;
#[path = "recovery/recover_segment_from.rs"]
mod recover_segment_from;
#[path = "recovery/recover_segment_invalid.rs"]
mod recover_segment_invalid;
#[path = "recovery/recover_segment_profile.rs"]
mod recover_segment_profile;
#[path = "recovery/recover_segment_replay.rs"]
mod recover_segment_replay;
#[path = "recovery/recover_segment_required.rs"]
mod recover_segment_required;
#[path = "recovery/recover_segment_tail.rs"]
mod recover_segment_tail;
#[path = "recovery/recover_segment_torn.rs"]
mod recover_segment_torn;
