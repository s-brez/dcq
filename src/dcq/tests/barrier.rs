use std::fs::{File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use dcq::{
    alias_normalization_profile_id, alias_payload_lineage_id, append_ledger_entry, apply_barrier,
    apply_barrier_with_registered_tailer_states, apply_barrier_with_required_tailer_ids,
    decode_checkpoint_snapshot, decode_publisher_checkpoint_payload,
    decode_raw_terminal_checkpoint_payload, encode_publisher_checkpoint_payload,
    encode_raw_terminal_checkpoint_payload, prepare_new_segment, read_commit_marker_slots,
    read_ledger_entries, record_writeback_completed_end, register_tailer_checkpoint_state,
    register_tailer_checkpoint_state_with_allowed_tailer_ids, resolve_barrier_backend,
    BarrierBackend, BarrierBackendConfig, BarrierOperation, CommitMarker, CommitProgress, DcqError,
    DcqIdentity, DcqKind, SegmentHeader, SegmentHeaderInput, SegmentState,
    COMMIT_MARKER_SLOT_BYTES, SEGMENT_HEADER_BYTES, TAILER_ID_PUBLISHER, TAILER_ID_RAW_TERMINAL,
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

fn read_dcq_src(relative_path: &str) -> String {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("src")
        .join(relative_path);
    std::fs::read_to_string(&path).unwrap_or_else(|err| panic!("read {}: {err}", path.display()))
}
#[path = "barrier/apply_barrier_cross.rs"]
mod apply_barrier_cross;
#[path = "barrier/apply_barrier_io.rs"]
mod apply_barrier_io;
#[path = "barrier/apply_barrier_missing.rs"]
mod apply_barrier_missing;
#[path = "barrier/apply_barrier_profile.rs"]
mod apply_barrier_profile;
#[path = "barrier/apply_barrier_registered.rs"]
mod apply_barrier_registered;
#[path = "barrier/apply_barrier_rejects.rs"]
mod apply_barrier_rejects;
#[path = "barrier/apply_barrier_requires.rs"]
mod apply_barrier_requires;
#[path = "barrier/apply_barrier_snapshot.rs"]
mod apply_barrier_snapshot;
#[path = "barrier/apply_barrier_updates.rs"]
mod apply_barrier_updates;
#[path = "barrier/barrier_checkpoint_publication.rs"]
mod barrier_checkpoint_publication;
#[path = "barrier/commit_progress_snapshot.rs"]
mod commit_progress_snapshot;
#[path = "barrier/ledger_entry_framing.rs"]
mod ledger_entry_framing;
#[path = "barrier/linux_sync_file.rs"]
mod linux_sync_file;
#[path = "barrier/resolve_barrier_backend.rs"]
mod resolve_barrier_backend;
#[path = "barrier/writeback_completed_end.rs"]
mod writeback_completed_end;
#[path = "barrier/writeback_registry_generation.rs"]
mod writeback_registry_generation;
