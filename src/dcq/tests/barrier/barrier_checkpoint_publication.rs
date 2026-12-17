use super::*;

#[test]
fn barrier_checkpoint_publication_uses_preencoded_snapshot_bytes_path_expected() {
    let source = [
        read_dcq_src("barrier/apply_prepared_barrier.rs"),
        read_dcq_src("barrier/durability_fence.rs"),
    ]
    .join("\n");
    assert!(
        source.contains("snapshot_tailer_checkpoint_snapshot_bytes_with_required_tailer_ids"),
        "barrier lane must use pre-encoded checkpoint snapshot bytes path"
    );
    assert!(
        source.contains("apply_checkpoint_snapshot_encoding("),
        "barrier lane must patch marker bytes directly from pre-encoded snapshots"
    );
    assert!(
        !source.contains("snapshot_tailer_checkpoint_entries("),
        "barrier lane must avoid entry-vector checkpoint snapshot materialization"
    );
    assert!(
        !source.contains("write_checkpoint_entries("),
        "barrier lane must avoid entry-vector re-encoding during publication"
    );
}
