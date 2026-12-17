use dcq::{
    read_manifest_entries, rewrite_manifest_from_scan, rewrite_manifest_from_scan_with_grant,
    standalone_metadata_barrier_grant, SegmentInventoryEntry, SegmentState,
};

#[test]
fn manifest_rewrite_and_recover_prefix() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let path = tmp.path().join("segments.manifest");
    let scan = vec![SegmentInventoryEntry {
        path: "seg.000000000001".into(),
        file_id: 1,
        segment_gen: 0,
        segment_id: 1 << 16,
        segment_state: SegmentState::Sealed,
        created_ns: 1,
        sealed_footer_validated: true,
    }];

    rewrite_manifest_from_scan(&path, &scan).expect("rewrite");

    {
        use std::io::Write;
        let mut file = std::fs::OpenOptions::new()
            .append(true)
            .open(&path)
            .expect("open");
        file.write_all(&[1, 2, 3, 4, 5]).expect("append");
        file.sync_data().expect("sync");
    }

    let entries = read_manifest_entries(&path).expect("read + truncate invalid tail");
    assert_eq!(entries.len(), 1);
}

#[test]
fn manifest_rewrite_requires_matching_metadata_grant_expected() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let path = tmp.path().join("meta/segments.manifest");
    let wrong = tmp.path().join("other");
    std::fs::create_dir_all(path.parent().expect("parent")).expect("mkdir meta");
    std::fs::create_dir_all(&wrong).expect("mkdir other");
    let wrong_grant = standalone_metadata_barrier_grant(&wrong).expect("grant");
    let scan = vec![SegmentInventoryEntry {
        path: "seg.000000000001".into(),
        file_id: 1,
        segment_gen: 0,
        segment_id: 1 << 16,
        segment_state: SegmentState::Sealed,
        created_ns: 1,
        sealed_footer_validated: true,
    }];

    let err = rewrite_manifest_from_scan_with_grant(&path, &scan, &wrong_grant)
        .expect_err("mismatched grant must fail");
    assert!(matches!(err, dcq::DcqError::FailClosed(_)));
}
