use dcq::{
    append_manifest_entry, append_manifest_entry_with_grant, read_manifest_entries,
    rebuild_manifest_entries_from_scan, rewrite_manifest_from_scan,
    rewrite_manifest_from_scan_with_grant, standalone_metadata_barrier_grant,
    validate_manifest_same_filesystem, validate_manifest_single_writer_conflict, DcqError,
    ManifestEntry, SegmentInventoryEntry, SegmentState,
};

#[test]
fn manifest_append_and_read_expected() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let path = tmp.path().join("segments.manifest");
    append_manifest_entry(
        &path,
        ManifestEntry {
            file_id: 1,
            segment_gen: 0,
            segment_id: 1 << 16,
            created_ns: 10,
            closed_end_bytes: 100,
        },
    )
    .expect("append1");
    append_manifest_entry(
        &path,
        ManifestEntry {
            file_id: 2,
            segment_gen: 1,
            segment_id: (2 << 16) | 1,
            created_ns: 11,
            closed_end_bytes: 200,
        },
    )
    .expect("append2");
    let entries = read_manifest_entries(&path).expect("read");
    assert_eq!(entries.len(), 2);
    assert_eq!(entries[0].file_id, 1);
    assert_eq!(entries[1].file_id, 2);
}

#[test]
fn manifest_rebuild_from_scan_expected() {
    let scan = vec![
        SegmentInventoryEntry {
            path: "a".into(),
            file_id: 1,
            segment_gen: 0,
            segment_id: 1 << 16,
            segment_state: SegmentState::Prepared,
            created_ns: 1,
            sealed_footer_validated: false,
        },
        SegmentInventoryEntry {
            path: "b".into(),
            file_id: 2,
            segment_gen: 1,
            segment_id: (2 << 16) | 1,
            segment_state: SegmentState::Active,
            created_ns: 2,
            sealed_footer_validated: false,
        },
    ];
    let rebuilt = rebuild_manifest_entries_from_scan(&scan);
    assert_eq!(rebuilt.len(), 2);
    assert_eq!(rebuilt[0].file_id, 1);
    assert_eq!(rebuilt[1].file_id, 2);
}

#[test]
fn manifest_path_same_filesystem_expected() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let manifest_path = tmp.path().join("meta/segments.manifest");
    let segment_dir = tmp.path().join("segments");
    validate_manifest_same_filesystem(&manifest_path, &segment_dir).expect("same fs");
}

#[test]
fn manifest_path_same_fs() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let manifest_path = tmp.path().join("meta/segments.manifest");
    let segment_dir = tmp.path().join("segments");
    validate_manifest_same_filesystem(&manifest_path, &segment_dir).expect("same fs");
}

#[test]
fn manifest_path_parent_required_expected() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let segment_dir = tmp.path().join("segments");
    let err = validate_manifest_same_filesystem(std::path::Path::new(""), &segment_dir)
        .expect_err("empty manifest path must fail");
    assert!(matches!(err, DcqError::InvalidBinary(_)));
}

#[cfg(unix)]
#[test]
fn manifest_path_writable_required_expected() {
    use std::os::unix::fs::PermissionsExt;

    let tmp = tempfile::tempdir().expect("tempdir");
    let ro_dir = tmp.path().join("ro");
    std::fs::create_dir_all(&ro_dir).expect("mkdir");
    let mut permissions = std::fs::metadata(&ro_dir).expect("meta").permissions();
    permissions.set_mode(0o555);
    std::fs::set_permissions(&ro_dir, permissions).expect("chmod");

    let manifest_path = ro_dir.join("segments.manifest");
    let segment_dir = tmp.path().join("segments");
    let err = validate_manifest_same_filesystem(&manifest_path, &segment_dir)
        .expect_err("non-writable manifest path must fail");
    assert!(matches!(err, DcqError::Io(_)));
}

#[test]
fn manifest_invalid_tail_truncated_expected() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let path = tmp.path().join("segments.manifest");
    append_manifest_entry(
        &path,
        ManifestEntry {
            file_id: 1,
            segment_gen: 0,
            segment_id: 1 << 16,
            created_ns: 10,
            closed_end_bytes: 100,
        },
    )
    .expect("append");

    {
        use std::io::Write;
        let mut file = std::fs::OpenOptions::new()
            .append(true)
            .open(&path)
            .expect("open");
        file.write_all(&[0xde, 0xad, 0xbe]).expect("write tail");
        file.sync_data().expect("sync");
    }

    let before = std::fs::metadata(&path).expect("meta before").len();
    let entries = read_manifest_entries(&path).expect("read");
    let after = std::fs::metadata(&path).expect("meta after").len();
    assert_eq!(entries.len(), 1);
    assert!(after < before, "invalid tail must be truncated");
}

#[test]
fn manifest_rewrite_from_scan_expected() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let path = tmp.path().join("segments.manifest");
    let scan = vec![
        SegmentInventoryEntry {
            path: "a".into(),
            file_id: 42,
            segment_gen: 1,
            segment_id: (42 << 16) | 1,
            segment_state: SegmentState::Sealed,
            created_ns: 123,
            sealed_footer_validated: true,
        },
        SegmentInventoryEntry {
            path: "b".into(),
            file_id: 43,
            segment_gen: 2,
            segment_id: (43 << 16) | 2,
            segment_state: SegmentState::Pruned,
            created_ns: 124,
            sealed_footer_validated: false,
        },
    ];
    let rewritten = rewrite_manifest_from_scan(&path, &scan).expect("rewrite");
    assert_eq!(rewritten.len(), 2);
    let read_back = read_manifest_entries(&path).expect("read");
    assert_eq!(read_back, rewritten);
}

#[test]
fn manifest_single_writer_conflict_fail_closed_expected() {
    validate_manifest_single_writer_conflict(false).expect("single writer");
    assert!(validate_manifest_single_writer_conflict(true).is_err());
}

#[test]
fn manifest_requires_matching_metadata_grant_expected() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let path = tmp.path().join("meta-ok/segments.manifest");
    let other = tmp.path().join("meta-other");
    std::fs::create_dir_all(path.parent().expect("parent")).expect("mkdir ok");
    std::fs::create_dir_all(&other).expect("mkdir other");
    let wrong_grant = standalone_metadata_barrier_grant(&other).expect("wrong grant");

    let err = append_manifest_entry_with_grant(
        &path,
        ManifestEntry {
            file_id: 1,
            segment_gen: 0,
            segment_id: 1 << 16,
            created_ns: 10,
            closed_end_bytes: 100,
        },
        &wrong_grant,
    )
    .expect_err("mismatched grant must fail");
    assert!(matches!(err, DcqError::FailClosed(_)));

    let scan = vec![SegmentInventoryEntry {
        path: "a".into(),
        file_id: 1,
        segment_gen: 0,
        segment_id: 1 << 16,
        segment_state: SegmentState::Sealed,
        created_ns: 1,
        sealed_footer_validated: true,
    }];
    let err = rewrite_manifest_from_scan_with_grant(&path, &scan, &wrong_grant)
        .expect_err("mismatched grant must fail");
    assert!(matches!(err, DcqError::FailClosed(_)));
}
