use dcq::{
    alias_normalization_profile_id, alias_payload_lineage_id, pin_commit_marker_pages,
    prepare_new_segment, read_commit_marker_slots, validate_marker_dirty_startup_self_test,
    validate_marker_pages_dirtied, verify_marker_read_only_enforced, CommitMarker, DcqIdentity,
    DcqKind, SEGMENT_HEADER_BYTES,
};
use std::fs::OpenOptions;
use std::io::{Seek, SeekFrom, Write};
use std::path::Path;

fn identity() -> DcqIdentity {
    DcqIdentity::new(
        "node-1",
        "md.EXAMPLE.market",
        alias_payload_lineage_id(b"map-v1"),
        alias_normalization_profile_id(b"norm-v1"),
    )
    .expect("identity")
}

#[test]
fn read_commit_marker_slots_empty_prepare_expected() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let prepared = prepare_new_segment(
        tmp.path(),
        DcqKind::Candidate,
        1,
        0,
        123,
        2 * 1024 * 1024,
        identity(),
    )
    .expect("prepare");
    let slots = read_commit_marker_slots(&prepared.path).expect("slots");
    assert_eq!(slots.slot0, CommitMarker::empty());
    assert!(slots.slot0_parse_ok);
    assert!(slots.slot1_parse_ok);
}

#[test]
fn read_commit_marker_slots_torn_slot_non_fatal_expected() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let prepared = prepare_new_segment(
        tmp.path(),
        DcqKind::Candidate,
        9,
        0,
        123,
        2 * 1024 * 1024,
        identity(),
    )
    .expect("prepare");

    let mut file = OpenOptions::new()
        .write(true)
        .open(&prepared.path)
        .expect("open");
    file.seek(SeekFrom::Start(SEGMENT_HEADER_BYTES as u64))
        .expect("seek");
    file.write_all(&[0xAA, 0xBB, 0xCC, 0xDD]).expect("write");
    file.sync_all().expect("sync");

    let slots = read_commit_marker_slots(&prepared.path).expect("slots");
    assert!(!slots.slot0_parse_ok);
    assert_eq!(slots.slot0, CommitMarker::empty());
    assert!(slots.slot1_parse_ok);
}

#[test]
fn verify_marker_read_only_enforced_expected() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let prepared = prepare_new_segment(
        tmp.path(),
        DcqKind::Candidate,
        2,
        0,
        123,
        2 * 1024 * 1024,
        identity(),
    )
    .expect("prepare");
    verify_marker_read_only_enforced(&prepared.path).expect("read only enforced");
}

#[test]
fn pin_commit_marker_pages_certified_platform_gate_expected() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let prepared = prepare_new_segment(
        tmp.path(),
        DcqKind::Candidate,
        3,
        0,
        123,
        2 * 1024 * 1024,
        identity(),
    )
    .expect("prepare");
    #[cfg(any(unix, windows))]
    let _pin =
        pin_commit_marker_pages(true, &prepared.path).expect("certified pinning capability gate");
    #[cfg(not(any(unix, windows)))]
    assert!(pin_commit_marker_pages(true, &prepared.path).is_err());
    let _uncertified = pin_commit_marker_pages(false, &prepared.path).expect("non-certified path");
}

#[test]
fn validate_marker_pages_dirtied_exactly_one_expected() {
    validate_marker_pages_dirtied(1).expect("valid");
    assert!(validate_marker_pages_dirtied(0).is_err());
    assert!(validate_marker_pages_dirtied(2).is_err());
}

#[test]
fn validate_marker_dirty_startup_self_test_certified_expected() {
    validate_marker_dirty_startup_self_test(false).expect("non-certified bypass");
    validate_marker_dirty_startup_self_test(true).expect("certified startup self-test");
}

#[test]
fn marker_unsafe_blocks_have_explicit_safety_contracts_expected() {
    let marker_path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("src")
        .join("marker.rs");
    let source = std::fs::read_to_string(&marker_path).expect("read marker source");
    let lines: Vec<&str> = source.lines().collect();
    let mut missing = Vec::new();

    for (idx, line) in lines.iter().enumerate() {
        if line.contains("unsafe {") {
            let has_safety =
                (1..=3).any(|back| idx >= back && lines[idx - back].contains("SAFETY:"));
            if !has_safety {
                missing.push(idx + 1);
            }
        }
    }

    assert!(
        missing.is_empty(),
        "marker unsafe blocks missing explicit SAFETY contracts at lines {missing:?}",
    );
}
