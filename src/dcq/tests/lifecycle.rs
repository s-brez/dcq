use std::fs::OpenOptions;
use std::io::{Read, Seek, SeekFrom, Write};
use std::thread;
use std::time::{Duration, Instant};

use dcq::{
    alias_normalization_profile_id, alias_payload_lineage_id, next_new_file_id,
    next_recycled_segment_gen, prepare_new_segment, prepare_recycled_segment,
    publish_sealed_segment, scan_partition_segments, validate_recycled_header_transition,
    validate_sealed_segment_footer, DcqIdentity, DcqKind, PublishSealedSegmentInput,
    RecyclePreparedSegment, SegmentFooter, SegmentHeader, SegmentHeaderInput, SegmentState,
    SEGMENT_FOOTER_BYTES,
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

fn rewrite_header(path: &std::path::Path, header: &SegmentHeader) {
    let mut f = OpenOptions::new()
        .write(true)
        .open(path)
        .expect("open segment");
    f.seek(SeekFrom::Start(0)).expect("seek header");
    f.write_all(&header.to_bytes()).expect("write header");
    f.sync_data().expect("sync header");
}

fn corrupt_header_without_updating_crc(path: &std::path::Path, header: &SegmentHeader) {
    let mut bytes = header.to_bytes();
    bytes[40] ^= 0x01;
    let mut f = OpenOptions::new()
        .write(true)
        .open(path)
        .expect("open segment");
    f.seek(SeekFrom::Start(0)).expect("seek header");
    f.write_all(&bytes).expect("write corrupt header");
    f.sync_data().expect("sync corrupt header");
}

fn transition_header(header: &SegmentHeader, state: SegmentState) -> SegmentHeader {
    SegmentHeader::new(SegmentHeaderInput {
        dcq_kind: header.dcq_kind,
        file_id: header.file_id,
        segment_gen: header.segment_gen,
        segment_state: state,
        created_ns: header.created_ns,
        capacity_bytes: header.capacity_bytes,
        committed_end_bytes: header.committed_end_bytes,
        identity: header.identity.clone(),
    })
    .expect("transition header")
}

fn write_footer(path: &std::path::Path, header: &SegmentHeader) {
    let footer = SegmentFooter {
        segment_id: header.segment_id,
        record_count: 0,
        data_record_count: 0,
        bytes_committed: header.committed_end_bytes,
        candidate_seq_max: dcq::DCQ_U64_UNDEF,
    }
    .to_bytes()
    .expect("footer bytes");
    let mut f = OpenOptions::new()
        .write(true)
        .open(path)
        .expect("open segment");
    f.seek(SeekFrom::Start(header.committed_end_bytes))
        .expect("seek footer");
    f.write_all(&footer).expect("write footer");
    f.sync_data().expect("sync footer");
}

#[test]
fn scan_partition_segments_monotonic_file_id_expected() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let partition_dir = partition_dir(tmp.path());
    let id = identity();

    prepare_new_segment(
        &partition_dir,
        DcqKind::Candidate,
        5,
        0,
        100,
        2 * 1024 * 1024,
        id.clone(),
    )
    .expect("prepare 5");
    prepare_new_segment(
        &partition_dir,
        DcqKind::Candidate,
        9,
        0,
        101,
        2 * 1024 * 1024,
        id,
    )
    .expect("prepare 9");

    let inventory = scan_partition_segments(&partition_dir).expect("scan");
    assert_eq!(inventory.len(), 2);
    assert_eq!(next_new_file_id(&inventory).expect("next file id"), 10);
}

#[test]
fn scan_partition_segments_header_filename_mismatch_fail_closed_expected() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let partition_dir = partition_dir(tmp.path());
    let id = identity();

    let prepared = prepare_new_segment(
        &partition_dir,
        DcqKind::Candidate,
        1,
        0,
        100,
        2 * 1024 * 1024,
        id.clone(),
    )
    .expect("prepare");

    let mismatch_header = SegmentHeader::new(SegmentHeaderInput {
        dcq_kind: DcqKind::Candidate,
        file_id: 2,
        segment_gen: 0,
        segment_state: SegmentState::Prepared,
        created_ns: 100,
        capacity_bytes: 2 * 1024 * 1024,
        committed_end_bytes: dcq::DATA_START as u64,
        identity: id,
    })
    .expect("header");
    let mut f = OpenOptions::new()
        .write(true)
        .open(&prepared.path)
        .expect("open");
    f.write_all(&mismatch_header.to_bytes())
        .expect("write mismatch");

    let err = scan_partition_segments(&partition_dir).expect_err("must fail");
    assert!(err.to_string().contains("fail-closed"));
}

#[test]
fn scan_partition_segments_retries_transient_header_crc_expected() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let partition_dir = partition_dir(tmp.path());
    let prepared = prepare_new_segment(
        &partition_dir,
        DcqKind::Candidate,
        2,
        0,
        100,
        2 * 1024 * 1024,
        identity(),
    )
    .expect("prepare");
    corrupt_header_without_updating_crc(&prepared.path, &prepared.header);

    let scan_partition_dir = partition_dir.clone();
    let scan_thread = thread::spawn(move || scan_partition_segments(&scan_partition_dir));
    thread::sleep(Duration::from_millis(5));
    rewrite_header(&prepared.path, &prepared.header);

    let inventory = scan_thread
        .join()
        .expect("scan thread")
        .expect("transient header crc should be retried");
    assert_eq!(inventory.len(), 1);
    assert_eq!(inventory[0].segment_state, SegmentState::Prepared);
}

#[test]
fn scan_partition_segments_persistent_header_crc_fails_closed_expected() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let partition_dir = partition_dir(tmp.path());
    let prepared = prepare_new_segment(
        &partition_dir,
        DcqKind::Candidate,
        21,
        0,
        100,
        2 * 1024 * 1024,
        identity(),
    )
    .expect("prepare");
    corrupt_header_without_updating_crc(&prepared.path, &prepared.header);

    let err = scan_partition_segments(&partition_dir).expect_err("persistent crc must fail");
    assert!(err.to_string().contains("segment_header.header_crc32c"));
}

#[test]
fn recycled_header_transition_increment_gen_expected() {
    let id = identity();
    let previous = SegmentHeader::new(SegmentHeaderInput {
        dcq_kind: DcqKind::Candidate,
        file_id: 42,
        segment_gen: 7,
        segment_state: SegmentState::Free,
        created_ns: 10,
        capacity_bytes: 2 * 1024 * 1024,
        committed_end_bytes: dcq::DATA_START as u64,
        identity: id.clone(),
    })
    .expect("previous");
    let updated = SegmentHeader::new(SegmentHeaderInput {
        dcq_kind: DcqKind::Candidate,
        file_id: 42,
        segment_gen: 8,
        segment_state: SegmentState::Prepared,
        created_ns: 11,
        capacity_bytes: 2 * 1024 * 1024,
        committed_end_bytes: dcq::DATA_START as u64,
        identity: id,
    })
    .expect("updated");

    validate_recycled_header_transition(&previous, &updated).expect("transition");
    assert_eq!(next_recycled_segment_gen(7), Some(8));
    assert_eq!(next_recycled_segment_gen(u16::MAX), None);
}

#[test]
fn sealed_segment_footer_required_expected() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let partition_dir = partition_dir(tmp.path());
    let id = identity();
    let prepared = prepare_new_segment(
        &partition_dir,
        DcqKind::Candidate,
        3,
        0,
        100,
        2 * 1024 * 1024,
        id.clone(),
    )
    .expect("prepare");

    let sealed_header = SegmentHeader::new(SegmentHeaderInput {
        dcq_kind: DcqKind::Candidate,
        file_id: 3,
        segment_gen: 0,
        segment_state: SegmentState::Sealed,
        created_ns: 100,
        capacity_bytes: 2 * 1024 * 1024,
        committed_end_bytes: dcq::DATA_START as u64,
        identity: id,
    })
    .expect("sealed header");
    let footer = SegmentFooter {
        segment_id: sealed_header.segment_id,
        record_count: 0,
        data_record_count: 0,
        bytes_committed: sealed_header.committed_end_bytes,
        candidate_seq_max: dcq::DCQ_U64_UNDEF,
    }
    .to_bytes()
    .expect("footer bytes");

    let mut f = OpenOptions::new()
        .write(true)
        .open(&prepared.path)
        .expect("open");
    f.seek(SeekFrom::Start(0)).expect("seek header");
    f.write_all(&sealed_header.to_bytes())
        .expect("write header");
    f.seek(SeekFrom::Start(sealed_header.committed_end_bytes))
        .expect("seek footer");
    f.write_all(&footer).expect("write footer");
    f.sync_all().expect("sync");

    validate_sealed_segment_footer(&prepared.path, &sealed_header).expect("validate");
    let inventory = scan_partition_segments(&partition_dir).expect("scan sealed segment");
    assert_eq!(inventory.len(), 1);
    assert_eq!(inventory[0].segment_state, SegmentState::Sealed);
    assert!(inventory[0].sealed_footer_validated);
}

#[test]
fn raw_replay_accepts_a_verified_roll_and_rejects_drift() {
    // Empty raw data isolates publication of the generation and its footer.
    let tmp = tempfile::tempdir().unwrap();
    let id = identity();
    let dir = tmp
        .path()
        .join(id.node_id)
        .join(DcqKind::Raw.as_str())
        .join(id.subject)
        .join(id.payload_lineage_id)
        .join(id.normalization_profile_id);
    let prepared =
        prepare_new_segment(&dir, DcqKind::Raw, 30, 0, 100, 2 * 1024 * 1024, identity()).unwrap();
    let active = transition_header(&prepared.header, SegmentState::Active);
    rewrite_header(&prepared.path, &active);
    let end = Instant::now() + Duration::from_secs(5);
    let entry = dcq::scan_raw_recovery_segments_until(&dir, end)
        .unwrap()
        .remove(0);
    assert_eq!(entry.segment_state, SegmentState::Active);
    let before = entry.clone();
    let published = publish_sealed_segment(PublishSealedSegmentInput {
        path: &prepared.path,
        current_header: &active,
        committed_end_bytes: active.committed_end_bytes,
        record_count: 0,
        data_record_count: 0,
        candidate_seq_max: dcq::DCQ_U64_UNDEF,
        has_in_flight_commits: false,
    })
    .unwrap();
    let cfg = dcq::RecoveryScanConfig {
        replay_index_checkpoint_required: false,
        ..Default::default()
    };
    let inspect = |value| dcq::RawReplayInspection::new(value, cfg, 0);
    let mut work = inspect(entry.clone());
    let dcq::RawReplayStep::Inspected(result) = work.step(end.into()).unwrap() else {
        panic!("expected sealed input")
    };
    assert_eq!(
        result.result.committed_end_bytes,
        active.committed_end_bytes
    );
    assert!(work.step(end.into()).is_err());
    let mut expired = inspect(entry.clone());
    assert!(expired.step(Instant::now().into()).is_err());
    assert!(expired.step(end.into()).is_err());
    let sealed = dcq::scan_raw_recovery_segments_until(&dir, end)
        .unwrap()
        .remove(0);
    assert!(sealed.is_validated_sealed());
    rewrite_header(&prepared.path, &active);
    assert!(inspect(sealed).step(end.into()).is_err());
    let mut replaced = before.clone();
    replaced.segment_gen += 1;
    assert!(inspect(replaced).step(end.into()).is_err());
    rewrite_header(&prepared.path, &published.sealed_header);
    let mut file = OpenOptions::new().write(true).open(&prepared.path).unwrap();
    file.seek(SeekFrom::Start(published.sealed_header.committed_end_bytes))
        .unwrap();
    file.write_all(&[0; SEGMENT_FOOTER_BYTES]).unwrap();
    file.sync_data().unwrap();
    assert!(inspect(before).step(end.into()).is_err());
}

#[test]
fn publish_sealed_segment_state_machine_expected() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let partition_dir = partition_dir(tmp.path());
    let prepared = prepare_new_segment(
        &partition_dir,
        DcqKind::Candidate,
        30,
        0,
        100,
        2 * 1024 * 1024,
        identity(),
    )
    .expect("prepare");
    let active_header = transition_header(&prepared.header, SegmentState::Active);
    rewrite_header(&prepared.path, &active_header);

    let published = publish_sealed_segment(PublishSealedSegmentInput {
        path: &prepared.path,
        current_header: &active_header,
        committed_end_bytes: active_header.committed_end_bytes,
        record_count: 0,
        data_record_count: 0,
        candidate_seq_max: dcq::DCQ_U64_UNDEF,
        has_in_flight_commits: false,
    })
    .expect("publish sealed");

    assert_eq!(published.sealed_header.segment_state, SegmentState::Sealed);
    assert_eq!(
        published.footer.bytes_committed,
        published.sealed_header.committed_end_bytes
    );
    let inventory = scan_partition_segments(&partition_dir).expect("scan");
    assert_eq!(inventory[0].segment_state, SegmentState::Sealed);
    assert!(inventory[0].is_validated_sealed());
}

#[cfg(target_os = "linux")]
#[test]
fn validated_sealed_segment_prune_is_durable_and_idempotent() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let partition_dir = partition_dir(tmp.path());
    let prepared = prepare_new_segment(
        &partition_dir,
        DcqKind::Candidate,
        31,
        0,
        100,
        2 * 1024 * 1024,
        identity(),
    )
    .expect("prepare");
    let active_header = transition_header(&prepared.header, SegmentState::Active);
    rewrite_header(&prepared.path, &active_header);
    let published = publish_sealed_segment(PublishSealedSegmentInput {
        path: &prepared.path,
        current_header: &active_header,
        committed_end_bytes: active_header.committed_end_bytes,
        record_count: 0,
        data_record_count: 0,
        candidate_seq_max: dcq::DCQ_U64_UNDEF,
        has_in_flight_commits: false,
    })
    .expect("publish sealed");
    let mut footer_before = [0_u8; SEGMENT_FOOTER_BYTES];
    let mut segment = OpenOptions::new()
        .read(true)
        .open(&prepared.path)
        .expect("open sealed segment");
    segment
        .seek(SeekFrom::Start(published.sealed_header.committed_end_bytes))
        .expect("seek footer");
    segment
        .read_exact(&mut footer_before)
        .expect("read sealed footer");

    let first = dcq::mark_validated_sealed_segment_pruned(&prepared.path)
        .expect("mark and deallocate sealed segment");
    assert!(first.supported);
    assert!(first.deallocated_bytes > 0);
    assert_eq!(
        dcq::read_segment_header(&prepared.path)
            .expect("read pruned header")
            .segment_state,
        SegmentState::Pruned
    );
    let mut footer_after = [0_u8; SEGMENT_FOOTER_BYTES];
    let mut segment = OpenOptions::new()
        .read(true)
        .open(&prepared.path)
        .expect("open pruned segment");
    segment
        .seek(SeekFrom::Start(published.sealed_header.committed_end_bytes))
        .expect("seek preserved footer");
    segment
        .read_exact(&mut footer_after)
        .expect("read preserved footer");
    assert_eq!(footer_after, footer_before);
    let second =
        dcq::mark_validated_sealed_segment_pruned(&prepared.path).expect("repeat exact prune");
    assert!(second.supported);
    assert_eq!(second.deallocated_bytes, 0);
}

#[test]
fn publish_sealed_segment_rejects_in_flight_commits_expected() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let partition_dir = partition_dir(tmp.path());
    let prepared = prepare_new_segment(
        &partition_dir,
        DcqKind::Candidate,
        31,
        0,
        100,
        2 * 1024 * 1024,
        identity(),
    )
    .expect("prepare");
    let active_header = transition_header(&prepared.header, SegmentState::Active);
    rewrite_header(&prepared.path, &active_header);

    let err = publish_sealed_segment(PublishSealedSegmentInput {
        path: &prepared.path,
        current_header: &active_header,
        committed_end_bytes: active_header.committed_end_bytes,
        record_count: 0,
        data_record_count: 0,
        candidate_seq_max: dcq::DCQ_U64_UNDEF,
        has_in_flight_commits: true,
    })
    .expect_err("in-flight commits must block seal publication");
    assert!(err.to_string().contains("in-flight"));
}

#[test]
fn sealing_without_footer_is_not_reclaimable_expected() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let partition_dir = partition_dir(tmp.path());
    let prepared = prepare_new_segment(
        &partition_dir,
        DcqKind::Candidate,
        32,
        0,
        100,
        2 * 1024 * 1024,
        identity(),
    )
    .expect("prepare");
    let sealing_header = transition_header(&prepared.header, SegmentState::Sealing);
    rewrite_header(&prepared.path, &sealing_header);

    let inventory = scan_partition_segments(&partition_dir).expect("scan sealing");
    assert_eq!(inventory[0].segment_state, SegmentState::Sealing);
    assert!(!inventory[0].sealed_footer_validated);
    assert!(!inventory[0].is_validated_sealed());
}

#[test]
fn sealing_with_footer_is_still_not_reclaimable_expected() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let partition_dir = partition_dir(tmp.path());
    let prepared = prepare_new_segment(
        &partition_dir,
        DcqKind::Candidate,
        33,
        0,
        100,
        2 * 1024 * 1024,
        identity(),
    )
    .expect("prepare");
    let sealing_header = transition_header(&prepared.header, SegmentState::Sealing);
    rewrite_header(&prepared.path, &sealing_header);
    write_footer(&prepared.path, &sealing_header);

    let inventory = scan_partition_segments(&partition_dir).expect("scan sealing with footer");
    assert_eq!(inventory[0].segment_state, SegmentState::Sealing);
    assert!(!inventory[0].sealed_footer_validated);
    assert!(!inventory[0].is_validated_sealed());
}

#[test]
fn sealed_footer_must_match_committed_end() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let partition_dir = partition_dir(tmp.path());
    let id = identity();
    let prepared = prepare_new_segment(
        &partition_dir,
        DcqKind::Candidate,
        4,
        0,
        100,
        2 * 1024 * 1024,
        id.clone(),
    )
    .expect("prepare");

    let sealed_header = SegmentHeader::new(SegmentHeaderInput {
        dcq_kind: DcqKind::Candidate,
        file_id: 4,
        segment_gen: 0,
        segment_state: SegmentState::Sealed,
        created_ns: 100,
        capacity_bytes: 2 * 1024 * 1024,
        committed_end_bytes: dcq::DATA_START as u64,
        identity: id,
    })
    .expect("sealed header");
    let footer = SegmentFooter {
        segment_id: sealed_header.segment_id,
        record_count: 0,
        data_record_count: 0,
        bytes_committed: sealed_header.committed_end_bytes,
        candidate_seq_max: dcq::DCQ_U64_UNDEF,
    }
    .to_bytes()
    .expect("footer bytes");

    let mut f = OpenOptions::new()
        .write(true)
        .open(&prepared.path)
        .expect("open");
    f.seek(SeekFrom::Start(0)).expect("seek header");
    f.write_all(&sealed_header.to_bytes())
        .expect("write header");
    f.seek(SeekFrom::Start(
        sealed_header.capacity_bytes - SEGMENT_FOOTER_BYTES as u64,
    ))
    .expect("seek footer at end");
    f.write_all(&footer).expect("write misplaced footer");
    f.sync_all().expect("sync");

    let err =
        validate_sealed_segment_footer(&prepared.path, &sealed_header).expect_err("must fail");
    assert!(err.to_string().contains("segment_footer") || err.to_string().contains("fail-closed"));

    let scan_err = scan_partition_segments(&partition_dir).expect_err("scan must fail");
    assert!(
        scan_err.to_string().contains("segment_footer")
            || scan_err.to_string().contains("fail-closed")
    );
}

#[test]
fn prepare_recycled_segment_reuse_path_expected() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let partition_dir = partition_dir(tmp.path());
    let prepared = prepare_new_segment(
        &partition_dir,
        DcqKind::Candidate,
        50,
        7,
        100,
        2 * 1024 * 1024,
        identity(),
    )
    .expect("prepare");

    let recycled =
        prepare_recycled_segment(&partition_dir, &prepared.path, &prepared.header, 101, 51)
            .expect("recycle");
    let RecyclePreparedSegment::Reused(reused) = recycled else {
        panic!("expected in-place reuse");
    };
    assert_eq!(reused.path, prepared.path);
    assert_eq!(reused.header.file_id, 50);
    assert_eq!(reused.header.segment_gen, 8);
    assert_eq!(reused.header.segment_state, SegmentState::Prepared);
    assert_eq!(reused.header.committed_end_bytes, dcq::DATA_START as u64);
}

#[cfg(target_os = "linux")]
#[test]
fn pruned_segment_deallocation_is_idempotent_and_recycle_reallocates_expected() {
    use std::os::unix::fs::MetadataExt;

    let tmp = tempfile::tempdir().expect("tempdir");
    let partition_dir = partition_dir(tmp.path());
    let prepared = prepare_new_segment(
        &partition_dir,
        DcqKind::Candidate,
        55,
        7,
        100,
        8 * 1024 * 1024,
        identity(),
    )
    .expect("prepare");

    let non_pruned = dcq::deallocate_pruned_segment_data(&prepared.path)
        .expect_err("prepared segments must never be physically deallocated");
    assert!(non_pruned.to_string().contains("durably pruned"));

    let pruned_header = transition_header(&prepared.header, SegmentState::Pruned);
    rewrite_header(&prepared.path, &pruned_header);
    let allocated_before = prepared
        .path
        .metadata()
        .expect("metadata before deallocation")
        .blocks()
        .saturating_mul(512);
    let first = dcq::deallocate_pruned_segment_data(&prepared.path).expect("deallocate pruned");
    assert!(first.supported);
    assert!(first.deallocated_bytes > 0);
    assert!(first.deallocated_bytes <= allocated_before);
    assert_eq!(
        prepared.path.metadata().expect("sparse metadata").len(),
        pruned_header.capacity_bytes
    );
    assert_eq!(
        dcq::read_segment_header(&prepared.path)
            .expect("pruned header remains readable")
            .segment_state,
        SegmentState::Pruned
    );

    let second = dcq::deallocate_pruned_segment_data(&prepared.path).expect("repeat deallocation");
    assert!(second.supported);
    assert_eq!(second.deallocated_bytes, 0);

    let recycled =
        prepare_recycled_segment(&partition_dir, &prepared.path, &pruned_header, 101, 56)
            .expect("recycle deallocated segment");
    let RecyclePreparedSegment::Reused(reused) = recycled else {
        panic!("expected in-place reuse");
    };
    assert_eq!(reused.header.segment_state, SegmentState::Prepared);
    assert!(
        reused
            .path
            .metadata()
            .expect("reallocated metadata")
            .blocks()
            .saturating_mul(512)
            >= reused.header.capacity_bytes
    );
}

#[test]
fn prepare_recycled_segment_overflow_allocates_new_file_expected() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let partition_dir = partition_dir(tmp.path());
    let prepared = prepare_new_segment(
        &partition_dir,
        DcqKind::Candidate,
        60,
        u16::MAX,
        100,
        2 * 1024 * 1024,
        identity(),
    )
    .expect("prepare");

    let recycled =
        prepare_recycled_segment(&partition_dir, &prepared.path, &prepared.header, 101, 61)
            .expect("recycle");
    let RecyclePreparedSegment::AllocatedNew(allocated) = recycled else {
        panic!("expected new file allocation");
    };
    assert_eq!(allocated.header.file_id, 61);
    assert_eq!(allocated.header.segment_gen, 0);
    assert_eq!(allocated.header.segment_state, SegmentState::Prepared);
}
