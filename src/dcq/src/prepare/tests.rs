use std::fs::{self, OpenOptions};

use super::*;

fn identity() -> DcqIdentity {
    DcqIdentity::new(
        "node-1",
        "md.EXAMPLE.market",
        "dbn-example-market-v1",
        "norm-example-market-v1",
    )
    .expect("identity")
}

fn capacity_error() -> DcqError {
    DcqError::StorageCapacityExhausted("injected capacity exhaustion")
}

#[test]
fn capacity_failure_reclaims_unpublished_staging() {
    let root = tempfile::tempdir().expect("tempdir");
    let partition = root.path().join("partition");
    let request = PrepareSegmentRequest {
        dcq_kind: DcqKind::Raw,
        file_id: 7,
        segment_gen: 0,
        created_ns: 1,
        capacity_bytes: 2 * 1024 * 1024,
        identity: identity(),
    };

    let error =
        prepare_segment_file_with_preallocator(&partition, request, |_, _| Err(capacity_error()))
            .expect_err("capacity exhaustion must fail");

    assert!(matches!(error, DcqError::StorageCapacityExhausted(_)));
    assert_eq!(fs::read_dir(&partition).expect("partition").count(), 0);
}

#[test]
fn recycle_requires_the_exact_unused_marker_pair_before_allocation() {
    // Four slot layouts distinguish an unused generation from an uncertain
    // or committed one. The test needs no payloads.
    let root = tempfile::tempdir().unwrap();
    let partition = root.path().join("partition");
    let segment = prepare_new_segment(
        &partition,
        DcqKind::Raw,
        9,
        0,
        1,
        2 * 1024 * 1024,
        identity(),
    )
    .unwrap();
    let zero = [0; COMMIT_MARKER_SLOT_BYTES];
    let empty = CommitMarker::empty().to_bytes().unwrap();
    let mut torn = empty;
    torn[16] ^= 1;
    let mut committed = CommitMarker::empty();
    committed.committed_group_id = 1;
    committed.committed_end_bytes = DATA_START as u64 + 4096;
    for (first, second) in [
        (empty, committed.to_bytes().unwrap()),
        (zero, zero),
        (zero, empty),
        (torn, zero),
    ] {
        let mut file = OpenOptions::new().write(true).open(&segment.path).unwrap();
        file.seek(SeekFrom::Start(SEGMENT_HEADER_BYTES as u64))
            .unwrap();
        file.write_all(&first).unwrap();
        file.write_all(&second).unwrap();
        drop(file);
        let before = fs::read(&segment.path).unwrap();
        let result = prepare_recycled_segment_with_preallocator(
            &partition,
            &segment.path,
            &segment.header,
            2,
            10,
            |_, _| panic!("allocation reached an unproven PREPARED generation"),
        );
        assert!(matches!(result, Err(DcqError::FailClosed(_))));
        assert!(fs::read(&segment.path).unwrap() == before);
    }
}

#[test]
fn recycled_segment_is_unchanged_when_capacity_restore_fails() {
    let root = tempfile::tempdir().expect("tempdir");
    let partition = root.path().join("partition");
    let prepared = prepare_new_segment(
        &partition,
        DcqKind::Raw,
        9,
        0,
        1,
        2 * 1024 * 1024,
        identity(),
    )
    .expect("prepare segment");
    let before = fs::read(&prepared.path).expect("segment bytes");

    let error = prepare_recycled_segment_with_preallocator(
        &partition,
        &prepared.path,
        &prepared.header,
        2,
        10,
        |_, _| Err(capacity_error()),
    )
    .expect_err("capacity exhaustion must fail");

    assert!(matches!(error, DcqError::StorageCapacityExhausted(_)));
    assert_eq!(fs::read(&prepared.path).expect("segment bytes"), before);
    let metadata = OpenOptions::new()
        .read(true)
        .open(&prepared.path)
        .expect("segment")
        .metadata()
        .expect("metadata");
    assert_eq!(metadata.len(), prepared.header.capacity_bytes);
}

#[cfg(target_os = "linux")]
#[test]
fn governed_recycle_charges_only_missing_blocks_of_the_locked_pruned_generation() {
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Arc;
    // Two 4 MiB segments exercise the filesystem lifecycle and its byte boundary.
    let root = tempfile::tempdir().unwrap();
    if nix::sys::statfs::statfs(root.path())
        .unwrap()
        .filesystem_type()
        != nix::sys::statfs::EXT4_SUPER_MAGIC
    {
        return; // This allocation and hole-punch regression targets the alpha ext4 profile.
    }
    let partition = root.path().join("partition");
    let capacity = 4 * 1024 * 1024;
    for (file_id, punch) in [(10, false), (11, true)] {
        let prepared = prepare_new_segment(
            &partition,
            DcqKind::Raw,
            file_id,
            0,
            1,
            capacity,
            identity(),
        )
        .unwrap();
        let pruned = SegmentHeader::new(SegmentHeaderInput {
            dcq_kind: DcqKind::Raw,
            file_id,
            segment_gen: 0,
            segment_state: SegmentState::Pruned,
            created_ns: 1,
            capacity_bytes: capacity,
            committed_end_bytes: DATA_START as u64,
            identity: identity(),
        })
        .unwrap();
        let mut file = OpenOptions::new().write(true).open(&prepared.path).unwrap();
        file.write_all(&pruned.to_bytes()).unwrap();
        file.sync_all().unwrap();
        drop(file);
        if punch {
            assert!(
                crate::deallocate_pruned_segment_generation(&prepared.path, pruned.segment_id)
                    .unwrap()
                    .unwrap()
                    .deallocated_bytes
                    > capacity / 2
            );
        }
        let reusable = crate::pruned_segment_reusable_bytes(&prepared.path, pruned.segment_id)
            .expect("measure the pruned ext4 generation");
        if punch {
            assert!(reusable < capacity / 2);
        } else {
            assert!(reusable > capacity / 2 && reusable <= capacity);
        }
        let floor = crate::barrier::LinuxAllocationFloor {
            minimum_available_bytes: capacity,
            retention: None,
            isolation_required: Arc::new(AtomicBool::new(false)),
        };
        let result = prepare_recycled_segment_with_preallocator(
            &partition,
            &prepared.path,
            &pruned,
            2,
            12,
            |file, bytes| {
                // Fix only preallocation space, which otherwise drifts with unrelated test-host writers.
                // The owner validates the locked header, reads its real extents and performs real fallocate.
                crate::barrier::allocate_above_observed_floor(
                    &floor,
                    file,
                    bytes,
                    Some(&pruned),
                    4096,
                    capacity + 8192,
                )
            },
        );
        let mut file = crate::lifecycle::mutation::lock_segment_file(&prepared.path).unwrap();
        let header = crate::lifecycle::mutation::read_locked_segment_header(&mut file).unwrap();
        if punch {
            assert!(matches!(result, Err(DcqError::StorageCapacityExhausted(_))));
            assert!(floor.isolation_required.load(Ordering::Acquire));
            assert_eq!(header, pruned);
        } else {
            assert!(matches!(result, Ok(RecyclePreparedSegment::Reused(_))));
            assert!(!floor.isolation_required.load(Ordering::Acquire));
            assert_eq!(header.segment_state, SegmentState::Prepared);
            assert_eq!(header.segment_gen, 1);
        }
    }
}

#[test]
fn recycle_preallocation_excludes_pruned_data_deallocation_expected() {
    // No market-data population is needed to isolate this lifecycle boundary.
    let root = tempfile::tempdir().unwrap();
    let partition = root.path().join("partition");
    let prepared = prepare_new_segment(
        &partition,
        DcqKind::Raw,
        9,
        0,
        1,
        2 * 1024 * 1024,
        identity(),
    )
    .unwrap();
    let pruned = SegmentHeader::new(SegmentHeaderInput {
        dcq_kind: DcqKind::Raw,
        file_id: 9,
        segment_gen: 0,
        segment_state: SegmentState::Pruned,
        created_ns: 1,
        capacity_bytes: prepared.header.capacity_bytes,
        committed_end_bytes: DATA_START as u64,
        identity: identity(),
    })
    .unwrap();
    let mut file = OpenOptions::new().write(true).open(&prepared.path).unwrap();
    file.write_all(&pruned.to_bytes()).unwrap();
    file.sync_all().unwrap();
    drop(file);
    prepare_recycled_segment_with_preallocator(
        &partition, &prepared.path, &pruned, 2, 10,
        |file, capacity| {
            preallocate_segment(file, capacity, pruned.dcq_kind)?;
            let attempt = crate::deallocate_pruned_segment_data(&prepared.path);
            assert!(attempt.is_err(),
                "physical reclamation entered the recycle allocation-to-PREPARED interval: {attempt:?}");
            assert_eq!(crate::deallocate_pruned_segment_generation(&prepared.path, pruned.segment_id)?, None);
            assert_eq!(crate::pruned_segment_reusable_bytes(&prepared.path, pruned.segment_id)?, 0);
            Ok(())
        },
    ).unwrap();
    let bytes = fs::read(&prepared.path).unwrap();
    assert_eq!(
        crate::deallocate_pruned_segment_generation(&prepared.path, pruned.segment_id).unwrap(),
        None
    );
    let error = prepare_recycled_segment(&partition, &prepared.path, &pruned, 3, 10)
        .expect_err("a stale recycle request must not rewrite the new generation");
    assert!(error.to_string().contains("current segment header"));
    assert_eq!(fs::read(&prepared.path).unwrap(), bytes);
}
