use super::*;

#[test]
fn runtime_mapped_segment_open_write_prefaults_bounded_append_window_expected() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let identity = test_identity();
    let partition_dir = tmp
        .path()
        .join(identity.node_id.as_str())
        .join(DcqKind::Raw.as_str())
        .join(identity.subject.as_str())
        .join(identity.payload_lineage_id.as_str())
        .join(identity.normalization_profile_id.as_str());
    let segment_capacity = 512 * 1024u64;
    let prepared = crate::prepare::prepare_new_segment(
        &partition_dir,
        DcqKind::Raw,
        1,
        0,
        1,
        segment_capacity,
        identity,
    )
    .expect("prepare raw segment");

    let pretouch_config =
        RuntimeMappedSegmentPretouchConfig::from_append_limits(test_append_limits())
            .expect("pretouch config");
    let window_bytes = pretouch_config.window_bytes();
    let window_max_bytes = pretouch_config.window_max_bytes();
    let mut mapped = RuntimeMappedSegment::open(
        &prepared.path,
        segment_capacity,
        DATA_START as u64,
        pretouch_config,
    )
    .expect("open runtime mapped segment");
    let stats = mapped.pretouch_stats();
    let full_segment_offsets = (segment_capacity as usize).div_ceil(stats.stride_bytes) as u64;

    assert_eq!(stats.stride_bytes, 4096);
    assert_eq!(stats.window_bytes, window_bytes as usize);
    assert_eq!(stats.window_max_bytes, window_max_bytes as usize);
    assert_eq!(stats.mapped_bytes, segment_capacity as usize);
    assert_eq!(
        stats.pretouched_end_bytes,
        DATA_START as u64 + window_max_bytes
    );
    assert_eq!(
        stats.touched_offsets,
        (stats.pretouched_end_bytes - DATA_START as u64) / stats.stride_bytes as u64,
        "pretouch readiness must account for one touched offset per page in the claimed runway"
    );
    assert!(stats.touched_offsets < full_segment_offsets);

    let first_pretouched_end = stats.pretouched_end_bytes;
    let access_start = first_pretouched_end.saturating_sub(8);
    let access_end = first_pretouched_end + 16;
    mapped
        .maintain_write_pretouch_runway_for_access(access_end)
        .expect("extend write-prefault runway for next append window");
    let window = mapped
        .tail_window_mut(access_start, access_end)
        .expect("borrow pretouched append window");
    window[0] = window[0].wrapping_add(1);

    let mut extended = mapped.pretouch_stats();
    for _ in 0..1_000 {
        if extended.pretouched_end_bytes > first_pretouched_end {
            break;
        }
        std::thread::sleep(std::time::Duration::from_micros(100));
        extended = mapped.pretouch_stats();
    }
    assert!(extended.pretouched_end_bytes > first_pretouched_end);
    assert!(extended.pretouched_end_bytes < segment_capacity);
    assert!(extended.touched_offsets > stats.touched_offsets);
    assert!(extended.touched_offsets < full_segment_offsets);
}

#[test]
fn runtime_mapped_segment_open_uses_configured_stride_and_window_expected() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let identity = test_identity();
    let partition_dir = tmp
        .path()
        .join(identity.node_id.as_str())
        .join(DcqKind::Raw.as_str())
        .join(identity.subject.as_str())
        .join(identity.payload_lineage_id.as_str())
        .join(identity.normalization_profile_id.as_str());
    let segment_capacity = 512 * 1024u64;
    let prepared = crate::prepare::prepare_new_segment(
        &partition_dir,
        DcqKind::Raw,
        1,
        0,
        1,
        segment_capacity,
        identity,
    )
    .expect("prepare raw segment");
    let pretouch_config = RuntimeMappedSegmentPretouchConfig::new_with_page_size_bytes(
        8192,
        Some(16_384),
        4096,
        4096,
    )
    .expect("pretouch config");

    let mapped = RuntimeMappedSegment::open(
        &prepared.path,
        segment_capacity,
        DATA_START as u64,
        pretouch_config,
    )
    .expect("open runtime mapped segment");
    let stats = mapped.pretouch_stats();

    assert_eq!(stats.stride_bytes, 4096);
    assert_eq!(stats.window_bytes, 8192);
    assert_eq!(stats.window_max_bytes, 16_384);
    assert_eq!(stats.pretouched_end_bytes, DATA_START as u64 + 16_384);
    assert!(
        RuntimeMappedSegmentPretouchConfig::new_with_page_size_bytes(
            8193,
            Some(16_384),
            8192,
            4096
        )
        .is_err()
    );
    assert!(
        RuntimeMappedSegmentPretouchConfig::new_with_page_size_bytes(
            8192,
            Some(16_384),
            8192,
            4096
        )
        .is_err()
    );
    assert!(
        RuntimeMappedSegmentPretouchConfig::new_full_with_page_size_bytes(
            RuntimeMappedSegmentPretouchMode::Populate,
            8192,
            Some(16_384),
            4096,
            true,
            25,
            4096,
        )
        .is_err()
    );
    assert!(
        RuntimeMappedSegmentPretouchConfig::new_full_with_page_size_bytes(
            RuntimeMappedSegmentPretouchMode::Touch,
            8192,
            Some(16_384),
            4096,
            true,
            25,
            4096,
        )
        .is_err()
    );
    assert!(
        RuntimeMappedSegmentPretouchConfig::new_full_with_page_size_bytes(
            RuntimeMappedSegmentPretouchMode::Touch,
            8192,
            Some(16_384),
            4096,
            false,
            25,
            4096,
        )
        .is_err()
    );
    assert!(
        RuntimeMappedSegmentPretouchConfig::new_full_with_page_size_bytes(
            RuntimeMappedSegmentPretouchMode::Touch,
            8192,
            Some(16_384),
            4096,
            true,
            0,
            4096,
        )
        .is_err()
    );
    assert!(
        RuntimeMappedSegmentPretouchConfig::new_full_with_page_size_bytes(
            RuntimeMappedSegmentPretouchMode::Touch,
            8192,
            Some(16_384),
            4096,
            false,
            0,
            4096,
        )
        .is_ok()
    );
}

#[test]
fn runtime_mapped_segment_checked_copy_and_tail_windows_enforce_bounds_expected() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let identity = test_identity();
    let partition_dir = tmp
        .path()
        .join(identity.node_id.as_str())
        .join(DcqKind::Raw.as_str())
        .join(identity.subject.as_str())
        .join(identity.payload_lineage_id.as_str())
        .join(identity.normalization_profile_id.as_str());
    let segment_capacity = 512 * 1024u64;
    let prepared = crate::prepare::prepare_new_segment(
        &partition_dir,
        DcqKind::Raw,
        1,
        0,
        1,
        segment_capacity,
        identity,
    )
    .expect("prepare raw segment");
    let pretouch_config =
        RuntimeMappedSegmentPretouchConfig::from_append_limits(test_append_limits())
            .expect("pretouch config");
    let mut mapped = RuntimeMappedSegment::open(
        &prepared.path,
        segment_capacity,
        DATA_START as u64,
        pretouch_config,
    )
    .expect("open runtime mapped segment");

    let write_offset = DATA_START as u64;
    mapped
        .copy_from_slice(write_offset, b"dcq!")
        .expect("copy into checked mmap window");
    let window = mapped
        .tail_window_mut(write_offset, write_offset + 4)
        .expect("borrow checked mmap window");
    assert_eq!(window, b"dcq!");

    assert!(mapped.copy_from_slice(DATA_START as u64 - 1, b"x").is_err());
    assert!(mapped
        .tail_window_mut(segment_capacity - 2, segment_capacity + 1)
        .is_err());
    assert!(mapped.copy_from_slice(segment_capacity - 1, b"xx").is_err());
    assert!(mapped.tail_window_mut(128, 127).is_err());
    assert!(mapped
        .tail_window_mut(DATA_START as u64 - 1, DATA_START as u64)
        .is_err());
    let max_committable_end = segment_capacity - SEGMENT_FOOTER_BYTES as u64;
    assert!(mapped
        .tail_window_mut(max_committable_end, max_committable_end)
        .is_ok());
    assert!(mapped
        .tail_window_mut(max_committable_end, max_committable_end + 1)
        .is_err());
    assert!(mapped.copy_from_slice(max_committable_end, b"x").is_err());
    assert!(mapped
        .tail_window_mut(segment_capacity, segment_capacity)
        .is_err());
    assert!(mapped.copy_from_slice(u64::MAX, b"x").is_err());
}

#[test]
fn runtime_mapped_segment_open_rejects_backing_length_mismatch_expected() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let identity = test_identity();
    let partition_dir = tmp
        .path()
        .join(identity.node_id.as_str())
        .join(DcqKind::Raw.as_str())
        .join(identity.subject.as_str())
        .join(identity.payload_lineage_id.as_str())
        .join(identity.normalization_profile_id.as_str());
    let segment_capacity = 512 * 1024u64;
    let prepared = crate::prepare::prepare_new_segment(
        &partition_dir,
        DcqKind::Raw,
        1,
        0,
        1,
        segment_capacity,
        identity,
    )
    .expect("prepare raw segment");
    let file = std::fs::OpenOptions::new()
        .write(true)
        .open(&prepared.path)
        .expect("open segment for truncate");
    file.set_len(segment_capacity - 4096)
        .expect("truncate segment backing file");
    drop(file);

    let pretouch_config =
        RuntimeMappedSegmentPretouchConfig::from_append_limits(test_append_limits())
            .expect("pretouch config");
    let err = RuntimeMappedSegment::open(
        &prepared.path,
        segment_capacity,
        DATA_START as u64,
        pretouch_config,
    )
    .expect_err("truncated backing file must fail before mmap");

    assert!(
        err.to_string().contains("file length does not match"),
        "unexpected error: {err}"
    );
}
