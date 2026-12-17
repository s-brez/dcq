use super::*;

#[test]
fn upstream_dbn_strict_segment_microkernel_derives_metadata_and_crc_expected() {
    let limits = AppendLimits {
        max_record_bytes: 1024,
        max_raw_record_bytes: 2048,
        records_bytes_max: 16 * 1024,
        block_bytes_total_max: 64 * 1024,
        require_single_pass_crc32c: true,
        page_size: 0,
    };
    let first = dbn_record(0, 7, 42, 1_000);
    let second = dbn_record(1, 7, 43, 2_000);
    let payloads: [&[u8]; 2] = [first.as_slice(), second.as_slice()];
    let batch = TestNormalizedDbnBatch {
        payloads: &payloads,
    };
    let mut segment_window = vec![0u8; limits.block_bytes_total_max as usize];

    let metadata = derive_upstream_dbn_payload_metadata(&first, limits.max_record_bytes)
        .expect("derive DBN metadata");
    assert_eq!(metadata.record_count, 1);
    assert_eq!(metadata.first_rtype, 0);
    assert_eq!(metadata.first_publisher_id, 7);
    assert_eq!(metadata.first_instrument_id, 42);
    assert_eq!(metadata.first_ts_event_ns, 1_000);

    let (header, footer) = seal_normalized_dbn_payload_batch_into_segment_strict_upstream_dbn(
        11,
        23,
        &batch,
        limits,
        &mut segment_window,
        SealRuntimePolicy::no_bp_hot_path(DcqKind::Candidate),
    )
    .expect("seal strict DBN");

    assert_eq!(header.record_kind, RecordKind::NormalizedDbn);
    assert_eq!(header.record_count, 2);
    assert_eq!(footer.record_count_copy, 2);
    let records_end = BLOCK_HEADER_BYTES + header.records_bytes as usize;
    assert_eq!(
        crc32c_of(&segment_window[BLOCK_HEADER_BYTES..records_end]),
        footer.block_crc32c
    );
}
