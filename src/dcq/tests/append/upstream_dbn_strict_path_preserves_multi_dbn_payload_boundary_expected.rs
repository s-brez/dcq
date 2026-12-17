use super::*;

#[test]
fn upstream_dbn_strict_path_preserves_multi_dbn_payload_boundary_expected() {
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
    let mut combined = first.clone();
    combined.extend_from_slice(&second);
    let payloads: [&[u8]; 1] = [combined.as_slice()];
    let counts = [2u32];
    let batch = CountedNormalizedDbnBatch {
        payloads: &payloads,
        counts: &counts,
    };
    let mut segment_window = vec![0u8; limits.block_bytes_total_max as usize];

    let (header, footer) = seal_normalized_dbn_payload_batch_into_segment_strict_upstream_dbn(
        11,
        23,
        &batch,
        limits,
        &mut segment_window,
        SealRuntimePolicy::no_bp_hot_path(DcqKind::Candidate),
    )
    .expect("combined DBN payload should be accepted as one physical DCS record");

    assert_eq!(header.record_count, 2);
    assert_eq!(footer.record_count_copy, 2);

    let record_start = BLOCK_HEADER_BYTES;
    let record_header = RecordHeader::from_bytes(
        segment_window[record_start..record_start + 8]
            .try_into()
            .expect("record header"),
    )
    .expect("record header parses");
    assert_eq!(record_header.record_len_bytes as usize, combined.len());
    assert_eq!(
        &segment_window[record_start + 8..record_start + 8 + combined.len()],
        combined.as_slice()
    );
    assert_eq!(
        record_start + record_header.stride_bytes(),
        BLOCK_HEADER_BYTES + header.records_bytes as usize
    );
}
