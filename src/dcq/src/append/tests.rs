use super::*;

struct TestRawBatch<'a> {
    payloads: &'a [&'a [u8]],
}

impl RawCapturePayloadBatch for TestRawBatch<'_> {
    fn raw_capture_payload_count(&self) -> usize {
        self.payloads.len()
    }

    fn raw_capture_payload(&self, index: usize) -> &[u8] {
        self.payloads[index]
    }
}

struct TestTrustedNormalizedDbnBatch<'a> {
    payloads: &'a [&'a [u8]],
    metadata: Vec<DbnMicrokernelDerivedMetadata>,
}

impl NormalizedDbnPayloadBatch for TestTrustedNormalizedDbnBatch<'_> {
    fn normalized_dbn_payload_count(&self) -> usize {
        self.payloads.len()
    }

    fn normalized_dbn_payload(&self, index: usize) -> &[u8] {
        self.payloads[index]
    }

    fn normalized_dbn_record_count(&self, index: usize) -> u32 {
        self.metadata[index].record_count
    }
}

#[allow(unsafe_code)]
unsafe impl TrustedNormalizedDbnPayloadBatch for TestTrustedNormalizedDbnBatch<'_> {
    fn normalized_dbn_derived_metadata(&self, index: usize) -> DbnMicrokernelDerivedMetadata {
        self.metadata[index]
    }
}

fn test_upstream_dbn_record(instrument_id: u32, ts_event_ns: u64) -> [u8; 48] {
    let mut record = [0u8; 48];
    record[0] = 12;
    record[1] = 0x00;
    record[2..4].copy_from_slice(&7u16.to_le_bytes());
    record[4..8].copy_from_slice(&instrument_id.to_le_bytes());
    record[8..16].copy_from_slice(&ts_event_ns.to_le_bytes());
    record
}

fn test_depth_envelope_record(
    rtype: u8,
    record_len_bytes: usize,
    instrument_id: u32,
    ts_event_ns: u64,
) -> Vec<u8> {
    assert_eq!(record_len_bytes % 4, 0);
    let mut record = vec![0u8; record_len_bytes];
    record[0] = (record_len_bytes / 4) as u8;
    record[1] = rtype;
    record[2..4].copy_from_slice(&7u16.to_le_bytes());
    record[4..8].copy_from_slice(&instrument_id.to_le_bytes());
    record[8..16].copy_from_slice(&ts_event_ns.to_le_bytes());
    record
}

#[test]
fn upstream_dbn_metadata_accepts_depth_envelope_rtypes_expected() {
    let spot = test_depth_envelope_record(0xE0, 104, 101, 1_000);
    let futures = test_depth_envelope_record(0xE1, 128, 202, 2_000);
    let mut payload = Vec::new();
    payload.extend_from_slice(&spot);
    payload.extend_from_slice(&futures);

    let payload_metadata =
        derive_upstream_dbn_payload_metadata(payload.as_slice(), 1024).expect("custom envelopes");

    assert_eq!(payload_metadata.record_count, 2);
    assert_eq!(payload_metadata.payload_len_bytes, payload.len() as u32);
    assert_eq!(payload_metadata.first_rtype, 0xE0);
    assert_eq!(payload_metadata.first_publisher_id, 7);
    assert_eq!(payload_metadata.first_instrument_id, 101);
    assert_eq!(payload_metadata.first_ts_event_ns, 1_000);
}

#[test]
fn upstream_dbn_metadata_rejects_depth_envelope_wrong_size_expected() {
    let mut spot = test_depth_envelope_record(0xE0, 104, 101, 1_000);
    spot[0] = 12;

    let err = derive_upstream_dbn_payload_metadata(spot.as_slice(), 1024)
        .expect_err("custom envelope with wrong fixed length must fail closed");

    assert!(format!("{err:#}").contains("fixed-size record length"));
}

#[test]
fn upstream_dbn_record_metadata_at_matches_payload_metadata_expected() {
    let first = test_upstream_dbn_record(101, 1_000);
    let second = test_upstream_dbn_record(202, 2_000);
    let mut payload = Vec::new();
    payload.extend_from_slice(&first);
    payload.extend_from_slice(&second);

    let first_metadata = derive_upstream_dbn_record_metadata_at(payload.as_slice(), 0, 128)
        .expect("first record metadata");
    assert_eq!(first_metadata.record_len, first.len());
    assert_eq!(first_metadata.record_end_offset, first.len());
    assert_eq!(first_metadata.metadata.record_count, 1);
    assert_eq!(
        first_metadata.metadata.payload_len_bytes,
        first.len() as u32
    );
    assert_eq!(first_metadata.metadata.first_publisher_id, 7);
    assert_eq!(first_metadata.metadata.first_instrument_id, 101);
    assert_eq!(first_metadata.metadata.first_ts_event_ns, 1_000);

    let second_metadata =
        derive_upstream_dbn_record_metadata_at(payload.as_slice(), first.len(), 128)
            .expect("second record metadata");
    assert_eq!(second_metadata.record_len, second.len());
    assert_eq!(second_metadata.record_end_offset, payload.len());
    assert_eq!(second_metadata.metadata.record_count, 1);
    assert_eq!(second_metadata.metadata.first_instrument_id, 202);

    let payload_metadata = derive_upstream_dbn_payload_metadata(payload.as_slice(), 128)
        .expect("full payload metadata");
    assert_eq!(payload_metadata.record_count, 2);
    assert_eq!(payload_metadata.payload_len_bytes, payload.len() as u32);
    assert_eq!(payload_metadata.first_instrument_id, 101);
    assert_eq!(payload_metadata.first_ts_event_ns, 1_000);
}

#[test]
fn direct_raw_segment_seal_matches_generic_page_aligned_seal_expected() {
    let first = [1u8, 2, 3];
    let second = [4u8; 17];
    let payloads: [&[u8]; 2] = [&first, &second];
    let batch = TestRawBatch {
        payloads: &payloads,
    };
    let limits = AppendLimits {
        max_record_bytes: 1024,
        max_raw_record_bytes: 1024,
        records_bytes_max: 8192,
        block_bytes_total_max: 8192,
        require_single_pass_crc32c: false,
        page_size: 4096,
    };
    let policy = SealRuntimePolicy::no_bp_hot_path(DcqKind::Raw);
    let mut records_region = Vec::with_capacity(limits.records_bytes_max as usize);
    let mut generic_bytes = Vec::with_capacity(limits.block_bytes_total_max as usize);
    let (generic_header, generic_footer) = seal_raw_capture_payload_batch_into(
        7,
        11,
        &batch,
        limits,
        &mut records_region,
        &mut generic_bytes,
        policy,
    )
    .expect("generic raw seal");
    let mut segment_window = vec![0xa5; limits.block_bytes_total_max as usize];
    let (direct_header, direct_footer) = seal_raw_capture_payload_batch_into_segment(
        7,
        11,
        &batch,
        limits,
        &mut segment_window,
        policy,
    )
    .expect("direct raw seal");

    assert_eq!(direct_header, generic_header);
    assert_eq!(direct_footer, generic_footer);
    assert_eq!(generic_header.block_bytes_total, 4096);
    assert_eq!(
        &segment_window[..generic_bytes.len()],
        generic_bytes.as_slice()
    );
}

#[test]
fn preplanned_trusted_normalized_segment_seal_matches_existing_seal_expected() {
    let first = test_upstream_dbn_record(101, 1_000);
    let second_a = test_upstream_dbn_record(202, 2_000);
    let second_b = test_upstream_dbn_record(303, 3_000);
    let mut second = Vec::new();
    second.extend_from_slice(&second_a);
    second.extend_from_slice(&second_b);
    let payloads: [&[u8]; 2] = [&first, second.as_slice()];
    let metadata = payloads
        .iter()
        .map(|payload| derive_upstream_dbn_payload_metadata(payload, 1024))
        .collect::<Result<Vec<_>>>()
        .expect("trusted metadata");
    let batch = TestTrustedNormalizedDbnBatch {
        payloads: &payloads,
        metadata,
    };
    let limits = AppendLimits {
        max_record_bytes: 1024,
        max_raw_record_bytes: 1024,
        records_bytes_max: 8192,
        block_bytes_total_max: 8192,
        require_single_pass_crc32c: false,
        page_size: 4096,
    };
    let policy = SealRuntimePolicy::no_bp_hot_path(DcqKind::Candidate);
    let mut existing_window = vec![0xa5; limits.block_bytes_total_max as usize];
    let (existing_header, existing_footer) =
        seal_trusted_normalized_dbn_payload_batch_into_segment_strict_upstream_dbn(
            7,
            11,
            &batch,
            limits,
            &mut existing_window,
            policy,
        )
        .expect("existing trusted seal");

    let records_region_len = payloads
        .iter()
        .map(|payload| align_up(8 + payload.len(), RECORD_ALIGN_BYTES))
        .sum::<usize>();
    let block_without_pad = BLOCK_HEADER_BYTES + records_region_len + BLOCK_FOOTER_BYTES;
    let block_bytes_total = align_up(block_without_pad, limits.page_size as usize);
    let plan = TrustedNormalizedDbnSegmentSealPlan {
        records_region_len,
        tail_pad_bytes: (block_bytes_total - block_without_pad) as u32,
        block_bytes_total: block_bytes_total as u32,
        caller_record_count: 3,
    };
    let mut planned_window = vec![0xa5; limits.block_bytes_total_max as usize];
    let (planned_header, planned_footer) =
        seal_trusted_normalized_dbn_payload_batch_into_segment_strict_upstream_dbn_preplanned(
            7,
            11,
            &batch,
            limits,
            &mut planned_window,
            policy,
            plan,
        )
        .expect("preplanned trusted seal");

    assert_eq!(planned_header, existing_header);
    assert_eq!(planned_footer, existing_footer);
    assert_eq!(
        &planned_window[..existing_header.block_bytes_total as usize],
        &existing_window[..existing_header.block_bytes_total as usize]
    );
}

#[test]
fn preplanned_trusted_normalized_segment_seal_rejects_bad_plan_expected() {
    let first = test_upstream_dbn_record(101, 1_000);
    let second = test_upstream_dbn_record(202, 2_000);
    let payloads: [&[u8]; 2] = [&first, &second];
    let metadata = payloads
        .iter()
        .map(|payload| derive_upstream_dbn_payload_metadata(payload, 1024))
        .collect::<Result<Vec<_>>>()
        .expect("trusted metadata");
    let batch = TestTrustedNormalizedDbnBatch {
        payloads: &payloads,
        metadata,
    };
    let limits = AppendLimits {
        max_record_bytes: 1024,
        max_raw_record_bytes: 1024,
        records_bytes_max: 8192,
        block_bytes_total_max: 8192,
        require_single_pass_crc32c: false,
        page_size: 0,
    };
    let records_region_len = payloads
        .iter()
        .map(|payload| align_up(8 + payload.len(), RECORD_ALIGN_BYTES))
        .sum::<usize>();
    let bad_records_region_len = records_region_len - RECORD_ALIGN_BYTES;
    let plan = TrustedNormalizedDbnSegmentSealPlan {
        records_region_len: bad_records_region_len,
        tail_pad_bytes: 0,
        block_bytes_total: (BLOCK_HEADER_BYTES + bad_records_region_len + BLOCK_FOOTER_BYTES)
            as u32,
        caller_record_count: 2,
    };
    let mut segment_window = vec![0xa5; limits.block_bytes_total_max as usize];
    let err =
        seal_trusted_normalized_dbn_payload_batch_into_segment_strict_upstream_dbn_preplanned(
            7,
            11,
            &batch,
            limits,
            &mut segment_window,
            SealRuntimePolicy::no_bp_hot_path(DcqKind::Candidate),
            plan,
        )
        .expect_err("bad preplanned records region must fail closed");

    assert!(matches!(err, DcqError::FailClosed(_)));
}

#[test]
#[allow(unsafe_code)]
fn fused_record_rejects_overlap_before_mutating_slot_expected() {
    let mut slot = vec![0xa5; 64];
    slot[8..16].copy_from_slice(&[1, 2, 3, 4, 5, 6, 7, 8]);
    let before = slot.clone();
    let ptr = slot.as_mut_ptr();
    let len = slot.len();
    let policy = SealRuntimePolicy::cold_path();
    let dispatch = resolve_crc32c_append_dispatch(policy);

    // SAFETY: the test deliberately constructs overlapping source and
    // destination slices to verify the fail-closed guard. The function
    // must reject them before writing.
    let err = unsafe {
        let slot_mut = std::slice::from_raw_parts_mut(ptr, len);
        let payload = std::slice::from_raw_parts(ptr.add(8), 8);
        write_framed_record_fused_crc32c(0, slot_mut, payload, len, false, policy, dispatch)
            .expect_err("overlapping payload must be rejected")
    };

    assert!(matches!(err, DcqError::FailClosed(_)));
    assert_eq!(slot, before);
}

#[test]
fn block_header_rejects_total_size_overflow_expected() {
    let header = BlockHeader {
        block_bytes_total: u32::MAX,
        record_count: 1,
        records_bytes: u32::MAX,
        tail_pad_bytes: 0,
        group_id: 1,
        record_seq_start: 0,
        record_kind: RecordKind::RawCapture,
    };

    let err = header
        .to_bytes()
        .expect_err("overflowing block total must fail closed");
    assert!(matches!(
        err,
        DcqError::InvalidFormat("block_bytes_total", _)
    ));
}
