use super::*;

#[test]
fn seal_homogeneous_block_rejects_quarantine_prefix_mismatch_expected() {
    let limits = AppendLimits {
        max_record_bytes: 1024,
        max_raw_record_bytes: 1024,
        records_bytes_max: 16 * 1024,
        block_bytes_total_max: 64 * 1024,
        require_single_pass_crc32c: true,
        page_size: 4096,
    };
    let mut payload = Vec::new();
    payload.extend_from_slice(&8u32.to_le_bytes());
    payload.extend_from_slice(&32u32.to_le_bytes());
    payload.extend_from_slice(&[1u8; 8]);
    payload.extend_from_slice(&[2u8; 16]); // declared 32, provided 16
    let records = vec![AppendRecord {
        kind: RecordKind::QuarRaw,
        payload,
        metadata: Some(Default::default()),
    }];
    assert!(seal_homogeneous_block(5, 1, &records, limits).is_err());
}
