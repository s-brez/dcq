use super::*;

#[test]
fn seal_homogeneous_block_rejects_quarantine_diag_magic_mismatch_expected() {
    let limits = AppendLimits {
        max_record_bytes: 1024,
        max_raw_record_bytes: 1024,
        records_bytes_max: 16 * 1024,
        block_bytes_total_max: 64 * 1024,
        require_single_pass_crc32c: true,
        page_size: 4096,
    };
    let mut header = quarantine_diag_header(11, 0);
    header[0..4].copy_from_slice(&0x4444_4444u32.to_le_bytes());
    let payload = quarantine_payload(8, header);
    let records = vec![AppendRecord {
        kind: RecordKind::QuarRaw,
        payload,
        metadata: Some(Default::default()),
    }];
    assert!(seal_homogeneous_block(11, 1, &records, limits).is_err());
}
