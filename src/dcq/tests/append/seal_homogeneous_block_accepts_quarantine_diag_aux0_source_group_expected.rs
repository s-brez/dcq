use super::*;

#[test]
fn seal_homogeneous_block_accepts_quarantine_diag_aux0_source_group_expected() {
    let limits = AppendLimits {
        max_record_bytes: 1024,
        max_raw_record_bytes: 1024,
        records_bytes_max: 16 * 1024,
        block_bytes_total_max: 64 * 1024,
        require_single_pass_crc32c: true,
        page_size: 4096,
    };
    let payload = quarantine_payload(8, quarantine_diag_header(9, 0));
    let records = vec![AppendRecord {
        kind: RecordKind::QuarRaw,
        payload,
        metadata: Some(Default::default()),
    }];
    seal_homogeneous_block(11, 1, &records, limits)
        .expect("aux0 carries source group id, not quarantine block group id");
}
