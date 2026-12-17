use dcq::{seal_homogeneous_block, AppendLimits, AppendRecord, RecordKind, DIAG_HEADER_BYTES};

#[test]
fn diag_framing_valid() {
    let mut diag_header = [0u8; DIAG_HEADER_BYTES];
    diag_header[0..4].copy_from_slice(&u32::from_le_bytes(*b"OQD3").to_le_bytes());
    diag_header[4..6].copy_from_slice(&1u16.to_le_bytes());
    diag_header[6..8].copy_from_slice(&(DIAG_HEADER_BYTES as u16).to_le_bytes());
    diag_header[8..12].copy_from_slice(&1u32.to_le_bytes());
    diag_header[12..16].copy_from_slice(&1u32.to_le_bytes());
    diag_header[16..24].copy_from_slice(&5u64.to_le_bytes());
    diag_header[24..32].copy_from_slice(&0u64.to_le_bytes());

    let mut payload = Vec::new();
    payload.extend_from_slice(&4u32.to_le_bytes()); // frame len
    payload.extend_from_slice(&32u32.to_le_bytes()); // diag len (>= DIAG_HEADER_BYTES)
    payload.extend_from_slice(&[0x11, 0x22, 0x33, 0x44]); // frame bytes
    payload.extend_from_slice(&diag_header); // diag bytes

    let sealed = seal_homogeneous_block(
        5,
        1,
        &[AppendRecord {
            kind: RecordKind::QuarRaw,
            payload,
            metadata: Some(Default::default()),
        }],
        AppendLimits {
            max_record_bytes: 1024,
            max_raw_record_bytes: 1024,
            records_bytes_max: 16 * 1024,
            block_bytes_total_max: 64 * 1024,
            require_single_pass_crc32c: true,
            page_size: 0,
        },
    )
    .expect("seal quarantine");
    assert_eq!(sealed.header.record_count, 1);
}
