use dcq::{crc32c_of_excluding, BlockHeader, RecordKind, BLOCK_FOOTER_BYTES, BLOCK_HEADER_BYTES};

const BLOCK_HEADER_CRC_OFFSET: usize = 48;

#[test]
fn block_header_valid() {
    let records_bytes = 96u32;
    let header = BlockHeader {
        block_bytes_total: BLOCK_HEADER_BYTES as u32 + records_bytes + BLOCK_FOOTER_BYTES as u32,
        record_count: 3,
        records_bytes,
        tail_pad_bytes: 0,
        group_id: 7,
        record_seq_start: 11,
        record_kind: RecordKind::NormalizedDbn,
    };

    let bytes = header.to_bytes().expect("serialize");
    let parsed = BlockHeader::from_bytes(&bytes).expect("parse");
    assert_eq!(parsed, header);
}

#[test]
fn block_header_rejects_zero_record_count() {
    let header = BlockHeader {
        block_bytes_total: BLOCK_HEADER_BYTES as u32 + BLOCK_FOOTER_BYTES as u32,
        record_count: 0,
        records_bytes: 0,
        tail_pad_bytes: 0,
        group_id: 1,
        record_seq_start: 0,
        record_kind: RecordKind::ReplayAdmitRange,
    };
    assert!(header.to_bytes().is_err());
}

#[test]
fn block_header_rejects_invalid_total() {
    let header = BlockHeader {
        block_bytes_total: 123,
        record_count: 1,
        records_bytes: 8,
        tail_pad_bytes: 0,
        group_id: 1,
        record_seq_start: 0,
        record_kind: RecordKind::NormalizedDbn,
    };
    assert!(header.to_bytes().is_err());
}

#[test]
fn block_header_allows_records_bytes_including_tail_pad_expected() {
    let records_bytes = 112u32;
    let header = BlockHeader {
        block_bytes_total: BLOCK_HEADER_BYTES as u32 + records_bytes + BLOCK_FOOTER_BYTES as u32,
        record_count: 2,
        records_bytes,
        tail_pad_bytes: 16,
        group_id: 9,
        record_seq_start: 0,
        record_kind: RecordKind::ReplayAdmitRange,
    };
    let bytes = header.to_bytes().expect("serialize");
    let parsed = BlockHeader::from_bytes(&bytes).expect("parse");
    assert_eq!(parsed, header);
}

#[test]
fn block_header_rejects_tail_pad_exceeding_records_bytes_expected() {
    let header = BlockHeader {
        block_bytes_total: BLOCK_HEADER_BYTES as u32 + 7 + BLOCK_FOOTER_BYTES as u32,
        record_count: 1,
        records_bytes: 7,
        tail_pad_bytes: 8,
        group_id: 1,
        record_seq_start: 0,
        record_kind: RecordKind::ReplayIndexCheckpoint,
    };
    assert!(header.to_bytes().is_err());
}

#[test]
fn block_header_rejects_overflowing_total_after_crc_validation_expected() {
    let header = BlockHeader {
        block_bytes_total: BLOCK_HEADER_BYTES as u32 + 8 + BLOCK_FOOTER_BYTES as u32,
        record_count: 1,
        records_bytes: 8,
        tail_pad_bytes: 0,
        group_id: 1,
        record_seq_start: 0,
        record_kind: RecordKind::RawCapture,
    };
    let mut bytes = header.to_bytes().expect("serialize");
    bytes[16..20].copy_from_slice(&u32::MAX.to_le_bytes());
    let crc = crc32c_of_excluding(&bytes, BLOCK_HEADER_CRC_OFFSET..BLOCK_HEADER_CRC_OFFSET + 4)
        .expect("recompute header crc");
    bytes[BLOCK_HEADER_CRC_OFFSET..BLOCK_HEADER_CRC_OFFSET + 4].copy_from_slice(&crc.to_le_bytes());

    let err = BlockHeader::from_bytes(&bytes).expect_err("overflowing total must fail closed");
    assert!(format!("{err}").contains("block_bytes_total"));
}
