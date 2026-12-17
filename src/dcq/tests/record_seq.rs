use dcq::{seal_homogeneous_block, AppendLimits, AppendRecord, RecordKind};

#[test]
fn seq_definitions_match() {
    let sealed = seal_homogeneous_block(
        7,
        100,
        &[
            AppendRecord {
                kind: RecordKind::NormalizedDbn,
                payload: vec![1, 2, 3],
                metadata: Some(Default::default()),
            },
            AppendRecord {
                kind: RecordKind::NormalizedDbn,
                payload: vec![4, 5],
                metadata: Some(Default::default()),
            },
        ],
        AppendLimits {
            max_record_bytes: 1024,
            max_raw_record_bytes: 1024,
            records_bytes_max: 16 * 1024,
            block_bytes_total_max: 64 * 1024,
            require_single_pass_crc32c: true,
            page_size: 0,
        },
    )
    .expect("seal");
    assert_eq!(sealed.header.record_seq_start, 100);
    assert_eq!(
        sealed.header.record_seq_start + sealed.header.record_count as u64,
        102
    );
}

#[test]
fn record_seq_semantics() {
    let first = seal_homogeneous_block(
        11,
        0,
        &[AppendRecord {
            kind: RecordKind::NormalizedDbn,
            payload: b"a".to_vec(),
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
    .expect("first");
    let second = seal_homogeneous_block(
        12,
        first.header.record_seq_start + first.header.record_count as u64,
        &[AppendRecord {
            kind: RecordKind::NormalizedDbn,
            payload: b"b".to_vec(),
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
    .expect("second");
    assert_eq!(first.header.record_seq_start, 0);
    assert_eq!(second.header.record_seq_start, 1);
}
