use std::fs::OpenOptions;
use std::io::{Seek, SeekFrom, Write};

use dcq::{
    alias_normalization_profile_id, alias_payload_lineage_id, prepare_new_segment,
    recover_segment_with_config, seal_homogeneous_block, AppendLimits, AppendRecord, DcqIdentity,
    DcqKind, RecordKind, RecoveryScanConfig, RecoveryScanIoBackend, DATA_START,
};

fn identity() -> DcqIdentity {
    DcqIdentity::new(
        "node-1",
        "md.EXAMPLE.market",
        alias_payload_lineage_id(b"map-v1"),
        alias_normalization_profile_id(b"norm-v1"),
    )
    .expect("identity")
}

fn test_dbn_payload(instrument_id: u32, ts_event_ns: u64) -> Vec<u8> {
    let mut record = vec![0u8; 48];
    record[0] = 12;
    record[1] = 0;
    record[2..4].copy_from_slice(&1u16.to_le_bytes());
    record[4..8].copy_from_slice(&instrument_id.to_le_bytes());
    record[8..16].copy_from_slice(&ts_event_ns.to_le_bytes());
    record
}

#[test]
fn committed_end_min() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let partition_dir = tmp.path().join("p");
    let prepared = prepare_new_segment(
        &partition_dir,
        DcqKind::Candidate,
        1,
        0,
        100,
        2 * 1024 * 1024,
        identity(),
    )
    .expect("prepare");

    let sealed = seal_homogeneous_block(
        1,
        1,
        &[AppendRecord {
            kind: RecordKind::NormalizedDbn,
            payload: test_dbn_payload(1, 1),
            metadata: Some(Default::default()),
        }],
        AppendLimits {
            max_record_bytes: 2048,
            max_raw_record_bytes: 2048,
            records_bytes_max: 8192,
            block_bytes_total_max: 65536,
            require_single_pass_crc32c: true,
            page_size: 0,
        },
    )
    .expect("block");

    let mut file = OpenOptions::new()
        .write(true)
        .open(&prepared.path)
        .expect("open");
    file.seek(SeekFrom::Start(DATA_START as u64)).expect("seek");
    file.write_all(&sealed.bytes).expect("write");
    file.sync_all().expect("sync");

    let recovered = recover_segment_with_config(
        &prepared.path,
        RecoveryScanConfig {
            replay_index_checkpoint_required: false,
            scan_io_backend: RecoveryScanIoBackend::MmapPrefault,
            ..RecoveryScanConfig::default()
        },
    )
    .expect("recover");
    assert!(recovered.scan_validated_end > recovered.durable_committed_end_bytes);
    assert_eq!(
        recovered.committed_end_bytes,
        recovered
            .durable_committed_end_bytes
            .min(recovered.scan_validated_end)
    );
    assert_eq!(recovered.committed_end_bytes, DATA_START as u64);
}
