use super::{DcqError, DirectNoBpSink, FastQueue, FastQueueConfig, NoBpFastQueueAdapter, NoBpSink};
use dcq::{
    alias_normalization_profile_id, alias_payload_lineage_id, decode_incident_ledger_entry,
    parse_dcs_record_region, prepare_new_segment, read_ledger_entries, recover_segment,
    run_runtime_no_bp_ingest_gate, AppendLimits, BarrierBackend, BlockHeader, DcqIdentity, DcqKind,
    IncidentLedgerReason, IncidentRecoveryState, NoBpIngestMetrics, RecordKind,
    RuntimeDurabilityAppender, RuntimeDurabilityState, RuntimeNoBpIngestInput,
    RuntimeRawCaptureSink, RuntimeTransportLineage, TailerCommitted, BLOCK_HEADER_BYTES,
};

fn queue(bytes: u32, max_payload: u32) -> FastQueue {
    FastQueue::create(
        FastQueueConfig::new(bytes)
            .with_block_alignment(8)
            .with_write_block_bytes(0)
            .with_max_payload_bytes(max_payload),
    )
    .unwrap()
}

#[test]
fn scratch_and_direct_reads_preserve_exact_bytes_across_wraps() {
    const RECORDS: usize = 100_000;
    const SIZES: &[usize] = &[8, 9, 15, 16, 56, 63, 64, 127, 255, 256, 512];
    let queue = queue(8192, 512);
    let mut scratch = NoBpFastQueueAdapter::new(&queue, "scratch", 512).unwrap();
    let mut direct = NoBpFastQueueAdapter::new_direct_read_required(&queue, "direct", 512).unwrap();
    let mut scratch_sink = NoBpSink::with_capacity(512);
    let mut direct_sink = DirectNoBpSink::with_capacity(512);
    direct.validate_direct_read_sink(&mut direct_sink).unwrap();
    let mut producer = queue.producer().unwrap();
    let mut bytes = 0u64;
    let mut frames = [[0u8; 512]; 8];
    for first in (0..RECORDS).step_by(frames.len()) {
        for (offset, frame) in frames.iter_mut().enumerate() {
            let seq = first + offset;
            let payload = &mut frame[..SIZES[seq % SIZES.len()]];
            payload[..8].copy_from_slice(&(seq as u64).to_le_bytes());
            for (i, byte) in payload[8..].iter_mut().enumerate() {
                *byte = (seq * 17 + i) as u8;
            }
            producer.write(payload).unwrap();
            bytes += payload.len() as u64;
        }
        for (offset, frame) in frames.iter().enumerate() {
            let seq = first + offset;
            let expected = &frame[..SIZES[seq % SIZES.len()]];
            assert!(scratch.poll_once(&mut scratch_sink).unwrap());
            assert!(direct.poll_once_direct_required(&mut direct_sink).unwrap());
            assert_eq!(scratch_sink.payload.as_slice(), expected, "scratch {seq}");
            assert_eq!(direct_sink.payload(), expected, "direct {seq}");
        }
    }
    assert!(!scratch.poll_once(&mut scratch_sink).unwrap());
    assert!(!direct.poll_once_direct_required(&mut direct_sink).unwrap());
    assert_eq!(scratch_sink.records_seen, RECORDS as u64);
    assert_eq!(direct_sink.records_seen, RECORDS as u64);
    for adapter in [scratch, direct] {
        let metrics = adapter.metrics_snapshot_hot_path();
        assert_eq!(metrics.fastqueue_ingest_bytes_total, bytes);
        assert_eq!(metrics.fastqueue_overwrite_events_total, 0);
        assert_eq!(metrics.fastqueue_invalid_size_total, 0);
        assert_eq!(metrics.dcq_ingest_contract_violations_total, 0);
    }
}

fn assert_incident(
    metrics: NoBpIngestMetrics,
    reason: IncidentLedgerReason,
    prefix: &str,
    counter: &str,
) {
    let dir = tempfile::tempdir().unwrap();
    let ledger_path = dir.path().join("incident.log");
    let result = run_runtime_no_bp_ingest_gate(RuntimeNoBpIngestInput {
        metrics,
        certified: true,
        lossless_required: false,
        lossless_before: true,
        ledger_path: &ledger_path,
        lineage: RuntimeTransportLineage {
            node_id: "node-a",
            subject: "md.EXAMPLE.market",
            payload_lineage_id: "mv2-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            normalization_profile_id: "nv2-bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
        },
    });
    assert!(matches!(result, Err(DcqError::HardStop(_))));
    let entries = read_ledger_entries(&ledger_path).unwrap();
    assert_eq!(entries.len(), 1);
    let record = decode_incident_ledger_entry(&entries[0]).unwrap();
    assert_eq!(record.reason, reason);
    assert_eq!(
        record.recovery_state,
        IncidentRecoveryState::OperatorRequired
    );
    assert!(!record.invalid_segment);
    assert!(record.detail.starts_with(prefix));
    assert!(record.detail.contains(counter));
}

fn assert_committed_payloads(
    adapter: &mut NoBpFastQueueAdapter,
    sink: &mut RuntimeRawCaptureSink,
    expected: &[&[u8]],
) {
    let dir = tempfile::tempdir().unwrap();
    let identity = DcqIdentity::new(
        "node-a",
        "md.EXAMPLE.market",
        alias_payload_lineage_id(b"map-v1"),
        alias_normalization_profile_id(b"norm-v1"),
    )
    .unwrap();
    let segment =
        prepare_new_segment(dir.path(), DcqKind::Raw, 1, 0, 1, 2 << 20, identity).unwrap();
    let mut writer = RuntimeDurabilityAppender::new(
        &segment.path,
        AppendLimits {
            max_record_bytes: 256,
            max_raw_record_bytes: 256,
            records_bytes_max: 16 << 10,
            block_bytes_total_max: 32 << 10,
            require_single_pass_crc32c: true,
            page_size: 0,
        },
        BarrierBackend::Syscall,
        RuntimeDurabilityState::default(),
    )
    .unwrap();
    let mut end = 0;
    for index in 0..expected.len() {
        if index != 0 {
            assert!(adapter.poll_once(sink).unwrap());
        }
        assert!(sink.has_staged_payload());
        end = writer.commit_staged_raw(sink).unwrap().committed_end_bytes;
        assert!(!sink.has_staged_payload());
    }
    assert!(!adapter.poll_once(sink).unwrap());
    assert_eq!(
        writer.state().raw_disposition_seq_next,
        expected.len() as u64
    );
    drop(writer);

    let recovered = recover_segment(&segment.path).unwrap();
    assert_eq!(recovered.committed_group_id, expected.len() as u64);
    assert_eq!(recovered.committed_end_bytes, end);
    assert_eq!(recovered.raw_record_range, Some(0..expected.len() as u64));
    let mut tailer = TailerCommitted::new(&segment.path);
    for (seq, &payload) in expected.iter().enumerate() {
        let block = tailer.next_committed_block(end).unwrap().unwrap();
        let header =
            BlockHeader::from_bytes(block[..BLOCK_HEADER_BYTES].try_into().unwrap()).unwrap();
        assert_eq!(header.record_kind, RecordKind::RawCapture);
        assert_eq!(header.record_seq_start, seq as u64);
        assert_eq!(header.record_count, 1);
        let region = &block[BLOCK_HEADER_BYTES..BLOCK_HEADER_BYTES + header.records_bytes as usize];
        let records =
            parse_dcs_record_region(region, header.record_kind, header.tail_pad_bytes).unwrap();
        assert_eq!(records.payloads, [payload]);
    }
    assert!(tailer.next_committed_block(end).unwrap().is_none());
}

fn stage_first(adapter: &mut NoBpFastQueueAdapter, sink: &mut RuntimeRawCaptureSink, direct: bool) {
    if direct {
        assert!(adapter.poll_once_direct_required(sink).unwrap());
    } else {
        assert!(adapter.poll_once(sink).unwrap());
    }
    assert!(sink.has_staged_payload());
}

#[test]
fn zero_length_record_survives_raw_commit_and_replay() {
    for direct in [false, true] {
        let queue = queue(1024, 256);
        let mut adapter = NoBpFastQueueAdapter::new(&queue, "empty", 256).unwrap();
        let mut sink = RuntimeRawCaptureSink::new(256).unwrap();
        let mut producer = queue.producer().unwrap();
        producer.write(&[]).unwrap();
        stage_first(&mut adapter, &mut sink, direct);
        assert_committed_payloads(&mut adapter, &mut sink, &[b""]);
    }
}

#[test]
fn staged_guard_preserves_pending_bytes_and_unread_cursor() {
    for direct in [false, true] {
        let queue = queue(1024, 256);
        let mut adapter = NoBpFastQueueAdapter::new(&queue, "staged", 256).unwrap();
        let mut sink = RuntimeRawCaptureSink::new(256).unwrap();
        let mut producer = queue.producer().unwrap();
        producer.write(b"first").unwrap();
        producer.write(b"second").unwrap();
        stage_first(&mut adapter, &mut sink, direct);
        let cursor = adapter.consumer_cursor_snapshot();
        assert!(matches!(
            adapter.poll_once(&mut sink),
            Err(DcqError::HardStop(
                "raw ingress sink has uncommitted staged payload"
            ))
        ));
        assert_eq!(adapter.consumer_cursor_snapshot(), cursor);
        let metrics = adapter.metrics_snapshot_hot_path();
        assert_eq!(metrics.dcq_ingest_contract_violations_total, 1);
        assert_eq!(metrics.fastqueue_overwrite_events_total, 0);
        assert_committed_payloads(&mut adapter, &mut sink, &[b"first", b"second"]);
        assert_incident(
            metrics,
            IncidentLedgerReason::ValidationFailure,
            "INGEST_NO_BP_CONTRACT_VIOLATION",
            "dcq_ingest_contract_violations_total=1",
        );
    }
}

#[test]
fn overwrite_behind_staged_sink_takes_precedence_over_contract_violation() {
    for direct in [false, true] {
        let queue = queue(1024, 256);
        let mut adapter = NoBpFastQueueAdapter::new(&queue, "overwrite", 256).unwrap();
        let mut sink = RuntimeRawCaptureSink::new(256).unwrap();
        let mut producer = queue.producer().unwrap();
        producer.write(b"first").unwrap();
        stage_first(&mut adapter, &mut sink, direct);
        for _ in 0..8 {
            producer.write(&[0xab; 240]).unwrap();
        }
        assert!(matches!(
            adapter.poll_once(&mut sink),
            Err(DcqError::HardStop(
                "fastqueue overflow/overwrite detected in no_bp lane"
            ))
        ));
        assert!(sink.has_staged_payload());
        let metrics = adapter.metrics_snapshot_hot_path();
        assert_eq!(metrics.fastqueue_overwrite_events_total, 1);
        assert!(metrics.fastqueue_consumer_overwrite_lag_bytes > 1024);
        assert_eq!(metrics.dcq_ingest_contract_violations_total, 0);
        assert_incident(
            metrics,
            IncidentLedgerReason::FastqueueOverwrite,
            "INGEST_NO_BP_DATA_LOSS",
            "fastqueue_overwrite_events_total=1",
        );
    }
}
