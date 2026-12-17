use super::*;
use crate::ingest::{NoBpFastQueueAdapter, NoBpPayloadCopyError};
use fastqueue::{
    FastQueue, FastQueueConfig, PayloadCopier, PayloadCopyAction, PayloadCopyHandler,
    PayloadCopyOutcome, PayloadPrefix, Producer,
};

// One record occupies 72 bytes in each queue. Sixteen writes exceed the 1 KiB ring.
const PAYLOAD: [u8; 64] = [0x6b; 64];

struct MappedCopy<'a> {
    writer: &'a mut RuntimeDurabilityAppender,
    overwrite: Option<&'a mut Producer>,
    reject: bool,
    aborted: bool,
}

impl PayloadCopyHandler for MappedCopy<'_> {
    type Copied = RuntimeRawPayloadPendingStage;
    type Error = RuntimeRawPayloadStageFillError<DcqError>;

    #[allow(unsafe_code)]
    fn copy_payload(
        &mut self,
        prefix: PayloadPrefix<'_>,
        copier: PayloadCopier<'_>,
    ) -> std::result::Result<PayloadCopyAction<Self::Copied>, Self::Error> {
        let len = prefix.len();
        assert_eq!(len, PAYLOAD.len());
        assert_eq!(prefix.bytes(), &PAYLOAD[..8]);
        let (projected, ready) = self.writer.raw_payload_stage_projection(len).unwrap();
        assert!(ready);
        let stride = crate::constants::DCS_RECORD_HEADER_BYTES + len;
        let pending = self
            .writer
            .prepare_raw_payload_into_open_block_with_prevalidated_crc(
                len,
                stride as u64,
                projected,
                stride,
                |slot| {
                    // SAFETY: Offset zero is aligned, len covers this exact record and the
                    // handler checks for overwrite before returning a cursor token.
                    unsafe { slot.copy_fastqueue_aligned_range_prevalidated(0, len, copier) }
                        .unwrap();
                    if self.reject {
                        return Err(DcqError::BarrierPressure(crate::BarrierPressure::InFlight));
                    }
                    Ok(())
                },
            )?;
        #[cfg(target_os = "linux")]
        assert!(self
            .writer
            .mapped_segment
            .writes
            .as_ref()
            .unwrap()
            .has_pending_work());
        if let Some(producer) = self.overwrite.as_mut() {
            for _ in 0..16 {
                producer.write(&[0x9c; PAYLOAD.len()]).unwrap();
            }
        }
        Ok(PayloadCopyAction::Copied(pending))
    }

    fn abort_copied(&mut self, pending: Self::Copied) {
        assert!(!self.aborted);
        pending.discard();
        self.aborted = true;
    }
}

#[cfg(target_os = "linux")]
fn track_pending_fill(writer: &mut RuntimeDurabilityAppender) {
    use crate::barrier::write_deadline::{MappedWriteClock, SelectedFile, WriteClock};
    use std::os::unix::fs::MetadataExt;

    let header = crate::read_segment_header(&writer.segment_path).unwrap();
    let file = SelectedFile {
        inode: std::fs::metadata(&writer.segment_path).unwrap().ino(),
        file_id: header.file_id,
        generation: header.segment_gen,
    };
    let clock = Arc::new(WriteClock::with_empty_prefix_for_test(
        Duration::from_secs(60),
        true,
    ));
    clock.select(file).unwrap();
    let mapping = MappedWriteClock::new(clock, file).unwrap();
    mapping.set_capacity(8).unwrap();
    writer.mapped_segment.writes = Some(mapping);
}

fn assert_unaccepted(writer: &RuntimeDurabilityAppender, adapter: &NoBpFastQueueAdapter) {
    assert_eq!(writer.open_raw_block_record_count(), 0);
    assert_eq!(writer.staged_raw_disposition_seq_next(), 0);
    assert_eq!(writer.submitted_raw_disposition_seq_next(), 0);
    assert_eq!(writer.in_flight_commit_count(), 0);
    assert_eq!(writer.state(), RuntimeDurabilityState::default());
    assert_eq!(
        adapter
            .metrics_snapshot_hot_path()
            .fastqueue_ingest_bytes_total,
        0
    );
    #[cfg(target_os = "linux")]
    assert!(!writer
        .mapped_segment
        .writes
        .as_ref()
        .unwrap()
        .has_pending_work());
}

#[test]
fn staging_equivalence_retries_pressure_but_aborts_post_copy_overwrite() {
    for overwrite in [false, true] {
        let (_tmp, mut writer) = runtime_durability_for_ordered_completion_test();
        #[cfg(target_os = "linux")]
        track_pending_fill(&mut writer);
        writer
            .ensure_raw_payload_stage_pretouched(PAYLOAD.len())
            .unwrap();
        let queue = FastQueue::create(
            FastQueueConfig::new(1024)
                .with_block_alignment(8)
                .with_write_block_bytes(0)
                .with_max_payload_bytes(256),
        )
        .unwrap();
        let mut adapter =
            NoBpFastQueueAdapter::new_direct_read_required(&queue, "pending-fill", 256).unwrap();
        let mut producer = queue.producer().unwrap();
        producer.write(&PAYLOAD).unwrap();
        let start = adapter.consumer_cursor_snapshot();
        let mut prefix = [0; 8];
        let mut handler = MappedCopy {
            writer: &mut writer,
            overwrite: None,
            reject: true,
            aborted: false,
        };
        let result = adapter
            .copy_current_payload_prefix_handler_prevalidated_fallible(&mut prefix, &mut handler);
        assert!(matches!(
            result,
            Err(NoBpPayloadCopyError::Copy(
                RuntimeRawPayloadStageFillError::Fill(DcqError::BarrierPressure(
                    crate::BarrierPressure::InFlight
                ))
            ))
        ));
        assert_eq!(adapter.consumer_cursor_snapshot(), start);
        assert_eq!(
            adapter
                .metrics_snapshot_hot_path()
                .fastqueue_overwrite_events_total,
            0
        );
        assert_unaccepted(handler.writer, &adapter);

        handler.reject = false;
        handler.overwrite = overwrite.then_some(&mut producer);
        let result = adapter
            .copy_current_payload_prefix_handler_prevalidated_fallible(&mut prefix, &mut handler);
        assert_eq!(handler.aborted, overwrite);
        if overwrite {
            assert!(matches!(
                result,
                Err(NoBpPayloadCopyError::Dcq(DcqError::HardStop(
                    "fastqueue overflow/overwrite detected in no_bp lane"
                )))
            ));
            assert_unaccepted(&writer, &adapter);
            assert_eq!(
                adapter
                    .metrics_snapshot_hot_path()
                    .fastqueue_overwrite_events_total,
                1
            );
            assert_eq!(
                adapter.consumer_cursor_snapshot(),
                producer.read_counter_snapshot()
            );
        } else {
            let Some(PayloadCopyOutcome::Copied { value, commit }) = result.unwrap() else {
                panic!("retry must return a pending stage");
            };
            assert_eq!(adapter.consumer_cursor_snapshot(), start);
            assert_eq!(writer.open_raw_block_record_count(), 0);
            writer.finish_raw_payload_pending_stage(value).unwrap();
            assert_eq!(
                adapter.commit_payload_copy_prevalidated(commit),
                PAYLOAD.len()
            );
            assert_eq!(
                adapter.consumer_cursor_snapshot(),
                producer.read_counter_snapshot()
            );
            assert_eq!(
                adapter
                    .metrics_snapshot_hot_path()
                    .fastqueue_ingest_bytes_total,
                64
            );
            assert_eq!(writer.staged_raw_disposition_seq_next(), 1);
            assert_eq!(writer.submitted_raw_disposition_seq_next(), 0);
            assert_eq!(writer.state(), RuntimeDurabilityState::default());
        }
    }
}

#[derive(Clone, Copy)]
enum Stage {
    Direct,
    Mapped,
    Fused,
}

fn submit_block(
    writer: &mut RuntimeDurabilityAppender,
    stage: Stage,
    payload: &[u8],
) -> RuntimeDurabilityPendingCommit {
    match stage {
        Stage::Direct => return writer.submit_raw_payload_async(payload).unwrap(),
        Stage::Mapped => writer.stage_raw_payload_into_open_block(payload).unwrap(),
        Stage::Fused => writer
            .stage_raw_payload_into_open_block_with_crc(payload.len(), |slot| {
                let (head, tail) = payload.split_at(1);
                slot.copy_from_slice(head)?;
                slot.copy_from_slice(tail)
            })
            .unwrap(),
    };
    writer.flush_open_raw_block_async().unwrap()
}

#[test]
fn staging_equivalence_and_recovery_across_single_and_coalesced_barriers() {
    // Three groups fit behind one marker. With separate fences, the second
    // request can fail between two successful groups.
    let mut reference = None;
    for stage in [Stage::Direct, Stage::Mapped, Stage::Fused] {
        for limit in [1, 3] {
            for fail_second in [false, true] {
                let bytes = run_staged_barriers(stage, limit, fail_second);
                if !fail_second {
                    assert_eq!(reference.get_or_insert_with(|| bytes.clone()), &bytes);
                }
            }
        }
    }
}

fn run_staged_barriers(stage: Stage, limit: usize, fail_second: bool) -> Vec<u8> {
    let (_tmp, mut writer) = runtime_durability_for_ordered_completion_test();
    let (tx, requests, results) = install_test_barrier_worker_with_receiver(&mut writer);
    writer.single_flight_conveyor = false;
    writer.commit_intent_batching = false;
    let groups = [b"a".as_slice(), b"bcdefghi", b"jklmnopqr"]
        .map(|payload| submit_block(&mut writer, stage, payload));

    // Dispatch the whole queue deterministically. Removing the second request's
    // clock exercises the worker's own error fan-out before a fence can run.
    assert_eq!(requests.len(), 3);
    if fail_second {
        for _ in 0..3 {
            let mut request = requests.try_recv().unwrap();
            if request.submitted.group_id == 2 {
                request.residence_started_at = RuntimeTimingStart::disabled();
            }
            tx.try_send(request).unwrap();
        }
    }
    drop(tx);
    let worker = &mut writer.barrier_worker;
    drop(worker.request_tx.take());
    RuntimeBarrierWorker::run_worker_loop(
        PreparedBarrierSegmentFile::open(&writer.segment_path).unwrap(),
        None,
        requests,
        results,
        writer.commit_progress.clone(),
        worker.failed.clone(),
        worker.failed_reason.clone(),
        worker.coalesced_pairs.clone(),
        Arc::new(AtomicU64::new(0)),
        worker.phase_state.clone(),
        limit,
        limit,
        0,
        0,
        0,
        0,
    );
    assert_eq!(writer.state().raw_disposition_seq_next, 0);
    let mut out = Vec::new();
    let result = writer.poll_completed_commits_into(&mut out);
    let count = if fail_second {
        assert!(matches!(
            result,
            Err(DcqError::HardStop(
                "missing monotonic barrier submission time"
            ))
        ));
        usize::from(limit == 1)
    } else {
        assert_eq!(result.unwrap(), 3);
        assert_eq!(writer.barrier_coalesced_pairs(), (limit - 1) as u64);
        3
    };
    assert_eq!(out.len(), count);
    for (completed, submitted) in out.iter().zip(groups) {
        assert_eq!(completed.committed_group_id, submitted.group_id);
        assert_eq!(
            completed.committed_end_bytes,
            submitted.barrier_submitted_end_bytes
        );
        assert_eq!(
            completed.committed_block_bytes,
            submitted.submitted_block_bytes
        );
        assert_eq!(completed.raw_disposition_seq_next, submitted.group_id);
    }
    let end = out
        .last()
        .map_or(DATA_START as u64, |c| c.committed_end_bytes);
    assert_eq!(writer.state().committed_end_bytes, end);
    assert_eq!(writer.state().raw_disposition_seq_next, count as u64);
    let path = writer.segment_path.clone();
    drop(writer);
    let recovered = crate::recover_segment(&path).unwrap();
    assert_eq!(recovered.committed_end_bytes, end);
    assert_eq!(recovered.committed_group_id, count as u64);
    assert_eq!(
        recovered.raw_record_range,
        (count > 0).then_some(0..count as u64)
    );
    std::fs::read(path).unwrap()[DATA_START..end as usize].to_vec()
}
