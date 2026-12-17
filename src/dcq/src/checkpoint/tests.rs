use super::*;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, Arc};
use std::time::Duration;

fn expected_test_checkpoint_payload(seq: u64) -> Vec<u8> {
    let mut payload = Vec::with_capacity(PUBLISHER_CHECKPOINT_PAYLOAD_BYTES_V1);
    payload.extend_from_slice(&seq.to_le_bytes());
    if seq.is_multiple_of(2) {
        payload.extend_from_slice(&(!seq).to_le_bytes());
    }
    payload
}

fn validate_test_checkpoint_snapshot(
    epoch: u64,
    seq: u64,
    end_bytes_at_emit: u64,
    payload: &[u8],
) -> std::result::Result<(), String> {
    if epoch != 0 {
        return Err(format!("unexpected checkpoint epoch {epoch}"));
    }
    if end_bytes_at_emit != seq.saturating_mul(64) {
        return Err(format!(
            "torn checkpoint end bytes: seq={seq} end={end_bytes_at_emit}"
        ));
    }
    let expected_payload = expected_test_checkpoint_payload(seq);
    if payload != expected_payload.as_slice() {
        return Err(format!(
            "torn checkpoint payload: seq={seq} len={} expected_len={}",
            payload.len(),
            expected_payload.len()
        ));
    }
    Ok(())
}

#[test]
fn snapshot_registry_write_contention_does_not_hard_stop_expected() {
    let unique_path = PathBuf::from(format!(
        "__dcq_checkpoint_registry_lock_free_missing_{}_{}",
        std::process::id(),
        std::thread::current().name().unwrap_or("unnamed")
    ));
    let write_guard = segment_checkpoint_states()
        .write()
        .expect("lock checkpoint registry writer");
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        let result = load_segment_checkpoint_states(&unique_path).map(|states| states.is_none());
        tx.send(result)
            .expect("send load result after contention release");
    });

    std::thread::sleep(Duration::from_millis(10));
    drop(write_guard);

    let result = rx
        .recv_timeout(Duration::from_secs(2))
        .expect("load result should arrive without hard-stop");
    let is_none = result.expect("snapshot load should succeed after contention");
    assert!(is_none);
}

#[test]
fn checkpoint_public_publish_rejects_epoch_seq_regression_expected() {
    let state = TailerCheckpointState::new();
    state
        .publish(0, 2, 128, &[1u8; PUBLISHER_CHECKPOINT_PAYLOAD_BYTES_V1])
        .expect("initial checkpoint publish succeeds");

    let err = state
        .publish(0, 1, 128, &[2u8; PUBLISHER_CHECKPOINT_PAYLOAD_BYTES_V1])
        .expect_err("public checkpoint publish must reject seq regression");
    assert!(matches!(err, DcqError::HardStop(_)));
}

#[test]
fn checkpoint_single_writer_shorter_payload_does_not_leak_old_tail_expected() {
    let state = TailerCheckpointState::new();
    state
        .publish_single_writer_monotonic(
            0,
            1,
            128,
            &[0xabu8; PUBLISHER_CHECKPOINT_PAYLOAD_BYTES_V1],
        )
        .expect("initial single-writer checkpoint publish succeeds");
    state
        .publish_single_writer_monotonic(
            0,
            2,
            256,
            &[0xcdu8; RAW_TERMINAL_CHECKPOINT_PAYLOAD_BYTES_V1],
        )
        .expect("shorter single-writer checkpoint publish succeeds");

    let (epoch, seq, end_bytes_at_emit, payload) = state.snapshot().expect("checkpoint snapshot");
    assert_eq!((epoch, seq, end_bytes_at_emit), (0, 2, 256));
    assert_eq!(
        payload,
        vec![0xcdu8; RAW_TERMINAL_CHECKPOINT_PAYLOAD_BYTES_V1]
    );

    let mut slot = [0u8; DCS_COMMIT_MARKER_ENTRY_BYTES as usize];
    encode_checkpoint_entry_slot(
        TAILER_ID_RAW_TERMINAL,
        epoch,
        seq,
        end_bytes_at_emit,
        &payload,
        &mut slot,
    )
    .expect("encode checkpoint entry");
    assert!(
        slot[40 + RAW_TERMINAL_CHECKPOINT_PAYLOAD_BYTES_V1..40 + CHECKPOINT_ENTRY_PAYLOAD_MAX]
            .iter()
            .all(|byte| *byte == 0)
    );
}

#[test]
fn checkpoint_single_writer_snapshot_never_observes_torn_publish_expected() {
    let state = Arc::new(TailerCheckpointState::new());
    let done = Arc::new(AtomicBool::new(false));
    let (tx, rx) = mpsc::channel::<std::result::Result<(), String>>();

    let writer_state = state.clone();
    let writer_done = done.clone();
    let writer = std::thread::spawn(move || {
        for seq in 1..=50_000u64 {
            let payload = expected_test_checkpoint_payload(seq);
            writer_state
                .publish_single_writer_monotonic(0, seq, seq.saturating_mul(64), &payload)
                .expect("single-writer publish succeeds");
        }
        writer_done.store(true, Ordering::Release);
    });

    let reader_state = state.clone();
    let reader_done = done.clone();
    let reader = std::thread::spawn(move || {
        while !reader_done.load(Ordering::Acquire) {
            if let Some((epoch, seq, end_bytes_at_emit, payload)) = reader_state.snapshot() {
                if let Err(error) =
                    validate_test_checkpoint_snapshot(epoch, seq, end_bytes_at_emit, &payload)
                {
                    let _ = tx.send(Err(error));
                    return;
                }
            }
            std::hint::spin_loop();
        }
        for _ in 0..1024 {
            if let Some((epoch, seq, end_bytes_at_emit, payload)) = reader_state.snapshot() {
                if let Err(error) =
                    validate_test_checkpoint_snapshot(epoch, seq, end_bytes_at_emit, &payload)
                {
                    let _ = tx.send(Err(error));
                    return;
                }
            }
        }
        tx.send(Ok(())).expect("send checkpoint stress result");
    });

    writer.join().expect("checkpoint writer thread");
    let result = rx
        .recv_timeout(Duration::from_secs(2))
        .expect("checkpoint stress reader result");
    reader.join().expect("checkpoint reader thread");
    result.expect("checkpoint snapshot reader must not observe torn state");
}
