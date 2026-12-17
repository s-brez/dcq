use super::*;

fn coalescer() -> ReplayAdmissionCoalescer {
    ReplayAdmissionCoalescer::new(ReplayAdmissionCoalescerConfig {
        replay_admission_max_delay_us: 10_000,
        replay_admission_max_pending_records: 128,
        replay_admission_max_pending_bytes: 1 << 20,
        replay_admission_min_range_records: 16,
        replay_admission_blocks_per_sec_max: 1_000_000,
    })
    .expect("coalescer")
}

#[test]
fn register_terminal_range_merges_adjacent_admit_ranges_expected() {
    let mut coalescer = coalescer();
    for seq in 0..4 {
        coalescer
            .register_terminal_range(
                ReplayAdmissionLane::BackgroundAgent,
                TerminalRange {
                    disposition: TerminalDisposition::Admit,
                    candidate_seq_begin: seq,
                    candidate_seq_end: seq + 1,
                    pending_bytes: 8,
                    decided_at_us: 10 + seq,
                },
            )
            .expect("register range");
    }

    assert_eq!(coalescer.pending.len(), 1);
    assert_eq!(coalescer.pending_records(), 4);
    assert_eq!(coalescer.pending_bytes(), 32);
    assert_eq!(
        coalescer.pending.first().copied(),
        Some(TerminalRange {
            disposition: TerminalDisposition::Admit,
            candidate_seq_begin: 0,
            candidate_seq_end: 4,
            pending_bytes: 32,
            decided_at_us: 10,
        })
    );
}

#[test]
fn register_terminal_range_keeps_disposition_boundary_expected() {
    let mut coalescer = coalescer();
    coalescer
        .register_terminal_range(
            ReplayAdmissionLane::BackgroundAgent,
            TerminalRange {
                disposition: TerminalDisposition::Admit,
                candidate_seq_begin: 0,
                candidate_seq_end: 2,
                pending_bytes: 16,
                decided_at_us: 10,
            },
        )
        .expect("register admit");
    coalescer
        .register_terminal_range(
            ReplayAdmissionLane::BackgroundAgent,
            TerminalRange {
                disposition: TerminalDisposition::Exclude,
                candidate_seq_begin: 2,
                candidate_seq_end: 4,
                pending_bytes: 16,
                decided_at_us: 11,
            },
        )
        .expect("register exclude");

    assert_eq!(coalescer.pending.len(), 2);
    assert!(
        !coalescer.pending.spilled(),
        "small fragmented terminal ranges should stay inline"
    );
    assert_eq!(coalescer.pending_records(), 4);
    assert_eq!(coalescer.pending_bytes(), 32);
}

#[test]
fn register_terminal_range_accepts_equal_decision_timestamps_expected() {
    let mut coalescer = coalescer();
    coalescer
        .register_terminal_range(
            ReplayAdmissionLane::BackgroundAgent,
            TerminalRange {
                disposition: TerminalDisposition::Admit,
                candidate_seq_begin: 0,
                candidate_seq_end: 2,
                pending_bytes: 16,
                decided_at_us: 10,
            },
        )
        .expect("register admit");
    coalescer
        .register_terminal_range(
            ReplayAdmissionLane::BackgroundAgent,
            TerminalRange {
                disposition: TerminalDisposition::Exclude,
                candidate_seq_begin: 2,
                candidate_seq_end: 4,
                pending_bytes: 16,
                decided_at_us: 10,
            },
        )
        .expect("register equal-timestamp exclude");

    assert_eq!(coalescer.pending.len(), 2);
    assert!(!coalescer.force_emit_due(10 + 9_999));
    assert!(coalescer.force_emit_due(10 + 10_000));
}

#[test]
fn register_terminal_range_capacity_error_leaves_state_unchanged_expected() {
    let mut coalescer = coalescer();
    for seq in 0..REPLAY_ADMISSION_INLINE_METADATA {
        coalescer
            .register_terminal_range(
                ReplayAdmissionLane::BackgroundAgent,
                TerminalRange {
                    disposition: if seq % 2 == 0 {
                        TerminalDisposition::Admit
                    } else {
                        TerminalDisposition::Exclude
                    },
                    candidate_seq_begin: seq as u64,
                    candidate_seq_end: seq as u64 + 1,
                    pending_bytes: 8,
                    decided_at_us: 10 + seq as u64,
                },
            )
            .expect("register inline range");
    }
    assert!(!coalescer.pending.spilled());

    let error = coalescer
        .register_terminal_range(
            ReplayAdmissionLane::BackgroundAgent,
            TerminalRange {
                disposition: TerminalDisposition::Admit,
                candidate_seq_begin: REPLAY_ADMISSION_INLINE_METADATA as u64,
                candidate_seq_end: REPLAY_ADMISSION_INLINE_METADATA as u64 + 1,
                pending_bytes: 8,
                decided_at_us: 10 + REPLAY_ADMISSION_INLINE_METADATA as u64,
            },
        )
        .expect_err("fifth fragmented range should fail before SmallVec spill");

    assert!(matches!(
        error,
        DcqError::FailClosed(REPLAY_ADMISSION_PENDING_RANGE_CAPACITY_EXHAUSTED)
    ));
    assert_eq!(coalescer.pending.len(), REPLAY_ADMISSION_INLINE_METADATA);
    assert_eq!(
        coalescer.pending_records(),
        REPLAY_ADMISSION_INLINE_METADATA as u64
    );
    assert_eq!(
        coalescer.pending_bytes(),
        (REPLAY_ADMISSION_INLINE_METADATA as u64) * 8
    );
    assert!(!coalescer.pending.spilled());
}

#[test]
fn fragmented_emit_uses_inline_metadata_batch_expected() {
    let mut coalescer = coalescer();
    for seq in 0..REPLAY_ADMISSION_INLINE_METADATA {
        coalescer
            .register_terminal_range(
                ReplayAdmissionLane::BackgroundAgent,
                TerminalRange {
                    disposition: if seq % 2 == 0 {
                        TerminalDisposition::Admit
                    } else {
                        TerminalDisposition::Exclude
                    },
                    candidate_seq_begin: seq as u64,
                    candidate_seq_end: seq as u64 + 1,
                    pending_bytes: 8,
                    decided_at_us: 10 + seq as u64,
                },
            )
            .expect("register inline range");
    }

    let emitted = coalescer
        .emit_ready_ranges(ReplayAdmissionLane::BackgroundAgent, 10_010, false)
        .expect("emit fragmented ranges");

    assert_eq!(emitted.emitted.len(), REPLAY_ADMISSION_INLINE_METADATA);
    assert!(!emitted.emitted.spilled());
}

#[test]
fn fragmented_range_can_register_after_inline_emit_without_spill_expected() {
    let mut coalescer = coalescer();
    for seq in 0..REPLAY_ADMISSION_INLINE_METADATA {
        coalescer
            .register_terminal_range(
                ReplayAdmissionLane::BackgroundAgent,
                TerminalRange {
                    disposition: if seq % 2 == 0 {
                        TerminalDisposition::Admit
                    } else {
                        TerminalDisposition::Exclude
                    },
                    candidate_seq_begin: seq as u64,
                    candidate_seq_end: seq as u64 + 1,
                    pending_bytes: 8,
                    decided_at_us: 10 + seq as u64,
                },
            )
            .expect("register inline range");
    }

    let fifth = TerminalRange {
        disposition: TerminalDisposition::Admit,
        candidate_seq_begin: REPLAY_ADMISSION_INLINE_METADATA as u64,
        candidate_seq_end: REPLAY_ADMISSION_INLINE_METADATA as u64 + 1,
        pending_bytes: 8,
        decided_at_us: 10 + REPLAY_ADMISSION_INLINE_METADATA as u64,
    };
    assert!(matches!(
        coalescer.register_terminal_range(ReplayAdmissionLane::BackgroundAgent, fifth),
        Err(DcqError::FailClosed(
            REPLAY_ADMISSION_PENDING_RANGE_CAPACITY_EXHAUSTED
        ))
    ));

    let emitted = coalescer
        .emit_ready_ranges(ReplayAdmissionLane::BackgroundAgent, u64::MAX, false)
        .expect("emit inline chunk");
    assert_eq!(emitted.emitted.len(), REPLAY_ADMISSION_INLINE_METADATA);
    assert!(!emitted.emitted.spilled());
    assert_eq!(coalescer.pending_records(), 0);
    assert_eq!(coalescer.pending_bytes(), 0);

    coalescer
        .register_terminal_range(ReplayAdmissionLane::BackgroundAgent, fifth)
        .expect("register fifth after chunk emission");
    assert_eq!(coalescer.pending.len(), 1);
    assert_eq!(coalescer.pending_records(), 1);
    assert_eq!(coalescer.pending_bytes(), 8);
    assert!(!coalescer.pending.spilled());
}

#[test]
fn force_emit_due_tracks_oldest_terminal_decision_expected() {
    let mut coalescer = coalescer();
    coalescer
        .register_terminal_range(
            ReplayAdmissionLane::BackgroundAgent,
            TerminalRange {
                disposition: TerminalDisposition::Admit,
                candidate_seq_begin: 0,
                candidate_seq_end: 1,
                pending_bytes: 8,
                decided_at_us: 10,
            },
        )
        .expect("register admit");

    assert!(!coalescer.force_emit_due(10 + 9_999));
    assert!(coalescer.force_emit_due(10 + 10_000));
}

#[test]
fn homogeneous_emit_uses_inline_metadata_batch_expected() {
    let mut coalescer = coalescer();
    coalescer
        .register_terminal_range(
            ReplayAdmissionLane::BackgroundAgent,
            TerminalRange {
                disposition: TerminalDisposition::Admit,
                candidate_seq_begin: 0,
                candidate_seq_end: 16,
                pending_bytes: 128,
                decided_at_us: 10,
            },
        )
        .expect("register admit");

    let emitted = coalescer
        .emit_ready_ranges(ReplayAdmissionLane::BackgroundAgent, 10, false)
        .expect("emit ready range");

    assert_eq!(emitted.emitted.len(), 1);
    assert!(
        !emitted.emitted.spilled(),
        "single-range replay admission emission must stay inline"
    );
}

#[test]
fn replay_admission_queue_preallocates_bound_and_does_not_grow_expected() {
    let mut queue = ReplayAdmissionQueue::with_limits(4, 1 << 20).expect("queue");
    let initial_capacity = queue.pending.capacity();
    assert!(
        initial_capacity >= 4,
        "replay-admission queue must reserve the configured pending-record bound"
    );

    for cycle in 0..8 {
        for offset in 0..4 {
            let candidate_seq_begin = cycle * 4 + offset;
            queue
                .enqueue_admit(
                    ReplayAdmitRange {
                        candidate_seq_begin,
                        candidate_seq_end: candidate_seq_begin + 1,
                    },
                    8,
                )
                .expect("enqueue within reserved capacity");
            assert_eq!(
                queue.pending.capacity(),
                initial_capacity,
                "enqueue within the configured bound must not grow storage"
            );
        }

        assert!(queue
            .enqueue_admit(
                ReplayAdmitRange {
                    candidate_seq_begin: cycle * 4 + 4,
                    candidate_seq_end: cycle * 4 + 5,
                },
                8,
            )
            .is_err());
        assert_eq!(
            queue.pending.capacity(),
            initial_capacity,
            "fail-closed capacity rejection must happen before storage growth"
        );

        for _ in 0..4 {
            assert!(queue.dequeue().is_some());
            assert_eq!(
                queue.pending.capacity(),
                initial_capacity,
                "dequeue must retain reserved storage for the next hot cycle"
            );
        }
        assert_eq!(queue.pending_bytes(), 0);
    }
}
