use dcq::{
    ReplayAdmissionCoalescer, ReplayAdmissionCoalescerConfig, ReplayAdmissionLane,
    ReplayAdmissionMetadata, ReplayAdmissionQueue, ReplayAdmissionState, ReplayAdmitRange,
    ReplayExcludeRange, TerminalDisposition, TerminalRange,
};

#[test]
fn replay_admission_state_seq_updates_expected() {
    let mut state = ReplayAdmissionState::default();
    state
        .apply_replay_admit_range(ReplayAdmitRange {
            candidate_seq_begin: 0,
            candidate_seq_end: 10,
        })
        .expect("admit");
    assert_eq!(state.candidate_disposition_seq_next, 10);
    assert_eq!(state.replay_seq, 10);

    state
        .apply_replay_exclude_range(ReplayExcludeRange {
            candidate_seq_begin: 10,
            candidate_seq_end: 12,
        })
        .expect("drop");
    assert_eq!(state.candidate_disposition_seq_next, 12);
    assert_eq!(state.replay_seq, 10);
}

#[test]
fn replay_admission_state_non_contiguous_hard_stop_expected() {
    let mut state = ReplayAdmissionState::default();
    state
        .apply_replay_admit_range(ReplayAdmitRange {
            candidate_seq_begin: 0,
            candidate_seq_end: 10,
        })
        .expect("admit");

    // overlap
    assert!(state
        .apply_replay_admit_range(ReplayAdmitRange {
            candidate_seq_begin: 9,
            candidate_seq_end: 11,
        })
        .is_err());

    // gap
    assert!(state
        .apply_replay_exclude_range(ReplayExcludeRange {
            candidate_seq_begin: 11,
            candidate_seq_end: 12,
        })
        .is_err());
}

#[test]
fn replay_admission_queue_limits_expected() {
    let mut queue = ReplayAdmissionQueue::with_limits(1, 1024).expect("queue");
    queue
        .enqueue_admit(
            ReplayAdmitRange {
                candidate_seq_begin: 0,
                candidate_seq_end: 1,
            },
            256,
        )
        .expect("enqueue");
    assert_eq!(queue.pending_bytes(), 256);
    assert!(queue
        .enqueue_admit(
            ReplayAdmitRange {
                candidate_seq_begin: 1,
                candidate_seq_end: 2,
            },
            256,
        )
        .is_err());
    assert_eq!(
        queue.dequeue(),
        Some(ReplayAdmissionMetadata::Admit(ReplayAdmitRange {
            candidate_seq_begin: 0,
            candidate_seq_end: 1,
        }))
    );
    assert_eq!(queue.pending_bytes(), 0);
}

#[test]
fn replay_admission_queue_drop_and_pending_bytes_limits_expected() {
    let mut queue = ReplayAdmissionQueue::with_limits(4, 512).expect("queue");
    queue
        .enqueue_exclude(
            ReplayExcludeRange {
                candidate_seq_begin: 10,
                candidate_seq_end: 12,
            },
            512,
        )
        .expect("enqueue drop");
    assert_eq!(queue.pending_bytes(), 512);
    assert!(queue
        .enqueue_admit(
            ReplayAdmitRange {
                candidate_seq_begin: 12,
                candidate_seq_end: 14,
            },
            1,
        )
        .is_err());
    assert_eq!(
        queue.dequeue(),
        Some(ReplayAdmissionMetadata::Exclude(ReplayExcludeRange {
            candidate_seq_begin: 10,
            candidate_seq_end: 12
        }))
    );
    assert_eq!(queue.pending_bytes(), 0);
}

#[test]
fn replay_admission_coalescer_pending_pressure_expected() {
    let mut coalescer = ReplayAdmissionCoalescer::new(ReplayAdmissionCoalescerConfig {
        replay_admission_max_delay_us: 10_000,
        replay_admission_max_pending_records: 4,
        replay_admission_max_pending_bytes: 1024,
        replay_admission_min_range_records: 4,
        replay_admission_blocks_per_sec_max: 64,
    })
    .expect("coalescer");
    assert!(!coalescer.pending_pressure());
    coalescer
        .register_terminal_range(
            ReplayAdmissionLane::BackgroundAgent,
            TerminalRange {
                disposition: TerminalDisposition::Admit,
                candidate_seq_begin: 0,
                candidate_seq_end: 1,
                pending_bytes: 128,
                decided_at_us: 1,
            },
        )
        .expect("first range");
    assert!(!coalescer.pending_pressure());
    coalescer
        .register_terminal_range(
            ReplayAdmissionLane::BackgroundAgent,
            TerminalRange {
                disposition: TerminalDisposition::Admit,
                candidate_seq_begin: 1,
                candidate_seq_end: 2,
                pending_bytes: 128,
                decided_at_us: 2,
            },
        )
        .expect("second range");
    assert!(coalescer.pending_pressure());
}

#[test]
fn replay_admission_coalescer_homogeneous_ranges_emit_single_metadata_expected() {
    let mut coalescer = ReplayAdmissionCoalescer::new(ReplayAdmissionCoalescerConfig {
        replay_admission_max_delay_us: 10_000,
        replay_admission_max_pending_records: 16,
        replay_admission_max_pending_bytes: 4096,
        replay_admission_min_range_records: 4,
        replay_admission_blocks_per_sec_max: 64,
    })
    .expect("coalescer");
    for (begin, end) in [(0, 2), (2, 4)] {
        coalescer
            .register_terminal_range(
                ReplayAdmissionLane::BackgroundAgent,
                TerminalRange {
                    disposition: TerminalDisposition::Admit,
                    candidate_seq_begin: begin,
                    candidate_seq_end: end,
                    pending_bytes: 128,
                    decided_at_us: begin + 1,
                },
            )
            .expect("terminal range");
    }
    assert_eq!(coalescer.pending_records(), 4);
    assert_eq!(coalescer.pending_bytes(), 256);

    let emitted = coalescer
        .emit_ready_ranges(ReplayAdmissionLane::BackgroundAgent, 4, false)
        .expect("emit homogeneous ranges");

    assert!(!emitted.stop_data_admission);
    assert_eq!(emitted.forced_small_emissions, 0);
    assert_eq!(
        emitted.emitted.as_slice(),
        &[ReplayAdmissionMetadata::Admit(ReplayAdmitRange {
            candidate_seq_begin: 0,
            candidate_seq_end: 4,
        })]
    );
    assert_eq!(coalescer.pending_records(), 0);
    assert_eq!(coalescer.pending_bytes(), 0);
}

#[test]
fn replay_admission_coalescer_mixed_ranges_still_split_metadata_expected() {
    let mut coalescer = ReplayAdmissionCoalescer::new(ReplayAdmissionCoalescerConfig {
        replay_admission_max_delay_us: 10_000,
        replay_admission_max_pending_records: 16,
        replay_admission_max_pending_bytes: 4096,
        replay_admission_min_range_records: 1,
        replay_admission_blocks_per_sec_max: 64,
    })
    .expect("coalescer");
    coalescer
        .register_terminal_range(
            ReplayAdmissionLane::BackgroundAgent,
            TerminalRange {
                disposition: TerminalDisposition::Admit,
                candidate_seq_begin: 0,
                candidate_seq_end: 1,
                pending_bytes: 128,
                decided_at_us: 1,
            },
        )
        .expect("admit range");
    coalescer
        .register_terminal_range(
            ReplayAdmissionLane::BackgroundAgent,
            TerminalRange {
                disposition: TerminalDisposition::Exclude,
                candidate_seq_begin: 1,
                candidate_seq_end: 2,
                pending_bytes: 128,
                decided_at_us: 2,
            },
        )
        .expect("exclude range");

    let emitted = coalescer
        .emit_ready_ranges(ReplayAdmissionLane::BackgroundAgent, 2, false)
        .expect("emit mixed ranges");

    assert_eq!(
        emitted.emitted.as_slice(),
        &[
            ReplayAdmissionMetadata::Admit(ReplayAdmitRange {
                candidate_seq_begin: 0,
                candidate_seq_end: 1,
            }),
            ReplayAdmissionMetadata::Exclude(ReplayExcludeRange {
                candidate_seq_begin: 1,
                candidate_seq_end: 2,
            }),
        ]
    );
    assert!(
        !emitted.emitted.spilled(),
        "small fragmented replay-admission emission should stay inline"
    );
}

#[test]
fn replay_admission_coalescer_four_fragmented_ranges_stay_inline_expected() {
    let mut coalescer = ReplayAdmissionCoalescer::new(ReplayAdmissionCoalescerConfig {
        replay_admission_max_delay_us: 10_000,
        replay_admission_max_pending_records: 16,
        replay_admission_max_pending_bytes: 4096,
        replay_admission_min_range_records: 1,
        replay_admission_blocks_per_sec_max: 64,
    })
    .expect("coalescer");
    for (idx, disposition) in [
        TerminalDisposition::Admit,
        TerminalDisposition::Exclude,
        TerminalDisposition::Admit,
        TerminalDisposition::Exclude,
    ]
    .into_iter()
    .enumerate()
    {
        coalescer
            .register_terminal_range(
                ReplayAdmissionLane::BackgroundAgent,
                TerminalRange {
                    disposition,
                    candidate_seq_begin: idx as u64,
                    candidate_seq_end: idx as u64 + 1,
                    pending_bytes: 128,
                    decided_at_us: idx as u64 + 1,
                },
            )
            .expect("terminal range");
    }

    let emitted = coalescer
        .emit_ready_ranges(ReplayAdmissionLane::BackgroundAgent, 4, false)
        .expect("emit fragmented ranges");

    assert_eq!(emitted.emitted.len(), 4);
    assert!(
        !emitted.emitted.spilled(),
        "four-way fragmented replay-admission emission should stay inline"
    );
}
