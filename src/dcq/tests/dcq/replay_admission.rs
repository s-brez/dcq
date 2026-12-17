use dcq::{
    validate_replay_admission_metadata_record_kind, RecordKind, ReplayAdmissionCoalescer,
    ReplayAdmissionCoalescerConfig, ReplayAdmissionLane, ReplayAdmissionMetadata,
    ReplayAdmissionState, ReplayAdmitRange, ReplayExcludeRange, TerminalDisposition, TerminalRange,
};

#[test]
fn replay_view_from_admission() {
    let mut state = ReplayAdmissionState::default();
    state
        .apply_replay_admit_range(ReplayAdmitRange {
            candidate_seq_begin: 0,
            candidate_seq_end: 3,
        })
        .expect("admit");
    state
        .apply_replay_exclude_range(ReplayExcludeRange {
            candidate_seq_begin: 3,
            candidate_seq_end: 5,
        })
        .expect("exclude");
    assert_eq!(state.candidate_disposition_seq_next, 5);
    assert_eq!(state.replay_seq, 3);
}

#[test]
fn metadata_only_blocks() {
    validate_replay_admission_metadata_record_kind(RecordKind::ReplayAdmitRange)
        .expect("admit metadata");
    validate_replay_admission_metadata_record_kind(RecordKind::ReplayExcludeRange)
        .expect("exclude metadata");
    assert!(validate_replay_admission_metadata_record_kind(RecordKind::NormalizedDbn).is_err());
}

#[test]
fn coalescing_off_hot_path() {
    let mut coalescer = ReplayAdmissionCoalescer::new(ReplayAdmissionCoalescerConfig {
        replay_admission_max_delay_us: 10_000,
        replay_admission_max_pending_records: 1,
        replay_admission_max_pending_bytes: 1_024,
        replay_admission_min_range_records: 4,
        replay_admission_blocks_per_sec_max: 10,
    })
    .expect("coalescer");

    assert!(coalescer
        .register_terminal_range(
            ReplayAdmissionLane::WriterAppend,
            TerminalRange {
                disposition: TerminalDisposition::Admit,
                candidate_seq_begin: 0,
                candidate_seq_end: 1,
                pending_bytes: 64,
                decided_at_us: 10,
            },
        )
        .is_err());

    coalescer
        .register_terminal_range(
            ReplayAdmissionLane::BackgroundAgent,
            TerminalRange {
                disposition: TerminalDisposition::Admit,
                candidate_seq_begin: 0,
                candidate_seq_end: 1,
                pending_bytes: 64,
                decided_at_us: 10,
            },
        )
        .expect("register-1");
    coalescer
        .register_terminal_range(
            ReplayAdmissionLane::BackgroundAgent,
            TerminalRange {
                disposition: TerminalDisposition::Admit,
                candidate_seq_begin: 1,
                candidate_seq_end: 2,
                pending_bytes: 64,
                decided_at_us: 11,
            },
        )
        .expect("register-2");

    let outcome = coalescer
        .emit_ready_ranges(ReplayAdmissionLane::BackgroundAgent, 12, false)
        .expect("emit");
    assert!(outcome.stop_data_admission);
    assert_eq!(outcome.forced_small_emissions, 1);
    assert_eq!(coalescer.forced_small_total(), 1);
    assert_eq!(
        outcome.emitted.as_slice(),
        &[ReplayAdmissionMetadata::Admit(ReplayAdmitRange {
            candidate_seq_begin: 0,
            candidate_seq_end: 2,
        })]
    );
}
