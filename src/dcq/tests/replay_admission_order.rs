use dcq::{ReplayAdmissionState, ReplayAdmitRange, ReplayExcludeRange};

#[test]
fn terminal_ordering_enforced() {
    let mut state = ReplayAdmissionState::default();
    state
        .apply_replay_admit_range(ReplayAdmitRange {
            candidate_seq_begin: 0,
            candidate_seq_end: 2,
        })
        .expect("admit contiguous");
    state
        .apply_replay_exclude_range(ReplayExcludeRange {
            candidate_seq_begin: 2,
            candidate_seq_end: 3,
        })
        .expect("drop contiguous");
    assert_eq!(state.candidate_disposition_seq_next, 3);
    assert_eq!(state.replay_seq, 2);
    assert!(state
        .apply_replay_admit_range(ReplayAdmitRange {
            candidate_seq_begin: 1,
            candidate_seq_end: 2,
        })
        .is_err());
}
