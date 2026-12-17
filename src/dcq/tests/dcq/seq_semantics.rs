use dcq::{ReplayAdmissionState, ReplayAdmitRange, ReplayExcludeRange};

#[test]
fn replay_seq_from_admission() {
    let mut state = ReplayAdmissionState::default();
    state
        .apply_replay_admit_range(ReplayAdmitRange {
            candidate_seq_begin: 0,
            candidate_seq_end: 4,
        })
        .expect("admit");
    state
        .apply_replay_exclude_range(ReplayExcludeRange {
            candidate_seq_begin: 4,
            candidate_seq_end: 7,
        })
        .expect("exclude");
    state
        .apply_replay_admit_range(ReplayAdmitRange {
            candidate_seq_begin: 7,
            candidate_seq_end: 9,
        })
        .expect("admit-2");
    assert_eq!(state.candidate_disposition_seq_next, 9);
    assert_eq!(state.replay_seq, 6);
}
