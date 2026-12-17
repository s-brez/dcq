use dcq::{ReplayAdmissionState, ReplayAdmitRange, ReplayExcludeRange};

#[test]
fn payload_layouts_valid() {
    let mut state = ReplayAdmissionState::default();
    state
        .apply_replay_admit_range(ReplayAdmitRange {
            candidate_seq_begin: 0,
            candidate_seq_end: 5,
        })
        .expect("admit");
    state
        .apply_replay_exclude_range(ReplayExcludeRange {
            candidate_seq_begin: 5,
            candidate_seq_end: 7,
        })
        .expect("drop");
    assert_eq!(state.candidate_disposition_seq_next, 7);
    assert_eq!(state.replay_seq, 5);
}
