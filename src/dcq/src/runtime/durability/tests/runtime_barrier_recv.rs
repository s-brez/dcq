use super::*;

#[test]
fn runtime_barrier_recv_spin_default_tracks_commit_intent_residence_expected() {
    assert_eq!(
        runtime_barrier_recv_spin_default_ns(false, 4_000_000, DcqKind::Raw),
        0
    );
    assert_eq!(
        runtime_barrier_recv_spin_default_ns(true, 4_000_000, DcqKind::Candidate),
        0
    );
    assert_eq!(
        runtime_barrier_recv_spin_default_ns(true, 4_000_000, DcqKind::Raw),
        5_000_000
    );
    assert_eq!(
        runtime_barrier_recv_spin_default_ns(true, RUNTIME_BARRIER_RECV_SPIN_NS_MAX, DcqKind::Raw,),
        RUNTIME_BARRIER_RECV_SPIN_NS_MAX
    );
}
