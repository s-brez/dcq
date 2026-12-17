use super::*;

#[test]
fn external_side_effect_boundary_uses_committed_progress_expected() {
    let committed = DATA_START as u64 + 1_024;
    let visible = committed + 2_048;
    let publish_end = resolve_external_side_effect_boundary(committed, visible).expect("boundary");
    assert_eq!(publish_end, committed);
}
