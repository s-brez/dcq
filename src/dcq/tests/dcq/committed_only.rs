use dcq::{resolve_external_side_effect_boundary, DATA_START};

#[test]
fn no_preview_visibility() {
    let committed_start = DATA_START as u64;
    let committed = resolve_external_side_effect_boundary(committed_start, committed_start + 128)
        .expect("boundary");
    assert_eq!(committed, committed_start);
}
