use dcq::{validate_power_loss_crash_points, POWER_LOSS_CRASH_POINTS_V1};

fn has(point: &str) -> bool {
    POWER_LOSS_CRASH_POINTS_V1.contains(&point)
}

#[test]
fn required_phase_list_includes_record_write() {
    assert!(has("CP-008"));
    assert!(has("CP-009"));
}

#[test]
fn required_phase_list_includes_barrier() {
    assert!(has("CP-003"));
    assert!(has("CP-004"));
}

#[test]
fn required_phase_list_includes_preparation_and_manifest() {
    assert!(has("CP-006"));
    assert!(has("CP-013"));
    validate_power_loss_crash_points(&POWER_LOSS_CRASH_POINTS_V1).expect("all required points");
}

#[test]
fn required_phase_list_includes_seal_publication() {
    assert!(has("CP-014"));
    assert!(has("CP-015"));
    assert!(has("CP-016"));
    assert!(has("CP-017"));
    assert!(has("CP-018"));
}

#[test]
fn missing_seal_acknowledgement_rejects_coverage() {
    for omitted in ["CP-014", "CP-015", "CP-016", "CP-017", "CP-018"] {
        let mut observed = POWER_LOSS_CRASH_POINTS_V1.to_vec();
        observed.retain(|point| *point != omitted);
        observed.push("CP-003");
        assert!(validate_power_loss_crash_points(&observed).is_err());
    }
}
