use dcq::validate_append_minor_fault_budget;

#[test]
fn minor_fault_budget() {
    validate_append_minor_fault_budget(0, true, false).expect("bare-metal certified");
    assert!(validate_append_minor_fault_budget(1, true, false).is_err());
    validate_append_minor_fault_budget(1, true, true).expect("shared-vcpu certified");
    assert!(validate_append_minor_fault_budget(0, true, true).is_err());
    validate_append_minor_fault_budget(0, false, true).expect("non-certified bypass");
}
