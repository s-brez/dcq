use dcq::{validate_awsp_pinning_policy, AwspPinningPolicyInput, DcqError};

#[test]
fn pinning_rules_enforced() {
    validate_awsp_pinning_policy(AwspPinningPolicyInput {
        bare_metal: true,
        awsp_enabled: true,
        append_thread_pinning_syscall: false,
        pinning_syscalls_on_background_lane: true,
    })
    .expect("awsp enabled on bare metal");

    let err = validate_awsp_pinning_policy(AwspPinningPolicyInput {
        bare_metal: true,
        awsp_enabled: false,
        append_thread_pinning_syscall: false,
        pinning_syscalls_on_background_lane: true,
    })
    .expect_err("awsp required on bare metal");
    assert!(matches!(err, DcqError::FailClosed(_)));

    let err = validate_awsp_pinning_policy(AwspPinningPolicyInput {
        bare_metal: false,
        awsp_enabled: true,
        append_thread_pinning_syscall: true,
        pinning_syscalls_on_background_lane: true,
    })
    .expect_err("append thread pinning syscall forbidden");
    assert!(matches!(err, DcqError::HardStop(_)));
}
