use dcq::recovery_hint_errno_is_unsupported;

#[test]
fn hint_errors_degrade() {
    #[cfg(target_os = "linux")]
    {
        // Linux errno constants: EINVAL=22, ENOSYS=38.
        assert!(recovery_hint_errno_is_unsupported(22));
        assert!(recovery_hint_errno_is_unsupported(38));
        assert!(!recovery_hint_errno_is_unsupported(5));
    }

    #[cfg(not(target_os = "linux"))]
    {
        assert!(!recovery_hint_errno_is_unsupported(5));
    }
}
