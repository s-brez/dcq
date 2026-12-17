use super::*;

#[test]
fn classify_recovery_failure_expected() {
    assert_eq!(
        classify_recovery_failure(10, 100),
        CorruptionClass::CorruptCommitted
    );
    assert_eq!(
        classify_recovery_failure(100, 100),
        CorruptionClass::TailIncomplete
    );
    assert_eq!(
        classify_recovery_failure(110, 100),
        CorruptionClass::TailUncommitted
    );
}
