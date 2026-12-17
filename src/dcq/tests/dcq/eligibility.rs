use dcq::{
    evaluate_ts_event_eligibility, validate_static_eligibility_table_policy, DcqError,
    EligibilityTable, EligibilityVerdict, DCQ_U64_UNDEF,
};
use serde_json::json;

#[test]
fn ts_event_required_quarantine() {
    let table = EligibilityTable::from_static_json(&json!({
        "table_version": "v1",
        "rules": [
            {
                "surface": "mbp1",
                "rtype": 1,
                "header_sufficient": true,
                "ts_event_required": true,
                "payload_parsing_allowed": false
            }
        ]
    }))
    .expect("table");
    let rule = table.rule("mbp1", 1).expect("rule");

    assert_eq!(
        evaluate_ts_event_eligibility(rule, DCQ_U64_UNDEF),
        EligibilityVerdict::Quarantine
    );
    assert_eq!(
        evaluate_ts_event_eligibility(rule, 123),
        EligibilityVerdict::ReplayEligible
    );
}

#[test]
fn static_table_only() {
    validate_static_eligibility_table_policy(true, false, false).expect("static table policy");

    let err = validate_static_eligibility_table_policy(false, false, false)
        .expect_err("non-static source must fail closed");
    assert!(matches!(err, DcqError::FailClosed(_)));

    let err = validate_static_eligibility_table_policy(true, true, false)
        .expect_err("dynamic updates forbidden");
    assert!(matches!(err, DcqError::FailClosed(_)));

    let err = validate_static_eligibility_table_policy(true, false, true)
        .expect_err("runtime version pinning forbidden");
    assert!(matches!(err, DcqError::FailClosed(_)));
}
