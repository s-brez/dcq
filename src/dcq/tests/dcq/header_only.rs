use dcq::{
    enforce_eligibility_hot_path_policy, enforce_header_only_fast_path,
    resolve_header_only_eligibility, DcqError, EligibilityTable,
};
use serde_json::json;

#[test]
fn no_payload_parse() {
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
    let header_only = resolve_header_only_eligibility(&table, "mbp1", 1).expect("rule");
    enforce_header_only_fast_path(header_only, false).expect("header-only fast path");
    let rule = table.rule("mbp1", 1).expect("rule");

    let err = enforce_eligibility_hot_path_policy(rule, true, true)
        .expect_err("hot-path payload parsing forbidden");
    assert!(matches!(err, DcqError::HardStop(_)));
}
