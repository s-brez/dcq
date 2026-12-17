use super::*;

#[test]
fn upstream_dbn_microkernel_rejects_missing_market_identity_for_required_rtypes_expected() {
    let missing_publisher = dbn_record(0x14, 0, 42, 1_000);
    let err = derive_upstream_dbn_payload_metadata(&missing_publisher, 1024)
        .expect_err("imbalance records require publisher_id");
    assert!(err.to_string().contains("requires publisher_id"));

    let missing_instrument = dbn_record(0x18, 7, 0, 1_000);
    let err = derive_upstream_dbn_payload_metadata(&missing_instrument, 1024)
        .expect_err("statistics records require instrument_id");
    assert!(err.to_string().contains("requires instrument_id"));

    let missing_ts_event = dbn_record(0x20, 7, 42, u64::MAX);
    let err = derive_upstream_dbn_payload_metadata(&missing_ts_event, 1024)
        .expect_err("OHLCV records require ts_event");
    assert!(err.to_string().contains("requires ts_event"));
}
