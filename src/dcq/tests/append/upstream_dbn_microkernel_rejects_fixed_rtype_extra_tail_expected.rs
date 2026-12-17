use super::*;

#[test]
fn upstream_dbn_microkernel_rejects_fixed_rtype_extra_tail_expected() {
    let payload = dbn_record_with_extra_tail(0, 7, 42, 1_000, 8);
    let metadata = derive_upstream_dbn_payload_metadata(&payload, 1024)
        .expect_err("fixed-size DBN rtype must reject profile-changing tail bytes");
    assert!(
        metadata
            .to_string()
            .contains("fixed-size record length does not match"),
        "unexpected error: {metadata}"
    );
}
