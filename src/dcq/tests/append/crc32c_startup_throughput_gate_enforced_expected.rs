use super::*;

#[test]
fn crc32c_startup_throughput_gate_enforced_expected() {
    let Some(selected_kernel) = supported_non_scalar_crc_kernel() else {
        return;
    };
    let err = validate_crc32c_startup_dispatch_and_throughput(
        true,
        true,
        Some(selected_kernel),
        Some(Crc32cThroughputGbps {
            tiny: f64::MAX / 4.0,
            small: f64::MAX / 4.0,
            medium: f64::MAX / 4.0,
            large: f64::MAX / 4.0,
        }),
        16,
    )
    .expect_err("certified startup throughput below minima must fail closed");
    assert!(err
        .to_string()
        .contains("crc32c startup throughput benchmark below certified minimum"));
}
