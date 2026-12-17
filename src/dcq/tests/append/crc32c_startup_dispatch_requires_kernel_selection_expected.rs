use super::*;

#[test]
fn crc32c_startup_dispatch_requires_kernel_selection_expected() {
    let err = validate_crc32c_startup_dispatch_and_throughput(
        true,
        true,
        None,
        Some(Crc32cThroughputGbps {
            tiny: 0.0,
            small: 0.0,
            medium: 0.0,
            large: 0.0,
        }),
        16,
    )
    .expect_err("certified single-pass startup gate must require selected kernel family");
    assert!(err
        .to_string()
        .contains("single-pass CRC32C requires startup-selected CRC dispatch"));
}
