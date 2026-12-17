use super::*;

#[test]
fn crc32c_startup_dispatch_rejects_unsupported_kernel_expected() {
    let unsupported = match select_crc_kernel_family(false).expect("selection") {
        CrcKernelFamily::K3 => return,
        CrcKernelFamily::K2 => CrcKernelFamily::K3,
        CrcKernelFamily::K1 => CrcKernelFamily::K3,
        CrcKernelFamily::K0 => CrcKernelFamily::K1,
    };
    let err =
        validate_crc32c_startup_dispatch_and_throughput(false, true, Some(unsupported), None, 16)
            .expect_err("unsupported startup-selected kernel must fail closed");
    assert!(err
        .to_string()
        .contains("startup-selected CRC kernel family is unsupported on this CPU"));
}
