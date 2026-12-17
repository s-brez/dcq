use super::*;

#[test]
fn crc_kernel_selection_runs_expected() {
    let _ = select_crc_kernel_family(false).expect("selection");
}
