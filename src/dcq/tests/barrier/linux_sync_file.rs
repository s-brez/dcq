use super::*;

#[test]
fn linux_sync_file_range_unsafe_island_contract_documented_expected() {
    #[cfg(target_os = "linux")]
    {
        let source = read_dcq_src("barrier/linux_writeback_and_uring.rs");
        assert!(
            source.contains("fn call_sync_file_range("),
            "sync_file_range calls should be routed through a single unsafe island helper"
        );
        assert!(
            source.contains("SAFETY: `file` is an open descriptor for the segment file"),
            "unsafe island helper must document its SAFETY contract"
        );
    }

    #[cfg(not(target_os = "linux"))]
    {
        // Non-Linux builds do not compile the sync_file_range path.
        let _ = ();
    }
}
