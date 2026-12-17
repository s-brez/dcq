use dcq::{enforce_header_only_fast_path, HeaderOnlyEligibility};

#[test]
fn header_only_fast_path_enforced_expected() {
    enforce_header_only_fast_path(HeaderOnlyEligibility { header_only: true }, false)
        .expect("allowed");
    assert!(
        enforce_header_only_fast_path(HeaderOnlyEligibility { header_only: true }, true,).is_err()
    );
    enforce_header_only_fast_path(HeaderOnlyEligibility { header_only: false }, true)
        .expect("full path");
}
