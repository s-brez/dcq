use super::*;

#[test]
fn runtime_pretouch_default_stride_tracks_page_size_expected() {
    let config = RuntimeMappedSegmentPretouchConfig::from_append_limits_with_page_size_bytes(
        test_append_limits(),
        65_536,
    )
    .expect("64K page pretouch config");

    assert_eq!(config.stride_bytes(), 65_536);
    assert_eq!(config.window_bytes(), 65_536);
    assert_eq!(config.window_max_bytes(), 131_072);
}
