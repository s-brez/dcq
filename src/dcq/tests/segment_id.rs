use dcq::{
    extract_file_id, extract_segment_gen, format_segment_file_name, parse_segment_file_name,
    segment_id,
};

#[test]
fn segment_id_rules_scenario_expected() {
    let id = segment_id(0x1234, 0x42).expect("valid id");
    assert_eq!(id, (0x1234_u64 << 16) | 0x42);
    assert_eq!(extract_file_id(id), 0x1234);
    assert_eq!(extract_segment_gen(id), 0x42);
}

#[test]
fn segment_id_rejects_file_id_overflow() {
    assert!(segment_id(1u64 << 48, 1).is_err());
}

#[test]
fn segment_filename_format_roundtrip() {
    let name = format_segment_file_name(0x2a).expect("name");
    assert_eq!(name, "seg.00000000002a");
    assert_eq!(parse_segment_file_name(&name).expect("parse"), 0x2a);
}

#[test]
fn segment_filename_rejects_invalid_form() {
    assert!(parse_segment_file_name("seg.00000G00002a").is_err());
    assert!(parse_segment_file_name("segment.00000000002a").is_err());
}
