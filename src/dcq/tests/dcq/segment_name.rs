use dcq::{format_segment_file_name, parse_segment_file_name};

#[test]
fn file_id_hex_format() {
    let name = format_segment_file_name(0x2a).expect("name");
    assert_eq!(name, "seg.00000000002a");
    assert_eq!(parse_segment_file_name(&name).expect("parse"), 0x2a);
    assert!(parse_segment_file_name("seg.00000000002A").is_err());
    assert!(parse_segment_file_name("seg.2a").is_err());
}
