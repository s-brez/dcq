use dcq::{crc32c_append, crc32c_hardware_available, crc32c_of, CRC32C_TEST_VECTOR};

#[test]
fn crc32c_test_vector_expected() {
    assert_eq!(crc32c_of(b"123456789"), CRC32C_TEST_VECTOR);
}

#[test]
fn crc32c_extend_semantics_match_concat() {
    let a = b"queue";
    let b = b"-dcq";
    let ab = [a.as_slice(), b.as_slice()].concat();

    let crc_a = crc32c_of(a);
    let crc_ab = crc32c_append(crc_a, b);
    assert_eq!(crc_ab, crc32c_of(&ab));
}

#[test]
fn crc32c_hardware_probe_runs() {
    let _ = crc32c_hardware_available();
}
