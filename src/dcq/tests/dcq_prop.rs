use dcq::{
    encode_acceptance_cursor_subject, encode_msg_id_hex, stream_identity_hash, validate_subject,
};
use proptest::prelude::*;

proptest! {
    #[test]
    #[ignore]
    fn acceptance_cursor_subject_encoding_roundtrip_shape_expected(
        subject in "[a-zA-Z0-9._\\-]{1,48}",
        payload_lineage_id in "[a-z0-9._-]{1,32}",
        normalization_profile_id in "[a-z0-9._-]{1,32}",
    ) {
        let node_id = "node-a";
        let encoded = encode_acceptance_cursor_subject(node_id, &subject, &payload_lineage_id, &normalization_profile_id);
        let parts: Vec<&str> = encoded.split('.').collect();
        prop_assert_eq!(parts.len(), 7);
        prop_assert_eq!(parts[0], "dcq");
        prop_assert_eq!(parts[1], "ac");
        prop_assert_eq!(parts[2], "v1");
        prop_assert_eq!(parts[3], node_id);
        prop_assert!(parts[4].chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit()));
        prop_assert!(parts[5].chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit()));
        prop_assert!(parts[6].chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit()));
    }

    #[test]
    #[ignore]
    fn partition_hash_is_stable_for_same_identity_expected(
        subject in "md\\.[A-Z0-9]{1,12}\\.[A-Za-z0-9_-]{1,16}",
        payload_lineage_id in "[a-z0-9._-]{1,32}",
        normalization_profile_id in "[a-z0-9._-]{1,32}",
    ) {
        let h1 = stream_identity_hash(&subject, &payload_lineage_id, &normalization_profile_id);
        let h2 = stream_identity_hash(&subject, &payload_lineage_id, &normalization_profile_id);
        prop_assert_eq!(h1, h2);
    }

    #[test]
    #[ignore]
    fn msg_id_hex_is_lowercase_and_fixed_len_expected(bytes in proptest::collection::vec(any::<u8>(), 32)) {
        let msg = encode_msg_id_hex(bytes.as_slice().try_into().expect("32-byte"));
        prop_assert_eq!(msg.len(), 64);
        prop_assert!(msg.chars().all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase()));
    }

    #[test]
    #[ignore]
    fn subject_validation_rejects_path_escape_expected(subject in ".{1,64}") {
        if subject.contains("..") || subject.contains('/') || subject.contains('\\') {
            let result = validate_subject(&subject);
            prop_assert!(result.is_err());
        }
    }
}
