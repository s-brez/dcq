use dcq::{build_publish_headers, validate_jetstream_publish_config, JetstreamPublishConfig};

#[test]
fn headers_and_dedup() {
    let headers = build_publish_headers(
        JetstreamPublishConfig {
            per_node_stream: true,
            dedup_enabled: true,
            duplicate_window_s: 30,
            discard_new: true,
        },
        "node-a",
        "md.EXAMPLE.trade",
        "mv2-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        "nv2-bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
        42,
        "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
    )
    .expect("headers");

    assert_eq!(headers.x_record_seq, "42");
    assert_eq!(
        headers.nats_msg_id.as_deref(),
        Some("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef")
    );
}

#[test]
fn default_dedup_off() {
    let headers = build_publish_headers(
        JetstreamPublishConfig {
            per_node_stream: false,
            dedup_enabled: false,
            duplicate_window_s: 30,
            discard_new: true,
        },
        "node-a",
        "md.EXAMPLE.trade",
        "mv2-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        "nv2-bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
        7,
        "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210",
    )
    .expect("headers");

    assert_eq!(headers.x_record_seq, "7");
    assert!(headers.nats_msg_id.is_none());
}

#[test]
fn duplicate_window_zero_reject() {
    let err = validate_jetstream_publish_config(JetstreamPublishConfig {
        per_node_stream: true,
        dedup_enabled: true,
        duplicate_window_s: 0,
        discard_new: true,
    })
    .expect_err("duplicate window 0 must fail closed");
    assert!(format!("{err}").contains("fail-closed"));
}

#[test]
fn record_seq_base10_ascii() {
    let headers = build_publish_headers(
        JetstreamPublishConfig {
            per_node_stream: true,
            dedup_enabled: true,
            duplicate_window_s: 30,
            discard_new: true,
        },
        "node-a",
        "md.EXAMPLE.trade",
        "mv2-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        "nv2-bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
        1_000_000,
        "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
    )
    .expect("headers");
    assert_eq!(headers.x_record_seq, "1000000");
}

#[test]
fn non_aliased_lineage_ids_accepted() {
    let headers = build_publish_headers(
        JetstreamPublishConfig {
            per_node_stream: false,
            dedup_enabled: false,
            duplicate_window_s: 30,
            discard_new: true,
        },
        "node-a",
        "md.EXAMPLE.trade",
        "map_v1",
        "norm_v1",
        9,
        "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc",
    )
    .expect("headers");
    assert_eq!(headers.x_payload_lineage_id.as_ref(), "map_v1");
    assert_eq!(headers.x_normalization_profile_id.as_ref(), "norm_v1");
    assert_eq!(headers.x_record_seq, "9");
}
