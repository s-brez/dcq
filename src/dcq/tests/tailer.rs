#[path = "support/publisher_hint.rs"]
mod publisher_hint;

use std::collections::HashMap;
use std::fs::OpenOptions;
use std::io::{Seek, SeekFrom, Write};
use std::sync::Arc;

use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use base64::Engine;
use dcq::{
    alias_normalization_profile_id, alias_payload_lineage_id, build_publish_headers,
    build_publish_headers_from_binding, classify_publisher_hint_errno,
    classify_publisher_ioprio_errno, evaluate_transport_epoch_renegotiation,
    handle_transport_epoch_bump, jetstream_stream_config_attestation_payload, prepare_new_segment,
    publisher_hint_errno_is_unsupported, resolve_publish_header_binding, seal_homogeneous_block,
    transport_capability_manifest_digest_sha256, validate_jetstream_publish_config,
    validate_jetstream_stream_config_attestation, validate_node_id_binding,
    validate_publisher_committed_read_fault, validate_publisher_hint_fd_provenance,
    validate_transport_capability_manifest_digest, validate_transport_dispatch_binding,
    validate_transport_handshake, AppendLimits, AppendRecord, DcqError, DcqIdentity, DcqKind,
    JetstreamPublishConfig, JetstreamStreamConfigAttestation, PublisherCommittedReadFault,
    PublisherHintOutcome, PublisherIoPriorityOutcome, RecordKind, TailerCommitted,
    TransportCapabilities, TransportCapabilityManifest, TransportEpochAction, DATA_START,
};
use ed25519_dalek::{Signer, SigningKey};

fn identity() -> DcqIdentity {
    DcqIdentity::new(
        "node-1",
        "md.EXAMPLE.market",
        alias_payload_lineage_id(b"map-v1"),
        alias_normalization_profile_id(b"norm-v1"),
    )
    .expect("identity")
}

fn signed_attestation(
    publish: JetstreamPublishConfig,
) -> (JetstreamStreamConfigAttestation, HashMap<String, String>) {
    let key_id = "cp-prod-a".to_string();
    let signing_key = SigningKey::from_bytes(&[7u8; 32]);
    let verifying = signing_key.verifying_key();
    let mut allowlist = HashMap::new();
    allowlist.insert(key_id.clone(), BASE64_STANDARD.encode(verifying.to_bytes()));
    let mut attestation = JetstreamStreamConfigAttestation {
        stream_name: "FEED_MD_EXAMPLE_MARKET".to_string(),
        stream_config_version: 3,
        subjects: vec![
            "md.>".to_string(),
            "mdbe.>".to_string(),
            "mdctl.>".to_string(),
        ],
        retention_policy: "Limits".to_string(),
        discard_policy: "DiscardNew".to_string(),
        duplicate_window_s: publish.duplicate_window_s,
        dedup_enabled: publish.dedup_enabled,
        storage: "file".to_string(),
        replicas: 3,
        max_message_size_bytes: 1_048_576,
        max_bytes: -1,
        max_age_s: 0,
        observed_at_ns: 1_704_000_000_000_000_000,
        signer_key_id: key_id,
        signature_ed25519: String::new(),
    };
    let payload = jetstream_stream_config_attestation_payload("jetstream.v1", 1, &attestation)
        .expect("attestation payload");
    let signature = signing_key.sign(&payload);
    attestation.signature_ed25519 = BASE64_STANDARD.encode(signature.to_bytes());
    (attestation, allowlist)
}

#[test]
fn committed_tailer_reads_valid_block_expected() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let prepared = prepare_new_segment(
        tmp.path(),
        DcqKind::Candidate,
        1,
        0,
        1,
        2 * 1024 * 1024,
        identity(),
    )
    .expect("prepare");
    let sealed = seal_homogeneous_block(
        1,
        1,
        &[AppendRecord {
            kind: RecordKind::NormalizedDbn,
            payload: b"abc".to_vec(),
            metadata: Some(Default::default()),
        }],
        AppendLimits {
            max_record_bytes: 1024,
            max_raw_record_bytes: 1024,
            records_bytes_max: 8192,
            block_bytes_total_max: 65536,
            require_single_pass_crc32c: true,
            page_size: 0,
        },
    )
    .expect("block");
    let mut f = OpenOptions::new()
        .write(true)
        .open(&prepared.path)
        .expect("open");
    f.seek(SeekFrom::Start(DATA_START as u64)).expect("seek");
    f.write_all(&sealed.bytes).expect("write");
    f.sync_all().expect("sync");

    let mut tailer = TailerCommitted::new(&prepared.path);
    let committed_end = DATA_START as u64 + sealed.bytes.len() as u64;
    let block = tailer
        .next_committed_block(committed_end)
        .expect("next")
        .expect("some");
    assert_eq!(block.len(), sealed.bytes.len());
    assert!(tailer
        .next_committed_block(committed_end)
        .expect("next2")
        .is_none());
}

#[test]
fn committed_tailer_rejects_block_above_configured_max_before_body_read_expected() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let prepared = prepare_new_segment(
        tmp.path(),
        DcqKind::Candidate,
        1,
        0,
        1,
        2 * 1024 * 1024,
        identity(),
    )
    .expect("prepare");
    let sealed = seal_homogeneous_block(
        1,
        1,
        &[AppendRecord {
            kind: RecordKind::NormalizedDbn,
            payload: vec![0xAB; 256],
            metadata: Some(Default::default()),
        }],
        AppendLimits {
            max_record_bytes: 1024,
            max_raw_record_bytes: 1024,
            records_bytes_max: 8192,
            block_bytes_total_max: 65536,
            require_single_pass_crc32c: true,
            page_size: 0,
        },
    )
    .expect("block");
    let mut f = OpenOptions::new()
        .write(true)
        .open(&prepared.path)
        .expect("open");
    f.seek(SeekFrom::Start(DATA_START as u64)).expect("seek");
    f.write_all(&sealed.bytes).expect("write");
    f.sync_all().expect("sync");

    let mut tailer = TailerCommitted::new_with_block_bytes_total_max(&prepared.path, 64);
    let committed_end = DATA_START as u64 + sealed.bytes.len() as u64;
    let err = tailer
        .next_committed_block(committed_end)
        .expect_err("oversized committed block must be rejected before fallback allocation");

    assert!(
        err.to_string().contains("above configured max"),
        "unexpected error: {err}"
    );
}

#[test]
fn committed_tailer_maps_header_and_footer_parse_corruption_to_hard_stop_expected() {
    for corrupt_footer in [false, true] {
        let tmp = tempfile::tempdir().expect("tempdir");
        let prepared = prepare_new_segment(
            tmp.path(),
            DcqKind::Candidate,
            1,
            0,
            1,
            2 * 1024 * 1024,
            identity(),
        )
        .expect("prepare");
        let sealed = seal_homogeneous_block(
            1,
            1,
            &[AppendRecord {
                kind: RecordKind::NormalizedDbn,
                payload: b"abc".to_vec(),
                metadata: Some(Default::default()),
            }],
            AppendLimits {
                max_record_bytes: 1024,
                max_raw_record_bytes: 1024,
                records_bytes_max: 8192,
                block_bytes_total_max: 65536,
                require_single_pass_crc32c: true,
                page_size: 0,
            },
        )
        .expect("block");
        let mut bytes = sealed.bytes;
        if corrupt_footer {
            let last = bytes.last_mut().expect("footer byte");
            *last ^= 0x55;
        } else {
            bytes[0] ^= 0x55;
        }

        let mut f = OpenOptions::new()
            .write(true)
            .open(&prepared.path)
            .expect("open");
        f.seek(SeekFrom::Start(DATA_START as u64)).expect("seek");
        f.write_all(&bytes).expect("write");
        f.sync_all().expect("sync");

        let mut tailer = TailerCommitted::new(&prepared.path);
        let committed_end = DATA_START as u64 + bytes.len() as u64;
        let err = tailer
            .next_committed_block(committed_end)
            .expect_err("corrupt committed block must hard-stop");
        assert!(matches!(err, DcqError::HardStop("CORRUPT_COMMITTED")));
    }
}

#[test]
fn committed_tailer_positioned_read_returns_validated_block_once_expected() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let prepared = prepare_new_segment(
        tmp.path(),
        DcqKind::Candidate,
        1,
        0,
        1,
        2 * 1024 * 1024,
        identity(),
    )
    .expect("prepare");
    let sealed = seal_homogeneous_block(
        1,
        1,
        &[AppendRecord {
            kind: RecordKind::NormalizedDbn,
            payload: b"abc".to_vec(),
            metadata: Some(Default::default()),
        }],
        AppendLimits {
            max_record_bytes: 1024,
            max_raw_record_bytes: 1024,
            records_bytes_max: 8192,
            block_bytes_total_max: 65536,
            require_single_pass_crc32c: true,
            page_size: 0,
        },
    )
    .expect("block");
    let mut f = OpenOptions::new()
        .write(true)
        .open(&prepared.path)
        .expect("open");
    f.seek(SeekFrom::Start(DATA_START as u64)).expect("seek");
    f.write_all(&sealed.bytes).expect("write");
    f.sync_all().expect("sync");

    let mut tailer = TailerCommitted::new_positioned_read_for_test(&prepared.path);
    let committed_end = DATA_START as u64 + sealed.bytes.len() as u64;
    let block = tailer
        .next_committed_block(committed_end)
        .expect("next")
        .expect("some");
    assert_eq!(block, sealed.bytes.as_slice());
    assert!(tailer
        .next_committed_block(committed_end)
        .expect("next2")
        .is_none());
}

#[test]
fn transport_handshake_and_epoch_bump_expected() {
    let edge = TransportCapabilities {
        transport_profile_id: "jetstream.v1".to_string(),
        transport_profile_version: 1,
        transport_capability_epoch: 1,
        transport_capability_digest: "abc".to_string(),
        required_capabilities: vec!["a".to_string()],
        optional_capabilities: vec!["b".to_string()],
        supported_capabilities: vec!["a".to_string(), "b".to_string()],
    };
    let agg = TransportCapabilities {
        transport_profile_id: "jetstream.v1".to_string(),
        transport_profile_version: 1,
        transport_capability_epoch: 1,
        transport_capability_digest: "abc".to_string(),
        required_capabilities: vec!["a".to_string()],
        optional_capabilities: vec!["b".to_string()],
        supported_capabilities: vec!["a".to_string(), "b".to_string()],
    };
    validate_transport_handshake(&edge, &agg).expect("match");

    let mismatch = TransportCapabilities {
        transport_profile_id: "jetstream.v2".to_string(),
        ..agg.clone()
    };
    assert!(validate_transport_handshake(&edge, &mismatch).is_err());
    let epoch_mismatch = TransportCapabilities {
        transport_capability_epoch: 2,
        ..agg.clone()
    };
    assert!(validate_transport_handshake(&edge, &epoch_mismatch).is_err());
    let missing_required_on_agg = TransportCapabilities {
        supported_capabilities: vec!["c".to_string()],
        ..agg.clone()
    };
    assert!(validate_transport_handshake(&edge, &missing_required_on_agg).is_err());
    let missing_required_on_edge = TransportCapabilities {
        supported_capabilities: vec!["b".to_string()],
        ..edge.clone()
    };
    assert!(validate_transport_handshake(&missing_required_on_edge, &agg).is_err());

    let unknown_on_agg = TransportCapabilities {
        supported_capabilities: vec!["a".to_string(), "x_unknown".to_string()],
        ..agg.clone()
    };
    assert!(validate_transport_handshake(&edge, &unknown_on_agg).is_err());

    assert_eq!(handle_transport_epoch_bump(1, 2, false).expect("bump"), 2);
    assert!(handle_transport_epoch_bump(1, 2, true).is_err());
}

#[test]
fn transport_manifest_digest_and_dispatch_binding_expected() {
    let manifest = TransportCapabilityManifest {
        transport_profile_id: "jetstream.v1".to_string(),
        transport_profile_version: 1,
        transport_capability_epoch: 5,
        transport_required_capabilities: vec![
            "auth_principal_binding".to_string(),
            "publish_headers".to_string(),
        ],
        transport_optional_capabilities: vec!["stream_full_backpressure".to_string()],
    };
    let digest = transport_capability_manifest_digest_sha256(&manifest).expect("digest");
    validate_transport_capability_manifest_digest(&manifest, &digest).expect("digest match");

    let mut mismatch = manifest.clone();
    mismatch.transport_capability_epoch = 6;
    assert!(validate_transport_capability_manifest_digest(&mismatch, &digest).is_err());

    let binding = validate_transport_dispatch_binding("jetstream.v1", "jetstream.v1")
        .expect("dispatch binding");
    assert_eq!(binding.transport_profile_id(), "jetstream.v1");
    assert!(validate_transport_dispatch_binding("jetstream.v1", "custom.v1").is_err());
}

#[test]
fn transport_epoch_retry_window_behavior_expected() {
    let paused = evaluate_transport_epoch_renegotiation(10, 11, 20, 0, false).expect("paused");
    assert_eq!(
        paused,
        TransportEpochAction::PauseRetry {
            target_epoch: 11,
            remaining_retry_window_s: 20,
        }
    );
    let resumed = evaluate_transport_epoch_renegotiation(10, 11, 20, 5, true).expect("resumed");
    assert_eq!(
        resumed,
        TransportEpochAction::ResumeAtEpoch { active_epoch: 11 }
    );
    assert!(evaluate_transport_epoch_renegotiation(10, 11, 20, 20, false).is_err());
}

#[test]
fn headers_and_dedup() {
    let cfg = JetstreamPublishConfig {
        per_node_stream: true,
        dedup_enabled: true,
        duplicate_window_s: 120,
        discard_new: true,
    };
    let headers = build_publish_headers(
        cfg,
        "node-1",
        "md.EXAMPLE.market",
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
    let cfg = JetstreamPublishConfig {
        per_node_stream: false,
        dedup_enabled: false,
        duplicate_window_s: 60,
        discard_new: true,
    };
    validate_jetstream_publish_config(cfg).expect("config");
    let headers = build_publish_headers(
        cfg,
        "node-1",
        "md.EXAMPLE.market",
        "mv2-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        "nv2-bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
        7,
        "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
    )
    .expect("headers");
    assert!(headers.nats_msg_id.is_none());
}

#[test]
fn non_aliased_lineage_ids_accepted() {
    let cfg = JetstreamPublishConfig {
        per_node_stream: false,
        dedup_enabled: false,
        duplicate_window_s: 60,
        discard_new: true,
    };
    let headers = build_publish_headers(
        cfg,
        "node-1",
        "md.EXAMPLE.market",
        "map_v1",
        "norm_v1",
        8,
        "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
    )
    .expect("headers");
    assert_eq!(headers.x_payload_lineage_id.as_ref(), "map_v1");
    assert_eq!(headers.x_normalization_profile_id.as_ref(), "norm_v1");
}

#[test]
fn duplicate_window_zero_reject() {
    let cfg = JetstreamPublishConfig {
        per_node_stream: true,
        dedup_enabled: true,
        duplicate_window_s: 0,
        discard_new: true,
    };
    assert!(validate_jetstream_publish_config(cfg).is_err());
}

#[test]
fn resolved_publish_header_binding_reuses_static_fields_expected() {
    let cfg = JetstreamPublishConfig {
        per_node_stream: true,
        dedup_enabled: true,
        duplicate_window_s: 60,
        discard_new: true,
    };
    let binding = resolve_publish_header_binding(
        cfg,
        "node-1",
        "md.EXAMPLE.market",
        "mv2-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        "nv2-bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
    )
    .expect("binding");

    let first = build_publish_headers_from_binding(
        &binding,
        10,
        "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
    );
    let second = build_publish_headers_from_binding(
        &binding,
        11,
        "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210",
    );
    assert!(Arc::ptr_eq(&first.x_node_id, &second.x_node_id));
    assert!(Arc::ptr_eq(&first.x_subject, &second.x_subject));
    assert!(Arc::ptr_eq(
        &first.x_payload_lineage_id,
        &second.x_payload_lineage_id
    ));
    assert!(Arc::ptr_eq(
        &first.x_normalization_profile_id,
        &second.x_normalization_profile_id
    ));
    assert_eq!(
        first.nats_msg_id.as_deref(),
        Some("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef")
    );
    assert_eq!(
        second.nats_msg_id.as_deref(),
        Some("fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210")
    );
}

#[test]
fn build_publish_headers_still_validates_msg_id_shape_expected() {
    let cfg = JetstreamPublishConfig {
        per_node_stream: true,
        dedup_enabled: true,
        duplicate_window_s: 60,
        discard_new: true,
    };
    assert!(build_publish_headers(
        cfg,
        "node-1",
        "md.EXAMPLE.market",
        "mv2-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        "nv2-bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
        1,
        "NOT_HEX",
    )
    .is_err());
}

#[test]
fn explicit_versioned_config_attestation_expected() {
    let publish = JetstreamPublishConfig {
        per_node_stream: true,
        dedup_enabled: true,
        duplicate_window_s: 60,
        discard_new: true,
    };
    let (mut attestation, allowlist) = signed_attestation(publish);
    let payload =
        jetstream_stream_config_attestation_payload("jetstream.v1", 1, &attestation).unwrap();
    let fields: serde_json::Value = serde_json::from_slice(&payload).unwrap();
    assert_eq!(fields["stream_config_version"], 3);
    assert_eq!(fields["transport_profile_id"], "jetstream.v1");
    assert_eq!(fields["transport_profile_version"], 1);

    let validate = |item: &JetstreamStreamConfigAttestation, keys: &HashMap<String, String>| {
        validate_jetstream_stream_config_attestation(
            "jetstream.v1",
            1,
            publish,
            item,
            keys,
            &item.subjects,
            item.retention_policy.as_str(),
            item.max_message_size_bytes,
            item.max_bytes,
            item.max_age_s,
        )
    };
    validate(&attestation, &allowlist).expect("attestation valid");
    assert!(matches!(
        validate(&attestation, &HashMap::new()),
        Err(DcqError::FailClosed(
            "jetstream stream attestation signer_key_id not in allowlist"
        ))
    ));
    attestation.stream_config_version += 1;
    assert!(matches!(
        validate(&attestation, &allowlist),
        Err(DcqError::FailClosed(
            "jetstream stream attestation signature verification failed"
        ))
    ));
}

#[test]
fn explicit_versioned_config_rejects_invalid_signature_expected() {
    let publish = JetstreamPublishConfig {
        per_node_stream: true,
        dedup_enabled: true,
        duplicate_window_s: 60,
        discard_new: true,
    };
    let (mut attestation, allowlist) = signed_attestation(publish);
    attestation.signature_ed25519 =
        "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=="
            .to_string();
    assert!(validate_jetstream_stream_config_attestation(
        "jetstream.v1",
        1,
        publish,
        &attestation,
        &allowlist,
        &attestation.subjects,
        attestation.retention_policy.as_str(),
        attestation.max_message_size_bytes,
        attestation.max_bytes,
        attestation.max_age_s,
    )
    .is_err());
    assert!(validate_jetstream_stream_config_attestation(
        "custom.v1",
        1,
        publish,
        &attestation,
        &allowlist,
        &attestation.subjects,
        attestation.retention_policy.as_str(),
        attestation.max_message_size_bytes,
        attestation.max_bytes,
        attestation.max_age_s,
    )
    .is_err());
}

#[test]
fn node_id_binding_reject_expected() {
    validate_node_id_binding("node-1", "node-1").expect("binding");
    assert!(validate_node_id_binding("node-1", "node-2").is_err());
}

#[test]
fn publisher_hint_and_ioprio_classification_expected() {
    #[cfg(unix)]
    let unsupported_errno = nix::libc::EINVAL;
    #[cfg(not(unix))]
    let unsupported_errno = 22;

    assert_eq!(
        classify_publisher_hint_errno(None),
        PublisherHintOutcome::Applied
    );
    assert_eq!(
        classify_publisher_hint_errno(Some(unsupported_errno)),
        if publisher_hint_errno_is_unsupported(unsupported_errno) {
            PublisherHintOutcome::DegradedUnsupported
        } else {
            PublisherHintOutcome::DegradedError
        }
    );
    assert_eq!(
        classify_publisher_ioprio_errno(None),
        PublisherIoPriorityOutcome::Applied
    );
    assert_eq!(
        classify_publisher_ioprio_errno(Some(1)),
        PublisherIoPriorityOutcome::DegradedBestEffort
    );
}

#[test]
fn publisher_hint_fd_and_committed_fault_validation_expected() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let path = tmp.path().join("hint-fd.bin");
    std::fs::write(&path, b"dcq").expect("seed hint file");
    let data_fd = OpenOptions::new()
        .read(true)
        .write(true)
        .open(&path)
        .expect("data fd");
    let hint_fd_ro = OpenOptions::new()
        .read(true)
        .open(&path)
        .expect("hint fd ro");
    let hint_fd_rw = OpenOptions::new()
        .read(true)
        .write(true)
        .open(&path)
        .expect("hint fd rw");

    let observed_ok = publisher_hint::observe(&hint_fd_ro, &data_fd).expect("observe ro dedicated");
    assert!(validate_publisher_hint_fd_provenance(observed_ok).is_ok());

    let observed_not_dedicated =
        publisher_hint::observe(&data_fd, &data_fd).expect("observe same fd");
    assert!(validate_publisher_hint_fd_provenance(observed_not_dedicated).is_err());

    let observed_not_read_only =
        publisher_hint::observe(&hint_fd_rw, &data_fd).expect("observe rw");
    assert!(validate_publisher_hint_fd_provenance(observed_not_read_only).is_err());

    assert!(
        validate_publisher_committed_read_fault(PublisherCommittedReadFault::Eio, 8, 16).is_err()
    );
    assert!(
        validate_publisher_committed_read_fault(PublisherCommittedReadFault::Sigbus, 8, 16)
            .is_err()
    );
    assert!(validate_publisher_committed_read_fault(
        PublisherCommittedReadFault::WindowsInPageError,
        8,
        16
    )
    .is_err());
    assert!(
        validate_publisher_committed_read_fault(PublisherCommittedReadFault::Eio, 32, 16).is_ok()
    );
}
