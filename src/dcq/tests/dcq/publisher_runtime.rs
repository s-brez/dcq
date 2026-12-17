#[path = "../support/publisher_hint.rs"]
mod publisher_hint;

use std::fs;
use std::fs::OpenOptions;
use std::path::Path;

use dcq::incident::{ClosedAuthority, FailureResponseClass};
use dcq::{
    decode_incident_ledger_entry, read_ledger_entries, resolve_publish_header_binding,
    run_runtime_publisher_send_gate, run_runtime_publisher_tailer_io_gate, DcqError,
    IncidentLedgerReason, JetstreamPublishConfig, MsgIdHexHeaderValue, PublisherIoPriorityClass,
    RuntimePublisherSendInput, RuntimePublisherTailerIoInput, RuntimePublisherValidationMode,
    RuntimeTransportLineage, SourceKind,
};

fn sample_publisher_lineage() -> RuntimeTransportLineage<'static> {
    RuntimeTransportLineage {
        node_id: "node-a",
        subject: "md.EXAMPLE.trade",
        payload_lineage_id: "mv2-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        normalization_profile_id: "nv2-bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
    }
}

fn default_publisher_ledger_path() -> &'static Path {
    Path::new("/tmp/dcq-publisher-runtime-ledger.log")
}

fn sample_publish_binding(
    config: JetstreamPublishConfig,
    payload_lineage_id: &'static str,
    normalization_profile_id: &'static str,
) -> dcq::PublishHeaderBinding {
    resolve_publish_header_binding(
        config,
        "node-a",
        "md.EXAMPLE.trade",
        payload_lineage_id,
        normalization_profile_id,
    )
    .expect("startup-resolved publish binding")
}

fn sample_msg_id(msg_id_hex: &'static str) -> MsgIdHexHeaderValue {
    MsgIdHexHeaderValue::from_hex_str(msg_id_hex).expect("valid payload identity hash")
}

fn observed_hint_fd_provenance() -> dcq::PublisherHintFdProvenance {
    let tmp = tempfile::tempdir().expect("tempdir");
    let path = tmp.path().join("publisher-hint-fd.bin");
    fs::write(&path, b"dcq").expect("seed file");
    let data_fd = OpenOptions::new()
        .read(true)
        .write(true)
        .open(&path)
        .expect("data fd");
    let hint_fd = OpenOptions::new()
        .read(true)
        .open(&path)
        .expect("hint read-only fd");
    publisher_hint::observe(&hint_fd, &data_fd).expect("observe dedicated hint fd")
}

#[test]
fn runtime_publish_headers_built_on_send_expected() {
    let binding = sample_publish_binding(
        JetstreamPublishConfig {
            per_node_stream: true,
            dedup_enabled: true,
            duplicate_window_s: 30,
            discard_new: true,
        },
        "mv2-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        "nv2-bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
    );
    let decision = run_runtime_publisher_send_gate(RuntimePublisherSendInput {
        publish_binding: &binding,
        source_kind: SourceKind::EdgeNormalized,
        trusted_normalization_profile_id_from_tuning_lock: Some(
            "nv2-bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
        ),
        full_structural_validation_performed: false,
        payload_bounds_validated: true,
        committed_block_crc_validated: true,
        msg_id_recomputed: true,
        replay_seq: 7,
        msg_id_header: sample_msg_id(
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        ),
        ledger_path: default_publisher_ledger_path(),
        lineage: sample_publisher_lineage(),
        acceptance_cursor_advanced: true,
        unchanged_attempts: 0,
        stream_identity_hash: &[0x11; 16],
        last_attempt_ns: 0,
        now_ns: 0,
        replay_min_interval_s: 1,
        replay_max_interval_s: 8,
        replay_max_records_per_sec: 100,
        replay_read_budget_bytes_per_sec: 4096,
        emitted_records_in_window: 0,
        emitted_bytes_in_window: 0,
    })
    .expect("publisher send gate");

    assert!(decision.send_permitted);
    assert_eq!(decision.headers.x_record_seq, "7");
    assert_eq!(
        decision.headers.nats_msg_id.as_deref(),
        Some("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")
    );
    assert_eq!(
        decision.validation_mode,
        RuntimePublisherValidationMode::TrustedEdgeNormalizedFastPath
    );
    assert!(decision.replay_backoff.is_none());
    assert!(decision.replay_budget_exhausted.is_none());
    assert!(!decision.replay_wait_applied);
}

#[test]
fn runtime_replay_send_gate_applies_backoff_and_budget_expected() {
    let binding = sample_publish_binding(
        JetstreamPublishConfig {
            per_node_stream: false,
            dedup_enabled: false,
            duplicate_window_s: 30,
            discard_new: true,
        },
        "mv2-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        "nv2-bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
    );
    let decision = run_runtime_publisher_send_gate(RuntimePublisherSendInput {
        publish_binding: &binding,
        source_kind: SourceKind::EdgeNormalized,
        trusted_normalization_profile_id_from_tuning_lock: Some(
            "nv2-bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
        ),
        full_structural_validation_performed: false,
        payload_bounds_validated: true,
        committed_block_crc_validated: true,
        msg_id_recomputed: true,
        replay_seq: 8,
        msg_id_header: sample_msg_id(
            "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
        ),
        ledger_path: default_publisher_ledger_path(),
        lineage: sample_publisher_lineage(),
        acceptance_cursor_advanced: false,
        unchanged_attempts: 1,
        stream_identity_hash: &[0x22; 16],
        last_attempt_ns: 1_000_000_000,
        now_ns: 1_500_000_000,
        replay_min_interval_s: 1,
        replay_max_interval_s: 8,
        replay_max_records_per_sec: 1,
        replay_read_budget_bytes_per_sec: 1024,
        emitted_records_in_window: 1,
        emitted_bytes_in_window: 1024,
    })
    .expect("publisher send gate");

    assert!(!decision.send_permitted);
    let backoff = decision.replay_backoff.expect("backoff");
    assert!(!backoff.attempt_allowed);
    assert!(decision.replay_budget_exhausted.expect("budget"));
    assert!(decision.replay_wait_applied);
}

#[test]
fn runtime_publish_gate_requires_full_structural_validation_for_upstream_dbn_expected() {
    let binding = sample_publish_binding(
        JetstreamPublishConfig {
            per_node_stream: false,
            dedup_enabled: false,
            duplicate_window_s: 30,
            discard_new: true,
        },
        "mv2-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        "nv2-bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
    );
    let err = run_runtime_publisher_send_gate(RuntimePublisherSendInput {
        publish_binding: &binding,
        source_kind: SourceKind::UpstreamDbn,
        trusted_normalization_profile_id_from_tuning_lock: Some(
            "nv2-bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
        ),
        full_structural_validation_performed: false,
        payload_bounds_validated: true,
        committed_block_crc_validated: true,
        msg_id_recomputed: true,
        replay_seq: 9,
        msg_id_header: sample_msg_id(
            "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc",
        ),
        ledger_path: default_publisher_ledger_path(),
        lineage: sample_publisher_lineage(),
        acceptance_cursor_advanced: true,
        unchanged_attempts: 0,
        stream_identity_hash: &[0x33; 16],
        last_attempt_ns: 0,
        now_ns: 0,
        replay_min_interval_s: 1,
        replay_max_interval_s: 8,
        replay_max_records_per_sec: 100,
        replay_read_budget_bytes_per_sec: 4096,
        emitted_records_in_window: 0,
        emitted_bytes_in_window: 0,
    })
    .expect_err("upstream_dbn path must require full structural validation");
    assert!(matches!(err, DcqError::HardStop(_)));
}

#[test]
fn runtime_publish_gate_requires_full_structural_validation_for_raw_capture_expected() {
    let binding = sample_publish_binding(
        JetstreamPublishConfig {
            per_node_stream: false,
            dedup_enabled: false,
            duplicate_window_s: 30,
            discard_new: true,
        },
        "mv2-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        "nv2-bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
    );
    let err = run_runtime_publisher_send_gate(RuntimePublisherSendInput {
        publish_binding: &binding,
        source_kind: SourceKind::RawCapture,
        trusted_normalization_profile_id_from_tuning_lock: Some(
            "nv2-bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
        ),
        full_structural_validation_performed: false,
        payload_bounds_validated: true,
        committed_block_crc_validated: true,
        msg_id_recomputed: true,
        replay_seq: 10,
        msg_id_header: sample_msg_id(
            "1111111111111111111111111111111111111111111111111111111111111111",
        ),
        ledger_path: default_publisher_ledger_path(),
        lineage: sample_publisher_lineage(),
        acceptance_cursor_advanced: true,
        unchanged_attempts: 0,
        stream_identity_hash: &[0x34; 16],
        last_attempt_ns: 0,
        now_ns: 0,
        replay_min_interval_s: 1,
        replay_max_interval_s: 8,
        replay_max_records_per_sec: 100,
        replay_read_budget_bytes_per_sec: 4096,
        emitted_records_in_window: 0,
        emitted_bytes_in_window: 0,
    })
    .expect_err("raw_capture path must require full structural validation");
    assert!(matches!(err, DcqError::HardStop(_)));
}

#[test]
fn runtime_publish_gate_uses_supplied_binding_on_lineage_change_expected() {
    let first_binding = sample_publish_binding(
        JetstreamPublishConfig {
            per_node_stream: false,
            dedup_enabled: false,
            duplicate_window_s: 30,
            discard_new: true,
        },
        "mv2-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        "nv2-bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
    );
    let first = run_runtime_publisher_send_gate(RuntimePublisherSendInput {
        publish_binding: &first_binding,
        source_kind: SourceKind::EdgeNormalized,
        trusted_normalization_profile_id_from_tuning_lock: Some(
            "nv2-bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
        ),
        full_structural_validation_performed: false,
        payload_bounds_validated: true,
        committed_block_crc_validated: true,
        msg_id_recomputed: true,
        replay_seq: 10,
        msg_id_header: sample_msg_id(
            "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd",
        ),
        ledger_path: default_publisher_ledger_path(),
        lineage: sample_publisher_lineage(),
        acceptance_cursor_advanced: true,
        unchanged_attempts: 0,
        stream_identity_hash: &[0x44; 16],
        last_attempt_ns: 0,
        now_ns: 0,
        replay_min_interval_s: 1,
        replay_max_interval_s: 8,
        replay_max_records_per_sec: 100,
        replay_read_budget_bytes_per_sec: 4096,
        emitted_records_in_window: 0,
        emitted_bytes_in_window: 0,
    })
    .expect("first send");
    assert_eq!(
        first.headers.x_payload_lineage_id.as_ref(),
        "mv2-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
    );

    let second_binding = sample_publish_binding(
        JetstreamPublishConfig {
            per_node_stream: false,
            dedup_enabled: false,
            duplicate_window_s: 30,
            discard_new: true,
        },
        "mv2-cccccccccccccccccccccccccccccccc",
        "nv2-bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
    );
    let second = run_runtime_publisher_send_gate(RuntimePublisherSendInput {
        publish_binding: &second_binding,
        source_kind: SourceKind::EdgeNormalized,
        trusted_normalization_profile_id_from_tuning_lock: Some(
            "nv2-bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
        ),
        full_structural_validation_performed: false,
        payload_bounds_validated: true,
        committed_block_crc_validated: true,
        msg_id_recomputed: true,
        replay_seq: 11,
        msg_id_header: sample_msg_id(
            "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee",
        ),
        ledger_path: default_publisher_ledger_path(),
        lineage: sample_publisher_lineage(),
        acceptance_cursor_advanced: true,
        unchanged_attempts: 0,
        stream_identity_hash: &[0x45; 16],
        last_attempt_ns: 0,
        now_ns: 0,
        replay_min_interval_s: 1,
        replay_max_interval_s: 8,
        replay_max_records_per_sec: 100,
        replay_read_budget_bytes_per_sec: 4096,
        emitted_records_in_window: 0,
        emitted_bytes_in_window: 0,
    })
    .expect("second send");
    assert_eq!(
        second.headers.x_payload_lineage_id.as_ref(),
        "mv2-cccccccccccccccccccccccccccccccc"
    );
}

#[test]
fn runtime_publish_gate_rejects_uppercase_msg_id_expected() {
    let err = MsgIdHexHeaderValue::from_hex_str(
        "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
    )
    .expect_err("uppercase msg-id must be rejected before runtime send gate");
    assert!(matches!(
        err,
        DcqError::InvalidFormat("msg_id_hex", "must be lowercase hex")
    ));
}

#[test]
fn runtime_publish_gate_rejects_non_hex_msg_id_expected() {
    let err = MsgIdHexHeaderValue::from_hex_str(
        "gggggggggggggggggggggggggggggggggggggggggggggggggggggggggggggggg",
    )
    .expect_err("non-hex msg-id must be rejected before runtime send gate");
    assert!(matches!(
        err,
        DcqError::InvalidFormat("msg_id_hex", "must be lowercase hex")
    ));
}

#[test]
fn runtime_publish_gate_rejects_wrong_length_msg_id_expected() {
    let err = MsgIdHexHeaderValue::from_hex_str(
        "fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
    )
    .expect_err("non-64-char msg-id must be rejected before runtime send gate");
    assert!(matches!(
        err,
        DcqError::InvalidFormat("msg_id_hex", "must be exactly 64 lowercase hex chars")
    ));
}

#[test]
fn runtime_publish_gate_hard_stop_appends_incident_ledger_expected() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let ledger_path = tmp.path().join("publisher-runtime-ledger.log");

    let binding = sample_publish_binding(
        JetstreamPublishConfig {
            per_node_stream: false,
            dedup_enabled: false,
            duplicate_window_s: 30,
            discard_new: true,
        },
        "mv2-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        "nv2-bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
    );
    let err = run_runtime_publisher_send_gate(RuntimePublisherSendInput {
        publish_binding: &binding,
        source_kind: SourceKind::UpstreamDbn,
        trusted_normalization_profile_id_from_tuning_lock: Some(
            "nv2-bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
        ),
        full_structural_validation_performed: false,
        payload_bounds_validated: true,
        committed_block_crc_validated: true,
        msg_id_recomputed: true,
        replay_seq: 22,
        msg_id_header: sample_msg_id(
            "abababababababababababababababababababababababababababababababab",
        ),
        ledger_path: ledger_path.as_path(),
        lineage: sample_publisher_lineage(),
        acceptance_cursor_advanced: true,
        unchanged_attempts: 0,
        stream_identity_hash: &[0x61; 16],
        last_attempt_ns: 0,
        now_ns: 0,
        replay_min_interval_s: 1,
        replay_max_interval_s: 8,
        replay_max_records_per_sec: 100,
        replay_read_budget_bytes_per_sec: 4096,
        emitted_records_in_window: 0,
        emitted_bytes_in_window: 0,
    })
    .expect_err("upstream_dbn path must hard-stop without full structural validation");
    assert!(matches!(err, DcqError::HardStop(_)));

    let entries = read_ledger_entries(&ledger_path).expect("incident ledger entries");
    assert_eq!(entries.len(), 1);
    let record = decode_incident_ledger_entry(&entries[0]).expect("decode incident ledger entry");
    assert_eq!(record.reason, IncidentLedgerReason::ValidationFailure);
    assert_eq!(
        record.response_class,
        FailureResponseClass::IsolateScopeHardStop
    );
    assert_eq!(record.closed_authority, ClosedAuthority::CaptureAdmission);
    assert_eq!(record.node_id, "node-a");
    assert_eq!(record.subject, "md.EXAMPLE.trade");
    assert_eq!(record.observed_seq, Some(22));
    assert!(record
        .detail
        .contains("PUBLISHER_RUNTIME_GATE:SEND_VALIDATION:publisher must perform full structural validation for raw_capture/upstream_dbn or untrusted kernel identity"));
    assert!(record.detail.contains("record_seq=22"));
}

#[test]
fn runtime_publisher_tailer_io_fail_closed_appends_incident_ledger_expected() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let ledger_path = tmp.path().join("publisher-runtime-ledger.log");

    let err = run_runtime_publisher_tailer_io_gate(RuntimePublisherTailerIoInput {
        hint_fd_provenance: observed_hint_fd_provenance(),
        enforce_idle_ioprio: true,
        ioprio_set_attempted: false,
        requested_ioprio_class: PublisherIoPriorityClass::Idle,
        readahead_errno: None,
        noreuse_errno: None,
        ioprio_set_errno: None,
        committed_read_fault: None,
        side_effects_emitted_after_fault: false,
        replay_cache_eviction: None,
        ledger_path: ledger_path.as_path(),
        lineage: sample_publisher_lineage(),
    })
    .expect_err("idle ioprio policy must reject missing ioprio_set attempts");
    assert!(matches!(err, DcqError::FailClosed(_)));

    let entries = read_ledger_entries(&ledger_path).expect("incident ledger entries");
    assert_eq!(entries.len(), 1);
    let record = decode_incident_ledger_entry(&entries[0]).expect("decode incident ledger entry");
    assert_eq!(
        record.reason,
        IncidentLedgerReason::RuntimeGateCaptureAdmissionPaused
    );
    assert_eq!(
        record.response_class,
        FailureResponseClass::PauseProgressContinue
    );
    assert_eq!(record.closed_authority, ClosedAuthority::CaptureAdmission);
    assert_eq!(record.node_id, "node-a");
    assert_eq!(record.subject, "md.EXAMPLE.trade");
    assert_eq!(record.observed_seq, None);
    assert!(record.detail.contains(
        "PUBLISHER_RUNTIME_GATE:IOPRIO_POLICY:publisher replay reads must attempt ioprio_set under low-interference policy"
    ));
}
