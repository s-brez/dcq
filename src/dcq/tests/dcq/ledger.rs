use std::fs::OpenOptions;
use std::io::Write;

use dcq::incident::{ClosedAuthority, FailureResponseClass};
use dcq::{
    append_incident_ledger_entry, append_incident_ledger_entry_with_scope, append_ledger_entry,
    decode_incident_ledger_entry, read_ledger_entries, record_invariant_violation_and_hard_stop,
    DcqError, IncidentLedgerAppendInput, IncidentLedgerReason, IncidentRecoveryState,
};

#[test]
fn hard_stop_records_ledger() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let ledger = tmp.path().join("ledger.log");
    let err = record_invariant_violation_and_hard_stop(
        &ledger,
        IncidentLedgerAppendInput {
            node_id: "node-a",
            subject: "md.EXAMPLE.market",
            payload_lineage_id: "mv2-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            normalization_profile_id: "nv2-bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
            segment_id: None,
            reason: IncidentLedgerReason::DcqFull,
            detail: "capacity",
            expected_seq: None,
            observed_seq: None,
            recovery_state: IncidentRecoveryState::OperatorRequired,
            invalid_segment: false,
            related_ledger_id: None,
        },
        "capacity",
    )
    .expect_err("invariant violation must hard-stop");
    assert!(matches!(err, DcqError::HardStop(_)));

    let entries = read_ledger_entries(&ledger).expect("ledger read");
    assert_eq!(entries.len(), 1);
    let record = decode_incident_ledger_entry(&entries[0]).expect("structured incident");
    assert_eq!(record.reason, IncidentLedgerReason::DcqFull);
    assert_eq!(
        record.response_class,
        FailureResponseClass::IsolateScopeHardStop
    );
    assert_eq!(record.closed_authority, ClosedAuthority::CaptureAdmission);
    assert_eq!(
        record.affected_scope,
        "dcq_partition:node-a:md.EXAMPLE.market:mv2-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa:nv2-bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
    );
}

#[test]
fn ledger_format_crc() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let ledger = tmp.path().join("ledger.log");
    append_ledger_entry(&ledger, b"INV:CRC").expect("append");

    let mut file = OpenOptions::new().append(true).open(&ledger).expect("open");
    file.write_all(b"garbage-tail").expect("append tail");
    file.sync_data().expect("sync");

    let entries = read_ledger_entries(&ledger).expect("ledger read");
    assert_eq!(entries, vec![b"INV:CRC".to_vec()]);
    // Corrupt tail is truncated to the valid framed-prefix.
    assert_eq!(std::fs::metadata(&ledger).expect("metadata").len(), 15);
}

#[test]
fn missing_or_corrupt_entries_non_fatal() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let missing = tmp.path().join("missing-ledger.log");
    let none = read_ledger_entries(&missing).expect("missing ledger tolerated");
    assert!(none.is_empty());

    let ledger = tmp.path().join("ledger.log");
    append_ledger_entry(&ledger, b"INV:OK").expect("append");
    let mut file = OpenOptions::new().append(true).open(&ledger).expect("open");
    file.write_all(&5u32.to_le_bytes()).expect("bad len");
    file.write_all(b"bad").expect("short bad payload");
    file.sync_data().expect("sync");

    let entries = read_ledger_entries(&ledger).expect("corrupt tail tolerated");
    assert_eq!(entries, vec![b"INV:OK".to_vec()]);
    // Corrupt/incomplete tail is truncated to the valid framed-prefix.
    assert_eq!(std::fs::metadata(&ledger).expect("metadata").len(), 14);
}

#[test]
fn append_creates_parent_dirs_and_preserves_append_only_entries_expected() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let ledger = tmp.path().join("nested").join("state").join("ledger.log");

    append_ledger_entry(&ledger, b"INV:FIRST").expect("append first");
    append_ledger_entry(&ledger, b"INV:SECOND").expect("append second");

    let entries = read_ledger_entries(&ledger).expect("ledger read");
    assert_eq!(entries, vec![b"INV:FIRST".to_vec(), b"INV:SECOND".to_vec()]);
}

#[test]
fn incident_ledger_schema_roundtrip_and_monotonic_ids_expected() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let ledger = tmp.path().join("ledger.log");
    let first_scope = "dcq_partition:node-a:md.EXAMPLE.market:mv2-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa:nv2-bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
    let first = append_incident_ledger_entry_with_scope(
        &ledger,
        IncidentLedgerAppendInput {
            node_id: "node-a",
            subject: "md.EXAMPLE.market",
            payload_lineage_id: "mv2-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            normalization_profile_id: "nv2-bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
            segment_id: None,
            reason: IncidentLedgerReason::DownstreamAcceptanceCursorAuthorizationRejected,
            detail: "account mismatch",
            expected_seq: None,
            observed_seq: Some(120),
            recovery_state: IncidentRecoveryState::Ignored,
            invalid_segment: false,
            related_ledger_id: None,
        },
        Some(first_scope),
    )
    .expect("append first incident");
    let second = append_incident_ledger_entry(
        &ledger,
        IncidentLedgerAppendInput {
            node_id: "node-a",
            subject: "md.EXAMPLE.market",
            payload_lineage_id: "mv2-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            normalization_profile_id: "nv2-bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
            segment_id: None,
            reason: IncidentLedgerReason::DownstreamAcceptanceCursorMonotonicityViolation,
            detail: "record seq regression",
            expected_seq: Some(120),
            observed_seq: Some(119),
            recovery_state: IncidentRecoveryState::OperatorRequired,
            invalid_segment: false,
            related_ledger_id: None,
        },
    )
    .expect("append second incident");

    assert_eq!(first.ledger_id, 0);
    assert_eq!(second.ledger_id, 1);
    assert!(second.ts_recorded_ns >= first.ts_recorded_ns);

    let entries = read_ledger_entries(&ledger).expect("ledger read");
    assert_eq!(entries.len(), 2);
    let first_json: serde_json::Value =
        serde_json::from_slice(&entries[0]).expect("decode first JSON");
    assert_eq!(
        first_json.get("reason").and_then(serde_json::Value::as_str),
        Some("downstream_acceptance_cursor_authorization_rejected")
    );
    assert_eq!(
        first_json
            .get("reason_class")
            .and_then(serde_json::Value::as_str),
        Some("downstream_acceptance_cursor_authorization_rejected")
    );
    let decoded_second = decode_incident_ledger_entry(&entries[1]).expect("decode second");
    assert_eq!(
        decoded_second.reason,
        IncidentLedgerReason::DownstreamAcceptanceCursorMonotonicityViolation
    );
    let second_json: serde_json::Value =
        serde_json::from_slice(&entries[1]).expect("decode second JSON");
    assert_eq!(
        second_json
            .get("reason")
            .and_then(serde_json::Value::as_str),
        Some("downstream_acceptance_cursor_monotonicity_violation")
    );
    assert_eq!(
        second_json
            .get("reason_class")
            .and_then(serde_json::Value::as_str),
        Some("downstream_acceptance_cursor_monotonicity_violation")
    );
    assert_eq!(decoded_second.expected_seq, Some(120));
    assert_eq!(decoded_second.observed_seq, Some(119));
    assert_eq!(
        decoded_second.affected_scope,
        "dcq_partition:node-a:md.EXAMPLE.market:mv2-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa:nv2-bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
    );
    assert_eq!(
        decoded_second.recovery_state,
        IncidentRecoveryState::OperatorRequired
    );
    let decoded_first = decode_incident_ledger_entry(&entries[0]).expect("decode first");
    assert_eq!(decoded_first.recovery_state, IncidentRecoveryState::Ignored);
    assert_eq!(decoded_first.affected_scope, first_scope);
    assert_eq!(
        decoded_first.response_class,
        dcq::incident::FailureResponseClass::EventOnlyRecover
    );
}

#[test]
fn incident_ledger_rejects_legacy_cursor_reason_names_expected() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let ledger = tmp.path().join("ledger.log");
    let legacy_payload = serde_json::json!({
        "ledger_id": 41,
        "ts_recorded_ns": 1,
        "node_id": "node-a",
        "subject": "md.EXAMPLE.market",
        "payload_lineage_id": "mv2-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        "normalization_profile_id": "nv2-bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
        "segment_id": u64::MAX,
        "reason": "acceptance_cursor_authz_reject",
        "detail": "legacy account mismatch",
        "incident_response_class": "isolate_scope_hard_stop",
        "response_class": "isolate_scope_hard_stop",
        "affected_scope": "md.EXAMPLE.market",
        "reason_class": "acceptance_cursor_authz_reject",
        "closed_authority": "downstream_acceptance_cursor",
        "continuity_action": "isolate_scope",
        "claim_impact": "scope_isolated",
        "human_resume_required": false,
        "resume_evidence_required": [],
        "drill_id": null,
        "expected_seq": null,
        "observed_seq": 120,
        "recovery_state": "operator_required",
        "invalid_segment": false,
        "related_ledger_id": null
    });
    append_ledger_entry(
        &ledger,
        &serde_json::to_vec(&legacy_payload).expect("encode legacy incident"),
    )
    .expect("append legacy incident");
    let err = decode_incident_ledger_entry(&read_ledger_entries(&ledger).expect("read")[0])
        .expect_err("legacy incident reason strings must be rejected by current schema");
    assert!(matches!(
        err,
        DcqError::InvalidFormat("incident_ledger_payload", _)
    ));
}

#[test]
fn incident_ledger_schema_rejects_invalid_workflow_expected() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let ledger = tmp.path().join("ledger.log");

    let err = append_incident_ledger_entry(
        &ledger,
        IncidentLedgerAppendInput {
            node_id: "node-a",
            subject: "md.EXAMPLE.market",
            payload_lineage_id: "mv2-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            normalization_profile_id: "nv2-bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
            segment_id: None,
            reason: IncidentLedgerReason::DownstreamAcceptanceCursorAuthorizationRejected,
            detail: "bad invalid_segment flag",
            expected_seq: None,
            observed_seq: Some(1),
            recovery_state: IncidentRecoveryState::OperatorRequired,
            invalid_segment: true,
            related_ledger_id: None,
        },
    )
    .expect_err("invalid_segment is forbidden for non-gap reasons");
    assert!(matches!(err, DcqError::InvalidFormat(_, _)));

    let err = append_incident_ledger_entry(
        &ledger,
        IncidentLedgerAppendInput {
            node_id: "node-a",
            subject: "md.EXAMPLE.market",
            payload_lineage_id: "mv2-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            normalization_profile_id: "nv2-bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
            segment_id: Some(42),
            reason: IncidentLedgerReason::ChecksumCorruption,
            detail: "recovered entry missing parent",
            expected_seq: None,
            observed_seq: None,
            recovery_state: IncidentRecoveryState::Recovered,
            invalid_segment: true,
            related_ledger_id: None,
        },
    )
    .expect_err("recovered entries require related_ledger_id");
    assert!(matches!(err, DcqError::InvalidFormat(_, _)));

    let err = append_incident_ledger_entry(
        &ledger,
        IncidentLedgerAppendInput {
            node_id: "node-a",
            subject: "md.EXAMPLE.market",
            payload_lineage_id: "mv2-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            normalization_profile_id: "nv2-bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
            segment_id: Some(7),
            reason: IncidentLedgerReason::DownstreamAcceptanceCursorAuthorizationRejected,
            detail: "auto-resync forbidden for non-gap incidents",
            expected_seq: None,
            observed_seq: Some(7),
            recovery_state: IncidentRecoveryState::AutoResync,
            invalid_segment: false,
            related_ledger_id: None,
        },
    )
    .expect_err("auto_resync must be restricted to upstream_gap");
    assert!(matches!(err, DcqError::InvalidFormat(_, _)));
}
