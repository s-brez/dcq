use dcq::{
    validate_ingest_adapter_contract, validate_quarantine_diag,
    validate_single_queue_per_partition, validate_source_kind_constraints,
    validate_tier_record_kind, DcqKind, IngestLaneMode, IngestQueueKind, QuarantineDiag,
    QuarantineDiagCode, QuarantineDiagStage, RecordKind, SourceKind,
};

#[test]
fn tier_record_kind_enforcement_expected() {
    validate_tier_record_kind(DcqKind::Raw, RecordKind::RawCapture).expect("raw ok");
    assert!(validate_tier_record_kind(DcqKind::Raw, RecordKind::NormalizedDbn).is_err());
    validate_tier_record_kind(DcqKind::Candidate, RecordKind::NormalizedDbn).expect("candidate ok");
    assert!(
        validate_tier_record_kind(DcqKind::Quarantine, RecordKind::ReplayExcludeRange).is_err()
    );
}

#[test]
fn ingest_adapter_contract_enforced_expected() {
    validate_ingest_adapter_contract(IngestLaneMode::NoBp, IngestQueueKind::FastQueue)
        .expect("no_bp");
    validate_ingest_adapter_contract(IngestLaneMode::Bp, IngestQueueKind::CooperativeBounded)
        .expect("bp");
    assert!(validate_ingest_adapter_contract(
        IngestLaneMode::NoBp,
        IngestQueueKind::CooperativeBounded
    )
    .is_err());
}

#[test]
fn queue_partition_mapping_unique_expected() {
    validate_single_queue_per_partition(&["a".to_string(), "b".to_string()]).expect("unique");
    assert!(validate_single_queue_per_partition(&["a".to_string(), "a".to_string()]).is_err());
}

#[test]
fn source_kind_constraints_enforced_expected() {
    validate_source_kind_constraints(SourceKind::RawCapture, 1024, 512).expect("raw ingress");
    assert!(validate_source_kind_constraints(SourceKind::UpstreamDbn, 1024, 512).is_err());
    validate_source_kind_constraints(SourceKind::UpstreamDbn, 1024, 1024).expect("upstream");
}

#[test]
fn quarantine_diag_bounds_expected() {
    validate_quarantine_diag(
        QuarantineDiag {
            diag_code: QuarantineDiagCode::NormalizeFailed,
            diag_stage: QuarantineDiagStage::Normalize,
            frame_or_raw_len_bytes: 10,
            diag_len_bytes: 32,
        },
        RecordKind::QuarRaw,
        64,
        1024,
        64,
    )
    .expect("diag");
    assert!(validate_quarantine_diag(
        QuarantineDiag {
            diag_code: QuarantineDiagCode::PayloadTooLarge,
            diag_stage: QuarantineDiagStage::Eligibility,
            frame_or_raw_len_bytes: 10,
            diag_len_bytes: 65,
        },
        RecordKind::QuarDbn,
        64,
        64,
        1024,
    )
    .is_err());
    assert!(validate_quarantine_diag(
        QuarantineDiag {
            diag_code: QuarantineDiagCode::FrameMalformed,
            diag_stage: QuarantineDiagStage::Ingest,
            frame_or_raw_len_bytes: 70,
            diag_len_bytes: 32,
        },
        RecordKind::QuarRaw,
        128,
        1024,
        64,
    )
    .is_err());
    assert!(validate_quarantine_diag(
        QuarantineDiag {
            diag_code: QuarantineDiagCode::FrameMalformed,
            diag_stage: QuarantineDiagStage::Ingest,
            frame_or_raw_len_bytes: 10,
            diag_len_bytes: 16,
        },
        RecordKind::QuarDbn,
        128,
        1024,
        1024,
    )
    .is_err());
}
