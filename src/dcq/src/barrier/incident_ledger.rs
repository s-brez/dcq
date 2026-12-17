use crate::incident::{
    validate_failure_response_fields, validate_optional_failure_response_drill_id, ClaimImpact,
    ClosedAuthority, ContinuityAction, FailureResponseClass,
};

/// Maximum detail text length for incident ledger entries.
pub const INCIDENT_LEDGER_DETAIL_MAX_BYTES: usize = 512;

/// Incident reason codes mandated by the recovery/retention specification.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IncidentLedgerReason {
    /// Upstream sequence gap.
    UpstreamGap,
    /// Committed-region checksum corruption.
    ChecksumCorruption,
    /// FastQueue overwrite/data loss.
    FastqueueOverwrite,
    /// Ingest contract violation under backpressure.
    IngestBackpressureContractViolation,
    /// Transport capability profile/epoch mismatch.
    TransportCapabilityMismatch,
    /// Pre-ingest transport capability profile/digest mismatch.
    TransportCapabilityStartupMismatch,
    /// Transport capability epoch renegotiation paused publish/ACK progress.
    TransportCapabilityRetryPaused,
    /// Queue capacity exhausted.
    DcqFull,
    /// Durability sync failure.
    FsyncFail,
    /// Runtime/operator configuration mismatch.
    ConfigMismatch,
    /// Validation failure not covered by a narrower class.
    ValidationFailure,
    /// Replay-admission metadata or extent validation failed.
    ReplayAdmissionValidationFailure,
    /// Replay-admission metadata, commit, or emission capacity was exhausted.
    ReplayAdmissionCapacityExhausted,
    /// Startup recovery hint audit found conflicts or degraded hints while recovery continued.
    RecoveryHintAudit,
    /// Runtime gate paused capture admission while the process continued.
    RuntimeGateCaptureAdmissionPaused,
    /// Runtime certification/preflight gate closed the certified claim.
    RuntimeCertificationGateFailed,
    /// Quarantine capacity exhausted.
    QuarantineFull,
    /// Aggregator lane-assignment evidence rejected ACK/progress authority.
    AggregatorLaneAssignmentRejected,
    /// Exclusive partition writer lock could not be acquired.
    WriterLockConflict,
    /// Committed bytes could not be read safely (for example SIGBUS/EIO).
    CommittedReadFault,
    /// Committed-region corruption not covered by a narrower checksum code.
    CommittedRegionCorruption,
    /// Retention floor became unsatisfiable for the affected scope.
    RetentionFloorBreach,
    /// Segment reclamation would be unsafe for the affected scope.
    UnsafeReclamation,
    /// Unauthorized downstream acceptance cursor update rejected.
    DownstreamAcceptanceCursorAuthorizationRejected,
    /// Acceptance cursor monotonicity/staleness violation.
    DownstreamAcceptanceCursorMonotonicityViolation,
    /// Archive/proof recovery journal validation failed before cursor publication.
    ArchiveProofRecoveryValidationFailure,
    /// Create-only archive object identity or integrity verification failed.
    ArchiveObjectIntegrityFailure,
    /// Guarantee claim was revoked for the affected DCQ surface.
    GuaranteeClaimRevoked,
    /// Non-guaranteed salvage mode was entered for the affected surface.
    SalvageModeEntered,
    /// Non-guaranteed salvage mode was exited for the affected surface.
    SalvageModeExited,
    /// Reserved local-retention mirror mode was entered for the affected surface.
    LocalRetentionModeEntered,
    /// A local-retention mirror range expired.
    LocalRetentionRangeExpired,
    /// A local-retention mirror replay pin blocked expiry.
    LocalRetentionReplayPinned,
    /// A requested local-retention mirror replay range was unavailable.
    LocalRetentionReplayUnavailable,
    /// Requalification back to guarantee-claiming capture failed.
    RequalificationFailed,
    /// Requalification back to guarantee-claiming capture passed.
    RequalificationPassed,
}

impl IncidentLedgerReason {
    const fn supports_invalid_segment(self) -> bool {
        matches!(
            self,
            Self::UpstreamGap | Self::ChecksumCorruption | Self::CommittedRegionCorruption
        )
    }

    const fn as_str(self) -> &'static str {
        match self {
            Self::UpstreamGap => "upstream_gap",
            Self::ChecksumCorruption => "checksum_corruption",
            Self::FastqueueOverwrite => "fastqueue_overwrite",
            Self::IngestBackpressureContractViolation => "ingest_backpressure_contract_violation",
            Self::TransportCapabilityMismatch => "transport_capability_mismatch",
            Self::TransportCapabilityStartupMismatch => "transport_capability_startup_mismatch",
            Self::TransportCapabilityRetryPaused => "transport_capability_retry_paused",
            Self::DcqFull => "dcq_full",
            Self::FsyncFail => "fsync_fail",
            Self::ConfigMismatch => "config_mismatch",
            Self::ValidationFailure => "validation_failure",
            Self::ReplayAdmissionValidationFailure => "replay_admission_validation_failure",
            Self::ReplayAdmissionCapacityExhausted => "replay_admission_capacity_exhausted",
            Self::RecoveryHintAudit => "recovery_hint_audit",
            Self::RuntimeGateCaptureAdmissionPaused => "runtime_gate_capture_admission_paused",
            Self::RuntimeCertificationGateFailed => "runtime_certification_gate_failed",
            Self::QuarantineFull => "quarantine_full",
            Self::AggregatorLaneAssignmentRejected => "aggregator_lane_assignment_rejected",
            Self::WriterLockConflict => "writer_lock_conflict",
            Self::CommittedReadFault => "committed_read_fault",
            Self::CommittedRegionCorruption => "committed_region_corruption",
            Self::RetentionFloorBreach => "retention_floor_breach",
            Self::UnsafeReclamation => "unsafe_reclamation",
            Self::DownstreamAcceptanceCursorAuthorizationRejected => {
                "downstream_acceptance_cursor_authorization_rejected"
            }
            Self::DownstreamAcceptanceCursorMonotonicityViolation => {
                "downstream_acceptance_cursor_monotonicity_violation"
            }
            Self::ArchiveProofRecoveryValidationFailure => {
                "archive_proof_recovery_validation_failure"
            }
            Self::ArchiveObjectIntegrityFailure => "archive_object_integrity_failure",
            Self::GuaranteeClaimRevoked => "guarantee_claim_revoked",
            Self::SalvageModeEntered => "salvage_mode_entered",
            Self::SalvageModeExited => "salvage_mode_exited",
            Self::LocalRetentionModeEntered => "local_retention_mode_entered",
            Self::LocalRetentionRangeExpired => "local_retention_range_expired",
            Self::LocalRetentionReplayPinned => "local_retention_replay_pinned",
            Self::LocalRetentionReplayUnavailable => "local_retention_replay_unavailable",
            Self::RequalificationFailed => "requalification_failed",
            Self::RequalificationPassed => "requalification_passed",
        }
    }
}

/// Incident recovery workflow state.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IncidentRecoveryState {
    /// Auto-resynchronization path.
    AutoResync,
    /// Invalid or unauthorized input was durably recorded and ignored.
    Ignored,
    /// Operator intervention required.
    OperatorRequired,
    /// Recovery completed for a prior incident.
    Recovered,
}

/// Structured incident-ledger record schema.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IncidentLedgerRecord {
    /// Monotonic local ledger identifier.
    pub ledger_id: u64,
    /// Local capture timestamp in Unix epoch nanoseconds.
    pub ts_recorded_ns: u64,
    /// Path-safe node id.
    pub node_id: String,
    /// Path-safe subject.
    pub subject: String,
    /// Payload lineage ID.
    pub payload_lineage_id: String,
    /// Normalization profile ID.
    pub normalization_profile_id: String,
    /// Affected segment id, or `DCQ_U64_UNDEF` when not segment-specific.
    pub segment_id: u64,
    /// Incident reason code.
    pub reason: IncidentLedgerReason,
    /// Bounded diagnostic text.
    pub detail: String,
    /// DCQ incident response class. This aliases `response_class` for the
    /// DCQ incident-ledger contract.
    pub incident_response_class: FailureResponseClass,
    /// Failure response class from the cross-domain observability taxonomy.
    pub response_class: FailureResponseClass,
    /// Affected scope identifier for the response.
    pub affected_scope: String,
    /// Bounded reason class for metrics and audit joins.
    pub reason_class: String,
    /// Authority or side effect closed by this incident.
    pub closed_authority: ClosedAuthority,
    /// Continuity action selected by the incident handler.
    pub continuity_action: ContinuityAction,
    /// Claim-bearing state affected by the incident.
    pub claim_impact: ClaimImpact,
    /// Whether human resume is required for this DCQ scope.
    pub human_resume_required: bool,
    /// Evidence required before reopening the closed authority.
    pub resume_evidence_required: Vec<String>,
    /// Owning drill identifier, when one is declared by a control rule.
    pub drill_id: Option<String>,
    /// Optional expected sequence for gap-detectable incidents.
    pub expected_seq: Option<u64>,
    /// Optional observed sequence for gap-detectable incidents.
    pub observed_seq: Option<u64>,
    /// Recovery workflow state.
    pub recovery_state: IncidentRecoveryState,
    /// Segment invalidation flag.
    pub invalid_segment: bool,
    /// Related incident pointer for recovered entries.
    pub related_ledger_id: Option<u64>,
}

/// Incident-ledger append input with mandatory schema/workflow fields.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IncidentLedgerAppendInput<'a> {
    /// Path-safe node id.
    pub node_id: &'a str,
    /// Path-safe subject.
    pub subject: &'a str,
    /// Payload lineage ID.
    pub payload_lineage_id: &'a str,
    /// Normalization profile ID.
    pub normalization_profile_id: &'a str,
    /// Affected segment id when incident is segment-specific.
    pub segment_id: Option<u64>,
    /// Incident reason code.
    pub reason: IncidentLedgerReason,
    /// Bounded diagnostic text.
    pub detail: &'a str,
    /// Optional expected sequence for gap-detectable incidents.
    pub expected_seq: Option<u64>,
    /// Optional observed sequence for gap-detectable incidents.
    pub observed_seq: Option<u64>,
    /// Recovery workflow state.
    pub recovery_state: IncidentRecoveryState,
    /// Segment invalidation flag.
    pub invalid_segment: bool,
    /// Related incident pointer for recovered entries.
    pub related_ledger_id: Option<u64>,
}

fn validate_incident_workflow(
    reason: IncidentLedgerReason,
    recovery_state: IncidentRecoveryState,
    invalid_segment: bool,
    related_ledger_id: Option<u64>,
) -> Result<()> {
    if invalid_segment && !reason.supports_invalid_segment() {
        return Err(DcqError::InvalidFormat(
            "invalid_segment",
            "must be false unless reason is upstream_gap, checksum_corruption, or committed_region_corruption",
        ));
    }
    if !invalid_segment && reason.supports_invalid_segment() {
        return Err(DcqError::InvalidFormat(
            "invalid_segment",
            "must be true for upstream_gap, checksum_corruption, and committed_region_corruption incidents",
        ));
    }
    if recovery_state == IncidentRecoveryState::AutoResync
        && reason != IncidentLedgerReason::UpstreamGap
    {
        return Err(DcqError::InvalidFormat(
            "recovery_state",
            "auto_resync is only valid for upstream_gap incidents",
        ));
    }
    if recovery_state == IncidentRecoveryState::Ignored
        && !matches!(
            reason,
            IncidentLedgerReason::DownstreamAcceptanceCursorAuthorizationRejected
                | IncidentLedgerReason::DownstreamAcceptanceCursorMonotonicityViolation
                | IncidentLedgerReason::ValidationFailure
        )
    {
        return Err(DcqError::InvalidFormat(
            "recovery_state",
            "ignored is only valid for isolated validation failures or rejected downstream acceptance cursor updates",
        ));
    }
    match recovery_state {
        IncidentRecoveryState::Recovered if related_ledger_id.is_none() => {
            return Err(DcqError::InvalidFormat(
                "related_ledger_id",
                "must be set when recovery_state=recovered",
            ));
        }
        IncidentRecoveryState::Recovered => {}
        _ if related_ledger_id.is_some() => {
            return Err(DcqError::InvalidFormat(
                "related_ledger_id",
                "must be unset unless recovery_state=recovered",
            ));
        }
        _ => {}
    }
    Ok(())
}

fn validate_incident_record_fields(record: &IncidentLedgerRecord) -> Result<()> {
    validate_node_id(&record.node_id)?;
    validate_subject(&record.subject)?;
    validate_lineage_profile_identifier(&record.payload_lineage_id, "payload_lineage_id")?;
    validate_lineage_profile_identifier(
        &record.normalization_profile_id,
        "normalization_profile_id",
    )?;
    if record.detail.is_empty() {
        return Err(DcqError::Empty("detail"));
    }
    if record.detail.len() > INCIDENT_LEDGER_DETAIL_MAX_BYTES {
        return Err(DcqError::TooLong {
            field: "detail",
            len: record.detail.len(),
            max: INCIDENT_LEDGER_DETAIL_MAX_BYTES,
        });
    }
    validate_incident_taxonomy_fields(record)?;
    validate_incident_workflow(
        record.reason,
        record.recovery_state,
        record.invalid_segment,
        record.related_ledger_id,
    )
}

fn validate_incident_taxonomy_fields(record: &IncidentLedgerRecord) -> Result<()> {
    if record.incident_response_class != record.response_class {
        return Err(DcqError::InvalidFormat(
            "incident_response_class",
            "must match response_class",
        ));
    }
    if record.response_class == FailureResponseClass::TradingHumanResume {
        return Err(DcqError::InvalidFormat(
            "response_class",
            "DCQ incident-ledger entries must keep infrastructure response classes; trading_human_resume is not a DCQ incident response",
        ));
    }
    validate_required_taxonomy_field("affected_scope", &record.affected_scope)?;
    validate_required_taxonomy_field("reason_class", &record.reason_class)?;
    if record.reason_class != record.reason.as_str() {
        return Err(DcqError::InvalidFormat(
            "reason_class",
            "must match incident reason string",
        ));
    }
    for evidence in &record.resume_evidence_required {
        validate_required_taxonomy_field("resume_evidence_required", evidence)?;
    }
    validate_optional_failure_response_drill_id(record.drill_id.as_deref())
        .map_err(|_| DcqError::Empty("drill_id"))?;
    validate_failure_response_fields(
        record.response_class,
        &record.affected_scope,
        &record.reason_class,
        record.closed_authority,
        record.continuity_action,
        record.claim_impact,
        record.human_resume_required,
        &record.resume_evidence_required,
    )
    .map_err(|error| incident_taxonomy_validation_error(error.as_str()))?;
    Ok(())
}

fn validate_required_taxonomy_field(field: &'static str, value: &str) -> Result<()> {
    if value.trim().is_empty() {
        Err(DcqError::Empty(field))
    } else {
        Ok(())
    }
}

fn incident_taxonomy_validation_error(error: &str) -> DcqError {
    let field = if error.contains("closed_authority") || error.contains("authority") {
        "closed_authority"
    } else if error.contains("continuity_action") {
        "continuity_action"
    } else if error.contains("claim_impact") {
        "claim_impact"
    } else if error.contains("human_resume_required") || error.contains("human resume") {
        "human_resume_required"
    } else if error.contains("resume evidence") || error.contains("resume_evidence_required") {
        "resume_evidence_required"
    } else {
        "response_class"
    };
    DcqError::InvalidFormat(field, "must match observability failure response taxonomy")
}

struct IncidentTaxonomy {
    response_class: FailureResponseClass,
    closed_authority: ClosedAuthority,
    continuity_action: ContinuityAction,
    claim_impact: ClaimImpact,
    human_resume_required: bool,
    resume_evidence_required: Vec<String>,
}

fn incident_taxonomy(
    reason: IncidentLedgerReason,
    recovery_state: IncidentRecoveryState,
) -> IncidentTaxonomy {
    match recovery_state {
        IncidentRecoveryState::AutoResync => IncidentTaxonomy {
            response_class: FailureResponseClass::DegradeClosedContinue,
            closed_authority: ClosedAuthority::MarketDataSurfaceProof,
            continuity_action: ContinuityAction::ContinueRetryRecovery,
            claim_impact: ClaimImpact::ProofRebuilding,
            human_resume_required: false,
            resume_evidence_required: Vec::new(),
        },
        IncidentRecoveryState::Recovered => IncidentTaxonomy {
            response_class: FailureResponseClass::EventOnlyRecover,
            closed_authority: ClosedAuthority::NoAuthority,
            continuity_action: ContinuityAction::ContinueRetryRecovery,
            claim_impact: ClaimImpact::None,
            human_resume_required: false,
            resume_evidence_required: Vec::new(),
        },
        IncidentRecoveryState::Ignored => IncidentTaxonomy {
            response_class: FailureResponseClass::EventOnlyRecover,
            closed_authority: ClosedAuthority::NoAuthority,
            continuity_action: ContinuityAction::ContinueRetryRecovery,
            claim_impact: ClaimImpact::None,
            human_resume_required: false,
            resume_evidence_required: Vec::new(),
        },
        IncidentRecoveryState::OperatorRequired
            if reason == IncidentLedgerReason::RecoveryHintAudit =>
        {
            IncidentTaxonomy {
                response_class: FailureResponseClass::EventOnlyRecover,
                closed_authority: ClosedAuthority::NoAuthority,
                continuity_action: ContinuityAction::ContinueRetryRecovery,
                claim_impact: ClaimImpact::None,
                human_resume_required: false,
                resume_evidence_required: Vec::new(),
            }
        }
        IncidentRecoveryState::OperatorRequired
            if reason == IncidentLedgerReason::RuntimeGateCaptureAdmissionPaused =>
        {
            IncidentTaxonomy {
                response_class: FailureResponseClass::PauseProgressContinue,
                closed_authority: ClosedAuthority::CaptureAdmission,
                continuity_action: ContinuityAction::PauseProgress,
                claim_impact: ClaimImpact::CaptureAdmissionPaused,
                human_resume_required: false,
                resume_evidence_required: Vec::new(),
            }
        }
        IncidentRecoveryState::OperatorRequired
            if reason == IncidentLedgerReason::TransportCapabilityRetryPaused =>
        {
            IncidentTaxonomy {
                response_class: FailureResponseClass::PauseProgressContinue,
                closed_authority: ClosedAuthority::TransportAck,
                continuity_action: ContinuityAction::PauseProgress,
                claim_impact: ClaimImpact::AckPaused,
                human_resume_required: false,
                resume_evidence_required: Vec::new(),
            }
        }
        IncidentRecoveryState::OperatorRequired
            if reason == IncidentLedgerReason::TransportCapabilityStartupMismatch =>
        {
            IncidentTaxonomy {
                response_class: FailureResponseClass::DegradeClosedContinue,
                closed_authority: ClosedAuthority::TransportAck,
                continuity_action: ContinuityAction::ContinueRetryRecovery,
                claim_impact: ClaimImpact::TransportAuthorityClosed,
                human_resume_required: false,
                resume_evidence_required: Vec::new(),
            }
        }
        IncidentRecoveryState::OperatorRequired
            if reason == IncidentLedgerReason::RuntimeCertificationGateFailed =>
        {
            IncidentTaxonomy {
                response_class: FailureResponseClass::DegradeClosedContinue,
                closed_authority: ClosedAuthority::CertifiedClaim,
                continuity_action: ContinuityAction::ContinueRetryRecovery,
                claim_impact: ClaimImpact::CertifiedClaimClosed,
                human_resume_required: false,
                resume_evidence_required: Vec::new(),
            }
        }
        IncidentRecoveryState::OperatorRequired
            if reason == IncidentLedgerReason::AggregatorLaneAssignmentRejected =>
        {
            IncidentTaxonomy {
                response_class: FailureResponseClass::PauseProgressContinue,
                closed_authority: ClosedAuthority::TransportAck,
                continuity_action: ContinuityAction::PauseProgress,
                claim_impact: ClaimImpact::AckPaused,
                human_resume_required: false,
                resume_evidence_required: Vec::new(),
            }
        }
        IncidentRecoveryState::OperatorRequired
            if reason == IncidentLedgerReason::ArchiveObjectIntegrityFailure =>
        {
            IncidentTaxonomy {
                response_class: FailureResponseClass::PauseProgressContinue,
                closed_authority: ClosedAuthority::ArchiveProof,
                continuity_action: ContinuityAction::PauseProgress,
                claim_impact: ClaimImpact::ProofPublicationPaused,
                human_resume_required: false,
                resume_evidence_required: Vec::new(),
            }
        }
        IncidentRecoveryState::OperatorRequired
            if matches!(
                reason,
                IncidentLedgerReason::GuaranteeClaimRevoked
                    | IncidentLedgerReason::RequalificationFailed
            ) =>
        {
            IncidentTaxonomy {
                response_class: FailureResponseClass::DegradeClosedContinue,
                closed_authority: ClosedAuthority::GuaranteeClaim,
                continuity_action: ContinuityAction::ContinueRetryRecovery,
                claim_impact: ClaimImpact::GuaranteeRevoked,
                human_resume_required: false,
                resume_evidence_required: Vec::new(),
            }
        }
        IncidentRecoveryState::OperatorRequired
            if matches!(
                reason,
                IncidentLedgerReason::SalvageModeEntered
                    | IncidentLedgerReason::LocalRetentionModeEntered
            ) =>
        {
            IncidentTaxonomy {
                response_class: FailureResponseClass::DegradeClosedContinue,
                closed_authority: ClosedAuthority::GuaranteeClaim,
                continuity_action: ContinuityAction::ContinueCaptureNonGuaranteed,
                claim_impact: ClaimImpact::CaptureModeNonGuaranteed,
                human_resume_required: false,
                resume_evidence_required: Vec::new(),
            }
        }
        IncidentRecoveryState::OperatorRequired
            if matches!(
                reason,
                IncidentLedgerReason::SalvageModeExited
                    | IncidentLedgerReason::RequalificationPassed
            ) =>
        {
            IncidentTaxonomy {
                response_class: FailureResponseClass::DegradeClosedContinue,
                closed_authority: ClosedAuthority::GuaranteeClaim,
                continuity_action: ContinuityAction::ContinueRetryRecovery,
                claim_impact: ClaimImpact::GuaranteeRequalified,
                human_resume_required: false,
                resume_evidence_required: Vec::new(),
            }
        }
        IncidentRecoveryState::OperatorRequired
            if matches!(
                reason,
                IncidentLedgerReason::LocalRetentionRangeExpired
                    | IncidentLedgerReason::LocalRetentionReplayUnavailable
            ) =>
        {
            IncidentTaxonomy {
                response_class: FailureResponseClass::PauseProgressContinue,
                closed_authority: ClosedAuthority::ReplayFloor,
                continuity_action: ContinuityAction::PauseProgress,
                claim_impact: ClaimImpact::ReplayFloorPaused,
                human_resume_required: false,
                resume_evidence_required: Vec::new(),
            }
        }
        IncidentRecoveryState::OperatorRequired
            if reason == IncidentLedgerReason::LocalRetentionReplayPinned =>
        {
            IncidentTaxonomy {
                response_class: FailureResponseClass::PauseProgressContinue,
                closed_authority: ClosedAuthority::RetentionReclamation,
                continuity_action: ContinuityAction::PauseProgress,
                claim_impact: ClaimImpact::RetentionReclamationPaused,
                human_resume_required: false,
                resume_evidence_required: Vec::new(),
            }
        }
        IncidentRecoveryState::OperatorRequired => {
            let closed_authority = match reason {
                IncidentLedgerReason::DownstreamAcceptanceCursorAuthorizationRejected
                | IncidentLedgerReason::DownstreamAcceptanceCursorMonotonicityViolation
                | IncidentLedgerReason::ArchiveProofRecoveryValidationFailure => {
                    ClosedAuthority::DownstreamAcceptanceCursor
                }
                IncidentLedgerReason::ArchiveObjectIntegrityFailure => {
                    unreachable!("archive object integrity failures are handled as archive-proof progress pauses")
                }
                IncidentLedgerReason::TransportCapabilityMismatch => ClosedAuthority::TransportAck,
                IncidentLedgerReason::ReplayAdmissionValidationFailure
                | IncidentLedgerReason::ReplayAdmissionCapacityExhausted => {
                    ClosedAuthority::ReplayAdmission
                }
                IncidentLedgerReason::TransportCapabilityStartupMismatch => {
                    unreachable!("startup transport mismatch is handled as degrade_closed_continue")
                }
                IncidentLedgerReason::RuntimeCertificationGateFailed => {
                    unreachable!("runtime certification gate failures are handled as certified-claim closure")
                }
                IncidentLedgerReason::TransportCapabilityRetryPaused => {
                    unreachable!(
                        "transport capability retry pause is handled as pause_progress_continue"
                    )
                }
                IncidentLedgerReason::AggregatorLaneAssignmentRejected => {
                    unreachable!(
                        "aggregator lane-assignment rejects are handled as ACK progress pause"
                    )
                }
                IncidentLedgerReason::ChecksumCorruption
                | IncidentLedgerReason::CommittedReadFault
                | IncidentLedgerReason::CommittedRegionCorruption => {
                    ClosedAuthority::ReplayAdmission
                }
                IncidentLedgerReason::UpstreamGap => ClosedAuthority::MarketDataSurfaceProof,
                IncidentLedgerReason::FsyncFail | IncidentLedgerReason::WriterLockConflict => {
                    ClosedAuthority::PartitionWriter
                }
                IncidentLedgerReason::RetentionFloorBreach => ClosedAuthority::ReplayFloor,
                IncidentLedgerReason::UnsafeReclamation => ClosedAuthority::RetentionReclamation,
                IncidentLedgerReason::FastqueueOverwrite
                | IncidentLedgerReason::IngestBackpressureContractViolation
                | IncidentLedgerReason::DcqFull
                | IncidentLedgerReason::ConfigMismatch
                | IncidentLedgerReason::ValidationFailure
                | IncidentLedgerReason::QuarantineFull => ClosedAuthority::CaptureAdmission,
                IncidentLedgerReason::RecoveryHintAudit
                | IncidentLedgerReason::RuntimeGateCaptureAdmissionPaused => {
                    unreachable!(
                        "recovery-hint and runtime-gate pauses are handled as continuation records"
                    )
                }
                IncidentLedgerReason::GuaranteeClaimRevoked
                | IncidentLedgerReason::SalvageModeEntered
                | IncidentLedgerReason::SalvageModeExited
                | IncidentLedgerReason::LocalRetentionModeEntered
                | IncidentLedgerReason::LocalRetentionRangeExpired
                | IncidentLedgerReason::LocalRetentionReplayPinned
                | IncidentLedgerReason::LocalRetentionReplayUnavailable
                | IncidentLedgerReason::RequalificationFailed
                | IncidentLedgerReason::RequalificationPassed => {
                    unreachable!("claim, salvage, local-retention, and requalification reasons are handled as continuation/pause records")
                }
            };
            IncidentTaxonomy {
                response_class: FailureResponseClass::IsolateScopeHardStop,
                closed_authority,
                continuity_action: ContinuityAction::IsolateScope,
                claim_impact: ClaimImpact::ScopeIsolated,
                human_resume_required: false,
                resume_evidence_required: Vec::new(),
            }
        }
    }
}

fn now_unix_ns() -> Result<u64> {
    let duration = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| DcqError::FailClosed("incident ledger clock before unix epoch"))?;
    u64::try_from(duration.as_nanos())
        .map_err(|_| DcqError::FailClosed("incident ledger timestamp overflow"))
}

fn next_incident_ledger_id(ledger_path: &Path) -> Result<u64> {
    let mut next_id = 0u64;
    for payload in read_ledger_entries_locked(ledger_path)? {
        if let Ok(entry) = decode_incident_ledger_entry(&payload) {
            let candidate = entry.ledger_id.saturating_add(1);
            if candidate > next_id {
                next_id = candidate;
            }
        }
    }
    Ok(next_id)
}

fn validate_recovered_related_ledger_entry(
    ledger_path: &Path,
    input: &IncidentLedgerAppendInput<'_>,
) -> Result<()> {
    if input.recovery_state != IncidentRecoveryState::Recovered {
        return Ok(());
    }
    let related_ledger_id = input.related_ledger_id.ok_or(DcqError::InvalidFormat(
        "related_ledger_id",
        "must be set when recovery_state=recovered",
    ))?;
    for payload in read_ledger_entries_locked(ledger_path)? {
        let Ok(entry) = decode_incident_ledger_entry(&payload) else {
            continue;
        };
        if entry.ledger_id != related_ledger_id {
            continue;
        }
        validate_related_incident(&entry, input)?;
        return Ok(());
    }
    Err(DcqError::InvalidFormat(
        "related_ledger_id",
        "must reference an existing incident ledger entry",
    ))
}

fn validate_related_incident(
    entry: &IncidentLedgerRecord,
    input: &IncidentLedgerAppendInput<'_>,
) -> Result<()> {
    if entry.recovery_state == IncidentRecoveryState::Recovered {
        return Err(DcqError::InvalidFormat(
            "related_ledger_id",
            "must reference an unresolved or rebuilding incident",
        ));
    }
    if entry.node_id != input.node_id
        || entry.subject != input.subject
        || entry.payload_lineage_id != input.payload_lineage_id
        || entry.normalization_profile_id != input.normalization_profile_id
        || entry.reason != input.reason
    {
        return Err(DcqError::InvalidFormat(
            "related_ledger_id",
            "must reference a prior incident for the same scope and reason",
        ));
    }
    Ok(())
}

/// Decode one incident-ledger payload and validate mandatory schema/workflow fields.
pub fn decode_incident_ledger_entry(payload: &[u8]) -> Result<IncidentLedgerRecord> {
    let record: IncidentLedgerRecord = serde_json::from_slice(payload).map_err(|_| {
        DcqError::InvalidFormat(
            "incident_ledger_payload",
            "must be valid incident-ledger JSON schema",
        )
    })?;
    validate_incident_record_fields(&record)?;
    Ok(record)
}

/// Append one structured incident-ledger entry with mandatory schema/workflow enforcement.
pub fn append_incident_ledger_entry(
    ledger_path: &Path,
    input: IncidentLedgerAppendInput<'_>,
) -> Result<IncidentLedgerRecord> {
    append_incident_ledger_entry_with_scope_and_drill(ledger_path, input, None, None)
}

/// Append one structured incident-ledger entry with an explicit affected scope.
pub fn append_incident_ledger_entry_with_scope(
    ledger_path: &Path,
    input: IncidentLedgerAppendInput<'_>,
    affected_scope: Option<&str>,
) -> Result<IncidentLedgerRecord> {
    append_incident_ledger_entry_with_scope_and_drill(ledger_path, input, affected_scope, None)
}

/// Append one structured incident-ledger entry with explicit scope and drill evidence.
pub fn append_incident_ledger_entry_with_scope_and_drill(
    ledger_path: &Path,
    input: IncidentLedgerAppendInput<'_>,
    affected_scope: Option<&str>,
    drill_id: Option<&str>,
) -> Result<IncidentLedgerRecord> {
    let append_lock = incident_ledger_append_lock(ledger_path)?;
    let _guard = append_lock
        .lock()
        .map_err(|_| DcqError::FailClosed("incident ledger append mutex poisoned"))?;
    append_incident_locked(ledger_path, input, affected_scope, drill_id)
}

struct CapturePause<'a> {
    id: u64,
    detail: &'a str,
    recovery: Option<u64>,
}

// The caller holds the incident append lock. Keep one frame and the latest
// transition for this owner. Never treat a torn tail as evidence of recovery.
fn last_capture_pause<'a>(
    path: &Path,
    input: &IncidentLedgerAppendInput<'_>,
    causes: &[&'a str],
    recovery_detail: &str,
) -> Result<Option<CapturePause<'a>>> {
    if !path.try_exists()? {
        return Ok(None);
    }
    let mut file = OpenOptions::new().read(true).write(true).open(path)?;
    let mut remaining = file.metadata()?.len();
    let mut frame = Vec::new();
    let mut id = 0;
    let mut latest: Option<CapturePause<'_>> = None;
    let scope = incident_default_affected_scope(input);
    while remaining > 0 {
        let record = read_incident_ledger_frame(&mut file, remaining, id, &mut frame)?;
        remaining -= frame.len() as u64;
        id += 1;
        if record.reason != IncidentLedgerReason::RuntimeGateCaptureAdmissionPaused
            || record.node_id != input.node_id || record.subject != input.subject
            || record.payload_lineage_id != input.payload_lineage_id
            || record.normalization_profile_id != input.normalization_profile_id {
            continue;
        }
        let cause = causes.iter().copied().find(|detail| *detail == record.detail);
        let linked = latest.as_ref().is_some_and(|pause| Some(pause.id) == record.related_ledger_id);
        if cause.is_none() && !linked {
            continue;
        }
        if record.affected_scope != scope || record.drill_id.is_some()
            || record.segment_id != DCQ_U64_UNDEF || record.expected_seq.is_some()
            || record.observed_seq.is_some() || record.invalid_segment {
            return Err(DcqError::FailClosed("capture admission incident scope differs"));
        }
        match (record.recovery_state, cause, latest.as_mut()) {
            (IncidentRecoveryState::OperatorRequired, Some(detail), prior)
                if record.related_ledger_id.is_none() && prior.as_ref().is_none_or(|p| p.recovery.is_some()) => {
                    latest = Some(CapturePause { id: record.ledger_id, detail, recovery: None });
                }
            (IncidentRecoveryState::Recovered, None, Some(pause))
                if linked && pause.recovery.is_none() && record.detail == recovery_detail => {
                    pause.recovery = Some(record.ledger_id);
                }
            _ => return Err(DcqError::FailClosed("ambiguous capture admission transition")),
        }
    }
    Ok(latest)
}

fn confirm_capture_frame(path: &Path) -> Result<()> {
    let file = OpenOptions::new().read(true).write(true).open(path)?;
    crate::sync_storage_metadata(&file, path, false)?;
    if let Some(parent) = path.parent() {
        sync_ledger_parent_directory(parent)?;
    }
    Ok(())
}

/// Restore one owner's pause before admitting fresh capture after restart.
pub fn outstanding_capture_pause<'a>(
    path: &Path,
    scope: &IncidentLedgerAppendInput<'_>,
    causes: &[&'a str],
    recovery: &str,
) -> Result<Option<(u64, &'a str)>> {
    let lock = incident_ledger_append_lock(path)?;
    let _guard = lock.lock().map_err(|_| DcqError::FailClosed("incident ledger append mutex poisoned"))?;
    let Some(pause) = last_capture_pause(path, scope, causes, recovery)? else {
        return Ok(None);
    };
    confirm_capture_frame(path)?;
    match pause.recovery {
        Some(_) => Ok(None),
        None => Ok(Some((pause.id, pause.detail))),
    }
}

/// Confirm a capture pause or its linked recovery after an interrupted append.
/// On retry, a visible frame still requires a successful file and directory sync.
pub fn ensure_capture_admission_transition(
    path: &Path,
    input: IncidentLedgerAppendInput<'_>,
    pause_detail: &str,
    recovery_detail: &str,
) -> Result<u64> {
    validate_incident_append(&input)?;
    let recovering = input.recovery_state == IncidentRecoveryState::Recovered;
    if input.reason != IncidentLedgerReason::RuntimeGateCaptureAdmissionPaused
        || input.segment_id.is_some()
        || input.expected_seq.is_some()
        || input.observed_seq.is_some()
        || input.invalid_segment
        || pause_detail == recovery_detail || recovery_detail.is_empty()
        || !((recovering && input.detail == recovery_detail) || (input.recovery_state == IncidentRecoveryState::OperatorRequired
            && input.detail == pause_detail && input.related_ledger_id.is_none()))
    {
        return Err(DcqError::InvalidFormat("incident", "expected a capture admission transition"));
    }
    let lock = incident_ledger_append_lock(path)?;
    let _guard = lock.lock().map_err(|_| DcqError::FailClosed("incident ledger append mutex poisoned"))?;
    let previous = last_capture_pause(path, &input, &[pause_detail], recovery_detail)?;
    if recovering {
        let pause = previous.filter(|p| Some(p.id) == input.related_ledger_id)
            .ok_or(DcqError::FailClosed("capture admission recovery lacks its original pause"))?;
        if let Some(id) = pause.recovery {
            confirm_capture_frame(path)?;
            return Ok(id);
        }
    } else if let Some(pause) = previous.filter(|p| p.recovery.is_none()) {
        confirm_capture_frame(path)?;
        return Ok(pause.id);
    }
    Ok(append_incident_locked(path, input, None, None)?.ledger_id)
}

/// Persist one outstanding storage isolation incident and recheck durability on retry.
pub fn ensure_storage_isolation_incident(
    ledger_path: &Path,
    lineage: crate::RuntimeTransportLineage<'_>,
    reason: IncidentLedgerReason,
    detail: &str,
) -> Result<()> {
    if !matches!(
        reason,
        IncidentLedgerReason::DcqFull | IncidentLedgerReason::ValidationFailure
    ) {
        return Err(DcqError::InvalidFormat(
            "reason",
            "expected a storage isolation reason",
        ));
    }
    let append_lock = incident_ledger_append_lock(ledger_path)?;
    let _guard = append_lock
        .lock()
        .map_err(|_| DcqError::FailClosed("incident ledger append mutex poisoned"))?;
    let mut outstanding = None;
    if ledger_path.try_exists()? {
        for payload in read_ledger_entries_locked(ledger_path)? {
            let Ok(record) = decode_incident_ledger_entry(&payload) else {
                continue;
            };
            if record.reason == reason
                && record.node_id == lineage.node_id
                && record.subject == lineage.subject
                && record.payload_lineage_id == lineage.payload_lineage_id
                && record.normalization_profile_id == lineage.normalization_profile_id
            {
                if record.recovery_state == IncidentRecoveryState::OperatorRequired
                    && record.detail == detail
                {
                    outstanding = Some(record.ledger_id);
                } else if record.recovery_state == IncidentRecoveryState::Recovered
                    && record.related_ledger_id == outstanding
                {
                    outstanding = None;
                }
            }
        }
    }
    if outstanding.is_some() {
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .open(ledger_path)?;
        crate::sync_storage_metadata(&file, ledger_path, false)?;
    } else {
        append_incident_locked(
            ledger_path,
            IncidentLedgerAppendInput {
                node_id: lineage.node_id,
                subject: lineage.subject,
                payload_lineage_id: lineage.payload_lineage_id,
                normalization_profile_id: lineage.normalization_profile_id,
                segment_id: None,
                reason,
                detail,
                expected_seq: None,
                observed_seq: None,
                recovery_state: IncidentRecoveryState::OperatorRequired,
                invalid_segment: false,
                related_ledger_id: None,
            },
            None,
            None,
        )?;
    }
    if let Some(parent) = ledger_path.parent() {
        sync_ledger_parent_directory(parent)?;
    }
    Ok(())
}

fn append_incident_locked(
    ledger_path: &Path,
    input: IncidentLedgerAppendInput<'_>,
    affected_scope: Option<&str>,
    drill_id: Option<&str>,
) -> Result<IncidentLedgerRecord> {
    validate_incident_append(&input)?;
    validate_recovered_related_ledger_entry(ledger_path, &input)?;
    let id = next_incident_ledger_id(ledger_path)?;
    let (record, payload) = numbered_incident(input, affected_scope, drill_id, id, now_unix_ns()?)?;
    append_ledger_entry_locked(ledger_path, &payload)?;
    Ok(record)
}

/// Encode one fully framed held incident, including the original recording time.
/// Its caller durably retains these bytes before starting the ledger append.
pub fn prepare_held_incident_frame(
    input: IncidentLedgerAppendInput<'_>,
    id: u64,
) -> Result<Vec<u8>> {
    validate_incident_append(&input)?;
    let (_, payload) = numbered_incident(input, None, None, id, now_unix_ns()?)?;
    let len = u32::try_from(payload.len())
        .map_err(|_| DcqError::FailClosed("held incident frame too long"))?;
    let mut frame = Vec::with_capacity(payload.len() + 8);
    frame.extend_from_slice(&len.to_le_bytes());
    frame.extend_from_slice(&payload);
    frame.extend_from_slice(&crc32c_of(&payload).to_le_bytes());
    Ok(frame)
}

/// Append to an independently held, pinned ledger after streaming its complete original frame history.
/// The caller opens the retained inode for read and append under its partition writer lock.
pub fn append_incident_to_held_cut(
    path: &Path,
    file: &mut File,
    input: IncidentLedgerAppendInput<'_>,
    expected_bytes: u64,
    expected_sha256: &str,
    retained_frame: &[u8],
    deadline: std::time::Instant,
) -> Result<IncidentLedgerRecord> {
    use sha2::{Digest, Sha256};
    validate_incident_append(&input)?;
    let lock = incident_ledger_append_lock(path)?;
    let _guard = lock
        .lock()
        .map_err(|_| DcqError::FailClosed("incident ledger append mutex poisoned"))?;
    let original = file.metadata()?;
    let written = original
        .len()
        .checked_sub(expected_bytes)
        .and_then(|n| usize::try_from(n).ok());
    let Some(written) = written.filter(|n| *n <= retained_frame.len()) else {
        return Err(DcqError::FailClosed("held incident extent changed"));
    };
    if expected_bytes == 0 || !original.is_file() || retained_frame.len() > 64 << 10 {
        return Err(DcqError::FailClosed("held incident extent changed"));
    }
    std::io::Seek::rewind(file)?;
    let mut reader = std::io::BufReader::new(&*file);
    let mut frame = Vec::new();
    let mut prefix = Sha256::new();
    let mut offset = 0;
    let mut count = 0;
    let mut matched = input.related_ledger_id.is_none();
    while offset < expected_bytes {
        if std::time::Instant::now() >= deadline {
            return Err(DcqError::FailClosed("held incident append expired"));
        }
        let row =
            read_incident_ledger_frame(&mut reader, expected_bytes - offset, count, &mut frame)?;
        if Some(row.ledger_id) == input.related_ledger_id {
            validate_related_incident(&row, &input)?;
            matched = true;
        }
        prefix.update(&frame);
        offset += frame.len() as u64;
        count += 1;
    }
    if !matched
        || format!("{:x}", prefix.finalize()) != expected_sha256
        || file.metadata()?.len() != original.len()
        || std::time::Instant::now() >= deadline
    {
        return Err(DcqError::FailClosed(
            "held incident prefix, relation or deadline changed",
        ));
    }
    let mut remaining = retained_frame;
    let record = read_incident_ledger_frame(
        &mut remaining,
        retained_frame.len() as u64,
        count,
        &mut frame,
    )?;
    let (expected, _) = numbered_incident(input, None, None, count, record.ts_recorded_ns)?;
    if !remaining.is_empty() || record != expected {
        return Err(DcqError::FailClosed("held incident preparation changed"));
    }
    let mut partial = vec![0; written];
    reader.read_exact(&mut partial)?;
    if partial != retained_frame[..written]
        || std::time::Instant::now() >= deadline
        || file.metadata()?.len() != original.len()
    {
        return Err(DcqError::FailClosed("held incident extension changed"));
    }
    file.write_all(&retained_frame[written..])?;
    crate::sync_storage_metadata(file, path, false)?;
    Ok(record)
}

fn validate_incident_append(input: &IncidentLedgerAppendInput<'_>) -> Result<()> {
    if input.detail.is_empty() {
        return Err(DcqError::Empty("detail"));
    }
    if input.detail.len() > INCIDENT_LEDGER_DETAIL_MAX_BYTES {
        return Err(DcqError::TooLong {
            field: "detail",
            len: input.detail.len(),
            max: INCIDENT_LEDGER_DETAIL_MAX_BYTES,
        });
    }
    validate_incident_workflow(
        input.reason,
        input.recovery_state,
        input.invalid_segment,
        input.related_ledger_id,
    )?;
    Ok(())
}

fn numbered_incident(
    input: IncidentLedgerAppendInput<'_>,
    affected_scope: Option<&str>,
    drill_id: Option<&str>,
    ledger_id: u64,
    ts_recorded_ns: u64,
) -> Result<(IncidentLedgerRecord, Vec<u8>)> {
    let taxonomy = incident_taxonomy(input.reason, input.recovery_state);
    let default_affected_scope = incident_default_affected_scope(&input);
    let affected_scope = affected_scope.unwrap_or(default_affected_scope.as_str());
    let record = IncidentLedgerRecord {
        ledger_id,
        ts_recorded_ns,
        node_id: input.node_id.to_string(),
        subject: input.subject.to_string(),
        payload_lineage_id: input.payload_lineage_id.to_string(),
        normalization_profile_id: input.normalization_profile_id.to_string(),
        segment_id: input.segment_id.unwrap_or(DCQ_U64_UNDEF),
        reason: input.reason,
        detail: input.detail.to_string(),
        incident_response_class: taxonomy.response_class,
        response_class: taxonomy.response_class,
        affected_scope: affected_scope.to_string(),
        reason_class: input.reason.as_str().to_owned(),
        closed_authority: taxonomy.closed_authority,
        continuity_action: taxonomy.continuity_action,
        claim_impact: taxonomy.claim_impact,
        human_resume_required: taxonomy.human_resume_required,
        resume_evidence_required: taxonomy.resume_evidence_required,
        drill_id: drill_id.map(str::to_owned),
        expected_seq: input.expected_seq,
        observed_seq: input.observed_seq,
        recovery_state: input.recovery_state,
        invalid_segment: input.invalid_segment,
        related_ledger_id: input.related_ledger_id,
    };
    validate_incident_record_fields(&record)?;
    let payload_bytes = serde_json::to_vec(&record)
        .map_err(|_| DcqError::FailClosed("failed to encode incident ledger payload"))?;
    Ok((record, payload_bytes))
}

fn incident_default_affected_scope(input: &IncidentLedgerAppendInput<'_>) -> String {
    format!(
        "dcq_partition:{}:{}:{}:{}",
        input.node_id, input.subject, input.payload_lineage_id, input.normalization_profile_id
    )
}

/// Append one durable ledger entry at `<partition_dir>/ledger.log`.
///
/// Entry framing is `u32 len_le + payload + u32 crc32c(payload)`.
pub fn append_ledger_entry(ledger_path: &Path, payload: &[u8]) -> Result<()> {
    let append_lock = incident_ledger_append_lock(ledger_path)?;
    let _guard = append_lock
        .lock()
        .map_err(|_| DcqError::FailClosed("incident ledger append mutex poisoned"))?;
    append_ledger_entry_locked(ledger_path, payload)
}

fn append_ledger_entry_locked(ledger_path: &Path, payload: &[u8]) -> Result<()> {
    if payload.len() > u32::MAX as usize {
        return Err(DcqError::InvalidFormat(
            "ledger_payload_len",
            "must fit u32",
        ));
    }
    if let Some(parent) = ledger_path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let (mut file, created_new_file) = open_ledger_append_file(ledger_path)?;
    append_framed_ledger_entry(&mut file, ledger_path, payload)?;
    if created_new_file {
        if let Some(parent) = ledger_path.parent() {
            sync_ledger_parent_directory(parent)?;
        }
    }
    Ok(())
}

fn append_framed_ledger_entry(file: &mut File, ledger_path: &Path, payload: &[u8]) -> Result<()> {
    let len = u32::try_from(payload.len())
        .map_err(|_| DcqError::InvalidFormat("ledger_payload_len", "must fit u32"))?;
    let crc = crc32c_of(payload);
    file.write_all(&len.to_le_bytes())?;
    file.write_all(payload)?;
    file.write_all(&crc.to_le_bytes())?;
    crate::sync_storage_metadata(file, ledger_path, false)
}

fn open_ledger_append_file(ledger_path: &Path) -> Result<(File, bool)> {
    match OpenOptions::new()
        .create_new(true)
        .append(true)
        .read(true)
        .open(ledger_path)
    {
        Ok(file) => Ok((file, true)),
        Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {
            let file = OpenOptions::new()
                .append(true)
                .read(true)
                .open(ledger_path)?;
            Ok((file, false))
        }
        Err(err) => Err(err.into()),
    }
}

#[cfg(windows)]
fn sync_ledger_parent_directory(parent: &Path) -> Result<()> {
    crate::windows_fs::sync_directory(parent)
}

#[cfg(not(windows))]
fn sync_ledger_parent_directory(parent: &Path) -> Result<()> {
    let dir = OpenOptions::new().read(true).open(parent)?;
    crate::sync_storage_metadata(&dir, parent, true)?;
    Ok(())
}

/// Record one invariant-violation ledger entry and return a hard-stop error.
pub fn record_invariant_violation_and_hard_stop(
    ledger_path: &Path,
    input: IncidentLedgerAppendInput<'_>,
    hard_stop_reason: &'static str,
) -> Result<()> {
    append_incident_ledger_entry(ledger_path, input)?;
    Err(DcqError::HardStop(hard_stop_reason))
}

/// Read durable ledger entries.
///
/// Corrupt tail entries are tolerated: valid prefix entries are returned and the
/// corrupt tail is truncated to preserve append-only framing invariants.
pub fn read_ledger_entries(ledger_path: &Path) -> Result<Vec<Vec<u8>>> {
    let append_lock = incident_ledger_append_lock(ledger_path)?;
    let _guard = append_lock
        .lock()
        .map_err(|_| DcqError::FailClosed("incident ledger append mutex poisoned"))?;
    read_ledger_entries_locked(ledger_path)
}

fn read_ledger_entries_locked(ledger_path: &Path) -> Result<Vec<Vec<u8>>> {
    let mut file = match OpenOptions::new().read(true).open(ledger_path) {
        Ok(file) => file,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            eprintln!(
                "dcq ledger read degraded: {} missing; returning empty prefix",
                ledger_path.display()
            );
            return Ok(Vec::new());
        }
        Err(err) => return Err(err.into()),
    };
    let mut all = Vec::new();
    file.read_to_end(&mut all)?;

    let mut entries = Vec::new();
    let valid_end = inspect_incident_frames(&all, |frame| entries.push(frame.to_vec()));
    if valid_end < all.len() {
        truncate_ledger_to_valid_prefix(ledger_path, valid_end)?;
        eprintln!(
            "dcq ledger read degraded: {} has corrupt/incomplete tail; truncated to valid prefix bytes={}",
            ledger_path.display(),
            valid_end
        );
    }
    Ok(entries)
}

/// Inspect the CRC-verified prefix of a bounded incident-ledger snapshot.
/// The caller retains ownership of the bytes, including any unfinished final frame.
fn inspect_incident_frames<'a>(bytes: &'a [u8], mut visit: impl FnMut(&'a [u8])) -> usize {
    let mut offset = 0;
    while let Some(header) = bytes[offset..].get(..4) {
        let length = u32::from_le_bytes(header.try_into().expect("four-byte length")) as usize;
        let body = &bytes[offset + 4..];
        let Some(payload) = body.get(..length) else {
            break;
        };
        let Some(checksum) = body[length..].get(..4) else {
            break;
        };
        if crc32c_of(payload) != u32::from_le_bytes(checksum.try_into().expect("four-byte CRC")) {
            break;
        }
        visit(payload);
        offset += 4 + length + 4;
    }
    offset
}

/// Decode a complete incident ledger for an operator custody observation.
/// An incomplete frame, an invalid record, or a discontinuity denies the observation.
/// The supplied bytes remain available to the caller for independent preservation.
pub fn inspect_incident_ledger(bytes: &[u8]) -> Result<Vec<IncidentLedgerRecord>> {
    let mut records = Vec::new();
    let mut error = None;
    let consumed = inspect_incident_frames(bytes, |frame| {
        if error.is_some() {
            return;
        }
        match decode_incident_ledger_entry(frame) {
            Ok(record) if record.ledger_id == records.len() as u64 => records.push(record),
            Ok(_) => error = Some(DcqError::FailClosed("incident ledger identifier gap")),
            Err(cause) => error = Some(cause),
        }
    });
    if let Some(error) = error {
        return Err(error);
    }
    if consumed != bytes.len() {
        return Err(DcqError::FailClosed(
            "incident ledger has an incomplete or invalid frame",
        ));
    }
    Ok(records)
}

/// Decode the next incident from a pinned byte interval and retain the exact frame for hashing.
pub fn read_incident_ledger_frame(
    reader: &mut impl Read,
    remaining_bytes: u64,
    expected_ledger_id: u64,
    frame: &mut Vec<u8>,
) -> Result<IncidentLedgerRecord> {
    if remaining_bytes < 8 {
        return Err(DcqError::FailClosed(
            "incident ledger has an incomplete frame",
        ));
    }
    let mut header = [0; 4];
    reader.read_exact(&mut header)?;
    let frame_len = u64::from(u32::from_le_bytes(header)) + 8;
    if frame_len > remaining_bytes || frame_len > 16 << 20 {
        return Err(DcqError::FailClosed(
            "incident frame exceeds its read allowance",
        ));
    }
    frame.resize(frame_len as usize, 0);
    frame[..4].copy_from_slice(&header);
    reader.read_exact(&mut frame[4..])?;
    let (body, checksum) = frame[4..].split_at(frame_len as usize - 8);
    if crc32c_of(body) != u32::from_le_bytes(checksum.try_into().expect("four-byte CRC")) {
        return Err(DcqError::FailClosed("incident frame checksum differs"));
    }
    let record = decode_incident_ledger_entry(body)?;
    if record.ledger_id != expected_ledger_id {
        return Err(DcqError::FailClosed("incident ledger identifier gap"));
    }
    Ok(record)
}

/// Observe complete incidents without invoking the generic ledger repair path.
/// The visitor must not reenter the ledger. A damaged suffix remains untouched.
pub fn visit_complete_incidents(
    path: &Path,
    mut visit: impl FnMut(IncidentLedgerRecord),
) -> Result<()> {
    let lock = incident_ledger_append_lock(path)?;
    let _guard = lock.lock().map_err(|_| DcqError::FailClosed("incident ledger append mutex poisoned"))?;
    let mut file = match File::open(path) {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(error.into()),
    };
    let mut remaining = file.metadata()?.len();
    let mut frame = Vec::new();
    let mut ordinal = 0;
    while remaining != 0 {
        let record = read_incident_ledger_frame(&mut file, remaining, ordinal, &mut frame)?;
        remaining -= frame.len() as u64;
        ordinal += 1;
        visit(record);
    }
    Ok(())
}

/// Read one complete page of framed entries from a pinned ledger interval.
pub fn inspect_ledger_page(
    path: &Path,
    start: u64,
    end: u64,
    maximum: u64,
) -> Result<(u64, Vec<Vec<u8>>)> {
    use std::io::{Seek, SeekFrom};
    if start > end || !(8..=16 * 1024 * 1024).contains(&maximum) {
        return Err(DcqError::FailClosed("invalid observation ledger interval"));
    }
    let mut file = OpenOptions::new().read(true).open(path)?;
    if end > file.metadata()?.len() {
        return Err(DcqError::FailClosed("observation ledger interval was lost"));
    }
    file.seek(SeekFrom::Start(start))?;
    let mut at = start;
    let mut rows = Vec::new();
    while at < end {
        let mut field = [0; 4];
        file.read_exact(&mut field)?;
        let n = u64::from(u32::from_le_bytes(field));
        let next = at
            .checked_add(n + 8)
            .ok_or(DcqError::FailClosed("ledger offset overflow"))?;
        if next > end {
            return Err(DcqError::FailClosed("pinned ledger ends inside an entry"));
        }
        if next - start > maximum {
            if rows.is_empty() {
                return Err(DcqError::FailClosed(
                    "single ledger entry exceeds observation page",
                ));
            }
            break;
        }
        let mut row = vec![0; n as usize];
        file.read_exact(&mut row)?;
        file.read_exact(&mut field)?;
        if crc32c_of(&row) != u32::from_le_bytes(field) {
            return Err(DcqError::FailClosed(
                "observation ledger entry checksum differs",
            ));
        }
        rows.push(row);
        at = next;
    }
    Ok((at, rows))
}

/// Read an exact prefix for an external observer. The observer never truncates a live ledger.
pub fn inspect_ledger_prefix(ledger_path: &Path, length: u64) -> Result<Vec<Vec<u8>>> {
    if length > 16 * 1024 * 1024 {
        return Err(DcqError::FailClosed(
            "observation ledger prefix exceeds bound",
        ));
    }
    let mut file = OpenOptions::new().read(true).open(ledger_path)?;
    let mut all = vec![0; length as usize];
    file.read_exact(&mut all)?;
    let mut entries = Vec::new();
    if inspect_incident_frames(&all, |row| entries.push(row.to_vec())) != all.len() {
        return Err(DcqError::FailClosed(
            "observation ledger prefix is incomplete or corrupt",
        ));
    }
    Ok(entries)
}

#[cfg(test)]
mod content_observation_tests {
    use super::*;
    #[test]
    fn streamed_incident_frame_checks_length_checksum_and_sequence() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("incident-ledger.log");
        append_incident_ledger_entry(
            &path,
            IncidentLedgerAppendInput {
                node_id: "node-a",
                subject: "md.EXAMPLE.market",
                payload_lineage_id: "market",
                normalization_profile_id: "norm",
                segment_id: None,
                reason: IncidentLedgerReason::ValidationFailure,
                detail: "startup_terminal_raw_only_capture_revoked_gap",
                expected_seq: Some(4),
                observed_seq: Some(5),
                recovery_state: IncidentRecoveryState::OperatorRequired,
                invalid_segment: false,
                related_ledger_id: None,
            },
        )?;
        let mut original = std::fs::read(path)?;
        let bytes = original.len() as u64;
        let mut frame = Vec::new();
        let decoded = read_incident_ledger_frame(&mut original.as_slice(), bytes, 0, &mut frame)?;
        assert_eq!(decoded.ledger_id, 0);
        assert_eq!(frame, original);
        assert!(
            read_incident_ledger_frame(&mut original.as_slice(), bytes - 1, 0, &mut frame).is_err()
        );
        assert!(
            read_incident_ledger_frame(&mut original.as_slice(), bytes, 1, &mut frame).is_err()
        );
        *original.last_mut().unwrap() ^= 1;
        assert!(
            read_incident_ledger_frame(&mut original.as_slice(), bytes, 0, &mut frame).is_err()
        );
        let oversized = (16_u32 << 20).to_le_bytes();
        assert!(
            read_incident_ledger_frame(&mut oversized.as_slice(), u64::MAX, 0, &mut frame).is_err()
        );
        Ok(())
    }

    #[test]
    fn strict_observer_preserves_incomplete_tail_and_reads_a_pinned_prefix() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("input.log");
        append_ledger_entry(&path, b"first").unwrap();
        let len = std::fs::metadata(&path).unwrap().len();
        append_ledger_entry(&path, b"second").unwrap();
        let end = std::fs::metadata(&path).unwrap().len();
        OpenOptions::new()
            .append(true)
            .open(&path)
            .unwrap()
            .write_all(&[3, 0])
            .unwrap();
        let prior = std::fs::read(&path).unwrap();
        assert_eq!(
            inspect_ledger_prefix(&path, len).unwrap(),
            vec![b"first".to_vec()]
        );
        assert_eq!(
            inspect_ledger_page(&path, len, end, 64).unwrap(),
            (end, vec![b"second".to_vec()])
        );
        assert!(inspect_ledger_prefix(&path, end + 2).is_err());
        assert_eq!(std::fs::read(path).unwrap(), prior);
    }
}

fn truncate_ledger_to_valid_prefix(ledger_path: &Path, valid_end: usize) -> Result<()> {
    let file = OpenOptions::new().write(true).open(ledger_path)?;
    file.set_len(valid_end as u64)?;
    crate::sync_storage_metadata(&file, ledger_path, false)?;
    Ok(())
}
