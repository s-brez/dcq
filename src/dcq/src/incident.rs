//! Persisted incident fields and the validation shared by readers and writers.
use serde::{Deserialize, Serialize};

/// Ledger value for incidents with no declared drill.
pub const FAILURE_RESPONSE_NO_DRILL_ID: &str = "no_drill_declared";

/// Recorded response to the failure.
#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq, Hash, Default)]
#[serde(rename_all = "snake_case")]
pub enum FailureResponseClass {
    /// Stored as `event_only_recover`.
    #[default]
    EventOnlyRecover,
    /// Stored as `degrade_closed_continue`.
    DegradeClosedContinue,
    /// Stored as `pause_progress_continue`.
    PauseProgressContinue,
    /// Stored as `isolate_scope_hard_stop`.
    IsolateScopeHardStop,
    /// Stored as `trading_human_resume`.
    TradingHumanResume,
}

impl FailureResponseClass {
    /// Stable spelling used in the persisted ledger.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::EventOnlyRecover => "event_only_recover",
            Self::DegradeClosedContinue => "degrade_closed_continue",
            Self::PauseProgressContinue => "pause_progress_continue",
            Self::IsolateScopeHardStop => "isolate_scope_hard_stop",
            Self::TradingHumanResume => "trading_human_resume",
        }
    }
}

impl std::fmt::Display for FailureResponseClass {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Authority revoked by the incident.
#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq, Hash, Default)]
#[serde(rename_all = "snake_case")]
pub enum ClosedAuthority {
    /// Stored as `no_authority`.
    #[default]
    NoAuthority,
    /// Stored as `new_risk`.
    NewRisk,
    /// Stored as `venue_mutation`.
    VenueMutation,
    /// Stored as `guarantee_claim`.
    GuaranteeClaim,
    /// Stored as `market_data_surface_proof`.
    MarketDataSurfaceProof,
    /// Stored as `transport_ack`.
    TransportAck,
    /// Stored as `downstream_acceptance_cursor`.
    DownstreamAcceptanceCursor,
    /// Stored as `replay_floor`.
    ReplayFloor,
    /// Stored as `proof_publication`.
    ProofPublication,
    /// Stored as `retention_reclamation`.
    RetentionReclamation,
    /// Stored as `capture_admission`.
    CaptureAdmission,
    /// Stored as `replay_admission`.
    ReplayAdmission,
    /// Stored as `certified_claim`.
    CertifiedClaim,
    /// Stored as `partition_writer`.
    PartitionWriter,
    /// Stored as `aggregator_lane`.
    AggregatorLane,
    /// Stored as `archive_proof`.
    ArchiveProof,
    /// Stored as `control_journal`.
    ControlJournal,
    /// Stored as `runtime_limit`.
    RuntimeLimit,
    /// Stored as `trading_consumer_bootstrap`.
    TradingConsumerBootstrap,
}

impl ClosedAuthority {
    /// Stable spelling used in the persisted ledger.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::NoAuthority => "no_authority",
            Self::NewRisk => "new_risk",
            Self::VenueMutation => "venue_mutation",
            Self::GuaranteeClaim => "guarantee_claim",
            Self::MarketDataSurfaceProof => "market_data_surface_proof",
            Self::TransportAck => "transport_ack",
            Self::DownstreamAcceptanceCursor => "downstream_acceptance_cursor",
            Self::ReplayFloor => "replay_floor",
            Self::ProofPublication => "proof_publication",
            Self::RetentionReclamation => "retention_reclamation",
            Self::CaptureAdmission => "capture_admission",
            Self::ReplayAdmission => "replay_admission",
            Self::CertifiedClaim => "certified_claim",
            Self::PartitionWriter => "partition_writer",
            Self::AggregatorLane => "aggregator_lane",
            Self::ArchiveProof => "archive_proof",
            Self::ControlJournal => "control_journal",
            Self::RuntimeLimit => "runtime_limit",
            Self::TradingConsumerBootstrap => "trading_consumer_bootstrap",
        }
    }
}

impl std::fmt::Display for ClosedAuthority {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Continuation allowed by the recorded response.
#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq, Hash, Default)]
#[serde(rename_all = "snake_case")]
pub enum ContinuityAction {
    /// Stored as `continue_retry_recovery`.
    #[default]
    ContinueRetryRecovery,
    /// Stored as `continue_capture_non_guaranteed`.
    ContinueCaptureNonGuaranteed,
    /// Stored as `pause_progress`.
    PauseProgress,
    /// Stored as `isolate_scope`.
    IsolateScope,
    /// Stored as `block_new_risk_until_resume`.
    BlockNewRiskUntilResume,
}

impl ContinuityAction {
    /// Stable spelling used in the persisted ledger.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::ContinueRetryRecovery => "continue_retry_recovery",
            Self::ContinueCaptureNonGuaranteed => "continue_capture_non_guaranteed",
            Self::PauseProgress => "pause_progress",
            Self::IsolateScope => "isolate_scope",
            Self::BlockNewRiskUntilResume => "block_new_risk_until_resume",
        }
    }
}

impl std::fmt::Display for ContinuityAction {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Effect of the incident on an existing claim.
#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq, Hash, Default)]
#[serde(rename_all = "snake_case")]
pub enum ClaimImpact {
    /// Stored as `none`.
    #[default]
    None,
    /// Stored as `guarantee_revoked`.
    GuaranteeRevoked,
    /// Stored as `guarantee_requalified`.
    GuaranteeRequalified,
    /// Stored as `proof_blocked`.
    ProofBlocked,
    /// Stored as `proof_rebuilding`.
    ProofRebuilding,
    /// Stored as `capture_mode_non_guaranteed`.
    CaptureModeNonGuaranteed,
    /// Stored as `capture_admission_paused`.
    CaptureAdmissionPaused,
    /// Stored as `ack_paused`.
    AckPaused,
    /// Stored as `cursor_paused`.
    CursorPaused,
    /// Stored as `replay_floor_paused`.
    ReplayFloorPaused,
    /// Stored as `proof_publication_paused`.
    ProofPublicationPaused,
    /// Stored as `retention_reclamation_paused`.
    RetentionReclamationPaused,
    /// Stored as `transport_authority_closed`.
    TransportAuthorityClosed,
    /// Stored as `new_risk_blocked`.
    NewRiskBlocked,
    /// Stored as `new_risk_resumed`.
    NewRiskResumed,
    /// Stored as `certified_claim_closed`.
    CertifiedClaimClosed,
    /// Stored as `venue_mutation_blocked`.
    VenueMutationBlocked,
    /// Stored as `scope_isolated`.
    ScopeIsolated,
}

impl ClaimImpact {
    /// Stable spelling used in the persisted ledger.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::GuaranteeRevoked => "guarantee_revoked",
            Self::GuaranteeRequalified => "guarantee_requalified",
            Self::ProofBlocked => "proof_blocked",
            Self::ProofRebuilding => "proof_rebuilding",
            Self::CaptureModeNonGuaranteed => "capture_mode_non_guaranteed",
            Self::CaptureAdmissionPaused => "capture_admission_paused",
            Self::AckPaused => "ack_paused",
            Self::CursorPaused => "cursor_paused",
            Self::ReplayFloorPaused => "replay_floor_paused",
            Self::ProofPublicationPaused => "proof_publication_paused",
            Self::RetentionReclamationPaused => "retention_reclamation_paused",
            Self::TransportAuthorityClosed => "transport_authority_closed",
            Self::NewRiskBlocked => "new_risk_blocked",
            Self::NewRiskResumed => "new_risk_resumed",
            Self::CertifiedClaimClosed => "certified_claim_closed",
            Self::VenueMutationBlocked => "venue_mutation_blocked",
            Self::ScopeIsolated => "scope_isolated",
        }
    }
}

impl std::fmt::Display for ClaimImpact {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Reject incompatible incident values before writing or accepting a record.
#[allow(clippy::too_many_arguments)]
pub fn validate_failure_response_fields(
    response_class: FailureResponseClass,
    affected_scope: &str,
    reason_class: &str,
    closed_authority: ClosedAuthority,
    continuity_action: ContinuityAction,
    claim_impact: ClaimImpact,
    human_resume_required: bool,
    resume_evidence_required: &[String],
) -> Result<(), String> {
    validate_nonempty_failure_field("affected_scope", affected_scope)?;
    validate_nonempty_failure_field("reason_class", reason_class)?;
    for evidence in resume_evidence_required {
        validate_nonempty_failure_field("resume_evidence_required", evidence)?;
    }
    match response_class {
        FailureResponseClass::EventOnlyRecover => {
            if closed_authority != ClosedAuthority::NoAuthority {
                return Err("event_only_recover must use closed_authority=no_authority".to_owned());
            }
            if continuity_action != ContinuityAction::ContinueRetryRecovery {
                return Err(
                    "event_only_recover requires continuity_action=continue_retry_recovery"
                        .to_owned(),
                );
            }
            if claim_impact != ClaimImpact::None {
                return Err("event_only_recover must use claim_impact=none".to_owned());
            }
            if human_resume_required {
                return Err("event_only_recover cannot require human resume".to_owned());
            }
            if !resume_evidence_required.is_empty() {
                return Err("event_only_recover cannot require resume evidence".to_owned());
            }
        }
        FailureResponseClass::DegradeClosedContinue => {
            if closed_authority == ClosedAuthority::NoAuthority {
                return Err("degrade_closed_continue must close an authority".to_owned());
            }
            if !matches!(
                continuity_action,
                ContinuityAction::ContinueRetryRecovery
                    | ContinuityAction::ContinueCaptureNonGuaranteed
            ) {
                return Err(
                    "degrade_closed_continue requires a non-pausing continuation action".to_owned(),
                );
            }
            if claim_impact == ClaimImpact::None {
                return Err("degrade_closed_continue must name a claim impact".to_owned());
            }
            validate_degrade_authority_impact(closed_authority, claim_impact)?;
            if human_resume_required {
                return Err("degrade_closed_continue cannot require human resume".to_owned());
            }
            if !resume_evidence_required.is_empty() {
                return Err("degrade_closed_continue cannot require resume evidence".to_owned());
            }
        }
        FailureResponseClass::PauseProgressContinue => {
            if closed_authority == ClosedAuthority::NoAuthority {
                return Err("pause_progress_continue must name the paused authority".to_owned());
            }
            if continuity_action != ContinuityAction::PauseProgress {
                return Err(
                    "pause_progress_continue requires continuity_action=pause_progress".to_owned(),
                );
            }
            if !matches!(
                claim_impact,
                ClaimImpact::AckPaused
                    | ClaimImpact::CursorPaused
                    | ClaimImpact::ReplayFloorPaused
                    | ClaimImpact::ProofPublicationPaused
                    | ClaimImpact::RetentionReclamationPaused
                    | ClaimImpact::CaptureAdmissionPaused
            ) {
                return Err(
                    "pause_progress_continue requires a paused-progress claim impact".to_owned(),
                );
            }
            validate_pause_authority_impact(closed_authority, claim_impact)?;
            if human_resume_required {
                return Err("pause_progress_continue cannot require human resume".to_owned());
            }
            if !resume_evidence_required.is_empty() {
                return Err("pause_progress_continue cannot require resume evidence".to_owned());
            }
        }
        FailureResponseClass::IsolateScopeHardStop => {
            if closed_authority == ClosedAuthority::NoAuthority {
                return Err("isolate_scope_hard_stop must close an authority".to_owned());
            }
            if continuity_action != ContinuityAction::IsolateScope {
                return Err(
                    "isolate_scope_hard_stop requires continuity_action=isolate_scope".to_owned(),
                );
            }
            if claim_impact != ClaimImpact::ScopeIsolated {
                return Err(
                    "isolate_scope_hard_stop requires claim_impact=scope_isolated".to_owned(),
                );
            }
            if human_resume_required {
                return Err("isolate_scope_hard_stop cannot require human resume".to_owned());
            }
            if !resume_evidence_required.is_empty() {
                return Err("isolate_scope_hard_stop cannot require resume evidence".to_owned());
            }
        }
        FailureResponseClass::TradingHumanResume => {
            if closed_authority != ClosedAuthority::NewRisk {
                return Err("trading_human_resume requires closed_authority=new_risk".to_owned());
            }
            if continuity_action != ContinuityAction::BlockNewRiskUntilResume {
                return Err(
                    "trading_human_resume requires continuity_action=block_new_risk_until_resume"
                        .to_owned(),
                );
            }
            if !matches!(
                claim_impact,
                ClaimImpact::NewRiskBlocked | ClaimImpact::NewRiskResumed
            ) {
                return Err(
                    "trading_human_resume requires claim_impact=new_risk_blocked or new_risk_resumed"
                        .to_owned(),
                );
            }
            if !human_resume_required {
                return Err("trading_human_resume requires human_resume_required=true".to_owned());
            }
            if resume_evidence_required.is_empty() {
                return Err(
                    "trading_human_resume requires nonempty resume_evidence_required".to_owned(),
                );
            }
        }
    }
    Ok(())
}

/// Reject malformed drill identifiers when present.
pub fn validate_optional_failure_response_drill_id(drill_id: Option<&str>) -> Result<(), String> {
    if let Some(drill_id) = drill_id {
        validate_nonempty_failure_field("drill_id", drill_id)?;
    }
    Ok(())
}

fn validate_degrade_authority_impact(
    closed_authority: ClosedAuthority,
    claim_impact: ClaimImpact,
) -> Result<(), String> {
    let valid = match closed_authority {
        ClosedAuthority::GuaranteeClaim => matches!(
            claim_impact,
            ClaimImpact::GuaranteeRevoked
                | ClaimImpact::GuaranteeRequalified
                | ClaimImpact::CaptureModeNonGuaranteed
        ),
        ClosedAuthority::MarketDataSurfaceProof | ClosedAuthority::ControlJournal => {
            matches!(
                claim_impact,
                ClaimImpact::ProofBlocked | ClaimImpact::ProofRebuilding
            )
        }
        ClosedAuthority::CertifiedClaim => claim_impact == ClaimImpact::CertifiedClaimClosed,
        ClosedAuthority::TransportAck => claim_impact == ClaimImpact::TransportAuthorityClosed,
        _ => false,
    };
    if valid {
        Ok(())
    } else {
        Err(format!(
            "degrade_closed_continue claim_impact={} is incompatible with closed_authority={}",
            claim_impact, closed_authority
        ))
    }
}

fn validate_pause_authority_impact(
    closed_authority: ClosedAuthority,
    claim_impact: ClaimImpact,
) -> Result<(), String> {
    let valid = match closed_authority {
        ClosedAuthority::TransportAck => claim_impact == ClaimImpact::AckPaused,
        ClosedAuthority::DownstreamAcceptanceCursor => claim_impact == ClaimImpact::CursorPaused,
        ClosedAuthority::ReplayFloor => claim_impact == ClaimImpact::ReplayFloorPaused,
        ClosedAuthority::ProofPublication | ClosedAuthority::ArchiveProof => {
            claim_impact == ClaimImpact::ProofPublicationPaused
        }
        ClosedAuthority::RetentionReclamation => {
            claim_impact == ClaimImpact::RetentionReclamationPaused
        }
        ClosedAuthority::CaptureAdmission => claim_impact == ClaimImpact::CaptureAdmissionPaused,
        _ => false,
    };
    if valid {
        Ok(())
    } else {
        Err(format!(
            "pause_progress_continue claim_impact={} is incompatible with closed_authority={}",
            claim_impact, closed_authority
        ))
    }
}

fn validate_nonempty_failure_field(field: &'static str, value: &str) -> Result<(), String> {
    if value.trim().is_empty() {
        Err(format!("{field} must not be empty"))
    } else {
        Ok(())
    }
}
