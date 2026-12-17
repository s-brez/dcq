use super::super::*;
use super::prelude::*;

pub(super) fn validate_runtime_transport_startup_gates(
    control_plane: StartupControlPlaneBindingInput<'_>,
    transport: &RuntimeTransportStartupInput<'_>,
    dispatch_profile_id: &str,
) -> Result<()> {
    validate_transport_capability_manifest_digest(
        transport.transport_capability_manifest,
        &control_plane.edge_capabilities.transport_capability_digest,
    )?;
    if control_plane.edge_capabilities.transport_capability_digest
        != control_plane
            .aggregator_capabilities
            .transport_capability_digest
    {
        return Err(DcqError::HardStop(
            "edge/aggregator transport capability digests diverged at runtime startup",
        ));
    }
    validate_transport_manifest_alignment(
        transport.transport_capability_manifest,
        control_plane.edge_capabilities,
        "transport capability manifest mismatch against edge capabilities",
    )?;
    validate_transport_manifest_alignment(
        transport.transport_capability_manifest,
        control_plane.aggregator_capabilities,
        "transport capability manifest mismatch against aggregator capabilities",
    )?;
    validate_node_id_binding(
        control_plane.local_node_id,
        transport.authenticated_publisher_node_id,
    )?;

    if dispatch_profile_id == "jetstream.v1" {
        let jetstream = transport.jetstream.as_ref().ok_or(DcqError::FailClosed(
            "jetstream.v1 startup requires signed stream-config attestation",
        ))?;
        validate_jetstream_stream_config_attestation(
            dispatch_profile_id,
            control_plane.edge_capabilities.transport_profile_version,
            jetstream.publish_config,
            jetstream.attestation,
            jetstream.signer_allowlist,
            jetstream.subjects,
            jetstream.retention_policy,
            jetstream.max_message_size_bytes,
            jetstream.max_bytes,
            jetstream.max_age_s,
        )?;
    } else if transport.jetstream.is_some() {
        return Err(DcqError::FailClosed(
            "jetstream stream-config attestation provided for non-jetstream profile",
        ));
    }

    Ok(())
}

/// Validate the runtime startup transport binding before any publish or ACK work begins.
pub fn validate_runtime_transport_startup_binding(
    control_plane: StartupControlPlaneBindingInput<'_>,
    transport: &RuntimeTransportStartupInput<'_>,
) -> Result<TransportDispatchBinding> {
    let dispatch_binding = validate_startup_control_plane_binding(control_plane.clone())?;
    validate_runtime_transport_startup_gates(
        control_plane,
        transport,
        dispatch_binding.transport_profile_id(),
    )?;
    Ok(dispatch_binding)
}

pub(super) fn validate_transport_manifest_alignment(
    manifest: &TransportCapabilityManifest,
    capabilities: &TransportCapabilities,
    mismatch_reason: &'static str,
) -> Result<()> {
    if manifest.transport_profile_id != capabilities.transport_profile_id
        || manifest.transport_profile_version != capabilities.transport_profile_version
        || manifest.transport_capability_epoch != capabilities.transport_capability_epoch
        || manifest.transport_required_capabilities != capabilities.required_capabilities
        || manifest.transport_optional_capabilities != capabilities.optional_capabilities
    {
        return Err(DcqError::HardStop(mismatch_reason));
    }
    Ok(())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
/// Partition identity tuple recorded in runtime transport incidents.
pub struct RuntimeTransportLineage<'a> {
    /// Local `node_id`.
    pub node_id: &'a str,
    /// Partition subject.
    pub subject: &'a str,
    /// Payload lineage ID.
    pub payload_lineage_id: &'a str,
    /// Normalization profile ID.
    pub normalization_profile_id: &'a str,
}

/// Runtime no-bp ingest gate input.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RuntimeNoBpIngestInput<'a> {
    /// No-bp adapter metric snapshot.
    pub metrics: NoBpIngestMetrics,
    /// Certified/lossless mode flag.
    pub certified: bool,
    /// Explicit lossless capture requirement.
    pub lossless_required: bool,
    /// Current lossless state before this ingest observation.
    pub lossless_before: bool,
    /// Durable local incident-ledger path.
    pub ledger_path: &'a Path,
    /// Partition identity recorded in incident-ledger entries.
    pub lineage: RuntimeTransportLineage<'a>,
}

/// Runtime bp ingest gate input.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RuntimeBpIngestInput<'a> {
    /// Bp adapter metric snapshot.
    pub metrics: BpIngestMetrics,
    /// Certified/lossless mode flag.
    pub certified: bool,
    /// Explicit lossless capture requirement.
    pub lossless_required: bool,
    /// Current lossless state before this ingest observation.
    pub lossless_before: bool,
    /// Durable local incident-ledger path.
    pub ledger_path: &'a Path,
    /// Partition identity recorded in incident-ledger entries.
    pub lineage: RuntimeTransportLineage<'a>,
}

/// Runtime ingest-gate decision.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RuntimeIngestDecision {
    /// Whether a data-loss/contract incident was observed.
    pub data_loss_detected: bool,
    /// Effective lossless state after applying this observation.
    pub lossless_after: bool,
}

/// Runtime transport epoch renegotiation gate input.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RuntimeTransportEpochInput<'a> {
    /// Active negotiated capability epoch.
    pub negotiated_epoch: u64,
    /// Newly observed capability epoch.
    pub observed_epoch: u64,
    /// Bounded renegotiation retry window in seconds.
    pub retry_window_s: u64,
    /// Elapsed retry time within this renegotiation window.
    pub elapsed_retry_s: u64,
    /// Whether renegotiation has converged for observed epoch.
    pub negotiation_converged: bool,
    /// Durable local incident-ledger path.
    pub ledger_path: &'a Path,
    /// Partition identity recorded in incident-ledger entries.
    pub lineage: RuntimeTransportLineage<'a>,
}

/// Runtime redundancy-status gate input.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RuntimeRedundancyStatusInput<'a> {
    /// Local node id for membership checks.
    pub local_node_id: &'a str,
    /// Minimum distinct live fault domains required by redundancy status.
    pub redundancy_min_edges: u32,
    /// Current redundancy status members snapshot.
    pub redundancy_members: &'a [RedundancyMember],
    /// Current monotonic redundancy status epoch.
    pub redundancy_status_epoch: u64,
    /// Last accepted redundancy status epoch from prior runtime tick.
    pub last_applied_epoch: u64,
    /// Whether redundancy status channel identity is authenticated.
    pub attestation_authenticated: bool,
    /// Whether redundancy status sender is authorized.
    pub attestation_authorized: bool,
    /// Redundancy status scope/freshness/signature evidence.
    pub attestation_evidence: RedundancyStatusEvidence<'a>,
    /// Durable local incident-ledger path.
    pub ledger_path: &'a Path,
    /// Partition identity recorded in incident-ledger entries.
    pub lineage: RuntimeTransportLineage<'a>,
}

/// Runtime prune-authority gate input.
#[derive(Debug, Clone)]
pub struct RuntimePruneGateInput<'a> {
    /// Whether this runtime has any DCQ-enabled partitions.
    pub dcq_enabled: bool,
    /// Whether durable replay-index index availability has been validated.
    pub replay_index_available: bool,
    /// Optional replay-index index snapshot keyed by `segment_id`.
    pub replay_index: Option<&'a HashMap<u64, ReplayCandidateIndexEntry>>,
    /// Optional downstream acceptance cursor sequence.
    pub downstream_record_seq: Option<u64>,
    /// Optional normalized-candidate-log segment terminal sequence under prune evaluation.
    pub candidate_segment_terminal_seq: Option<u64>,
    /// Optional raw-tier segment terminal sequence under prune evaluation.
    pub raw_segment_terminal_seq: Option<u64>,
    /// Durable disposition from the matching candidate chain, independent
    /// of the raw writer's capture cursor.
    pub raw_disposition_seq_next: Option<u64>,
    /// Whether a quarantine prune was attempted in v1.
    pub quarantine_prune_attempted: bool,
    /// Whether a pruner batch transition was attempted on this tick.
    pub pruner_batch_attempted: bool,
    /// Number of transitions attempted in this pruner batch.
    pub pruner_transition_count: u64,
    /// Whether metadata barrier coordination is enabled for this pruner batch.
    pub metadata_barrier_enabled: bool,
    /// Whether this pruner batch used metadata barriers only.
    pub metadata_barrier_only: bool,
    /// Whether directory ops outside header+barrier transitions were attempted.
    pub directory_ops_outside_header_barrier: bool,
    /// Whether disk-budget policy requires immediate hard-stop.
    pub disk_budget_hard_stop_required: bool,
    /// Whether retention safety was relaxed under disk-budget pressure.
    pub retention_relaxed: bool,
    /// Durable local incident-ledger path.
    pub ledger_path: &'a Path,
    /// Partition identity recorded in incident-ledger entries.
    pub lineage: RuntimeTransportLineage<'a>,
}

/// Runtime prune-authority gate decision.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuntimePruneGateDecision {
    /// Selected prune eligibility source for this runtime mode.
    pub source: PruneEligibilitySource,
    /// Optional normalized-candidate-log prune decision for one segment.
    pub candidate_decision: Option<TierPruneEligibilityDecision>,
    /// Optional raw-tier prune decision for one segment.
    pub raw_decision: Option<TierPruneEligibilityDecision>,
    /// Optional quarantine-tier prune decision for one segment.
    pub quarantine_decision: Option<TierPruneEligibilityDecision>,
    /// Segment ids eligible by replay-index + downstream-acceptance-cursor authority.
    pub eligible_segment_ids: Vec<u64>,
}

/// Execute runtime prune-authority gates.
///
/// This gate wires replay-index source selection and tier-specific prune
/// eligibility checks onto runtime lanes. For DCQ-enabled partitions, replay-index
/// authority is fail-closed.
pub fn run_runtime_prune_gate(
    input: RuntimePruneGateInput<'_>,
) -> Result<RuntimePruneGateDecision> {
    if let Err(err) = validate_prune_disk_budget_policy(
        input.disk_budget_hard_stop_required,
        input.retention_relaxed,
    ) {
        let detail = format!(
            "PRUNE_GATE_DISK_BUDGET_POLICY:{err}; disk_budget_hard_stop_required={}; retention_relaxed={}",
            input.disk_budget_hard_stop_required, input.retention_relaxed
        );
        let reason = if matches!(err, DcqError::HardStop(_)) {
            IncidentLedgerReason::RetentionFloorBreach
        } else {
            IncidentLedgerReason::UnsafeReclamation
        };
        append_runtime_prune_incident(&input, reason, &detail)?;
        return Err(err);
    }
    if input.pruner_batch_attempted {
        if let Err(err) = validate_pruner_batch_policy(PrunerBatchInput {
            transition_count: input.pruner_transition_count,
            metadata_barrier_enabled: input.metadata_barrier_enabled,
            metadata_barrier_only: input.metadata_barrier_only,
            directory_ops_outside_header_barrier: input.directory_ops_outside_header_barrier,
        }) {
            let detail = format!(
                "PRUNE_GATE_PRUNER_BATCH_POLICY:{err}; pruner_transition_count={}; metadata_barrier_enabled={}; metadata_barrier_only={}; directory_ops_outside_header_barrier={}",
                input.pruner_transition_count,
                input.metadata_barrier_enabled,
                input.metadata_barrier_only,
                input.directory_ops_outside_header_barrier
            );
            append_runtime_prune_incident(
                &input,
                IncidentLedgerReason::UnsafeReclamation,
                &detail,
            )?;
            return Err(err);
        }
    }

    let source =
        match resolve_prune_eligibility_source(input.dcq_enabled, input.replay_index_available) {
            Ok(value) => value,
            Err(err) => {
                let detail = format!(
                    "PRUNE_GATE_SOURCE_RESOLUTION:{err}; dcq_enabled={}; replay_index_available={}",
                    input.dcq_enabled, input.replay_index_available
                );
                append_runtime_prune_incident(
                    &input,
                    IncidentLedgerReason::UnsafeReclamation,
                    &detail,
                )?;
                return Err(err);
            }
        };
    if input.dcq_enabled
        && source == PruneEligibilitySource::ReplayCandidateIndex
        && input.replay_index.is_none()
    {
        let err = DcqError::FailClosed(
            "runtime prune gate requires replay_candidate_index snapshot for dcq-enabled partitions",
        );
        let detail = format!(
            "PRUNE_GATE_MISSING_REPLAY_INDEX:{err}; dcq_enabled={}; replay_index_available={}",
            input.dcq_enabled, input.replay_index_available
        );
        append_runtime_prune_incident(&input, IncidentLedgerReason::UnsafeReclamation, &detail)?;
        return Err(err);
    }

    let candidate_decision = if let Some(segment_terminal_seq) =
        input.candidate_segment_terminal_seq
    {
        let decision = match evaluate_tier_prune_eligibility(TierPruneEligibilityInput {
            dcq_kind: DcqKind::Candidate,
            segment_terminal_seq,
            raw_disposition_seq_next: None,
            downstream_record_seq: input.downstream_record_seq,
            replay_index_updated: source == PruneEligibilitySource::ReplayCandidateIndex,
            quarantine_prune_attempted: false,
        }) {
            Ok(value) => value,
            Err(err) => {
                let detail = format!(
                    "PRUNE_GATE_BASE_TIER:{err}; segment_terminal_seq={}; downstream_record_seq={:?}; replay_index_updated={}",
                    segment_terminal_seq,
                    input.downstream_record_seq,
                    source == PruneEligibilitySource::ReplayCandidateIndex
                );
                append_runtime_prune_incident(
                    &input,
                    IncidentLedgerReason::UnsafeReclamation,
                    &detail,
                )?;
                return Err(err);
            }
        };
        Some(decision)
    } else {
        None
    };

    let raw_decision = if let Some(segment_terminal_seq) = input.raw_segment_terminal_seq {
        let decision = match evaluate_tier_prune_eligibility(TierPruneEligibilityInput {
            dcq_kind: DcqKind::Raw,
            segment_terminal_seq,
            raw_disposition_seq_next: input.raw_disposition_seq_next,
            downstream_record_seq: None,
            replay_index_updated: false,
            quarantine_prune_attempted: false,
        }) {
            Ok(value) => value,
            Err(err) => {
                let detail = format!(
                    "PRUNE_GATE_RAW_TIER:{err}; segment_terminal_seq={}; raw_disposition_seq_next={:?}",
                    segment_terminal_seq, input.raw_disposition_seq_next
                );
                append_runtime_prune_incident(
                    &input,
                    IncidentLedgerReason::UnsafeReclamation,
                    &detail,
                )?;
                return Err(err);
            }
        };
        Some(decision)
    } else {
        None
    };

    let quarantine_decision = if input.quarantine_prune_attempted {
        let decision = match evaluate_tier_prune_eligibility(TierPruneEligibilityInput {
            dcq_kind: DcqKind::Quarantine,
            segment_terminal_seq: 0,
            raw_disposition_seq_next: None,
            downstream_record_seq: None,
            replay_index_updated: false,
            quarantine_prune_attempted: true,
        }) {
            Ok(value) => value,
            Err(err) => {
                let detail = format!(
                    "PRUNE_GATE_QUARANTINE_TIER:{err}; quarantine_prune_attempted={}",
                    input.quarantine_prune_attempted
                );
                append_runtime_prune_incident(
                    &input,
                    IncidentLedgerReason::UnsafeReclamation,
                    &detail,
                )?;
                return Err(err);
            }
        };
        Some(decision)
    } else {
        None
    };

    let eligible_segment_ids = if source == PruneEligibilitySource::ReplayCandidateIndex {
        match (input.replay_index, input.downstream_record_seq) {
            (Some(index), Some(downstream_record_seq)) => {
                compute_prune_eligible_segments(index, downstream_record_seq)
            }
            _ => Vec::new(),
        }
    } else {
        Vec::new()
    };

    Ok(RuntimePruneGateDecision {
        source,
        candidate_decision,
        raw_decision,
        quarantine_decision,
        eligible_segment_ids,
    })
}

pub(super) fn append_runtime_prune_incident(
    input: &RuntimePruneGateInput<'_>,
    reason: IncidentLedgerReason,
    detail: &str,
) -> Result<()> {
    append_incident_ledger_entry(
        input.ledger_path,
        IncidentLedgerAppendInput {
            node_id: input.lineage.node_id,
            subject: input.lineage.subject,
            payload_lineage_id: input.lineage.payload_lineage_id,
            normalization_profile_id: input.lineage.normalization_profile_id,
            segment_id: None,
            reason,
            detail,
            expected_seq: None,
            observed_seq: None,
            recovery_state: IncidentRecoveryState::OperatorRequired,
            invalid_segment: false,
            related_ledger_id: None,
        },
    )?;
    Ok(())
}

pub(super) fn evaluate_runtime_transport_epoch(
    input: RuntimeTransportEpochInput<'_>,
) -> Result<TransportEpochAction> {
    match evaluate_transport_epoch_renegotiation(
        input.negotiated_epoch,
        input.observed_epoch,
        input.retry_window_s,
        input.elapsed_retry_s,
        input.negotiation_converged,
    ) {
        Ok(action @ TransportEpochAction::PauseRetry { .. }) => {
            let detail = format!(
                "TRANSPORT_EPOCH_RENEGOTIATION_PAUSE; negotiated_epoch={}; observed_epoch={}; retry_window_s={}; elapsed_retry_s={}",
                input.negotiated_epoch,
                input.observed_epoch,
                input.retry_window_s,
                input.elapsed_retry_s
            );
            append_incident_ledger_entry(
                input.ledger_path,
                IncidentLedgerAppendInput {
                    node_id: input.lineage.node_id,
                    subject: input.lineage.subject,
                    payload_lineage_id: input.lineage.payload_lineage_id,
                    normalization_profile_id: input.lineage.normalization_profile_id,
                    segment_id: None,
                    reason: IncidentLedgerReason::TransportCapabilityRetryPaused,
                    detail: &detail,
                    expected_seq: None,
                    observed_seq: None,
                    recovery_state: IncidentRecoveryState::OperatorRequired,
                    invalid_segment: false,
                    related_ledger_id: None,
                },
            )?;
            Ok(action)
        }
        Ok(action) => Ok(action),
        Err(DcqError::HardStop(reason)) => {
            let detail = format!(
                "TRANSPORT_EPOCH_RENEGOTIATION_TIMEOUT:{reason}; negotiated_epoch={}; observed_epoch={}; retry_window_s={}; elapsed_retry_s={}",
                input.negotiated_epoch,
                input.observed_epoch,
                input.retry_window_s,
                input.elapsed_retry_s
            );
            append_incident_ledger_entry(
                input.ledger_path,
                IncidentLedgerAppendInput {
                    node_id: input.lineage.node_id,
                    subject: input.lineage.subject,
                    payload_lineage_id: input.lineage.payload_lineage_id,
                    normalization_profile_id: input.lineage.normalization_profile_id,
                    segment_id: None,
                    reason: IncidentLedgerReason::TransportCapabilityMismatch,
                    detail: &detail,
                    expected_seq: None,
                    observed_seq: None,
                    recovery_state: IncidentRecoveryState::OperatorRequired,
                    invalid_segment: false,
                    related_ledger_id: None,
                },
            )?;
            Err(DcqError::HardStop(reason))
        }
        Err(other) => Err(other),
    }
}

pub(super) fn evaluate_runtime_redundancy_status(
    input: RuntimeRedundancyStatusInput<'_>,
) -> Result<u64> {
    if !input.attestation_authenticated {
        let reason = "redundancy status channel must be authenticated at runtime";
        append_runtime_redundancy_status_incident(input, reason)?;
        return Err(DcqError::FailClosed(reason));
    }
    if !input.attestation_authorized {
        let reason = "redundancy status sender is not authorized at runtime";
        append_runtime_redundancy_status_incident(input, reason)?;
        return Err(DcqError::FailClosed(reason));
    }
    if input.redundancy_status_epoch < input.last_applied_epoch {
        let reason = "redundancy status epoch regressed at runtime";
        append_runtime_redundancy_status_incident(input, reason)?;
        return Err(DcqError::FailClosed(reason));
    }
    let validation_result = validate_redundancy_status_evidence(
        input.attestation_evidence,
        input.redundancy_status_epoch,
        input.redundancy_min_edges,
        input.redundancy_members,
    )
    .and_then(|_| {
        validate_redundancy_status(
            input.local_node_id,
            input.redundancy_min_edges,
            input.redundancy_members,
        )
    });
    match validation_result {
        Ok(()) => Ok(input.redundancy_status_epoch),
        Err(DcqError::HardStop(reason)) => {
            append_runtime_redundancy_status_incident(input, reason)?;
            Err(DcqError::HardStop(reason))
        }
        Err(DcqError::FailClosed(reason)) => {
            append_runtime_redundancy_status_incident(input, reason)?;
            Err(DcqError::FailClosed(reason))
        }
        Err(other) => Err(other),
    }
}

/// Re-evaluate a runtime redundancy status on the cold path.
pub fn run_runtime_redundancy_status_gate(input: RuntimeRedundancyStatusInput<'_>) -> Result<u64> {
    evaluate_runtime_redundancy_status(input)
}

pub(super) fn append_runtime_redundancy_status_incident(
    input: RuntimeRedundancyStatusInput<'_>,
    reason: &'static str,
) -> Result<()> {
    let detail = format!(
        "REDUNDANCY_RUNTIME_GATE_FAILED:{reason}; redundancy_status_epoch={}; last_applied_epoch={}; redundancy_min_edges={}",
        input.redundancy_status_epoch, input.last_applied_epoch, input.redundancy_min_edges
    );
    append_incident_ledger_entry(
        input.ledger_path,
        IncidentLedgerAppendInput {
            node_id: input.lineage.node_id,
            subject: input.lineage.subject,
            payload_lineage_id: input.lineage.payload_lineage_id,
            normalization_profile_id: input.lineage.normalization_profile_id,
            segment_id: None,
            reason: IncidentLedgerReason::ValidationFailure,
            detail: &detail,
            expected_seq: None,
            observed_seq: None,
            recovery_state: IncidentRecoveryState::OperatorRequired,
            invalid_segment: false,
            related_ledger_id: None,
        },
    )?;
    Ok(())
}
