use super::publisher::acceptance_cursor_monotonic_ledger_reason;
use super::*;

/// Runtime acceptance-cursor gate input bundle.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RuntimeOwnershipFenceInput<'a> {
    /// Currently active owner identifier for this partition.
    pub active_owner_id: &'a str,
    /// Currently active owner epoch for this partition.
    pub active_owner_epoch: u64,
    /// Candidate owner identifier attached to the control update.
    pub candidate_owner_id: &'a str,
    /// Candidate owner epoch attached to the control update.
    pub candidate_owner_epoch: u64,
}

/// Runtime contiguous-prefix proof input used to validate per-edge progression.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RuntimeContiguousPrefixProofInput<'a> {
    /// Proven `node_id` scope for the contiguous prefix.
    pub node_id: &'a str,
    /// Proven `subject` scope for the contiguous prefix.
    pub subject: &'a str,
    /// Proven `payload_lineage_id` scope for the contiguous prefix.
    pub payload_lineage_id: &'a str,
    /// Proven `normalization_profile_id` scope for the contiguous prefix.
    pub normalization_profile_id: &'a str,
    /// Proven downstream epoch for the contiguous prefix.
    pub downstream_epoch: u64,
    /// Exclusive accepted replay sequence next proven durable downstream.
    pub contiguous_accepted_replay_seq_next: u64,
}

/// Runtime replay-control gate input bundle.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RuntimeReplayControlInput<'a> {
    /// Durable local incident-ledger path.
    pub ledger_path: &'a Path,
    /// Partition identity recorded in incident-ledger entries.
    pub lineage: RuntimeTransportLineage<'a>,
    /// Currently effective replay-control epoch.
    pub active_replay_control_epoch: u64,
    /// Candidate replay-control epoch update.
    pub candidate_replay_control_epoch: u64,
    /// Ownership-fence evidence for this replay-control update.
    pub ownership_fence: Option<RuntimeOwnershipFenceInput<'a>>,
}

/// Runtime replay-control gate decision output.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RuntimeReplayControlDecision {
    /// Whether the replay-control update was accepted.
    pub accepted: bool,
    /// Effective replay-control epoch after gate evaluation.
    pub effective_replay_control_epoch: u64,
    /// Stable rejection reason when update is rejected.
    pub reject_reason: Option<&'static str>,
}

/// Runtime acceptance-cursor gate input bundle.
#[derive(Debug)]
pub struct RuntimeAcceptanceCursorInput<'a> {
    /// Acceptance cursor auth config.
    pub auth_config: &'a AcceptanceCursorAuthConfig,
    /// Encoded acceptance cursor update subject.
    pub acceptance_cursor_subject: &'a str,
    /// Candidate downstream acceptance cursor update payload.
    pub candidate_update: &'a AcceptanceCursorUpdate,
    /// Expected partition identity tuple.
    pub expected_identity: AcceptanceCursorIdentityTuple<'a>,
    /// Durable local incident-ledger path.
    pub ledger_path: &'a Path,
    /// Optional durable acceptance-cursor log path for accepted updates.
    pub acceptance_cursor_log_path: Option<&'a Path>,
    /// Previous accepted acceptance cursor for monotonicity checks.
    pub previous_update: Option<&'a AcceptanceCursorUpdate>,
    /// Local retained replay floor sequence.
    pub retained_replay_floor_seq: u64,
    /// Local committed replay extent sequence.
    pub replay_extent_seq: u64,
    /// Local downstream epoch.
    pub local_epoch: u64,
    /// Optional independent proof for downstream contiguous-prefix progression.
    pub contiguous_prefix_proof: Option<RuntimeContiguousPrefixProofInput<'a>>,
    /// Ownership-fence evidence used to reject stale-owner updates.
    pub ownership_fence: Option<RuntimeOwnershipFenceInput<'a>>,
}

/// Runtime acceptance-cursor gate decision output.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuntimeAcceptanceCursorDecision {
    /// Authorization decision.
    pub auth_decision: AcceptanceCursorAuthDecision,
    /// Monotonic/update decision when authorized.
    pub update_decision: Option<AcceptanceCursorUpdateDecision>,
    /// Replay-start derivation when authorized and update is accepted/no-op.
    pub replay_start: Option<ReplayStartDecision>,
}

fn ownership_fence_reject_reason(
    ownership_fence: Option<RuntimeOwnershipFenceInput<'_>>,
) -> Option<&'static str> {
    let fence = ownership_fence?;
    if fence.candidate_owner_epoch < fence.active_owner_epoch {
        return Some("STALE_OWNER_FENCE");
    }
    if fence.candidate_owner_epoch == fence.active_owner_epoch
        && fence.candidate_owner_id != fence.active_owner_id
    {
        return Some("STALE_OWNER_FENCE");
    }
    None
}

fn contiguous_prefix_reject_reason(
    contiguous_prefix_proof: RuntimeContiguousPrefixProofInput<'_>,
    candidate_update: &AcceptanceCursorUpdate,
) -> Option<&'static str> {
    if contiguous_prefix_proof.node_id != candidate_update.node_id {
        return Some("CONTIG_PREFIX_NODE_ID_MISMATCH");
    }
    if contiguous_prefix_proof.subject != candidate_update.subject {
        return Some("CONTIG_PREFIX_SUBJECT_MISMATCH");
    }
    if contiguous_prefix_proof.payload_lineage_id != candidate_update.payload_lineage_id {
        return Some("CONTIG_PREFIX_PAYLOAD_LINEAGE_ID_MISMATCH");
    }
    if contiguous_prefix_proof.normalization_profile_id != candidate_update.normalization_profile_id
    {
        return Some("CONTIG_PREFIX_NORMALIZATION_PROFILE_ID_MISMATCH");
    }
    if contiguous_prefix_proof.downstream_epoch != candidate_update.downstream_epoch {
        return Some("CONTIG_PREFIX_EPOCH_MISMATCH");
    }
    if contiguous_prefix_proof.contiguous_accepted_replay_seq_next
        < candidate_update.accepted_replay_seq_next
    {
        return Some("CONTIG_PREFIX_RECORD_SEQ_NOT_PROVEN");
    }
    None
}

fn append_runtime_acceptance_cursor_reject_incident(
    ledger_path: &Path,
    candidate_update: &AcceptanceCursorUpdate,
    reason: &'static str,
) -> Result<()> {
    let detail = format!(
        "ACCEPTANCE_CURSOR_AUTH_REJECTED:{reason}; downstream_epoch={}; record_seq={}",
        candidate_update.downstream_epoch, candidate_update.accepted_replay_seq_next
    );
    let affected_scope = acceptance_cursor_affected_scope(candidate_update);
    append_incident_ledger_entry_with_scope(
        ledger_path,
        IncidentLedgerAppendInput {
            node_id: candidate_update.node_id.as_str(),
            subject: candidate_update.subject.as_str(),
            payload_lineage_id: candidate_update.payload_lineage_id.as_str(),
            normalization_profile_id: candidate_update.normalization_profile_id.as_str(),
            segment_id: None,
            reason: IncidentLedgerReason::DownstreamAcceptanceCursorAuthorizationRejected,
            detail: &detail,
            expected_seq: None,
            observed_seq: Some(candidate_update.accepted_replay_seq_next),
            recovery_state: IncidentRecoveryState::Ignored,
            invalid_segment: false,
            related_ledger_id: None,
        },
        Some(affected_scope.as_str()),
    )?;
    Ok(())
}

fn append_runtime_acceptance_cursor_monotonic_incident(
    ledger_path: &Path,
    candidate_update: &AcceptanceCursorUpdate,
    reason: &'static str,
    expected_seq: Option<u64>,
    recovery_state: IncidentRecoveryState,
) -> Result<()> {
    let detail = format!(
        "ACCEPTANCE_CURSOR_UPDATE_REJECTED:{reason}; downstream_epoch={}; record_seq={}",
        candidate_update.downstream_epoch, candidate_update.accepted_replay_seq_next
    );
    let affected_scope = acceptance_cursor_affected_scope(candidate_update);
    append_incident_ledger_entry_with_scope(
        ledger_path,
        IncidentLedgerAppendInput {
            node_id: candidate_update.node_id.as_str(),
            subject: candidate_update.subject.as_str(),
            payload_lineage_id: candidate_update.payload_lineage_id.as_str(),
            normalization_profile_id: candidate_update.normalization_profile_id.as_str(),
            segment_id: None,
            reason: IncidentLedgerReason::DownstreamAcceptanceCursorMonotonicityViolation,
            detail: &detail,
            expected_seq,
            observed_seq: Some(candidate_update.accepted_replay_seq_next),
            recovery_state,
            invalid_segment: false,
            related_ledger_id: None,
        },
        Some(affected_scope.as_str()),
    )?;
    Ok(())
}

fn reject_runtime_acceptance_cursor_update(
    ledger_path: &Path,
    candidate_update: &AcceptanceCursorUpdate,
    reason: &'static str,
) -> Result<RuntimeAcceptanceCursorDecision> {
    append_runtime_acceptance_cursor_reject_incident(ledger_path, candidate_update, reason)?;
    Ok(RuntimeAcceptanceCursorDecision {
        auth_decision: AcceptanceCursorAuthDecision::IgnoreUnauthorized {
            reason,
            emit_gap_ledger: true,
        },
        update_decision: None,
        replay_start: None,
    })
}

fn append_runtime_replay_control_reject_incident(
    input: RuntimeReplayControlInput<'_>,
    reason: &'static str,
) -> Result<()> {
    let detail = format!(
        "REPLAY_CONTROL_REJECTED:{reason}; active_replay_control_epoch={}; candidate_replay_control_epoch={}",
        input.active_replay_control_epoch, input.candidate_replay_control_epoch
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
            expected_seq: Some(input.active_replay_control_epoch),
            observed_seq: Some(input.candidate_replay_control_epoch),
            recovery_state: IncidentRecoveryState::OperatorRequired,
            invalid_segment: false,
            related_ledger_id: None,
        },
    )?;
    Ok(())
}

fn append_no_bp_ingest_incident(
    input: &RuntimeNoBpIngestInput<'_>,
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
    )
    .map(|_| ())
}

/// Execute runtime no-bp ingest data-loss gate.
///
/// Any overflow/overwrite/invalid-size or no-bp sink contract observation is
/// durably written to the incident ledger before fail-stop/non-lossless
/// decisions are applied.
pub fn run_runtime_no_bp_ingest_gate(
    input: RuntimeNoBpIngestInput<'_>,
) -> Result<RuntimeIngestDecision> {
    let data_loss_detected = input.metrics.fastqueue_overwrite_events_total > 0
        || input.metrics.fastqueue_invalid_size_total > 0;
    let contract_violation_detected = input.metrics.dcq_ingest_contract_violations_total > 0;
    if !data_loss_detected && !contract_violation_detected {
        return Ok(RuntimeIngestDecision {
            data_loss_detected: false,
            lossless_after: input.lossless_before,
        });
    }

    if data_loss_detected {
        let detail = format!(
            "INGEST_NO_BP_DATA_LOSS: fastqueue_consumer_lag_bytes={}; fastqueue_consumer_overwrite_lag_bytes={}; fastqueue_overwrite_events_total={}; fastqueue_overwritten_bytes_total={}; fastqueue_invalid_size_total={}",
            input.metrics.fastqueue_consumer_lag_bytes,
            input.metrics.fastqueue_consumer_overwrite_lag_bytes,
            input.metrics.fastqueue_overwrite_events_total,
            input.metrics.fastqueue_overwritten_bytes_total,
            input.metrics.fastqueue_invalid_size_total
        );
        append_no_bp_ingest_incident(&input, IncidentLedgerReason::FastqueueOverwrite, &detail)?;
    }

    if contract_violation_detected {
        let detail = format!(
            "INGEST_NO_BP_CONTRACT_VIOLATION: fastqueue_consumer_lag_bytes={}; fastqueue_consumer_overwrite_lag_bytes={}; dcq_ingest_contract_violations_total={}",
            input.metrics.fastqueue_consumer_lag_bytes,
            input.metrics.fastqueue_consumer_overwrite_lag_bytes,
            input.metrics.dcq_ingest_contract_violations_total
        );
        append_no_bp_ingest_incident(&input, IncidentLedgerReason::ValidationFailure, &detail)?;
        return Err(DcqError::HardStop(
            "runtime no_bp ingest contract violation requires hard-stop",
        ));
    }

    let decision = evaluate_fastqueue_loss_policy(FastQueueLossPolicyInput {
        certified: input.certified,
        lossless_required: input.lossless_required,
        data_loss_detected,
        lossless_before: input.lossless_before,
    });
    match decision {
        Ok(policy) => Ok(RuntimeIngestDecision {
            data_loss_detected: true,
            lossless_after: policy.lossless_after,
        }),
        Err(DcqError::HardStop(_)) => Err(DcqError::HardStop(
            "runtime no_bp ingest data loss requires hard-stop in lossless/certified mode",
        )),
        Err(other) => Err(other),
    }
}

/// Execute runtime bp ingest contract-violation gate.
///
/// Any observed bp queue contract violation is durably written to the incident
/// ledger before fail-stop/non-lossless decisions are applied.
pub fn run_runtime_bp_ingest_gate(
    input: RuntimeBpIngestInput<'_>,
) -> Result<RuntimeIngestDecision> {
    let data_loss_detected = input.metrics.dcq_ingest_contract_violations_total > 0;
    if !data_loss_detected {
        return Ok(RuntimeIngestDecision {
            data_loss_detected: false,
            lossless_after: input.lossless_before,
        });
    }

    let detail = format!(
        "INGEST_BP_CONTRACT_VIOLATION: dcq_ingest_contract_violations_total={}; dcq_ingest_backpressure_block_us_total={}; dcq_ingest_queue_occupancy_bytes={}",
        input.metrics.dcq_ingest_contract_violations_total,
        input.metrics.dcq_ingest_backpressure_block_us_total,
        input.metrics.dcq_ingest_queue_occupancy_bytes
    );
    append_incident_ledger_entry(
        input.ledger_path,
        IncidentLedgerAppendInput {
            node_id: input.lineage.node_id,
            subject: input.lineage.subject,
            payload_lineage_id: input.lineage.payload_lineage_id,
            normalization_profile_id: input.lineage.normalization_profile_id,
            segment_id: None,
            reason: IncidentLedgerReason::IngestBackpressureContractViolation,
            detail: &detail,
            expected_seq: None,
            observed_seq: None,
            recovery_state: IncidentRecoveryState::OperatorRequired,
            invalid_segment: false,
            related_ledger_id: None,
        },
    )?;

    if input.certified || input.lossless_required {
        return Err(DcqError::HardStop(
            "runtime bp ingest contract violation requires hard-stop in lossless/certified mode",
        ));
    }
    Ok(RuntimeIngestDecision {
        data_loss_detected: true,
        lossless_after: false,
    })
}

/// Execute runtime acceptance cursor authorization, ledger, and replay-gating checks.
pub fn run_runtime_acceptance_cursor_gate(
    input: RuntimeAcceptanceCursorInput<'_>,
) -> Result<RuntimeAcceptanceCursorDecision> {
    let auth_decision = evaluate_acceptance_cursor_update_authorization_with_ledger(
        input.auth_config,
        input.acceptance_cursor_subject,
        input.candidate_update,
        input.expected_identity,
        input.ledger_path,
    )?;
    if auth_decision != AcceptanceCursorAuthDecision::Accept {
        return Ok(RuntimeAcceptanceCursorDecision {
            auth_decision,
            update_decision: None,
            replay_start: None,
        });
    }

    if input.ownership_fence.is_none() {
        return reject_runtime_acceptance_cursor_update(
            input.ledger_path,
            input.candidate_update,
            "OWNER_FENCE_MISSING",
        );
    }
    if let Some(reason) = ownership_fence_reject_reason(input.ownership_fence) {
        return reject_runtime_acceptance_cursor_update(
            input.ledger_path,
            input.candidate_update,
            reason,
        );
    }

    if let Some(contiguous_prefix_proof) = input.contiguous_prefix_proof {
        if let Some(reason) =
            contiguous_prefix_reject_reason(contiguous_prefix_proof, input.candidate_update)
        {
            return reject_runtime_acceptance_cursor_update(
                input.ledger_path,
                input.candidate_update,
                reason,
            );
        }
    }

    if input.candidate_update.accepted_replay_seq_next < input.retained_replay_floor_seq {
        append_runtime_acceptance_cursor_monotonic_incident(
            input.ledger_path,
            input.candidate_update,
            "BELOW_REPLAY_FLOOR",
            Some(input.retained_replay_floor_seq),
            IncidentRecoveryState::OperatorRequired,
        )?;
        return Err(DcqError::HardStop(
            "acceptance_cursor below replay floor requires explicit rebootstrap",
        ));
    }
    if input.candidate_update.accepted_replay_seq_next > input.replay_extent_seq {
        append_runtime_acceptance_cursor_monotonic_incident(
            input.ledger_path,
            input.candidate_update,
            "BEYOND_REPLAY_EXTENT",
            Some(input.replay_extent_seq),
            IncidentRecoveryState::OperatorRequired,
        )?;
        return Err(DcqError::HardStop(
            "acceptance_cursor beyond replay extent requires explicit rebootstrap",
        ));
    }

    let update_decision = validate_acceptance_cursor_update(
        input.previous_update,
        input.candidate_update,
        input.retained_replay_floor_seq,
        input.replay_extent_seq,
    )?;
    if let Some(reason) = acceptance_cursor_monotonic_ledger_reason(update_decision) {
        append_runtime_acceptance_cursor_monotonic_incident(
            input.ledger_path,
            input.candidate_update,
            reason,
            input
                .previous_update
                .map(|update| update.accepted_replay_seq_next),
            IncidentRecoveryState::Ignored,
        )?;
    }
    if matches!(
        update_decision,
        AcceptanceCursorUpdateDecision::Advance | AcceptanceCursorUpdateDecision::Noop
    ) {
        let log_path = input.acceptance_cursor_log_path.ok_or(DcqError::FailClosed(
            "runtime acceptance cursor gate requires durable acceptance_cursor_log_path for accepted updates",
        ))?;
        append_acceptance_cursor_log_entry(log_path, input.candidate_update)?;
    }
    let replay_start = if matches!(
        update_decision,
        AcceptanceCursorUpdateDecision::Advance | AcceptanceCursorUpdateDecision::Noop
    ) {
        Some(derive_replay_start(
            Some(input.candidate_update),
            input.expected_identity,
            input.local_epoch,
            input.retained_replay_floor_seq,
            input.replay_extent_seq,
        )?)
    } else {
        None
    };

    Ok(RuntimeAcceptanceCursorDecision {
        auth_decision,
        update_decision: Some(update_decision),
        replay_start,
    })
}

/// Execute replay-control ownership-fence checks for control-plane updates.
pub fn run_runtime_replay_control_gate(
    input: RuntimeReplayControlInput<'_>,
) -> Result<RuntimeReplayControlDecision> {
    if input.ownership_fence.is_none() {
        append_runtime_replay_control_reject_incident(input, "OWNER_FENCE_MISSING")?;
        return Ok(RuntimeReplayControlDecision {
            accepted: false,
            effective_replay_control_epoch: input.active_replay_control_epoch,
            reject_reason: Some("OWNER_FENCE_MISSING"),
        });
    }
    if let Some(reason) = ownership_fence_reject_reason(input.ownership_fence) {
        append_runtime_replay_control_reject_incident(input, reason)?;
        return Ok(RuntimeReplayControlDecision {
            accepted: false,
            effective_replay_control_epoch: input.active_replay_control_epoch,
            reject_reason: Some(reason),
        });
    }
    if input.candidate_replay_control_epoch < input.active_replay_control_epoch {
        append_runtime_replay_control_reject_incident(input, "REPLAY_CONTROL_EPOCH_REGRESSION")?;
        return Ok(RuntimeReplayControlDecision {
            accepted: false,
            effective_replay_control_epoch: input.active_replay_control_epoch,
            reject_reason: Some("REPLAY_CONTROL_EPOCH_REGRESSION"),
        });
    }
    Ok(RuntimeReplayControlDecision {
        accepted: true,
        effective_replay_control_epoch: input.candidate_replay_control_epoch,
        reject_reason: None,
    })
}
