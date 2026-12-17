use super::*;

/// Runtime publisher send/retry gate input bundle.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RuntimePublisherSendInput<'a> {
    /// Startup-resolved publish-header binding for this partition lineage.
    pub publish_binding: &'a PublishHeaderBinding,
    /// Active partition source kind for construction-aware publisher validation.
    pub source_kind: SourceKind,
    /// Trusted tuning-lock norm-version identity, if present.
    pub trusted_normalization_profile_id_from_tuning_lock: Option<&'a str>,
    /// Whether full structural validation was executed for this send path.
    pub full_structural_validation_performed: bool,
    /// Whether payload bounds checks were executed for this send path.
    pub payload_bounds_validated: bool,
    /// Whether committed-block CRC validation was executed for this send path.
    pub committed_block_crc_validated: bool,
    /// Whether payload identity hash was recomputed for this send path.
    pub msg_id_recomputed: bool,
    /// Accepted replay sequence next for this publish attempt.
    pub replay_seq: u64,
    /// Payload identity msg-id header value (`X-Msg-Id`, lowercase hex), prevalidated at startup.
    pub msg_id_header: MsgIdHexHeaderValue,
    /// Durable local incident-ledger path.
    pub ledger_path: &'a Path,
    /// Partition identity recorded in incident-ledger entries.
    pub lineage: RuntimeTransportLineage<'a>,
    /// Whether downstream acceptance cursor advanced since previous send/replay attempt.
    pub acceptance_cursor_advanced: bool,
    /// Unchanged-acceptance-cursor resend attempt count.
    pub unchanged_attempts: u32,
    /// Stable partition hash/bytes for deterministic replay phase offset.
    pub stream_identity_hash: &'a [u8],
    /// Monotonic timestamp (ns) of the previous resend attempt for this range.
    pub last_attempt_ns: u64,
    /// Current monotonic timestamp (ns).
    pub now_ns: u64,
    /// Replay minimum resend interval in seconds.
    pub replay_min_interval_s: u64,
    /// Replay maximum resend interval in seconds.
    pub replay_max_interval_s: u64,
    /// Replay cap (records per second).
    pub replay_max_records_per_sec: u64,
    /// Replay cap (bytes per second); `0` disables byte-rate cap.
    pub replay_read_budget_bytes_per_sec: u64,
    /// Records emitted in the current replay accounting window.
    pub emitted_records_in_window: u64,
    /// Bytes emitted in the current replay accounting window.
    pub emitted_bytes_in_window: u64,
}

/// Construction-aware publisher validation mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RuntimePublisherValidationMode {
    /// Trusted `source_kind=edge_normalized` path that skips redundant structural re-validation.
    TrustedEdgeNormalizedFastPath,
    /// Full structural validation required (`raw_capture`/`upstream_dbn` or untrusted kernel identity).
    FullStructuralValidationRequired,
}

/// Runtime publisher send/retry gate decision output.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuntimePublisherSendDecision {
    /// Mandatory publish headers for this attempt.
    pub headers: PublishHeaders,
    /// Backoff decision for unchanged-acceptance-cursor resend attempts.
    pub replay_backoff: Option<ReplayBackoffDecision>,
    /// Replay budget exhaustion decision for unchanged-acceptance-cursor resend attempts.
    pub replay_budget_exhausted: Option<bool>,
    /// Construction-aware validation mode selected for this publish attempt.
    pub validation_mode: RuntimePublisherValidationMode,
    /// Whether sending this record is permitted now.
    pub send_permitted: bool,
    /// Whether replay gate applied a runtime wait/yield because resend is blocked.
    pub replay_wait_applied: bool,
}

#[cold]
fn apply_runtime_publisher_replay_wait() {
    // Publisher replay blocking path must yield to avoid tight-loop busy-spin
    // when backoff/budget gates deny resend attempts.
    std::thread::yield_now();
}

fn resolve_runtime_publisher_validation_mode(
    input: RuntimePublisherSendInput<'_>,
) -> RuntimePublisherValidationMode {
    let trusted_kernel_identity = input
        .trusted_normalization_profile_id_from_tuning_lock
        .is_some_and(|trusted| trusted == input.publish_binding.normalization_profile_id());
    if input.source_kind == SourceKind::EdgeNormalized && trusted_kernel_identity {
        RuntimePublisherValidationMode::TrustedEdgeNormalizedFastPath
    } else {
        RuntimePublisherValidationMode::FullStructuralValidationRequired
    }
}

fn validate_runtime_publisher_construction_aware_validation(
    input: RuntimePublisherSendInput<'_>,
) -> Result<RuntimePublisherValidationMode> {
    if !input.msg_id_recomputed {
        return Err(DcqError::HardStop(
            "publisher must recompute payload identity hash on publish/replay",
        ));
    }
    if !input.payload_bounds_validated {
        return Err(DcqError::HardStop(
            "publisher must validate payload bounds before publish",
        ));
    }
    if !input.committed_block_crc_validated {
        return Err(DcqError::HardStop(
            "publisher must validate committed-block CRC before publish",
        ));
    }

    let mode = resolve_runtime_publisher_validation_mode(input);
    match mode {
        RuntimePublisherValidationMode::TrustedEdgeNormalizedFastPath => {
            if input.full_structural_validation_performed {
                return Err(DcqError::FailClosed(
                    "trusted edge-normalized publisher path must skip redundant structural validation",
                ));
            }
        }
        RuntimePublisherValidationMode::FullStructuralValidationRequired => {
            if !input.full_structural_validation_performed {
                return Err(DcqError::HardStop(
                    "publisher must perform full structural validation for raw_capture/upstream_dbn or untrusted kernel identity",
                ));
            }
        }
    }
    Ok(mode)
}

/// Execute runtime publisher send/retry gate checks.
///
/// This gate applies mandatory header construction for each send attempt and,
/// when the downstream acceptance cursor has not advanced, enforces deterministic
/// replay-backoff and replay-rate budgets before permitting resend.
pub fn run_runtime_publisher_send_gate(
    input: RuntimePublisherSendInput<'_>,
) -> Result<RuntimePublisherSendDecision> {
    let validation_mode = map_runtime_publisher_send_result(
        validate_runtime_publisher_construction_aware_validation(input),
        input,
        "SEND_VALIDATION",
    )?;
    let headers = build_publish_headers_from_binding_prevalidated(
        input.publish_binding,
        input.replay_seq,
        input.msg_id_header,
    );

    if input.acceptance_cursor_advanced {
        return Ok(RuntimePublisherSendDecision {
            headers,
            replay_backoff: None,
            replay_budget_exhausted: None,
            validation_mode,
            send_permitted: true,
            replay_wait_applied: false,
        });
    }

    let replay_backoff = map_runtime_publisher_send_result(
        evaluate_replay_backoff(
            input.replay_min_interval_s,
            input.replay_max_interval_s,
            input.unchanged_attempts,
            input.stream_identity_hash,
            input.last_attempt_ns,
            input.now_ns,
        ),
        input,
        "REPLAY_BACKOFF",
    )?;
    let replay_budget_blocked = map_runtime_publisher_send_result(
        replay_budget_exhausted(
            input.replay_max_records_per_sec,
            input.replay_read_budget_bytes_per_sec,
            input.emitted_records_in_window,
            input.emitted_bytes_in_window,
        ),
        input,
        "REPLAY_BUDGET",
    )?;
    let send_permitted = replay_backoff.attempt_allowed && !replay_budget_blocked;
    let replay_wait_applied = if send_permitted {
        false
    } else {
        apply_runtime_publisher_replay_wait();
        true
    };
    Ok(RuntimePublisherSendDecision {
        headers,
        replay_backoff: Some(replay_backoff),
        replay_budget_exhausted: Some(replay_budget_blocked),
        validation_mode,
        send_permitted,
        replay_wait_applied,
    })
}

pub(super) fn acceptance_cursor_monotonic_ledger_reason(
    decision: AcceptanceCursorUpdateDecision,
) -> Option<&'static str> {
    match decision {
        AcceptanceCursorUpdateDecision::IgnoreStale {
            reason,
            emit_gap_ledger: true,
        }
        | AcceptanceCursorUpdateDecision::IgnoreInvalid {
            reason,
            emit_gap_ledger: true,
        } => Some(reason),
        _ => None,
    }
}

/// Runtime publisher tailer committed-read fault input.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RuntimePublisherCommittedReadFaultInput {
    /// Fault class observed by publisher tailer read path.
    pub fault: PublisherCommittedReadFault,
    /// Read offset where the fault was observed.
    pub read_offset: u64,
    /// Local committed boundary snapshot used for read gating.
    pub committed_end_bytes: u64,
}

/// Runtime publisher replay cache-eviction publication input.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RuntimePublisherCacheEvictionInput {
    /// Replay-read range to publish to cache-eviction coordinator.
    pub replay_range: CacheEvictionRequest,
    /// Current committed boundary snapshot used for replay-read gating.
    pub committed_end_bytes: u64,
    /// Coordinator `safe_evict_end` boundary snapshot.
    pub safe_evict_end_bytes: u64,
    /// Configured hot-cache window behind `safe_evict_end`.
    pub cache_hot_window_bytes: u64,
    /// Runtime page size in bytes.
    pub page_size_bytes: u64,
    /// Whether publisher attempted direct `POSIX_FADV_DONTNEED`.
    pub direct_dontneed_attempted: bool,
    /// Whether runtime observed a coordinator publish call for this replay range.
    pub coordinator_publish_invoked: bool,
    /// Range observed as published by runtime integration.
    pub published_request: Option<CacheEvictionRequest>,
}

/// Runtime publisher tailer IO policy input bundle.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RuntimePublisherTailerIoInput<'a> {
    /// Runtime-proven provenance for scan-side hint FD policy.
    pub hint_fd_provenance: PublisherHintFdProvenance,
    /// Whether runtime must enforce an idle ioprio policy.
    pub enforce_idle_ioprio: bool,
    /// Whether `ioprio_set` was attempted for replay-read policy.
    pub ioprio_set_attempted: bool,
    /// IO-priority class requested when calling `ioprio_set`.
    pub requested_ioprio_class: PublisherIoPriorityClass,
    /// Errno from `readahead(2)` when attempted.
    pub readahead_errno: Option<i32>,
    /// Errno from `posix_fadvise(POSIX_FADV_NOREUSE)` when attempted.
    pub noreuse_errno: Option<i32>,
    /// Errno from `ioprio_set` when attempted.
    pub ioprio_set_errno: Option<i32>,
    /// Optional committed-range read fault observed in this interval.
    pub committed_read_fault: Option<RuntimePublisherCommittedReadFaultInput>,
    /// Whether any side effect was emitted after observing read fault.
    pub side_effects_emitted_after_fault: bool,
    /// Optional replay cache-eviction publication evidence for this interval.
    pub replay_cache_eviction: Option<RuntimePublisherCacheEvictionInput>,
    /// Durable local incident-ledger path.
    pub ledger_path: &'a Path,
    /// Partition identity recorded in incident-ledger entries.
    pub lineage: RuntimeTransportLineage<'a>,
}

/// Runtime publisher tailer IO policy decision output.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RuntimePublisherTailerIoDecision {
    /// Classification for `readahead(2)` hint.
    pub readahead_outcome: PublisherHintOutcome,
    /// Classification for `POSIX_FADV_NOREUSE` hint.
    pub noreuse_outcome: PublisherHintOutcome,
    /// Classification for `ioprio_set`.
    pub ioprio_outcome: PublisherIoPriorityOutcome,
    /// Whether any hint or ioprio path degraded this interval.
    pub degraded_hints: bool,
    /// Optional clamped eviction request accepted by runtime gate.
    pub cache_eviction_request: Option<CacheEvictionRequest>,
}

/// Execute runtime publisher tailer IO-policy gates.
pub fn run_runtime_publisher_tailer_io_gate(
    input: RuntimePublisherTailerIoInput<'_>,
) -> Result<RuntimePublisherTailerIoDecision> {
    map_runtime_publisher_tailer_io_result(
        validate_publisher_hint_fd_provenance(input.hint_fd_provenance),
        input,
        "HINT_FD_PROVENANCE",
    )?;
    map_runtime_publisher_tailer_io_result(
        validate_publisher_ioprio_runtime_policy(
            input.enforce_idle_ioprio,
            input.ioprio_set_attempted,
            input.requested_ioprio_class,
        ),
        input,
        "IOPRIO_POLICY",
    )?;
    let readahead_outcome = classify_publisher_hint_errno(input.readahead_errno);
    let noreuse_outcome = classify_publisher_hint_errno(input.noreuse_errno);
    let ioprio_outcome = classify_publisher_ioprio_errno(input.ioprio_set_errno);

    if let Some(fault) = input.committed_read_fault {
        if input.side_effects_emitted_after_fault {
            return propagate_runtime_publisher_gate_error(
                DcqError::HardStop(
                    "publisher tailer must not emit side effects after committed read fault",
                ),
                input.ledger_path,
                input.lineage,
                "SIDE_EFFECT_AFTER_FAULT",
                None,
            );
        }
        map_runtime_publisher_tailer_io_result(
            validate_publisher_committed_read_fault(
                fault.fault,
                fault.read_offset,
                fault.committed_end_bytes,
            ),
            input,
            "COMMITTED_READ_FAULT",
        )?;
    }

    let cache_eviction_request = if let Some(cache_evict) = input.replay_cache_eviction {
        if !cache_evict.coordinator_publish_invoked {
            return propagate_runtime_publisher_gate_error(
                DcqError::FailClosed(
                    "publisher replay cache-eviction range must be published via coordinator",
                ),
                input.ledger_path,
                input.lineage,
                "CACHE_EVICTION_COORDINATOR",
                None,
            );
        }
        let mut coordinator = CacheEvictionCoordinator::new();
        let published = map_runtime_publisher_tailer_io_result(
            publish_publisher_cache_eviction_range(
                &mut coordinator,
                CacheEvictionClampInput {
                    segment_id: cache_evict.replay_range.segment_id,
                    start: cache_evict.replay_range.start,
                    end: cache_evict.replay_range.end,
                    committed_end_bytes: cache_evict.committed_end_bytes,
                    safe_evict_end_bytes: cache_evict.safe_evict_end_bytes,
                    cache_hot_window_bytes: cache_evict.cache_hot_window_bytes,
                    page_size_bytes: cache_evict.page_size_bytes,
                },
                cache_evict.direct_dontneed_attempted,
            ),
            input,
            "CACHE_EVICTION_CLAMP",
        )?;
        if cache_evict.published_request != published {
            return propagate_runtime_publisher_gate_error(
                DcqError::FailClosed(
                    "publisher replay cache-eviction publication must match clamped coordinator range",
                ),
                input.ledger_path,
                input.lineage,
                "CACHE_EVICTION_PUBLISH_MISMATCH",
                None,
            );
        }
        let expected_depth = usize::from(published.is_some());
        if coordinator.depth() != expected_depth {
            return propagate_runtime_publisher_gate_error(
                DcqError::FailClosed("publisher replay cache-eviction coordinator depth mismatch"),
                input.ledger_path,
                input.lineage,
                "CACHE_EVICTION_COORDINATOR_DEPTH",
                None,
            );
        }
        published
    } else {
        None
    };

    let ioprio_degraded = ioprio_outcome != PublisherIoPriorityOutcome::Applied;
    let degraded_hints = readahead_outcome != PublisherHintOutcome::Applied
        || noreuse_outcome != PublisherHintOutcome::Applied
        || ioprio_degraded;
    map_runtime_publisher_tailer_io_result(
        emit_publisher_hint_counters(degraded_hints, ioprio_degraded),
        input,
        "HINT_COUNTERS",
    )?;
    Ok(RuntimePublisherTailerIoDecision {
        readahead_outcome,
        noreuse_outcome,
        ioprio_outcome,
        degraded_hints,
        cache_eviction_request,
    })
}

#[cold]
#[inline(never)]
fn append_runtime_publisher_gate_incident(
    ledger_path: &Path,
    lineage: RuntimeTransportLineage<'_>,
    gate: &'static str,
    observed_seq: Option<u64>,
    err: &DcqError,
) -> Result<()> {
    let (reason, invalid_segment) = match err {
        DcqError::HardStop(_) | DcqError::FailClosed(_) if gate == "COMMITTED_READ_FAULT" => {
            (IncidentLedgerReason::CommittedReadFault, false)
        }
        DcqError::HardStop(_) | DcqError::FailClosed(_) if gate == "SIDE_EFFECT_AFTER_FAULT" => {
            (IncidentLedgerReason::CommittedRegionCorruption, true)
        }
        DcqError::FailClosed(_) => (
            IncidentLedgerReason::RuntimeGateCaptureAdmissionPaused,
            false,
        ),
        DcqError::HardStop(_) => (IncidentLedgerReason::ValidationFailure, false),
        _ => return Ok(()),
    };
    let detail_reason = match err {
        DcqError::FailClosed(reason) | DcqError::HardStop(reason) => *reason,
        _ => return Ok(()),
    };
    let mut detail = match observed_seq {
        Some(record_seq) => {
            format!("PUBLISHER_RUNTIME_GATE:{gate}:{detail_reason}; record_seq={record_seq}")
        }
        None => format!("PUBLISHER_RUNTIME_GATE:{gate}:{detail_reason}"),
    };
    if detail.len() > INCIDENT_LEDGER_DETAIL_MAX_BYTES {
        detail.truncate(INCIDENT_LEDGER_DETAIL_MAX_BYTES);
    }
    append_incident_ledger_entry(
        ledger_path,
        IncidentLedgerAppendInput {
            node_id: lineage.node_id,
            subject: lineage.subject,
            payload_lineage_id: lineage.payload_lineage_id,
            normalization_profile_id: lineage.normalization_profile_id,
            segment_id: None,
            reason,
            detail: &detail,
            expected_seq: None,
            observed_seq,
            recovery_state: IncidentRecoveryState::OperatorRequired,
            invalid_segment,
            related_ledger_id: None,
        },
    )?;
    Ok(())
}

#[cold]
#[inline(never)]
fn propagate_runtime_publisher_gate_error<T>(
    err: DcqError,
    ledger_path: &Path,
    lineage: RuntimeTransportLineage<'_>,
    gate: &'static str,
    observed_seq: Option<u64>,
) -> Result<T> {
    append_runtime_publisher_gate_incident(ledger_path, lineage, gate, observed_seq, &err)?;
    Err(err)
}

fn map_runtime_publisher_send_result<T>(
    result: Result<T>,
    input: RuntimePublisherSendInput<'_>,
    gate: &'static str,
) -> Result<T> {
    match result {
        Ok(value) => Ok(value),
        Err(err) => propagate_runtime_publisher_gate_error(
            err,
            input.ledger_path,
            input.lineage,
            gate,
            Some(input.replay_seq),
        ),
    }
}

fn map_runtime_publisher_tailer_io_result<T>(
    result: Result<T>,
    input: RuntimePublisherTailerIoInput<'_>,
    gate: &'static str,
) -> Result<T> {
    match result {
        Ok(value) => Ok(value),
        Err(err) => propagate_runtime_publisher_gate_error(
            err,
            input.ledger_path,
            input.lineage,
            gate,
            None,
        ),
    }
}
