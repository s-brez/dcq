use super::*;
use crate::recovery::{recover_partition_for_startup, PartitionHead};

pub(in crate::runtime::gates) fn acquire_runtime_partition_writer_locks(
    startup_validation: RuntimeStartupValidationInput<'_>,
    startup_recovery: RuntimeStartupRecoveryInput<'_>,
    cert_paths: &[&Path],
) -> Result<Vec<PartitionWriterLock>> {
    for (index, key) in startup_validation.partition_keys.iter().enumerate() {
        if partition_key_from_partition_dir(Path::new(key))
            .is_ok_and(|key| key.dcq_kind == DcqKind::Raw)
            && startup_recovery
                .partition_dirs
                .get(index)
                .is_none_or(|dir| !dir.ends_with(key))
        {
            return Err(DcqError::FailClosed(
                "raw partition key requires its matching recovery directory",
            ));
        }
    }
    if startup_recovery.partition_dirs.is_empty() {
        return Ok(Vec::new());
    }
    if startup_recovery.partition_dirs.len() != startup_validation.partition_keys.len() {
        return Err(DcqError::FailClosed(
            "startup_recovery partition_dirs must map 1:1 with partition_keys",
        ));
    }
    validate_ingest_binding(
        startup_validation.ingest_lane_mode,
        startup_validation.ingest_queue_kind,
        startup_validation.partition_keys,
    )?;
    let mut guards = Vec::with_capacity(startup_recovery.partition_dirs.len());
    for (index, partition_dir) in startup_recovery.partition_dirs.iter().enumerate() {
        match PartitionWriterLock::acquire(partition_dir) {
            Ok(guard) => guards.push(guard),
            Err(err) => {
                let startup_ledger_path =
                    resolve_startup_incident_ledger_path(partition_dir, cert_paths);
                append_startup_writer_lock_incident(
                    startup_ledger_path.as_path(),
                    partition_dir,
                    startup_validation
                        .partition_keys
                        .get(index)
                        .map(String::as_str),
                    &err,
                )?;
                return Err(err);
            }
        }
    }
    Ok(guards)
}

pub(crate) fn runtime_current_thread_id() -> u32 {
    #[cfg(target_os = "linux")]
    {
        nix::unistd::gettid().as_raw() as u32
    }
    #[cfg(not(target_os = "linux"))]
    {
        std::process::id()
    }
}

fn take_runtime_scrub_ioprio_observation() -> Option<ScrubIoPriorityRuntimeInput> {
    RUNTIME_SCRUB_IOPRIO_OBSERVATION.with(|slot| slot.borrow_mut().take())
}

pub(in crate::runtime::gates) fn evaluate_runtime_scrub_ioprio_gate(
) -> Result<Option<ScrubIoPriorityRuntimeDecision>> {
    let Some(observation) = take_runtime_scrub_ioprio_observation() else {
        return Ok(None);
    };
    let decision = run_scrub_ioprio_runtime_gate(observation)?;
    if decision.degraded_best_effort {
        emit_scrubber_ioprio_counters(true)?;
    }
    if decision.policy_decision == ScrubIoPriorityDecision::HardStop {
        return Err(DcqError::HardStop(
            "scrubber ioprio policy requires hard stop",
        ));
    }
    Ok(Some(decision))
}

pub(in crate::runtime::gates) fn run_runtime_startup_recovery(
    startup_recovery: RuntimeStartupRecoveryInput<'_>,
    certified_requested: bool,
    cert_paths: &[&Path],
    partition_keys: &[String],
    cert_profile: Option<&StorageProfile>,
) -> Result<RuntimeStartupRecoveryAudit> {
    validate_marker_dirty_startup_self_test(certified_requested)?;
    let required_checkpoint_tailer_ids =
        resolve_runtime_required_checkpoint_tailer_ids(cert_profile)?;
    let scrub_startup_policy = resolve_runtime_startup_scrub_policy(cert_profile)?;
    let mut audit = RuntimeStartupRecoveryAudit::default();
    let mut raw_heads = Vec::new();
    let mut candidate_heads = HashMap::new();
    for (index, partition_dir) in startup_recovery.partition_dirs.iter().enumerate() {
        let (recovered, head) = match recover_partition_for_startup(
            partition_dir,
            startup_recovery.scan_config,
            &required_checkpoint_tailer_ids,
        ) {
            Ok(recovered) => recovered,
            Err(recovery_error) => {
                let startup_ledger_path =
                    resolve_startup_incident_ledger_path(partition_dir, cert_paths);
                append_startup_recovery_incident(
                    startup_ledger_path.as_path(),
                    partition_dir,
                    partition_keys.get(index).map(String::as_str),
                    &recovery_error,
                )?;
                return Err(recovery_error);
            }
        };

        // Use the selected chain head, including retained history. The last
        // physical file can be empty or belong to an older generation.
        let key = partition_key_from_partition_dir(partition_dir)?;
        match head {
            PartitionHead::Raw(end) => raw_heads.push((index, key.identity, Some(end))),
            PartitionHead::Candidate(state) => {
                if candidate_heads.insert(key.identity, state).is_some() {
                    return Err(DcqError::FailClosed("ambiguous startup candidate identity"));
                }
            }
            // An empty or reclaimed tier has no live end to compare.
            PartitionHead::Other if key.dcq_kind == DcqKind::Raw => {
                raw_heads.push((index, key.identity, None));
            }
            PartitionHead::Other => {}
        }

        let mut partition_hint_conflicts_total = 0u64;
        let mut partition_degraded_hints_total = 0u64;
        for segment in &recovered {
            if segment.result.audit_trace.hint_reject_reason.is_some()
                || segment.result.audit_trace.publication_cache_hint_conflict
            {
                partition_hint_conflicts_total = partition_hint_conflicts_total.saturating_add(1);
            }
            if segment.result.audit_trace.read_hints_degraded {
                partition_degraded_hints_total = partition_degraded_hints_total.saturating_add(1);
            }
        }
        audit.hint_conflicts_total = audit
            .hint_conflicts_total
            .saturating_add(partition_hint_conflicts_total);
        audit.degraded_hints_total = audit
            .degraded_hints_total
            .saturating_add(partition_degraded_hints_total);
        emit_recovery_hint_counters(
            partition_hint_conflicts_total,
            partition_degraded_hints_total,
        )?;

        if partition_hint_conflicts_total != 0 || partition_degraded_hints_total != 0 {
            let startup_ledger_path =
                resolve_startup_incident_ledger_path(partition_dir, cert_paths);
            append_startup_recovery_audit_incident(
                startup_ledger_path.as_path(),
                partition_dir,
                partition_keys.get(index).map(String::as_str),
                partition_hint_conflicts_total,
                partition_degraded_hints_total,
            )?;
        }

        let scrub_backlog = compute_runtime_startup_scrub_backlog(partition_dir, &recovered)?;
        audit.scrub_backlog_bytes_total = audit
            .scrub_backlog_bytes_total
            .saturating_add(scrub_backlog.scrub_backlog_bytes);
        audit.scrub_unscrubbed_segments_total = audit
            .scrub_unscrubbed_segments_total
            .saturating_add(scrub_backlog.unscrubbed_segments_total);
        if let Some(policy) = scrub_startup_policy {
            match evaluate_runtime_startup_scrub_policy(policy, scrub_backlog, certified_requested)
            {
                Ok(ScrubStartupDecision::Run) => {}
                Ok(ScrubStartupDecision::PauseScrubInfeasible) => {
                    audit.scrub_startup_paused_partitions_total = audit
                        .scrub_startup_paused_partitions_total
                        .saturating_add(1);
                }
                Ok(ScrubStartupDecision::HardStop) => {
                    let startup_ledger_path =
                        resolve_startup_incident_ledger_path(partition_dir, cert_paths);
                    let err = DcqError::HardStop(
                        "startup scrub backlog is infeasible under configured scrub policy",
                    );
                    append_startup_recovery_incident(
                        startup_ledger_path.as_path(),
                        partition_dir,
                        partition_keys.get(index).map(String::as_str),
                        &err,
                    )?;
                    return Err(err);
                }
                Err(scrub_error) => {
                    let startup_ledger_path =
                        resolve_startup_incident_ledger_path(partition_dir, cert_paths);
                    append_startup_recovery_incident(
                        startup_ledger_path.as_path(),
                        partition_dir,
                        partition_keys.get(index).map(String::as_str),
                        &scrub_error,
                    )?;
                    return Err(scrub_error);
                }
            }
        }
    }
    // The owner must finish deterministic gap replay before admission. This
    // check applies only at restart, never to a running capture lane.
    for (index, identity, end) in raw_heads {
        let partition_dir = startup_recovery.partition_dirs[index];
        let Some(head) = candidate_heads.remove(&identity) else {
            if end.is_none() {
                continue;
            }
            return Err(DcqError::FailClosed(
                "committed raw records require a matching candidate partition at startup",
            ));
        };
        if end.is_some_and(|end| head.raw_disposition_seq_next > end) {
            let error = DcqError::HardStop("raw disposition exceeds committed capture");
            append_startup_recovery_incident(
                &resolve_startup_incident_ledger_path(partition_dir, cert_paths),
                partition_dir,
                partition_keys.get(index).map(String::as_str),
                &error,
            )?;
            return Err(error);
        }
        if end.is_some_and(|end| head.raw_disposition_seq_next < end) {
            return Err(DcqError::FailClosed(
                "raw disposition gap requires recovery before ingress",
            ));
        }
        if head.candidate_disposition_seq_next != head.committed_candidate_seq {
            return Err(DcqError::FailClosed(
                "unconsumed candidate tail at raw restart",
            ));
        }
    }
    Ok(audit)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct RuntimeStartupScrubPolicy {
    scrub_budget_bytes_per_sec: u64,
    scrub_max_interval_s: u64,
    scrub_startup_catchup: bool,
    scrub_lag_hard_stop_timeout_s: Option<u64>,
    sealed_bytes_per_sec: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct RuntimeStartupScrubBacklog {
    scrub_backlog_bytes: u64,
    unscrubbed_segments_total: u64,
}

fn parse_optional_profile_u64(profile: &StorageProfile, key: &'static str) -> Result<Option<u64>> {
    profile
        .defaults
        .get(key)
        .map(|value| {
            value
                .as_u64()
                .ok_or(DcqError::InvalidFormat(key, "must be an unsigned integer"))
        })
        .transpose()
}

fn resolve_runtime_startup_scrub_policy(
    cert_profile: Option<&StorageProfile>,
) -> Result<Option<RuntimeStartupScrubPolicy>> {
    let Some(profile) = cert_profile else {
        return Ok(None);
    };

    let scrub_budget_bytes_per_sec =
        parse_optional_profile_u64(profile, "scrub_budget_bytes_per_sec")?;
    let scrub_max_interval_s = parse_optional_profile_u64(profile, "scrub_max_interval")?;
    let (Some(scrub_budget_bytes_per_sec), Some(scrub_max_interval_s)) =
        (scrub_budget_bytes_per_sec, scrub_max_interval_s)
    else {
        return Ok(None);
    };
    if scrub_budget_bytes_per_sec == 0 {
        return Err(DcqError::InvalidFormat(
            "scrub_budget_bytes_per_sec",
            "must be > 0",
        ));
    }
    if scrub_max_interval_s == 0 {
        return Err(DcqError::InvalidFormat("scrub_max_interval", "must be > 0"));
    }

    let scrub_startup_catchup = profile
        .defaults
        .get("scrub_startup_catchup")
        .map(|value| {
            value.as_bool().ok_or(DcqError::InvalidFormat(
                "scrub_startup_catchup",
                "must be boolean",
            ))
        })
        .transpose()?
        .unwrap_or(false);
    let scrub_lag_hard_stop_timeout_s =
        parse_optional_profile_u64(profile, "scrub_lag_hard_stop_timeout")?;
    if scrub_lag_hard_stop_timeout_s == Some(0) {
        return Err(DcqError::InvalidFormat(
            "scrub_lag_hard_stop_timeout",
            "must be > 0 when configured",
        ));
    }
    let sealed_bytes_per_sec =
        parse_optional_profile_u64(profile, "expected_peak_ingest_bytes_per_sec")?.unwrap_or(0);

    Ok(Some(RuntimeStartupScrubPolicy {
        scrub_budget_bytes_per_sec,
        scrub_max_interval_s,
        scrub_startup_catchup,
        scrub_lag_hard_stop_timeout_s,
        sealed_bytes_per_sec,
    }))
}

fn compute_runtime_startup_scrub_backlog(
    partition_dir: &Path,
    recovered: &[PartitionRecoverySegmentResult],
) -> Result<RuntimeStartupScrubBacklog> {
    let scrub_ledger_path = partition_dir.join("scrub_ledger.log");
    let scrub_ledger_entries = read_scrub_ledger(&scrub_ledger_path).unwrap_or_default();
    let mut scrubbed_sealed_keys =
        HashSet::<(u64, u64, u64)>::with_capacity(scrub_ledger_entries.len());
    for entry in scrub_ledger_entries {
        scrubbed_sealed_keys.insert((entry.segment_id, entry.segment_gen, entry.bytes_committed));
    }

    let mut scrub_backlog_bytes = 0u64;
    let mut unscrubbed_segments_total = 0u64;
    for segment in recovered {
        if segment.result.committed_end_bytes <= DATA_START as u64 {
            continue;
        }
        let segment_gen = segment.segment_id & 0xffff;
        let key = (
            segment.segment_id,
            segment_gen,
            segment.result.committed_end_bytes,
        );
        if !scrubbed_sealed_keys.contains(&key) {
            scrub_backlog_bytes =
                scrub_backlog_bytes.saturating_add(segment.result.committed_end_bytes);
            unscrubbed_segments_total = unscrubbed_segments_total.saturating_add(1);
        }
    }

    Ok(RuntimeStartupScrubBacklog {
        scrub_backlog_bytes,
        unscrubbed_segments_total,
    })
}

fn evaluate_runtime_startup_scrub_policy(
    policy: RuntimeStartupScrubPolicy,
    backlog: RuntimeStartupScrubBacklog,
    certified_requested: bool,
) -> Result<ScrubStartupDecision> {
    let startup_backlog_limit_bytes = policy
        .scrub_budget_bytes_per_sec
        .saturating_mul(policy.scrub_max_interval_s);
    let startup_feasible = backlog.scrub_backlog_bytes <= startup_backlog_limit_bytes;
    let startup_decision = decide_scrub_startup(ScrubStartupPolicyInput {
        startup_feasible,
        scrub_startup_catchup: policy.scrub_startup_catchup,
        certified: certified_requested,
        intake_halted: true,
    });
    if startup_decision == ScrubStartupDecision::HardStop {
        return Ok(startup_decision);
    }

    let backlog_decision = evaluate_scrub_backlog(ScrubBacklogInput {
        scrub_backlog_bytes: backlog.scrub_backlog_bytes,
        scrub_budget_bytes_per_sec: policy.scrub_budget_bytes_per_sec,
        sealed_bytes_per_sec: policy.sealed_bytes_per_sec,
        scrub_lag_hard_stop_timeout_s: policy.scrub_lag_hard_stop_timeout_s,
    })?;
    if backlog_decision.hard_stop_required {
        return Ok(ScrubStartupDecision::HardStop);
    }
    Ok(startup_decision)
}

fn resolve_runtime_required_checkpoint_tailer_ids(
    cert_profile: Option<&StorageProfile>,
) -> Result<Vec<u32>> {
    let profile_required_tailer_ids = if let Some(value) =
        cert_profile.and_then(|profile| profile.defaults.get("checkpoint_required_tailer_ids"))
    {
        let values = value.as_array().ok_or(DcqError::InvalidFormat(
            "checkpoint_required_tailer_ids",
            "must be an array of u32 values",
        ))?;
        let mut out = Vec::with_capacity(values.len());
        for value in values {
            let tailer_id_u64 = value.as_u64().ok_or(DcqError::InvalidFormat(
                "checkpoint_required_tailer_ids",
                "must be an array of u32 values",
            ))?;
            let tailer_id = u32::try_from(tailer_id_u64).map_err(|_| {
                DcqError::InvalidFormat("checkpoint_required_tailer_ids", "tailer id must fit u32")
            })?;
            out.push(tailer_id);
        }
        out
    } else {
        Vec::new()
    };
    resolve_required_checkpoint_tailer_ids(&profile_required_tailer_ids)
}
