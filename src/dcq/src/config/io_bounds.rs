use super::*;

/// Runtime inputs for IO-path policy validation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IoPathPolicyInput<'a> {
    /// Resolved append-mode label (profile controlled).
    pub append_mode: Option<&'a str>,
    /// Whether operator attempted explicit append-mode override.
    pub explicit_operator_override: bool,
    /// Whether direct-IO (`O_DIRECT`) was requested for append/write paths.
    pub direct_io_requested: bool,
    /// Whether Windows no-buffering mode (`FILE_FLAG_NO_BUFFERING`) was requested.
    pub file_flag_no_buffering_requested: bool,
    /// Whether committed tailers use read-only mmap.
    pub tailer_read_only_mmap: bool,
    /// Whether committed tailers support pread fallback.
    pub tailer_pread_fallback: bool,
    /// Whether runtime backend switching is enabled.
    pub runtime_backend_switching: bool,
    /// Whether certified profile behavior is active.
    pub certified: bool,
}

/// Validate mandatory IO-path policy for v1 DCQ runtime.
pub fn validate_io_path_policy(input: IoPathPolicyInput<'_>) -> Result<()> {
    validate_append_mode_label(input.append_mode, input.explicit_operator_override)?;
    if input.direct_io_requested || input.file_flag_no_buffering_requested {
        return Err(DcqError::FailClosed(
            "direct-io/no-buffering write modes are forbidden by mmap_shared_async policy",
        ));
    }
    if !input.tailer_read_only_mmap {
        return Err(DcqError::FailClosed(
            "committed tailers must use read-only mmap",
        ));
    }
    if !input.tailer_pread_fallback {
        return Err(DcqError::FailClosed(
            "committed tailers must provide pread fallback when mmap is unavailable",
        ));
    }
    if input.certified && input.runtime_backend_switching {
        return Err(DcqError::FailClosed(
            "certified profiles must not allow runtime backend switching",
        ));
    }
    Ok(())
}

/// Validate that one shared value satisfies the strictest per-tier bound.
pub fn validate_shared_config_strictest_constraint(
    shared_value: u64,
    per_tier_max_values: &[u64],
) -> Result<()> {
    let Some(strictest_max) = per_tier_max_values.iter().copied().min() else {
        return Err(DcqError::InvalidFormat(
            "per_tier_max_values",
            "must be non-empty",
        ));
    };
    if shared_value > strictest_max {
        return Err(DcqError::FailClosed(
            "shared config value violates strictest per-tier constraint",
        ));
    }
    Ok(())
}

/// Resolve one config map by filling omitted optional keys from selected
/// profile defaults and ensuring required keys resolve to explicit values.
pub fn resolve_config_with_profile_defaults(
    operator: &Map<String, Value>,
    defaults: &Map<String, Value>,
    required_keys: &[&str],
) -> Result<Map<String, Value>> {
    let mut resolved = defaults.clone();
    for (key, value) in operator {
        resolved.insert(key.clone(), value.clone());
    }
    for key in required_keys {
        if !resolved.contains_key(*key) || resolved[*key].is_null() {
            return Err(DcqError::FailClosed(
                "required config key missing after defaults resolution",
            ));
        }
    }
    Ok(resolved)
}

/// Resolve commit delay with mandatory floor semantics.
///
/// - Explicit values must be `>= 25us`.
/// - `0` means auto-selection; auto-selected values are clamped to `>= 50us`.
pub fn resolve_commit_max_delay_us(
    configured_us: u64,
    auto_selected_us: Option<u64>,
) -> Result<u64> {
    if configured_us != 0 && configured_us < 25 {
        return Err(DcqError::FailClosed(
            "commit_max_delay_us below mandatory 25us minimum",
        ));
    }
    let resolved = if configured_us == 0 {
        auto_selected_us.unwrap_or(0).max(50)
    } else {
        configured_us
    };
    if resolved == 0 {
        return Err(DcqError::FailClosed(
            "resolved commit_max_delay_us must be > 0",
        ));
    }
    Ok(resolved)
}

/// Validate mandatory normalized-candidate-log replay_admission constraints.
pub fn validate_replay_admission_constraints(
    dcq_kind: DcqKind,
    replay_admission_max_delay_us: u64,
    replay_admission_max_pending_records: u64,
    replay_admission_max_pending_bytes: u64,
    replay_admission_min_range_records: u64,
    replay_admission_blocks_per_sec_max: u64,
) -> Result<()> {
    if dcq_kind != DcqKind::Candidate {
        return Ok(());
    }
    if replay_admission_max_delay_us == 0 {
        return Err(DcqError::FailClosed(
            "replay_admission_max_delay_us must be > 0 for dcq_kind=candidate",
        ));
    }
    if replay_admission_max_pending_records == 0 {
        return Err(DcqError::FailClosed(
            "replay_admission_max_pending_records must be > 0 for dcq_kind=candidate",
        ));
    }
    if replay_admission_max_pending_bytes == 0 {
        return Err(DcqError::FailClosed(
            "replay_admission_max_pending_bytes must be > 0 for dcq_kind=candidate",
        ));
    }
    if replay_admission_min_range_records == 0 {
        return Err(DcqError::FailClosed(
            "replay_admission_min_range_records must be > 0 for dcq_kind=candidate",
        ));
    }
    if replay_admission_blocks_per_sec_max == 0 {
        return Err(DcqError::FailClosed(
            "replay_admission_blocks_per_sec_max must be > 0 for dcq_kind=candidate",
        ));
    }
    Ok(())
}

/// Resolve durability delay against mandatory adaptive bounds.
pub fn resolve_durability_max_delay_us(
    configured_us: u64,
    auto_selected_us: Option<u64>,
    min_us: u64,
    max_us: u64,
) -> Result<u64> {
    if min_us == 0 || max_us == 0 || min_us > max_us {
        return Err(DcqError::InvalidFormat(
            "durability_max_delay_us_[min|max]",
            "must satisfy 0 < min <= max",
        ));
    }
    let base = if configured_us == 0 {
        auto_selected_us.unwrap_or(max_us)
    } else {
        configured_us
    };
    if base == 0 {
        return Err(DcqError::FailClosed(
            "resolved durability_max_delay_us must be > 0",
        ));
    }
    Ok(base.clamp(min_us, max_us))
}

/// Validate visibility seal target requirements.
pub fn validate_visibility_seal_target(
    adaptive_sealing_enabled: bool,
    profile_supplies_target: bool,
    visibility_seal_p99_us_target: Option<u64>,
) -> Result<()> {
    if let Some(target) = visibility_seal_p99_us_target {
        if target == 0 {
            return Err(DcqError::FailClosed(
                "visibility_seal_p99_us_target must be > 0 when configured",
            ));
        }
    }
    if adaptive_sealing_enabled
        && !profile_supplies_target
        && visibility_seal_p99_us_target.unwrap_or(0) == 0
    {
        return Err(DcqError::FailClosed(
            "adaptive sealing requires visibility_seal_p99_us_target > 0",
        ));
    }
    Ok(())
}

/// Validate replay-index checkpoint interval/recovery bounds.
pub fn validate_replay_index_checkpoint_bounds(
    replay_index_checkpoint_interval_bytes: u64,
    replay_index_checkpoint_interval_s: u64,
    replay_recovery_scan_bytes_max: u64,
) -> Result<()> {
    if replay_index_checkpoint_interval_bytes == 0
        || replay_index_checkpoint_interval_s == 0
        || replay_recovery_scan_bytes_max == 0
    {
        return Err(DcqError::FailClosed(
            "replay index checkpoint bounds must be > 0",
        ));
    }
    if replay_index_checkpoint_interval_bytes > replay_recovery_scan_bytes_max {
        return Err(DcqError::FailClosed(
            "replay_index_checkpoint_interval_bytes must be <= replay_recovery_scan_bytes_max",
        ));
    }
    Ok(())
}

/// Validate generic min/max envelope constraints.
pub fn validate_minmax_u64_bounds(
    field: &'static str,
    min_value: u64,
    max_value: u64,
) -> Result<()> {
    if min_value == 0 || max_value == 0 || min_value > max_value {
        return Err(DcqError::InvalidFormat(
            field,
            "must satisfy 0 < min <= max",
        ));
    }
    Ok(())
}

/// Validate barrier coordinator epoch and in-flight bounds.
pub fn validate_barrier_epoch_bounds(
    barrier_coordinator_enabled: bool,
    barrier_epoch_us: u64,
    barrier_epoch_us_min: u64,
    barrier_epoch_us_max: u64,
    barrier_epoch_max_bytes: u64,
    page_size_bytes: u64,
) -> Result<()> {
    if !barrier_coordinator_enabled {
        return Ok(());
    }
    validate_minmax_u64_bounds(
        "barrier_epoch_us_[min|max]",
        barrier_epoch_us_min,
        barrier_epoch_us_max,
    )?;
    if barrier_epoch_us == 0
        || barrier_epoch_us < barrier_epoch_us_min
        || barrier_epoch_us > barrier_epoch_us_max
    {
        return Err(DcqError::FailClosed(
            "barrier_epoch_us must be within configured min/max bounds",
        ));
    }
    if barrier_epoch_max_bytes == 0
        || page_size_bytes == 0
        || !barrier_epoch_max_bytes.is_multiple_of(page_size_bytes)
    {
        return Err(DcqError::FailClosed(
            "barrier_epoch_max_bytes must be > 0 and page-aligned",
        ));
    }
    Ok(())
}
