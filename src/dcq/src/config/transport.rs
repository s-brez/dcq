use super::*;

/// Validate write profiles are constrained to v1 allowed set.
pub fn validate_write_profiles_allowed(write_profiles_allowed: &[String]) -> Result<()> {
    let allowed: HashSet<&str> = ["mmap_shared_async"].into_iter().collect();
    for profile in write_profiles_allowed {
        if !allowed.contains(profile.as_str()) {
            return Err(DcqError::FailClosed(
                "write_profiles_allowed contains unsupported profile",
            ));
        }
    }
    Ok(())
}

/// Validate `config_delivery_trusted=true` gate.
pub fn validate_config_delivery_trusted(config_delivery_trusted: bool) -> Result<()> {
    if !config_delivery_trusted {
        return Err(DcqError::FailClosed("config_delivery_trusted must be true"));
    }
    Ok(())
}

/// Validate replay controls.
pub fn validate_replay_controls(
    replay_min_interval_s: u64,
    replay_max_interval_s: u64,
    replay_max_records_per_sec: u64,
    publisher_replay_read_budget_bytes_per_sec: u64,
    certified: bool,
) -> Result<()> {
    if replay_min_interval_s == 0
        || replay_max_interval_s == 0
        || replay_min_interval_s > replay_max_interval_s
    {
        return Err(DcqError::InvalidFormat(
            "replay_min/max_interval",
            "must be >0 and min<=max",
        ));
    }
    if replay_max_records_per_sec == 0 {
        return Err(DcqError::InvalidFormat(
            "replay_max_records_per_sec",
            "must be >0",
        ));
    }
    if certified && publisher_replay_read_budget_bytes_per_sec == 0 {
        return Err(DcqError::FailClosed(
            "publisher_replay_read_budget_bytes_per_sec required in certified mode",
        ));
    }
    Ok(())
}

/// Validate transport capability controls.
pub fn validate_transport_capabilities(
    transport_profile_id: &str,
    transport_profile_version: u64,
    transport_capability_epoch: u64,
    transport_capability_digest: &str,
    required_capabilities: &[String],
    optional_capabilities: &[String],
    retry_window_s: u64,
) -> Result<()> {
    if transport_profile_id.is_empty() || !transport_profile_id.is_ascii() {
        return Err(DcqError::InvalidFormat(
            "transport_profile_id",
            "must be non-empty ASCII",
        ));
    }
    if transport_profile_version == 0 {
        return Err(DcqError::InvalidFormat(
            "transport_profile_version",
            "must be > 0",
        ));
    }
    if transport_capability_epoch == 0 {
        return Err(DcqError::InvalidFormat(
            "transport_capability_epoch",
            "must be > 0",
        ));
    }
    if !is_lower_hex_sha256(transport_capability_digest) {
        return Err(DcqError::InvalidFormat(
            "transport_capability_digest",
            "must be exactly 64 lowercase hex characters",
        ));
    }
    if required_capabilities.is_empty() {
        return Err(DcqError::InvalidFormat(
            "transport_required_capabilities",
            "must be non-empty",
        ));
    }
    if retry_window_s == 0 {
        return Err(DcqError::InvalidFormat(
            "transport_capability_retry_window_s",
            "must be > 0",
        ));
    }
    validate_capability_list(required_capabilities)?;
    validate_capability_list(optional_capabilities)?;
    let required: HashSet<&str> = required_capabilities
        .iter()
        .map(std::string::String::as_str)
        .collect();
    for capability in TRANSPORT_REQUIRED_CAPABILITY_FLOOR {
        if !required.contains(capability) {
            return Err(DcqError::FailClosed(
                "transport profile missing mandatory capability floor",
            ));
        }
    }
    if transport_profile_id == "jetstream.v1" {
        for capability in JETSTREAM_V1_REQUIRED_CAPABILITIES {
            if !required.contains(capability) {
                return Err(DcqError::FailClosed(
                    "jetstream.v1 missing mandatory transport capability",
                ));
            }
        }
    }
    Ok(())
}

/// Validate seal-controller mode rules.
///
/// - Allowed values: `seal_by_flag`, `legacy_periodic_time_check`.
/// - Certified runs reject explicit operator configuration.
/// - Certified runs fix the mode to `seal_by_flag`.
pub fn validate_seal_controller_mode(
    certified: bool,
    explicit_operator_configured: bool,
    seal_controller_mode: Option<&str>,
) -> Result<&'static str> {
    if explicit_operator_configured && certified {
        return Err(DcqError::FailClosed(
            "certified runs must reject explicit seal_controller_mode configuration",
        ));
    }
    let mode = seal_controller_mode.unwrap_or(SEAL_CONTROLLER_MODE_SEAL_BY_FLAG);
    if !matches!(
        mode,
        SEAL_CONTROLLER_MODE_SEAL_BY_FLAG | SEAL_CONTROLLER_MODE_LEGACY_PERIODIC_TIME_CHECK
    ) {
        return Err(DcqError::InvalidFormat(
            "seal_controller_mode",
            "must be seal_by_flag or legacy_periodic_time_check",
        ));
    }
    if certified && mode != SEAL_CONTROLLER_MODE_SEAL_BY_FLAG {
        return Err(DcqError::FailClosed(
            "certified runs require seal_controller_mode=seal_by_flag",
        ));
    }
    Ok(if mode == SEAL_CONTROLLER_MODE_SEAL_BY_FLAG {
        SEAL_CONTROLLER_MODE_SEAL_BY_FLAG
    } else {
        SEAL_CONTROLLER_MODE_LEGACY_PERIODIC_TIME_CHECK
    })
}

fn validate_cutoff_candidates(candidates: &[u64], field: &'static str) -> Result<()> {
    let mut prev = 0u64;
    for (idx, candidate) in candidates.iter().copied().enumerate() {
        if candidate == 0 {
            return Err(DcqError::InvalidFormat(field, "candidates must be > 0"));
        }
        if idx > 0 && candidate <= prev {
            return Err(DcqError::InvalidFormat(
                field,
                "candidates must be strictly increasing",
            ));
        }
        prev = candidate;
    }
    Ok(())
}

/// Validate normalized-candidate-log streaming-store cutoff policy.
pub fn validate_streaming_store_cutoff_policy(
    streaming_store_cutoff_bytes: u64,
    streaming_store_cutoff_candidates_bytes: &[u64],
    certified: bool,
    host_class_shared_vcpu: bool,
    os_is_windows: bool,
) -> Result<()> {
    validate_cutoff_candidates(
        streaming_store_cutoff_candidates_bytes,
        "streaming_store_cutoff_candidates_bytes",
    )?;
    if certified && (host_class_shared_vcpu || os_is_windows) && streaming_store_cutoff_bytes != 0 {
        return Err(DcqError::FailClosed(
            "streaming_store_cutoff_bytes must be 0 for shared-vCPU and Windows certified profiles",
        ));
    }
    if streaming_store_cutoff_bytes == 0 {
        return Ok(());
    }
    if certified && (host_class_shared_vcpu || os_is_windows) {
        return Err(DcqError::FailClosed(
            "non-zero streaming_store_cutoff_bytes is forbidden for this certified host class",
        ));
    }
    if streaming_store_cutoff_candidates_bytes.is_empty() {
        return Err(DcqError::FailClosed(
            "streaming_store_cutoff_candidates_bytes must be non-empty when cutoff is non-zero",
        ));
    }
    if !streaming_store_cutoff_candidates_bytes.contains(&streaming_store_cutoff_bytes) {
        return Err(DcqError::FailClosed(
            "streaming_store_cutoff_bytes must be selected from streaming_store_cutoff_candidates_bytes",
        ));
    }
    Ok(())
}

/// Validate raw-tier streaming-store cutoff policy.
pub fn validate_raw_streaming_store_cutoff_policy(
    raw_streaming_store_cutoff_bytes: u64,
    raw_streaming_store_cutoff_candidates_bytes: &[u64],
    certified: bool,
    host_class_shared_vcpu: bool,
    os_is_windows: bool,
) -> Result<()> {
    validate_cutoff_candidates(
        raw_streaming_store_cutoff_candidates_bytes,
        "raw_streaming_store_cutoff_candidates_bytes",
    )?;
    if certified
        && (host_class_shared_vcpu || os_is_windows)
        && raw_streaming_store_cutoff_bytes != 0
    {
        return Err(DcqError::FailClosed(
            "raw_streaming_store_cutoff_bytes must be 0 for shared-vCPU and Windows certified profiles",
        ));
    }
    if raw_streaming_store_cutoff_bytes == 0 {
        return Ok(());
    }
    if certified && (host_class_shared_vcpu || os_is_windows) {
        return Err(DcqError::FailClosed(
            "non-zero raw_streaming_store_cutoff_bytes is forbidden for this certified host class",
        ));
    }
    if raw_streaming_store_cutoff_candidates_bytes.is_empty() {
        return Err(DcqError::FailClosed(
            "raw_streaming_store_cutoff_candidates_bytes must be non-empty when cutoff is non-zero",
        ));
    }
    if !raw_streaming_store_cutoff_candidates_bytes.contains(&raw_streaming_store_cutoff_bytes) {
        return Err(DcqError::FailClosed(
            "raw_streaming_store_cutoff_bytes must be selected from raw_streaming_store_cutoff_candidates_bytes",
        ));
    }
    Ok(())
}

/// Validate pinned-hot-window policy.
pub fn validate_pinned_hot_window_policy(
    pinned_hot_window_bytes_candidate: u64,
    pinned_hot_window_bytes_raw: u64,
    page_size_bytes: u64,
    certified: bool,
    host_class_shared_vcpu: bool,
) -> Result<()> {
    if page_size_bytes == 0 {
        return Err(DcqError::InvalidFormat("page_size_bytes", "must be > 0"));
    }
    if pinned_hot_window_bytes_candidate > 0
        && !pinned_hot_window_bytes_candidate.is_multiple_of(page_size_bytes)
    {
        return Err(DcqError::InvalidFormat(
            "pinned_hot_window_bytes_candidate",
            "must be page-aligned",
        ));
    }
    if pinned_hot_window_bytes_raw > 0
        && !pinned_hot_window_bytes_raw.is_multiple_of(page_size_bytes)
    {
        return Err(DcqError::InvalidFormat(
            "pinned_hot_window_bytes_raw",
            "must be page-aligned",
        ));
    }
    if !certified {
        return Ok(());
    }
    if host_class_shared_vcpu {
        if pinned_hot_window_bytes_candidate != 0 || pinned_hot_window_bytes_raw != 0 {
            return Err(DcqError::FailClosed(
                "shared-vCPU certified profiles require pinned_hot_window_bytes_candidate/raw = 0",
            ));
        }
    } else if pinned_hot_window_bytes_candidate == 0 || pinned_hot_window_bytes_raw == 0 {
        return Err(DcqError::FailClosed(
            "bare-metal certified profiles require pinned_hot_window_bytes_candidate/raw > 0",
        ));
    }
    Ok(())
}

/// Validate startup-scan pipeline policy for certified host classes.
pub fn validate_startup_scan_pipeline_policy(
    startup_scan_window_bytes: u64,
    startup_scan_pipeline_depth: u32,
    certified: bool,
    host_class_shared_vcpu: bool,
    os_is_windows: bool,
    os_is_linux: bool,
) -> Result<()> {
    if startup_scan_pipeline_depth == 0 {
        return Err(DcqError::InvalidFormat(
            "startup_scan_pipeline_depth",
            "must be >= 1",
        ));
    }
    if !certified {
        return Ok(());
    }

    let disabled = startup_scan_window_bytes == 0 && startup_scan_pipeline_depth == 1;
    if (host_class_shared_vcpu || os_is_windows) && !disabled {
        return Err(DcqError::FailClosed(
            "shared-vCPU and Windows certified profiles require startup scan pipeline disabled",
        ));
    }
    if !os_is_linux && !disabled {
        return Err(DcqError::FailClosed(
            "non-Linux certified profiles require startup scan pipeline disabled",
        ));
    }
    Ok(())
}

/// Validate debug-feature gate for certified runs.
pub fn validate_debug_features_allowed(
    certified: bool,
    debug_features_allowed: bool,
    debug_features_enabled: bool,
) -> Result<()> {
    if certified && debug_features_enabled && !debug_features_allowed {
        return Err(DcqError::FailClosed(
            "debug features are forbidden for this certified profile",
        ));
    }
    Ok(())
}

/// Validate ratio-gate configuration schema.
pub fn validate_ratio_gates_configuration(
    ratio_gates_enabled: bool,
    r50_max: Option<f64>,
    r99_max: Option<f64>,
    rc99_max: Option<f64>,
) -> Result<()> {
    let validate_ratio = |value: f64, field: &'static str| {
        if !(1.0..=16.0).contains(&value) {
            return Err(DcqError::InvalidFormat(field, "must be within [1.0, 16.0]"));
        }
        Ok(())
    };
    if ratio_gates_enabled {
        let r50 = r50_max.ok_or(DcqError::FailClosed("ratio_gates_enabled requires R50_max"))?;
        let r99 = r99_max.ok_or(DcqError::FailClosed("ratio_gates_enabled requires R99_max"))?;
        let rc99 = rc99_max.ok_or(DcqError::FailClosed(
            "ratio_gates_enabled requires Rc99_max",
        ))?;
        validate_ratio(r50, "R50_max")?;
        validate_ratio(r99, "R99_max")?;
        validate_ratio(rc99, "Rc99_max")?;
    } else {
        if let Some(value) = r50_max {
            validate_ratio(value, "R50_max")?;
        }
        if let Some(value) = r99_max {
            validate_ratio(value, "R99_max")?;
        }
        if let Some(value) = rc99_max {
            validate_ratio(value, "Rc99_max")?;
        }
    }
    Ok(())
}

/// Validate baseline disk-budget reserve-file policy.
pub fn validate_disk_budget_reserve_file_policy(
    disk_budget_pause_free_bytes: u64,
    disk_budget_reserve_file_enabled: bool,
    disk_budget_reserve_free_bytes: u64,
    disk_budget_critical_free_bytes: u64,
) -> Result<()> {
    if disk_budget_pause_free_bytes != 0 {
        return Err(DcqError::FailClosed(
            "disk_budget_pause_free_bytes must be 0",
        ));
    }
    if !disk_budget_reserve_file_enabled {
        return Err(DcqError::FailClosed(
            "disk_budget_reserve_file_enabled must be true",
        ));
    }
    if disk_budget_reserve_free_bytes == 0 || disk_budget_critical_free_bytes == 0 {
        return Err(DcqError::FailClosed(
            "disk_budget_reserve_free_bytes and disk_budget_critical_free_bytes must be > 0",
        ));
    }
    if disk_budget_critical_free_bytes >= disk_budget_reserve_free_bytes {
        return Err(DcqError::FailClosed(
            "disk_budget_critical_free_bytes must be < disk_budget_reserve_free_bytes",
        ));
    }
    Ok(())
}

/// Validate background-agent mode constraints.
pub fn validate_background_agent_constraints(
    background_agent_mode: &str,
    background_agent_pool_size: u64,
    certified: bool,
    host_class_shared_vcpu: bool,
) -> Result<()> {
    if !matches!(
        background_agent_mode,
        BACKGROUND_AGENT_MODE_DEDICATED_THREADS | BACKGROUND_AGENT_MODE_AGENT_RUNNER
    ) {
        return Err(DcqError::InvalidFormat(
            "background_agent_mode",
            "must be dedicated_threads or agent_runner",
        ));
    }
    if background_agent_mode == BACKGROUND_AGENT_MODE_AGENT_RUNNER
        && background_agent_pool_size != 1
    {
        return Err(DcqError::FailClosed(
            "background_agent_pool_size must be exactly 1 for agent_runner",
        ));
    }
    if certified && host_class_shared_vcpu {
        if background_agent_mode != BACKGROUND_AGENT_MODE_AGENT_RUNNER {
            return Err(DcqError::FailClosed(
                "shared-vCPU certified profiles require background_agent_mode=agent_runner",
            ));
        }
        debug_assert_eq!(background_agent_pool_size, 1);
    }
    Ok(())
}

fn validate_capability_list(capabilities: &[String]) -> Result<()> {
    let mut prev = "";
    let mut seen = HashSet::new();
    for capability in capabilities {
        if capability.is_empty()
            || !capability.bytes().all(|byte| {
                byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'_' || byte == b'-'
            })
        {
            return Err(DcqError::InvalidFormat(
                "transport_capabilities",
                "must be lowercase ASCII ids",
            ));
        }
        if capability.as_str() < prev {
            return Err(DcqError::InvalidFormat(
                "transport_capabilities",
                "must be sorted",
            ));
        }
        if !seen.insert(capability.as_str()) {
            return Err(DcqError::InvalidFormat(
                "transport_capabilities",
                "must be unique",
            ));
        }
        prev = capability.as_str();
    }
    Ok(())
}

fn is_lower_hex_sha256(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

/// Validate that `append_mode` is a profile label only and fixed to
/// `mmap_shared_async` in v1.
pub fn validate_append_mode_label(
    append_mode: Option<&str>,
    explicit_operator_override: bool,
) -> Result<()> {
    if explicit_operator_override {
        return Err(DcqError::FailClosed(
            "append_mode is a profile label only and must not be operator-configurable",
        ));
    }
    if let Some(mode) = append_mode {
        if mode != "mmap_shared_async" {
            return Err(DcqError::FailClosed(
                "append_mode label must be mmap_shared_async",
            ));
        }
    }
    Ok(())
}
