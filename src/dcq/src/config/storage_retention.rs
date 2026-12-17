use super::*;

/// Validate cache hot-window constraints.
pub fn validate_cache_hot_window_policy(
    cache_hot_window_bytes: u64,
    page_size_bytes: u64,
    certified: bool,
    linux_profile: bool,
) -> Result<()> {
    if page_size_bytes == 0 {
        return Err(DcqError::InvalidFormat("page_size_bytes", "must be > 0"));
    }
    if cache_hot_window_bytes > 0 && !cache_hot_window_bytes.is_multiple_of(page_size_bytes) {
        return Err(DcqError::InvalidFormat(
            "cache_hot_window_bytes",
            "must be page-aligned",
        ));
    }
    if certified && linux_profile && cache_hot_window_bytes == 0 {
        return Err(DcqError::FailClosed(
            "certified Linux requires cache_hot_window_bytes > 0",
        ));
    }
    if certified && !linux_profile && cache_hot_window_bytes != 0 {
        return Err(DcqError::FailClosed(
            "non-Linux certified profiles require cache_hot_window_bytes = 0",
        ));
    }
    Ok(())
}

/// Validate raw-tier hot-window and post-commit fadvise constraints.
pub fn validate_raw_cache_window_policy(
    raw_cache_hot_window_bytes: u64,
    raw_post_commit_fadvise_dontneed_bytes: u64,
    page_size_bytes: u64,
    certified: bool,
    linux_profile: bool,
) -> Result<()> {
    if page_size_bytes == 0 {
        return Err(DcqError::InvalidFormat("page_size_bytes", "must be > 0"));
    }
    if raw_cache_hot_window_bytes > 0 && !raw_cache_hot_window_bytes.is_multiple_of(page_size_bytes)
    {
        return Err(DcqError::InvalidFormat(
            "raw_cache_hot_window_bytes",
            "must be page-aligned",
        ));
    }
    if raw_post_commit_fadvise_dontneed_bytes > 0
        && !raw_post_commit_fadvise_dontneed_bytes.is_multiple_of(page_size_bytes)
    {
        return Err(DcqError::InvalidFormat(
            "raw_post_commit_fadvise_dontneed_bytes",
            "must be page-aligned",
        ));
    }
    if certified && linux_profile {
        if raw_cache_hot_window_bytes == 0 {
            return Err(DcqError::FailClosed(
                "certified Linux requires raw_cache_hot_window_bytes > 0",
            ));
        }
        if raw_post_commit_fadvise_dontneed_bytes == 0 {
            return Err(DcqError::FailClosed(
                "certified Linux requires raw_post_commit_fadvise_dontneed_bytes > 0",
            ));
        }
    }
    if certified && !linux_profile {
        if raw_cache_hot_window_bytes != 0 {
            return Err(DcqError::FailClosed(
                "non-Linux certified profiles require raw_cache_hot_window_bytes = 0",
            ));
        }
        if raw_post_commit_fadvise_dontneed_bytes != 0 {
            return Err(DcqError::FailClosed(
                "non-Linux certified profiles require raw_post_commit_fadvise_dontneed_bytes = 0",
            ));
        }
    }
    Ok(())
}

/// Validate aggregate retention feasibility across partitions.
pub fn validate_retention_feasibility(
    usable_bytes: u64,
    partitions: &[RetentionFeasibilityInput],
) -> Result<()> {
    let mut required_total = 0u64;
    let min_retention_target_s = active_retention_target_min_seconds();
    for input in partitions {
        if input.retention_target_s < min_retention_target_s {
            return Err(DcqError::InvalidFormat(
                "retention_target_s",
                "below active deployment minimum",
            ));
        }
        if input.retention_safety_factor < 1.0 {
            return Err(DcqError::InvalidFormat(
                "retention_safety_factor",
                "must be >= 1.0",
            ));
        }
        let required = ((input.expected_peak_ingest_bytes_per_sec as f64)
            * (input.retention_target_s as f64)
            * input.retention_safety_factor)
            .ceil() as u64;
        required_total = required_total.saturating_add(required);
    }
    if required_total > usable_bytes {
        return Err(DcqError::FailClosed(
            "retention feasibility failed: insufficient usable bytes",
        ));
    }
    Ok(())
}

/// Validate storage-key to node-defaults mapping.
pub fn validate_storage_key_defaults_mapping(
    storage_keys: &[String],
    node_defaults_by_key: &HashMap<String, Value>,
) -> Result<()> {
    for key in storage_keys {
        if !node_defaults_by_key.contains_key(key) {
            return Err(DcqError::FailClosed(
                "storage_key has no matching node_defaults entry",
            ));
        }
    }
    Ok(())
}

/// Validate storage-key lock conflict.
pub fn validate_storage_key_lock_conflict(conflict_detected: bool) -> Result<()> {
    if conflict_detected {
        return Err(DcqError::FailClosed(
            "another DCQ process already owns this storage_key lock",
        ));
    }
    Ok(())
}

/// Validate scrub startup catchup knob format.
pub fn validate_scrub_startup_catchup_v1(scrub_startup_catchup: bool) -> Result<()> {
    let _ = scrub_startup_catchup;
    Ok(())
}

/// Validate dirty-headroom coupling:
/// `max_uncommitted_bytes + proactive_writeback_window <= dirty_headroom`.
pub fn validate_dirty_headroom_coupling(
    max_uncommitted_bytes_resolved: u64,
    proactive_writeback_window_bytes: u64,
    dirty_headroom_bytes: u64,
) -> Result<()> {
    let required = max_uncommitted_bytes_resolved.saturating_add(proactive_writeback_window_bytes);
    if required > dirty_headroom_bytes {
        return Err(DcqError::FailClosed(
            "dirty headroom insufficient for max_uncommitted_bytes + proactive_writeback_window",
        ));
    }
    Ok(())
}

/// Validate soft-affinity controls.
pub fn validate_soft_affinity_controls(
    soft_affinity_enabled: bool,
    soft_affinity_mode: &str,
    soft_affinity_cpu_set: &[u32],
    pin_decision_gate_enabled: bool,
    certified: bool,
    profile_requires_soft_affinity: bool,
) -> Result<()> {
    let mode_ok = matches!(
        soft_affinity_mode,
        "none" | "prefer_sticky" | "pin_if_beneficial"
    );
    if !mode_ok {
        return Err(DcqError::InvalidFormat(
            "soft_affinity_mode",
            "must be none, prefer_sticky, or pin_if_beneficial",
        ));
    }
    if !soft_affinity_enabled && !soft_affinity_cpu_set.is_empty() {
        return Err(DcqError::InvalidFormat(
            "soft_affinity_cpu_set",
            "must be empty when soft_affinity_enabled=false",
        ));
    }
    if soft_affinity_mode == "pin_if_beneficial" && !pin_decision_gate_enabled {
        return Err(DcqError::FailClosed(
            "pin_decision_gate_enabled must be true when soft_affinity_mode=pin_if_beneficial",
        ));
    }
    if certified && profile_requires_soft_affinity {
        if !soft_affinity_enabled {
            return Err(DcqError::FailClosed(
                "shared-vCPU certified profiles require soft_affinity_enabled=true",
            ));
        }
        if soft_affinity_mode == "none" {
            return Err(DcqError::FailClosed(
                "shared-vCPU certified profiles require soft_affinity_mode != none",
            ));
        }
        if !pin_decision_gate_enabled {
            return Err(DcqError::FailClosed(
                "shared-vCPU certified profiles require pin_decision_gate_enabled=true",
            ));
        }
    }
    Ok(())
}

/// Validate append minor-fault budget constraints for certified host classes.
pub fn validate_append_minor_fault_budget(
    append_minor_faults_per_sec_max: u64,
    certified: bool,
    host_class_shared_vcpu: bool,
) -> Result<()> {
    if !certified {
        return Ok(());
    }
    if host_class_shared_vcpu {
        if append_minor_faults_per_sec_max == 0 {
            return Err(DcqError::FailClosed(
                "shared-vCPU certified profiles require append_minor_faults_per_sec_max > 0",
            ));
        }
    } else if append_minor_faults_per_sec_max != 0 {
        return Err(DcqError::FailClosed(
            "bare-metal certified profiles require append_minor_faults_per_sec_max = 0",
        ));
    }
    Ok(())
}

/// Validate tier-root filesystem isolation policy by filesystem identifiers.
///
/// - When `raw_candidate_must_differ=true`, `raw` and `candidate` must be distinct.
/// - `quarantine` must match `candidate` unless explicitly allowed to differ.
pub fn validate_tier_filesystem_ids(
    raw_filesystem_id: u64,
    base_filesystem_id: u64,
    quarantine_filesystem_id: u64,
    raw_candidate_must_differ: bool,
    quarantine_may_differ: bool,
) -> Result<()> {
    if raw_candidate_must_differ && raw_filesystem_id == base_filesystem_id {
        return Err(DcqError::FailClosed(
            "dcq_root_raw and dcq_root_candidate must be on distinct filesystems",
        ));
    }
    if !quarantine_may_differ && quarantine_filesystem_id != base_filesystem_id {
        return Err(DcqError::FailClosed(
            "dcq_root_quarantine must share filesystem with dcq_root_candidate",
        ));
    }
    Ok(())
}

/// Resolve tier-root filesystem identities and validate isolation policy.
pub fn validate_tier_filesystem_isolation(
    raw_root: &Path,
    base_root: &Path,
    quarantine_root: &Path,
    raw_candidate_must_differ: bool,
    quarantine_may_differ: bool,
) -> Result<()> {
    std::fs::create_dir_all(raw_root)?;
    std::fs::create_dir_all(base_root)?;
    std::fs::create_dir_all(quarantine_root)?;

    let raw_fs = filesystem_id_for_path(raw_root)?;
    let base_fs = filesystem_id_for_path(base_root)?;
    let quarantine_fs = filesystem_id_for_path(quarantine_root)?;
    validate_tier_filesystem_ids(
        raw_fs,
        base_fs,
        quarantine_fs,
        raw_candidate_must_differ,
        quarantine_may_differ,
    )
}

/// Validate tuning artifact paths are writable and on the same filesystem as
/// the partition directory.
pub fn validate_tuning_paths_same_fs(
    partition_dir: &Path,
    tuning_report_path: &Path,
    tuning_lock_path: &Path,
    tuning_surface_schema_path: &Path,
) -> Result<()> {
    std::fs::create_dir_all(partition_dir)?;
    let partition_fs = filesystem_id_for_path(partition_dir)?;
    for path in [
        tuning_report_path,
        tuning_lock_path,
        tuning_surface_schema_path,
    ] {
        let parent = path.parent().ok_or(DcqError::FailClosed(
            "tuning path must have a parent directory",
        ))?;
        std::fs::create_dir_all(parent)?;
        let parent_fs = filesystem_id_for_path(parent)?;
        if parent_fs != partition_fs {
            return Err(DcqError::FailClosed(
                "tuning paths must share filesystem with partition directory",
            ));
        }
        let file = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(path)?;
        file.sync_data()?;
    }
    Ok(())
}

#[cfg(unix)]
fn filesystem_id_for_path(path: &Path) -> Result<u64> {
    use std::os::unix::fs::MetadataExt;
    Ok(std::fs::metadata(path)?.dev())
}

#[cfg(windows)]
fn filesystem_id_for_path(path: &Path) -> Result<u64> {
    let identity = crate::windows_fs::read_directory_identity(path)?;
    Ok(identity.volume_serial as u64)
}
