use super::super::*;
use super::prelude::*;

pub(super) fn validate_runtime_tuning_surface_schema_lock_alignment(
    startup_validation: RuntimeStartupValidationInput<'_>,
) -> Result<()> {
    let Some(schema_path) = startup_validation.tuning_surface_schema_path else {
        return Ok(());
    };
    let Some(lock_path) = startup_validation.tuning_lock_path else {
        return Ok(());
    };

    let schema = read_required_json_value(schema_path, "tuning_surface_schema")?;
    let lock = read_required_json_value(lock_path, "dcq_tuning_lock")?;
    validate_runtime_tuning_surface_schema_metadata(&schema)?;
    validate_runtime_tuning_lock_metadata(&lock)?;
    validate_runtime_tuning_lock_host_signature(&lock)?;

    let Some(schema_knobs) = schema.get("knobs").and_then(Value::as_array) else {
        return Err(DcqError::FailClosed(
            "tuning_surface_schema requires knobs array",
        ));
    };
    let mut schema_knob_names = HashSet::with_capacity(schema_knobs.len());
    for knob in schema_knobs {
        let Some(object) = knob.as_object() else {
            return Err(DcqError::FailClosed(
                "tuning_surface_schema knob entry must be an object",
            ));
        };
        let Some(name) = object
            .get("name")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|name| !name.is_empty())
        else {
            return Err(DcqError::FailClosed(
                "tuning_surface_schema knob entry requires a non-empty name",
            ));
        };
        validate_runtime_tuning_schema_knob_metadata(object, name)?;
        if !schema_knob_names.insert(name.to_string()) {
            return Err(DcqError::FailClosed(
                "tuning_surface_schema contains duplicate knob names",
            ));
        }
    }

    let Some(lock_settings) = lock
        .get("resolved_settings")
        .or_else(|| lock.get("locked_values"))
        .and_then(Value::as_object)
    else {
        return Err(DcqError::FailClosed(
            "dcq_tuning_lock requires resolved_settings object",
        ));
    };
    let mut lock_setting_names = HashSet::with_capacity(lock_settings.len());
    for key in lock_settings.keys() {
        let name = key.trim();
        if name.is_empty() {
            return Err(DcqError::FailClosed(
                "dcq_tuning_lock resolved settings contain an empty knob name",
            ));
        }
        lock_setting_names.insert(name.to_string());
    }

    if schema_knob_names != lock_setting_names {
        return Err(DcqError::FailClosed(
            "tuning_surface_schema knob set must exactly match dcq_tuning_lock resolved settings",
        ));
    }

    Ok(())
}

pub(super) fn validate_runtime_tuning_surface_schema_metadata(schema: &Value) -> Result<()> {
    let Some(object) = schema.as_object() else {
        return Err(DcqError::FailClosed(
            "tuning_surface_schema must be an object",
        ));
    };
    let Some(knobs) = object.get("knobs").and_then(Value::as_array) else {
        return Err(DcqError::FailClosed(
            "tuning_surface_schema requires knobs array",
        ));
    };
    if knobs.is_empty() {
        return Err(DcqError::FailClosed(
            "tuning_surface_schema requires at least one knob",
        ));
    }
    let Some(objective_metrics) = object.get("objective_metrics").and_then(Value::as_array) else {
        return Err(DcqError::FailClosed(
            "tuning_surface_schema requires objective_metrics array",
        ));
    };
    if objective_metrics.is_empty() {
        return Err(DcqError::FailClosed(
            "tuning_surface_schema requires non-empty objective_metrics array",
        ));
    }
    Ok(())
}

pub(super) fn validate_runtime_tuning_schema_knob_metadata(
    knob: &serde_json::Map<String, Value>,
    name: &str,
) -> Result<()> {
    for field in [
        "type",
        "default",
        "certified_bounds",
        "objective_class",
        "plane",
        "measurement_hook",
    ] {
        if !knob.contains_key(field) {
            return Err(DcqError::FailClosed(match field {
                "default" => "tuning_surface_schema knob entry requires default",
                "certified_bounds" => "tuning_surface_schema knob entry requires certified_bounds",
                "objective_class" => "tuning_surface_schema knob entry requires objective_class",
                "plane" => "tuning_surface_schema knob entry requires plane",
                "measurement_hook" => "tuning_surface_schema knob entry requires measurement_hook",
                _ => "tuning_surface_schema knob entry requires type",
            }));
        }
    }
    if knob.get("default").is_none_or(Value::is_null) {
        return Err(DcqError::FailClosed(
            "tuning_surface_schema knob entry requires non-null default",
        ));
    }
    if knob
        .get("type")
        .and_then(Value::as_str)
        .map(str::trim)
        .unwrap_or("")
        .is_empty()
    {
        return Err(DcqError::FailClosed(
            "tuning_surface_schema knob entry requires non-empty type",
        ));
    }
    if knob
        .get("objective_class")
        .and_then(Value::as_str)
        .map(str::trim)
        .unwrap_or("")
        .is_empty()
    {
        return Err(DcqError::FailClosed(
            "tuning_surface_schema knob entry requires non-empty objective_class",
        ));
    }
    if knob
        .get("plane")
        .and_then(Value::as_str)
        .map(str::trim)
        .unwrap_or("")
        .is_empty()
    {
        return Err(DcqError::FailClosed(
            "tuning_surface_schema knob entry requires non-empty plane",
        ));
    }
    if knob
        .get("measurement_hook")
        .and_then(Value::as_str)
        .map(str::trim)
        .unwrap_or("")
        .is_empty()
    {
        return Err(DcqError::FailClosed(
            "tuning_surface_schema knob entry requires non-empty measurement_hook",
        ));
    }
    if knob
        .get("certified_bounds")
        .and_then(Value::as_object)
        .is_none()
    {
        return Err(DcqError::FailClosed(
            "tuning_surface_schema knob entry requires certified_bounds object",
        ));
    }
    match name {
        "seal_controller_mode" => {
            if knob.get("read_only").and_then(Value::as_bool) != Some(true) {
                return Err(DcqError::FailClosed(
                    "seal_controller_mode tuning_surface_schema entry must be read_only",
                ));
            }
            if knob.get("default").and_then(Value::as_str) != Some("seal_by_flag") {
                return Err(DcqError::FailClosed(
                    "seal_controller_mode tuning_surface_schema entry must default to seal_by_flag",
                ));
            }
        }
        "streaming_store_cutoff_bytes" | "raw_streaming_store_cutoff_bytes" => {
            let Some(candidate_set) = knob.get("candidate_set").and_then(Value::as_array) else {
                return Err(DcqError::FailClosed(
                    "streaming store cutoff tuning_surface_schema entry requires candidate_set array",
                ));
            };
            if candidate_set.is_empty() {
                return Err(DcqError::FailClosed(
                    "streaming store cutoff tuning_surface_schema entry requires non-empty candidate_set",
                ));
            }
        }
        _ => {}
    }
    Ok(())
}

pub(super) fn validate_runtime_tuning_lock_metadata(lock: &Value) -> Result<()> {
    let Some(object) = lock.as_object() else {
        return Err(DcqError::FailClosed("dcq_tuning_lock must be an object"));
    };
    for field in [
        "cert_profile_id",
        "cert_profile_digest",
        "profiles_file_digest",
        "host_signature_hash",
        "resolved_settings",
        "objective_metrics",
        "under_load_pass",
        "waitpkg_effective",
        "wake_to_run_q99_us",
        "flush_floor_p99_us",
        "ratio_commit_rc99",
        "rejection_reasons",
        "tuning_plan_digest",
        "tuning_evaluations_total",
        "dbn_normalization_kernel",
        "dbn_kernel_identity_hash",
        "effective_block_layer_params",
    ] {
        if !object.contains_key(field) {
            return Err(DcqError::FailClosed(match field {
                "cert_profile_id" => "dcq_tuning_lock requires cert_profile_id",
                "cert_profile_digest" => "dcq_tuning_lock requires cert_profile_digest",
                "profiles_file_digest" => "dcq_tuning_lock requires profiles_file_digest",
                "host_signature_hash" => "dcq_tuning_lock requires host_signature_hash",
                "resolved_settings" => "dcq_tuning_lock requires resolved_settings",
                "objective_metrics" => "dcq_tuning_lock requires objective_metrics",
                "under_load_pass" => "dcq_tuning_lock requires under_load_pass",
                "waitpkg_effective" => "dcq_tuning_lock requires waitpkg_effective",
                "wake_to_run_q99_us" => "dcq_tuning_lock requires wake_to_run_q99_us",
                "flush_floor_p99_us" => "dcq_tuning_lock requires flush_floor_p99_us",
                "ratio_commit_rc99" => "dcq_tuning_lock requires ratio_commit_rc99",
                "rejection_reasons" => "dcq_tuning_lock requires rejection_reasons",
                "tuning_plan_digest" => "dcq_tuning_lock requires tuning_plan_digest",
                "tuning_evaluations_total" => "dcq_tuning_lock requires tuning_evaluations_total",
                "dbn_normalization_kernel" => "dcq_tuning_lock requires dbn_normalization_kernel",
                "dbn_kernel_identity_hash" => "dcq_tuning_lock requires dbn_kernel_identity_hash",
                _ => "dcq_tuning_lock requires effective_block_layer_params",
            }));
        }
    }
    if object
        .get("cert_profile_id")
        .and_then(Value::as_str)
        .map(str::trim)
        .unwrap_or("")
        .is_empty()
    {
        return Err(DcqError::FailClosed(
            "dcq_tuning_lock cert_profile_id must be non-empty",
        ));
    }
    if object
        .get("host_signature_hash")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|value| value.len() == 64 && value.chars().all(|ch| ch.is_ascii_hexdigit()))
        .is_none()
    {
        return Err(DcqError::FailClosed(
            "dcq_tuning_lock host_signature_hash must be 64 hex characters",
        ));
    }
    for field in [
        "cert_profile_digest",
        "profiles_file_digest",
        "tuning_plan_digest",
        "dbn_kernel_identity_hash",
    ] {
        if object
            .get(field)
            .and_then(Value::as_str)
            .map(str::trim)
            .unwrap_or("")
            .is_empty()
        {
            return Err(DcqError::FailClosed(match field {
                "cert_profile_digest" => "dcq_tuning_lock cert_profile_digest must be non-empty",
                "profiles_file_digest" => "dcq_tuning_lock profiles_file_digest must be non-empty",
                "tuning_plan_digest" => "dcq_tuning_lock tuning_plan_digest must be non-empty",
                _ => "dcq_tuning_lock dbn_kernel_identity_hash must be non-empty",
            }));
        }
    }
    if !matches!(
        object.get("resolved_settings"),
        Some(Value::Object(_)) | Some(Value::Null)
    ) {
        return Err(DcqError::FailClosed(
            "dcq_tuning_lock resolved_settings must be object or null",
        ));
    }
    if !matches!(
        object.get("objective_metrics"),
        Some(Value::Object(_)) | Some(Value::Null)
    ) {
        return Err(DcqError::FailClosed(
            "dcq_tuning_lock objective_metrics must be object or null",
        ));
    }
    if !matches!(
        object.get("under_load_pass"),
        Some(Value::Bool(_)) | Some(Value::Null)
    ) {
        return Err(DcqError::FailClosed(
            "dcq_tuning_lock under_load_pass must be boolean or null",
        ));
    }
    if !matches!(
        object.get("waitpkg_effective"),
        Some(Value::Bool(_)) | Some(Value::Null)
    ) {
        return Err(DcqError::FailClosed(
            "dcq_tuning_lock waitpkg_effective must be boolean or null",
        ));
    }
    for field in [
        "wake_to_run_q99_us",
        "flush_floor_p99_us",
        "ratio_commit_rc99",
    ] {
        if !matches!(
            object.get(field),
            Some(Value::Number(_)) | Some(Value::Null)
        ) {
            return Err(DcqError::FailClosed(match field {
                "wake_to_run_q99_us" => "dcq_tuning_lock wake_to_run_q99_us must be number or null",
                "flush_floor_p99_us" => "dcq_tuning_lock flush_floor_p99_us must be number or null",
                _ => "dcq_tuning_lock ratio_commit_rc99 must be number or null",
            }));
        }
    }
    if !matches!(
        object.get("rejection_reasons"),
        Some(Value::Array(_)) | Some(Value::Object(_)) | Some(Value::Null)
    ) {
        return Err(DcqError::FailClosed(
            "dcq_tuning_lock rejection_reasons must be array, object, or null",
        ));
    }
    if !matches!(
        object.get("tuning_evaluations_total"),
        Some(Value::Number(number))
            if number.as_u64().is_some() || number.as_i64().is_some_and(|value| value >= 0)
    ) {
        return Err(DcqError::FailClosed(
            "dcq_tuning_lock tuning_evaluations_total must be non-negative integer or null",
        ));
    }
    if !matches!(
        object.get("dbn_normalization_kernel"),
        Some(Value::String(_)) | Some(Value::Null)
    ) {
        return Err(DcqError::FailClosed(
            "dcq_tuning_lock dbn_normalization_kernel must be string or null",
        ));
    }
    if !matches!(
        object.get("effective_block_layer_params"),
        Some(Value::Object(_)) | Some(Value::Null)
    ) {
        return Err(DcqError::FailClosed(
            "dcq_tuning_lock effective_block_layer_params must be object or null",
        ));
    }
    Ok(())
}

pub(super) fn validate_runtime_tuning_lock_host_signature(lock: &Value) -> Result<()> {
    let Some(object) = lock.as_object() else {
        return Err(DcqError::FailClosed("dcq_tuning_lock must be an object"));
    };
    let observed_host_signature_hash = runtime_host_signature_hash()?;
    if object
        .get("host_signature_hash")
        .and_then(Value::as_str)
        .map(str::trim)
        != Some(observed_host_signature_hash.as_str())
    {
        return Err(DcqError::FailClosed(
            "dcq_tuning_lock host_signature_hash mismatch with observed environment",
        ));
    }
    Ok(())
}

pub(super) fn runtime_host_signature_hash() -> Result<String> {
    canonical_json_sha256(&serde_json::json!({
        "os": std::env::consts::OS,
        "arch": std::env::consts::ARCH,
        "wsl2": crate::detect_wsl2_environment(),
    }))
}

pub(super) fn profile_storage_key_requires_barrier_coordination(
    cert_profile: Option<&StorageProfile>,
) -> bool {
    cert_profile
        .and_then(|profile| profile.raw.get("storage_key_requires_barrier_coordination"))
        .and_then(Value::as_bool)
        .unwrap_or(false)
}

pub(super) fn resolve_runtime_retention_inputs(
    partitions: &[RuntimeRetentionPartitionInput],
    cert_profile: Option<&StorageProfile>,
) -> Result<Vec<RetentionFeasibilityInput>> {
    if partitions.is_empty() {
        return Err(DcqError::FailClosed(
            "retention feasibility requires at least one partition input",
        ));
    }
    let need_default_target_s = partitions
        .iter()
        .any(|partition| partition.retention_target_s.is_none());
    let need_default_safety = partitions
        .iter()
        .any(|partition| partition.retention_safety_factor.is_none());
    let default_target_s = if need_default_target_s {
        Some(required_retention_default_u64(
            cert_profile,
            "retention_target_s",
        )?)
    } else {
        None
    };
    let default_safety = if need_default_safety {
        Some(required_retention_default_f64(
            cert_profile,
            "retention_safety_factor",
        )?)
    } else {
        None
    };

    let mut out = Vec::with_capacity(partitions.len());
    for partition in partitions {
        if partition.expected_peak_ingest_bytes_per_sec == 0 {
            return Err(DcqError::InvalidFormat(
                "expected_peak_ingest_bytes_per_sec",
                "must be > 0",
            ));
        }
        let retention_target_s = partition
            .retention_target_s
            .or(default_target_s)
            .ok_or(DcqError::FailClosed("retention_target_s missing"))?;
        if retention_target_s < active_retention_target_min_seconds() {
            return Err(DcqError::InvalidFormat(
                "retention_target_s",
                "below active deployment minimum",
            ));
        }
        let retention_safety_factor = partition
            .retention_safety_factor
            .or(default_safety)
            .ok_or(DcqError::FailClosed("retention_safety_factor missing"))?;
        out.push(RetentionFeasibilityInput {
            expected_peak_ingest_bytes_per_sec: partition.expected_peak_ingest_bytes_per_sec,
            retention_target_s,
            retention_safety_factor,
        });
    }
    Ok(out)
}

pub(super) fn required_retention_default_u64(
    cert_profile: Option<&StorageProfile>,
    key: &'static str,
) -> Result<u64> {
    let profile = cert_profile.ok_or(DcqError::FailClosed(
        "retention defaults require selected profile",
    ))?;
    required_profile_default_u64(&profile.defaults, key)
}

pub(super) fn required_retention_default_f64(
    cert_profile: Option<&StorageProfile>,
    key: &'static str,
) -> Result<f64> {
    let profile = cert_profile.ok_or(DcqError::FailClosed(
        "retention defaults require selected profile",
    ))?;
    required_profile_default_f64(&profile.defaults, key)
}

pub(super) fn required_profile_default_u64(
    defaults: &Map<String, Value>,
    key: &'static str,
) -> Result<u64> {
    defaults
        .get(key)
        .ok_or(DcqError::FailClosed(
            "selected profile defaults missing required retention key",
        ))?
        .as_u64()
        .ok_or(DcqError::InvalidFormat(key, "must be unsigned integer"))
}

pub(super) fn required_profile_default_f64(
    defaults: &Map<String, Value>,
    key: &'static str,
) -> Result<f64> {
    defaults
        .get(key)
        .ok_or(DcqError::FailClosed(
            "selected profile defaults missing required retention key",
        ))?
        .as_f64()
        .or_else(|| {
            defaults
                .get(key)
                .and_then(Value::as_u64)
                .map(|raw| raw as f64)
        })
        .ok_or(DcqError::InvalidFormat(key, "must be number"))
}

pub(super) struct RuntimeBackgroundIoPolicy {
    pub(super) cgroup_policy: BackgroundIoCgroupPolicy,
    pub(super) token_bucket_policy: BackgroundIoTokenBucketPolicy,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct RuntimeBackgroundIoCgroupAuditState {
    cgroup_policy: BackgroundIoCgroupPolicy,
    writer_append_tid: u32,
    barrier_lane_tid: u32,
    durability_consumer_tids: Vec<u32>,
}

pub(super) fn resolve_background_io_policy(
    cert_profile: Option<&StorageProfile>,
) -> Result<Option<RuntimeBackgroundIoPolicy>> {
    let Some(profile) = cert_profile else {
        return Ok(None);
    };
    let defaults = &profile.defaults;
    let cgroup_enabled = profile_default_bool(defaults, "bg_io_cgroup_enabled", false)?;
    let cgroup_path = profile_default_string(defaults, "bg_io_cgroup_path", "")?;
    let read_max_bytes_per_sec = profile_default_u64(defaults, "bg_io_read_max_bytes_per_sec", 0)?;
    let write_max_bytes_per_sec =
        profile_default_u64(defaults, "bg_io_write_max_bytes_per_sec", 0)?;
    let read_budget_bytes_per_sec =
        profile_default_u64(defaults, "bg_read_budget_bytes_per_sec", 0)?;
    let syscall_budget_per_sec = profile_default_u64(defaults, "bg_syscall_budget_per_sec", 0)?;
    let throttle_factor_some = profile_default_f64(defaults, "bg_throttle_factor_some", 1.0)?;

    if !(throttle_factor_some > 0.0 && throttle_factor_some <= 1.0) {
        return Err(DcqError::InvalidFormat(
            "bg_throttle_factor_some",
            "must be > 0 and <= 1",
        ));
    }

    if !cgroup_enabled && read_budget_bytes_per_sec == 0 && syscall_budget_per_sec == 0 {
        return Ok(None);
    }
    if cgroup_enabled && cgroup_path.trim().is_empty() {
        return Err(DcqError::FailClosed(
            "bg_io_cgroup_enabled requires non-empty bg_io_cgroup_path",
        ));
    }

    Ok(Some(RuntimeBackgroundIoPolicy {
        cgroup_policy: BackgroundIoCgroupPolicy {
            enabled: cgroup_enabled,
            cgroup_path: PathBuf::from(cgroup_path),
            read_max_bytes_per_sec,
            write_max_bytes_per_sec,
        },
        token_bucket_policy: BackgroundIoTokenBucketPolicy {
            read_budget_bytes_per_sec,
            syscall_budget_per_sec,
            throttle_factor_some,
        },
    }))
}

pub(super) fn lane_tid_u32_or_zero(raw_tid: Option<u64>) -> u32 {
    raw_tid.and_then(|tid| u32::try_from(tid).ok()).unwrap_or(0)
}

pub(super) fn require_lane_tid_u32(raw_tid: Option<u64>, reason: &'static str) -> Result<u32> {
    let tid = raw_tid.ok_or(DcqError::FailClosed(reason))?;
    let tid = u32::try_from(tid).map_err(|_| DcqError::FailClosed(reason))?;
    if tid == 0 {
        return Err(DcqError::FailClosed(reason));
    }
    Ok(tid)
}

pub(super) fn audit_startup_non_background_cgroup_residency(
    cgroup_policy: &BackgroundIoCgroupPolicy,
    certified: bool,
    startup_validation: RuntimeStartupValidationInput<'_>,
) -> Result<BackgroundIoCgroupApplyOutcome> {
    let mut unavailable = false;

    let writer_outcome = audit_background_io_cgroup_residency_outcome(
        cgroup_policy,
        certified,
        BackgroundIoCgroupLane::WriterAppend,
        lane_tid_u32_or_zero(startup_validation.append_thread_tid),
    )?;
    unavailable |= writer_outcome.unavailable;

    let barrier_outcome = audit_background_io_cgroup_residency_outcome(
        cgroup_policy,
        certified,
        BackgroundIoCgroupLane::BarrierLane,
        lane_tid_u32_or_zero(startup_validation.barrier_thread_tid),
    )?;
    unavailable |= barrier_outcome.unavailable;

    if startup_validation
        .durability_consumer_thread_tids
        .is_empty()
    {
        let outcome = audit_background_io_cgroup_residency_outcome(
            cgroup_policy,
            certified,
            BackgroundIoCgroupLane::DurabilityConsumer,
            0,
        )?;
        unavailable |= outcome.unavailable;
    } else {
        for durability_tid in startup_validation.durability_consumer_thread_tids {
            let outcome = audit_background_io_cgroup_residency_outcome(
                cgroup_policy,
                certified,
                BackgroundIoCgroupLane::DurabilityConsumer,
                lane_tid_u32_or_zero(Some(*durability_tid)),
            )?;
            unavailable |= outcome.unavailable;
        }
    }

    Ok(BackgroundIoCgroupApplyOutcome {
        applied: false,
        unavailable,
    })
}

pub(crate) fn resolve_background_io_cgroup_audit_state(
    startup_validation: RuntimeStartupValidationInput<'_>,
    cert_profile: Option<&StorageProfile>,
) -> Result<Option<RuntimeBackgroundIoCgroupAuditState>> {
    let Some(background_policy) = resolve_background_io_policy(cert_profile)? else {
        return Ok(None);
    };
    if !background_policy.cgroup_policy.enabled {
        return Ok(None);
    }
    let writer_append_tid = require_lane_tid_u32(
        startup_validation.append_thread_tid,
        "background IO cgroup runtime audit requires append_thread_tid",
    )?;
    let barrier_lane_tid = require_lane_tid_u32(
        startup_validation.barrier_thread_tid,
        "background IO cgroup runtime audit requires barrier_thread_tid",
    )?;
    if startup_validation
        .durability_consumer_thread_tids
        .is_empty()
    {
        return Err(DcqError::FailClosed(
            "background IO cgroup runtime audit requires durability_consumer_thread_tids",
        ));
    }
    let mut durability_consumer_tids =
        Vec::with_capacity(startup_validation.durability_consumer_thread_tids.len());
    for durability_tid in startup_validation.durability_consumer_thread_tids {
        let tid = u32::try_from(*durability_tid).map_err(|_| {
            DcqError::FailClosed(
                "background IO cgroup runtime audit requires non-zero durability consumer thread ids",
            )
        })?;
        if tid == 0 {
            return Err(DcqError::FailClosed(
                "background IO cgroup runtime audit requires non-zero durability consumer thread ids",
            ));
        }
        durability_consumer_tids.push(tid);
    }
    Ok(Some(RuntimeBackgroundIoCgroupAuditState {
        cgroup_policy: background_policy.cgroup_policy,
        writer_append_tid,
        barrier_lane_tid,
        durability_consumer_tids,
    }))
}

pub(super) fn audit_drift_non_background_cgroup_residency(
    audit_state: &RuntimeBackgroundIoCgroupAuditState,
    certified: bool,
) -> Result<()> {
    let writer_outcome = audit_background_io_cgroup_residency_outcome(
        &audit_state.cgroup_policy,
        certified,
        BackgroundIoCgroupLane::WriterAppend,
        audit_state.writer_append_tid,
    )?;
    let barrier_outcome = audit_background_io_cgroup_residency_outcome(
        &audit_state.cgroup_policy,
        certified,
        BackgroundIoCgroupLane::BarrierLane,
        audit_state.barrier_lane_tid,
    )?;
    let mut unavailable = writer_outcome.unavailable || barrier_outcome.unavailable;
    for durability_tid in &audit_state.durability_consumer_tids {
        let outcome = audit_background_io_cgroup_residency_outcome(
            &audit_state.cgroup_policy,
            certified,
            BackgroundIoCgroupLane::DurabilityConsumer,
            *durability_tid,
        )?;
        unavailable |= outcome.unavailable;
    }
    if unavailable {
        return Err(DcqError::FailClosed(
            "background IO cgroup runtime residency audit unavailable on drift tick",
        ));
    }
    Ok(())
}

pub(super) fn gate_background_maintenance_role(
    maintenance_role: Option<SchedulerMaintenanceRole>,
    background_policy: Option<&RuntimeBackgroundIoPolicy>,
    scheduler_thresholds: SchedulerThresholds,
    scheduler_signals: SchedulerSignals,
    now_seconds: u64,
    token_bucket_state: BackgroundIoTokenBucketState,
) -> Result<(
    Option<SchedulerMaintenanceRole>,
    bool,
    BackgroundIoTokenBucketState,
)> {
    let Some(role) = maintenance_role else {
        return Ok((None, false, token_bucket_state));
    };
    let Some(background_policy) = background_policy else {
        return Ok((Some(role), false, token_bucket_state));
    };

    let decision = evaluate_background_io_token_bucket(BackgroundIoTokenBucketInput {
        policy: background_policy.token_bucket_policy,
        state: token_bucket_state,
        now_seconds,
        cpu_pressure_exceeded: cpu_pressure_exceeded(scheduler_thresholds, scheduler_signals),
        io_pressure_exceeded: io_pressure_exceeded(scheduler_thresholds, scheduler_signals),
        work_cost: maintenance_role_background_work_cost(role),
    })?;
    if decision.allow_work {
        Ok((Some(role), false, decision.next_state))
    } else {
        Ok((None, decision.deferred_by_budget, decision.next_state))
    }
}

pub(super) fn maintenance_role_background_work_cost(
    role: SchedulerMaintenanceRole,
) -> BackgroundIoWorkCost {
    match role {
        SchedulerMaintenanceRole::DiskBudgetEmergency => BackgroundIoWorkCost {
            read_bytes: 0,
            syscalls: 0,
            bypass_token_buckets: true,
        },
        SchedulerMaintenanceRole::ScrubberDeadline => BackgroundIoWorkCost {
            read_bytes: 1_048_576,
            syscalls: 8,
            bypass_token_buckets: false,
        },
        SchedulerMaintenanceRole::PruningHeadroom => BackgroundIoWorkCost {
            read_bytes: 262_144,
            syscalls: 32,
            bypass_token_buckets: false,
        },
        SchedulerMaintenanceRole::CacheEvictionBehindDownstreamAck => BackgroundIoWorkCost {
            read_bytes: 131_072,
            syscalls: 16,
            bypass_token_buckets: false,
        },
        SchedulerMaintenanceRole::ManifestMaintenance => BackgroundIoWorkCost {
            read_bytes: 65_536,
            syscalls: 64,
            bypass_token_buckets: false,
        },
    }
}

pub(super) fn cpu_pressure_exceeded(
    thresholds: SchedulerThresholds,
    signals: SchedulerSignals,
) -> bool {
    signals.cpu_pressure_some_avg10.unwrap_or(0.0) >= thresholds.cpu_pressure_some_avg10_threshold
        || signals.cpu_pressure_full_avg10.unwrap_or(0.0)
            >= thresholds.cpu_pressure_full_avg10_threshold
}

pub(super) fn io_pressure_exceeded(
    thresholds: SchedulerThresholds,
    signals: SchedulerSignals,
) -> bool {
    signals.io_pressure_some_avg10.unwrap_or(0.0) >= thresholds.io_pressure_some_avg10_threshold
        || signals.io_pressure_full_avg10.unwrap_or(0.0)
            >= thresholds.io_pressure_full_avg10_threshold
}

pub(super) fn profile_default_bool(
    defaults: &serde_json::Map<String, Value>,
    key: &'static str,
    fallback: bool,
) -> Result<bool> {
    match defaults.get(key) {
        None => Ok(fallback),
        Some(value) => value
            .as_bool()
            .ok_or(DcqError::InvalidFormat(key, "must be boolean")),
    }
}

pub(super) fn profile_default_u64(
    defaults: &serde_json::Map<String, Value>,
    key: &'static str,
    fallback: u64,
) -> Result<u64> {
    match defaults.get(key) {
        None => Ok(fallback),
        Some(value) => value
            .as_u64()
            .ok_or(DcqError::InvalidFormat(key, "must be unsigned integer")),
    }
}

pub(super) fn profile_default_f64(
    defaults: &serde_json::Map<String, Value>,
    key: &'static str,
    fallback: f64,
) -> Result<f64> {
    match defaults.get(key) {
        None => Ok(fallback),
        Some(value) => value
            .as_f64()
            .or_else(|| value.as_u64().map(|raw| raw as f64))
            .ok_or(DcqError::InvalidFormat(key, "must be number")),
    }
}

pub(super) fn profile_default_string(
    defaults: &serde_json::Map<String, Value>,
    key: &'static str,
    fallback: &str,
) -> Result<String> {
    match defaults.get(key) {
        None => Ok(fallback.to_string()),
        Some(value) => value
            .as_str()
            .map(ToString::to_string)
            .ok_or(DcqError::InvalidFormat(key, "must be string")),
    }
}
