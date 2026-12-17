use super::*;

/// Input for retention feasibility validation.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct RetentionFeasibilityInput {
    /// Expected peak ingest bytes/sec for one partition.
    pub expected_peak_ingest_bytes_per_sec: u64,
    /// Retention target seconds.
    pub retention_target_s: u64,
    /// Retention safety factor.
    pub retention_safety_factor: f64,
}

/// Validate required profile-default keys from selected certified profile.
pub fn validate_required_profile_default_keys(defaults: &Map<String, Value>) -> Result<()> {
    validate_required_profile_default_keys_for_mode(defaults, false, None)
}

/// Validate required profile-default keys from selected profile with optional
/// certified pretouch runtime-gate inputs.
pub fn validate_required_profile_default_keys_for_mode(
    defaults: &Map<String, Value>,
    certified: bool,
    pretouch_runtime: Option<PretouchRuntimeInput>,
) -> Result<()> {
    for key in REQUIRED_PROFILE_DEFAULT_KEYS {
        if !defaults.contains_key(*key) {
            return Err(DcqError::FailClosed(
                "selected profile defaults missing required key",
            ));
        }
    }
    validate_scheduler_ratio_threshold_defaults(defaults, false)?;
    if let Some(runtime) = pretouch_runtime {
        let policy = PretouchPolicy {
            stride_bytes: runtime.stride_bytes,
            window_bytes: runtime.window_bytes,
            window_max_bytes: runtime.window_max_bytes,
            page_size_bytes: runtime.page_size_bytes,
            latency_p99_us_max: runtime.latency_p99_us_max,
        };
        validate_pretouch_runtime_gate(certified, policy, runtime.observed_p99_us)?;
    }
    Ok(())
}

fn parse_ratio_default(defaults: &Map<String, Value>, key: &'static str) -> Result<Option<f64>> {
    let Some(value) = defaults.get(key) else {
        return Ok(None);
    };
    let ratio = value.as_f64().ok_or(DcqError::InvalidFormat(
        key,
        "must be numeric ratio within [0.0, 1.0]",
    ))?;
    if !ratio.is_finite() {
        return Err(DcqError::InvalidFormat(
            key,
            "must be finite ratio within [0.0, 1.0]",
        ));
    }
    Ok(Some(ratio))
}

/// Validate scheduler/control-loop ratio threshold defaults.
///
/// These thresholds are consumed by runtime scheduler/control-loop decisions and
/// must stay in the unit interval.
pub fn validate_scheduler_ratio_threshold_defaults(
    defaults: &Map<String, Value>,
    require_shared_vcpu_thresholds: bool,
) -> Result<()> {
    for key in SCHEDULER_RATIO_THRESHOLD_KEYS {
        let ratio = parse_ratio_default(defaults, key)?;
        if require_shared_vcpu_thresholds && ratio.is_none() {
            return Err(DcqError::FailClosed(
                "shared_vcpu profiles require scheduler/control-loop ratio thresholds",
            ));
        }
        if let Some(ratio) = ratio {
            if !(0.0..=1.0).contains(&ratio) {
                return Err(DcqError::InvalidFormat(key, "must be within [0.0, 1.0]"));
            }
        }
    }
    Ok(())
}

/// Pretouch runtime-gate inputs used during startup self-test.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PretouchRuntimeInput {
    /// Pretouch stride in bytes.
    pub stride_bytes: u64,
    /// Required pretouch window in bytes.
    pub window_bytes: u64,
    /// Optional max pretouch window in bytes.
    pub window_max_bytes: Option<u64>,
    /// Runtime page size.
    pub page_size_bytes: u64,
    /// Certified p99 threshold.
    pub latency_p99_us_max: u64,
    /// Observed p99 latency from startup probe.
    pub observed_p99_us: Option<u64>,
}
