/// Enforce the mandatory runtime drift recheck cadence (30s).
pub fn validate_runtime_drift_recheck_seconds(cadence_seconds: u64) -> Result<()> {
    if cadence_seconds != CERT_RUNTIME_DRIFT_RECHECK_SECONDS {
        return Err(DcqError::FailClosed(
            "runtime drift recheck cadence must be fixed at 30s in certified runs",
        ));
    }
    Ok(())
}

/// Determine whether the runtime drift recheck is due at `now_seconds`.
pub fn runtime_drift_recheck_due(last_check_seconds: u64, now_seconds: u64) -> bool {
    now_seconds.saturating_sub(last_check_seconds) >= CERT_RUNTIME_DRIFT_RECHECK_SECONDS
}

fn parse_cert_version_label(label: &str) -> Option<u32> {
    let tail = label.strip_prefix('v')?;
    tail.parse::<u32>().ok()
}

/// Validate profile OS-noise gate requirements.
pub fn validate_os_noise_profile_requirements(profile: &StorageProfile) -> Result<()> {
    let host_class_bare_metal = profile.host_class.as_deref() == Some("bare_metal");
    let cert_version = profile
        .cert_version
        .as_deref()
        .and_then(parse_cert_version_label)
        .ok_or(DcqError::FailClosed(
            "storage profile missing source cert_version from dcq_storage_profiles.v*.json",
        ))?;
    let required = host_class_bare_metal && cert_version >= 19;
    let gates = profile.raw.get("os_noise_gates").and_then(Value::as_object);
    if required && gates.is_none() {
        return Err(DcqError::FailClosed(
            "os_noise_gates are mandatory for cert_version>=v19 bare-metal profiles",
        ));
    }
    if let Some(gates) = gates {
        for field in [
            "timerlat_p99_us_max",
            "timerlat_max_us_max",
            "osnoise_p99_us_max",
            "osnoise_max_us_max",
        ] {
            let Some(value) = gates.get(field).and_then(Value::as_f64) else {
                return Err(DcqError::InvalidFormat(
                    "os_noise_gates",
                    "all threshold fields must be numeric",
                ));
            };
            if value < 0.0 {
                return Err(DcqError::InvalidFormat(
                    "os_noise_gates",
                    "thresholds must be >= 0",
                ));
            }
        }
    }
    Ok(())
}

fn validate_storage_profiles_filename(path: &Path) -> Result<()> {
    let Some(file_name) = path.file_name().and_then(|name| name.to_str()) else {
        return Err(DcqError::FailClosed(
            "storage profiles path must be a valid utf-8 file name",
        ));
    };
    if !file_name.starts_with("dcq_storage_profiles.v") || !file_name.ends_with(".json") {
        return Err(DcqError::FailClosed(
            "storage profiles must be loaded from dcq_storage_profiles.v*.json",
        ));
    }
    Ok(())
}

/// Bind profiles to the executing release or to the standalone specification directory.
pub fn validate_cert_profiles_source_of_truth_dir(path: &Path) -> Result<()> {
    let provided = path.canonicalize().map_err(|_| {
        DcqError::FailClosed(
            "certified runs require readable cert_profiles_dir source-of-truth path",
        )
    })?;
    if let Some(binding) = crate::storage::selected() {
        use sha2::{Digest,Sha256};
        let active=Path::new(binding.active_release);
        let installed=active.join(binding.profile_relative);
        if let Some(parent)=installed.parent() {
            if path==parent {
                use std::io::Read;
                let exe=std::env::current_exe()?;
                let release=active.canonicalize()?;
                let mut bytes=Vec::new();
                let meta=std::fs::symlink_metadata(&installed)?;
                if !meta.is_file() || meta.len()>1<<20 || installed.canonicalize()? != release.join(binding.profile_relative) {
                    return Err(DcqError::FailClosed("untrusted installed storage profile"));
                }
                std::fs::File::open(&installed)?.take((1<<20)+1).read_to_end(&mut bytes)?;
                if exe.parent().and_then(Path::parent)!=Some(release.as_path()) ||
                    parent.canonicalize()?!=provided || active.canonicalize()? != release || bytes.len() as u64 != meta.len() ||
                    format!("{:x}",Sha256::digest(bytes))!=binding.profile_sha256 {
                    return Err(DcqError::FailClosed("untrusted installed storage profile"));
                }
                return Ok(());
            }
        }
    }
    let expected = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../docs/specifications")
        .canonicalize()
        .map_err(|_| {
            DcqError::FailClosed(
                "unable to resolve authoritative docs/specifications source-of-truth path",
            )
        })?;
    if provided != expected {
        return Err(DcqError::FailClosed(
            "certified runs require cert_profiles_dir=docs/specifications source-of-truth path",
        ));
    }
    Ok(())
}

fn extract_required_probe_ids(profile: &StorageProfile) -> Result<Vec<String>> {
    let Some(values) = profile.raw.get("probes_required").and_then(Value::as_array) else {
        return Ok(Vec::new());
    };
    let mut required = Vec::with_capacity(values.len());
    let mut seen = HashSet::new();
    for value in values {
        let Some(probe_id) = value.as_str() else {
            return Err(DcqError::InvalidFormat(
                "probes_required",
                "probe ids must be strings",
            ));
        };
        let trimmed = probe_id.trim();
        if trimmed.is_empty() {
            return Err(DcqError::InvalidFormat(
                "probes_required",
                "probe ids must be non-empty",
            ));
        }
        if !seen.insert(trimmed.to_string()) {
            return Err(DcqError::InvalidFormat(
                "probes_required",
                "probe ids must be unique",
            ));
        }
        required.push(trimmed.to_string());
    }
    Ok(required)
}

fn merge_required_probe_ids(required_probe_ids: &[String]) -> Vec<String> {
    let mut merged = Vec::with_capacity(required_probe_ids.len() + mandatory_probe_ids().len());
    let mut seen = HashSet::new();
    for probe_id in required_probe_ids
        .iter()
        .map(std::string::String::as_str)
        .chain(mandatory_probe_ids().iter().copied())
    {
        if seen.insert(probe_id) {
            merged.push(probe_id.to_string());
        }
    }
    merged
}

/// Validate that the observed probes match the required probe set exactly.
pub fn validate_required_probes_exact(
    required_probe_ids: &[String],
    observed_probe_ids: &[String],
) -> Result<()> {
    if required_probe_ids.len() != observed_probe_ids.len() {
        return Err(DcqError::FailClosed(
            "required certified probe set mismatch",
        ));
    }
    let required: HashSet<&str> = required_probe_ids
        .iter()
        .map(std::string::String::as_str)
        .collect();
    let observed: HashSet<&str> = observed_probe_ids
        .iter()
        .map(std::string::String::as_str)
        .collect();
    if required != observed {
        return Err(DcqError::FailClosed(
            "required certified probe set mismatch",
        ));
    }
    Ok(())
}

/// Validate required kernel boot params against a Linux kernel cmdline string.
pub fn validate_boot_params_required(
    boot_params_required: &Map<String, Value>,
    cmdline: &str,
) -> Result<()> {
    let mut observed = HashMap::new();
    for token in cmdline.split_whitespace() {
        if let Some((key, value)) = token.split_once('=') {
            observed.insert(key.to_string(), value.to_string());
        } else {
            observed.insert(token.to_string(), String::new());
        }
    }
    for (key, expected_value) in boot_params_required {
        let Some(expected) = expected_value.as_str() else {
            return Err(DcqError::InvalidFormat(
                "boot_params_required",
                "values must be strings",
            ));
        };
        let Some(observed_value) = observed.get(key) else {
            return Err(DcqError::FailClosed("required boot parameter missing"));
        };
        if !expected.is_empty() && observed_value != expected {
            return Err(DcqError::FailClosed("required boot parameter mismatch"));
        }
    }
    Ok(())
}

/// Validate that forbidden userspace environment variables are unset/empty.
pub fn validate_userspace_env_forbidden_snapshot(
    userspace_env_forbidden: &[String],
    env_snapshot: &HashMap<String, String>,
) -> Result<()> {
    if forbidden_userspace_env_reason_details(userspace_env_forbidden, env_snapshot).is_empty() {
        return Ok(());
    }
    Err(DcqError::FailClosed(
        "forbidden userspace environment variable set",
    ))
}

fn normalize_env_reason_detail(name: &str) -> String {
    let mut detail = String::with_capacity(name.len().max(1));
    for ch in name.chars() {
        if ch.is_ascii_alphanumeric() {
            detail.push(ch.to_ascii_uppercase());
        } else {
            detail.push('_');
        }
    }
    if detail.is_empty() {
        "UNKNOWN".to_string()
    } else {
        detail
    }
}

fn forbidden_userspace_env_reason_details(
    userspace_env_forbidden: &[String],
    env_snapshot: &HashMap<String, String>,
) -> Vec<String> {
    let mut details = Vec::new();
    for name in userspace_env_forbidden {
        let Some(value) = env_snapshot.get(name) else {
            continue;
        };
        if value.trim().is_empty() {
            continue;
        }
        details.push(normalize_env_reason_detail(name));
    }
    details
}

/// Validate shared-vCPU cgroup controller and placement requirements.
pub fn validate_shared_vcpu_cgroup_requirements(
    shared_vcpu_profile: bool,
    cpu_controller_available: bool,
    cgroup_v2_path: Option<&str>,
    cpu_max_value: Option<&str>,
    cpu_weight_value: Option<&str>,
) -> Result<()> {
    if !shared_vcpu_profile {
        return Ok(());
    }
    if !cpu_controller_available {
        return Err(DcqError::FailClosed(
            "shared-vCPU certified profile requires cgroup v2 cpu controller availability",
        ));
    }
    if !is_dedicated_cgroup_subtree(cgroup_v2_path) {
        return Err(DcqError::FailClosed(
            "shared-vCPU certified profile requires dedicated cgroup v2 subtree placement",
        ));
    }
    if !cpu_max_is_explicit(cpu_max_value) {
        return Err(DcqError::FailClosed(
            "shared-vCPU certified profile requires explicit cpu.max quota and period",
        ));
    }
    if !cpu_weight_is_maximum(cpu_weight_value) {
        return Err(DcqError::FailClosed(
            "shared-vCPU certified profile requires maximum cpu.weight",
        ));
    }
    Ok(())
}

fn is_dedicated_cgroup_subtree(cgroup_v2_path: Option<&str>) -> bool {
    let Some(path) = cgroup_v2_path.map(str::trim) else {
        return false;
    };
    !path.is_empty() && path != "/"
}

fn cpu_max_is_explicit(cpu_max_value: Option<&str>) -> bool {
    let Some(raw) = cpu_max_value.map(str::trim) else {
        return false;
    };
    let mut parts = raw.split_whitespace();
    let Some(max_quota) = parts.next() else {
        return false;
    };
    let Some(period) = parts.next() else {
        return false;
    };
    if parts.next().is_some() {
        return false;
    }
    if max_quota.eq_ignore_ascii_case("max") {
        return false;
    }
    let Ok(max_quota) = max_quota.parse::<u64>() else {
        return false;
    };
    let Ok(period) = period.parse::<u64>() else {
        return false;
    };
    max_quota > 0 && period > 0
}

fn cpu_weight_is_maximum(cpu_weight_value: Option<&str>) -> bool {
    cpu_weight_value
        .map(str::trim)
        .and_then(|value| value.parse::<u64>().ok())
        == Some(10_000)
}

/// Evaluate certified IRQ-isolation drift probe outcomes.
#[doc(hidden)]
pub fn evaluate_irq_isolation_probe_reasons(
    host_class_shared_vcpu: bool,
    isolated_cpu_mask_present: bool,
    irqbalance_active: bool,
    irq_affinity_on_isolated_cpu: bool,
    kthread_on_isolated_cpu: bool,
) -> Vec<NotCertifiedReasonCode> {
    if host_class_shared_vcpu || !isolated_cpu_mask_present {
        return Vec::new();
    }

    let mut reasons = Vec::new();
    if irqbalance_active {
        reasons.push(NotCertifiedReasonCode::Irqbalance);
    }
    if irq_affinity_on_isolated_cpu {
        reasons.push(NotCertifiedReasonCode::IrqAffinity);
    }
    if kthread_on_isolated_cpu {
        reasons.push(NotCertifiedReasonCode::KthreadOnIsocpu);
    }
    reasons
}

fn profile_os_is_windows(profile: &StorageProfile) -> bool {
    profile
        .raw
        .get("os")
        .and_then(Value::as_object)
        .and_then(|os| os.get("family"))
        .and_then(Value::as_str)
        == Some("windows")
}

fn profile_os_is_linux(profile: &StorageProfile) -> bool {
    profile
        .raw
        .get("os")
        .and_then(Value::as_object)
        .and_then(|os| os.get("family"))
        .and_then(Value::as_str)
        == Some("linux")
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct CertifiedRuntimeClass {
    host_class_bare_metal: bool,
    host_class_shared_vcpu: bool,
    os_is_windows: bool,
    os_is_linux: bool,
}

fn resolve_certified_runtime_class(profile: &StorageProfile) -> CertifiedRuntimeClass {
    CertifiedRuntimeClass {
        host_class_bare_metal: profile.host_class.as_deref() == Some("bare_metal"),
        host_class_shared_vcpu: profile.host_class.as_deref() == Some("shared_vcpu"),
        os_is_windows: profile_os_is_windows(profile),
        os_is_linux: profile_os_is_linux(profile),
    }
}

fn defaults_u64(
    defaults: &Map<String, Value>,
    key: &'static str,
    default_value: u64,
) -> Result<u64> {
    match defaults.get(key) {
        None => Ok(default_value),
        Some(value) => value
            .as_u64()
            .ok_or(DcqError::InvalidFormat(key, "must be unsigned integer")),
    }
}

fn defaults_u32(
    defaults: &Map<String, Value>,
    key: &'static str,
    default_value: u32,
) -> Result<u32> {
    match defaults.get(key) {
        None => Ok(default_value),
        Some(value) => {
            let parsed = value
                .as_u64()
                .ok_or(DcqError::InvalidFormat(key, "must be unsigned integer"))?;
            if parsed > u32::MAX as u64 {
                return Err(DcqError::InvalidFormat(key, "must fit in u32"));
            }
            Ok(parsed as u32)
        }
    }
}

fn defaults_bool(
    defaults: &Map<String, Value>,
    key: &'static str,
    default_value: bool,
) -> Result<bool> {
    match defaults.get(key) {
        None => Ok(default_value),
        Some(value) => value
            .as_bool()
            .ok_or(DcqError::InvalidFormat(key, "must be boolean")),
    }
}

fn defaults_u64_array(defaults: &Map<String, Value>, key: &'static str) -> Result<Vec<u64>> {
    let Some(value) = defaults.get(key) else {
        return Ok(Vec::new());
    };
    let Some(array) = value.as_array() else {
        return Err(DcqError::InvalidFormat(key, "must be array"));
    };
    let mut out = Vec::with_capacity(array.len());
    for candidate in array {
        let Some(parsed) = candidate.as_u64() else {
            return Err(DcqError::InvalidFormat(
                key,
                "array entries must be unsigned integers",
            ));
        };
        out.push(parsed);
    }
    Ok(out)
}

fn defaults_u32_array(defaults: &Map<String, Value>, key: &'static str) -> Result<Vec<u32>> {
    let Some(value) = defaults.get(key) else {
        return Ok(Vec::new());
    };
    let Some(array) = value.as_array() else {
        return Err(DcqError::InvalidFormat(key, "must be array"));
    };
    let mut out = Vec::with_capacity(array.len());
    for candidate in array {
        let Some(parsed) = candidate.as_u64() else {
            return Err(DcqError::InvalidFormat(
                key,
                "array entries must be unsigned integers",
            ));
        };
        if parsed > u32::MAX as u64 {
            return Err(DcqError::InvalidFormat(
                key,
                "array entries must fit in u32",
            ));
        }
        out.push(parsed as u32);
    }
    Ok(out)
}

fn validate_certified_timer_slack_policy(
    defaults: &Map<String, Value>,
    runtime_class: CertifiedRuntimeClass,
) -> Result<()> {
    let timer_slack_ns = defaults_u64(defaults, "timer_slack_ns", CERTIFIED_LINUX_TIMER_SLACK_NS)?;
    if timer_slack_ns == 0 {
        return Err(DcqError::FailClosed(
            "timer_slack_ns must be > 0 in certified profiles",
        ));
    }
    if runtime_class.os_is_linux && timer_slack_ns != CERTIFIED_LINUX_TIMER_SLACK_NS {
        return Err(DcqError::FailClosed(
            "certified Linux profiles require timer_slack_ns=1",
        ));
    }
    Ok(())
}

fn validate_certified_barrier_backend_policy(
    defaults: &Map<String, Value>,
    runtime_class: CertifiedRuntimeClass,
) -> Result<()> {
    let barrier_backend = defaults
        .get("barrier_backend")
        .and_then(Value::as_str)
        .ok_or(DcqError::FailClosed(
            "certified profiles must specify barrier_backend",
        ))?;
    match barrier_backend {
        "syscall" => Ok(()),
        "io_uring" => {
            if runtime_class.os_is_windows || runtime_class.host_class_shared_vcpu {
                return Err(DcqError::FailClosed(
                    "shared-vCPU and Windows certified profiles require barrier_backend=syscall",
                ));
            }
            if !runtime_class.os_is_linux {
                return Err(DcqError::FailClosed(
                    "barrier_backend=io_uring is permitted only on Linux certified profiles",
                ));
            }
            Ok(())
        }
        _ => Err(DcqError::FailClosed(
            "barrier_backend must be one of: syscall, io_uring",
        )),
    }
}

fn validate_certified_normalize_into_segment_policy(
    defaults: &Map<String, Value>,
    runtime_class: CertifiedRuntimeClass,
) -> Result<()> {
    let normalize_into_segment = defaults_bool(defaults, "normalize_into_segment", false)?;
    if runtime_class.host_class_bare_metal && !normalize_into_segment {
        return Err(DcqError::FailClosed(
            "certified bare-metal profiles require normalize_into_segment=true",
        ));
    }
    if runtime_class.host_class_shared_vcpu && !normalize_into_segment {
        return Err(DcqError::FailClosed(
            "certified shared-vcpu profiles require normalize_into_segment=true for DBN surfaces",
        ));
    }

    let dbn_micro_kernel_required = defaults_bool(defaults, "dbn_micro_kernel_required", true)?;
    if !dbn_micro_kernel_required {
        return Err(DcqError::FailClosed(
            "certified profiles require DBN micro-kernel policy enablement",
        ));
    }
    let dbn_no_alloc_emission_required =
        defaults_bool(defaults, "dbn_no_alloc_emission_required", true)?;
    if !dbn_no_alloc_emission_required {
        return Err(DcqError::FailClosed(
            "certified profiles require bounded no-allocation DBN normalization emission policy",
        ));
    }
    Ok(())
}

