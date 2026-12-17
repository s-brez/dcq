const CERT_RUNTIME_DRIFT_RECHECK_SECONDS: u64 = 30;
const CERTIFIED_LINUX_TIMER_SLACK_NS: u64 = 1;
const REQUIRED_CERT_ARTIFACTS_BASE: &[&str] = &[
    "cert_state.json",
    "cert_claim_scope.json",
    "cert_claims_allowed.json",
    "dcq_env_signature.json",
    "dcq_preflight_checklist.json",
    "dcq_probe_results.json",
    "dcq_tuning_lock.json",
    "tuning_plan.json",
    "tuning_report.json",
    "tuning_surface_schema.json",
    "tuning_plan_digest.json",
    "gate_pack_version.json",
    "profiles_file_digest.json",
    "cert_profile_digest.json",
    "ceiling_gap_summary.json",
    "ceiling_gap_bundle_v2.jsonl",
    "offered_rate_ts.json",
    "achieved_rate_ts.json",
    "vm_writeback_ts.jsonl",
    "histogram_meta.json",
    "histogram_raw.hdr",
    "histogram_co.hdr",
    "generator_jitter_histogram.hdr",
    "benchmark_stability.json",
];
const REQUIRED_CERT_ARTIFACTS_IO_URING: &[&str] = &["io_uring_taskwork_summary.json"];

#[cfg(target_os = "linux")]
struct CpuDmaLatencyRequest {
    requested_latency_us: u32,
    file: fs::File,
}

#[cfg(target_os = "linux")]
static CPU_DMA_LATENCY_REQUEST: OnceLock<Mutex<Option<CpuDmaLatencyRequest>>> = OnceLock::new();

/// Cert evaluation output.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CertEvaluation {
    /// Effective cert state.
    pub cert_state: CertState,
    /// Effective claim scope.
    pub cert_claim_scope: CertClaimScope,
    /// Claims-allowed gate.
    pub dcq_cert_claims_allowed: bool,
    /// Reason codes.
    pub reasons: Vec<String>,
}

/// Inputs for cert-state evaluation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CertEvaluationInput {
    /// Whether all certification gates passed.
    pub all_gates_passed: bool,
    /// Existing failure reasons.
    pub reasons: Vec<NotCertifiedReasonCode>,
    /// Number of DCQ-enabled partitions.
    pub dcq_enabled_partitions: usize,
    /// Windows OS family.
    pub os_is_windows: bool,
    /// WSL2 environment.
    pub is_wsl2: bool,
    /// Durable ack attestation validity.
    pub durable_ack_attestation_valid: bool,
    /// Dual-DC archival gate.
    pub dual_dc_archival_ready: bool,
    /// Replay eligibility index gate.
    pub replay_index_ready: bool,
    /// Windows crash coverage gate.
    pub windows_crash_coverage_ready: bool,
    /// Shared-vCPU certified profile in use.
    pub shared_vcpu_profile: bool,
    /// CPU scheduler/pressure signals unavailable.
    pub cpu_signals_unavailable: bool,
    /// Optional operator claim-scope override string.
    pub claim_scope_override: Option<String>,
}

/// Load profiles file from disk.
pub fn load_storage_profiles_file(path: &Path) -> Result<StorageProfilesFile> {
    validate_storage_profiles_filename(path)?;
    parse_storage_profiles(&fs::read_to_string(path)?)
}

/// Validate profile bytes before persistence using the runtime reader's schema.
pub fn parse_storage_profiles(raw: &str) -> Result<StorageProfilesFile> {
    let mut parsed: StorageProfilesFile = serde_json::from_str(raw)
        .map_err(|_| DcqError::InvalidBinary("dcq storage profiles json"))?;
    let cert_version = parsed.cert_version.clone();
    for profile in &mut parsed.profiles {
        profile.cert_version = Some(cert_version.clone());
        validate_storage_profile_schema(profile)?;
    }
    Ok(parsed)
}

fn validate_storage_profile_schema(profile: &StorageProfile) -> Result<()> {
    if profile.cert_profile_id.trim().is_empty() {
        return Err(DcqError::FailClosed(
            "profile cert_profile_id must be non-empty",
        ));
    }
    validate_profile_claim_metadata(profile)?;
    if profile.write_profiles_allowed.is_empty() {
        return Err(DcqError::FailClosed(
            "profile write_profiles_allowed must be non-empty",
        ));
    }
    if profile
        .write_profiles_allowed
        .iter()
        .any(|profile_name| profile_name.trim().is_empty())
    {
        return Err(DcqError::FailClosed(
            "profile write_profiles_allowed contains empty entry",
        ));
    }
    validate_write_profiles_allowed(&profile.write_profiles_allowed)?;

    let os = profile
        .raw
        .get("os")
        .and_then(Value::as_object)
        .ok_or(DcqError::FailClosed("profile os object is required"))?;
    require_non_empty_string_field(os, "family", "profile os.family must be non-empty")?;
    require_non_empty_string_field(os, "version", "profile os.version must be non-empty")?;

    let filesystem = profile
        .raw
        .get("filesystem")
        .and_then(Value::as_object)
        .ok_or(DcqError::FailClosed(
            "profile filesystem object is required",
        ))?;
    require_non_empty_string_field(
        filesystem,
        "type",
        "profile filesystem.type must be non-empty",
    )?;
    require_string_array_or_null_field(
        filesystem,
        "features_required",
        "profile filesystem.features_required must be string array or null",
    )?;
    require_string_array_field(
        filesystem,
        "mount_options_required",
        "profile filesystem.mount_options_required must be string array",
    )?;
    require_string_array_field(
        filesystem,
        "mount_options_forbidden",
        "profile filesystem.mount_options_forbidden must be string array",
    )?;

    let storage = profile
        .raw
        .get("storage")
        .and_then(Value::as_object)
        .ok_or(DcqError::FailClosed("profile storage object is required"))?;
    require_non_empty_string_field(storage, "class", "profile storage.class must be non-empty")?;

    let cpu = profile
        .raw
        .get("cpu")
        .and_then(Value::as_object)
        .ok_or(DcqError::FailClosed("profile cpu object is required"))?;
    if cpu
        .get("requires_crc32c")
        .and_then(Value::as_bool)
        .is_none()
    {
        return Err(DcqError::FailClosed(
            "profile cpu.requires_crc32c must be boolean",
        ));
    }

    let crc32c = profile
        .raw
        .get("crc32c_throughput_gbps_min")
        .and_then(Value::as_object)
        .ok_or(DcqError::FailClosed(
            "profile crc32c_throughput_gbps_min object is required",
        ))?;
    for key in ["tiny", "small", "medium", "large"] {
        let value = crc32c.get(key).and_then(|value| {
            value
                .as_f64()
                .or_else(|| value.as_u64().map(|raw| raw as f64))
        });
        if value.is_none() {
            return Err(DcqError::FailClosed(
                "profile crc32c_throughput_gbps_min entries must be numeric",
            ));
        }
    }

    let barrier_thresholds = profile
        .raw
        .get("barrier_thresholds")
        .and_then(Value::as_object)
        .ok_or(DcqError::FailClosed(
            "profile barrier_thresholds object is required",
        ))?;
    for key in ["sync_p99_us_max", "commit_cycle_p99_us_max"] {
        let value = barrier_thresholds.get(key).and_then(|value| {
            value
                .as_f64()
                .or_else(|| value.as_u64().map(|raw| raw as f64))
        });
        if value.is_none() {
            return Err(DcqError::FailClosed(
                "profile barrier_thresholds entries must be numeric",
            ));
        }
    }

    if profile
        .raw
        .get("performance_gates")
        .and_then(Value::as_object)
        .is_none()
    {
        return Err(DcqError::FailClosed(
            "profile performance_gates object is required",
        ));
    }

    let mmap_shared_async = profile
        .raw
        .get("mmap_shared_async")
        .and_then(Value::as_object)
        .ok_or(DcqError::FailClosed(
            "profile mmap_shared_async object is required",
        ))?;
    require_non_empty_string_field(
        mmap_shared_async,
        "pretouch_policy",
        "profile mmap_shared_async.pretouch_policy must be non-empty",
    )?;
    let pretouch_modes = require_string_array_field(
        mmap_shared_async,
        "pretouch_modes_allowed",
        "profile mmap_shared_async.pretouch_modes_allowed must be non-empty string array",
    )?;
    if pretouch_modes.is_empty() {
        return Err(DcqError::FailClosed(
            "profile mmap_shared_async.pretouch_modes_allowed must be non-empty string array",
        ));
    }

    validate_storage_layout_schema(profile)?;
    let _ = parse_nvme_power_policy_required(profile)?;
    let _ = parse_cpu_latency_policy_required(profile)?;
    Ok(())
}

fn validate_profile_claim_metadata(profile: &StorageProfile) -> Result<()> {
    if !profile_cert_version_at_least(profile, 22) {
        return Ok(());
    }

    let claim_scope = profile
        .raw
        .get("cert_claim_scope")
        .and_then(Value::as_str)
        .filter(|value| !value.trim().is_empty())
        .ok_or(DcqError::FailClosed(
            "profile cert_claim_scope must be non-empty for cert_version >= v22",
        ))?;
    if parse_cert_claim_scope(claim_scope).is_none() {
        return Err(DcqError::FailClosed(
            "profile cert_claim_scope must be a supported claim scope",
        ));
    }
    require_non_empty_string_field(
        &profile.raw,
        "provider_scope",
        "profile provider_scope must be non-empty for cert_version >= v22",
    )?;
    require_non_empty_string_field(
        &profile.raw,
        "storage_mutability_scope",
        "profile storage_mutability_scope must be non-empty for cert_version >= v22",
    )?;
    require_non_empty_string_field(
        &profile.raw,
        "operator_rationale",
        "profile operator_rationale must be non-empty for cert_version >= v22",
    )?;

    let performance_certified = profile
        .raw
        .get("performance_certified")
        .and_then(Value::as_bool)
        .ok_or(DcqError::FailClosed(
            "profile performance_certified must be boolean for cert_version >= v22",
        ))?;
    let correctness_minima_enforced = profile
        .raw
        .get("correctness_minima_enforced")
        .and_then(Value::as_bool)
        .ok_or(DcqError::FailClosed(
            "profile correctness_minima_enforced must be boolean for cert_version >= v22",
        ))?;
    if !correctness_minima_enforced {
        return Err(DcqError::FailClosed(
            "profile correctness_minima_enforced must be true for cert_version >= v22",
        ));
    }
    require_string_array_field(
        &profile.raw,
        "known_omissions",
        "profile known_omissions must be string array for cert_version >= v22",
    )?;
    if !performance_certified && claim_scope == "performance" {
        return Err(DcqError::FailClosed(
            "profile performance claim scope requires performance_certified=true",
        ));
    }
    Ok(())
}

fn profile_cert_version_at_least(profile: &StorageProfile, minimum: u64) -> bool {
    profile
        .cert_version
        .as_deref()
        .and_then(|version| version.strip_prefix('v'))
        .and_then(|version| version.parse::<u64>().ok())
        .is_some_and(|version| version >= minimum)
}

fn parse_nvme_power_policy_required(profile: &StorageProfile) -> Result<Option<u64>> {
    let Some(policy) = profile.raw.get("nvme_power_policy_required") else {
        return Ok(None);
    };
    let policy = policy.as_object().ok_or(DcqError::InvalidFormat(
        "nvme_power_policy_required",
        "must be object",
    ))?;
    let max_latency_us =
        policy
            .get("max_latency_us")
            .and_then(Value::as_u64)
            .ok_or(DcqError::InvalidFormat(
                "nvme_power_policy_required.max_latency_us",
                "must be unsigned integer",
            ))?;
    if policy
        .get("policy_hint")
        .and_then(Value::as_str)
        .is_none_or(|value| value.trim().is_empty())
    {
        return Err(DcqError::InvalidFormat(
            "nvme_power_policy_required.policy_hint",
            "must be non-empty string",
        ));
    }
    Ok(Some(max_latency_us))
}

fn parse_cpu_latency_policy_required(profile: &StorageProfile) -> Result<Option<(String, u32)>> {
    let Some(policy) = profile.raw.get("cpu_latency_policy_required") else {
        return Ok(None);
    };
    let policy = policy.as_object().ok_or(DcqError::InvalidFormat(
        "cpu_latency_policy_required",
        "must be object",
    ))?;
    let governor_required = policy
        .get("governor_required")
        .and_then(Value::as_str)
        .ok_or(DcqError::InvalidFormat(
            "cpu_latency_policy_required.governor_required",
            "must be string",
        ))?
        .trim()
        .to_string();
    if governor_required.is_empty() {
        return Err(DcqError::InvalidFormat(
            "cpu_latency_policy_required.governor_required",
            "must be non-empty string",
        ));
    }
    let pm_qos_cpu_dma_latency_us_max = policy
        .get("pm_qos_cpu_dma_latency_us_max")
        .and_then(Value::as_u64)
        .ok_or(DcqError::InvalidFormat(
            "cpu_latency_policy_required.pm_qos_cpu_dma_latency_us_max",
            "must be unsigned integer",
        ))?;
    let pm_qos_cpu_dma_latency_us_max =
        u32::try_from(pm_qos_cpu_dma_latency_us_max).map_err(|_| {
            DcqError::InvalidFormat(
                "cpu_latency_policy_required.pm_qos_cpu_dma_latency_us_max",
                "must fit in u32",
            )
        })?;
    if policy
        .get("policy_hint")
        .and_then(Value::as_str)
        .is_none_or(|value| value.trim().is_empty())
    {
        return Err(DcqError::InvalidFormat(
            "cpu_latency_policy_required.policy_hint",
            "must be non-empty string",
        ));
    }
    Ok(Some((governor_required, pm_qos_cpu_dma_latency_us_max)))
}

fn nvme_power_policy_satisfied(
    max_latency_us: u64,
    observed_default_ps_max_latency_us: Option<u64>,
) -> bool {
    observed_default_ps_max_latency_us.is_some_and(|observed| observed <= max_latency_us)
}

fn cpu_latency_policy_satisfied(
    governor_required: &str,
    observed_governors: &[String],
    pm_qos_requested_latency_us: Option<u32>,
) -> bool {
    if observed_governors.is_empty() {
        return false;
    }
    if observed_governors
        .iter()
        .any(|governor| governor != governor_required)
    {
        return false;
    }
    pm_qos_requested_latency_us.is_some()
}

fn require_non_empty_string_field(
    object: &Map<String, Value>,
    key: &'static str,
    reason: &'static str,
) -> Result<()> {
    if object
        .get(key)
        .and_then(Value::as_str)
        .is_some_and(|value| !value.trim().is_empty())
    {
        return Ok(());
    }
    Err(DcqError::FailClosed(reason))
}

fn require_string_array_field<'a>(
    object: &'a Map<String, Value>,
    key: &'static str,
    reason: &'static str,
) -> Result<&'a Vec<Value>> {
    let values = object
        .get(key)
        .and_then(Value::as_array)
        .ok_or(DcqError::FailClosed(reason))?;
    if values
        .iter()
        .any(|value| value.as_str().is_none_or(|item| item.trim().is_empty()))
    {
        return Err(DcqError::FailClosed(reason));
    }
    Ok(values)
}

fn require_string_array_or_null_field(
    object: &Map<String, Value>,
    key: &'static str,
    reason: &'static str,
) -> Result<()> {
    let Some(value) = object.get(key) else {
        return Ok(());
    };
    match value {
        Value::Null => Ok(()),
        Value::Array(values) => {
            if values
                .iter()
                .any(|entry| entry.as_str().is_none_or(|item| item.trim().is_empty()))
            {
                return Err(DcqError::FailClosed(reason));
            }
            Ok(())
        }
        _ => Err(DcqError::FailClosed(reason)),
    }
}

fn validate_storage_layout_schema(profile: &StorageProfile) -> Result<()> {
    let layout = profile
        .raw
        .get("storage_layout")
        .and_then(Value::as_object)
        .ok_or(DcqError::FailClosed(
            "profile storage_layout object is required",
        ))?;
    if layout
        .get("requires_distinct_filesystems")
        .and_then(Value::as_bool)
        .is_none()
    {
        return Err(DcqError::FailClosed(
            "profile storage_layout.requires_distinct_filesystems must be boolean",
        ));
    }
    let tier_groups =
        layout
            .get("tier_groups")
            .and_then(Value::as_array)
            .ok_or(DcqError::FailClosed(
                "profile storage_layout.tier_groups must be array",
            ))?;
    if tier_groups.is_empty() {
        return Err(DcqError::FailClosed(
            "profile storage_layout.tier_groups must include raw/candidate/quarantine exactly once",
        ));
    }

    let mut seen_raw = 0u8;
    let mut seen_base = 0u8;
    let mut seen_quarantine = 0u8;
    for group in tier_groups {
        let group_object = group.as_object().ok_or(DcqError::FailClosed(
            "profile storage_layout.tier_groups entries must be objects",
        ))?;
        require_non_empty_string_field(
            group_object,
            "filesystem_role",
            "profile storage_layout.tier_groups[].filesystem_role must be non-empty",
        )?;
        let tiers = require_string_array_field(
            group_object,
            "tiers",
            "profile storage_layout.tier_groups[].tiers must be non-empty string array",
        )?;
        if tiers.is_empty() {
            return Err(DcqError::FailClosed(
                "profile storage_layout.tier_groups[].tiers must be non-empty string array",
            ));
        }

        for tier in tiers {
            match tier.as_str().expect("validated non-empty string tier") {
                "raw" => seen_raw = seen_raw.saturating_add(1),
                "candidate" => seen_base = seen_base.saturating_add(1),
                "quarantine" => seen_quarantine = seen_quarantine.saturating_add(1),
                _ => {
                    return Err(DcqError::FailClosed(
                        "profile storage_layout.tier_groups contains unsupported tier",
                    ));
                }
            }
        }
    }

    if seen_raw != 1 || seen_base != 1 || seen_quarantine != 1 {
        return Err(DcqError::FailClosed(
            "profile storage_layout.tier_groups must include raw/candidate/quarantine exactly once",
        ));
    }
    Ok(())
}

/// Load all certified storage profile files from one directory.
///
/// Only files named `dcq_storage_profiles.v*.json` are loaded.
pub fn load_storage_profiles_files_from_dir(
    dir: &Path,
) -> Result<Vec<(PathBuf, StorageProfilesFile)>> {
    let mut files = Vec::new();
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let path = entry.path();
        if path.extension().and_then(|ext| ext.to_str()) != Some("json") {
            continue;
        }
        let Some(name) = path.file_name().and_then(|name| name.to_str()) else {
            continue;
        };
        if !name.starts_with("dcq_storage_profiles.v") {
            continue;
        }
        let parsed = load_storage_profiles_file(&path)?;
        files.push((path, parsed));
    }
    if files.is_empty() {
        return Err(DcqError::FailClosed(
            "no dcq_storage_profiles.v*.json files found",
        ));
    }
    files.sort_by(|(left, _), (right, _)| left.cmp(right));
    Ok(files)
}

/// Select one profile by id, failing on missing/duplicate.
pub fn select_storage_profile<'a>(
    profiles: &'a StorageProfilesFile,
    cert_profile_id: &str,
) -> Result<&'a StorageProfile> {
    let mut matches = profiles
        .profiles
        .iter()
        .filter(|profile| profile.cert_profile_id == cert_profile_id);
    let Some(first) = matches.next() else {
        return Err(DcqError::FailClosed(
            "cert_profile_id not found in profiles file",
        ));
    };
    if matches.next().is_some() {
        return Err(DcqError::FailClosed("cert_profile_id is not unique"));
    }
    Ok(first)
}

/// Select one profile by id across `dcq_storage_profiles.v*.json` files.
///
/// Fails closed when no file contains the id or when multiple files contain it.
pub fn select_storage_profile_across_files(
    profiles_by_file: &[(PathBuf, StorageProfilesFile)],
    cert_profile_id: &str,
) -> Result<(PathBuf, StorageProfile)> {
    let mut selected: Option<(PathBuf, StorageProfile)> = None;
    for (path, file) in profiles_by_file {
        for profile in &file.profiles {
            if profile.cert_profile_id != cert_profile_id {
                continue;
            }
            if selected.is_some() {
                return Err(DcqError::FailClosed(
                    "cert_profile_id matched multiple profiles files",
                ));
            }
            selected = Some((path.clone(), profile.clone()));
        }
    }
    selected.ok_or(DcqError::FailClosed(
        "cert_profile_id not found in profiles files",
    ))
}

/// Require explicit target_cpu in profile.
pub fn require_profile_target_cpu(profile: &StorageProfile) -> Result<&str> {
    let Some(target_cpu) = profile.target_cpu.as_deref() else {
        return Err(DcqError::FailClosed("profile target_cpu is required"));
    };
    if target_cpu.trim().is_empty() {
        return Err(DcqError::FailClosed("profile target_cpu cannot be empty"));
    }
    Ok(target_cpu)
}

/// SHA-256 digest of the profiles file bytes.
pub fn profiles_file_digest_sha256(path: &Path) -> Result<String> {
    let bytes = fs::read(path)?;
    Ok(format!("{:x}", Sha256::digest(bytes)))
}

/// SHA-256 digest of selected profile using canonical JSON.
pub fn cert_profile_digest_sha256(profile: &StorageProfile) -> Result<String> {
    let value =
        serde_json::to_value(profile).map_err(|_| DcqError::InvalidBinary("profile json"))?;
    let canonical = canonicalize_json(&value);
    let bytes = serde_json::to_vec(&canonical)
        .map_err(|_| DcqError::InvalidBinary("profile json encode"))?;
    Ok(format!("{:x}", Sha256::digest(bytes)))
}

/// Validate runtime build tag against selected cert profile id.
pub fn validate_build_tag(cert_profile_id: &str, build_tag: Option<&str>) -> Result<()> {
    let Some(build_tag) = build_tag else {
        return Err(DcqError::FailClosed("DCQ_BUILD_TAG is required"));
    };
    if build_tag != cert_profile_id {
        return Err(DcqError::FailClosed(
            "DCQ_BUILD_TAG must match selected cert_profile_id",
        ));
    }
    Ok(())
}

fn parse_lto_enabled(build_lto: &str) -> bool {
    matches!(
        build_lto.trim().to_ascii_lowercase().as_str(),
        "1" | "true" | "yes" | "on" | "thin" | "fat"
    )
}

/// Validate certified-build specialization metadata against selected profile.
///
/// This gate is intentionally strict for certified runs: build metadata must
/// prove profile pinning and specialized codegen (`target-cpu`, `panic=abort`,
/// and LTO enabled).
pub fn validate_certified_build_specialization(
    cert_profile_id: &str,
    profile: &StorageProfile,
    build_tag: Option<&str>,
    build_target_cpu: Option<&str>,
    build_panic_strategy: Option<&str>,
    build_lto: Option<&str>,
) -> Result<()> {
    validate_certified_compiled_profile_class(profile)?;
    validate_build_tag(cert_profile_id, build_tag)?;
    let required_target_cpu = require_profile_target_cpu(profile)?;
    let observed_target_cpu =
        build_target_cpu.ok_or(DcqError::FailClosed("DCQ_BUILD_TARGET_CPU is required"))?;
    if observed_target_cpu.trim() != required_target_cpu {
        return Err(DcqError::FailClosed(
            "DCQ_BUILD_TARGET_CPU must match selected profile target_cpu",
        ));
    }

    let build_panic_strategy =
        build_panic_strategy.ok_or(DcqError::FailClosed("DCQ_BUILD_PANIC_STRATEGY is required"))?;
    if build_panic_strategy.trim() != "abort" || !cfg!(panic = "abort") {
        return Err(DcqError::FailClosed(
            "certified builds require panic=abort specialization",
        ));
    }

    let build_lto = build_lto.ok_or(DcqError::FailClosed("DCQ_BUILD_LTO is required"))?;
    if !parse_lto_enabled(build_lto) {
        return Err(DcqError::FailClosed(
            "certified builds require LTO specialization",
        ));
    }

    Ok(())
}

/// Detect WSL2 using /proc/version and standard env markers.
pub fn detect_wsl2_environment() -> bool {
    let proc_version = fs::read_to_string("/proc/version").unwrap_or_default();
    let proc_version_lower = proc_version.to_ascii_lowercase();
    let env_markers = env::var("WSL_INTEROP").is_ok() || env::var("WSL_DISTRO_NAME").is_ok();
    proc_version_lower.contains("microsoft") || env_markers
}

/// Check whether a path is under `/mnt` (WSL host-mount path).
pub fn is_path_under_wsl_mnt(path: &Path) -> bool {
    use std::path::Component;
    let mut parts = path.components();
    matches!(
        (parts.next(), parts.next()),
        (Some(Component::RootDir), Some(Component::Normal(dir)))
            if dir.eq_ignore_ascii_case("mnt")
    )
}

/// Resolve cert claim scope.
pub fn resolve_cert_claim_scope(
    os_is_windows: bool,
    override_value: Option<&str>,
) -> Result<CertClaimScope> {
    if os_is_windows {
        return Ok(CertClaimScope::CorrectnessOnly);
    }
    match override_value {
        None => Ok(CertClaimScope::Performance),
        Some(value) => parse_cert_claim_scope(value)
            .ok_or(DcqError::FailClosed("invalid cert_claim_scope override")),
    }
}

pub(crate) fn parse_cert_state_label(value: &str) -> Option<&'static str> {
    match value {
        "certified" => Some("certified"),
        "degraded" => Some("degraded"),
        "non_certified" => Some("non_certified"),
        _ => None,
    }
}

pub(crate) fn parse_cert_claim_scope(value: &str) -> Option<CertClaimScope> {
    match value {
        "alpha_burnin_correctness_only" => Some(CertClaimScope::AlphaBurninCorrectnessOnly),
        "correctness_only" => Some(CertClaimScope::CorrectnessOnly),
        "performance" => Some(CertClaimScope::Performance),
        _ => None,
    }
}

fn normalize_artifact_id(file_name: &str) -> String {
    let base = file_name
        .strip_suffix(".json")
        .or_else(|| file_name.strip_suffix(".jsonl"))
        .or_else(|| file_name.strip_suffix(".hdr"))
        .or_else(|| file_name.strip_suffix(".tar.zst"))
        .unwrap_or(file_name);
    base.chars()
        .map(|ch| if ch.is_ascii_alphanumeric() { ch } else { '_' })
        .collect()
}

/// Required certification artifact file names for one runtime/backend context.
pub fn required_cert_artifact_filenames(barrier_backend: Option<&str>) -> Vec<&'static str> {
    let mut files = REQUIRED_CERT_ARTIFACTS_BASE.to_vec();
    if barrier_backend == Some("io_uring") {
        files.extend_from_slice(REQUIRED_CERT_ARTIFACTS_IO_URING);
    }
    files
}

/// Validate required certification artifacts exist in `run_dir`.
pub fn validate_required_cert_artifacts(
    run_dir: &Path,
    barrier_backend: Option<&str>,
) -> Result<Vec<NotCertifiedReasonCode>> {
    validate_required_cert_artifacts_with_profile(run_dir, barrier_backend, None, None)
}

/// Validate required certification artifacts exist in `run_dir` using optional
/// selected cert-profile thresholds for benchmark fail-closed gates.
pub fn validate_required_cert_artifacts_with_profile(
    run_dir: &Path,
    barrier_backend: Option<&str>,
    cert_profile: Option<&StorageProfile>,
    transport_capability_manifest: Option<&TransportCapabilityManifest>,
) -> Result<Vec<NotCertifiedReasonCode>> {
    let mut reasons = Vec::new();
    validate_required_metric_family_catalog()?;
    for file_name in required_cert_artifact_filenames(barrier_backend) {
        if !run_dir.join(file_name).exists() {
            reasons.push(NotCertifiedReasonCode::ArtifactMissing {
                artifact_id: normalize_artifact_id(file_name),
            });
        }
    }
    validate_required_cert_artifact_schemas(run_dir, cert_profile, &mut reasons);
    validate_transport_negotiation_tuple_artifact(
        run_dir,
        transport_capability_manifest,
        &mut reasons,
    );
    validate_perf_cpu_evidence_artifacts(run_dir, &mut reasons);
    validate_benchmark_protocol_artifacts(run_dir, cert_profile, &mut reasons);
    Ok(reasons)
}
