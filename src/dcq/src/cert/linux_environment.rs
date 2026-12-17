#[cfg(target_os = "linux")]
#[derive(Debug, Clone)]
struct MountInfo {
    id: u64,
    device_pair: String,
    mount_point: PathBuf,
    fs_type: String,
    source: String,
    mount_options: HashSet<String>,
    super_options: HashSet<String>,
}

#[cfg(target_os = "linux")]
fn validate_linux_cert_environment(
    paths: &[&Path],
    profile: Option<&StorageProfile>,
    reasons: &mut Vec<NotCertifiedReasonCode>,
) -> Result<()> {
    if paths.is_empty() {
        push_reason_once(
            reasons,
            NotCertifiedReasonCode::Env {
                detail: "NO_DCQ_PATHS".to_string(),
            },
        );
        return Ok(());
    }

    let mounts = parse_linux_mountinfo()?;
    validate_storage_keys_linux(paths, reasons);
    let shared_profile = profile.filter(|p| {
        p.cert_profile_id == crate::storage::selected().map_or("", |v| v.profile_id)
            && p.cert_version.as_deref() == Some("v23")
    });
    if let Some(profile) = shared_profile {
        for path in paths {
            if shared_root::observe(path, profile).is_err() {
                push_reason_once(
                    reasons,
                    NotCertifiedReasonCode::ProbeUnavailable {
                        probe_id: crate::storage::policy()?.probe_id.to_owned(),
                    },
                );
            }
        }
    } else {
        validate_flush_fua_linux(paths, &mounts, reasons);
        validate_mount_options_linux(paths, &mounts, profile, reasons);
    }
    validate_timer_slack_linux(profile, reasons);
    validate_ext4_features_linux(paths, &mounts, profile, reasons);
    validate_io_uring_effective_flags_linux(profile, reasons);
    validate_block_layer_params_linux(paths, &mounts, profile, reasons);
    validate_distinct_filesystems_linux(paths, profile, reasons);
    validate_sysctl_profile_linux(profile, reasons);
    validate_sysfs_profile_linux(profile, reasons);
    validate_boot_params_linux(profile, reasons);
    validate_userspace_env_linux(profile, reasons);
    validate_nvme_power_policy_linux(profile, reasons);
    validate_cpu_latency_policy_linux(profile, reasons);
    validate_shared_vcpu_cgroup_linux(profile, reasons);
    validate_irq_isolation_linux(profile, reasons);
    Ok(())
}

#[cfg(target_os = "linux")]
fn parse_linux_mountinfo() -> Result<Vec<MountInfo>> {
    let raw = fs::read_to_string("/proc/self/mountinfo")?;
    parse_linux_mountinfo_text(&raw)
}

#[cfg(target_os = "linux")]
fn parse_linux_mountinfo_text(raw: &str) -> Result<Vec<MountInfo>> {
    let mut mounts = Vec::new();
    for line in raw.lines() {
        let Some((left, right)) = line.split_once(" - ") else {
            continue;
        };
        let left_fields: Vec<&str> = left.split_whitespace().collect();
        let right_fields: Vec<&str> = right.split_whitespace().collect();
        if left_fields.len() < 6 || right_fields.len() < 3 {
            continue;
        }
        let mount_point = decode_mountinfo_path(left_fields[4]);
        let Ok(id) = left_fields[0].parse() else {
            continue;
        };
        mounts.push(MountInfo {
            id,
            device_pair: left_fields[2].to_owned(),
            mount_point,
            fs_type: right_fields[0].to_string(),
            source: right_fields[1].to_string(),
            mount_options: parse_option_set(left_fields[5]),
            super_options: parse_option_set(right_fields[2]),
        });
    }
    if mounts.is_empty() {
        return Err(DcqError::InvalidBinary(
            "mountinfo parse produced no mounts",
        ));
    }
    mounts.sort_by_key(|mount| mount.mount_point.as_os_str().len());
    Ok(mounts)
}

#[cfg(target_os = "linux")]
fn decode_mountinfo_path(raw: &str) -> PathBuf {
    let mut out = Vec::with_capacity(raw.len());
    let bytes = raw.as_bytes();
    let mut cursor = 0usize;
    while cursor < bytes.len() {
        if bytes[cursor] == b'\\' && cursor + 3 < bytes.len() {
            let oct = &raw[cursor + 1..cursor + 4];
            if oct
                .as_bytes()
                .iter()
                .all(|byte| *byte >= b'0' && *byte <= b'7')
            {
                if let Ok(value) = u8::from_str_radix(oct, 8) {
                    out.push(value);
                    cursor += 4;
                    continue;
                }
            }
        }
        out.push(bytes[cursor]);
        cursor += 1;
    }
    PathBuf::from(String::from_utf8_lossy(&out).to_string())
}

#[cfg(target_os = "linux")]
fn parse_option_set(raw: &str) -> HashSet<String> {
    raw.split(',')
        .filter(|value| !value.trim().is_empty())
        .map(|value| value.trim().to_string())
        .collect()
}

#[cfg(target_os = "linux")]
fn find_mount_for_path<'a>(mounts: &'a [MountInfo], path: &Path) -> Option<&'a MountInfo> {
    let canonical = fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    mounts
        .iter()
        .filter(|mount| canonical.starts_with(&mount.mount_point))
        .max_by_key(|mount| mount.mount_point.as_os_str().len())
}

#[cfg(target_os = "linux")]
fn validate_storage_keys_linux(paths: &[&Path], reasons: &mut Vec<NotCertifiedReasonCode>) {
    for path in paths {
        if crate::LinuxStorageQueue::for_path(path).is_err() {
            push_reason_once(reasons, NotCertifiedReasonCode::StorageKeyAmbiguous);
        }
    }
}

#[cfg(target_os = "linux")]
fn block_device_from_mount_source(source: &str) -> Option<String> {
    if !source.starts_with("/dev/") {
        return None;
    }
    let name = source.rsplit('/').next()?.to_string();
    if PathBuf::from(format!("/sys/block/{name}")).exists() {
        return Some(name);
    }

    if let Some(stripped) = strip_partition_suffix(&name) {
        if PathBuf::from(format!("/sys/block/{stripped}")).exists() {
            return Some(stripped);
        }
    }

    None
}

#[cfg(target_os = "linux")]
fn strip_partition_suffix(name: &str) -> Option<String> {
    if let Some(idx) = name.rfind('p') {
        if name[idx + 1..].bytes().all(|byte| byte.is_ascii_digit()) {
            return Some(name[..idx].to_string());
        }
    }
    let trimmed = name.trim_end_matches(|ch: char| ch.is_ascii_digit());
    if trimmed.len() < name.len() && !trimmed.is_empty() {
        return Some(trimmed.to_string());
    }
    None
}

#[cfg(target_os = "linux")]
#[derive(Debug, Clone)]
struct BlockLayerCandidates {
    block_scheduler_candidates: HashSet<String>,
    rq_affinity_candidates: HashSet<String>,
    nr_requests_candidates: HashSet<String>,
}

#[cfg(target_os = "linux")]
#[derive(Debug, Clone)]
struct BlockLayerObservedParams {
    scheduler: String,
    rq_affinity: String,
    nr_requests: String,
}

#[cfg(target_os = "linux")]
fn validate_block_layer_params_linux(
    paths: &[&Path],
    mounts: &[MountInfo],
    profile: Option<&StorageProfile>,
    reasons: &mut Vec<NotCertifiedReasonCode>,
) {
    let candidates = match parse_block_layer_candidates(profile) {
        Ok(Some(candidates)) => candidates,
        Ok(None) => return,
        Err(_) => {
            push_reason_once(reasons, NotCertifiedReasonCode::ConfigOverride);
            return;
        }
    };

    for path in paths {
        let Some(mount) = find_mount_for_path(mounts, path) else {
            push_reason_once(
                reasons,
                NotCertifiedReasonCode::Env {
                    detail: "BLOCK_LAYER_PARAMS_UNAVAILABLE".to_string(),
                },
            );
            continue;
        };
        let Some(block_device) = block_device_from_mount_source(&mount.source) else {
            push_reason_once(
                reasons,
                NotCertifiedReasonCode::Env {
                    detail: "BLOCK_LAYER_PARAMS_UNAVAILABLE".to_string(),
                },
            );
            continue;
        };
        let observed = match read_block_layer_observed_params_linux(&block_device) {
            Ok(observed) => observed,
            Err(_) => {
                push_reason_once(
                    reasons,
                    NotCertifiedReasonCode::Env {
                        detail: "BLOCK_LAYER_PARAMS_UNAVAILABLE".to_string(),
                    },
                );
                continue;
            }
        };
        if !block_layer_params_match_candidates(&observed, &candidates) {
            push_reason_once(
                reasons,
                NotCertifiedReasonCode::Env {
                    detail: "BLOCK_LAYER_PARAMS_MISMATCH".to_string(),
                },
            );
        }
    }
}

#[cfg(target_os = "linux")]
fn parse_block_layer_candidates(
    profile: Option<&StorageProfile>,
) -> Result<Option<BlockLayerCandidates>> {
    let Some(profile) = profile else {
        return Ok(None);
    };
    let Some(block_layer) = profile.raw.get("block_layer") else {
        return Ok(None);
    };
    let block_layer = block_layer
        .as_object()
        .ok_or(DcqError::InvalidFormat("block_layer", "must be object"))?;
    let block_scheduler_candidates =
        parse_block_layer_candidate_set(block_layer, "block_scheduler_candidates")?;
    let rq_affinity_candidates =
        parse_block_layer_candidate_set(block_layer, "rq_affinity_candidates")?;
    let nr_requests_candidates =
        parse_block_layer_candidate_set(block_layer, "nr_requests_candidates")?;

    Ok(Some(BlockLayerCandidates {
        block_scheduler_candidates,
        rq_affinity_candidates,
        nr_requests_candidates,
    }))
}

#[cfg(target_os = "linux")]
fn parse_block_layer_candidate_set(
    block_layer: &Map<String, Value>,
    key: &'static str,
) -> Result<HashSet<String>> {
    let values = block_layer
        .get(key)
        .and_then(Value::as_array)
        .ok_or(DcqError::InvalidFormat(
            "block_layer",
            "candidate arrays are required",
        ))?;
    if values.is_empty() {
        return Err(DcqError::InvalidFormat(
            "block_layer",
            "candidate arrays must be non-empty",
        ));
    }

    let mut out = HashSet::with_capacity(values.len());
    for value in values {
        let Some(normalized) = block_layer_value_as_string(value) else {
            return Err(DcqError::InvalidFormat(
                "block_layer",
                "candidate values must be non-empty strings or integers",
            ));
        };
        out.insert(normalized);
    }
    Ok(out)
}

#[cfg(target_os = "linux")]
fn block_layer_value_as_string(value: &Value) -> Option<String> {
    if let Some(raw) = value.as_str() {
        let normalized = raw.trim();
        if normalized.is_empty() {
            return None;
        }
        return Some(normalized.to_string());
    }
    if let Some(number) = value.as_i64() {
        return Some(number.to_string());
    }
    if let Some(number) = value.as_u64() {
        return Some(number.to_string());
    }
    None
}

#[cfg(target_os = "linux")]
fn read_block_layer_observed_params_linux(block_device: &str) -> Result<BlockLayerObservedParams> {
    let scheduler_raw = fs::read_to_string(format!("/sys/block/{block_device}/queue/scheduler"))?;
    let scheduler = parse_active_block_scheduler_linux(&scheduler_raw).ok_or(
        DcqError::InvalidFormat("queue/scheduler", "missing active scheduler token"),
    )?;
    let rq_affinity = fs::read_to_string(format!("/sys/block/{block_device}/queue/rq_affinity"))?
        .trim()
        .to_string();
    if rq_affinity.is_empty() {
        return Err(DcqError::InvalidFormat(
            "queue/rq_affinity",
            "must be non-empty",
        ));
    }
    let nr_requests = fs::read_to_string(format!("/sys/block/{block_device}/queue/nr_requests"))?
        .trim()
        .to_string();
    if nr_requests.is_empty() {
        return Err(DcqError::InvalidFormat(
            "queue/nr_requests",
            "must be non-empty",
        ));
    }
    Ok(BlockLayerObservedParams {
        scheduler,
        rq_affinity,
        nr_requests,
    })
}

#[cfg(target_os = "linux")]
fn parse_active_block_scheduler_linux(raw: &str) -> Option<String> {
    for token in raw.split_whitespace() {
        if token.starts_with('[') && token.ends_with(']') && token.len() > 2 {
            return Some(token[1..token.len() - 1].to_string());
        }
    }
    raw.split_whitespace().next().map(ToString::to_string)
}

#[cfg(target_os = "linux")]
fn block_layer_params_match_candidates(
    observed: &BlockLayerObservedParams,
    candidates: &BlockLayerCandidates,
) -> bool {
    candidates
        .block_scheduler_candidates
        .contains(observed.scheduler.as_str())
        && candidates
            .rq_affinity_candidates
            .contains(observed.rq_affinity.as_str())
        && candidates
            .nr_requests_candidates
            .contains(observed.nr_requests.as_str())
}

#[cfg(target_os = "linux")]
fn validate_flush_fua_linux(
    paths: &[&Path],
    mounts: &[MountInfo],
    reasons: &mut Vec<NotCertifiedReasonCode>,
) {
    for path in paths {
        let Some(mount) = find_mount_for_path(mounts, path) else {
            push_reason_once(reasons, NotCertifiedReasonCode::StorageKeyAmbiguous);
            continue;
        };
        let Some(block_device) = block_device_from_mount_source(&mount.source) else {
            push_reason_once(reasons, NotCertifiedReasonCode::StorageKeyAmbiguous);
            continue;
        };

        let write_cache_path = format!("/sys/block/{block_device}/queue/write_cache");
        let Ok(write_cache) = fs::read_to_string(&write_cache_path) else {
            push_reason_once(
                reasons,
                NotCertifiedReasonCode::ProbeUnavailable {
                    probe_id: "write_cache".to_string(),
                },
            );
            continue;
        };

        let fua = fs::read_to_string(format!("/sys/block/{block_device}/queue/fua"))
            .ok()
            .map(|value| value.trim().to_string());
        let flush = fs::read_to_string(format!("/sys/block/{block_device}/queue/flush"))
            .ok()
            .map(|value| value.trim().to_string());

        if fua.is_none() && flush.is_none() {
            push_reason_once(
                reasons,
                NotCertifiedReasonCode::Env {
                    detail: "FLUSH_FUA_INDICATORS_MISSING".to_string(),
                },
            );
            continue;
        }

        let write_back_enabled = write_cache.to_ascii_lowercase().contains("write back");
        let fua_available = fua.as_deref() == Some("1");
        let flush_available = flush.as_deref() == Some("1");
        if write_back_enabled && !fua_available && !flush_available {
            push_reason_once(
                reasons,
                NotCertifiedReasonCode::Env {
                    detail: "FLUSH_FUA_UNAVAILABLE".to_string(),
                },
            );
        }
    }
}

#[cfg(target_os = "linux")]
fn validate_timer_slack_linux(
    profile: Option<&StorageProfile>,
    reasons: &mut Vec<NotCertifiedReasonCode>,
) {
    let expected = if profile.is_some_and(profile_os_is_linux) {
        CERTIFIED_LINUX_TIMER_SLACK_NS
    } else {
        profile
            .and_then(|profile| profile.defaults.get("timer_slack_ns"))
            .and_then(Value::as_u64)
            .unwrap_or(CERTIFIED_LINUX_TIMER_SLACK_NS)
    };

    if prctl::set_timerslack(expected).is_err() {
        push_reason_once(
            reasons,
            NotCertifiedReasonCode::Env {
                detail: "TIMER_SLACK_SET_FAILED".to_string(),
            },
        );
        return;
    }

    let observed = fs::read_to_string("/proc/self/timerslack_ns")
        .ok()
        .and_then(|value| value.trim().parse::<u64>().ok());
    if observed != Some(expected) {
        push_reason_once(
            reasons,
            NotCertifiedReasonCode::Env {
                detail: "TIMER_SLACK_MISMATCH".to_string(),
            },
        );
    }
}

#[cfg(target_os = "linux")]
fn validate_mount_options_linux(
    paths: &[&Path],
    mounts: &[MountInfo],
    profile: Option<&StorageProfile>,
    reasons: &mut Vec<NotCertifiedReasonCode>,
) {
    let required = profile_mount_required_options(profile);
    let forbidden = profile_mount_forbidden_options(profile);

    for path in paths {
        let Some(mount) = find_mount_for_path(mounts, path) else {
            push_reason_once(
                reasons,
                NotCertifiedReasonCode::Env {
                    detail: "MOUNTINFO_MISSING".to_string(),
                },
            );
            continue;
        };

        if mount.fs_type != "ext4" {
            push_reason_once(
                reasons,
                NotCertifiedReasonCode::Env {
                    detail: "FILESYSTEM_TYPE_UNCERTIFIED".to_string(),
                },
            );
            continue;
        }

        let options = mount
            .mount_options
            .union(&mount.super_options)
            .map(std::clone::Clone::clone)
            .collect::<HashSet<_>>();

        for req in &required {
            if req == "nodiratime" && options.contains("noatime") {
                continue;
            }
            if !options.contains(req) {
                push_mount_option_reason(req, reasons);
                break;
            }
        }

        if options.contains("barrier=0") {
            push_reason_once(reasons, NotCertifiedReasonCode::Ext4Barrier);
        }

        for forbidden_option in &forbidden {
            if options.contains(forbidden_option) {
                push_forbidden_mount_option_reason(forbidden_option, reasons);
                break;
            }
        }
    }
}

#[cfg(target_os = "linux")]
fn push_mount_option_reason(option: &str, reasons: &mut Vec<NotCertifiedReasonCode>) {
    match option {
        "max_batch_time=0" => {
            push_reason_once(reasons, NotCertifiedReasonCode::Ext4MaxBatchTime);
        }
        "min_batch_time=0" => {
            push_reason_once(reasons, NotCertifiedReasonCode::Ext4MinBatchTime);
        }
        value if value.starts_with("journal_ioprio=") => {
            push_reason_once(reasons, NotCertifiedReasonCode::Ext4JournalIoprio);
        }
        "data=ordered" => {
            push_reason_once(reasons, NotCertifiedReasonCode::Ext4DataMode);
        }
        "journal_async_commit" => {
            push_reason_once(reasons, NotCertifiedReasonCode::Ext4JournalChecksum);
        }
        _ => {
            push_reason_once(
                reasons,
                NotCertifiedReasonCode::Env {
                    detail: "MOUNT_OPTIONS_INVALID".to_string(),
                },
            );
        }
    }
}

#[cfg(target_os = "linux")]
fn push_forbidden_mount_option_reason(option: &str, reasons: &mut Vec<NotCertifiedReasonCode>) {
    match option {
        "nobarrier" => push_reason_once(reasons, NotCertifiedReasonCode::Ext4Barrier),
        "data=writeback" => push_reason_once(reasons, NotCertifiedReasonCode::Ext4DataMode),
        _ => push_reason_once(
            reasons,
            NotCertifiedReasonCode::Env {
                detail: "MOUNT_OPTIONS_INVALID".to_string(),
            },
        ),
    }
}

#[cfg(target_os = "linux")]
fn validate_ext4_features_linux(
    paths: &[&Path],
    mounts: &[MountInfo],
    profile: Option<&StorageProfile>,
    reasons: &mut Vec<NotCertifiedReasonCode>,
) {
    let required_features = profile_ext4_required_features(profile);
    if required_features.is_empty() {
        return;
    }

    for path in paths {
        let Some(mount) = find_mount_for_path(mounts, path) else {
            continue;
        };
        if mount.fs_type != "ext4" {
            continue;
        }
        let Some(features) = ext4_features_from_tune2fs(&mount.source, reasons) else {
            continue;
        };

        if required_features.contains("fast_commit") && !features.contains("fast_commit") {
            push_reason_once(reasons, NotCertifiedReasonCode::Ext4FastCommitDisabled);
        }
        if !features.contains("metadata_csum") && !features.contains("journal_checksum") {
            push_reason_once(reasons, NotCertifiedReasonCode::Ext4JournalChecksum);
        }
    }
}

#[cfg(target_os = "linux")]
fn profile_ext4_required_features(profile: Option<&StorageProfile>) -> HashSet<String> {
    profile
        .and_then(|profile| profile.raw.get("filesystem"))
        .and_then(Value::as_object)
        .and_then(|filesystem| filesystem.get("features_required"))
        .and_then(Value::as_array)
        .map(|features| {
            features
                .iter()
                .filter_map(Value::as_str)
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_else(|| ["fast_commit"].into_iter().map(str::to_string).collect())
}

#[cfg(target_os = "linux")]
fn ext4_features_from_tune2fs(
    mount_source: &str,
    reasons: &mut Vec<NotCertifiedReasonCode>,
) -> Option<HashSet<String>> {
    if !mount_source.starts_with("/dev/") {
        push_reason_once(
            reasons,
            NotCertifiedReasonCode::ProbeUnavailable {
                probe_id: "ext4_features".to_string(),
            },
        );
        return None;
    }
    let output = match Command::new("tune2fs").arg("-l").arg(mount_source).output() {
        Ok(output) => output,
        Err(_) => {
            push_reason_once(
                reasons,
                NotCertifiedReasonCode::ProbeUnavailable {
                    probe_id: "ext4_features".to_string(),
                },
            );
            return None;
        }
    };
    if !output.status.success() {
        push_reason_once(
            reasons,
            NotCertifiedReasonCode::ProbeUnavailable {
                probe_id: "ext4_features".to_string(),
            },
        );
        return None;
    }
    let text = String::from_utf8_lossy(&output.stdout);
    let Some(features_line) = text
        .lines()
        .find(|line| line.trim_start().starts_with("Filesystem features:"))
    else {
        push_reason_once(
            reasons,
            NotCertifiedReasonCode::ProbeUnavailable {
                probe_id: "ext4_features".to_string(),
            },
        );
        return None;
    };
    let (_, raw_features) = features_line.split_once(':')?;
    Some(
        raw_features
            .split_whitespace()
            .map(str::to_string)
            .collect(),
    )
}

#[cfg(target_os = "linux")]
fn validate_io_uring_effective_flags_linux(
    profile: Option<&StorageProfile>,
    reasons: &mut Vec<NotCertifiedReasonCode>,
) {
    if profile_barrier_backend(profile) != Some("io_uring") {
        return;
    }
    let sqpoll_cpu = profile_background_agents_sqpoll_cpu(profile);
    if sqpoll_cpu.is_none() {
        push_reason_once(
            reasons,
            NotCertifiedReasonCode::Env {
                detail: "IORING_SQPOLL_CPU_AFFINITY".to_string(),
            },
        );
    }
    let sqpoll_cpu = sqpoll_cpu.unwrap_or(0);

    let required_mask = profile_io_uring_flag_mask(profile, "io_uring_flags_required").unwrap_or(
        linux_raw_sys::io_uring::IORING_SETUP_SQPOLL
            | linux_raw_sys::io_uring::IORING_SETUP_SINGLE_ISSUER
            | linux_raw_sys::io_uring::IORING_SETUP_COOP_TASKRUN
            | linux_raw_sys::io_uring::IORING_SETUP_SQ_AFF,
    );
    let optional_mask = profile_io_uring_flag_mask(profile, "io_uring_flags_optional").unwrap_or(0);

    let effective_flags =
        match probe_io_uring_effective_flags(required_mask | optional_mask, sqpoll_cpu) {
            Ok(effective) => effective,
            Err(err) if err.raw_os_error() == Some(nix::libc::EINVAL) && optional_mask != 0 => {
                match probe_io_uring_effective_flags(required_mask, sqpoll_cpu) {
                    Ok(effective) => effective,
                    Err(_) => {
                        push_reason_once(
                            reasons,
                            NotCertifiedReasonCode::ProbeUnavailable {
                                probe_id: "io_uring_effective_flags".to_string(),
                            },
                        );
                        return;
                    }
                }
            }
            Err(_) => {
                push_reason_once(
                    reasons,
                    NotCertifiedReasonCode::ProbeUnavailable {
                        probe_id: "io_uring_effective_flags".to_string(),
                    },
                );
                return;
            }
        };

    if (effective_flags & required_mask) != required_mask {
        push_reason_once(
            reasons,
            NotCertifiedReasonCode::Env {
                detail: "IORING_REQUIRED_FLAGS_MISSING".to_string(),
            },
        );
        return;
    }
    if optional_mask != 0 && (effective_flags & optional_mask) != optional_mask {
        push_reason_once(reasons, NotCertifiedReasonCode::IoringOptionalFlagMissing);
    }

    match probe_io_uring_required_capabilities(required_mask, sqpoll_cpu) {
        Ok(capabilities) => {
            if !io_uring_required_capabilities_satisfied(capabilities) {
                push_reason_once(
                    reasons,
                    NotCertifiedReasonCode::Env {
                        detail: "IORING_REQUIRED_CAPABILITIES_MISSING".to_string(),
                    },
                );
            }
        }
        Err(_) => {
            push_reason_once(
                reasons,
                NotCertifiedReasonCode::ProbeUnavailable {
                    probe_id: "io_uring_required_capabilities".to_string(),
                },
            );
        }
    }
}

#[cfg(target_os = "linux")]
fn profile_barrier_backend(profile: Option<&StorageProfile>) -> Option<&str> {
    profile
        .and_then(|profile| profile.raw.get("defaults"))
        .and_then(Value::as_object)
        .and_then(|defaults| defaults.get("barrier_backend"))
        .and_then(Value::as_str)
}

#[cfg(target_os = "linux")]
fn profile_background_agents_sqpoll_cpu(profile: Option<&StorageProfile>) -> Option<u32> {
    profile
        .and_then(|profile| profile.raw.get("cpu_affinity"))
        .and_then(Value::as_object)
        .and_then(|affinity| affinity.get("background_agents_cpu_set"))
        .and_then(Value::as_str)
        .and_then(|cpus| parse_cpu_list(cpus).into_iter().min())
}

#[cfg(target_os = "linux")]
fn profile_io_uring_flag_mask(profile: Option<&StorageProfile>, key: &str) -> Option<u32> {
    let values = profile
        .and_then(|profile| profile.raw.get(key))
        .and_then(Value::as_array)?;
    let mut mask = 0u32;
    for value in values.iter().filter_map(Value::as_str) {
        mask |= io_uring_flag_from_name(value)?;
    }
    Some(mask)
}
