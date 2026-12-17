#[cfg(target_os = "linux")]
fn io_uring_flag_from_name(name: &str) -> Option<u32> {
    match name {
        "IORING_SETUP_SQPOLL" => Some(linux_raw_sys::io_uring::IORING_SETUP_SQPOLL),
        "IORING_SETUP_SQ_AFF" => Some(linux_raw_sys::io_uring::IORING_SETUP_SQ_AFF),
        "IORING_SETUP_SINGLE_ISSUER" => Some(linux_raw_sys::io_uring::IORING_SETUP_SINGLE_ISSUER),
        "IORING_SETUP_COOP_TASKRUN" => Some(linux_raw_sys::io_uring::IORING_SETUP_COOP_TASKRUN),
        "IORING_SETUP_DEFER_TASKRUN" => Some(linux_raw_sys::io_uring::IORING_SETUP_DEFER_TASKRUN),
        _ => None,
    }
}

#[cfg(target_os = "linux")]
#[allow(unsafe_code)]
fn probe_io_uring_effective_flags(
    requested_flags: u32,
    sqpoll_cpu: u32,
) -> std::result::Result<u32, std::io::Error> {
    // SAFETY: zero-initialized `io_uring_params` is a valid input baseline for
    // `io_uring_setup(2)` before filling selected fields.
    let mut params: linux_raw_sys::io_uring::io_uring_params = unsafe { std::mem::zeroed() };
    params.flags = requested_flags;
    params.sq_thread_idle = 2_000;
    params.sq_thread_cpu = sqpoll_cpu;
    // SAFETY: syscall arguments match io_uring_setup(2) ABI.
    let fd = unsafe {
        nix::libc::syscall(
            nix::libc::SYS_io_uring_setup as nix::libc::c_long,
            8_u32,
            &mut params as *mut linux_raw_sys::io_uring::io_uring_params,
        ) as i32
    };
    if fd < 0 {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: `fd` was returned by io_uring_setup syscall.
    let _ = unsafe { nix::libc::close(fd) };
    Ok(params.flags)
}

#[cfg(target_os = "linux")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct IoUringRequiredCapabilities {
    fixed_file_registration_supported: bool,
    fixed_file_update_supported: bool,
    sync_file_range_opcode_supported: bool,
    fsync_opcode_supported: bool,
}

#[cfg(target_os = "linux")]
fn io_uring_required_capabilities_satisfied(capabilities: IoUringRequiredCapabilities) -> bool {
    capabilities.fixed_file_registration_supported
        && capabilities.fixed_file_update_supported
        && capabilities.sync_file_range_opcode_supported
        && capabilities.fsync_opcode_supported
}

#[cfg(target_os = "linux")]
fn probe_io_uring_required_capabilities(
    required_mask: u32,
    sqpoll_cpu: u32,
) -> std::result::Result<IoUringRequiredCapabilities, std::io::Error> {
    use io_uring::{cqueue, opcode, squeue, IoUring, Probe};

    let mut builder = IoUring::<squeue::Entry, cqueue::Entry>::builder();
    if (required_mask & linux_raw_sys::io_uring::IORING_SETUP_SQPOLL) != 0 {
        builder.setup_sqpoll(2_000).setup_sqpoll_cpu(sqpoll_cpu);
    }
    if (required_mask & linux_raw_sys::io_uring::IORING_SETUP_SINGLE_ISSUER) != 0 {
        builder.setup_single_issuer();
    }
    if (required_mask & linux_raw_sys::io_uring::IORING_SETUP_COOP_TASKRUN) != 0 {
        builder.setup_coop_taskrun();
    }
    if (required_mask & linux_raw_sys::io_uring::IORING_SETUP_DEFER_TASKRUN) != 0 {
        builder.setup_defer_taskrun();
    }
    let ring = builder.build(8)?;

    let mut probe = Probe::new();
    ring.submitter().register_probe(&mut probe)?;
    let sync_file_range_opcode_supported = probe.is_supported(opcode::SyncFileRange::CODE);
    let fsync_opcode_supported = probe.is_supported(opcode::Fsync::CODE);

    let sentinel_file = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open("/dev/null")?;
    let fixed_file_registration_supported = ring
        .submitter()
        .register_files(&[sentinel_file.as_raw_fd()])
        .is_ok();
    let fixed_file_update_supported = if fixed_file_registration_supported {
        ring.submitter()
            .register_files_update(0, &[sentinel_file.as_raw_fd()])
            .map(|updated| updated == 1)
            .unwrap_or(false)
    } else {
        false
    };

    Ok(IoUringRequiredCapabilities {
        fixed_file_registration_supported,
        fixed_file_update_supported,
        sync_file_range_opcode_supported,
        fsync_opcode_supported,
    })
}

#[cfg(target_os = "linux")]
fn profile_mount_required_options(profile: Option<&StorageProfile>) -> HashSet<String> {
    profile
        .and_then(|profile| profile.raw.get("filesystem"))
        .and_then(Value::as_object)
        .and_then(|filesystem| filesystem.get("mount_options_required"))
        .and_then(Value::as_array)
        .map(|options| {
            options
                .iter()
                .filter_map(Value::as_str)
                .map(|value| value.to_string())
                .collect()
        })
        .unwrap_or_else(|| {
            [
                "noatime",
                "nodiratime",
                "data=ordered",
                "journal_async_commit",
                "journal_ioprio=0",
                "max_batch_time=0",
                "min_batch_time=0",
            ]
            .into_iter()
            .map(str::to_string)
            .collect()
        })
}

#[cfg(target_os = "linux")]
fn profile_mount_forbidden_options(profile: Option<&StorageProfile>) -> HashSet<String> {
    profile
        .and_then(|profile| profile.raw.get("filesystem"))
        .and_then(Value::as_object)
        .and_then(|filesystem| filesystem.get("mount_options_forbidden"))
        .and_then(Value::as_array)
        .map(|options| {
            options
                .iter()
                .filter_map(Value::as_str)
                .map(|value| value.to_string())
                .collect()
        })
        .unwrap_or_else(|| {
            ["discard", "nobarrier", "data=writeback"]
                .into_iter()
                .map(str::to_string)
                .collect()
        })
}

#[cfg(target_os = "linux")]
fn validate_distinct_filesystems_linux(
    paths: &[&Path],
    profile: Option<&StorageProfile>,
    reasons: &mut Vec<NotCertifiedReasonCode>,
) {
    use std::os::unix::fs::MetadataExt;

    let (requires_distinct_raw_candidate, quarantine_may_differ) =
        profile_storage_layout_policy(profile);
    if paths.len() < 2 {
        if requires_distinct_raw_candidate {
            push_reason_once(
                reasons,
                NotCertifiedReasonCode::Env {
                    detail: "DISTINCT_FILESYSTEMS_REQUIRED".to_string(),
                },
            );
        }
        return;
    }

    let Ok(raw_meta) = fs::metadata(paths[0]) else {
        push_reason_once(reasons, NotCertifiedReasonCode::StorageKeyAmbiguous);
        return;
    };
    let Ok(base_meta) = fs::metadata(paths[1]) else {
        push_reason_once(reasons, NotCertifiedReasonCode::StorageKeyAmbiguous);
        return;
    };

    if requires_distinct_raw_candidate && raw_meta.dev() == base_meta.dev() {
        push_reason_once(
            reasons,
            NotCertifiedReasonCode::Env {
                detail: "DISTINCT_FILESYSTEMS_REQUIRED".to_string(),
            },
        );
    }

    if paths.len() >= 3 && !quarantine_may_differ {
        let Ok(quarantine_meta) = fs::metadata(paths[2]) else {
            push_reason_once(reasons, NotCertifiedReasonCode::StorageKeyAmbiguous);
            return;
        };
        if quarantine_meta.dev() != base_meta.dev() {
            push_reason_once(
                reasons,
                NotCertifiedReasonCode::Env {
                    detail: "QUARANTINE_BASE_FILESYSTEM_REQUIRED".to_string(),
                },
            );
        }
    }
}

pub(crate) fn profile_storage_layout_policy(profile: Option<&StorageProfile>) -> (bool, bool) {
    let Some(layout) = profile
        .and_then(|profile| profile.raw.get("storage_layout"))
        .and_then(Value::as_object)
    else {
        return (false, false);
    };
    let requires_distinct_raw_candidate = layout
        .get("requires_distinct_filesystems")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let Some(groups) = layout.get("tier_groups").and_then(Value::as_array) else {
        return (requires_distinct_raw_candidate, false);
    };

    let mut base_group = None;
    let mut quarantine_group = None;
    for (idx, group) in groups.iter().enumerate() {
        let Some(tiers) = group.get("tiers").and_then(Value::as_array) else {
            continue;
        };
        for tier in tiers {
            match tier.as_str() {
                Some("candidate") => base_group = Some(idx),
                Some("quarantine") => quarantine_group = Some(idx),
                _ => {}
            }
        }
    }

    let quarantine_may_differ = match (base_group, quarantine_group) {
        (Some(base), Some(quarantine)) => base != quarantine,
        _ => false,
    };
    (requires_distinct_raw_candidate, quarantine_may_differ)
}

#[cfg(target_os = "linux")]
fn validate_sysctl_profile_linux(
    profile: Option<&StorageProfile>,
    reasons: &mut Vec<NotCertifiedReasonCode>,
) {
    let Some(required) = profile
        .and_then(|profile| profile.raw.get("sysctl_required"))
        .and_then(Value::as_object)
    else {
        return;
    };

    for (key, expected) in required {
        let path = format!("/proc/sys/{}", key.replace('.', "/"));
        let Ok(observed) = fs::read_to_string(path) else {
            push_reason_once(reasons, classify_sysctl_mismatch_reason(key));
            continue;
        };
        if is_dirty_ratio_sysctl_key(key) {
            if observed.trim() != "0" {
                push_reason_once(reasons, NotCertifiedReasonCode::VmDirtyRatioConflict);
            }
            continue;
        }
        if observed.trim() != value_as_string(expected) {
            push_reason_once(reasons, classify_sysctl_mismatch_reason(key));
        }
    }
}

#[cfg(target_os = "linux")]
fn validate_sysfs_profile_linux(
    profile: Option<&StorageProfile>,
    reasons: &mut Vec<NotCertifiedReasonCode>,
) {
    let Some(required) = profile
        .and_then(|profile| profile.raw.get("sysfs_required"))
        .and_then(Value::as_object)
    else {
        return;
    };

    for (path, expected) in required {
        let Ok(observed) = fs::read_to_string(path) else {
            push_sysfs_mismatch_reasons(path, expected, None, reasons);
            continue;
        };
        if observed.trim() != value_as_string(expected) {
            push_sysfs_mismatch_reasons(path, expected, Some(observed.trim()), reasons);
        }
    }
}

#[cfg(target_os = "linux")]
fn validate_boot_params_linux(
    profile: Option<&StorageProfile>,
    reasons: &mut Vec<NotCertifiedReasonCode>,
) {
    let Some(required) = profile
        .and_then(|profile| profile.raw.get("boot_params_required"))
        .and_then(Value::as_object)
    else {
        return;
    };
    let cmdline = match fs::read_to_string("/proc/cmdline") {
        Ok(cmdline) => cmdline,
        Err(_) => {
            push_reason_once(
                reasons,
                NotCertifiedReasonCode::Env {
                    detail: "BOOT_PARAMS_UNAVAILABLE".to_string(),
                },
            );
            return;
        }
    };
    if validate_boot_params_required(required, &cmdline).is_err() {
        push_reason_once(
            reasons,
            NotCertifiedReasonCode::Env {
                detail: "BOOT_PARAMS_MISMATCH".to_string(),
            },
        );
    }
}

#[cfg(target_os = "linux")]
fn validate_userspace_env_linux(
    profile: Option<&StorageProfile>,
    reasons: &mut Vec<NotCertifiedReasonCode>,
) {
    let Some(raw) = profile
        .and_then(|profile| profile.raw.get("userspace_env_forbidden"))
        .and_then(Value::as_array)
    else {
        return;
    };
    let mut forbidden = Vec::with_capacity(raw.len());
    for value in raw {
        let Some(name) = value.as_str() else {
            push_reason_once(reasons, NotCertifiedReasonCode::ConfigOverride);
            return;
        };
        forbidden.push(name.to_string());
    }
    let snapshot = env::vars().collect::<HashMap<String, String>>();
    let details = forbidden_userspace_env_reason_details(&forbidden, &snapshot);
    if details.is_empty() {
        return;
    }
    for detail in details {
        push_reason_once(reasons, NotCertifiedReasonCode::Env { detail });
    }
}

#[cfg(target_os = "linux")]
fn validate_nvme_power_policy_linux(
    profile: Option<&StorageProfile>,
    reasons: &mut Vec<NotCertifiedReasonCode>,
) {
    let Some(profile) = profile else {
        return;
    };
    let max_latency_us = match parse_nvme_power_policy_required(profile) {
        Ok(Some(max_latency_us)) => max_latency_us,
        Ok(None) => return,
        Err(_) => {
            push_reason_once(reasons, NotCertifiedReasonCode::ConfigOverride);
            return;
        }
    };
    let observed_default_ps_max_latency_us =
        fs::read_to_string("/sys/module/nvme_core/parameters/default_ps_max_latency_us")
            .ok()
            .and_then(|value| value.trim().parse::<u64>().ok());
    if !nvme_power_policy_satisfied(max_latency_us, observed_default_ps_max_latency_us) {
        push_reason_once(
            reasons,
            NotCertifiedReasonCode::Env {
                detail: "NVME_POWER_POLICY".to_string(),
            },
        );
    }
}

#[cfg(target_os = "linux")]
fn validate_cpu_latency_policy_linux(
    profile: Option<&StorageProfile>,
    reasons: &mut Vec<NotCertifiedReasonCode>,
) {
    let Some(profile) = profile else {
        return;
    };
    let (governor_required, pm_qos_cpu_dma_latency_us_max) =
        match parse_cpu_latency_policy_required(profile) {
            Ok(Some(required)) => required,
            Ok(None) => return,
            Err(_) => {
                push_reason_once(reasons, NotCertifiedReasonCode::ConfigOverride);
                return;
            }
        };
    let observed_governors = read_scaling_governors_linux();
    let pm_qos_requested_latency_us =
        ensure_cpu_dma_latency_request_linux(pm_qos_cpu_dma_latency_us_max).ok();
    if !cpu_latency_policy_satisfied(
        governor_required.as_str(),
        &observed_governors,
        pm_qos_requested_latency_us,
    ) {
        push_reason_once(
            reasons,
            NotCertifiedReasonCode::Env {
                detail: "CPU_LATENCY_POLICY".to_string(),
            },
        );
    }
}

#[cfg(target_os = "linux")]
fn read_scaling_governors_linux() -> Vec<String> {
    let mut governors = Vec::new();
    let Ok(entries) = fs::read_dir("/sys/devices/system/cpu") else {
        return governors;
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(name) = name.to_str() else {
            continue;
        };
        let Some(index) = name.strip_prefix("cpu") else {
            continue;
        };
        if index.is_empty() || !index.bytes().all(|byte| byte.is_ascii_digit()) {
            continue;
        }
        let governor_path = entry.path().join("cpufreq/scaling_governor");
        let Ok(governor) = fs::read_to_string(governor_path) else {
            continue;
        };
        let governor = governor.trim();
        if governor.is_empty() {
            continue;
        }
        governors.push(governor.to_string());
    }
    governors
}

#[cfg(target_os = "linux")]
fn ensure_cpu_dma_latency_request_linux(max_latency_us: u32) -> Result<u32> {
    let lock = CPU_DMA_LATENCY_REQUEST.get_or_init(|| Mutex::new(None));
    let mut guard = lock
        .lock()
        .map_err(|_| DcqError::FailClosed("cpu_dma_latency request mutex poisoned"))?;

    if let Some(request) = guard.as_mut() {
        if request.requested_latency_us > max_latency_us {
            request
                .file
                .write_all(&max_latency_us.to_le_bytes())
                .map_err(|_| DcqError::FailClosed("cpu latency policy request update failed"))?;
            request.requested_latency_us = max_latency_us;
        }
        return Ok(request.requested_latency_us);
    }

    let mut file = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open("/dev/cpu_dma_latency")
        .map_err(|_| DcqError::FailClosed("cpu latency policy request open failed"))?;
    file.write_all(&max_latency_us.to_le_bytes())
        .map_err(|_| DcqError::FailClosed("cpu latency policy request write failed"))?;
    if file.as_raw_fd() < 0 {
        return Err(DcqError::FailClosed(
            "cpu latency policy request fd invalid after open",
        ));
    }
    *guard = Some(CpuDmaLatencyRequest {
        requested_latency_us: max_latency_us,
        file,
    });
    Ok(max_latency_us)
}

#[cfg(target_os = "linux")]
fn validate_shared_vcpu_cgroup_linux(
    profile: Option<&StorageProfile>,
    reasons: &mut Vec<NotCertifiedReasonCode>,
) {
    let shared_vcpu = profile
        .and_then(|profile| profile.host_class.as_deref())
        .map(|host_class| host_class == "shared_vcpu")
        .unwrap_or(false);
    if !shared_vcpu {
        return;
    }
    let controllers = fs::read_to_string("/sys/fs/cgroup/cgroup.controllers")
        .unwrap_or_default()
        .split_whitespace()
        .any(|controller| controller == "cpu");
    let cgroup_v2_path = current_cgroup_v2_path_linux();
    let cpu_max = cgroup_value_linux(cgroup_v2_path.as_deref(), "cpu.max");
    let cpu_weight = cgroup_value_linux(cgroup_v2_path.as_deref(), "cpu.weight");
    if validate_shared_vcpu_cgroup_requirements(
        shared_vcpu,
        controllers,
        cgroup_v2_path.as_deref(),
        cpu_max.as_deref(),
        cpu_weight.as_deref(),
    )
    .is_err()
    {
        push_reason_once(
            reasons,
            NotCertifiedReasonCode::Env {
                detail: "CPU_SIGNALS_UNAVAILABLE".to_string(),
            },
        );
    }
}

#[cfg(target_os = "linux")]
fn current_cgroup_v2_path_linux() -> Option<String> {
    let raw = fs::read_to_string("/proc/self/cgroup").ok()?;
    for line in raw.lines() {
        let mut parts = line.splitn(3, ':');
        let hierarchy = parts.next()?;
        let controllers = parts.next()?;
        let path = parts.next()?;
        if hierarchy == "0" && controllers.is_empty() {
            return Some(path.trim().to_string());
        }
    }
    None
}

#[cfg(target_os = "linux")]
fn cgroup_value_linux(cgroup_v2_path: Option<&str>, file_name: &str) -> Option<String> {
    let path = cgroup_v2_path?;
    let mut cgroup_file = PathBuf::from("/sys/fs/cgroup");
    let relative = path.trim().trim_start_matches('/');
    if !relative.is_empty() {
        cgroup_file.push(relative);
    }
    cgroup_file.push(file_name);
    fs::read_to_string(cgroup_file)
        .ok()
        .map(|value| value.trim().to_string())
}

#[cfg(target_os = "linux")]
fn validate_irq_isolation_linux(
    profile: Option<&StorageProfile>,
    reasons: &mut Vec<NotCertifiedReasonCode>,
) {
    let shared_vcpu_profile = profile
        .and_then(|entry| entry.host_class.as_deref())
        .is_some_and(|host_class| host_class == "shared_vcpu");
    let linux_profile = profile.is_some_and(profile_os_is_linux);
    if !linux_profile {
        return;
    }

    let isolated_cpus = isolated_cpus_linux();
    let probe_reasons = evaluate_irq_isolation_probe_reasons(
        shared_vcpu_profile,
        !isolated_cpus.is_empty(),
        irqbalance_active_linux(),
        irq_affinity_hits_isolated_linux(&isolated_cpus),
        kthread_mask_hits_isolated_linux(&isolated_cpus),
    );
    for reason in probe_reasons {
        push_reason_once(reasons, reason);
    }
}

#[cfg(target_os = "linux")]
fn classify_sysctl_mismatch_reason(key: &str) -> NotCertifiedReasonCode {
    match key {
        "vm.dirty_ratio" | "vm.dirty_background_ratio" => {
            NotCertifiedReasonCode::VmDirtyRatioConflict
        }
        "vm.stat_interval" => NotCertifiedReasonCode::VmStatInterval,
        "kernel.numa_balancing" => NotCertifiedReasonCode::NumaBalancing,
        _ => NotCertifiedReasonCode::Env {
            detail: "SYSCTL_MISMATCH".to_string(),
        },
    }
}

#[cfg(target_os = "linux")]
fn is_dirty_ratio_sysctl_key(key: &str) -> bool {
    key == "vm.dirty_ratio" || key == "vm.dirty_background_ratio"
}

#[cfg(target_os = "linux")]
fn push_sysfs_mismatch_reasons(
    path: &str,
    expected: &Value,
    observed: Option<&str>,
    reasons: &mut Vec<NotCertifiedReasonCode>,
) {
    push_reason_once(reasons, NotCertifiedReasonCode::SysfsRequired);

    if path == "/sys/kernel/mm/ksm/run"
        && value_as_string(expected) == "0"
        && observed.is_some_and(|value| value != "0")
    {
        push_reason_once(reasons, NotCertifiedReasonCode::KsmEnabled);
    }
}

#[cfg(target_os = "linux")]
fn isolated_cpus_linux() -> HashSet<u32> {
    if let Ok(raw) = fs::read_to_string("/sys/devices/system/cpu/isolated") {
        let parsed = parse_cpu_list(raw.trim());
        if !parsed.is_empty() {
            return parsed;
        }
    }

    let mut out = HashSet::new();
    let Ok(cmdline) = fs::read_to_string("/proc/cmdline") else {
        return out;
    };
    for token in cmdline.split_whitespace() {
        let Some(value) = token.strip_prefix("isolcpus=") else {
            continue;
        };
        for part in value.split(',') {
            if part.bytes().any(|byte| byte.is_ascii_digit()) {
                out.extend(parse_cpu_list(part));
            }
        }
    }
    out
}

#[cfg(target_os = "linux")]
fn irqbalance_active_linux() -> bool {
    let Ok(entries) = fs::read_dir("/proc") else {
        return false;
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(name) = name.to_str() else {
            continue;
        };
        if !name.bytes().all(|byte| byte.is_ascii_digit()) {
            continue;
        }
        let comm_path = entry.path().join("comm");
        let Ok(comm) = fs::read_to_string(comm_path) else {
            continue;
        };
        if comm.trim() == "irqbalance" {
            return true;
        }
    }
    false
}

#[cfg(target_os = "linux")]
fn irq_affinity_hits_isolated_linux(isolated_cpus: &HashSet<u32>) -> bool {
    if isolated_cpus.is_empty() {
        return false;
    }
    let Ok(entries) = fs::read_dir("/proc/irq") else {
        return false;
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(name) = name.to_str() else {
            continue;
        };
        if !name.bytes().all(|byte| byte.is_ascii_digit()) {
            continue;
        }
        let affinity_path = entry.path().join("smp_affinity_list");
        let Ok(affinity) = fs::read_to_string(affinity_path) else {
            continue;
        };
        if parse_cpu_list(affinity.trim())
            .iter()
            .any(|cpu| isolated_cpus.contains(cpu))
        {
            return true;
        }
    }
    false
}

#[cfg(target_os = "linux")]
fn kthread_mask_hits_isolated_linux(isolated_cpus: &HashSet<u32>) -> bool {
    if isolated_cpus.is_empty() {
        return false;
    }
    let Ok(entries) = fs::read_dir("/proc") else {
        return false;
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(name) = name.to_str() else {
            continue;
        };
        if !name.bytes().all(|byte| byte.is_ascii_digit()) {
            continue;
        }
        let path = entry.path();
        let cmdline_path = path.join("cmdline");
        let Ok(cmdline) = fs::read(cmdline_path) else {
            continue;
        };
        if !cmdline.is_empty() {
            continue;
        }
        let status_path = path.join("status");
        let Ok(status) = fs::read_to_string(status_path) else {
            continue;
        };
        let Some(allowed_list) = status
            .lines()
            .find_map(|line| line.strip_prefix("Cpus_allowed_list:"))
        else {
            continue;
        };
        if parse_cpu_list(allowed_list.trim())
            .iter()
            .any(|cpu| isolated_cpus.contains(cpu))
        {
            return true;
        }
    }
    false
}

#[cfg(target_os = "linux")]
fn parse_cpu_list(raw: &str) -> HashSet<u32> {
    let mut out = HashSet::new();
    for token in raw
        .split(',')
        .map(str::trim)
        .filter(|token| !token.is_empty())
    {
        if let Some((start_raw, end_raw)) = token.split_once('-') {
            let Ok(start) = start_raw.parse::<u32>() else {
                continue;
            };
            let Ok(end) = end_raw.parse::<u32>() else {
                continue;
            };
            if start > end {
                continue;
            }
            for cpu in start..=end {
                out.insert(cpu);
            }
            continue;
        }
        if let Ok(cpu) = token.parse::<u32>() {
            out.insert(cpu);
        }
    }
    out
}

#[cfg(target_os = "linux")]
fn value_as_string(value: &Value) -> String {
    if let Some(string) = value.as_str() {
        return string.to_string();
    }
    if let Some(number) = value.as_i64() {
        return number.to_string();
    }
    if let Some(number) = value.as_u64() {
        return number.to_string();
    }
    if let Some(number) = value.as_f64() {
        return number.to_string();
    }
    if let Some(boolean) = value.as_bool() {
        return if boolean { "1" } else { "0" }.to_string();
    }
    String::new()
}

