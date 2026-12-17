use super::*;

#[cfg(target_os = "linux")]
const APPEND_THREAD_SECCOMP_ALLOWLIST_SHARED_VCPU: [i64; 5] = [
    libc::SYS_futex,
    libc::SYS_sched_yield,
    libc::SYS_exit,
    libc::SYS_exit_group,
    libc::SYS_rt_sigreturn,
];

#[cfg(target_os = "linux")]
const APPEND_THREAD_SECCOMP_ALLOWLIST_BARE_METAL: [i64; 3] =
    [libc::SYS_exit, libc::SYS_exit_group, libc::SYS_rt_sigreturn];

#[cfg(target_os = "linux")]
pub(crate) fn append_thread_seccomp_allowlist_syscalls(
    cert_shared_vcpu_profile: bool,
    allow_shared_vcpu_wake_syscalls: bool,
) -> &'static [i64] {
    if cert_shared_vcpu_profile && allow_shared_vcpu_wake_syscalls {
        &APPEND_THREAD_SECCOMP_ALLOWLIST_SHARED_VCPU
    } else {
        &APPEND_THREAD_SECCOMP_ALLOWLIST_BARE_METAL
    }
}

#[cfg(target_os = "linux")]
fn install_and_verify_append_thread_seccomp_filter_current_thread(
    cert_shared_vcpu_profile: bool,
    allow_shared_vcpu_wake_syscalls: bool,
) -> Result<AppendSeccompVerification> {
    let target_arch = seccompiler::TargetArch::try_from(std::env::consts::ARCH).map_err(|_| {
        DcqError::FailClosed("append-thread seccomp unsupported target architecture")
    })?;
    let rules: BTreeMap<i64, Vec<seccompiler::SeccompRule>> =
        append_thread_seccomp_allowlist_syscalls(
            cert_shared_vcpu_profile,
            allow_shared_vcpu_wake_syscalls,
        )
        .iter()
        .copied()
        .map(|syscall| (syscall, Vec::new()))
        .collect();
    let filter: BpfProgram = SeccompFilter::new(
        rules,
        SeccompAction::Errno(libc::EPERM as u32),
        SeccompAction::Allow,
        target_arch,
    )
    .map_err(|_| DcqError::FailClosed("append-thread seccomp filter build failed"))?
    .try_into()
    .map_err(|_| DcqError::FailClosed("append-thread seccomp BPF compile failed"))?;
    let thread_id = nix::unistd::gettid().as_raw() as u64;
    seccompiler::apply_filter(&filter)
        .map_err(|_| DcqError::FailClosed("append-thread seccomp filter installation failed"))?;
    // `apply_filter` success is treated as deterministic verification to avoid
    // post-install verification syscalls on the append thread.
    Ok(AppendSeccompVerification {
        verified: true,
        thread_id,
    })
}

#[cfg(not(target_os = "linux"))]
fn install_and_verify_append_thread_seccomp_filter_current_thread(
    cert_shared_vcpu_profile: bool,
    allow_shared_vcpu_wake_syscalls: bool,
) -> Result<AppendSeccompVerification> {
    let _ = (cert_shared_vcpu_profile, allow_shared_vcpu_wake_syscalls);
    Err(DcqError::FailClosed(
        "append-thread seccomp auto-install is Linux-only",
    ))
}

fn resolve_append_thread_seccomp_verified(
    startup_validation: RuntimeStartupValidationInput<'_>,
    certified_requested: bool,
    cert_os_is_windows: bool,
    cert_shared_vcpu_profile: bool,
    allow_shared_vcpu_wake_syscalls: bool,
) -> Result<Option<AppendSeccompVerification>> {
    #[cfg(target_os = "linux")]
    {
        // Certified Linux startup must execute an explicit install+verify path;
        // attestation-only flags are insufficient for fail-closed enforcement.
        if certified_requested && !cert_os_is_windows {
            if let Some(install_and_verify) =
                startup_validation.append_seccomp_filter_install_verifier
            {
                return install_and_verify().map(Some);
            }
            if startup_validation.append_seccomp_filter_auto_install_attempt {
                return install_and_verify_append_thread_seccomp_filter_current_thread(
                    cert_shared_vcpu_profile,
                    allow_shared_vcpu_wake_syscalls,
                )
                .map(Some);
            }
            return Err(DcqError::FailClosed(
                "certified linux startup requires append-thread seccomp install+verify path",
            ));
        }
    }
    #[cfg(not(target_os = "linux"))]
    let _ = (
        certified_requested,
        cert_os_is_windows,
        cert_shared_vcpu_profile,
        allow_shared_vcpu_wake_syscalls,
    );

    if startup_validation.append_seccomp_filter_installed_verified {
        return Ok(None);
    }
    if !startup_validation.append_seccomp_filter_auto_install_attempt {
        return Ok(None);
    }
    if let Some(install_and_verify) = startup_validation.append_seccomp_filter_install_verifier {
        return install_and_verify().map(Some);
    }
    install_and_verify_append_thread_seccomp_filter_current_thread(
        cert_shared_vcpu_profile,
        allow_shared_vcpu_wake_syscalls,
    )
    .map(Some)
}

pub(in crate::runtime::gates) fn validate_runtime_startup_blocking_isolation(
    startup_validation: RuntimeStartupValidationInput<'_>,
    certified_requested: bool,
    cert_all_gates_passed: bool,
    cert_paths: &[&Path],
    cert_os_is_windows: bool,
    cert_shared_vcpu_profile: bool,
    cert_profile: Option<&StorageProfile>,
) -> Result<()> {
    let allow_shared_vcpu_wake_syscalls = resolve_append_wake_syscalls_required_by_wait_profile(
        cert_shared_vcpu_profile,
        cert_profile,
    )?;
    let require_attested_hot_path_evidence =
        certified_requested && cert_profile.is_some() && cert_all_gates_passed;
    validate_append_thread_isolation(
        certified_requested,
        true,
        startup_validation.append_on_async_runtime_worker,
    )?;
    let hot_path_evidence = resolve_append_hot_path_evidence(
        require_attested_hot_path_evidence,
        cert_paths,
        startup_validation.append_hot_path_observed_syscalls,
        startup_validation.append_hot_path_observed_alloc_count,
        startup_validation.append_hot_path_observed_lock_count,
        startup_validation.append_hot_path_observed_formatting_count,
        startup_validation.append_hot_path_observed_atomic_rmw_count,
    )?;
    validate_append_thread_tid_attestation(
        require_attested_hot_path_evidence,
        startup_validation.append_thread_tid,
        hot_path_evidence.attested_thread_id,
        "append hot-path evidence",
    )?;
    let observed_syscalls: Vec<&str> = hot_path_evidence
        .observed_syscalls
        .iter()
        .map(String::as_str)
        .collect();
    enforce_hot_path_policy(
        certified_requested,
        true,
        allow_shared_vcpu_wake_syscalls,
        &observed_syscalls,
        HotPathObservationCounts {
            observed_alloc_count: hot_path_evidence.observed_alloc_count,
            observed_lock_count: hot_path_evidence.observed_lock_count,
            observed_formatting_count: hot_path_evidence.observed_formatting_count,
            observed_atomic_rmw_count: hot_path_evidence.observed_atomic_rmw_count,
        },
    )?;
    validate_barrier_thread_contract(
        startup_validation.barrier_on_dedicated_thread,
        startup_validation.checksum_on_dedicated_thread,
        startup_validation.durability_io_on_async_runtime,
    )?;
    if certified_requested
        && cert_os_is_windows
        && !startup_validation.append_windows_syscall_guard_verified
    {
        return Err(DcqError::FailClosed(
            "certified windows startup requires append-thread tracing or equivalent syscall guard verification",
        ));
    }
    #[cfg(target_os = "linux")]
    {
        let append_seccomp_verification = resolve_append_thread_seccomp_verified(
            startup_validation,
            certified_requested,
            cert_os_is_windows,
            cert_shared_vcpu_profile,
            allow_shared_vcpu_wake_syscalls,
        )?;
        if certified_requested && !cert_os_is_windows {
            let append_seccomp_verification = append_seccomp_verification
                .ok_or(DcqError::FailClosed(
                "certified linux startup requires append-thread seccomp installation+verification",
            ))?;
            if !append_seccomp_verification.verified {
                return Err(DcqError::FailClosed(
                    "certified linux startup requires append-thread seccomp installation+verification",
                ));
            }
            validate_append_thread_tid_attestation(
                require_attested_hot_path_evidence,
                startup_validation.append_thread_tid,
                Some(append_seccomp_verification.thread_id),
                "append-thread seccomp install verification",
            )?;
        }
    }
    Ok(())
}

fn validate_append_thread_tid_attestation(
    require_attested_hot_path_evidence: bool,
    expected_append_thread_tid: Option<u64>,
    attested_tid: Option<u64>,
    source: &'static str,
) -> Result<()> {
    if !require_attested_hot_path_evidence {
        return Ok(());
    }
    let expected_append_thread_tid = expected_append_thread_tid.ok_or(DcqError::FailClosed(
        "certified startup requires append_thread_tid attestation binding",
    ))?;
    if expected_append_thread_tid == 0 {
        return Err(DcqError::FailClosed(
            "certified startup append_thread_tid must be non-zero",
        ));
    }
    let attested_tid = attested_tid.ok_or(DcqError::FailClosed(
        "certified startup append-thread tid is missing",
    ))?;
    if attested_tid != expected_append_thread_tid {
        return Err(DcqError::FailClosed(match source {
            "append hot-path evidence" => {
                "append hot-path evidence thread id mismatch with append_thread_tid"
            }
            "append-thread seccomp install verification" => {
                "append-thread seccomp verification thread id mismatch with append_thread_tid"
            }
            _ => "append-thread attestation thread id mismatch with append_thread_tid",
        }));
    }
    Ok(())
}
