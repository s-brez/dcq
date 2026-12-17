fn parse_hugepage_policy(policy: &str) -> Result<HugepagePolicy> {
    match policy {
        "disabled" => Ok(HugepagePolicy::Disabled),
        "madvise" => Ok(HugepagePolicy::Madvise),
        "hugetlbfs" => Ok(HugepagePolicy::Hugetlbfs),
        _ => Err(DcqError::InvalidFormat(
            "hugepage_policy",
            "must be disabled, madvise, or hugetlbfs",
        )),
    }
}

fn system_page_size_bytes() -> u64 {
    #[cfg(target_os = "linux")]
    {
        if let Ok(output) = Command::new("getconf").arg("PAGESIZE").output() {
            if output.status.success() {
                if let Ok(raw) = String::from_utf8(output.stdout) {
                    if let Ok(value) = raw.trim().parse::<u64>() {
                        if value > 0 {
                            return value;
                        }
                    }
                }
            }
        }
    }
    4096
}

/// Validate certified profile defaults against runtime fail-closed policy gates.
pub fn validate_certified_profile_runtime_policies(
    profile: &StorageProfile,
    page_size_bytes: u64,
) -> Result<()> {
    let runtime_class = resolve_certified_runtime_class(profile);
    let defaults = &profile.defaults;
    let _ = parse_nvme_power_policy_required(profile)?;
    let _ = parse_cpu_latency_policy_required(profile)?;

    let seal_mode = defaults.get("seal_controller_mode").and_then(Value::as_str);
    let _ = validate_seal_controller_mode(true, false, seal_mode)?;
    validate_certified_timer_slack_policy(defaults, runtime_class)?;
    validate_certified_barrier_backend_policy(defaults, runtime_class)?;
    validate_certified_normalize_into_segment_policy(defaults, runtime_class)?;

    let streaming_store_cutoff_bytes = defaults_u64(defaults, "streaming_store_cutoff_bytes", 0)?;
    let streaming_store_cutoff_candidates_bytes =
        defaults_u64_array(defaults, "streaming_store_cutoff_candidates_bytes")?;
    validate_streaming_store_cutoff_policy(
        streaming_store_cutoff_bytes,
        &streaming_store_cutoff_candidates_bytes,
        true,
        runtime_class.host_class_shared_vcpu,
        runtime_class.os_is_windows,
    )?;

    let raw_streaming_store_cutoff_bytes =
        defaults_u64(defaults, "raw_streaming_store_cutoff_bytes", 0)?;
    let raw_streaming_store_cutoff_candidates_bytes =
        defaults_u64_array(defaults, "raw_streaming_store_cutoff_candidates_bytes")?;
    validate_raw_streaming_store_cutoff_policy(
        raw_streaming_store_cutoff_bytes,
        &raw_streaming_store_cutoff_candidates_bytes,
        true,
        runtime_class.host_class_shared_vcpu,
        runtime_class.os_is_windows,
    )?;

    let pinned_hot_window_bytes_candidate =
        defaults_u64(defaults, "pinned_hot_window_bytes_candidate", 0)?;
    let pinned_hot_window_bytes_raw = defaults_u64(defaults, "pinned_hot_window_bytes_raw", 0)?;
    validate_pinned_hot_window_policy(
        pinned_hot_window_bytes_candidate,
        pinned_hot_window_bytes_raw,
        page_size_bytes,
        true,
        runtime_class.host_class_shared_vcpu,
    )?;
    let startup_scan_window_bytes = defaults_u64(defaults, "startup_scan_window_bytes", 0)?;
    let startup_scan_pipeline_depth = defaults_u32(defaults, "startup_scan_pipeline_depth", 1)?;
    validate_startup_scan_pipeline_policy(
        startup_scan_window_bytes,
        startup_scan_pipeline_depth,
        true,
        runtime_class.host_class_shared_vcpu,
        runtime_class.os_is_windows,
        runtime_class.os_is_linux,
    )?;
    let replay_index_checkpoint_required = defaults
        .get("replay_index_checkpoint_required")
        .and_then(Value::as_bool)
        .ok_or(DcqError::FailClosed(
            "selected profile defaults missing required key",
        ))?;
    if !replay_index_checkpoint_required {
        return Err(DcqError::FailClosed(
            "replay_index_checkpoint_required must be true for certified profiles",
        ));
    }
    let replay_index_checkpoint_interval_bytes =
        defaults_u64(defaults, "replay_index_checkpoint_interval_bytes", 0)?;
    let replay_index_checkpoint_interval_s =
        defaults_u64(defaults, "replay_index_checkpoint_interval_s", 0)?;
    let replay_recovery_scan_bytes_max =
        defaults_u64(defaults, "replay_recovery_scan_bytes_max", 0)?;
    validate_replay_index_checkpoint_bounds(
        replay_index_checkpoint_interval_bytes,
        replay_index_checkpoint_interval_s,
        replay_recovery_scan_bytes_max,
    )?;
    let barrier_coordinator_enabled =
        defaults_bool(defaults, "barrier_coordinator_enabled", false)?;
    let barrier_coordinator_max_in_flight =
        defaults_u64(defaults, "barrier_coordinator_max_in_flight", 1)?;
    let barrier_coordinator_max_in_flight_min = defaults
        .get("barrier_coordinator_max_in_flight_min")
        .map(|value| {
            value.as_u64().ok_or(DcqError::InvalidFormat(
                "barrier_coordinator_max_in_flight_min",
                "must be unsigned integer",
            ))
        })
        .transpose()?;
    let barrier_coordinator_max_in_flight_max = defaults
        .get("barrier_coordinator_max_in_flight_max")
        .map(|value| {
            value.as_u64().ok_or(DcqError::InvalidFormat(
                "barrier_coordinator_max_in_flight_max",
                "must be unsigned integer",
            ))
        })
        .transpose()?;
    validate_barrier_coord_constraints(
        barrier_coordinator_enabled,
        "mmap_shared_async",
        barrier_coordinator_max_in_flight,
        barrier_coordinator_max_in_flight_min,
        barrier_coordinator_max_in_flight_max,
    )?;
    let storage_key_requires_barrier_coordination = profile
        .raw
        .get("storage_key_requires_barrier_coordination")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    if storage_key_requires_barrier_coordination && !barrier_coordinator_enabled {
        return Err(DcqError::FailClosed(
            "storage_key_requires_barrier_coordination=true requires barrier_coordinator_enabled=true",
        ));
    }
    if runtime_class.host_class_shared_vcpu
        && barrier_coordinator_enabled
        && barrier_coordinator_max_in_flight != 1
    {
        return Err(DcqError::FailClosed(
            "shared_vcpu profiles require barrier_coordinator_max_in_flight=1 when enabled",
        ));
    }

    let debug_features_allowed = profile
        .raw
        .get("debug_features_allowed")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let debug_features_enabled = defaults
        .get("debug_features_enabled")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    validate_debug_features_allowed(true, debug_features_allowed, debug_features_enabled)?;

    let performance_gates = profile
        .raw
        .get("performance_gates")
        .and_then(Value::as_object);
    let ratio_gates_enabled = performance_gates
        .and_then(|gates| gates.get("ratio_gates_enabled"))
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let r50_max = performance_gates
        .and_then(|gates| gates.get("R50_max"))
        .and_then(Value::as_f64);
    let r99_max = performance_gates
        .and_then(|gates| gates.get("R99_max"))
        .and_then(Value::as_f64);
    let rc99_max = performance_gates
        .and_then(|gates| gates.get("Rc99_max"))
        .and_then(Value::as_f64);
    validate_ratio_gates_configuration(ratio_gates_enabled, r50_max, r99_max, rc99_max)?;

    let disk_budget_pause_free_bytes = defaults_u64(defaults, "disk_budget_pause_free_bytes", 0)?;
    let disk_budget_reserve_file_enabled =
        defaults_bool(defaults, "disk_budget_reserve_file_enabled", false)?;
    let disk_budget_reserve_free_bytes =
        defaults_u64(defaults, "disk_budget_reserve_free_bytes", 0)?;
    let disk_budget_critical_free_bytes =
        defaults_u64(defaults, "disk_budget_critical_free_bytes", 0)?;
    validate_disk_budget_reserve_file_policy(
        disk_budget_pause_free_bytes,
        disk_budget_reserve_file_enabled,
        disk_budget_reserve_free_bytes,
        disk_budget_critical_free_bytes,
    )?;

    let background_agent_mode = defaults
        .get("background_agent_mode")
        .and_then(Value::as_str)
        .unwrap_or("dedicated_threads");
    let background_agent_pool_size = defaults_u64(defaults, "background_agent_pool_size", 1)?;
    validate_background_agent_constraints(
        background_agent_mode,
        background_agent_pool_size,
        true,
        runtime_class.host_class_shared_vcpu,
    )?;

    let soft_affinity_enabled = defaults_bool(defaults, "soft_affinity_enabled", true)?;
    let soft_affinity_mode = defaults
        .get("soft_affinity_mode")
        .and_then(Value::as_str)
        .unwrap_or("prefer_sticky");
    let soft_affinity_cpu_set = defaults_u32_array(defaults, "soft_affinity_cpu_set")?;
    let pin_decision_gate_enabled = defaults_bool(defaults, "pin_decision_gate_enabled", true)?;
    validate_soft_affinity_controls(
        soft_affinity_enabled,
        soft_affinity_mode,
        &soft_affinity_cpu_set,
        pin_decision_gate_enabled,
        true,
        runtime_class.host_class_shared_vcpu,
    )?;
    validate_scheduler_ratio_threshold_defaults(defaults, runtime_class.host_class_shared_vcpu)?;

    let hugepage_policy = parse_hugepage_policy(
        profile
            .raw
            .get("hugepage_policy")
            .and_then(Value::as_str)
            .unwrap_or("disabled"),
    )?;
    let thp_backing_ratio_min_active_window = profile
        .raw
        .get("mmap_shared_async")
        .and_then(Value::as_object)
        .and_then(|mmap| mmap.get("thp_backing_ratio_min_active_window"))
        .and_then(Value::as_f64);
    validate_hugepage_policy(HugepagePolicyInput {
        certified: true,
        host_class_shared_vcpu: runtime_class.host_class_shared_vcpu,
        policy: hugepage_policy,
        thp_backing_ratio_min_active_window,
        observed_thp_backing_ratio_active_window: None,
    })?;

    Ok(())
}

/// Evaluate cert_state + claim gates.
pub fn evaluate_cert_state(input: CertEvaluationInput) -> Result<CertEvaluation> {
    let mut reasons = input.reasons;
    let push_reason_once = |reasons: &mut Vec<NotCertifiedReasonCode>,
                            reason: NotCertifiedReasonCode| {
        if !reasons.iter().any(|existing| existing == &reason) {
            reasons.push(reason);
        }
    };
    if input.is_wsl2 {
        push_reason_once(&mut reasons, NotCertifiedReasonCode::EnvWsl2);
    }
    if !input.durable_ack_attestation_valid {
        push_reason_once(
            &mut reasons,
            NotCertifiedReasonCode::ArtifactMissing {
                artifact_id: "durable_ack_attestation".to_string(),
            },
        );
    }
    if !input.dual_dc_archival_ready {
        push_reason_once(
            &mut reasons,
            NotCertifiedReasonCode::ArtifactMissing {
                artifact_id: "dual_dc_archival".to_string(),
            },
        );
    }
    if !input.replay_index_ready {
        push_reason_once(
            &mut reasons,
            NotCertifiedReasonCode::ArtifactMissing {
                artifact_id: "replay_candidate_index".to_string(),
            },
        );
    }
    if input.os_is_windows && !input.windows_crash_coverage_ready {
        push_reason_once(
            &mut reasons,
            NotCertifiedReasonCode::ArtifactMissing {
                artifact_id: "windows_crash_coverage".to_string(),
            },
        );
    }
    let degraded_for_signal_loss = input.shared_vcpu_profile && input.cpu_signals_unavailable;
    if degraded_for_signal_loss
        && !reasons.iter().any(|reason| {
            matches!(
                reason,
                NotCertifiedReasonCode::Env { detail } if detail == "CPU_SIGNALS_UNAVAILABLE"
            )
        })
    {
        push_reason_once(
            &mut reasons,
            NotCertifiedReasonCode::Env {
                detail: "CPU_SIGNALS_UNAVAILABLE".to_string(),
            },
        );
    }
    if input.dcq_enabled_partitions == 0 {
        return Ok(CertEvaluation {
            cert_state: CertState::NonCertified,
            cert_claim_scope: resolve_cert_claim_scope(
                input.os_is_windows,
                input.claim_scope_override.as_deref(),
            )?,
            dcq_cert_claims_allowed: false,
            reasons: reasons.into_iter().map(|reason| reason.code()).collect(),
        });
    }

    let has_non_degraded_reasons = reasons.iter().any(|reason| {
        !matches!(
            reason,
            NotCertifiedReasonCode::Env { detail } if detail == "CPU_SIGNALS_UNAVAILABLE"
        )
    });
    let cert_state = if input.all_gates_passed && !has_non_degraded_reasons {
        if degraded_for_signal_loss {
            CertState::Degraded
        } else {
            CertState::Certified
        }
    } else {
        CertState::NonCertified
    };
    let claim_scope =
        resolve_cert_claim_scope(input.os_is_windows, input.claim_scope_override.as_deref())?;

    let claims_allowed =
        cert_state == CertState::Certified && claim_scope == CertClaimScope::Performance;

    Ok(CertEvaluation {
        cert_state,
        cert_claim_scope: claim_scope,
        dcq_cert_claims_allowed: claims_allowed,
        reasons: reasons.into_iter().map(|reason| reason.code()).collect(),
    })
}

/// Detect cert-environment eligibility using default profile-independent checks.
pub fn validate_cert_environment_paths(
    certified_requested: bool,
    paths: &[&Path],
) -> Result<Vec<NotCertifiedReasonCode>> {
    validate_cert_environment_paths_with_profile(certified_requested, paths, None)
}

/// Detect cert-environment eligibility with profile-driven checks.
pub fn validate_cert_environment_paths_with_profile(
    certified_requested: bool,
    paths: &[&Path],
    profile: Option<&StorageProfile>,
) -> Result<Vec<NotCertifiedReasonCode>> {
    validate_cert_environment_paths_with_profile_and_probes(
        certified_requested,
        paths,
        profile,
        None,
    )
}

/// Detect cert-environment eligibility with profile-driven checks and probe evidence.
pub fn validate_cert_environment_paths_with_profile_and_probes(
    certified_requested: bool,
    paths: &[&Path],
    profile: Option<&StorageProfile>,
    observed_probe_ids: Option<&[String]>,
) -> Result<Vec<NotCertifiedReasonCode>> {
    let mut reasons = Vec::new();
    let is_wsl2 = detect_wsl2_environment();
    if is_wsl2 {
        push_reason_once(&mut reasons, NotCertifiedReasonCode::EnvWsl2);
    }
    if paths.iter().any(|path| is_path_under_wsl_mnt(path)) {
        push_reason_once(
            &mut reasons,
            NotCertifiedReasonCode::Env {
                detail: "MNT_PATH".to_string(),
            },
        );
    }

    if let Some(profile) = profile {
        if validate_certified_profile_runtime_policies(profile, system_page_size_bytes()).is_err() {
            push_reason_once(&mut reasons, NotCertifiedReasonCode::ConfigOverride);
        }
        if validate_os_noise_profile_requirements(profile).is_err() {
            push_reason_once(&mut reasons, NotCertifiedReasonCode::OsNoiseCoverage);
        }
        match extract_required_probe_ids(profile) {
            Ok(required_probe_ids) => {
                if !required_probe_ids.is_empty() {
                    let required_probe_ids = merge_required_probe_ids(&required_probe_ids);
                    let observed_probe_ids = observed_probe_ids.unwrap_or(&[]);
                    if validate_required_probes_exact(&required_probe_ids, observed_probe_ids)
                        .is_err()
                    {
                        let required: HashSet<&str> = required_probe_ids
                            .iter()
                            .map(std::string::String::as_str)
                            .collect();
                        let observed: HashSet<&str> = observed_probe_ids
                            .iter()
                            .map(std::string::String::as_str)
                            .collect();
                        for required_probe_id in &required_probe_ids {
                            if !observed.contains(required_probe_id.as_str()) {
                                push_reason_once(
                                    &mut reasons,
                                    NotCertifiedReasonCode::ProbeUnavailable {
                                        probe_id: required_probe_id.clone(),
                                    },
                                );
                            }
                        }
                        if observed.iter().any(|probe_id| !required.contains(probe_id)) {
                            push_reason_once(&mut reasons, NotCertifiedReasonCode::ConfigOverride);
                        }
                    }
                }
            }
            Err(_) => {
                push_reason_once(&mut reasons, NotCertifiedReasonCode::ConfigOverride);
            }
        }
    }

    #[cfg(target_os = "linux")]
    {
        validate_linux_cert_environment(paths, profile, &mut reasons)?;
    }

    if certified_requested && !reasons.is_empty() {
        return Err(DcqError::FailClosed(
            "certified environment validation failed",
        ));
    }
    Ok(reasons)
}

fn push_reason_once(reasons: &mut Vec<NotCertifiedReasonCode>, reason: NotCertifiedReasonCode) {
    if !reasons.iter().any(|existing| existing == &reason) {
        reasons.push(reason);
    }
}

