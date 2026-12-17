use super::*;

pub(in crate::runtime::gates) fn default_u64_from_profile(
    defaults: Option<&Map<String, Value>>,
    key: &'static str,
    fallback: u64,
) -> Result<u64> {
    let Some(defaults) = defaults else {
        return Ok(fallback);
    };
    profile_default_u64(defaults, key, fallback)
}

pub(in crate::runtime::gates) fn clamp_u64_with_bounds(
    value: u64,
    min: u64,
    max: u64,
    field: &'static str,
) -> Result<u64> {
    if min == 0 || max == 0 || min > max {
        return Err(DcqError::InvalidFormat(
            field,
            "must satisfy 0 < min <= max",
        ));
    }
    Ok(value.clamp(min, max))
}

pub(in crate::runtime::gates) fn cpu_signals_unavailable(
    shared_vcpu_profile: bool,
    signals: SchedulerSignals,
) -> bool {
    if !shared_vcpu_profile {
        return false;
    }
    let psi_unavailable = signals.cpu_pressure_some_avg10.is_none()
        && signals.cpu_pressure_full_avg10.is_none()
        && signals.io_pressure_some_avg10.is_none()
        && signals.io_pressure_full_avg10.is_none();
    let cgroup_cpu_unavailable = signals.cpu_throttle_ratio.is_none();
    psi_unavailable && cgroup_cpu_unavailable
}

pub(in crate::runtime::gates) fn resolve_append_wake_syscalls_required_by_wait_profile(
    cert_shared_vcpu_profile: bool,
    cert_profile: Option<&StorageProfile>,
) -> Result<bool> {
    if !cert_shared_vcpu_profile {
        return Ok(false);
    }
    let Some(profile) = cert_profile else {
        return Ok(false);
    };
    let Some(raw) = profile
        .defaults
        .get("append_wake_syscalls_required_by_wait_profile")
    else {
        return Ok(false);
    };
    raw.as_bool().ok_or(DcqError::FailClosed(
        "append_wake_syscalls_required_by_wait_profile must be boolean when configured",
    ))
}

pub(in crate::runtime::gates) fn require_certified_profile(
    certified_requested: bool,
    cert_profile: Option<&StorageProfile>,
) -> Result<Option<&StorageProfile>> {
    if !certified_requested {
        return Ok(cert_profile);
    }
    let profile = cert_profile.ok_or(DcqError::FailClosed(
        "certified runs require selected cert_profile from dcq_storage_profiles.v*.json",
    ))?;
    if profile.cert_version.is_none() {
        return Err(DcqError::FailClosed(
            "certified runs require storage profile loaded from dcq_storage_profiles.v*.json",
        ));
    }
    Ok(Some(profile))
}

pub(in crate::runtime::gates) fn append_runtime_cert_artifact_reasons(
    certified_requested: bool,
    cert_paths: &[&Path],
    cert_profile: Option<&StorageProfile>,
    transport_capability_manifest: Option<&TransportCapabilityManifest>,
    _observed_probe_ids: Option<&[String]>,
    reasons: &mut Vec<NotCertifiedReasonCode>,
) -> Result<()> {
    let Some(run_dir) = cert_paths.first().copied() else {
        if certified_requested {
            return Err(DcqError::FailClosed(
                "certified runs require cert_paths for artifact validation",
            ));
        }
        return Ok(());
    };
    let barrier_backend = cert_profile
        .and_then(|profile| profile.defaults.get("barrier_backend"))
        .and_then(Value::as_str);
    for reason in validate_required_cert_artifacts_with_profile(
        run_dir,
        barrier_backend,
        cert_profile,
        transport_capability_manifest,
    )? {
        if !reasons.iter().any(|existing| existing == &reason) {
            reasons.push(reason);
        }
    }
    Ok(())
}

pub(in crate::runtime::gates) fn append_runtime_tuning_lock_reasons(
    certified_requested: bool,
    cert_paths: &[&Path],
    observed_probe_ids: Option<&[String]>,
    reasons: &mut Vec<NotCertifiedReasonCode>,
) -> Result<()> {
    let Some(run_dir) = cert_paths.first().copied() else {
        if certified_requested {
            return Err(DcqError::FailClosed(
                "certified runs require cert_paths for tuning lock validation",
            ));
        }
        return Ok(());
    };
    for reason in
        validate_runtime_tuning_lock_artifacts(run_dir, observed_probe_ids, certified_requested)?
    {
        if !reasons.iter().any(|existing| existing == &reason) {
            reasons.push(reason);
        }
    }
    Ok(())
}

pub(in crate::runtime::gates) fn append_runtime_minor_fault_budget_reasons(
    certified_requested: bool,
    cert_paths: &[&Path],
    cert_profile: Option<&StorageProfile>,
    reasons: &mut Vec<NotCertifiedReasonCode>,
) -> Result<()> {
    if !certified_requested {
        return Ok(());
    }
    let Some(run_dir) = cert_paths.first().copied() else {
        return Err(DcqError::FailClosed(
            "certified runs require cert_paths for append minor fault budget validation",
        ));
    };
    let append_minor_faults_delta =
        resolve_runtime_non_negative_f64(run_dir, "append_minor_faults_delta").unwrap_or(0.0);
    let append_minor_faults_per_sec_max =
        resolve_runtime_non_negative_f64(run_dir, "append_minor_faults_per_sec_max")
            .or_else(|| resolve_cert_profile_append_minor_fault_budget(cert_profile))
            .unwrap_or(0.0);
    let budget_exceeded = if append_minor_faults_per_sec_max > 0.0 {
        append_minor_faults_delta > append_minor_faults_per_sec_max
    } else {
        append_minor_faults_delta > 0.0
    };
    if budget_exceeded && !reasons.iter().any(|reason| {
        matches!(
            reason,
            NotCertifiedReasonCode::Env { detail } if detail == "APPEND_MINOR_FAULT_BUDGET_EXCEEDED"
        )
    }) {
        reasons.push(NotCertifiedReasonCode::Env {
            detail: "APPEND_MINOR_FAULT_BUDGET_EXCEEDED".to_string(),
        });
    }
    Ok(())
}

fn resolve_cert_profile_append_minor_fault_budget(
    cert_profile: Option<&StorageProfile>,
) -> Option<f64> {
    cert_profile
        .and_then(|profile| profile.defaults.get("append_minor_faults_per_sec_max"))
        .and_then(|value| match value {
            Value::Number(number) => number.as_f64(),
            _ => None,
        })
        .filter(|value| value.is_finite() && *value >= 0.0)
}

fn validate_runtime_tuning_lock_artifacts(
    run_dir: &Path,
    observed_probe_ids: Option<&[String]>,
    certified_requested: bool,
) -> Result<Vec<NotCertifiedReasonCode>> {
    let mut reasons = Vec::new();
    let digest_path = run_dir.join("tuning_plan_digest.json");
    let lock_path = run_dir.join("dcq_tuning_lock.json");
    if !digest_path.exists() || !lock_path.exists() {
        if certified_requested {
            if !digest_path.exists() {
                reasons.push(NotCertifiedReasonCode::ArtifactMissing {
                    artifact_id: "tuning_plan_digest".to_string(),
                });
            }
            if !lock_path.exists() {
                reasons.push(NotCertifiedReasonCode::ArtifactMissing {
                    artifact_id: "dcq_tuning_lock".to_string(),
                });
            }
        }
    } else {
        let expected_digest = match read_tuning_plan_digest_field(&digest_path) {
            Ok(value) => Some(value),
            Err(_) => {
                reasons.push(NotCertifiedReasonCode::ArtifactSchema {
                    artifact_id: "tuning_plan_digest".to_string(),
                });
                None
            }
        };
        let observed_lock_digest = match read_tuning_lock_digest_field(&lock_path) {
            Ok(value) => Some(value),
            Err(_) => {
                reasons.push(NotCertifiedReasonCode::ArtifactSchema {
                    artifact_id: "dcq_tuning_lock".to_string(),
                });
                None
            }
        };
        if let (Some(expected_digest), Some(observed_lock_digest)) =
            (expected_digest, observed_lock_digest)
        {
            let lock_value = read_required_json_value(&lock_path, "dcq_tuning_lock")?;
            if certified_requested && validate_runtime_tuning_lock_metadata(&lock_value).is_err() {
                reasons.push(NotCertifiedReasonCode::ArtifactSchema {
                    artifact_id: "dcq_tuning_lock".to_string(),
                });
            } else if certified_requested
                && validate_runtime_tuning_lock_host_signature(&lock_value).is_err()
            {
                reasons.push(NotCertifiedReasonCode::Env {
                    detail: "HOST_SIGNATURE_MISMATCH".to_string(),
                });
            }
            let lock = TuningLock {
                plan_id: "runtime".to_string(),
                tuning_plan_digest: observed_lock_digest,
                locked_values: std::collections::BTreeMap::new(),
            };
            if validate_tuning_lock(&lock, &expected_digest, true).is_err() {
                reasons.push(NotCertifiedReasonCode::ConfigOverride);
            }
        }
    }
    if certified_requested {
        match observed_probe_ids {
            Some(probes) => {
                if validate_required_probe_set(probes).is_err() {
                    reasons.push(NotCertifiedReasonCode::ProbeUnavailable {
                        probe_id: "required_probe_set".to_string(),
                    });
                }
            }
            None => {
                reasons.push(NotCertifiedReasonCode::ProbeUnavailable {
                    probe_id: "required_probe_set".to_string(),
                });
            }
        }
    }
    Ok(reasons)
}
