fn validate_required_cert_artifact_schemas(
    run_dir: &Path,
    cert_profile: Option<&StorageProfile>,
    reasons: &mut Vec<NotCertifiedReasonCode>,
) {
    validate_cert_state_artifact(run_dir, reasons);
    validate_cert_claim_scope_artifact(run_dir, reasons);
    validate_ceiling_gap_summary_artifact(run_dir, reasons);
    validate_ceiling_gap_bundle_artifact(run_dir, reasons);
    validate_vm_writeback_artifact(run_dir, reasons);
    validate_dcq_env_signature_artifact(run_dir, reasons);
    validate_dcq_probe_results_artifact(run_dir, cert_profile, reasons);
    validate_gate_pack_version_artifact(run_dir, reasons);
    validate_profiles_file_digest_artifact(run_dir, cert_profile, reasons);
    validate_cert_profile_digest_artifact(run_dir, cert_profile, reasons);
}

fn validate_ceiling_gap_summary_artifact(
    run_dir: &Path,
    reasons: &mut Vec<NotCertifiedReasonCode>,
) {
    let Some(value) = parse_json_artifact(
        &run_dir.join("ceiling_gap_summary.json"),
        "ceiling_gap_summary",
        reasons,
    ) else {
        return;
    };
    let Some(object) = value.as_object() else {
        push_artifact_schema_reason(reasons, "ceiling_gap_summary");
        return;
    };

    let Some(class_fractions) = object.get("class_fractions").and_then(Value::as_object) else {
        push_artifact_schema_reason(reasons, "ceiling_gap_summary");
        return;
    };
    for class_name in [
        "scheduler_bound",
        "cacheline_bound",
        "disk_bound",
        "pagefault_bound",
        "io_uring_misconfig",
        "unknown",
    ] {
        if !class_fractions
            .get(class_name)
            .and_then(Value::as_f64)
            .is_some_and(|value| value.is_finite() && value >= 0.0)
        {
            push_artifact_schema_reason(reasons, "ceiling_gap_summary");
            return;
        }
    }

    let Some(worst_seconds) = object.get("worst_seconds").and_then(Value::as_array) else {
        push_artifact_schema_reason(reasons, "ceiling_gap_summary");
        return;
    };
    if worst_seconds.is_empty() || worst_seconds.len() > 10 {
        push_artifact_schema_reason(reasons, "ceiling_gap_summary");
        return;
    }
    for entry in worst_seconds {
        let Some(entry_object) = entry.as_object() else {
            push_artifact_schema_reason(reasons, "ceiling_gap_summary");
            return;
        };
        if entry_object.get("ts_ns").and_then(Value::as_u64).is_none()
            || !entry_object
                .get("commit_latency_p99_99_us")
                .and_then(Value::as_f64)
                .is_some_and(|value| value.is_finite() && value >= 0.0)
            || !matches!(
                entry_object
                    .get("ceiling_gap_class")
                    .and_then(Value::as_str),
                Some("scheduler_bound")
                    | Some("cacheline_bound")
                    | Some("disk_bound")
                    | Some("pagefault_bound")
                    | Some("io_uring_misconfig")
                    | Some("unknown")
            )
        {
            push_artifact_schema_reason(reasons, "ceiling_gap_summary");
            return;
        }
        if let Some(snapshot) = entry_object.get("bundle_snapshot") {
            if !snapshot.is_null() && !validate_ceiling_gap_bundle_entry(snapshot) {
                push_artifact_schema_reason(reasons, "ceiling_gap_summary");
                return;
            }
        }
    }

    if object
        .get("total_seconds")
        .and_then(Value::as_u64)
        .is_none()
    {
        push_artifact_schema_reason(reasons, "ceiling_gap_summary");
    }
}

fn validate_ceiling_gap_bundle_artifact(run_dir: &Path, reasons: &mut Vec<NotCertifiedReasonCode>) {
    let Some(lines) = read_jsonl_artifact(
        &run_dir.join("ceiling_gap_bundle_v2.jsonl"),
        "ceiling_gap_bundle_v2",
        reasons,
    ) else {
        return;
    };
    if lines.is_empty() {
        push_artifact_schema_reason(reasons, "ceiling_gap_bundle_v2");
        return;
    }
    for line in &lines {
        if !validate_ceiling_gap_bundle_entry(line) {
            push_artifact_schema_reason(reasons, "ceiling_gap_bundle_v2");
            return;
        }
    }
}

fn validate_vm_writeback_artifact(run_dir: &Path, reasons: &mut Vec<NotCertifiedReasonCode>) {
    let Some(lines) = read_jsonl_artifact(
        &run_dir.join("vm_writeback_ts.jsonl"),
        "vm_writeback_ts",
        reasons,
    ) else {
        return;
    };
    if lines.is_empty() {
        push_artifact_schema_reason(reasons, "vm_writeback_ts");
        return;
    }
    for line in &lines {
        if !validate_vm_writeback_entry(line) {
            push_artifact_schema_reason(reasons, "vm_writeback_ts");
            return;
        }
    }
}

fn validate_ceiling_gap_bundle_entry(value: &Value) -> bool {
    let Some(object) = value.as_object() else {
        return false;
    };
    if object.get("ts_ns").and_then(Value::as_u64).is_none()
        || !object
            .get("commit_latency_p50_us")
            .and_then(Value::as_f64)
            .is_some_and(|value| value.is_finite() && value >= 0.0)
        || !object
            .get("commit_latency_p99_us")
            .and_then(Value::as_f64)
            .is_some_and(|value| value.is_finite() && value >= 0.0)
        || !object
            .get("commit_latency_p99_9_us")
            .and_then(Value::as_f64)
            .is_some_and(|value| value.is_finite() && value >= 0.0)
        || !object
            .get("commit_latency_p99_99_us")
            .and_then(Value::as_f64)
            .is_some_and(|value| value.is_finite() && value >= 0.0)
        || !object
            .get("dcq_cpu_steal_ratio")
            .is_some_and(|value| value.is_null() || value.as_f64().is_some())
        || !object
            .get("dcq_cpu_throttle_ratio")
            .is_some_and(|value| value.is_null() || value.as_f64().is_some())
        || !object
            .get("l_cc_p99_ns")
            .is_some_and(|value| value.is_null() || value.as_f64().is_some())
        || !object
            .get("ratio_commit_rc99")
            .and_then(Value::as_f64)
            .is_some_and(|value| value.is_finite() && value >= 0.0)
        || !object
            .get("flush_floor_p99_us")
            .and_then(Value::as_f64)
            .is_some_and(|value| value.is_finite() && value >= 0.0)
        || !object
            .get("writeback_lag_bytes_at_barrier_issue_p99")
            .and_then(Value::as_f64)
            .is_some_and(|value| value.is_finite() && value >= 0.0)
        || !object
            .get("append_minor_faults_delta")
            .and_then(Value::as_f64)
            .is_some_and(|value| value.is_finite() && value >= 0.0)
        || !matches!(
            object.get("cert_state").and_then(Value::as_str),
            Some("certified") | Some("degraded") | Some("non_certified")
        )
        || object
            .get("dcq_cpu_signals_unavailable")
            .and_then(Value::as_bool)
            .is_none()
        || object
            .get("dcq_cert_claims_allowed")
            .and_then(Value::as_bool)
            .is_none()
        || !matches!(
            object.get("ceiling_gap_class").and_then(Value::as_str),
            Some("scheduler_bound")
                | Some("cacheline_bound")
                | Some("disk_bound")
                | Some("pagefault_bound")
                | Some("io_uring_misconfig")
                | Some("unknown")
        )
    {
        return false;
    }
    true
}

fn validate_vm_writeback_entry(value: &Value) -> bool {
    let Some(object) = value.as_object() else {
        return false;
    };
    if object.get("ts_ns").and_then(Value::as_u64).is_none()
        || object.get("vmstat_dirty").and_then(Value::as_u64).is_none()
        || object
            .get("vmstat_writeback")
            .and_then(Value::as_u64)
            .is_none()
        || object
            .get("meminfo_dirty_kb")
            .and_then(Value::as_u64)
            .is_none()
        || object
            .get("meminfo_writeback_kb")
            .and_then(Value::as_u64)
            .is_none()
        || !object
            .get("dirty_ratio")
            .and_then(Value::as_f64)
            .is_some_and(|value| value.is_finite() && value >= 0.0)
        || !object
            .get("dirty_background_ratio")
            .and_then(Value::as_f64)
            .is_some_and(|value| value.is_finite() && value >= 0.0)
    {
        return false;
    }
    true
}

fn validate_cert_state_artifact(run_dir: &Path, reasons: &mut Vec<NotCertifiedReasonCode>) {
    let path = run_dir.join("cert_state.json");
    if !path.exists() {
        return;
    }
    let Some(value) = parse_json_artifact(&path, "cert_state", reasons) else {
        return;
    };
    let Some(object) = value.as_object() else {
        push_artifact_schema_reason(reasons, "cert_state");
        return;
    };
    if object
        .get("cert_state")
        .and_then(Value::as_str)
        .and_then(parse_cert_state_label)
        .is_none()
    {
        push_artifact_schema_reason(reasons, "cert_state");
    }
    let Some(reason_items) = object.get("reasons").and_then(Value::as_array) else {
        push_artifact_schema_reason(reasons, "cert_state");
        return;
    };
    if !reason_items.iter().all(|item| item.as_str().is_some()) {
        push_artifact_schema_reason(reasons, "cert_state");
        return;
    }
    if object
        .get("cert_state")
        .and_then(Value::as_str)
        .is_some_and(|state| state != "certified")
        && (reason_items.is_empty()
            || reason_items.iter().any(|item| {
                !item
                    .as_str()
                    .is_some_and(is_machine_readable_not_certified_reason)
            }))
    {
        push_artifact_schema_reason(reasons, "cert_state");
    }
}

fn validate_cert_claim_scope_artifact(run_dir: &Path, reasons: &mut Vec<NotCertifiedReasonCode>) {
    let path = run_dir.join("cert_claim_scope.json");
    if !path.exists() {
        return;
    }
    let Some(value) = parse_json_artifact(&path, "cert_claim_scope", reasons) else {
        return;
    };
    let Some(object) = value.as_object() else {
        push_artifact_schema_reason(reasons, "cert_claim_scope");
        return;
    };
    if object
        .get("cert_claim_scope")
        .and_then(Value::as_str)
        .and_then(parse_cert_claim_scope)
        .is_none()
    {
        push_artifact_schema_reason(reasons, "cert_claim_scope");
    }
}

fn validate_dcq_env_signature_artifact(run_dir: &Path, reasons: &mut Vec<NotCertifiedReasonCode>) {
    let path = run_dir.join("dcq_env_signature.json");
    if !path.exists() {
        return;
    }
    let Some(signature) = parse_json_artifact(&path, "dcq_env_signature", reasons) else {
        return;
    };
    let Some(object) = signature.as_object() else {
        push_artifact_schema_reason(reasons, "dcq_env_signature");
        return;
    };
    if !object_field_non_empty_string(object, "libc_family")
        || !object_field_non_empty_string(object, "libc_version")
        || !object_field_string_or_null(object, "nvme_power_policy_effective")
        || !object_field_string_or_null(object, "block_write_cache_mode")
        || !object_field_u64_or_null(object, "nvme_core_default_ps_max_latency_us")
        || !object_field_userspace_env_forbidden(object)
    {
        push_artifact_schema_reason(reasons, "dcq_env_signature");
        return;
    }
    let Some(signal_availability) = object.get("signal_availability").and_then(Value::as_object)
    else {
        push_artifact_schema_reason(reasons, "dcq_env_signature");
        return;
    };
    if !["psi_cpu", "psi_io", "cgroup_v2", "cpu_max", "cpu_stat"]
        .iter()
        .all(|key| {
            signal_availability
                .get(*key)
                .and_then(Value::as_bool)
                .is_some()
        })
    {
        push_artifact_schema_reason(reasons, "dcq_env_signature");
        return;
    }
    if !object_field_flush_signal_contract_valid(object) {
        push_artifact_schema_reason(reasons, "dcq_env_signature");
        return;
    }
    if object
        .get("block_flush_signals_unavailable")
        .and_then(Value::as_bool)
        .is_some_and(|unavailable| unavailable)
    {
        push_reason_once(
            reasons,
            NotCertifiedReasonCode::Env {
                detail: "FLUSH_FUA_INDICATORS_MISSING".to_string(),
            },
        );
        return;
    }
    if object
        .get("block_write_cache_mode")
        .and_then(Value::as_str)
        .is_some()
        && !object
            .get("block_flush_fua_supported")
            .and_then(Value::as_bool)
            .is_some_and(|supported| supported)
    {
        push_reason_once(
            reasons,
            NotCertifiedReasonCode::Env {
                detail: "FLUSH_FUA_UNAVAILABLE".to_string(),
            },
        );
    }
}

fn validate_dcq_probe_results_artifact(
    run_dir: &Path,
    cert_profile: Option<&StorageProfile>,
    reasons: &mut Vec<NotCertifiedReasonCode>,
) {
    let path = run_dir.join("dcq_probe_results.json");
    if !path.exists() {
        return;
    }
    let Some(probe_results) = parse_json_artifact(&path, "dcq_probe_results", reasons) else {
        return;
    };
    let Some(object) = probe_results.as_object() else {
        push_artifact_schema_reason(reasons, "dcq_probe_results");
        return;
    };
    let Some(probe_contract_version) = object.get("probe_contract_version").and_then(Value::as_str)
    else {
        push_artifact_schema_reason(reasons, "dcq_probe_results");
        return;
    };
    let Some(probe_set_id) = object.get("probe_set_id").and_then(Value::as_str) else {
        push_artifact_schema_reason(reasons, "dcq_probe_results");
        return;
    };
    if probe_contract_version.trim().is_empty() || probe_set_id.trim().is_empty() {
        push_artifact_schema_reason(reasons, "dcq_probe_results");
        return;
    }
    if let Some((expected_probe_contract_version, expected_probe_set_id)) =
        expected_probe_contract_identity(run_dir)
    {
        if probe_contract_version != expected_probe_contract_version
            || probe_set_id != expected_probe_set_id
        {
            push_reason_once(reasons, NotCertifiedReasonCode::ArtifactMismatch);
        }
    }
    let Some(probes) = object.get("probes").and_then(Value::as_array) else {
        push_artifact_schema_reason(reasons, "dcq_probe_results");
        return;
    };
    if !probes.iter().all(probe_result_entry_schema_valid) {
        push_artifact_schema_reason(reasons, "dcq_probe_results");
        return;
    }
    let mut observed_probe_ids = Vec::with_capacity(probes.len());
    let mut observed_probe_id_set = HashSet::with_capacity(probes.len());
    for probe in probes {
        let Some(probe_id) = probe.get("probe_id").and_then(Value::as_str) else {
            push_artifact_schema_reason(reasons, "dcq_probe_results");
            return;
        };
        observed_probe_ids.push(probe_id.to_string());
        observed_probe_id_set.insert(probe_id);
        if let Some(probe_id) = probe_result_entry_unavailable_probe_id(probe) {
            reasons.push(NotCertifiedReasonCode::ProbeUnavailable {
                probe_id: probe_id.to_string(),
            });
        } else if !probe_result_entry_certified_pass(probe) {
            push_reason_once(reasons, NotCertifiedReasonCode::ArtifactMismatch);
        }
    }
    let required_probe_ids = match cert_profile {
        Some(profile) => match extract_required_probe_ids(profile) {
            Ok(required_probe_ids) => merge_required_probe_ids(&required_probe_ids),
            Err(_) => {
                push_artifact_schema_reason(reasons, "dcq_probe_results");
                return;
            }
        },
        None => mandatory_probe_ids()
            .iter()
            .map(|probe_id| (*probe_id).to_string())
            .collect(),
    };
    if validate_required_probes_exact(&required_probe_ids, &observed_probe_ids).is_err() {
        let required_probe_id_set: HashSet<&str> = required_probe_ids
            .iter()
            .map(std::string::String::as_str)
            .collect();
        for required_probe_id in &required_probe_ids {
            if !observed_probe_id_set.contains(required_probe_id.as_str()) {
                reasons.push(NotCertifiedReasonCode::ProbeUnavailable {
                    probe_id: required_probe_id.clone(),
                });
            }
        }
        if observed_probe_ids
            .iter()
            .any(|probe_id| !required_probe_id_set.contains(probe_id.as_str()))
        {
            push_reason_once(reasons, NotCertifiedReasonCode::ConfigOverride);
        }
    }
    if !object_field_u64_or_null(object, "observed_at_ns") {
        push_artifact_schema_reason(reasons, "dcq_probe_results");
    }
}

fn validate_gate_pack_version_artifact(run_dir: &Path, reasons: &mut Vec<NotCertifiedReasonCode>) {
    let path = run_dir.join("gate_pack_version.json");
    if !path.exists() {
        return;
    }
    let Some(value) = parse_json_artifact(&path, "gate_pack_version", reasons) else {
        return;
    };
    let Some(object) = value.as_object() else {
        push_artifact_schema_reason(reasons, "gate_pack_version");
        return;
    };
    let Some(gate_pack_digest_sha256) = object
        .get("gate_pack_digest_sha256")
        .and_then(Value::as_str)
    else {
        push_artifact_schema_reason(reasons, "gate_pack_version");
        return;
    };
    let Some(cert_profile_id) = object.get("cert_profile_id").and_then(Value::as_str) else {
        push_artifact_schema_reason(reasons, "gate_pack_version");
        return;
    };
    let Some(cert_version) = object.get("cert_version") else {
        push_artifact_schema_reason(reasons, "gate_pack_version");
        return;
    };
    let Some(probe_contract_version) = object.get("probe_contract_version").and_then(Value::as_str)
    else {
        push_artifact_schema_reason(reasons, "gate_pack_version");
        return;
    };
    let Some(probe_set_id) = object.get("probe_set_id").and_then(Value::as_str) else {
        push_artifact_schema_reason(reasons, "gate_pack_version");
        return;
    };
    let cert_version_valid = cert_version
        .as_str()
        .is_some_and(|version| !version.trim().is_empty())
        || cert_version.as_u64().is_some();
    if !is_lower_hex_sha256(gate_pack_digest_sha256)
        || !object_field_non_empty_string(object, "cert_profile_id")
        || !cert_version_valid
        || !object_field_non_empty_string(object, "probe_contract_version")
        || !object_field_non_empty_string(object, "probe_set_id")
        || !object_field_sha256_or_absent(object, "gate_definitions_digest_sha256")
        || !object_field_sha256_or_absent(object, "probe_list_digest_sha256")
    {
        push_artifact_schema_reason(reasons, "gate_pack_version");
        return;
    }
    let Ok((
        expected_gate_pack_digest_sha256,
        expected_gate_definitions_digest_sha256,
        expected_probe_list_digest_sha256,
    )) = expected_gate_pack_version_digests(
        cert_profile_id,
        cert_version,
        probe_contract_version,
        probe_set_id,
    )
    else {
        push_artifact_schema_reason(reasons, "gate_pack_version");
        return;
    };
    if gate_pack_digest_sha256 != expected_gate_pack_digest_sha256 {
        push_reason_once(reasons, NotCertifiedReasonCode::ArtifactMismatch);
    }
    if object
        .get("gate_definitions_digest_sha256")
        .and_then(Value::as_str)
        .is_some_and(|digest| digest != expected_gate_definitions_digest_sha256)
    {
        push_reason_once(reasons, NotCertifiedReasonCode::ArtifactMismatch);
    }
    if object
        .get("probe_list_digest_sha256")
        .and_then(Value::as_str)
        .is_some_and(|digest| digest != expected_probe_list_digest_sha256)
    {
        push_reason_once(reasons, NotCertifiedReasonCode::ArtifactMismatch);
    }
}

fn expected_gate_pack_version_digests(
    cert_profile_id: &str,
    cert_version: &Value,
    probe_contract_version: &str,
    probe_set_id: &str,
) -> Result<(String, String, String)> {
    let gate_definitions = serde_json::json!({
        "commit_latency_p99_us_max": 10_000,
        "commit_latency_p99_99_us_max": 20_000,
        "generator_underdrive_ratio_max": 0.01
    });
    let gate_pack_material = serde_json::json!({
        "cert_profile_id": cert_profile_id,
        "cert_version": cert_version,
        "gate_definitions": gate_definitions,
        "probe_list": mandatory_probe_ids(),
        "probe_contract_version": probe_contract_version,
        "probe_set_id": probe_set_id,
    });
    let gate_pack_digest_sha256 = canonical_json_sha256(&gate_pack_material)?;
    let gate_definitions_digest_sha256 = canonical_json_sha256(
        gate_pack_material
            .get("gate_definitions")
            .expect("gate_definitions present"),
    )?;
    let probe_list_digest_sha256 = canonical_json_sha256(
        gate_pack_material
            .get("probe_list")
            .expect("probe_list present"),
    )?;
    Ok((
        gate_pack_digest_sha256,
        gate_definitions_digest_sha256,
        probe_list_digest_sha256,
    ))
}

fn is_machine_readable_not_certified_reason(reason: &str) -> bool {
    reason.starts_with("NOT_CERTIFIED_") && reason.len() > "NOT_CERTIFIED_".len()
}

fn validate_profiles_file_digest_artifact(
    run_dir: &Path,
    cert_profile: Option<&StorageProfile>,
    reasons: &mut Vec<NotCertifiedReasonCode>,
) {
    let path = run_dir.join("profiles_file_digest.json");
    if !path.exists() {
        return;
    }
    let Some(value) = parse_json_artifact(&path, "profiles_file_digest", reasons) else {
        return;
    };
    let Some(object) = value.as_object() else {
        push_artifact_schema_reason(reasons, "profiles_file_digest");
        return;
    };
    let digest = object
        .get("digest_sha256")
        .and_then(Value::as_str)
        .map(ToOwned::to_owned);
    let digest_ok = digest.as_deref().is_some_and(is_lower_hex_sha256);
    if !digest_ok
        || !object_field_string_or_null(object, "profiles_file_path")
        || !object_field_u64_or_null(object, "observed_at_ns")
    {
        push_artifact_schema_reason(reasons, "profiles_file_digest");
        return;
    }

    let Some(observed_digest) = digest else {
        return;
    };
    let profiles_file_path = object
        .get("profiles_file_path")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(PathBuf::from)
        .map(|path| {
            if path.is_absolute() {
                path
            } else {
                run_dir.join(path)
            }
        });
    if let Some(path) = profiles_file_path {
        match profiles_file_digest_sha256(&path) {
            Ok(expected_digest) => {
                if expected_digest != observed_digest {
                    push_reason_once(reasons, NotCertifiedReasonCode::ArtifactMismatch);
                }
            }
            Err(_) => push_artifact_schema_reason(reasons, "profiles_file_digest"),
        }
    } else if cert_profile.is_some() {
        // Profile-aware validation requires source bytes for digest recomputation.
        push_artifact_schema_reason(reasons, "profiles_file_digest");
    }
}

fn validate_cert_profile_digest_artifact(
    run_dir: &Path,
    cert_profile: Option<&StorageProfile>,
    reasons: &mut Vec<NotCertifiedReasonCode>,
) {
    let path = run_dir.join("cert_profile_digest.json");
    if !path.exists() {
        return;
    }
    let Some(value) = parse_json_artifact(&path, "cert_profile_digest", reasons) else {
        return;
    };
    let Some(object) = value.as_object() else {
        push_artifact_schema_reason(reasons, "cert_profile_digest");
        return;
    };
    let cert_profile_id = object
        .get("cert_profile_id")
        .and_then(Value::as_str)
        .map(ToOwned::to_owned);
    let digest = object
        .get("digest_sha256")
        .and_then(Value::as_str)
        .map(ToOwned::to_owned);
    let digest_ok = digest.as_deref().is_some_and(is_lower_hex_sha256);
    if !object_field_non_empty_string(object, "cert_profile_id")
        || !digest_ok
        || !object_field_string_array_or_null(object, "probes_required")
        || !object_field_u64_or_null(object, "observed_at_ns")
    {
        push_artifact_schema_reason(reasons, "cert_profile_digest");
        return;
    }

    if let Some(profile) = cert_profile {
        if cert_profile_id.as_deref() != Some(profile.cert_profile_id.as_str()) {
            push_reason_once(reasons, NotCertifiedReasonCode::ArtifactMismatch);
            return;
        }
        let Some(observed_digest) = digest else {
            return;
        };
        match cert_profile_digest_sha256(profile) {
            Ok(expected_digest) => {
                if expected_digest != observed_digest {
                    push_reason_once(reasons, NotCertifiedReasonCode::ArtifactMismatch);
                }
            }
            Err(_) => push_artifact_schema_reason(reasons, "cert_profile_digest"),
        }
    }
}

fn probe_result_entry_schema_valid(value: &Value) -> bool {
    let Some(object) = value.as_object() else {
        return false;
    };
    let status_valid = object
        .get("status")
        .and_then(Value::as_str)
        .is_some_and(|status| matches!(status, "pass" | "fail" | "unavailable" | "skipped"));
    let not_certified_code_valid = object
        .get("not_certified_code")
        .is_some_and(|code| code.as_str().is_some() || code.is_null());
    object_field_non_empty_string(object, "probe_id")
        && object.contains_key("inputs")
        && status_valid
        && object.contains_key("observed_value")
        && object.contains_key("expected_value")
        && not_certified_code_valid
}

fn probe_result_entry_unavailable_probe_id(value: &Value) -> Option<&str> {
    let object = value.as_object()?;
    let status = object.get("status").and_then(Value::as_str)?;
    if matches!(status, "unavailable" | "skipped") {
        object.get("probe_id").and_then(Value::as_str)
    } else {
        None
    }
}

fn probe_result_entry_certified_pass(value: &Value) -> bool {
    let Some(object) = value.as_object() else {
        return false;
    };
    object
        .get("status")
        .and_then(Value::as_str)
        .is_some_and(|status| status == "pass")
        && object.get("not_certified_code").is_some_and(Value::is_null)
        && object.get("observed_value") == object.get("expected_value")
}

fn expected_probe_contract_identity(run_dir: &Path) -> Option<(String, String)> {
    let path = run_dir.join("gate_pack_version.json");
    let bytes = fs::read(path).ok()?;
    let value: Value = serde_json::from_slice(&bytes).ok()?;
    let object = value.as_object()?;
    let probe_contract_version = object
        .get("probe_contract_version")
        .and_then(Value::as_str)?;
    let probe_set_id = object.get("probe_set_id").and_then(Value::as_str)?;
    if probe_contract_version.trim().is_empty() || probe_set_id.trim().is_empty() {
        return None;
    }
    Some((probe_contract_version.to_string(), probe_set_id.to_string()))
}

fn object_field_non_empty_string(object: &Map<String, Value>, key: &'static str) -> bool {
    object
        .get(key)
        .and_then(Value::as_str)
        .is_some_and(|value| !value.trim().is_empty())
}

fn object_field_string_or_null(object: &Map<String, Value>, key: &'static str) -> bool {
    object
        .get(key)
        .is_none_or(|value| value.as_str().is_some() || value.is_null())
}

fn object_field_u64_or_null(object: &Map<String, Value>, key: &'static str) -> bool {
    object
        .get(key)
        .is_none_or(|value| value.as_u64().is_some() || value.is_null())
}

fn object_field_sha256_or_absent(object: &Map<String, Value>, key: &'static str) -> bool {
    object
        .get(key)
        .is_none_or(|value| value.as_str().is_some_and(is_lower_hex_sha256))
}

fn object_field_string_array_or_null(object: &Map<String, Value>, key: &'static str) -> bool {
    object.get(key).is_none_or(|value| {
        value.is_null()
            || value
                .as_array()
                .is_some_and(|entries| entries.iter().all(|entry| entry.as_str().is_some()))
    })
}

fn object_field_userspace_env_forbidden(object: &Map<String, Value>) -> bool {
    object.get("userspace_env_forbidden").is_none_or(|value| {
        value.is_null()
            || value.as_object().is_some_and(|entries| {
                entries
                    .values()
                    .all(|entry| entry.as_str().is_some() || entry.is_null())
            })
    })
}

fn object_field_flush_signal_contract_valid(object: &Map<String, Value>) -> bool {
    let flush_supported = object
        .get("block_flush_fua_supported")
        .and_then(Value::as_bool);
    let flush_unavailable = object
        .get("block_flush_signals_unavailable")
        .and_then(Value::as_bool);
    flush_supported.is_some_and(|supported| supported) || matches!(flush_unavailable, Some(true))
}

fn push_artifact_schema_reason(
    reasons: &mut Vec<NotCertifiedReasonCode>,
    artifact_id: &'static str,
) {
    push_reason_once(
        reasons,
        NotCertifiedReasonCode::ArtifactSchema {
            artifact_id: artifact_id.to_string(),
        },
    );
}

