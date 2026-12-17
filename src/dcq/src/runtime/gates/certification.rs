use super::super::*;
use super::prelude::*;

pub(crate) fn record_runtime_cert_gate_failure(
    certified_requested: bool,
    cert_paths: &[&Path],
    partition_keys: &[String],
    fallback_node_id: &str,
    context: &'static str,
    cert_evaluation: &CertEvaluation,
) -> Result<()> {
    if !certified_requested {
        return Ok(());
    }
    if let Some(run_dir) = cert_paths.first().copied() {
        write_runtime_cert_state_artifacts(run_dir, cert_evaluation)?;
    }
    let detail = build_runtime_cert_gate_failure_detail(context, &cert_evaluation.reasons);
    append_runtime_cert_gate_failure_incidents(
        cert_paths,
        partition_keys,
        fallback_node_id,
        detail.as_str(),
    )?;
    Ok(())
}

pub(super) fn write_runtime_cert_state_artifacts(
    run_dir: &Path,
    cert_evaluation: &CertEvaluation,
) -> Result<()> {
    fs::create_dir_all(run_dir)?;

    let mut cert_state = Map::new();
    cert_state.insert(
        "cert_state".to_string(),
        Value::String(cert_state_label(cert_evaluation.cert_state).to_string()),
    );
    cert_state.insert(
        "reasons".to_string(),
        Value::Array(
            cert_evaluation
                .reasons
                .iter()
                .cloned()
                .map(Value::String)
                .collect(),
        ),
    );
    let cert_state_bytes = serde_json::to_vec(&Value::Object(cert_state))
        .map_err(|_| DcqError::FailClosed("failed to encode cert_state artifact"))?;
    fs::write(run_dir.join("cert_state.json"), cert_state_bytes)?;

    let mut claims_allowed = Map::new();
    claims_allowed.insert(
        "dcq_cert_claims_allowed".to_string(),
        Value::Bool(cert_evaluation.dcq_cert_claims_allowed),
    );
    let claims_allowed_bytes = serde_json::to_vec(&Value::Object(claims_allowed))
        .map_err(|_| DcqError::FailClosed("failed to encode cert_claims_allowed artifact"))?;
    fs::write(
        run_dir.join("cert_claims_allowed.json"),
        claims_allowed_bytes,
    )?;
    Ok(())
}

pub(super) fn append_runtime_cert_gate_failure_incidents(
    cert_paths: &[&Path],
    partition_keys: &[String],
    fallback_node_id: &str,
    detail: &str,
) -> Result<()> {
    let run_dir = cert_paths.first().copied().unwrap_or(Path::new("."));
    let ledger_path = run_dir.join("ledger.log");
    if partition_keys.is_empty() {
        append_runtime_cert_gate_failure_incident_entry(
            ledger_path.as_path(),
            fallback_node_id,
            "md.UNKNOWN.unknown",
            "mv2-00000000000000000000000000000000",
            "nv2-00000000000000000000000000000000",
            detail,
        )?;
        return Ok(());
    }
    for partition_key in partition_keys {
        let parts: Vec<&str> = partition_key.split('/').collect();
        let node_id = parts.first().copied().unwrap_or(fallback_node_id);
        let subject = parts.get(2).copied().unwrap_or("md.UNKNOWN.unknown");
        let payload_lineage_id = parts
            .get(3)
            .copied()
            .unwrap_or("mv2-00000000000000000000000000000000");
        let normalization_profile_id = parts
            .get(4)
            .copied()
            .unwrap_or("nv2-00000000000000000000000000000000");
        append_runtime_cert_gate_failure_incident_entry(
            ledger_path.as_path(),
            node_id,
            subject,
            payload_lineage_id,
            normalization_profile_id,
            detail,
        )?;
    }
    Ok(())
}

pub(super) fn append_runtime_cert_gate_failure_incident_entry(
    ledger_path: &Path,
    node_id: &str,
    subject: &str,
    payload_lineage_id: &str,
    normalization_profile_id: &str,
    detail: &str,
) -> Result<()> {
    append_incident_ledger_entry(
        ledger_path,
        IncidentLedgerAppendInput {
            node_id,
            subject,
            payload_lineage_id,
            normalization_profile_id,
            segment_id: None,
            reason: IncidentLedgerReason::RuntimeCertificationGateFailed,
            detail,
            expected_seq: None,
            observed_seq: None,
            recovery_state: IncidentRecoveryState::OperatorRequired,
            invalid_segment: false,
            related_ledger_id: None,
        },
    )?;
    Ok(())
}

pub(super) fn build_runtime_cert_gate_failure_detail(
    context: &str,
    reason_codes: &[String],
) -> String {
    let mut detail = format!("runtime_{context}_cert_gate_certified_claim_closed");
    if !reason_codes.is_empty() {
        detail.push(':');
        let mut remaining = INCIDENT_LEDGER_DETAIL_MAX_BYTES.saturating_sub(detail.len());
        for (index, reason) in reason_codes.iter().enumerate() {
            let separator = if index == 0 { "" } else { "," };
            let next_len = separator.len().saturating_add(reason.len());
            if next_len > remaining {
                break;
            }
            detail.push_str(separator);
            detail.push_str(reason);
            remaining = remaining.saturating_sub(next_len);
        }
    }
    if detail.len() > INCIDENT_LEDGER_DETAIL_MAX_BYTES {
        detail.truncate(INCIDENT_LEDGER_DETAIL_MAX_BYTES);
    }
    detail
}

pub(super) fn validate_runtime_cert_profile_selection(
    certified_requested: bool,
    cert_profile: Option<&StorageProfile>,
    cert_profile_id: Option<&str>,
    cert_profiles_dir: Option<&Path>,
) -> Result<()> {
    if !certified_requested {
        return Ok(());
    }
    let profile = cert_profile.ok_or(DcqError::FailClosed(
        "certified runs require selected cert_profile from dcq_storage_profiles.v*.json",
    ))?;
    let profile_id = cert_profile_id.ok_or(DcqError::FailClosed(
        "certified runs require cert_profile_id for source-of-truth selection",
    ))?;
    let profiles_dir = cert_profiles_dir.ok_or(DcqError::FailClosed(
        "certified runs require cert_profiles_dir for source-of-truth selection",
    ))?;
    validate_cert_profiles_source_of_truth_dir(profiles_dir)?;
    if profile.cert_profile_id != profile_id {
        return Err(DcqError::FailClosed(
            "selected cert_profile does not match cert_profile_id",
        ));
    }

    let profiles_by_file = load_storage_profiles_files_from_dir(profiles_dir)?;
    let (_selected_path, selected_profile) =
        select_storage_profile_across_files(&profiles_by_file, profile_id)?;
    let selected_digest = cert_profile_digest_sha256(&selected_profile)?;
    let provided_digest = cert_profile_digest_sha256(profile)?;
    if selected_digest != provided_digest {
        return Err(DcqError::FailClosed(
            "selected cert_profile does not match source-of-truth profiles file",
        ));
    }
    validate_certified_build_specialization(
        profile_id,
        profile,
        option_env!("DCQ_BUILD_TAG"),
        option_env!("DCQ_BUILD_TARGET_CPU"),
        option_env!("DCQ_BUILD_PANIC_STRATEGY"),
        option_env!("DCQ_BUILD_LTO"),
    )?;
    Ok(())
}

pub(super) fn validate_runtime_startup_scan_pipeline_policy(
    scan_config: RecoveryScanConfig,
    certified_requested: bool,
    cert_shared_vcpu_profile: bool,
    cert_os_is_windows: bool,
) -> Result<()> {
    validate_startup_scan_pipeline_policy(
        scan_config.startup_scan_window_bytes,
        scan_config.startup_scan_pipeline_depth,
        certified_requested,
        cert_shared_vcpu_profile,
        cert_os_is_windows,
        cfg!(target_os = "linux"),
    )
}

pub(crate) fn validate_runtime_startup_replay_index_checkpoint_policy(
    scan_config: RecoveryScanConfig,
    certified_requested: bool,
) -> Result<()> {
    if !certified_requested {
        return Ok(());
    }
    if !scan_config.replay_index_checkpoint_required {
        return Err(DcqError::FailClosed(
            "certified startup requires replay_index_checkpoint_required=true",
        ));
    }
    Ok(())
}

/// Enforce certified bare-metal CPU isolation/runtime scheduling attestations.
pub fn validate_runtime_bare_metal_cpu_isolation_enforcement(
    certified_requested: bool,
    cert_os_is_windows: bool,
    cert_profile: Option<&StorageProfile>,
    enforcement: RuntimeCpuIsolationEnforcement,
) -> Result<()> {
    if !certified_requested || cert_os_is_windows {
        return Ok(());
    }
    let Some(profile) = cert_profile else {
        return Ok(());
    };
    let host_class_bare_metal = profile.host_class.as_deref() == Some("bare_metal");
    if !host_class_bare_metal {
        return Ok(());
    }
    let has_cpu_affinity_profile = profile
        .raw
        .get("cpu_affinity")
        .is_some_and(serde_json::Value::is_object);
    if !has_cpu_affinity_profile {
        return Err(DcqError::FailClosed(
            "certified bare-metal runtime requires cpu_affinity profile object",
        ));
    }
    let has_numa_policy_profile = profile
        .raw
        .get("numa_node_policy")
        .is_some_and(serde_json::Value::is_object);
    if !has_numa_policy_profile {
        return Err(DcqError::FailClosed(
            "certified bare-metal runtime requires numa_node_policy profile object",
        ));
    }
    if !enforcement.append_thread_cpu_affinity_enforced
        || !enforcement.barrier_thread_cpu_affinity_enforced
        || !enforcement.background_agents_cpu_affinity_enforced
        || !enforcement.numa_policy_enforced
        || !enforcement.append_thread_sched_fifo_enforced
        || !enforcement.barrier_thread_sched_fifo_enforced
        || !enforcement.smt_sibling_exclusion_enforced
    {
        return Err(DcqError::FailClosed(
            "certified bare-metal runtime requires verified CPU affinity/NUMA/RT/SMT isolation enforcement",
        ));
    }
    Ok(())
}

pub(super) fn validate_runtime_startup_validation_gates(
    control_plane: StartupControlPlaneBindingInput<'_>,
    startup_validation: RuntimeStartupValidationInput<'_>,
    cert_profile: Option<&StorageProfile>,
    certified_requested: bool,
) -> Result<()> {
    validate_transport_capabilities(
        &control_plane.edge_capabilities.transport_profile_id,
        control_plane.edge_capabilities.transport_profile_version,
        control_plane.edge_capabilities.transport_capability_epoch,
        &control_plane.edge_capabilities.transport_capability_digest,
        &control_plane.edge_capabilities.required_capabilities,
        &control_plane.edge_capabilities.optional_capabilities,
        startup_validation.transport_capability_retry_window_s,
    )?;
    validate_static_eligibility_table_policy(
        startup_validation.eligibility_table_loaded_from_static_json,
        startup_validation.eligibility_dynamic_updates_enabled,
        startup_validation.eligibility_runtime_version_pinning_enabled,
    )?;
    validate_runtime_startup_crc_and_streaming_store_policy(
        startup_validation,
        cert_profile,
        certified_requested,
    )?;
    validate_runtime_normalize_into_segment_policy(startup_validation, cert_profile)?;
    validate_runtime_startup_path_filesystem_gates(startup_validation)?;
    validate_runtime_tuning_surface_schema_lock_alignment(startup_validation)?;
    validate_io_path_policy(startup_validation.io_path_policy)?;
    let append_mode = startup_validation
        .io_path_policy
        .append_mode
        .unwrap_or("mmap_shared_async");
    run_runtime_barrier_coordinator_gate(RuntimeBarrierCoordinatorInput {
        barrier_coordinator_enabled: startup_validation.barrier_coordinator_enabled,
        append_mode,
        barrier_coordinator_max_in_flight: startup_validation.barrier_coordinator_max_in_flight,
        barrier_coordinator_max_in_flight_min: startup_validation
            .barrier_coordinator_max_in_flight_min,
        barrier_coordinator_max_in_flight_max: startup_validation
            .barrier_coordinator_max_in_flight_max,
        now_ns: 0,
        data_requests: &[],
        metadata_requests: &[],
    })?;
    if profile_storage_key_requires_barrier_coordination(cert_profile)
        && !startup_validation.barrier_coordinator_enabled
    {
        return Err(DcqError::FailClosed(
            "storage profile requires barrier coordination but runtime disabled it",
        ));
    }
    validate_ingest_binding(
        startup_validation.ingest_lane_mode,
        startup_validation.ingest_queue_kind,
        startup_validation.partition_keys,
    )?;
    if startup_validation.ingest_lane_mode == IngestLaneMode::NoBp {
        let fastqueue_capacity_bytes =
            startup_validation
                .fastqueue_capacity_bytes
                .ok_or(DcqError::FailClosed(
                    "fastqueue_capacity_bytes is required when ingest_lane_mode=no_bp",
                ))?;
        let fastqueue_queue_bytes_header =
            startup_validation
                .fastqueue_queue_bytes_header
                .ok_or(DcqError::FailClosed(
                    "fastqueue_queue_bytes_header is required when ingest_lane_mode=no_bp",
                ))?;
        let fastqueue_max_payload_bytes =
            startup_validation
                .fastqueue_max_payload_bytes
                .ok_or(DcqError::FailClosed(
                    "fastqueue_max_payload_bytes is required when ingest_lane_mode=no_bp",
                ))?;
        let fastqueue_block_alignment_bytes = startup_validation
            .fastqueue_block_alignment_bytes
            .ok_or(DcqError::FailClosed(
                "fastqueue_block_alignment_bytes is required when ingest_lane_mode=no_bp",
            ))?;
        let fastqueue_record_stride_bytes = startup_validation
            .fastqueue_record_stride_bytes
            .ok_or(DcqError::FailClosed(
                "fastqueue_record_stride_bytes is required when ingest_lane_mode=no_bp",
            ))?;
        let fastqueue_write_block_bytes =
            startup_validation
                .fastqueue_write_block_bytes
                .ok_or(DcqError::FailClosed(
                    "fastqueue_write_block_bytes is required when ingest_lane_mode=no_bp",
                ))?;
        let fastqueue_adapter_scratch_bytes = startup_validation
            .fastqueue_adapter_scratch_bytes
            .ok_or(DcqError::FailClosed(
                "fastqueue_adapter_scratch_bytes is required when ingest_lane_mode=no_bp",
            ))?;
        let fastqueue_sink_capacity_bytes = startup_validation
            .fastqueue_sink_capacity_bytes
            .ok_or(DcqError::FailClosed(
                "fastqueue_sink_capacity_bytes is required when ingest_lane_mode=no_bp",
            ))?;
        let fastqueue_expected_peak_ingest_bytes_per_sec = startup_validation
            .fastqueue_expected_peak_ingest_bytes_per_sec
            .ok_or(DcqError::FailClosed(
                "fastqueue_expected_peak_ingest_bytes_per_sec is required when ingest_lane_mode=no_bp",
            ))?;
        let fastqueue_consumer_stall_budget_us = startup_validation
            .fastqueue_consumer_stall_budget_us
            .ok_or(DcqError::FailClosed(
                "fastqueue_consumer_stall_budget_us is required when ingest_lane_mode=no_bp",
            ))?;
        validate_fastqueue_no_bp_payload_contract(FastQueueNoBpPayloadContractInput {
            fastqueue_capacity_bytes,
            fastqueue_queue_bytes_header,
            fastqueue_max_payload_bytes,
            fastqueue_block_alignment_bytes,
            fastqueue_write_block_bytes,
            fastqueue_record_stride_bytes,
            adapter_scratch_bytes: fastqueue_adapter_scratch_bytes,
            sink_capacity_bytes: fastqueue_sink_capacity_bytes,
            expected_peak_ingest_bytes_per_sec: fastqueue_expected_peak_ingest_bytes_per_sec,
            consumer_stall_budget_us: fastqueue_consumer_stall_budget_us,
        })?;
    }
    validate_staged_ingest_governor(StagedIngestGovernorInput {
        mode: startup_validation.ingest_lane_mode,
        queue_contract_satisfied: startup_validation.queue_contract_satisfied,
        disk_budget_hard_stop_required: startup_validation.disk_budget_hard_stop_required,
    })?;
    if startup_validation
        .writer_liveness_timeout
        .is_some_and(|timeout| timeout.is_zero())
    {
        return Err(DcqError::FailClosed(
            "writer_liveness_timeout must be greater than zero when configured",
        ));
    }
    if !startup_validation.retention_feasibility_check_enabled {
        return Err(DcqError::FailClosed(
            "retention_feasibility_check_enabled must remain true",
        ));
    }
    let retention_inputs =
        resolve_runtime_retention_inputs(startup_validation.retention_partitions, cert_profile)?;
    validate_retention_feasibility(startup_validation.retention_usable_bytes, &retention_inputs)?;
    Ok(())
}

pub(super) fn as_non_negative_profile_number(value: Option<&Value>) -> Option<f64> {
    value
        .and_then(|value| {
            value
                .as_f64()
                .or_else(|| value.as_u64().map(|raw| raw as f64))
        })
        .filter(|number| number.is_finite() && *number >= 0.0)
}

pub(super) fn resolve_profile_crc32c_min_throughput_gbps(
    cert_profile: &StorageProfile,
) -> Result<Crc32cThroughputGbps> {
    let thresholds = cert_profile
        .raw
        .get("crc32c_throughput_gbps_min")
        .and_then(Value::as_object)
        .ok_or(DcqError::FailClosed(
            "certified startup requires crc32c_throughput_gbps_min profile object",
        ))?;
    let tiny = as_non_negative_profile_number(thresholds.get("tiny")).ok_or(
        DcqError::FailClosed("profile crc32c_throughput_gbps_min.tiny must be non-negative"),
    )?;
    let small = as_non_negative_profile_number(thresholds.get("small")).ok_or(
        DcqError::FailClosed("profile crc32c_throughput_gbps_min.small must be non-negative"),
    )?;
    let medium = as_non_negative_profile_number(thresholds.get("medium")).ok_or(
        DcqError::FailClosed("profile crc32c_throughput_gbps_min.medium must be non-negative"),
    )?;
    let large = as_non_negative_profile_number(thresholds.get("large")).ok_or(
        DcqError::FailClosed("profile crc32c_throughput_gbps_min.large must be non-negative"),
    )?;
    Ok(Crc32cThroughputGbps {
        tiny,
        small,
        medium,
        large,
    })
}

pub(super) fn validate_runtime_startup_crc_and_streaming_store_policy(
    startup_validation: RuntimeStartupValidationInput<'_>,
    cert_profile: Option<&StorageProfile>,
    certified_requested: bool,
) -> Result<()> {
    if !certified_requested {
        return Ok(());
    }
    let Some(cert_profile) = cert_profile else {
        return Ok(());
    };

    if crate::barrier::runtime_durability_timing_enabled() {
        return Err(DcqError::FailClosed(
            "certified startup forbids DCQ_RUNTIME_DURABILITY_TIMING on append hot path",
        ));
    }

    let streaming_store_enabled = startup_validation.streaming_store_cutoff_bytes > 0
        || startup_validation.raw_streaming_store_cutoff_bytes > 0;
    if streaming_store_enabled && !startup_validation.append_streaming_store_runtime_verified {
        return Err(DcqError::FailClosed(
            "certified startup requires streaming-store runtime verification when cutoffs are enabled",
        ));
    }

    let throughput_min = resolve_profile_crc32c_min_throughput_gbps(cert_profile)?;
    let _measured = validate_crc32c_startup_dispatch_and_throughput(
        true,
        startup_validation.require_single_pass_crc32c,
        startup_validation.append_selected_crc_kernel_family,
        Some(throughput_min),
        startup_validation.crc32c_startup_benchmark_iterations,
    )?;

    Ok(())
}

pub(super) fn source_kind_is_dbn_surface(source_kind: &str) -> bool {
    source_kind == "upstream_dbn" || source_kind == "edge_normalized"
}

pub(super) fn validate_runtime_normalize_into_segment_policy(
    startup_validation: RuntimeStartupValidationInput<'_>,
    cert_profile: Option<&StorageProfile>,
) -> Result<()> {
    let Some(profile) = cert_profile else {
        return Ok(());
    };
    let host_class = profile.host_class.as_deref();
    if host_class != Some("bare_metal") && host_class != Some("shared_vcpu") {
        return Ok(());
    }

    let dbn_surface_enabled = startup_validation
        .dbn_surface_validation
        .iter()
        .any(|surface| surface.enabled && source_kind_is_dbn_surface(surface.source_kind));
    if host_class == Some("bare_metal") && !startup_validation.normalize_into_segment {
        return Err(DcqError::FailClosed(
            "certified bare-metal runtime requires normalize_into_segment=true",
        ));
    }
    if host_class == Some("shared_vcpu")
        && dbn_surface_enabled
        && !startup_validation.normalize_into_segment
    {
        return Err(DcqError::FailClosed(
            "certified shared-vcpu runtime requires normalize_into_segment=true for DBN surfaces",
        ));
    }

    for surface in startup_validation.dbn_surface_validation {
        if !surface.enabled || !source_kind_is_dbn_surface(surface.source_kind) {
            continue;
        }
        if !surface.micro_kernel_available {
            return Err(DcqError::FailClosed(
                "certified runtime requires DBN micro-kernel availability for every enabled DBN surface",
            ));
        }
        if !surface.bounded_no_allocation_emission {
            return Err(DcqError::FailClosed(
                "certified runtime requires bounded no-allocation normalize-into-segment emission for every enabled DBN surface",
            ));
        }
        if !surface.kernel_pack_bound {
            return Err(DcqError::FailClosed(
                "certified runtime requires DBN kernel pack binding for every enabled DBN surface",
            ));
        }
        if !surface.kernel_identity_bound {
            return Err(DcqError::FailClosed(
                "certified runtime requires DBN kernel identity binding for every enabled DBN surface",
            ));
        }
        if !surface.rtype_kernel_coverage_complete {
            return Err(DcqError::FailClosed(
                "certified runtime requires per-rtype DBN kernel coverage for every enabled DBN surface",
            ));
        }
        if !surface.hot_field_coverage_complete {
            return Err(DcqError::FailClosed(
                "certified runtime requires DBN hot-field coverage attestation for every enabled DBN surface",
            ));
        }
        if !surface.tuning_lock_bound {
            return Err(DcqError::FailClosed(
                "certified runtime requires DBN kernel identity binding to the tuning lock",
            ));
        }
    }

    Ok(())
}

pub(super) fn validate_runtime_startup_path_filesystem_gates(
    startup_validation: RuntimeStartupValidationInput<'_>,
) -> Result<()> {
    let tier_paths_required = startup_validation.tier_root_raw_candidate_must_differ;
    let tier_paths_present = startup_validation.tier_root_raw.is_some()
        || startup_validation.tier_root_candidate.is_some()
        || startup_validation.tier_root_quarantine.is_some();
    if tier_paths_required || tier_paths_present {
        let raw_root = startup_validation
            .tier_root_raw
            .ok_or(DcqError::FailClosed(
                "tier-root filesystem validation requires dcq_root_raw path",
            ))?;
        let base_root = startup_validation
            .tier_root_candidate
            .ok_or(DcqError::FailClosed(
                "tier-root filesystem validation requires dcq_root_candidate path",
            ))?;
        let quarantine_root =
            startup_validation
                .tier_root_quarantine
                .ok_or(DcqError::FailClosed(
                    "tier-root filesystem validation requires dcq_root_quarantine path",
                ))?;
        validate_tier_filesystem_isolation(
            raw_root,
            base_root,
            quarantine_root,
            startup_validation.tier_root_raw_candidate_must_differ,
            startup_validation.tier_root_quarantine_may_differ,
        )?;
    }

    if startup_validation.segment_manifest_enabled {
        let manifest_path =
            startup_validation
                .segment_manifest_path
                .ok_or(DcqError::FailClosed(
                    "segment_manifest_enabled requires segment_manifest_path",
                ))?;
        let partition_dir =
            startup_validation
                .segment_manifest_partition_dir
                .ok_or(DcqError::FailClosed(
                    "segment_manifest_enabled requires segment manifest partition directory",
                ))?;
        validate_manifest_same_filesystem(manifest_path, partition_dir)?;
    }

    let tuning_paths_present = startup_validation.tuning_report_path.is_some()
        || startup_validation.tuning_lock_path.is_some()
        || startup_validation.tuning_surface_schema_path.is_some();
    if tuning_paths_present {
        let partition_dir = startup_validation
            .tuning_partition_dir
            .ok_or(DcqError::FailClosed(
                "tuning path validation requires tuning_partition_dir",
            ))?;
        let tuning_report_path =
            startup_validation
                .tuning_report_path
                .ok_or(DcqError::FailClosed(
                    "tuning path validation requires tuning_report_path",
                ))?;
        let tuning_lock_path = startup_validation
            .tuning_lock_path
            .ok_or(DcqError::FailClosed(
                "tuning path validation requires tuning_lock_path",
            ))?;
        let tuning_surface_schema_path =
            startup_validation
                .tuning_surface_schema_path
                .ok_or(DcqError::FailClosed(
                    "tuning path validation requires tuning_surface_schema_path",
                ))?;
        validate_tuning_paths_same_fs(
            partition_dir,
            tuning_report_path,
            tuning_lock_path,
            tuning_surface_schema_path,
        )?;
    }

    Ok(())
}
