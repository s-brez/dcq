use super::*;

fn default_profiles_path() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(DEFAULT_PROFILE_FILE)
}

fn minimal_tuning_report(
    cert_profile_id: &str,
    cert_profile_digest: &str,
    profiles_file_digest: &str,
    performance_claims_enabled: bool,
) -> Value {
    let mut report = serde_json::Map::new();
    report.insert(
        "cert_profile_id".to_string(),
        Value::String(cert_profile_id.to_string()),
    );
    report.insert(
        "cert_profile_digest".to_string(),
        Value::String(cert_profile_digest.to_string()),
    );
    report.insert(
        "profiles_file_digest".to_string(),
        Value::String(profiles_file_digest.to_string()),
    );
    report.insert(
        "cpu_model".to_string(),
        Value::String("unknown".to_string()),
    );
    report.insert("cpu_cache_sizes".to_string(), Value::Null);
    report.insert(
        "kernel_release".to_string(),
        Value::String(std::env::consts::OS.to_string()),
    );
    report.insert("filesystem_type".to_string(), Value::Null);
    report.insert("mount_options".to_string(), Value::Null);
    report.insert("ext4_fast_commit_enabled".to_string(), Value::Null);
    report.insert("nvme_power_policy_effective".to_string(), Value::Null);
    report.insert("cpu_microcode_version".to_string(), Value::Null);
    report.insert("effective_block_layer_params".to_string(), Value::Null);
    report.insert("cgroup_cpu_max".to_string(), Value::Null);
    report.insert("cgroup_cpu_stat".to_string(), Value::Null);
    report.insert("cgroup_cpu_pressure".to_string(), Value::Null);
    report.insert("cgroup_io_max".to_string(), Value::Null);
    report.insert("cgroup_io_stat".to_string(), Value::Null);
    report.insert("cgroup_io_pressure".to_string(), Value::Null);
    report.insert("cpu_signals_unavailable".to_string(), Value::Bool(false));
    report.insert(
        "performance_claims_enabled".to_string(),
        Value::Bool(performance_claims_enabled),
    );
    report.insert(
        "barrier_backend".to_string(),
        Value::String("syscall".to_string()),
    );
    report.insert("io_uring_setup_flags_effective".to_string(), Value::Null);
    report.insert("io_uring_supported_optional_flags".to_string(), Value::Null);
    report.insert("io_uring_enabled_flags_effective".to_string(), Value::Null);
    report.insert("io_uring_opcode_availability".to_string(), Value::Null);
    report.insert("io_uring_latency_histograms".to_string(), Value::Null);
    report.insert(
        "fixed_file_registration_supported".to_string(),
        Value::Bool(false),
    );
    report.insert("timer_slack_ns".to_string(), Value::Null);
    report.insert(
        "seal_controller_mode".to_string(),
        Value::String("seal_by_flag".to_string()),
    );
    report.insert(
        "roll_guard_bytes_effective".to_string(),
        Value::Number(134_217_728_u64.into()),
    );
    report.insert(
        "roll_guard_bytes_min".to_string(),
        Value::Number(67_108_864_u64.into()),
    );
    report.insert(
        "roll_guard_bytes_max".to_string(),
        Value::Number(268_435_456_u64.into()),
    );
    report.insert("roll_guard_safety_factor".to_string(), Value::from(1.2));
    report.insert(
        "segment_prepare_p99_us".to_string(),
        Value::Number(1200_u64.into()),
    );
    report.insert(
        "pinned_hot_window_bytes_candidate".to_string(),
        Value::Number(0_u64.into()),
    );
    report.insert(
        "pinned_hot_window_bytes_raw".to_string(),
        Value::Number(0_u64.into()),
    );
    report.insert(
        "selected_parameters".to_string(),
        json!({"commit_max_delay_us": 50}),
    );
    report.insert(
        "crc_kernel_selected".to_string(),
        Value::String("software".to_string()),
    );
    report.insert("crc_kernel_throughput".to_string(), Value::Null);
    report.insert(
        "writeback_lag_bytes_at_barrier_issue".to_string(),
        json!({"p99": 0}),
    );
    report.insert(
        "tuning_repetitions".to_string(),
        Value::Number(1_u64.into()),
    );
    report.insert(
        "tuning_warmup_observations".to_string(),
        Value::Number(0_u64.into()),
    );
    report.insert(
        "tuning_min_observations".to_string(),
        Value::Number(1_u64.into()),
    );
    report.insert("tuning_noise_mad_ratio".to_string(), Value::from(0.0));
    report.insert(
        "tuning_noise_threshold_ratio".to_string(),
        Value::from(0.25),
    );
    report.insert("tuning_noise_exceeded".to_string(), Value::Bool(false));
    report.insert(
        "tuning_tiebreaker_reason".to_string(),
        Value::String("p99_99_then_p99".to_string()),
    );
    report.insert(
        "under_load_cpu_on_ms".to_string(),
        Value::Number(10_u64.into()),
    );
    report.insert(
        "under_load_cpu_off_ms".to_string(),
        Value::Number(90_u64.into()),
    );
    report.insert(
        "under_load_io_rate_bytes_per_sec".to_string(),
        Value::Number(0_u64.into()),
    );
    report.insert(
        "under_load_io_write_bytes".to_string(),
        Value::Number(0_u64.into()),
    );
    report.insert(
        "under_load_io_fsync_interval_ms".to_string(),
        Value::Number(10_u64.into()),
    );
    report.insert("l_sys_distributions".to_string(), Value::Null);
    report.insert("l_fsync_percentiles".to_string(), Value::Null);
    report.insert("b_disk_seq_bytes_per_sec".to_string(), Value::Null);
    report.insert("latency_distributions".to_string(), Value::Null);
    report.insert("ratio_visibility_r50".to_string(), Value::from(1.0));
    report.insert("ratio_visibility_r99".to_string(), Value::from(1.0));
    report.insert("ratio_commit_rc99".to_string(), Value::from(1.0));
    report.insert("barrier_bytes_during_flush".to_string(), Value::from(0.0));
    report.insert(
        "barrier_bytes_trace_unavailable".to_string(),
        Value::Bool(true),
    );
    report.insert("wake_to_run_q50_us".to_string(), Value::from(20.0));
    report.insert("wake_to_run_q90_us".to_string(), Value::from(80.0));
    report.insert("wake_to_run_q99_us".to_string(), Value::from(140.0));
    report.insert("waitpkg_effective".to_string(), Value::Bool(false));
    report.insert(
        "barrier_coordinator_max_in_flight".to_string(),
        Value::Number(1_u64.into()),
    );
    report.insert("barrier_concurrency_probe".to_string(), Value::Null);
    report.insert("scheduler_signal_blind".to_string(), Value::Bool(false));
    report.insert(
        "commit_max_delay_us_resolved".to_string(),
        Value::Number(50_u64.into()),
    );
    report.insert(
        "commit_max_records_resolved".to_string(),
        Value::Number(1024_u64.into()),
    );
    report.insert(
        "max_uncommitted_bytes_resolved".to_string(),
        Value::Number(1_048_576_u64.into()),
    );
    report.insert(
        "durability_max_delay_us_resolved".to_string(),
        Value::Number(100_u64.into()),
    );
    report.insert("steal_ratio_threshold".to_string(), Value::from(0.05));
    report.insert("steal_ratio_ts".to_string(), Value::Array(Vec::new()));
    report.insert(
        "dbn_normalization_kernel".to_string(),
        Value::String("dbn_kernel_v1".to_string()),
    );
    report.insert(
        "dbn_kernel_identity_hash".to_string(),
        Value::String(sha256_hex(b"dbn-kernel-v1")),
    );
    report.insert(
        "dbn_kernel_pack_id".to_string(),
        Value::String("dbn-pack-v1".to_string()),
    );
    report.insert(
        "dbn_kernel_pack_inputs".to_string(),
        json!({"payload_lineage_id": "v1", "normalization_profile_id": "v1"}),
    );
    report.insert(
        "shared_vcpu_decision_trace".to_string(),
        Value::Array(Vec::new()),
    );
    report.insert(
        "streaming_store_cutoff_bytes".to_string(),
        Value::Number(0_u64.into()),
    );
    report.insert(
        "streaming_store_cutoff_candidates_bytes".to_string(),
        json!([0]),
    );
    report.insert(
        "raw_streaming_store_cutoff_bytes".to_string(),
        Value::Number(0_u64.into()),
    );
    report.insert(
        "raw_streaming_store_cutoff_candidates_bytes".to_string(),
        json!([0]),
    );
    report.insert(
        "raw_post_commit_fadvise_dontneed_bytes".to_string(),
        Value::Number(0_u64.into()),
    );
    report.insert(
        "raw_cache_hot_window_bytes".to_string(),
        Value::Number(0_u64.into()),
    );
    report.insert(
        "dcq_build_tag".to_string(),
        Value::String(
            std::env::var("DCQ_BUILD_TAG").unwrap_or_else(|_| "non-certified".to_string()),
        ),
    );
    report.insert(
        "build_invocation".to_string(),
        Value::String(std::env::var("RUSTFLAGS").unwrap_or_default()),
    );
    Value::Object(report)
}

pub(crate) fn histogram_meta_artifact(observed_at_ns: u64) -> Value {
    json!({
        "expected_interval": 10_000.0,
        "encoding": "hdr_v2",
        "window_start_ns": observed_at_ns,
        "window_end_ns": observed_at_ns.saturating_add(120_000_000_000_u64),
        "co_correction_applied": true,
        "histogram_id": "commit_latency_us"
    })
}

pub(crate) fn write_certification_histogram_artifacts(run_dir: &Path, observed_at_ns: u64) {
    write_json_artifact(
        &run_dir.join("histogram_meta.json"),
        histogram_meta_artifact(observed_at_ns),
    );
    write_artifact(
        &run_dir.join("histogram_raw.hdr"),
        &histogram_to_bytes(&certification_raw_histogram()),
    );
    write_artifact(
        &run_dir.join("histogram_co.hdr"),
        &histogram_to_bytes(&certification_co_histogram()),
    );
    write_artifact(
        &run_dir.join("generator_jitter_histogram.hdr"),
        &histogram_to_bytes(&certification_generator_jitter_histogram()),
    );
}

pub(crate) fn emit_minimal_cert_artifacts(
    run_dir: &Path,
    eval: &CertEvaluation,
    profile: &StorageProfile,
) -> BTreeMap<String, String> {
    let mut digests = BTreeMap::new();
    let observed_at_ns = utc_now_ns();
    let cert_state = cert_state_name(eval.cert_state);
    let cert_claim_scope = cert_claim_scope_name(eval.cert_claim_scope);

    let profiles_path = default_profiles_path();
    let profiles = load_storage_profiles_file(&profiles_path).expect("load storage profiles");
    let cert_profile_id = profile.cert_profile_id.clone();
    let cert_profile_digest = cert_profile_digest_sha256(profile).expect("profile digest");
    let profiles_file_digest =
        profiles_file_digest_sha256(&profiles_path).expect("profiles digest");

    let tuning_plan = json!({
        "sweep_order": [
            "commit_max_delay_us",
            "durability_max_delay_us",
            "max_uncommitted_bytes"
        ],
        "candidate_sets": {
            "commit_max_delay_us": [50, 100],
            "durability_max_delay_us": [100, 200],
            "max_uncommitted_bytes": [1048576, 2097152]
        },
        "tuning_repetitions": 1,
        "tuning_warmup_observations": 0,
        "tuning_min_observations": 1,
        "evaluation_budget_max": 3,
        "tiebreak_order": ["p99_99", "p99", "mean", "value", "id"],
        "deterministic": true
    });
    let tuning_plan_digest =
        canonical_json_sha256(&tuning_plan).expect("canonical tuning plan digest");

    let probe_results = json!({
        "probe_contract_version": PROBE_CONTRACT_VERSION,
        "probe_set_id": PROBE_SET_ID,
        "probes": required_probe_ids()
            .iter()
            .enumerate()
            .map(|(idx, probe_id)| {
                json!({
                    "probe_id": probe_id,
                    "inputs": {"sample_count": idx + 1},
                    "status": "pass",
                    "observed_value": {"score": idx + 1},
                    "expected_value": {"score": idx + 1},
                    "not_certified_code": null
                })
            })
            .collect::<Vec<_>>(),
        "observed_at_ns": observed_at_ns,
    });
    let gate_definitions = json!({
        "commit_latency_p99_us_max": 10_000,
        "commit_latency_p99_99_us_max": 20_000,
        "generator_underdrive_ratio_max": 0.01
    });
    let gate_pack_material = json!({
        "cert_profile_id": cert_profile_id,
        "cert_version": profiles.cert_version,
        "gate_definitions": gate_definitions,
        "probe_list": required_probe_ids(),
        "probe_contract_version": PROBE_CONTRACT_VERSION,
        "probe_set_id": PROBE_SET_ID
    });
    let gate_pack_digest =
        canonical_json_sha256(&gate_pack_material).expect("canonical gate pack digest");
    let gate_definitions_digest = canonical_json_sha256(
        gate_pack_material
            .get("gate_definitions")
            .expect("gate_definitions"),
    )
    .expect("gate definitions digest");
    let probe_list_digest = canonical_json_sha256(
        gate_pack_material
            .get("probe_list")
            .expect("probe_list present"),
    )
    .expect("probe list digest");

    let host_signature_material = json!({
        "os": std::env::consts::OS,
        "arch": std::env::consts::ARCH,
        "wsl2": dcq::detect_wsl2_environment()
    });
    let host_signature_hash =
        canonical_json_sha256(&host_signature_material).expect("host signature digest");

    let mut reasons = eval.reasons.clone();
    if cert_state != "certified" && reasons.is_empty() {
        reasons.push("NOT_CERTIFIED_PREFLIGHT".to_string());
    }

    write_json_artifact(
        &run_dir.join("cert_state.json"),
        json!({
            "cert_state": cert_state,
            "reasons": reasons,
            "observed_at_ns": observed_at_ns,
        }),
    );
    write_json_artifact(
        &run_dir.join("cert_claim_scope.json"),
        json!({
            "cert_claim_scope": cert_claim_scope,
            "observed_at_ns": observed_at_ns,
        }),
    );
    write_json_artifact(
        &run_dir.join("cert_claims_allowed.json"),
        json!({
            "dcq_cert_claims_allowed": eval.dcq_cert_claims_allowed,
            "observed_at_ns": observed_at_ns,
        }),
    );

    write_json_artifact(
        &run_dir.join("dcq_env_signature.json"),
        json!({
            "libc_family": "glibc",
            "libc_version": "2.39",
            "ld_so_build_id": null,
            "userspace_env_forbidden": {"LD_PRELOAD": null},
            "nvme_core_default_ps_max_latency_us": null,
            "nvme_power_policy_effective": null,
            "signal_availability": {
                "psi_cpu": false,
                "psi_io": false,
                "cgroup_v2": true,
                "cpu_max": true,
                "cpu_stat": true
            },
            "block_write_cache_mode": "write through",
            "block_flush_fua_supported": true,
            "observed_at_ns": observed_at_ns,
        }),
    );
    let transport_manifest = transport_manifest_fixture();
    write_json_artifact(
        &run_dir.join("dcq_preflight_checklist.json"),
        json!({
            "mount_options": {"status":"pass", "details": {}},
            "sysctl_required": {"status":"not_applicable", "details": {}},
            "nvme_power_policy_required": {"status":"not_applicable", "details": {}},
            "cpu_latency_policy_required": {"status":"not_applicable", "details": {}},
            "io_uring_effective_flags": {"status":"not_applicable", "details": {}},
            "rtla": {
                "timerlat_available": false,
                "osnoise_available": false,
                "timerlat_version": null,
                "osnoise_version": null
            },
            "transport_negotiation": {
                "transport_profile_id": transport_manifest.transport_profile_id.as_str(),
                "transport_profile_version": transport_manifest.transport_profile_version,
                "transport_capability_epoch": transport_manifest.transport_capability_epoch,
                "transport_capability_digest": transport_capability_manifest_digest_sha256(
                    &transport_manifest,
                )
                .expect("transport manifest digest")
            },
            "observed_at_ns": observed_at_ns,
        }),
    );
    write_json_artifact(&run_dir.join("dcq_probe_results.json"), probe_results);
    write_json_artifact(
        &run_dir.join("dcq_tuning_lock.json"),
        json!({
            "cert_profile_id": cert_profile_id,
            "cert_profile_digest": cert_profile_digest,
            "profiles_file_digest": profiles_file_digest,
            "host_signature_hash": host_signature_hash,
            "resolved_settings": {
                "commit_max_delay_us": 50,
                "raw_streaming_store_cutoff_bytes": 0,
                "seal_controller_mode": "seal_by_flag",
                "streaming_store_cutoff_bytes": 0
            },
            "objective_metrics": {"commit_latency_p99_us": 210.0},
            "under_load_pass": true,
            "waitpkg_effective": false,
            "wake_to_run_q99_us": 140.0,
            "flush_floor_p99_us": 300.0,
            "ratio_commit_rc99": 1.0,
            "rejection_reasons": [],
            "tuning_plan_digest": tuning_plan_digest,
            "tuning_evaluations_total": 3,
            "dbn_normalization_kernel": "dbn_kernel_v1",
            "dbn_kernel_identity_hash": sha256_hex(b"dbn-kernel-v1"),
            "effective_block_layer_params": null,
        }),
    );
    write_json_artifact(&run_dir.join("tuning_plan.json"), tuning_plan);
    write_json_artifact(
        &run_dir.join("tuning_report.json"),
        minimal_tuning_report(
            &cert_profile_id,
            &cert_profile_digest,
            &profiles_file_digest,
            false,
        ),
    );
    write_json_artifact(
        &run_dir.join("tuning_surface_schema.json"),
        json!({
            "knobs": [
                {
                    "name": "commit_max_delay_us",
                    "type": "u64",
                    "default": 50,
                    "certified_bounds": {"min": 25, "max": 250},
                    "objective_class": "durability_latency_primary",
                    "plane": "durability",
                    "measurement_hook": "dcq_commit_latency_us"
                },
                {
                    "name": "seal_controller_mode",
                    "type": "enum",
                    "default": "seal_by_flag",
                    "read_only": true,
                    "objective_class": "durability_latency_primary",
                    "plane": "durability",
                    "measurement_hook": "dcq_commit_latency_us"
                },
                {
                    "name": "streaming_store_cutoff_bytes",
                    "type": "u64",
                    "default": 0,
                    "certified_bounds": {"min": 0, "max": 1048576},
                    "objective_class": "throughput_secondary",
                    "plane": "throughput",
                    "measurement_hook": "dcq_raw_streaming_store_bytes_total",
                    "candidate_set": [0, 262144, 524288]
                },
                {
                    "name": "raw_streaming_store_cutoff_bytes",
                    "type": "u64",
                    "default": 0,
                    "certified_bounds": {"min": 0, "max": 1048576},
                    "objective_class": "throughput_secondary",
                    "plane": "throughput",
                    "measurement_hook": "dcq_raw_streaming_store_bytes_total",
                    "candidate_set": [0, 262144, 524288]
                }
            ],
            "objective_metrics": [
                "visibility_p99_99_us",
                "commit_p99_us",
                "throughput_records_per_sec",
                "writeback_lag_bytes_at_barrier_issue"
            ]
        }),
    );
    write_json_artifact(
        &run_dir.join("tuning_plan_digest.json"),
        json!({
            "tuning_plan_digest": tuning_plan_digest,
            "algorithm": "sha256"
        }),
    );
    write_json_artifact(
        &run_dir.join("gate_pack_version.json"),
        json!({
            "gate_pack_digest_sha256": gate_pack_digest,
            "cert_profile_id": cert_profile_id,
            "cert_version": profiles.cert_version,
            "probe_contract_version": PROBE_CONTRACT_VERSION,
            "probe_set_id": PROBE_SET_ID,
            "gate_definitions_digest_sha256": gate_definitions_digest,
            "probe_list_digest_sha256": probe_list_digest
        }),
    );
    write_json_artifact(
        &run_dir.join("profiles_file_digest.json"),
        json!({
            "digest_sha256": profiles_file_digest,
            "profiles_file_path": profiles_path.display().to_string(),
            "observed_at_ns": observed_at_ns
        }),
    );
    write_json_artifact(
        &run_dir.join("cert_profile_digest.json"),
        json!({
            "cert_profile_id": cert_profile_id,
            "digest_sha256": cert_profile_digest,
            "probes_required": null,
            "observed_at_ns": observed_at_ns
        }),
    );

    let ceiling_gap_entry = json!({
        "ts_ns": observed_at_ns,
        "commit_latency_p50_us": 100.0,
        "commit_latency_p99_us": 150.0,
        "commit_latency_p99_9_us": 180.0,
        "commit_latency_p99_99_us": 220.0,
        "dcq_cpu_steal_ratio": null,
        "dcq_cpu_throttle_ratio": null,
        "l_cc_p99_ns": null,
        "ratio_commit_rc99": 1.0,
        "flush_floor_p99_us": 300.0,
        "writeback_lag_bytes_at_barrier_issue_p99": 0.0,
        "append_minor_faults_delta": 0.0,
        "cert_state": cert_state,
        "dcq_cpu_signals_unavailable": false,
        "dcq_cert_claims_allowed": eval.dcq_cert_claims_allowed,
        "ceiling_gap_class": "unknown"
    });
    write_json_artifact(
        &run_dir.join("ceiling_gap_summary.json"),
        json!({
            "class_fractions": {
                "scheduler_bound": 0.0,
                "cacheline_bound": 0.0,
                "disk_bound": 0.0,
                "pagefault_bound": 0.0,
                "io_uring_misconfig": 0.0,
                "unknown": 1.0
            },
            "worst_seconds": [
                {
                    "ts_ns": observed_at_ns,
                    "commit_latency_p99_99_us": 220.0,
                    "ceiling_gap_class": "unknown",
                    "bundle_snapshot": ceiling_gap_entry
                }
            ],
            "total_seconds": 1
        }),
    );
    write_jsonl_artifact(
        &run_dir.join("ceiling_gap_bundle_v2.jsonl"),
        std::slice::from_ref(&ceiling_gap_entry),
    );

    write_json_artifact(
        &run_dir.join("offered_rate_ts.json"),
        json!([
            {"ts_ns": observed_at_ns, "rate_per_sec": 100.0}
        ]),
    );
    write_json_artifact(
        &run_dir.join("achieved_rate_ts.json"),
        json!([
            {"ts_ns": observed_at_ns, "rate_per_sec": 100.0}
        ]),
    );
    write_json_artifact(
        &run_dir.join("capture_mode_change.json"),
        json!({
            "control_scope_kind": "market_data_surface",
            "control_scope_id": "md.EXAMPLE.market",
            "capture_mode_change_id": "capture-mode-change-1",
            "capture_mode": "best_effort_salvage",
            "guarantee_claim_active": false,
            "requalification_required": true,
            "reason_code": "NOT_CERTIFIED_PREFLIGHT",
            "reason_class": "capture_best_effort_salvage",
            "failure_response_class": "degrade_closed_continue",
            "affected_scope": "md.EXAMPLE.market",
            "closed_authority": "guarantee_claim",
            "continuity_action": "continue_capture_non_guaranteed",
            "claim_impact": "guarantee_revoked",
            "human_resume_required": false,
            "resume_evidence_required": [],
            "drill_id": null
        }),
    );
    write_jsonl_artifact(
        &run_dir.join("vm_writeback_ts.jsonl"),
        &[json!({
            "ts_ns": observed_at_ns,
            "vmstat_dirty": 0,
            "vmstat_writeback": 0,
            "meminfo_dirty_kb": 0,
            "meminfo_writeback_kb": 0,
            "dirty_ratio": 0.0,
            "dirty_background_ratio": 0.0
        })],
    );
    write_json_artifact(
        &run_dir.join("io_uring_taskwork_summary.json"),
        json!({
            "observed_at_ns": observed_at_ns,
            "taskwork_events_total": 0,
            "taskwork_events_cross_thread_total": 0
        }),
    );
    write_certification_histogram_artifacts(run_dir, observed_at_ns);
    write_json_artifact(
        &run_dir.join("benchmark_stability.json"),
        benchmark_stability_artifact(),
    );
    write_json_artifact(
        &run_dir.join("rtla_timerlat.json"),
        json!({
            "tool_version": "rtla-unknown",
            "coverage_ratio": 0.0,
            "window_start_ns": observed_at_ns,
            "window_end_ns": observed_at_ns + 1_000_000_000_u64,
            "command": null,
            "raw_output_path": null
        }),
    );
    write_json_artifact(
        &run_dir.join("rtla_osnoise.json"),
        json!({
            "tool_version": "rtla-unknown",
            "coverage_ratio": 0.0,
            "window_start_ns": observed_at_ns,
            "window_end_ns": observed_at_ns + 1_000_000_000_u64,
            "command": null,
            "raw_output_path": null
        }),
    );
    write_perf_diag_artifacts(run_dir, observed_at_ns);

    for artifact in [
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
        "capture_mode_change.json",
        "vm_writeback_ts.jsonl",
        "io_uring_taskwork_summary.json",
        "histogram_meta.json",
        "histogram_raw.hdr",
        "histogram_co.hdr",
        "generator_jitter_histogram.hdr",
        "benchmark_stability.json",
        "rtla_timerlat.json",
        "rtla_osnoise.json",
        "perf_diag.json",
        "perf_diag_unavailable.json",
        "perf_diag_bundle.tar.zst",
    ] {
        let path = run_dir.join(artifact);
        digests.insert(artifact.to_string(), sha256_file(&path));
    }

    digests
}
