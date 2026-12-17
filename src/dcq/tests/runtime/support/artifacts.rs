use super::*;

pub(crate) fn scrub_startup_policy_profile(
    scrub_budget_bytes_per_sec: u64,
    scrub_max_interval: u64,
    scrub_startup_catchup: bool,
) -> StorageProfile {
    let mut defaults = Map::new();
    defaults.insert(
        "scrub_budget_bytes_per_sec".to_string(),
        Value::from(scrub_budget_bytes_per_sec),
    );
    defaults.insert(
        "scrub_max_interval".to_string(),
        Value::from(scrub_max_interval),
    );
    defaults.insert(
        "scrub_startup_catchup".to_string(),
        Value::Bool(scrub_startup_catchup),
    );
    defaults.insert(
        "scrub_lag_hard_stop_timeout".to_string(),
        Value::from(120u64),
    );
    defaults.insert(
        "expected_peak_ingest_bytes_per_sec".to_string(),
        Value::from(0u64),
    );
    StorageProfile {
        cert_profile_id: "runtime-scrub-policy".to_string(),
        cert_version: Some("vtest".to_string()),
        target_cpu: Some("x86-64-v3".to_string()),
        host_class: Some("shared_vcpu".to_string()),
        defaults,
        write_profiles_allowed: vec!["mmap_shared_async".to_string()],
        raw: Map::new(),
    }
}

pub(crate) fn write_required_cert_artifacts(run_dir: &Path, barrier_backend: Option<&str>) {
    for file_name in required_cert_artifact_filenames(barrier_backend) {
        std::fs::write(run_dir.join(file_name), b"artifact").expect("write cert artifact");
    }
    write_append_hot_path_evidence(run_dir, &[], 0);
}

pub(crate) fn write_append_hot_path_evidence(
    run_dir: &Path,
    observed_syscalls: &[&str],
    observed_alloc_count: u64,
) {
    write_append_hot_path_evidence_with_options(
        run_dir,
        observed_syscalls,
        observed_alloc_count,
        0,
        true,
    );
}

pub(crate) fn write_append_hot_path_evidence_with_options(
    run_dir: &Path,
    observed_syscalls: &[&str],
    observed_alloc_count: u64,
    observed_lock_count: u64,
    lock_guard_verified: bool,
) {
    write_append_hot_path_evidence_with_extended_options(
        run_dir,
        observed_syscalls,
        observed_alloc_count,
        AppendHotPathEvidenceOptions {
            observed_lock_count,
            lock_guard_verified,
            ..AppendHotPathEvidenceOptions::default()
        },
    );
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct AppendHotPathEvidenceOptions {
    pub(crate) observed_lock_count: u64,
    pub(crate) observed_formatting_count: u64,
    pub(crate) observed_atomic_rmw_count: u64,
    pub(crate) lock_guard_verified: bool,
    pub(crate) formatting_guard_verified: bool,
    pub(crate) atomic_rmw_guard_verified: bool,
}

impl Default for AppendHotPathEvidenceOptions {
    fn default() -> Self {
        Self {
            observed_lock_count: 0,
            observed_formatting_count: 0,
            observed_atomic_rmw_count: 0,
            lock_guard_verified: true,
            formatting_guard_verified: true,
            atomic_rmw_guard_verified: true,
        }
    }
}

pub(crate) fn write_append_hot_path_evidence_with_extended_options(
    run_dir: &Path,
    observed_syscalls: &[&str],
    observed_alloc_count: u64,
    options: AppendHotPathEvidenceOptions,
) {
    let payload = json!({
        "schema_version": 1u64,
        "sampling_mode": "deterministic",
        "syscall_guard_verified": true,
        "allocator_guard_verified": true,
        "lock_guard_verified": options.lock_guard_verified,
        "formatting_guard_verified": options.formatting_guard_verified,
        "atomic_rmw_guard_verified": options.atomic_rmw_guard_verified,
        "thread_role": "writer_append",
        "thread_id": current_test_thread_id(),
        "observed_syscalls": observed_syscalls,
        "observed_alloc_count": observed_alloc_count,
        "observed_lock_count": options.observed_lock_count,
        "observed_formatting_count": options.observed_formatting_count,
        "observed_atomic_rmw_count": options.observed_atomic_rmw_count,
    });
    std::fs::write(
        run_dir.join("append_hot_path_evidence.json"),
        serde_json::to_vec(&payload).expect("encode append hot-path evidence"),
    )
    .expect("write append hot-path evidence");
}

pub(crate) fn background_io_profile(
    cgroup_enabled: bool,
    cgroup_path: &str,
    read_max: u64,
    write_max: u64,
    read_budget: u64,
    syscall_budget: u64,
    throttle_factor: f64,
) -> StorageProfile {
    let mut defaults = Map::new();
    defaults.insert(
        "bg_io_cgroup_enabled".to_string(),
        Value::Bool(cgroup_enabled),
    );
    defaults.insert(
        "bg_io_cgroup_path".to_string(),
        Value::String(cgroup_path.to_string()),
    );
    defaults.insert(
        "bg_io_read_max_bytes_per_sec".to_string(),
        Value::from(read_max),
    );
    defaults.insert(
        "bg_io_write_max_bytes_per_sec".to_string(),
        Value::from(write_max),
    );
    defaults.insert(
        "bg_read_budget_bytes_per_sec".to_string(),
        Value::from(read_budget),
    );
    defaults.insert(
        "bg_syscall_budget_per_sec".to_string(),
        Value::from(syscall_budget),
    );
    defaults.insert(
        "bg_throttle_factor_some".to_string(),
        Value::from(throttle_factor),
    );
    StorageProfile {
        cert_profile_id: "runtime-test-profile".to_string(),
        cert_version: Some("vtest".to_string()),
        target_cpu: Some("x86-64-v3".to_string()),
        host_class: Some("shared_vcpu".to_string()),
        defaults,
        write_profiles_allowed: vec!["mmap_shared_async".to_string()],
        raw: Map::new(),
    }
}

pub(crate) fn control_loop_profile_defaults() -> StorageProfile {
    let mut defaults = Map::new();
    defaults.insert("commit_max_delay_us".to_string(), Value::from(75));
    defaults.insert("commit_max_records".to_string(), Value::from(512));
    defaults.insert("max_uncommitted_bytes".to_string(), Value::from(4096));
    defaults.insert("max_uncommitted_bytes_min".to_string(), Value::from(1024));
    defaults.insert("max_uncommitted_bytes_max".to_string(), Value::from(2048));
    defaults.insert("durability_max_delay_us".to_string(), Value::from(25));
    defaults.insert("durability_max_delay_us_min".to_string(), Value::from(50));
    defaults.insert("durability_max_delay_us_max".to_string(), Value::from(200));
    defaults.insert(
        "writeback_max_bytes_per_sec".to_string(),
        Value::from(1_000_000u64),
    );
    StorageProfile {
        cert_profile_id: "runtime-control-loop-profile".to_string(),
        cert_version: Some("vtest".to_string()),
        target_cpu: Some("x86-64-v3".to_string()),
        host_class: Some("shared_vcpu".to_string()),
        defaults,
        write_profiles_allowed: vec!["mmap_shared_async".to_string()],
        raw: Map::new(),
    }
}

pub(crate) fn startup_crc_gate_profile() -> StorageProfile {
    let mut raw = Map::new();
    raw.insert(
        "crc32c_throughput_gbps_min".to_string(),
        json!({
            "tiny": 0.0,
            "small": 0.0,
            "medium": 0.0,
            "large": 0.0
        }),
    );
    StorageProfile {
        cert_profile_id: "runtime-startup-crc-gate-profile".to_string(),
        cert_version: Some("vtest".to_string()),
        target_cpu: Some("x86-64-v3".to_string()),
        host_class: Some("shared_vcpu".to_string()),
        defaults: Map::new(),
        write_profiles_allowed: vec!["mmap_shared_async".to_string()],
        raw,
    }
}

pub(crate) fn write_matching_tuning_digest_artifacts(run_dir: &Path, locked_values: Option<Value>) {
    write_append_hot_path_evidence(run_dir, &[], 0);
    std::fs::write(
        run_dir.join("tuning_plan_digest.json"),
        br#"{"tuning_plan_digest":"digest-a"}"#,
    )
    .expect("write tuning_plan_digest artifact");
    let resolved_settings = locked_values.unwrap_or_else(|| {
        json!({
            "commit_max_delay_us": 50,
            "raw_streaming_store_cutoff_bytes": 0,
            "seal_controller_mode": "seal_by_flag",
            "streaming_store_cutoff_bytes": 0
        })
    });
    std::fs::write(
        run_dir.join("dcq_tuning_lock.json"),
        serde_json::to_vec(&runtime_tuning_lock_payload("digest-a", resolved_settings))
            .expect("encode dcq_tuning_lock artifact"),
    )
    .expect("write dcq_tuning_lock artifact");
    std::fs::write(
        run_dir.join("tuning_surface_schema.json"),
        serde_json::to_vec(&json!({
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
                    "certified_bounds": {"min": 0, "max": 1},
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
        }))
        .expect("encode tuning surface schema"),
    )
    .expect("write tuning surface schema");
}

pub(crate) fn runtime_tuning_lock_payload(
    tuning_plan_digest: &str,
    resolved_settings: Value,
) -> Value {
    let locked_values = resolved_settings.clone();
    json!({
        "cert_profile_id": "runtime-startup-crc-gate-profile",
        "cert_profile_digest": "digest-a",
        "profiles_file_digest": "digest-b",
        "host_signature_hash": runtime_host_signature_hash(),
        "resolved_settings": resolved_settings,
        "locked_values": locked_values,
        "objective_metrics": {
            "commit_latency_p99_us": 210.0
        },
        "under_load_pass": true,
        "waitpkg_effective": false,
        "wake_to_run_q99_us": 140.0,
        "flush_floor_p99_us": 300.0,
        "ratio_commit_rc99": 1.0,
        "rejection_reasons": [],
        "tuning_plan_digest": tuning_plan_digest,
        "tuning_evaluations_total": 3,
        "dbn_normalization_kernel": "dbn_kernel_v1",
        "dbn_kernel_identity_hash": dcq::canonical_json_sha256(&json!("dbn-kernel-v1"))
            .expect("dbn kernel hash"),
        "effective_block_layer_params": null
    })
}

pub(crate) fn runtime_host_signature_hash() -> String {
    dcq::canonical_json_sha256(&json!({
        "os": std::env::consts::OS,
        "arch": std::env::consts::ARCH,
        "wsl2": dcq::detect_wsl2_environment(),
    }))
    .expect("host signature hash")
}

pub(crate) fn write_runtime_tuning_lock_artifact(
    run_dir: &Path,
    tuning_plan_digest: &str,
    resolved_settings: Value,
) {
    std::fs::write(
        run_dir.join("dcq_tuning_lock.json"),
        serde_json::to_vec(&runtime_tuning_lock_payload(
            tuning_plan_digest,
            resolved_settings,
        ))
        .expect("encode dcq_tuning_lock artifact"),
    )
    .expect("write dcq_tuning_lock artifact");
}

pub(crate) fn run_certified_not_due_drift_tick_for_ceiling(
    run_dir: &Path,
    profile: &StorageProfile,
    scheduler_signals: SchedulerSignals,
) -> Value {
    write_append_hot_path_evidence(run_dir, &[], 0);
    let cert_paths = [run_dir];
    let observed_probe_ids = required_probe_ids_for_test();
    let decision = run_runtime_drift_tick(RuntimeDriftTickInput {
        certified_requested: true,
        cert_paths: &cert_paths,
        cert_profile: Some(profile),
        cert_profile_id: None,
        cert_profiles_dir: None,
        observed_probe_ids: Some(observed_probe_ids.as_slice()),
        cert_all_gates_passed: true,
        cert_dcq_enabled_partitions: 1,
        cert_os_is_windows: false,
        cert_is_wsl2: false,
        cert_durable_ack_attestation_valid: true,
        cert_dual_dc_archival_ready: true,
        cert_replay_index_ready: true,
        cert_windows_crash_coverage_ready: true,
        cert_shared_vcpu_profile: profile.host_class.as_deref() == Some("shared_vcpu"),
        cert_claim_scope_override: None,
        scheduler_thresholds: shared_thresholds(),
        scheduler_signals,
        maintenance_requests: SchedulerMaintenanceRequests::default(),
        append_hot_path_observed_syscalls: &[],
        append_hot_path_observed_alloc_count: 0,
        append_hot_path_observed_lock_count: 0,
        append_hot_path_observed_formatting_count: 0,
        append_hot_path_observed_atomic_rmw_count: 0,
        runtime_drift_recheck_seconds: 30,
        last_drift_check_seconds: 100,
        now_seconds: 129,
        redundancy_status: None,
        transport_epoch: None,
        prune_gate: None,
    })
    .expect("certified drift tick not due");
    assert!(!decision.drift_recheck_due);
    let ceiling = std::fs::read_to_string(run_dir.join("ceiling_gap_bundle_v2.jsonl"))
        .expect("read ceiling gap artifact");
    let line = ceiling.lines().last().expect("ceiling jsonl line");
    serde_json::from_str(line).expect("parse ceiling json")
}

pub(crate) fn bare_metal_cpu_isolation_profile() -> StorageProfile {
    let mut raw = Map::new();
    raw.insert(
        "os".to_string(),
        json!({
            "family": "linux",
            "version": "ubuntu-22.04"
        }),
    );
    raw.insert(
        "cpu_affinity".to_string(),
        json!({
            "append_thread_cpu_set": "2",
            "barrier_thread_cpu_set": "3",
            "background_agents_cpu_set": "4"
        }),
    );
    raw.insert(
        "numa_node_policy".to_string(),
        json!({
            "preferred_numa_node": 0,
            "enforce_first_touch": true,
            "fail_closed_on_violation": true
        }),
    );
    StorageProfile {
        cert_profile_id: "runtime-bare-metal-profile".to_string(),
        cert_version: Some("vtest".to_string()),
        target_cpu: Some("x86-64-v3".to_string()),
        host_class: Some("bare_metal".to_string()),
        defaults: Map::new(),
        write_profiles_allowed: vec!["mmap_shared_async".to_string()],
        raw,
    }
}

pub(crate) fn minimal_profile_entry(cert_profile_id: &str, target_cpu: &str) -> Value {
    json!({
        "cert_profile_id": cert_profile_id,
        "target_cpu": target_cpu,
        "host_class": "shared_vcpu",
        "os": {
            "family": "linux",
            "version": "ubuntu-22.04"
        },
        "filesystem": {
            "type": "ext4",
            "features_required": ["fast_commit"],
            "mount_options_required": ["noatime"],
            "mount_options_forbidden": ["discard"]
        },
        "storage": {
            "class": "ssd"
        },
        "cpu": {
            "requires_crc32c": true
        },
        "crc32c_throughput_gbps_min": {
            "tiny": 1,
            "small": 1,
            "medium": 1,
            "large": 1
        },
        "barrier_thresholds": {
            "sync_p99_us_max": 1000,
            "commit_cycle_p99_us_max": 1000
        },
        "performance_gates": {
            "p99_commit_latency_us_max": 1000
        },
        "storage_layout": {
            "requires_distinct_filesystems": false,
            "tier_groups": [
                {
                    "filesystem_role": "FS_ALL",
                    "tiers": ["raw", "candidate", "quarantine"]
                }
            ]
        },
        "write_profiles_allowed": ["mmap_shared_async"],
        "mmap_shared_async": {
            "pretouch_policy": "required",
            "pretouch_modes_allowed": ["populate"]
        },
        "defaults": {}
    })
}
