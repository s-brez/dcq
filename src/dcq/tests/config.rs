use std::collections::HashMap;

use serde_json::{json, Map, Value};

use dcq::{
    resolve_commit_max_delay_us, resolve_config_with_profile_defaults,
    resolve_durability_max_delay_us, resolve_writeback_bounds, validate_append_mode_label,
    validate_background_agent_constraints, validate_barrier_coordinator_inflight,
    validate_barrier_epoch_bounds, validate_block_bytes_total_max_u32,
    validate_commit_max_bytes_bounds, validate_config_delivery_trusted,
    validate_debug_features_allowed, validate_dirty_headroom_coupling,
    validate_disk_budget_reserve_file_policy, validate_fastqueue_capacity,
    validate_fastqueue_no_bp_payload_contract, validate_minmax_u64_bounds,
    validate_pinned_hot_window_policy, validate_ratio_gates_configuration,
    validate_raw_cache_window_policy, validate_raw_streaming_store_cutoff_policy,
    validate_records_bytes_max_bound, validate_replay_controls,
    validate_required_profile_default_keys, validate_required_profile_default_keys_for_mode,
    validate_retention_feasibility, validate_roll_guard_safety_factor,
    validate_scheduler_ratio_threshold_defaults, validate_scrub_startup_catchup_v1,
    validate_seal_controller_mode, validate_shared_config_strictest_constraint,
    validate_single_pass_crc_required, validate_soft_affinity_controls,
    validate_startup_scan_pipeline_policy, validate_storage_key_defaults_mapping,
    validate_storage_key_lock_conflict, validate_streaming_store_cutoff_policy,
    validate_tier_filesystem_ids, validate_tier_filesystem_isolation,
    validate_transport_capabilities, validate_tuning_paths_same_fs,
    validate_visibility_seal_target, validate_write_profiles_allowed, DcqKind,
    FastQueueNoBpPayloadContractInput, PretouchRuntimeInput, RetentionFeasibilityInput, SourceKind,
    WritebackBoundsInput,
};

#[test]
fn config_delivery_and_write_profiles_expected() {
    validate_config_delivery_trusted(true).expect("trusted");
    assert!(validate_config_delivery_trusted(false).is_err());
    validate_write_profiles_allowed(&["mmap_shared_async".to_string()]).expect("allowed");
    assert!(validate_write_profiles_allowed(&["other".to_string()]).is_err());
}

#[test]
fn profile_default_keys_presence_enforced_expected() {
    let defaults: Map<String, Value> = Map::new();
    assert!(validate_required_profile_default_keys(&defaults).is_err());

    let mut minimal = Map::new();
    for key in [
        "append_thread_rt_priority",
        "barrier_thread_rt_priority",
        "background_io_dirty_bytes_threshold",
        "background_io_throttle_ratio_threshold",
        "cpu_pressure_some_avg10_threshold",
        "cpu_pressure_full_avg10_threshold",
        "io_pressure_some_avg10_threshold",
        "io_pressure_full_avg10_threshold",
        "cpu_throttle_ratio_full_threshold",
        "steal_ratio_threshold",
        "dirty_headroom_min_bytes",
        "bg_io_cgroup_enabled",
        "bg_io_cgroup_path",
        "bg_io_read_max_bytes_per_sec",
        "bg_io_write_max_bytes_per_sec",
        "bg_read_budget_bytes_per_sec",
        "bg_syscall_budget_per_sec",
        "bg_throttle_factor_some",
        "cache_drop_batch_bytes",
        "cache_drop_min_interval_ms",
        "disk_budget_check_interval_s",
        "durability_batching_adaptive_enabled",
        "durability_max_delay_us_min",
        "durability_max_delay_us_max",
        "replay_index_checkpoint_required",
        "replay_index_checkpoint_interval_bytes",
        "replay_index_checkpoint_interval_s",
        "replay_recovery_scan_bytes_max",
        "barrier_epoch_max_bytes",
        "barrier_epoch_us_max",
        "sqpoll_keepalive_us",
        "sqpoll_cpu_budget_ratio_max",
        "scrub_ledger_enabled",
        "scrub_ledger_fsync_interval_s",
        "scrub_ledger_fsync_segments",
        "tuning_max_runtime_s",
        "streaming_store_cutoff_candidates_bytes",
        "raw_streaming_store_cutoff_candidates_bytes",
        "replay_admission_max_delay_us",
        "replay_admission_max_pending_records",
        "replay_admission_max_pending_bytes",
        "replay_admission_min_range_records",
        "replay_admission_blocks_per_sec_max",
        "prepared_segments_dynamic_enabled",
        "prepared_segments_max",
        "soft_affinity_enabled",
        "soft_affinity_mode",
        "soft_affinity_cpu_set",
        "pin_decision_gate_enabled",
    ] {
        minimal.insert(key.to_string(), json!(1));
    }
    validate_required_profile_default_keys(&minimal).expect("full key set");

    validate_required_profile_default_keys_for_mode(
        &minimal,
        true,
        Some(PretouchRuntimeInput {
            stride_bytes: 4096,
            window_bytes: 8192,
            window_max_bytes: Some(16384),
            page_size_bytes: 4096,
            latency_p99_us_max: 10,
            observed_p99_us: Some(11),
        }),
    )
    .expect_err("certified mode must fail closed on pretouch p99 violation");

    validate_required_profile_default_keys_for_mode(
        &minimal,
        true,
        Some(PretouchRuntimeInput {
            stride_bytes: 4096,
            window_bytes: 8192,
            window_max_bytes: Some(16384),
            page_size_bytes: 4096,
            latency_p99_us_max: 10,
            observed_p99_us: Some(8),
        }),
    )
    .expect("certified pretouch gate");
}

#[test]
fn replay_transport_and_feasibility_validations_expected() {
    validate_replay_controls(1, 10, 100, 1, true).expect("replay");
    assert!(validate_replay_controls(0, 10, 100, 1, true).is_err());

    validate_transport_capabilities(
        "custom.v1",
        1,
        1,
        "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
        &[
            "ack_all_consumer_policy".to_string(),
            "at_least_once_redelivery".to_string(),
            "auth_principal_binding".to_string(),
            "pre_visibility_reject".to_string(),
            "publish_headers".to_string(),
            "stream_full_backpressure".to_string(),
        ],
        &["c".to_string()],
        10,
    )
    .expect("caps");
    assert!(validate_transport_capabilities(
        "custom.v1",
        1,
        1,
        "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
        &["B".to_string()],
        &[],
        10
    )
    .is_err());
    assert!(validate_transport_capabilities(
        "custom.v1",
        1,
        1,
        "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
        &[
            "auth_principal_binding".to_string(),
            "publish_headers".to_string()
        ],
        &[],
        10
    )
    .is_err());
    assert!(validate_transport_capabilities(
        "custom.v1",
        1,
        1,
        "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
        &[],
        &[],
        10
    )
    .is_err());
    assert!(validate_transport_capabilities(
        "custom.v1",
        0,
        1,
        "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
        &["a".to_string()],
        &[],
        10
    )
    .is_err());
    assert!(validate_transport_capabilities(
        "custom.v1",
        1,
        0,
        "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
        &["a".to_string()],
        &[],
        10
    )
    .is_err());
    assert!(validate_transport_capabilities(
        "custom.v1",
        1,
        1,
        "ABCDEF",
        &["a".to_string()],
        &[],
        10
    )
    .is_err());
    assert!(validate_transport_capabilities(
        "jetstream.v1",
        1,
        1,
        "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
        &["publish_headers".to_string()],
        &[],
        10
    )
    .is_err());
    validate_transport_capabilities(
        "jetstream.v1",
        1,
        1,
        "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
        &[
            "ack_all_consumer_policy".to_string(),
            "at_least_once_redelivery".to_string(),
            "auth_principal_binding".to_string(),
            "durable_consumer_resume".to_string(),
            "market_data_transport_batch_envelope".to_string(),
            "pre_visibility_reject".to_string(),
            "publish_headers".to_string(),
            "stream_full_backpressure".to_string(),
            "transport_ack_only".to_string(),
        ],
        &[],
        10,
    )
    .expect("jetstream required capability set");

    validate_fastqueue_capacity(1024, 128, 64).expect("fq");
    assert!(validate_fastqueue_capacity(128, 128, 64).is_err());
    let fq_contract = FastQueueNoBpPayloadContractInput {
        fastqueue_capacity_bytes: 1024,
        fastqueue_queue_bytes_header: 1024,
        fastqueue_max_payload_bytes: 128,
        fastqueue_block_alignment_bytes: 8,
        fastqueue_write_block_bytes: 0,
        fastqueue_record_stride_bytes: 136,
        adapter_scratch_bytes: 128,
        sink_capacity_bytes: 128,
        expected_peak_ingest_bytes_per_sec: 1_000,
        consumer_stall_budget_us: 1_000,
    };
    validate_fastqueue_no_bp_payload_contract(fq_contract).expect("no_bp payload contract");
    let assert_fq_contract_rejected = |input| {
        assert!(validate_fastqueue_no_bp_payload_contract(input).is_err());
    };
    assert_fq_contract_rejected(FastQueueNoBpPayloadContractInput {
        fastqueue_record_stride_bytes: 2048,
        ..fq_contract
    });
    assert_fq_contract_rejected(FastQueueNoBpPayloadContractInput {
        adapter_scratch_bytes: 64,
        ..fq_contract
    });
    assert_fq_contract_rejected(FastQueueNoBpPayloadContractInput {
        sink_capacity_bytes: 64,
        ..fq_contract
    });
    assert_fq_contract_rejected(FastQueueNoBpPayloadContractInput {
        expected_peak_ingest_bytes_per_sec: 10_000_000,
        ..fq_contract
    });

    validate_retention_feasibility(
        200_000,
        &[RetentionFeasibilityInput {
            expected_peak_ingest_bytes_per_sec: 1,
            retention_target_s: 172_800,
            retention_safety_factor: 1.0,
        }],
    )
    .expect("feasible");
    assert!(validate_retention_feasibility(
        200_000,
        &[RetentionFeasibilityInput {
            expected_peak_ingest_bytes_per_sec: 1,
            retention_target_s: 172_799,
            retention_safety_factor: 1.0,
        }],
    )
    .is_err());
    assert!(validate_retention_feasibility(
        1_000,
        &[RetentionFeasibilityInput {
            expected_peak_ingest_bytes_per_sec: 1,
            retention_target_s: 172_800,
            retention_safety_factor: 1.0,
        }],
    )
    .is_err());
}

#[test]
fn storage_key_mapping_and_lock_conflict_expected() {
    let keys = vec!["k1".to_string()];
    let mut defaults = HashMap::new();
    defaults.insert("k1".to_string(), json!({}));
    validate_storage_key_defaults_mapping(&keys, &defaults).expect("mapping");
    assert!(validate_storage_key_defaults_mapping(&["k2".to_string()], &defaults).is_err());
    validate_storage_key_lock_conflict(false).expect("no conflict");
    assert!(validate_storage_key_lock_conflict(true).is_err());
}

#[test]
fn tier_filesystem_isolation_required() {
    assert!(validate_tier_filesystem_ids(1, 1, 1, true, false).is_err());
    validate_tier_filesystem_ids(1, 2, 2, true, false)
        .expect("raw/candidate distinct, quarantine==candidate");
    assert!(validate_tier_filesystem_ids(1, 2, 3, true, false).is_err());
    validate_tier_filesystem_ids(1, 2, 3, true, true)
        .expect("quarantine may differ when explicitly allowed");
    validate_tier_filesystem_ids(1, 1, 1, false, false)
        .expect("shared filesystem allowed when distinctness not required");
}

#[test]
fn tier_filesystem_isolation_path_check_fails_when_same_fs_expected() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let raw = tmp.path().join("raw");
    let base = tmp.path().join("candidate");
    let quarantine = tmp.path().join("quarantine");
    let err = validate_tier_filesystem_isolation(&raw, &base, &quarantine, true, false)
        .expect_err("same filesystem roots must fail isolation");
    assert!(format!("{err}").contains("distinct filesystems"));
}

#[test]
fn raw_cache_hot_window_constraints() {
    validate_raw_cache_window_policy(4096, 8192, 4096, false, true).expect("valid");
    assert!(validate_raw_cache_window_policy(1, 8192, 4096, false, true).is_err());
    assert!(validate_raw_cache_window_policy(4096, 8192, 4096, true, false).is_err());
    validate_raw_cache_window_policy(0, 0, 4096, true, false)
        .expect("non-linux certified requires zero values");
    assert!(validate_raw_cache_window_policy(0, 8192, 4096, true, true).is_err());
}

#[test]
fn raw_post_commit_fadvise_constraints() {
    validate_raw_cache_window_policy(4096, 4096, 4096, true, true).expect("linux certified valid");
    assert!(validate_raw_cache_window_policy(4096, 123, 4096, false, true).is_err());
    assert!(validate_raw_cache_window_policy(4096, 0, 4096, true, true).is_err());
}

#[test]
fn dirty_headroom_coupling_expected() {
    validate_dirty_headroom_coupling(1024, 512, 2048).expect("within headroom");
    assert!(validate_dirty_headroom_coupling(2048, 2048, 4095).is_err());
}

#[test]
fn scrub_startup_catchup_v1_allowed_expected() {
    validate_scrub_startup_catchup_v1(false).expect("allowed");
    validate_scrub_startup_catchup_v1(true).expect("allowed");
}

#[test]
fn soft_affinity_controls_expected() {
    validate_soft_affinity_controls(true, "prefer_sticky", &[1, 2], true, true, true)
        .expect("enabled and gated");
    assert!(
        validate_soft_affinity_controls(false, "prefer_sticky", &[], true, true, true).is_err()
    );
    assert!(validate_soft_affinity_controls(true, "invalid", &[1], true, false, false).is_err());
    validate_soft_affinity_controls(true, "pin_if_beneficial", &[], true, false, false)
        .expect("empty set is allowed and means all vcpus");
    assert!(
        validate_soft_affinity_controls(true, "pin_if_beneficial", &[1], false, false, false)
            .is_err()
    );
    validate_soft_affinity_controls(false, "none", &[], false, false, false).expect("disabled");
}

#[test]
fn append_mode_config_disallowed_expected() {
    validate_append_mode_label(Some("mmap_shared_async"), false).expect("profile label allowed");
    assert!(validate_append_mode_label(Some("mmap_shared_async"), true).is_err());
    assert!(validate_append_mode_label(Some("other"), false).is_err());
}

#[test]
fn shared_config_strictest_constraints_expected() {
    validate_shared_config_strictest_constraint(10, &[10, 20, 30]).expect("strictest satisfied");
    assert!(validate_shared_config_strictest_constraint(11, &[10, 20]).is_err());
}

#[test]
fn defaults_filled_when_missing_expected() {
    let operator = Map::new();
    let mut defaults = Map::new();
    defaults.insert("a".to_string(), json!(1));
    defaults.insert("b".to_string(), json!(2));
    let resolved =
        resolve_config_with_profile_defaults(&operator, &defaults, &["a", "b"]).expect("filled");
    assert_eq!(resolved["a"], json!(1));
    assert_eq!(resolved["b"], json!(2));
    assert!(resolve_config_with_profile_defaults(&operator, &defaults, &["missing"]).is_err());
}

#[test]
fn commit_delay_min_clamped_expected() {
    assert!(resolve_commit_max_delay_us(24, None).is_err());
    assert_eq!(
        resolve_commit_max_delay_us(0, Some(10)).expect("auto floor"),
        50
    );
    assert_eq!(
        resolve_commit_max_delay_us(100, Some(10)).expect("explicit"),
        100
    );
}

#[test]
fn durability_delay_resolved_clamped_expected() {
    assert_eq!(
        resolve_durability_max_delay_us(0, Some(5), 10, 100).expect("clamped"),
        10
    );
    assert_eq!(
        resolve_durability_max_delay_us(200, None, 10, 100).expect("clamped"),
        100
    );
    assert!(resolve_durability_max_delay_us(0, Some(0), 10, 100).is_err());
}

#[test]
fn visibility_seal_target_required_expected() {
    validate_visibility_seal_target(false, true, Some(10)).expect("configured");
    assert!(validate_visibility_seal_target(false, true, Some(0)).is_err());
    assert!(validate_visibility_seal_target(true, false, None).is_err());
}

#[test]
fn minmax_bounds_enforced_expected() {
    validate_minmax_u64_bounds("x", 1, 2).expect("valid");
    assert!(validate_minmax_u64_bounds("x", 0, 2).is_err());
    assert!(validate_minmax_u64_bounds("x", 2, 1).is_err());
}

#[test]
fn barrier_epoch_bounds_enforced_expected() {
    validate_barrier_epoch_bounds(true, 100, 10, 200, 4096, 4096).expect("valid");
    assert!(validate_barrier_epoch_bounds(true, 0, 10, 200, 4096, 4096).is_err());
    assert!(validate_barrier_epoch_bounds(true, 100, 10, 200, 123, 4096).is_err());
}

#[test]
fn writeback_bounds_clamped_expected() {
    let resolved = resolve_writeback_bounds(WritebackBoundsInput {
        stride_bytes: 4096,
        window_bytes: 4096,
        max_bytes_per_sec: 10_000,
        stride_min: Some(4096),
        stride_max: Some(16384),
        window_min: Some(4096),
        window_max: Some(8192),
        rate_min: Some(5_000),
        rate_max: Some(20_000),
        page_size_bytes: 4096,
        adaptive_enabled: true,
    })
    .expect("resolved");
    assert_eq!(resolved.stride_bytes, 4096);
    assert_eq!(resolved.window_bytes, 4096);
    assert_eq!(resolved.max_bytes_per_sec, 10_000);
    assert!(resolve_writeback_bounds(WritebackBoundsInput {
        stride_bytes: 4096,
        window_bytes: 8192,
        max_bytes_per_sec: 10_000,
        stride_min: None,
        stride_max: None,
        window_min: None,
        window_max: None,
        rate_min: None,
        rate_max: None,
        page_size_bytes: 4096,
        adaptive_enabled: false,
    })
    .is_err());
}

#[test]
fn roll_guard_factor_min_expected() {
    validate_roll_guard_safety_factor(1.0).expect("min");
    assert!(validate_roll_guard_safety_factor(0.99).is_err());
    assert!(validate_roll_guard_safety_factor(f64::NAN).is_err());
    assert!(validate_roll_guard_safety_factor(f64::INFINITY).is_err());
}

#[test]
fn block_bytes_max_u32_expected() {
    validate_block_bytes_total_max_u32(u32::MAX as u64).expect("fit");
    assert!(validate_block_bytes_total_max_u32((u32::MAX as u64) + 1).is_err());
}

#[test]
fn barrier_coord_inflight_min_expected() {
    validate_barrier_coordinator_inflight(true, 1, Some(1), Some(4)).expect("valid");
    assert!(validate_barrier_coordinator_inflight(true, 0, None, None).is_err());
    assert!(validate_barrier_coordinator_inflight(true, 5, Some(1), Some(4)).is_err());
}

#[test]
fn single_pass_crc_required_expected() {
    validate_single_pass_crc_required(true).expect("required");
    assert!(validate_single_pass_crc_required(false).is_err());
}

#[test]
fn records_bytes_max_bound_expected() {
    validate_records_bytes_max_bound(1024, 4, 256, 0).expect("bound");
    assert!(validate_records_bytes_max_bound(1025, 4, 256, 0).is_err());
}

#[test]
fn commit_max_bytes_bounds_enforced_expected() {
    validate_commit_max_bytes_bounds(DcqKind::Raw, SourceKind::RawCapture, 1024, 512, 1024, 512)
        .expect("raw");
    assert!(validate_commit_max_bytes_bounds(
        DcqKind::Candidate,
        SourceKind::RawCapture,
        511,
        512,
        1024,
        512,
    )
    .is_err());
    assert!(validate_commit_max_bytes_bounds(
        DcqKind::Quarantine,
        SourceKind::RawCapture,
        1024,
        512,
        1024,
        512,
    )
    .is_err());
}

#[test]
fn upstream_dbn_size_relation_expected() {
    validate_commit_max_bytes_bounds(DcqKind::Raw, SourceKind::UpstreamDbn, 2048, 1024, 1024, 512)
        .expect("equal sizes permitted");
    assert!(validate_commit_max_bytes_bounds(
        DcqKind::Raw,
        SourceKind::UpstreamDbn,
        2048,
        1025,
        1024,
        512,
    )
    .is_err());
}

#[test]
fn tuning_paths_same_fs_expected() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let partition = tmp.path().join("partition");
    let report = partition.join("tuning_report.json");
    let lock = partition.join("dcq_tuning_lock.json");
    let schema = partition.join("tuning_surface_schema.json");
    validate_tuning_paths_same_fs(&partition, &report, &lock, &schema).expect("same fs");
}

#[test]
fn reserve_file_required() {
    validate_disk_budget_reserve_file_policy(0, true, 1_000_000, 100_000)
        .expect("baseline reserve-file policy");
    assert!(validate_disk_budget_reserve_file_policy(1, true, 1_000_000, 100_000).is_err());
    assert!(validate_disk_budget_reserve_file_policy(0, false, 1_000_000, 100_000).is_err());
    assert!(validate_disk_budget_reserve_file_policy(0, true, 0, 100_000).is_err());
    assert!(validate_disk_budget_reserve_file_policy(0, true, 100_000, 100_000).is_err());
}

#[test]
fn background_agent_constraints() {
    validate_background_agent_constraints("dedicated_threads", 0, false, false)
        .expect("dedicated_threads valid");
    validate_background_agent_constraints("agent_runner", 1, false, false)
        .expect("agent_runner pool size valid");
    assert!(validate_background_agent_constraints("agent_runner", 0, false, false).is_err());
    assert!(validate_background_agent_constraints("agent_runner", 2, false, false).is_err());
    assert!(validate_background_agent_constraints("invalid", 1, false, false).is_err());
    assert!(validate_background_agent_constraints("dedicated_threads", 1, true, true).is_err());
    assert!(validate_background_agent_constraints("agent_runner", 2, true, true).is_err());
    validate_background_agent_constraints("agent_runner", 1, true, true)
        .expect("shared-vCPU certified policy");
}

#[test]
fn seal_controller_mode_fixed() {
    assert_eq!(
        validate_seal_controller_mode(true, false, None).expect("default"),
        "seal_by_flag"
    );
    assert!(validate_seal_controller_mode(true, true, Some("seal_by_flag")).is_err());
    assert!(
        validate_seal_controller_mode(true, false, Some("legacy_periodic_time_check")).is_err()
    );
    validate_seal_controller_mode(false, false, Some("legacy_periodic_time_check"))
        .expect("non-certified legacy mode");
}

#[test]
fn streaming_store_cutoff_constraints() {
    validate_streaming_store_cutoff_policy(0, &[], true, true, false)
        .expect("shared-vCPU certified requires zero");
    assert!(validate_streaming_store_cutoff_policy(64, &[64, 128], true, true, false).is_err());
    assert!(validate_streaming_store_cutoff_policy(64, &[32, 128], false, false, false).is_err());
    validate_streaming_store_cutoff_policy(64, &[32, 64, 128], true, false, false)
        .expect("bare-metal certified candidate");
    assert!(validate_streaming_store_cutoff_policy(64, &[], true, false, false).is_err());
}

#[test]
fn raw_streaming_store_cutoff_constraints() {
    validate_raw_streaming_store_cutoff_policy(0, &[], true, true, false)
        .expect("shared-vCPU certified requires zero");
    assert!(validate_raw_streaming_store_cutoff_policy(64, &[64, 128], true, false, true).is_err());
    assert!(
        validate_raw_streaming_store_cutoff_policy(64, &[32, 128], false, false, false).is_err()
    );
    validate_raw_streaming_store_cutoff_policy(64, &[32, 64, 128], true, false, false)
        .expect("bare-metal certified candidate");
    assert!(validate_raw_streaming_store_cutoff_policy(64, &[], true, false, false).is_err());
}

#[test]
fn pinned_hot_window_constraints() {
    validate_pinned_hot_window_policy(0, 0, 4096, true, true).expect("shared-vCPU zero windows");
    assert!(validate_pinned_hot_window_policy(4096, 0, 4096, true, true).is_err());
    validate_pinned_hot_window_policy(4096, 8192, 4096, true, false)
        .expect("bare-metal requires >0 windows");
    assert!(validate_pinned_hot_window_policy(0, 8192, 4096, true, false).is_err());
    assert!(validate_pinned_hot_window_policy(1, 4096, 4096, false, false).is_err());
}

#[test]
fn startup_scan_pipeline_host_class_constraints_expected() {
    validate_startup_scan_pipeline_policy(0, 1, true, true, false, true)
        .expect("shared-vCPU certified defaults disabled");
    assert!(validate_startup_scan_pipeline_policy(8192, 2, true, true, false, true).is_err());
    assert!(validate_startup_scan_pipeline_policy(8192, 2, true, false, true, false).is_err());
    assert!(validate_startup_scan_pipeline_policy(8192, 2, true, false, false, false).is_err());
    validate_startup_scan_pipeline_policy(8192, 2, true, false, false, true)
        .expect("linux bare-metal certified may enable pipeline");
}

#[test]
fn debug_features_forbidden() {
    validate_debug_features_allowed(true, false, false).expect("disabled");
    assert!(validate_debug_features_allowed(true, false, true).is_err());
    validate_debug_features_allowed(true, true, true).expect("explicitly allowed");
}

#[test]
fn ratio_gates_disabled_diagnostic_only() {
    validate_ratio_gates_configuration(false, None, None, None).expect("disabled");
    validate_ratio_gates_configuration(false, Some(1.2), Some(1.3), Some(1.4))
        .expect("diagnostic-only thresholds allowed");
    assert!(validate_ratio_gates_configuration(true, None, Some(1.3), Some(1.4)).is_err());
    assert!(validate_ratio_gates_configuration(true, Some(0.9), Some(1.3), Some(1.4)).is_err());
    validate_ratio_gates_configuration(true, Some(1.2), Some(1.3), Some(1.4))
        .expect("ratio gates enabled");
}

#[test]
fn scheduler_ratio_threshold_defaults_range_expected() {
    let mut defaults = Map::new();
    defaults.insert("cpu_pressure_some_avg10_threshold".to_string(), json!(0.5));
    defaults.insert("cpu_pressure_full_avg10_threshold".to_string(), json!(0.4));
    defaults.insert("io_pressure_some_avg10_threshold".to_string(), json!(0.3));
    defaults.insert("io_pressure_full_avg10_threshold".to_string(), json!(0.2));
    defaults.insert("cpu_throttle_ratio_full_threshold".to_string(), json!(0.1));
    defaults.insert("steal_ratio_threshold".to_string(), json!(0.1));
    defaults.insert(
        "background_io_throttle_ratio_threshold".to_string(),
        json!(0.5),
    );
    validate_scheduler_ratio_threshold_defaults(&defaults, true).expect("unit interval thresholds");

    defaults.insert("steal_ratio_threshold".to_string(), json!(1.1));
    assert!(validate_scheduler_ratio_threshold_defaults(&defaults, true).is_err());

    defaults.insert("steal_ratio_threshold".to_string(), json!(0.9));
    defaults.insert(
        "background_io_throttle_ratio_threshold".to_string(),
        json!("invalid"),
    );
    assert!(validate_scheduler_ratio_threshold_defaults(&defaults, true).is_err());

    defaults.insert(
        "background_io_throttle_ratio_threshold".to_string(),
        json!(0.5),
    );
    defaults.remove("cpu_pressure_full_avg10_threshold");
    assert!(validate_scheduler_ratio_threshold_defaults(&defaults, true).is_err());
    validate_scheduler_ratio_threshold_defaults(&defaults, false)
        .expect("non-required mode allows missing thresholds");
}

#[test]
fn no_bp_stall_capacity_rounds_up_and_includes_reservation_slack() {
    let stride = fastqueue::record_stride_bytes(128, 8).unwrap() as u64;
    assert_eq!(stride, 136);
    for (write_block, peak) in [(0, 888_000), (64, 832_000)] {
        let validate = |rate| {
            dcq::validate_fastqueue_no_bp_peak_stall_capacity(
                1024,
                stride,
                8,
                write_block,
                rate,
                1_000,
            )
        };
        validate(peak).unwrap();
        assert!(matches!(
            validate(peak + 1),
            Err(dcq::DcqError::FailClosed(_))
        ));
    }
}
