use serde_json::{json, Map, Value};

use dcq::{
    resolve_commit_max_delay_us, resolve_config_with_profile_defaults,
    resolve_durability_max_delay_us, resolve_writeback_bounds, validate_append_minor_fault_budget,
    validate_append_mode_label, validate_background_agent_constraints,
    validate_barrier_coord_constraints, validate_barrier_coordinator_inflight,
    validate_barrier_epoch_bounds, validate_block_bytes_total_max_u32,
    validate_cache_hot_window_policy, validate_commit_max_bytes_bounds,
    validate_debug_features_allowed, validate_disk_budget_reserve_file_policy,
    validate_fastqueue_capacity_matches_header, validate_legacy_fastqueue_keys_absent,
    validate_minmax_u64_bounds, validate_pinned_hot_window_policy, validate_pretouch_policy,
    validate_quarantine_diag, validate_ratio_gates_configuration,
    validate_raw_streaming_store_cutoff_policy, validate_records_bytes_max_bound,
    validate_replay_admission_constraints, validate_replay_index_checkpoint_bounds,
    validate_roll_guard_safety_factor, validate_seal_controller_mode,
    validate_shared_config_strictest_constraint, validate_single_pass_crc_required,
    validate_source_kind_constraints, validate_streaming_store_cutoff_policy,
    validate_tuning_paths_same_fs, validate_visibility_seal_target, DcqKind, PretouchPolicy,
    QuarantineDiag, QuarantineDiagCode, QuarantineDiagStage, RecordKind, RecoveryScanIoBackend,
    SourceKind, WritebackBoundsInput,
};
#[test]
fn append_mode_config_disallowed() {
    validate_append_mode_label(Some("mmap_shared_async"), false).expect("profile label allowed");
    assert!(validate_append_mode_label(Some("mmap_shared_async"), true).is_err());
    assert!(validate_append_mode_label(Some("legacy"), false).is_err());
}

#[test]
fn shared_config_strictest_constraints() {
    validate_shared_config_strictest_constraint(8, &[8, 16, 32]).expect("strictest pass");
    assert!(validate_shared_config_strictest_constraint(9, &[8, 16]).is_err());
}

#[test]
fn defaults_filled_when_missing() {
    let operator = Map::<String, Value>::new();
    let mut defaults = Map::new();
    defaults.insert("commit_max_records".to_string(), json!(128));
    defaults.insert("commit_max_bytes".to_string(), json!(65536));
    let resolved = resolve_config_with_profile_defaults(
        &operator,
        &defaults,
        &["commit_max_records", "commit_max_bytes"],
    )
    .expect("resolve defaults");
    assert_eq!(resolved["commit_max_records"], json!(128));
    assert_eq!(resolved["commit_max_bytes"], json!(65536));
}

#[test]
fn commit_delay_min_clamped() {
    assert!(resolve_commit_max_delay_us(24, None).is_err());
    assert_eq!(
        resolve_commit_max_delay_us(0, Some(5)).expect("auto floor"),
        50
    );
    assert_eq!(
        resolve_commit_max_delay_us(30, Some(5)).expect("explicit"),
        30
    );
}

#[test]
fn durability_delay_resolved_clamped() {
    assert_eq!(
        resolve_durability_max_delay_us(0, Some(1), 10, 100).expect("clamped"),
        10
    );
    assert_eq!(
        resolve_durability_max_delay_us(1000, None, 10, 100).expect("clamped"),
        100
    );
}

#[test]
fn visibility_seal_target_required() {
    validate_visibility_seal_target(false, true, Some(100)).expect("configured");
    assert!(validate_visibility_seal_target(false, true, Some(0)).is_err());
    assert!(validate_visibility_seal_target(true, false, None).is_err());
}

#[test]
fn minmax_bounds_enforced() {
    validate_minmax_u64_bounds("range", 1, 2).expect("valid");
    assert!(validate_minmax_u64_bounds("range", 0, 2).is_err());
    assert!(validate_minmax_u64_bounds("range", 3, 2).is_err());
}

#[test]
fn barrier_epoch_bounds_enforced() {
    validate_barrier_epoch_bounds(true, 100, 10, 200, 4096, 4096).expect("valid");
    assert!(validate_barrier_epoch_bounds(true, 0, 10, 200, 4096, 4096).is_err());
    assert!(validate_barrier_epoch_bounds(true, 100, 10, 200, 4100, 4096).is_err());
}

#[test]
fn writeback_bounds_clamped() {
    let resolved = resolve_writeback_bounds(WritebackBoundsInput {
        stride_bytes: 4096,
        window_bytes: 4096,
        max_bytes_per_sec: 10_000,
        stride_min: Some(4096),
        stride_max: Some(16_384),
        window_min: Some(4096),
        window_max: Some(8192),
        rate_min: Some(5_000),
        rate_max: Some(20_000),
        page_size_bytes: 4096,
        adaptive_enabled: true,
    })
    .expect("writeback bounds");
    assert_eq!(resolved.stride_bytes, 4096);
    assert_eq!(resolved.window_bytes, 4096);
    assert_eq!(resolved.max_bytes_per_sec, 10_000);
}

#[test]
fn roll_guard_factor_min() {
    validate_roll_guard_safety_factor(1.0).expect("min ok");
    assert!(validate_roll_guard_safety_factor(0.9).is_err());
    assert!(validate_roll_guard_safety_factor(f64::NAN).is_err());
    assert!(validate_roll_guard_safety_factor(f64::INFINITY).is_err());
}

#[test]
fn block_bytes_max_u32() {
    validate_block_bytes_total_max_u32(u32::MAX as u64).expect("fits u32");
    assert!(validate_block_bytes_total_max_u32((u32::MAX as u64) + 1).is_err());
}

#[test]
fn barrier_coord_inflight_min() {
    validate_barrier_coordinator_inflight(true, 1, Some(1), Some(4)).expect("valid");
    assert!(validate_barrier_coordinator_inflight(true, 0, None, None).is_err());
    assert!(validate_barrier_coordinator_inflight(true, 8, Some(1), Some(4)).is_err());
}

#[test]
fn single_pass_crc_required() {
    validate_single_pass_crc_required(true).expect("required");
    assert!(validate_single_pass_crc_required(false).is_err());
}

#[test]
fn records_bytes_max_bound() {
    validate_records_bytes_max_bound(1024, 4, 256, 0).expect("bound ok");
    assert!(validate_records_bytes_max_bound(1025, 4, 256, 0).is_err());
}

#[test]
fn diag_len_bounds_enforced() {
    let valid = QuarantineDiag {
        diag_code: QuarantineDiagCode::FrameMalformed,
        diag_stage: QuarantineDiagStage::Ingest,
        frame_or_raw_len_bytes: 100,
        diag_len_bytes: 32,
    };
    validate_quarantine_diag(valid, RecordKind::QuarRaw, 512, 1024, 2048).expect("valid");

    let too_small = QuarantineDiag {
        diag_len_bytes: 8,
        ..valid
    };
    assert!(validate_quarantine_diag(too_small, RecordKind::QuarRaw, 512, 1024, 2048).is_err());

    let too_large = QuarantineDiag {
        diag_len_bytes: 1024,
        ..valid
    };
    assert!(validate_quarantine_diag(too_large, RecordKind::QuarRaw, 512, 1024, 2048).is_err());
}

#[test]
fn frame_len_bounds_enforced() {
    let raw_too_large = QuarantineDiag {
        diag_code: QuarantineDiagCode::PayloadTooLarge,
        diag_stage: QuarantineDiagStage::Eligibility,
        frame_or_raw_len_bytes: 2049,
        diag_len_bytes: 16,
    };
    assert!(validate_quarantine_diag(raw_too_large, RecordKind::QuarRaw, 512, 1024, 2048).is_err());

    let dbn_too_large = QuarantineDiag {
        frame_or_raw_len_bytes: 1025,
        ..raw_too_large
    };
    assert!(validate_quarantine_diag(dbn_too_large, RecordKind::QuarDbn, 512, 1024, 2048).is_err());
}

#[test]
fn pretouch_window_max_bounds() {
    validate_pretouch_policy(PretouchPolicy {
        stride_bytes: 4096,
        window_bytes: 8192,
        window_max_bytes: Some(16384),
        page_size_bytes: 4096,
        latency_p99_us_max: 20,
    })
    .expect("pretouch valid");

    assert!(validate_pretouch_policy(PretouchPolicy {
        stride_bytes: 4096,
        window_bytes: 8192,
        window_max_bytes: Some(4096),
        page_size_bytes: 4096,
        latency_p99_us_max: 20,
    })
    .is_err());
}

#[test]
fn commit_max_bytes_bounds_enforced() {
    validate_commit_max_bytes_bounds(DcqKind::Raw, SourceKind::RawCapture, 2048, 1024, 2048, 512)
        .expect("raw tier bound");

    assert!(validate_commit_max_bytes_bounds(
        DcqKind::Candidate,
        SourceKind::RawCapture,
        1023,
        1024,
        2048,
        512,
    )
    .is_err());

    assert!(validate_commit_max_bytes_bounds(
        DcqKind::Quarantine,
        SourceKind::RawCapture,
        2048,
        1024,
        2048,
        512,
    )
    .is_err());
}

#[test]
fn upstream_dbn_size_relation() {
    validate_source_kind_constraints(SourceKind::UpstreamDbn, 1024, 1024).expect("equal valid");
    assert!(validate_source_kind_constraints(SourceKind::UpstreamDbn, 1025, 1024).is_err());

    validate_commit_max_bytes_bounds(DcqKind::Raw, SourceKind::UpstreamDbn, 2048, 1024, 1024, 512)
        .expect("upstream relation valid");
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
fn tuning_paths_same_fs() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let partition_dir = tmp.path().join("partition");
    let report = partition_dir.join("tuning_report.json");
    let lock = partition_dir.join("dcq_tuning_lock.json");
    let schema = partition_dir.join("tuning_surface_schema.json");
    validate_tuning_paths_same_fs(&partition_dir, &report, &lock, &schema).expect("same fs");
}

#[test]
fn commit_delay_min() {
    assert!(resolve_commit_max_delay_us(24, None).is_err());
    assert_eq!(
        resolve_commit_max_delay_us(0, Some(10)).expect("auto floor"),
        50
    );
}

#[test]
fn replay_admission_constraints_enforced() {
    validate_replay_admission_constraints(DcqKind::Raw, 0, 0, 0, 0, 0)
        .expect("non-candidate bypass");
    validate_replay_admission_constraints(DcqKind::Candidate, 25, 8, 4096, 1, 1)
        .expect("candidate valid");
    assert!(validate_replay_admission_constraints(DcqKind::Candidate, 0, 8, 4096, 1, 1).is_err());
    assert!(validate_replay_admission_constraints(DcqKind::Candidate, 25, 0, 4096, 1, 1).is_err());
    assert!(validate_replay_admission_constraints(DcqKind::Candidate, 25, 8, 0, 1, 1).is_err());
    assert!(validate_replay_admission_constraints(DcqKind::Candidate, 25, 8, 4096, 0, 1).is_err());
    assert!(validate_replay_admission_constraints(DcqKind::Candidate, 25, 8, 4096, 1, 0).is_err());
}

#[test]
fn cache_hot_window_constraints() {
    validate_cache_hot_window_policy(8192, 4096, false, true).expect("non-certified");
    assert!(validate_cache_hot_window_policy(5000, 4096, false, true).is_err());
    assert!(validate_cache_hot_window_policy(0, 4096, true, true).is_err());
    assert!(validate_cache_hot_window_policy(4096, 4096, true, false).is_err());
    validate_cache_hot_window_policy(0, 4096, true, false).expect("non-linux certified");
}

#[test]
fn replay_index_checkpoint_bounds() {
    validate_replay_index_checkpoint_bounds(8 * 1024 * 1024, 1, 64 * 1024 * 1024).expect("valid");
    assert!(validate_replay_index_checkpoint_bounds(0, 1, 1).is_err());
    assert!(validate_replay_index_checkpoint_bounds(8 * 1024 * 1024, 0, 64 * 1024 * 1024).is_err());
    assert!(validate_replay_index_checkpoint_bounds(65, 1, 64).is_err());
}

#[test]
fn scan_backend_gating() {
    let mmap = RecoveryScanIoBackend::from_config_label("mmap_prefault").expect("mmap");
    mmap.validate_platform().expect("mmap supported");

    let pread = RecoveryScanIoBackend::from_config_label("pread").expect("pread");
    pread
        .validate_platform()
        .expect("pread validates and may resolve to mmap fallback");

    assert!(RecoveryScanIoBackend::from_config_label("unsupported").is_err());
}

#[test]
fn barrier_coord_constraints() {
    validate_barrier_coord_constraints(true, "mmap_shared_async", 2, Some(1), Some(4))
        .expect("valid");
    assert!(validate_barrier_coord_constraints(true, "legacy", 2, Some(1), Some(4)).is_err());
    assert!(
        validate_barrier_coord_constraints(true, "mmap_shared_async", 0, Some(1), Some(4)).is_err()
    );
    assert!(
        validate_barrier_coord_constraints(true, "mmap_shared_async", 2, Some(4), Some(2)).is_err()
    );
}

#[test]
fn reject_legacy_fastqueue_keys() {
    let empty = Map::<String, Value>::new();
    validate_legacy_fastqueue_keys_absent(&empty).expect("no legacy keys");

    let mut legacy = Map::new();
    legacy.insert("tailer_prefault_bytes".to_string(), json!(4096));
    assert!(validate_legacy_fastqueue_keys_absent(&legacy).is_err());
}

#[test]
fn fastqueue_capacity_matches_header() {
    validate_fastqueue_capacity_matches_header(1 << 20, 1 << 20).expect("equal");
    assert!(validate_fastqueue_capacity_matches_header(1 << 20, (1 << 20) - 1).is_err());
}

#[test]
fn minor_fault_budget() {
    validate_append_minor_fault_budget(0, true, false).expect("bare-metal certified");
    assert!(validate_append_minor_fault_budget(1, true, false).is_err());
    validate_append_minor_fault_budget(1, true, true).expect("shared-vcpu certified");
    assert!(validate_append_minor_fault_budget(0, true, true).is_err());
    validate_append_minor_fault_budget(0, false, true).expect("non-certified bypass");
}

#[test]
fn reserve_file_required() {
    validate_disk_budget_reserve_file_policy(0, true, 100_000, 10_000)
        .expect("reserve-file baseline");
    assert!(validate_disk_budget_reserve_file_policy(1, true, 100_000, 10_000).is_err());
    assert!(validate_disk_budget_reserve_file_policy(0, false, 100_000, 10_000).is_err());
    assert!(validate_disk_budget_reserve_file_policy(0, true, 0, 10_000).is_err());
    assert!(validate_disk_budget_reserve_file_policy(0, true, 10_000, 10_000).is_err());
}

#[test]
fn background_agent_constraints() {
    validate_background_agent_constraints("dedicated_threads", 0, false, false)
        .expect("dedicated_threads");
    validate_background_agent_constraints("agent_runner", 1, false, false).expect("agent_runner");
    assert!(validate_background_agent_constraints("agent_runner", 0, false, false).is_err());
    assert!(validate_background_agent_constraints("agent_runner", 2, false, false).is_err());
    assert!(validate_background_agent_constraints("invalid", 1, false, false).is_err());
    assert!(validate_background_agent_constraints("dedicated_threads", 1, true, true).is_err());
    assert!(validate_background_agent_constraints("agent_runner", 2, true, true).is_err());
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
}

#[test]
fn streaming_store_cutoff_constraints() {
    validate_streaming_store_cutoff_policy(0, &[], true, true, false).expect("shared-vcpu zero");
    assert!(validate_streaming_store_cutoff_policy(64, &[64], true, true, false).is_err());
    assert!(validate_streaming_store_cutoff_policy(64, &[32, 128], true, false, false).is_err());
    validate_streaming_store_cutoff_policy(64, &[32, 64, 128], true, false, false)
        .expect("bare-metal candidate");
}

#[test]
fn raw_streaming_store_cutoff_constraints() {
    validate_raw_streaming_store_cutoff_policy(0, &[], true, true, false)
        .expect("shared-vcpu zero");
    assert!(validate_raw_streaming_store_cutoff_policy(64, &[64], true, false, true).is_err());
    assert!(
        validate_raw_streaming_store_cutoff_policy(64, &[32, 128], true, false, false).is_err()
    );
    validate_raw_streaming_store_cutoff_policy(64, &[32, 64, 128], true, false, false)
        .expect("bare-metal candidate");
}

#[test]
fn pinned_hot_window_constraints() {
    validate_pinned_hot_window_policy(0, 0, 4096, true, true).expect("shared-vcpu");
    assert!(validate_pinned_hot_window_policy(4096, 0, 4096, true, true).is_err());
    validate_pinned_hot_window_policy(4096, 4096, 4096, true, false).expect("bare-metal");
    assert!(validate_pinned_hot_window_policy(0, 4096, 4096, true, false).is_err());
}

#[test]
fn debug_features_forbidden() {
    validate_debug_features_allowed(true, false, false).expect("disabled");
    assert!(validate_debug_features_allowed(true, false, true).is_err());
    validate_debug_features_allowed(true, true, true).expect("allowed");
}

#[test]
fn ratio_gates_disabled_diagnostic_only() {
    validate_ratio_gates_configuration(false, Some(1.1), Some(1.2), Some(1.3))
        .expect("diagnostic-only");
    assert!(validate_ratio_gates_configuration(true, None, Some(1.2), Some(1.3)).is_err());
}
