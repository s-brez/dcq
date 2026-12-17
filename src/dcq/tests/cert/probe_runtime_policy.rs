use super::*;

#[test]
fn required_cert_artifacts_probe_results_completeness_expected() {
    let tmp = tempfile::tempdir().expect("tempdir");
    for file_name in required_cert_artifact_filenames(Some("io_uring")) {
        let path = tmp.path().join(file_name);
        if file_name.ends_with(".json") || file_name.ends_with(".jsonl") {
            let payload = if file_name == "tuning_report.json" {
                json!({"performance_claims_enabled": true})
            } else if file_name == "dcq_preflight_checklist.json" {
                preflight_checklist_stub()
            } else if file_name == "dcq_probe_results.json" {
                json!({
                    "probe_contract_version": "v1",
                    "probe_set_id": "default-v1",
                    "probes": [{
                        "probe_id": required_probe_ids()[0],
                        "inputs": {},
                        "status": "pass",
                        "observed_value": 1,
                        "expected_value": 1,
                        "not_certified_code": null
                    }],
                    "observed_at_ns": 1_u64
                })
            } else {
                default_required_artifact_json_stub(file_name)
            };
            std::fs::write(path, serde_json::to_vec(&payload).expect("encode json"))
                .expect("write json artifact");
        } else {
            std::fs::write(path, b"test").expect("write binary artifact");
        }
    }
    std::fs::write(
        tmp.path().join("perf_diag_unavailable.json"),
        serde_json::to_vec(&json!({"perf_diag_unavailable": true})).expect("encode unavailable"),
    )
    .expect("write perf_diag_unavailable");
    write_minimal_perf_claim_series(tmp.path());

    let reasons =
        validate_required_cert_artifacts(tmp.path(), Some("io_uring")).expect("artifact scan");
    let missing_probe_ids: Vec<String> = reasons
        .iter()
        .filter_map(|reason| match reason {
            NotCertifiedReasonCode::ProbeUnavailable { probe_id } => Some(probe_id.clone()),
            _ => None,
        })
        .collect();
    let expected_missing: Vec<String> = required_probe_ids()
        .iter()
        .copied()
        .skip(1)
        .map(str::to_string)
        .collect();
    assert_eq!(missing_probe_ids, expected_missing);
}

#[test]
fn required_cert_artifacts_probe_results_contract_identity_mismatch_expected() {
    let tmp = tempfile::tempdir().expect("tempdir");
    for file_name in required_cert_artifact_filenames(Some("io_uring")) {
        let path = tmp.path().join(file_name);
        if file_name.ends_with(".json") || file_name.ends_with(".jsonl") {
            let payload = if file_name == "tuning_report.json" {
                json!({"performance_claims_enabled": true})
            } else if file_name == "dcq_preflight_checklist.json" {
                preflight_checklist_stub()
            } else if file_name == "dcq_probe_results.json" {
                required_probe_results_artifact()
            } else if file_name == "gate_pack_version.json" {
                json!({
                    "gate_pack_digest_sha256": SHA256_HEX_STUB,
                    "cert_profile_id": "linux-ubuntu-22.04-baremetal-nvme-64gb-v21",
                    "cert_version": "v21",
                    "probe_contract_version": "v1",
                    "probe_set_id": "tampered-v1"
                })
            } else {
                default_required_artifact_json_stub(file_name)
            };
            std::fs::write(path, serde_json::to_vec(&payload).expect("encode json"))
                .expect("write json artifact");
        } else {
            std::fs::write(path, b"test").expect("write binary artifact");
        }
    }
    std::fs::write(
        tmp.path().join("perf_diag_unavailable.json"),
        serde_json::to_vec(&json!({"perf_diag_unavailable": true})).expect("encode unavailable"),
    )
    .expect("write perf_diag_unavailable");
    write_minimal_perf_claim_series(tmp.path());

    let reasons =
        validate_required_cert_artifacts(tmp.path(), Some("io_uring")).expect("artifact scan");
    assert!(
        reasons.contains(&NotCertifiedReasonCode::ArtifactMismatch),
        "probe contract identity tampering must fail closed"
    );
}

#[test]
fn required_cert_artifacts_probe_results_content_mismatch_expected() {
    let tmp = tempfile::tempdir().expect("tempdir");
    for file_name in required_cert_artifact_filenames(Some("io_uring")) {
        let path = tmp.path().join(file_name);
        if file_name.ends_with(".json") || file_name.ends_with(".jsonl") {
            let payload = if file_name == "tuning_report.json" {
                json!({"performance_claims_enabled": true})
            } else if file_name == "dcq_preflight_checklist.json" {
                preflight_checklist_stub()
            } else if file_name == "dcq_probe_results.json" {
                json!({
                    "probe_contract_version": "v1",
                    "probe_set_id": "default-v1",
                    "probes": required_probe_ids()
                        .iter()
                        .enumerate()
                        .map(|(idx, probe_id)| {
                            let expected_value = if idx == 0 {
                                json!({"score": idx + 2})
                            } else {
                                json!({"score": idx + 1})
                            };
                            json!({
                                "probe_id": probe_id,
                                "inputs": {"sample_count": idx + 1},
                                "status": "pass",
                                "observed_value": {"score": idx + 1},
                                "expected_value": expected_value,
                                "not_certified_code": null
                            })
                        })
                        .collect::<Vec<_>>(),
                    "observed_at_ns": 1_u64
                })
            } else {
                default_required_artifact_json_stub(file_name)
            };
            std::fs::write(path, serde_json::to_vec(&payload).expect("encode json"))
                .expect("write json artifact");
        } else {
            std::fs::write(path, b"test").expect("write binary artifact");
        }
    }
    std::fs::write(
        tmp.path().join("perf_diag_unavailable.json"),
        serde_json::to_vec(&json!({"perf_diag_unavailable": true})).expect("encode unavailable"),
    )
    .expect("write perf_diag_unavailable");
    write_minimal_perf_claim_series(tmp.path());

    let reasons =
        validate_required_cert_artifacts(tmp.path(), Some("io_uring")).expect("artifact scan");
    assert!(
        reasons.contains(&NotCertifiedReasonCode::ArtifactMismatch),
        "tampered probe result values must fail closed"
    );
}

#[test]
fn cert_environment_required_probes_merge_and_extra_rejection_expected() {
    let profiles_path = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../docs/specifications/dcq_storage_profiles.v21.json");
    let profiles = load_storage_profiles_file(&profiles_path).expect("load profiles");
    let mut profile = select_storage_profile(&profiles, "linux-ubuntu-22.04-shared-ssd-v21")
        .expect("select shared profile")
        .clone();
    profile.raw.insert(
        "probes_required".to_string(),
        json!(["profile_required_probe"]),
    );

    let mandatory_probes = [
        "barrier_microbench",
        "metadata_prep_probe",
        "copy_crc_throughput",
        "scheduler_gap",
        "waitpkg_effectiveness",
        "wake_to_run",
        "futex_wait_wake_l_sys",
        "l_fsync_latency_distribution",
        "b_disk_seq_throughput",
    ];
    let mut observed = mandatory_probes
        .iter()
        .map(|probe| (*probe).to_string())
        .collect::<Vec<_>>();
    observed.push("profile_required_probe".to_string());

    let tmp = tempfile::tempdir().expect("tempdir");
    let reasons = validate_cert_environment_paths_with_profile_and_probes(
        false,
        &[tmp.path()],
        Some(&profile),
        Some(&observed),
    )
    .expect("non-certified profile validation should return reason vector");
    assert!(
        !reasons.contains(&NotCertifiedReasonCode::ProbeUnavailable {
            probe_id: "profile_required_probe".to_string(),
        })
    );
    for mandatory in mandatory_probes {
        assert!(
            !reasons.contains(&NotCertifiedReasonCode::ProbeUnavailable {
                probe_id: mandatory.to_string(),
            })
        );
    }

    observed.push("unexpected_probe".to_string());
    let reasons_with_extra = validate_cert_environment_paths_with_profile_and_probes(
        false,
        &[tmp.path()],
        Some(&profile),
        Some(&observed),
    )
    .expect("non-certified profile validation should return reason vector");
    assert!(reasons_with_extra.contains(&NotCertifiedReasonCode::ConfigOverride));
}

#[test]
fn os_noise_gate_presence_expected() {
    let mut raw = Map::new();
    let profile_missing = StorageProfile {
        cert_profile_id: "linux-ubuntu-22.04-baremetal-nvme-v21".to_string(),
        cert_version: Some("v21".to_string()),
        target_cpu: None,
        host_class: Some("bare_metal".to_string()),
        defaults: Map::new(),
        write_profiles_allowed: vec!["mmap_shared_async".to_string()],
        raw: raw.clone(),
    };
    assert!(validate_os_noise_profile_requirements(&profile_missing).is_err());

    raw.insert(
        "os_noise_gates".to_string(),
        json!({
            "timerlat_p99_us_max": 10,
            "timerlat_max_us_max": 20,
            "osnoise_p99_us_max": 30,
            "osnoise_max_us_max": 40
        }),
    );
    let profile_present = StorageProfile {
        cert_profile_id: "linux-ubuntu-22.04-baremetal-nvme-v21".to_string(),
        cert_version: Some("v21".to_string()),
        target_cpu: None,
        host_class: Some("bare_metal".to_string()),
        defaults: Map::new(),
        write_profiles_allowed: vec!["mmap_shared_async".to_string()],
        raw,
    };
    validate_os_noise_profile_requirements(&profile_present).expect("gates present");
}

#[test]
fn os_noise_gate_uses_file_cert_version_expected() {
    let profile_missing = StorageProfile {
        cert_profile_id: "linux-ubuntu-22.04-baremetal-nvme".to_string(),
        cert_version: Some("v21".to_string()),
        target_cpu: None,
        host_class: Some("bare_metal".to_string()),
        defaults: Map::new(),
        write_profiles_allowed: vec!["mmap_shared_async".to_string()],
        raw: Map::new(),
    };
    assert!(validate_os_noise_profile_requirements(&profile_missing).is_err());
}

#[test]
fn certified_profile_runtime_policies_expected() {
    let profiles_path = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../docs/specifications/dcq_storage_profiles.v21.json");
    let profiles = load_storage_profiles_file(&profiles_path).expect("load profiles");
    let bare_metal =
        select_storage_profile(&profiles, "linux-ubuntu-22.04-baremetal-nvme-64gb-v21")
            .expect("select bare-metal");
    validate_certified_profile_runtime_policies(bare_metal, 4096)
        .expect("profile defaults should satisfy certified runtime policies");

    let mut invalid = select_storage_profile(&profiles, "linux-ubuntu-22.04-shared-ssd-v21")
        .expect("select shared-vcpu")
        .clone();
    invalid.defaults.insert(
        "streaming_store_cutoff_bytes".to_string(),
        Value::Number(64_u64.into()),
    );
    assert!(validate_certified_profile_runtime_policies(&invalid, 4096).is_err());
}

#[test]
fn certified_profile_runtime_policies_scheduler_ratio_threshold_range_expected() {
    let profiles_path = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../docs/specifications/dcq_storage_profiles.v21.json");
    let profiles = load_storage_profiles_file(&profiles_path).expect("load profiles");

    let mut shared = select_storage_profile(&profiles, "linux-ubuntu-22.04-shared-ssd-v21")
        .expect("select shared-vcpu")
        .clone();
    shared.defaults.insert(
        "cpu_pressure_some_avg10_threshold".to_string(),
        Value::from(1.1),
    );
    assert!(validate_certified_profile_runtime_policies(&shared, 4096).is_err());

    let mut shared_missing = select_storage_profile(&profiles, "linux-ubuntu-22.04-shared-ssd-v21")
        .expect("select shared-vcpu")
        .clone();
    shared_missing
        .defaults
        .remove("background_io_throttle_ratio_threshold");
    assert!(validate_certified_profile_runtime_policies(&shared_missing, 4096).is_err());

    let mut bare_metal =
        select_storage_profile(&profiles, "linux-ubuntu-22.04-baremetal-nvme-64gb-v21")
            .expect("select bare-metal")
            .clone();
    bare_metal.defaults.insert(
        "io_pressure_full_avg10_threshold".to_string(),
        Value::from("invalid"),
    );
    assert!(validate_certified_profile_runtime_policies(&bare_metal, 4096).is_err());
}

#[test]
fn certified_profile_runtime_policies_startup_scan_host_class_gate_expected() {
    let profiles_path = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../docs/specifications/dcq_storage_profiles.v21.json");
    let profiles = load_storage_profiles_file(&profiles_path).expect("load profiles");

    let mut shared = select_storage_profile(&profiles, "linux-ubuntu-22.04-shared-ssd-v21")
        .expect("select shared-vcpu")
        .clone();
    shared.defaults.insert(
        "startup_scan_window_bytes".to_string(),
        Value::Number(8192_u64.into()),
    );
    assert!(validate_certified_profile_runtime_policies(&shared, 4096).is_err());

    let mut shared_depth = select_storage_profile(&profiles, "linux-ubuntu-22.04-shared-ssd-v21")
        .expect("select shared-vcpu")
        .clone();
    shared_depth.defaults.insert(
        "startup_scan_pipeline_depth".to_string(),
        Value::Number(2_u64.into()),
    );
    assert!(validate_certified_profile_runtime_policies(&shared_depth, 4096).is_err());

    let mut windows_profile =
        select_storage_profile(&profiles, "linux-ubuntu-22.04-baremetal-nvme-64gb-v21")
            .expect("select bare-metal")
            .clone();
    windows_profile
        .raw
        .insert("os".to_string(), json!({"family":"windows"}));
    windows_profile.defaults.insert(
        "startup_scan_window_bytes".to_string(),
        Value::Number(8192_u64.into()),
    );
    assert!(validate_certified_profile_runtime_policies(&windows_profile, 4096).is_err());

    let mut linux_bare_metal =
        select_storage_profile(&profiles, "linux-ubuntu-22.04-baremetal-nvme-64gb-v21")
            .expect("select bare-metal")
            .clone();
    linux_bare_metal.defaults.insert(
        "startup_scan_window_bytes".to_string(),
        Value::Number(8192_u64.into()),
    );
    linux_bare_metal.defaults.insert(
        "startup_scan_pipeline_depth".to_string(),
        Value::Number(2_u64.into()),
    );
    validate_certified_profile_runtime_policies(&linux_bare_metal, 4096)
        .expect("linux bare-metal may enable startup scan pipeline");
}

#[test]
fn certified_profile_runtime_policies_replay_index_checkpoint_contract_expected() {
    let profiles_path = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../docs/specifications/dcq_storage_profiles.v21.json");
    let profiles = load_storage_profiles_file(&profiles_path).expect("load profiles");

    let mut missing_required =
        select_storage_profile(&profiles, "linux-ubuntu-22.04-baremetal-nvme-64gb-v21")
            .expect("select bare-metal")
            .clone();
    missing_required
        .defaults
        .remove("replay_index_checkpoint_required");
    let err = validate_certified_profile_runtime_policies(&missing_required, 4096)
        .expect_err("replay_index_checkpoint_required is mandatory");
    assert!(matches!(err, dcq::DcqError::FailClosed(_)));
    assert!(
        err.to_string()
            .contains("selected profile defaults missing required key"),
        "unexpected error: {err}"
    );

    let mut disabled =
        select_storage_profile(&profiles, "linux-ubuntu-22.04-baremetal-nvme-64gb-v21")
            .expect("select bare-metal")
            .clone();
    disabled.defaults.insert(
        "replay_index_checkpoint_required".to_string(),
        Value::Bool(false),
    );
    assert!(validate_certified_profile_runtime_policies(&disabled, 4096).is_err());

    let mut invalid_bounds =
        select_storage_profile(&profiles, "linux-ubuntu-22.04-baremetal-nvme-64gb-v21")
            .expect("select bare-metal")
            .clone();
    invalid_bounds.defaults.insert(
        "replay_index_checkpoint_interval_bytes".to_string(),
        Value::from(512_u64 * 1024 * 1024),
    );
    let err = validate_certified_profile_runtime_policies(&invalid_bounds, 4096)
        .expect_err("replay index checkpoint interval must stay within recovery scan max");
    assert!(matches!(err, dcq::DcqError::FailClosed(_)));
    assert!(
        err.to_string().contains(
            "replay_index_checkpoint_interval_bytes must be <= replay_recovery_scan_bytes_max"
        ),
        "unexpected error: {err}"
    );
}

#[test]
fn certified_profile_runtime_policies_storage_key_requires_coordination_expected() {
    let profiles_path = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../docs/specifications/dcq_storage_profiles.v21.json");
    let profiles = load_storage_profiles_file(&profiles_path).expect("load profiles");

    let mut shared = select_storage_profile(&profiles, "linux-ubuntu-22.04-shared-ssd-v21")
        .expect("select shared-vcpu")
        .clone();
    shared.raw.insert(
        "storage_key_requires_barrier_coordination".to_string(),
        Value::Bool(true),
    );
    shared.defaults.insert(
        "barrier_coordinator_enabled".to_string(),
        Value::Bool(false),
    );
    assert!(validate_certified_profile_runtime_policies(&shared, 4096).is_err());
}

#[test]
fn certified_profile_runtime_policies_shared_vcpu_inflight_one_expected() {
    let profiles_path = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../docs/specifications/dcq_storage_profiles.v21.json");
    let profiles = load_storage_profiles_file(&profiles_path).expect("load profiles");

    let mut shared = select_storage_profile(&profiles, "linux-ubuntu-22.04-shared-ssd-v21")
        .expect("select shared-vcpu")
        .clone();
    shared
        .defaults
        .insert("barrier_coordinator_enabled".to_string(), Value::Bool(true));
    shared.defaults.insert(
        "barrier_coordinator_max_in_flight".to_string(),
        Value::from(2_u64),
    );
    assert!(validate_certified_profile_runtime_policies(&shared, 4096).is_err());
}

#[test]
fn certified_profile_runtime_policies_linux_timer_slack_one_expected() {
    let profiles_path = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../docs/specifications/dcq_storage_profiles.v21.json");
    let profiles = load_storage_profiles_file(&profiles_path).expect("load profiles");

    let mut shared = select_storage_profile(&profiles, "linux-ubuntu-22.04-shared-ssd-v21")
        .expect("select shared-vcpu")
        .clone();
    shared
        .defaults
        .insert("timer_slack_ns".to_string(), Value::from(2_u64));
    assert!(validate_certified_profile_runtime_policies(&shared, 4096).is_err());
}

#[test]
fn certified_profile_runtime_policies_barrier_backend_host_class_expected() {
    let profiles_path = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../docs/specifications/dcq_storage_profiles.v21.json");
    let profiles = load_storage_profiles_file(&profiles_path).expect("load profiles");

    let mut shared = select_storage_profile(&profiles, "linux-ubuntu-22.04-shared-ssd-v21")
        .expect("select shared-vcpu")
        .clone();
    shared
        .defaults
        .insert("barrier_backend".to_string(), Value::from("io_uring"));
    assert!(validate_certified_profile_runtime_policies(&shared, 4096).is_err());

    let mut windows_shared = select_storage_profile(&profiles, "linux-ubuntu-22.04-shared-ssd-v21")
        .expect("select shared-vcpu")
        .clone();
    windows_shared
        .raw
        .insert("os".to_string(), json!({"family":"windows"}));
    windows_shared
        .defaults
        .insert("barrier_backend".to_string(), Value::from("io_uring"));
    assert!(validate_certified_profile_runtime_policies(&windows_shared, 4096).is_err());

    let mut missing_backend =
        select_storage_profile(&profiles, "linux-ubuntu-22.04-shared-ssd-v21")
            .expect("select shared-vcpu")
            .clone();
    missing_backend.defaults.remove("barrier_backend");
    assert!(validate_certified_profile_runtime_policies(&missing_backend, 4096).is_err());
}

#[test]
fn certified_profile_runtime_policies_normalize_into_segment_required_expected() {
    let profiles_path = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../docs/specifications/dcq_storage_profiles.v21.json");
    let profiles = load_storage_profiles_file(&profiles_path).expect("load profiles");

    let mut bare_metal =
        select_storage_profile(&profiles, "linux-ubuntu-22.04-baremetal-nvme-64gb-v21")
            .expect("select bare-metal")
            .clone();
    bare_metal
        .defaults
        .insert("normalize_into_segment".to_string(), Value::Bool(false));
    assert!(validate_certified_profile_runtime_policies(&bare_metal, 4096).is_err());

    let mut shared = select_storage_profile(&profiles, "linux-ubuntu-22.04-shared-ssd-v21")
        .expect("select shared-vcpu")
        .clone();
    shared
        .defaults
        .insert("normalize_into_segment".to_string(), Value::Bool(false));
    assert!(validate_certified_profile_runtime_policies(&shared, 4096).is_err());
}

#[test]
fn certified_profile_runtime_policies_dbn_micro_kernel_policy_required_expected() {
    let profiles_path = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../docs/specifications/dcq_storage_profiles.v21.json");
    let profiles = load_storage_profiles_file(&profiles_path).expect("load profiles");

    let mut missing_micro_kernel =
        select_storage_profile(&profiles, "linux-ubuntu-22.04-baremetal-nvme-64gb-v21")
            .expect("select bare-metal")
            .clone();
    missing_micro_kernel
        .defaults
        .insert("dbn_micro_kernel_required".to_string(), Value::Bool(false));
    assert!(validate_certified_profile_runtime_policies(&missing_micro_kernel, 4096).is_err());

    let mut missing_no_alloc =
        select_storage_profile(&profiles, "linux-ubuntu-22.04-baremetal-nvme-64gb-v21")
            .expect("select bare-metal")
            .clone();
    missing_no_alloc.defaults.insert(
        "dbn_no_alloc_emission_required".to_string(),
        Value::Bool(false),
    );
    assert!(validate_certified_profile_runtime_policies(&missing_no_alloc, 4096).is_err());
}

#[test]
fn shared_vcpu_cgroup_requirements_expected() {
    validate_shared_vcpu_cgroup_requirements(
        true,
        true,
        Some("/sys/fs/cgroup/dcq"),
        Some("100000 100000"),
        Some("10000"),
    )
    .expect("all gates present");
    assert!(validate_shared_vcpu_cgroup_requirements(
        true,
        false,
        Some("/sys/fs/cgroup/dcq"),
        Some("100000 100000"),
        Some("10000"),
    )
    .is_err());
    validate_shared_vcpu_cgroup_requirements(false, false, None, None, None)
        .expect("non shared-vcpu profile skips cgroup checks");
}

#[cfg(target_os = "linux")]
#[test]
fn sysfs_required_reason_emitted_expected() {
    let profiles_path = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../docs/specifications/dcq_storage_profiles.v21.json");
    let profiles = load_storage_profiles_file(&profiles_path).expect("load profiles");
    let mut profile =
        select_storage_profile(&profiles, "linux-ubuntu-22.04-baremetal-nvme-64gb-v21")
            .expect("select profile")
            .clone();
    profile.raw.insert(
        "sysfs_required".to_string(),
        json!({"/definitely/missing/dcq/sysfs/path":"1"}),
    );

    let tmp = tempfile::tempdir().expect("tempdir");
    let reasons =
        validate_cert_environment_paths_with_profile(false, &[tmp.path()], Some(&profile))
            .expect("non-certified validation returns reasons");
    assert!(reasons.contains(&NotCertifiedReasonCode::SysfsRequired));
}

#[cfg(target_os = "linux")]
#[test]
fn sysctl_specific_reason_codes_emitted_expected() {
    let profiles_path = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../docs/specifications/dcq_storage_profiles.v21.json");
    let profiles = load_storage_profiles_file(&profiles_path).expect("load profiles");
    let mut profile =
        select_storage_profile(&profiles, "linux-ubuntu-22.04-baremetal-nvme-64gb-v21")
            .expect("select profile")
            .clone();
    profile.raw.insert(
        "sysctl_required".to_string(),
        json!({
            "vm.dirty_ratio":"not-zero",
            "vm.dirty_background_ratio":"not-zero",
            "vm.stat_interval":"mismatch",
            "kernel.numa_balancing":"mismatch"
        }),
    );

    let tmp = tempfile::tempdir().expect("tempdir");
    let reasons =
        validate_cert_environment_paths_with_profile(false, &[tmp.path()], Some(&profile))
            .expect("non-certified validation returns reasons");
    assert!(reasons.contains(&NotCertifiedReasonCode::VmDirtyRatioConflict));
    assert!(reasons.contains(&NotCertifiedReasonCode::VmStatInterval));
    assert!(reasons.contains(&NotCertifiedReasonCode::NumaBalancing));
}

#[cfg(target_os = "linux")]
#[test]
fn block_layer_runtime_validation_reasons_emitted_expected() {
    let profiles_path = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../docs/specifications/dcq_storage_profiles.v21.json");
    let profiles = load_storage_profiles_file(&profiles_path).expect("load profiles");
    let mut profile =
        select_storage_profile(&profiles, "linux-ubuntu-22.04-baremetal-nvme-64gb-v21")
            .expect("select profile")
            .clone();
    profile.raw.insert(
        "block_layer".to_string(),
        json!({
            "block_scheduler_candidates": ["test-never-valid-scheduler"],
            "rq_affinity_candidates": [99999],
            "nr_requests_candidates": [999999]
        }),
    );

    let tmp = tempfile::tempdir().expect("tempdir");
    let reasons =
        validate_cert_environment_paths_with_profile(false, &[tmp.path()], Some(&profile))
            .expect("non-certified validation returns reasons");
    assert!(reasons.iter().any(|reason| matches!(
        reason,
        NotCertifiedReasonCode::Env { detail }
            if detail == "BLOCK_LAYER_PARAMS_MISMATCH"
                || detail == "BLOCK_LAYER_PARAMS_UNAVAILABLE"
    )));

    let err = validate_cert_environment_paths_with_profile(true, &[tmp.path()], Some(&profile))
        .expect_err("certified validation must fail closed when block-layer tuple is invalid");
    assert!(matches!(err, dcq::DcqError::FailClosed(_)));
}

#[cfg(target_os = "linux")]
#[test]
fn block_layer_runtime_validation_malformed_config_override_expected() {
    let profiles_path = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../docs/specifications/dcq_storage_profiles.v21.json");
    let profiles = load_storage_profiles_file(&profiles_path).expect("load profiles");
    let mut profile =
        select_storage_profile(&profiles, "linux-ubuntu-22.04-baremetal-nvme-64gb-v21")
            .expect("select profile")
            .clone();
    profile.raw.insert(
        "block_layer".to_string(),
        json!({
            "block_scheduler_candidates": [true],
            "rq_affinity_candidates": [1],
            "nr_requests_candidates": [128]
        }),
    );

    let tmp = tempfile::tempdir().expect("tempdir");
    let reasons =
        validate_cert_environment_paths_with_profile(false, &[tmp.path()], Some(&profile))
            .expect("non-certified validation returns reasons");
    assert!(reasons.contains(&NotCertifiedReasonCode::ConfigOverride));
}

#[cfg(target_os = "linux")]
#[test]
fn cpu_latency_policy_reason_emitted_expected() {
    let profiles_path = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../docs/specifications/dcq_storage_profiles.v21.json");
    let profiles = load_storage_profiles_file(&profiles_path).expect("load profiles");
    let mut profile =
        select_storage_profile(&profiles, "linux-ubuntu-22.04-baremetal-nvme-64gb-v21")
            .expect("select profile")
            .clone();
    profile.raw.insert(
        "cpu_latency_policy_required".to_string(),
        json!({
            "governor_required":"test_never_a_real_governor",
            "pm_qos_cpu_dma_latency_us_max": 0,
            "policy_hint":"deterministic mismatch probe"
        }),
    );

    let tmp = tempfile::tempdir().expect("tempdir");
    let reasons =
        validate_cert_environment_paths_with_profile(false, &[tmp.path()], Some(&profile))
            .expect("non-certified validation returns reasons");
    assert!(reasons.contains(&NotCertifiedReasonCode::Env {
        detail: "CPU_LATENCY_POLICY".to_string(),
    }));
}

#[cfg(target_os = "linux")]
#[test]
fn nvme_power_policy_malformed_config_override_expected() {
    let profiles_path = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../docs/specifications/dcq_storage_profiles.v21.json");
    let profiles = load_storage_profiles_file(&profiles_path).expect("load profiles");
    let mut profile =
        select_storage_profile(&profiles, "linux-ubuntu-22.04-baremetal-nvme-64gb-v21")
            .expect("select profile")
            .clone();
    profile.raw.insert(
        "nvme_power_policy_required".to_string(),
        json!({
            "max_latency_us":"invalid",
            "policy_hint":"invalid shape"
        }),
    );

    let tmp = tempfile::tempdir().expect("tempdir");
    let reasons =
        validate_cert_environment_paths_with_profile(false, &[tmp.path()], Some(&profile))
            .expect("non-certified validation returns reasons");
    assert!(reasons.contains(&NotCertifiedReasonCode::ConfigOverride));
}

#[test]
fn irq_isolation_probe_reason_mapping_expected() {
    let reasons = evaluate_irq_isolation_probe_reasons(false, true, true, true, true);
    assert!(reasons.contains(&NotCertifiedReasonCode::Irqbalance));
    assert!(reasons.contains(&NotCertifiedReasonCode::IrqAffinity));
    assert!(reasons.contains(&NotCertifiedReasonCode::KthreadOnIsocpu));

    let shared_vcpu_reasons = evaluate_irq_isolation_probe_reasons(true, true, true, true, true);
    assert!(shared_vcpu_reasons.is_empty());

    let no_isolation_reasons = evaluate_irq_isolation_probe_reasons(false, false, true, true, true);
    assert!(no_isolation_reasons.is_empty());
}
