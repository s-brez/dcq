use super::*;

#[test]
fn profiles_load_select_and_build_tag_expected() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let path = tmp.path().join("dcq_storage_profiles.v1.json");
    let payload = json!({
        "cert_version": "v1",
        "profiles": [
            minimal_profile_entry("p1", "x86-64-v3")
        ]
    });
    fs::write(
        &path,
        serde_json::to_vec_pretty(&payload).expect("encode payload"),
    )
    .expect("write");

    let profiles = load_storage_profiles_file(&path).expect("load");
    // Schema-only boundary: no market-data records are required.
    let bytes = fs::read_to_string(&path).unwrap();
    assert_eq!(dcq::parse_storage_profiles(&bytes).unwrap(), profiles);
    let mut malformed = payload.clone();
    malformed["profiles"][0]
        .as_object_mut()
        .unwrap()
        .remove("os");
    let malformed = serde_json::to_string(&malformed).unwrap();
    assert!(dcq::parse_storage_profiles(&malformed).is_err());
    fs::write(&path, &malformed).unwrap();
    assert!(load_storage_profiles_file(&path).is_err());
    fs::write(&path, &bytes).unwrap();
    let profile = select_storage_profile(&profiles, "p1").expect("select");
    assert_eq!(profile.cert_profile_id, "p1");
    validate_build_tag("p1", Some("p1")).expect("tag");
    assert!(validate_build_tag("p1", Some("p2")).is_err());
}

#[test]
fn certified_build_specialization_validation_expected() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let path = tmp.path().join("dcq_storage_profiles.v1.json");
    let payload = json!({
        "cert_version": "v1",
        "profiles": [
            minimal_profile_entry("p1", "x86-64-v3")
        ]
    });
    fs::write(
        &path,
        serde_json::to_vec_pretty(&payload).expect("encode payload"),
    )
    .expect("write");
    let profiles = load_storage_profiles_file(&path).expect("load");
    let profile = select_storage_profile(&profiles, "p1").expect("select");

    let result = validate_certified_build_specialization(
        "p1",
        profile,
        Some("p1"),
        Some("x86-64-v3"),
        Some("abort"),
        Some("thin"),
    );
    if matches!(
        compiled_cert_profile_class(),
        CompiledCertProfileClass::Generic
    ) {
        let err = result.expect_err("generic artifacts must fail certified build specialization");
        assert!(matches!(err, dcq::DcqError::FailClosed(_)));
        assert!(
            err.to_string()
                .contains("compile-time certified profile artifact lock"),
            "unexpected error: {err}"
        );
    } else if cfg!(panic = "abort") {
        result.expect("specialized build metadata should validate");
    } else {
        let err = result.expect_err("panic=unwind test binaries must fail certified panic gate");
        assert!(matches!(err, dcq::DcqError::FailClosed(_)));
        assert!(
            err.to_string().contains("panic=abort specialization"),
            "unexpected error: {err}"
        );
    }
}

#[test]
fn certified_build_specialization_target_cpu_mismatch_fail_closed_expected() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let path = tmp.path().join("dcq_storage_profiles.v1.json");
    let payload = json!({
        "cert_version": "v1",
        "profiles": [
            minimal_profile_entry("p1", "x86-64-v3")
        ]
    });
    fs::write(
        &path,
        serde_json::to_vec_pretty(&payload).expect("encode payload"),
    )
    .expect("write");
    let profiles = load_storage_profiles_file(&path).expect("load");
    let profile = select_storage_profile(&profiles, "p1").expect("select");

    let err = validate_certified_build_specialization(
        "p1",
        profile,
        Some("p1"),
        Some("x86-64-v2"),
        Some("abort"),
        Some("true"),
    )
    .expect_err("target cpu mismatch must fail closed");
    assert!(matches!(err, dcq::DcqError::FailClosed(_)));
}

#[test]
fn profile_selection_across_files_duplicate_fail_closed_expected() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let path1 = tmp.path().join("dcq_storage_profiles.v1.json");
    let path2 = tmp.path().join("dcq_storage_profiles.v2.json");
    let payload1 = json!({
        "cert_version": "v1",
        "profiles": [
            minimal_profile_entry("dup", "x86-64-v3")
        ]
    });
    fs::write(
        &path1,
        serde_json::to_vec_pretty(&payload1).expect("encode payload1"),
    )
    .expect("write path1");
    let payload2 = json!({
        "cert_version": "v2",
        "profiles": [
            minimal_profile_entry("dup", "x86-64-v4")
        ]
    });
    fs::write(
        &path2,
        serde_json::to_vec_pretty(&payload2).expect("encode payload2"),
    )
    .expect("write path2");

    let files = load_storage_profiles_files_from_dir(tmp.path()).expect("load dir");
    let err = select_storage_profile_across_files(&files, "dup")
        .expect_err("duplicate profile id across files must fail closed");
    assert!(matches!(err, dcq::DcqError::FailClosed(_)));

    let single = load_storage_profiles_file(&path1).expect("load single");
    let selected = select_storage_profile(&single, "dup").expect("single select");
    assert_eq!(selected.cert_profile_id, "dup");
}

#[test]
fn profiles_load_rejects_noncanonical_filename_expected() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let path = tmp.path().join("profiles.json");
    let payload = json!({
        "cert_version": "v1",
        "profiles": [
            minimal_profile_entry("p1", "x86-64-v3")
        ]
    });
    fs::write(
        &path,
        serde_json::to_vec_pretty(&payload).expect("encode payload"),
    )
    .expect("write");
    let err =
        load_storage_profiles_file(&path).expect_err("non-canonical profiles filename must fail");
    assert!(matches!(err, dcq::DcqError::FailClosed(_)));
}

#[test]
fn cert_profiles_source_of_truth_dir_enforced_expected() {
    let authoritative = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/specifications");
    validate_cert_profiles_source_of_truth_dir(&authoritative)
        .expect("authoritative docs/specifications path must be accepted");

    let tmp = tempfile::tempdir().expect("tempdir");
    let err = validate_cert_profiles_source_of_truth_dir(tmp.path())
        .expect_err("non-authoritative cert profiles dir must fail closed");
    assert!(matches!(err, dcq::DcqError::FailClosed(_)));
}

#[test]
fn profiles_load_rejects_missing_required_profile_shape_expected() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let path = tmp.path().join("dcq_storage_profiles.v1.json");
    let mut profile = minimal_profile_entry("p1", "x86-64-v3");
    profile
        .as_object_mut()
        .expect("profile object")
        .remove("storage");
    let payload = json!({
        "cert_version": "v1",
        "profiles": [profile]
    });
    fs::write(
        &path,
        serde_json::to_vec_pretty(&payload).expect("encode payload"),
    )
    .expect("write");

    let err = load_storage_profiles_file(&path)
        .expect_err("missing required profile shape must fail closed");
    assert!(matches!(err, dcq::DcqError::FailClosed(_)));
}

#[test]
fn profiles_v22_claim_metadata_required_expected() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let path = tmp.path().join("dcq_storage_profiles.v22.json");
    let mut profile = minimal_profile_entry("p1", "x86-64-v3");
    let object = profile.as_object_mut().expect("profile object");
    object.insert(
        "cert_claim_scope".to_string(),
        json!("alpha_burnin_correctness_only"),
    );
    object.insert("provider_scope".to_string(), json!("test-provider-root"));
    object.insert(
        "storage_mutability_scope".to_string(),
        json!("imported_root_readonly_pre_adoption"),
    );
    object.insert("performance_certified".to_string(), json!(false));
    object.insert("correctness_minima_enforced".to_string(), json!(true));
    object.insert("known_omissions".to_string(), json!(["fast_commit"]));
    object.insert(
        "operator_rationale".to_string(),
        json!("test reduced-scope profile"),
    );
    let payload = json!({
        "cert_version": "v22",
        "profiles": [profile]
    });
    fs::write(
        &path,
        serde_json::to_vec_pretty(&payload).expect("encode payload"),
    )
    .expect("write");

    let profiles = load_storage_profiles_file(&path).expect("v22 metadata should load");
    let selected = select_storage_profile(&profiles, "p1").expect("select");
    assert_eq!(selected.cert_profile_id, "p1");
}

#[test]
fn profiles_v22_missing_claim_metadata_fails_closed_expected() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let path = tmp.path().join("dcq_storage_profiles.v22.json");
    let payload = json!({
        "cert_version": "v22",
        "profiles": [
            minimal_profile_entry("p1", "x86-64-v3")
        ]
    });
    fs::write(
        &path,
        serde_json::to_vec_pretty(&payload).expect("encode payload"),
    )
    .expect("write");

    let err = load_storage_profiles_file(&path).expect_err("v22 profile metadata must be required");
    assert!(matches!(err, dcq::DcqError::FailClosed(_)));
    assert!(
        err.to_string().contains("cert_claim_scope"),
        "unexpected error: {err}"
    );
}

#[test]
fn profiles_load_rejects_invalid_storage_layout_tier_coverage_expected() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let path = tmp.path().join("dcq_storage_profiles.v1.json");
    let mut profile = minimal_profile_entry("p1", "x86-64-v3");
    let storage_layout = profile
        .as_object_mut()
        .expect("profile object")
        .get_mut("storage_layout")
        .and_then(Value::as_object_mut)
        .expect("storage_layout object");
    storage_layout.insert(
        "tier_groups".to_string(),
        json!([
            {
                "filesystem_role": "FS_RAW",
                "tiers": ["raw"]
            },
            {
                "filesystem_role": "FS_BASE",
                "tiers": ["candidate", "raw"]
            }
        ]),
    );
    let payload = json!({
        "cert_version": "v1",
        "profiles": [profile]
    });
    fs::write(
        &path,
        serde_json::to_vec_pretty(&payload).expect("encode payload"),
    )
    .expect("write");

    let err = load_storage_profiles_file(&path)
        .expect_err("tier coverage must include raw/candidate/quarantine exactly once");
    assert!(matches!(err, dcq::DcqError::FailClosed(_)));
}

#[test]
fn claim_scope_resolution_expected() {
    assert_eq!(
        resolve_cert_claim_scope(true, Some("performance")).expect("windows override ignored"),
        CertClaimScope::CorrectnessOnly
    );
    assert_eq!(
        resolve_cert_claim_scope(false, None).expect("default"),
        CertClaimScope::Performance
    );
    assert_eq!(
        resolve_cert_claim_scope(false, Some("alpha_burnin_correctness_only"))
            .expect("alpha burn-in correctness-only scope"),
        CertClaimScope::AlphaBurninCorrectnessOnly
    );
    assert!(resolve_cert_claim_scope(false, Some("invalid")).is_err());
}

#[test]
fn evaluate_cert_state_gates_expected() {
    let eval = evaluate_cert_state(CertEvaluationInput {
        all_gates_passed: true,
        reasons: Vec::new(),
        dcq_enabled_partitions: 1,
        os_is_windows: false,
        is_wsl2: false,
        durable_ack_attestation_valid: true,
        dual_dc_archival_ready: true,
        replay_index_ready: true,
        windows_crash_coverage_ready: true,
        shared_vcpu_profile: false,
        cpu_signals_unavailable: false,
        claim_scope_override: None,
    })
    .expect("eval");
    assert_eq!(eval.cert_state, dcq::CertState::Certified);
    assert_eq!(eval.cert_claim_scope, CertClaimScope::Performance);
    assert!(eval.dcq_cert_claims_allowed);

    let eval_wsl = evaluate_cert_state(CertEvaluationInput {
        all_gates_passed: true,
        reasons: vec![NotCertifiedReasonCode::Preflight],
        dcq_enabled_partitions: 1,
        os_is_windows: false,
        is_wsl2: true,
        durable_ack_attestation_valid: true,
        dual_dc_archival_ready: true,
        replay_index_ready: true,
        windows_crash_coverage_ready: true,
        shared_vcpu_profile: false,
        cpu_signals_unavailable: false,
        claim_scope_override: None,
    })
    .expect("eval wsl");
    assert!(!eval_wsl.dcq_cert_claims_allowed);
    assert!(eval_wsl
        .reasons
        .iter()
        .any(|r| r.contains("NOT_CERTIFIED_ENV")));

    let eval_windows = evaluate_cert_state(CertEvaluationInput {
        all_gates_passed: true,
        reasons: Vec::new(),
        dcq_enabled_partitions: 1,
        os_is_windows: true,
        is_wsl2: false,
        durable_ack_attestation_valid: true,
        dual_dc_archival_ready: true,
        replay_index_ready: true,
        windows_crash_coverage_ready: true,
        shared_vcpu_profile: false,
        cpu_signals_unavailable: false,
        claim_scope_override: None,
    })
    .expect("eval windows");
    assert_eq!(eval_windows.cert_state, dcq::CertState::Certified);
    assert_eq!(
        eval_windows.cert_claim_scope,
        CertClaimScope::CorrectnessOnly
    );
    assert!(!eval_windows.dcq_cert_claims_allowed);
}

#[test]
fn evaluate_cert_state_degraded_signal_loss_expected() {
    let eval = evaluate_cert_state(CertEvaluationInput {
        all_gates_passed: true,
        reasons: Vec::new(),
        dcq_enabled_partitions: 1,
        os_is_windows: false,
        is_wsl2: false,
        durable_ack_attestation_valid: true,
        dual_dc_archival_ready: true,
        replay_index_ready: true,
        windows_crash_coverage_ready: true,
        shared_vcpu_profile: true,
        cpu_signals_unavailable: true,
        claim_scope_override: None,
    })
    .expect("eval degraded");
    assert_eq!(eval.cert_state, dcq::CertState::Degraded);
    assert!(!eval.dcq_cert_claims_allowed);
    assert!(eval
        .reasons
        .iter()
        .any(|reason| reason == "NOT_CERTIFIED_ENV_CPU_SIGNALS_UNAVAILABLE"));
}

#[test]
fn evaluate_cert_state_interference_non_certified_expected() {
    let eval = evaluate_cert_state(CertEvaluationInput {
        all_gates_passed: true,
        reasons: vec![NotCertifiedReasonCode::Interference],
        dcq_enabled_partitions: 1,
        os_is_windows: false,
        is_wsl2: false,
        durable_ack_attestation_valid: true,
        dual_dc_archival_ready: true,
        replay_index_ready: true,
        windows_crash_coverage_ready: true,
        shared_vcpu_profile: true,
        cpu_signals_unavailable: false,
        claim_scope_override: None,
    })
    .expect("eval interference");
    assert_eq!(eval.cert_state, dcq::CertState::NonCertified);
    assert!(!eval.dcq_cert_claims_allowed);
    assert!(eval
        .reasons
        .iter()
        .any(|reason| reason == "NOT_CERTIFIED_INTERFERENCE"));
}

#[test]
fn cert_environment_paths_fail_closed_on_wsl_mount_expected() {
    assert!(!dcq::is_path_under_wsl_mnt(Path::new("/mnt-other/c")));
    assert!(!dcq::is_path_under_wsl_mnt(Path::new("mnt/c")));
    let err = validate_cert_environment_paths(true, &[Path::new("/mnt/c")])
        .expect_err("certified runs must fail closed on /mnt paths");
    assert!(matches!(err, dcq::DcqError::FailClosed(_)));
}

#[test]
fn cert_environment_profile_validation_non_certified_smoke_expected() {
    let profiles_path = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../docs/specifications/dcq_storage_profiles.v21.json");
    let profiles = load_storage_profiles_file(&profiles_path).expect("load profiles");
    let profile = select_storage_profile(&profiles, &profiles.profiles[0].cert_profile_id)
        .expect("select profile");
    let tmp = tempfile::tempdir().expect("tempdir");
    let _ = validate_cert_environment_paths_with_profile(false, &[tmp.path()], Some(profile))
        .expect("non-certified profile validation should return reason vector");
}

#[test]
fn boot_params_required_validation_expected() {
    let required = json!({
        "isolcpus": "2-4",
        "nohz_full": "2-4",
        "rcu_nocbs": "2-4"
    })
    .as_object()
    .cloned()
    .expect("required map");
    validate_boot_params_required(
        &required,
        "quiet splash isolcpus=2-4 nohz_full=2-4 rcu_nocbs=2-4",
    )
    .expect("boot params match");
    assert!(validate_boot_params_required(&required, "quiet splash isolcpus=2-4").is_err());
}

#[test]
fn userspace_env_forbidden_snapshot_expected() {
    let forbidden = vec!["LD_PRELOAD".to_string(), "GLIBC_TUNABLES".to_string()];
    let mut snapshot = HashMap::new();
    validate_userspace_env_forbidden_snapshot(&forbidden, &snapshot).expect("unset is valid");
    snapshot.insert("LD_PRELOAD".to_string(), "/tmp/libinject.so".to_string());
    assert!(validate_userspace_env_forbidden_snapshot(&forbidden, &snapshot).is_err());
}

#[test]
fn required_probes_exact_validation_expected() {
    let required = vec!["probe_a".to_string(), "probe_b".to_string()];
    let observed = vec!["probe_b".to_string(), "probe_a".to_string()];
    validate_required_probes_exact(&required, &observed).expect("all required probes present");
    assert!(validate_required_probes_exact(
        &required,
        &["probe_a".to_string(), "probe_a".to_string()]
    )
    .is_err());
    assert!(validate_required_probes_exact(&required, &["probe_a".to_string()]).is_err());
    assert!(validate_required_probes_exact(
        &required,
        &[
            "probe_a".to_string(),
            "probe_b".to_string(),
            "probe_extra".to_string()
        ]
    )
    .is_err());
}
