use super::*;

#[test]
fn required_cert_artifacts_presence_validation_expected() {
    let tmp = tempfile::tempdir().expect("tempdir");

    let missing = validate_required_cert_artifacts(tmp.path(), Some("io_uring"))
        .expect("missing artifact scan");
    assert!(!missing.is_empty());
    assert!(missing.iter().any(|reason| {
        matches!(
            reason,
            NotCertifiedReasonCode::ArtifactMissing { artifact_id }
                if artifact_id == "io_uring_taskwork_summary"
        )
    }));

    for file_name in required_cert_artifact_filenames(Some("io_uring")) {
        let path = tmp.path().join(file_name);
        if file_name.ends_with(".json") || file_name.ends_with(".jsonl") {
            let payload = if file_name == "tuning_report.json" {
                json!({"performance_claims_enabled": false})
            } else if file_name == "dcq_preflight_checklist.json" {
                preflight_checklist_stub()
            } else {
                default_required_artifact_json_stub(file_name)
            };
            std::fs::write(path, serde_json::to_vec(&payload).expect("encode json"))
                .expect("write json artifact stub");
        } else {
            std::fs::write(path, b"test").expect("write binary artifact stub");
        }
    }
    std::fs::write(
        tmp.path().join("perf_diag_unavailable.json"),
        serde_json::to_vec(&json!({"perf_diag_unavailable": true})).expect("encode unavailable"),
    )
    .expect("write perf_diag_unavailable");
    write_minimal_perf_claim_series(tmp.path());
    let validated =
        validate_required_cert_artifacts(tmp.path(), Some("io_uring")).expect("artifact scan");
    assert!(validated.is_empty(), "unexpected reasons: {validated:?}");
}

#[test]
fn required_cert_artifacts_cert_state_schema_validation_expected() {
    let tmp = tempfile::tempdir().expect("tempdir");
    write_profile_validation_artifacts(tmp.path(), 2.0);
    let profile = profile_with_crc32c_mins(1.0);
    let transport_manifest = preflight_transport_manifest();
    write_content_verified_digest_artifacts(tmp.path(), &profile);

    let mut cert_state: Value = serde_json::from_slice(
        &std::fs::read(tmp.path().join("cert_state.json")).expect("read cert_state"),
    )
    .expect("decode cert_state");
    cert_state
        .as_object_mut()
        .expect("cert_state object")
        .insert(
            "cert_state".to_string(),
            Value::String("definitely_certified".to_string()),
        );
    std::fs::write(
        tmp.path().join("cert_state.json"),
        serde_json::to_vec(&cert_state).expect("encode cert_state"),
    )
    .expect("rewrite cert_state");

    let reasons = validate_required_cert_artifacts_with_profile(
        tmp.path(),
        Some("io_uring"),
        Some(&profile),
        Some(&transport_manifest),
    )
    .expect("artifact scan");
    assert!(reasons.iter().any(|reason| matches!(
        reason,
        NotCertifiedReasonCode::ArtifactSchema { artifact_id }
            if artifact_id == "cert_state"
    )));
}

#[test]
fn required_cert_artifacts_cert_state_reason_codes_required_expected() {
    for reasons_payload in [json!([]), json!(["arbitrary_reason"])] {
        let tmp = tempfile::tempdir().expect("tempdir");
        write_profile_validation_artifacts(tmp.path(), 2.0);
        let profile = profile_with_crc32c_mins(1.0);
        let transport_manifest = preflight_transport_manifest();
        write_content_verified_digest_artifacts(tmp.path(), &profile);

        let mut cert_state: Value = serde_json::from_slice(
            &std::fs::read(tmp.path().join("cert_state.json")).expect("read cert_state"),
        )
        .expect("decode cert_state");
        cert_state
            .as_object_mut()
            .expect("cert_state object")
            .insert("reasons".to_string(), reasons_payload);
        std::fs::write(
            tmp.path().join("cert_state.json"),
            serde_json::to_vec(&cert_state).expect("encode cert_state"),
        )
        .expect("rewrite cert_state");

        let reasons = validate_required_cert_artifacts_with_profile(
            tmp.path(),
            Some("io_uring"),
            Some(&profile),
            Some(&transport_manifest),
        )
        .expect("artifact scan");
        assert!(
            reasons.iter().any(|reason| matches!(
                reason,
                NotCertifiedReasonCode::ArtifactSchema { artifact_id }
                    if artifact_id == "cert_state"
            )),
            "invalid cert_state reasons payload must fail schema validation"
        );
    }
}

#[test]
fn required_cert_artifacts_cert_claim_scope_schema_validation_expected() {
    let tmp = tempfile::tempdir().expect("tempdir");
    write_profile_validation_artifacts(tmp.path(), 2.0);
    let profile = profile_with_crc32c_mins(1.0);
    let transport_manifest = preflight_transport_manifest();
    write_content_verified_digest_artifacts(tmp.path(), &profile);

    let mut cert_claim_scope: Value = serde_json::from_slice(
        &std::fs::read(tmp.path().join("cert_claim_scope.json")).expect("read cert_claim_scope"),
    )
    .expect("decode cert_claim_scope");
    cert_claim_scope
        .as_object_mut()
        .expect("cert_claim_scope object")
        .insert(
            "cert_claim_scope".to_string(),
            Value::String("performanceish".to_string()),
        );
    std::fs::write(
        tmp.path().join("cert_claim_scope.json"),
        serde_json::to_vec(&cert_claim_scope).expect("encode cert_claim_scope"),
    )
    .expect("rewrite cert_claim_scope");

    let reasons = validate_required_cert_artifacts_with_profile(
        tmp.path(),
        Some("io_uring"),
        Some(&profile),
        Some(&transport_manifest),
    )
    .expect("artifact scan");
    assert!(reasons.iter().any(|reason| matches!(
        reason,
        NotCertifiedReasonCode::ArtifactSchema { artifact_id }
            if artifact_id == "cert_claim_scope"
    )));
}

#[test]
fn required_cert_artifacts_gate_pack_digest_content_mismatch_expected() {
    let tmp = tempfile::tempdir().expect("tempdir");
    write_profile_validation_artifacts(tmp.path(), 2.0);
    let profile = profile_with_crc32c_mins(1.0);
    let transport_manifest = preflight_transport_manifest();
    write_content_verified_digest_artifacts(tmp.path(), &profile);

    let gate_pack =
        gate_pack_version_artifact("linux-ubuntu-22.04-baremetal-nvme-64gb-v21", json!("v21"));
    std::fs::write(
        tmp.path().join("gate_pack_version.json"),
        serde_json::to_vec(&gate_pack).expect("encode gate_pack_version"),
    )
    .expect("write gate_pack_version");

    let mut tampered_gate_pack: Value = serde_json::from_slice(
        &std::fs::read(tmp.path().join("gate_pack_version.json")).expect("read gate_pack_version"),
    )
    .expect("decode gate_pack_version");
    tampered_gate_pack
        .as_object_mut()
        .expect("gate_pack_version object")
        .insert(
            "gate_pack_digest_sha256".to_string(),
            Value::String(SHA256_HEX_STUB.to_string()),
        );
    std::fs::write(
        tmp.path().join("gate_pack_version.json"),
        serde_json::to_vec(&tampered_gate_pack).expect("encode gate_pack_version"),
    )
    .expect("rewrite gate_pack_version");

    let reasons = validate_required_cert_artifacts_with_profile(
        tmp.path(),
        Some("io_uring"),
        Some(&profile),
        Some(&transport_manifest),
    )
    .expect("artifact scan");
    assert!(reasons.contains(&NotCertifiedReasonCode::ArtifactMismatch));
}

#[test]
fn required_cert_artifacts_probe_unavailable_status_fail_closed_expected() {
    for status in ["unavailable", "skipped"] {
        let tmp = tempfile::tempdir().expect("tempdir");
        for file_name in required_cert_artifact_filenames(Some("io_uring")) {
            let path = tmp.path().join(file_name);
            if file_name.ends_with(".json") || file_name.ends_with(".jsonl") {
                let payload = if file_name == "tuning_report.json" {
                    json!({"performance_claims_enabled": false})
                } else if file_name == "dcq_preflight_checklist.json" {
                    preflight_checklist_stub()
                } else if file_name == "dcq_probe_results.json" {
                    json!({
                        "probe_contract_version": "v1",
                        "probe_set_id": "default-v1",
                        "probes": [{
                            "probe_id": "barrier_microbench",
                            "inputs": {},
                            "status": status,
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
                    .expect("write json artifact stub");
            } else {
                std::fs::write(path, b"test").expect("write binary artifact stub");
            }
        }
        std::fs::write(
            tmp.path().join("perf_diag_unavailable.json"),
            serde_json::to_vec(&json!({"perf_diag_unavailable": true}))
                .expect("encode unavailable"),
        )
        .expect("write perf_diag_unavailable");

        let reasons =
            validate_required_cert_artifacts(tmp.path(), Some("io_uring")).expect("artifact scan");
        assert!(
            reasons.iter().any(|reason| {
                matches!(
                    reason,
                    NotCertifiedReasonCode::ProbeUnavailable { probe_id }
                        if probe_id == "barrier_microbench"
                )
            }),
            "required probe status {status} must fail closed"
        );
    }
}

#[test]
fn required_cert_artifacts_transport_negotiation_tuple_required_expected() {
    let tmp = tempfile::tempdir().expect("tempdir");
    for file_name in required_cert_artifact_filenames(Some("io_uring")) {
        let path = tmp.path().join(file_name);
        if file_name.ends_with(".json") || file_name.ends_with(".jsonl") {
            let payload = if file_name == "tuning_report.json" {
                json!({"performance_claims_enabled": false})
            } else if file_name == "dcq_preflight_checklist.json" {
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
                    "observed_at_ns": 1_u64
                })
            } else {
                default_required_artifact_json_stub(file_name)
            };
            std::fs::write(path, serde_json::to_vec(&payload).expect("encode json"))
                .expect("write json artifact stub");
        } else {
            std::fs::write(path, b"test").expect("write binary artifact stub");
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
    assert!(reasons.iter().any(|reason| {
        matches!(
            reason,
            NotCertifiedReasonCode::ArtifactSchema { artifact_id }
                if artifact_id == "transport_negotiation_tuple"
        )
    }));
}

#[test]
fn required_cert_artifacts_transport_negotiation_tuple_manifest_mismatch_expected() {
    let tmp = tempfile::tempdir().expect("tempdir");
    write_profile_validation_artifacts(tmp.path(), 2.0);
    let profile = profile_with_crc32c_mins(1.0);
    let expected_manifest = preflight_transport_manifest();
    let mut observed_manifest = expected_manifest.clone();
    observed_manifest.transport_capability_epoch = 2;
    cert_support::write_json_artifact(
        &tmp.path().join("dcq_preflight_checklist.json"),
        preflight_checklist_stub_with_manifest(&observed_manifest),
    );
    write_content_verified_digest_artifacts(tmp.path(), &profile);

    let reasons = validate_required_cert_artifacts_with_profile(
        tmp.path(),
        Some("io_uring"),
        Some(&profile),
        Some(&expected_manifest),
    )
    .expect("artifact scan");
    assert!(reasons.contains(&NotCertifiedReasonCode::ArtifactMismatch));
}

#[test]
fn required_cert_artifacts_env_signature_flush_fua_false_expected() {
    let tmp = tempfile::tempdir().expect("tempdir");
    for file_name in required_cert_artifact_filenames(Some("io_uring")) {
        let path = tmp.path().join(file_name);
        if file_name.ends_with(".json") || file_name.ends_with(".jsonl") {
            let payload = if file_name == "tuning_report.json" {
                json!({"performance_claims_enabled": false})
            } else if file_name == "dcq_env_signature.json" {
                json!({
                    "libc_family": "glibc",
                    "libc_version": "2.35",
                    "nvme_power_policy_effective": null,
                    "block_write_cache_mode": "write back",
                    "block_flush_fua_supported": false,
                    "block_flush_signals_unavailable": true,
                    "nvme_core_default_ps_max_latency_us": null,
                    "userspace_env_forbidden": {},
                    "signal_availability": {
                        "psi_cpu": true,
                        "psi_io": true,
                        "cgroup_v2": true,
                        "cpu_max": true,
                        "cpu_stat": true
                    }
                })
            } else if file_name == "dcq_preflight_checklist.json" {
                preflight_checklist_stub()
            } else {
                default_required_artifact_json_stub(file_name)
            };
            std::fs::write(path, serde_json::to_vec(&payload).expect("encode json"))
                .expect("write json artifact stub");
        } else {
            std::fs::write(path, b"test").expect("write binary artifact stub");
        }
    }

    let reasons =
        validate_required_cert_artifacts(tmp.path(), Some("io_uring")).expect("artifact scan");
    assert!(reasons.iter().any(|reason| matches!(reason, NotCertifiedReasonCode::Env { detail } if detail == "FLUSH_FUA_INDICATORS_MISSING")));
}
