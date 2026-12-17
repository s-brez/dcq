use super::*;

#[test]
fn required_cert_artifacts_perf_claims_missing_cpu_evidence_expected() {
    let tmp = tempfile::tempdir().expect("tempdir");
    for file_name in required_cert_artifact_filenames(Some("io_uring")) {
        let path = tmp.path().join(file_name);
        if file_name.ends_with(".json") || file_name.ends_with(".jsonl") {
            let payload = if file_name == "tuning_report.json" {
                json!({"performance_claims_enabled": true})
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
    write_perf_diag_artifacts(tmp.path(), false, false, false, &[], None);
    write_minimal_perf_claim_series(tmp.path());

    let reasons =
        validate_required_cert_artifacts(tmp.path(), Some("io_uring")).expect("artifact scan");
    assert!(
        reasons.contains(&NotCertifiedReasonCode::PerfCpuEvidenceMissing),
        "claims-enabled runs must fail when cargo-asm/cargo-llvm-lines/perf-stat evidence is absent"
    );
}

#[test]
fn required_cert_artifacts_benchmark_stability_gate_failure_expected() {
    let tmp = tempfile::tempdir().expect("tempdir");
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
    write_minimal_perf_claim_series(tmp.path());
    cert_support::write_json_artifact(
        &tmp.path().join("benchmark_stability.json"),
        json!({
            "warmup_seconds": 0,
            "measurement_window_seconds": 1,
            "generator_rate_per_sec": 100,
            "generator_seed": cert_support::CERTIFICATION_GENERATOR_SEED,
            "generator_cpu_set": cert_support::certification_generator_cpu_set(),
            "generator_cpu": cert_support::certification_generator_cpu_id(),
            "benchmark_runs": [
                {"run_id": "run-1", "p99_us": 100.0, "p99_99_us": 100.0, "measurement_seconds": 1, "generator_duration_seconds": 1},
                {"run_id": "run-2", "p99_us": 100.0, "p99_99_us": 160.0, "measurement_seconds": 1, "generator_duration_seconds": 1},
                {"run_id": "run-3", "p99_us": 100.0, "p99_99_us": 220.0, "measurement_seconds": 1, "generator_duration_seconds": 1}
            ],
            "host_class": "shared_vcpu"
        }),
    );

    let reasons =
        validate_required_cert_artifacts(tmp.path(), Some("io_uring")).expect("artifact scan");
    assert!(
        reasons.contains(&NotCertifiedReasonCode::BenchStability),
        "unstable 3-run benchmark report must fail closed"
    );
}

#[test]
fn required_cert_artifacts_benchmark_stability_generator_controls_expected() {
    let tmp = tempfile::tempdir().expect("tempdir");
    for file_name in required_cert_artifact_filenames(Some("io_uring")) {
        let path = tmp.path().join(file_name);
        if file_name.ends_with(".json") || file_name.ends_with(".jsonl") {
            let payload = if file_name == "tuning_report.json" {
                json!({"performance_claims_enabled": true})
            } else if file_name == "dcq_preflight_checklist.json" {
                preflight_checklist_stub()
            } else if file_name == "benchmark_stability.json" {
                cert_support::benchmark_stability_artifact()
            } else {
                default_required_artifact_json_stub(file_name)
            };
            std::fs::write(path, serde_json::to_vec(&payload).expect("encode json"))
                .expect("write json artifact stub");
        } else {
            std::fs::write(path, b"test").expect("write binary artifact stub");
        }
    }

    write_minimal_perf_claim_series(tmp.path());
    write_perf_diag_artifacts(
        tmp.path(),
        true,
        true,
        true,
        &PERF_DIAG_EVIDENCE_FILES,
        None,
    );

    let reasons =
        validate_required_cert_artifacts(tmp.path(), Some("io_uring")).expect("artifact scan");
    assert!(
        reasons.is_empty(),
        "unexpected benchmark reasons: {reasons:?}"
    );
}

#[test]
fn required_cert_artifacts_generator_target_rate_mismatch_expected() {
    let tmp = tempfile::tempdir().expect("tempdir");
    for file_name in required_cert_artifact_filenames(Some("io_uring")) {
        let path = tmp.path().join(file_name);
        if file_name.ends_with(".json") || file_name.ends_with(".jsonl") {
            let payload = if file_name == "tuning_report.json" {
                json!({"performance_claims_enabled": false})
            } else if file_name == "dcq_preflight_checklist.json" {
                preflight_checklist_stub()
            } else if file_name == "benchmark_stability.json" {
                cert_support::benchmark_stability_artifact()
            } else {
                default_required_artifact_json_stub(file_name)
            };
            std::fs::write(path, serde_json::to_vec(&payload).expect("encode json"))
                .expect("write json artifact stub");
        } else {
            std::fs::write(path, b"test").expect("write binary artifact stub");
        }
    }
    write_perf_diag_artifacts(
        tmp.path(),
        true,
        true,
        true,
        &PERF_DIAG_EVIDENCE_FILES,
        None,
    );
    write_minimal_perf_claim_series(tmp.path());
    std::fs::write(
        tmp.path().join("offered_rate_ts.json"),
        serde_json::to_vec(&json!([
            {"ts_ns":1, "rate_per_sec":110.0},
            {"ts_ns":2, "rate_per_sec":110.0},
            {"ts_ns":3, "rate_per_sec":110.0},
            {"ts_ns":4, "rate_per_sec":110.0},
            {"ts_ns":5, "rate_per_sec":110.0},
            {"ts_ns":6, "rate_per_sec":110.0}
        ]))
        .expect("encode offered"),
    )
    .expect("write offered");
    std::fs::write(
        tmp.path().join("achieved_rate_ts.json"),
        serde_json::to_vec(&json!([
            {"ts_ns":1, "rate_per_sec":110.0},
            {"ts_ns":2, "rate_per_sec":110.0},
            {"ts_ns":3, "rate_per_sec":110.0},
            {"ts_ns":4, "rate_per_sec":110.0},
            {"ts_ns":5, "rate_per_sec":110.0},
            {"ts_ns":6, "rate_per_sec":110.0}
        ]))
        .expect("encode achieved"),
    )
    .expect("write achieved");

    let reasons =
        validate_required_cert_artifacts(tmp.path(), Some("io_uring")).expect("artifact scan");
    assert!(
        reasons.contains(&NotCertifiedReasonCode::GeneratorUnderdrive),
        "stable offered-rate series shifted away from the declared target must fail closed"
    );
}

#[test]
fn required_cert_artifacts_perf_diag_claim_missing_cpu_evidence_expected() {
    let tmp = tempfile::tempdir().expect("tempdir");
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
    write_perf_diag_artifacts(tmp.path(), false, false, false, &[], None);
    write_minimal_perf_claim_series(tmp.path());

    let reasons =
        validate_required_cert_artifacts(tmp.path(), Some("io_uring")).expect("artifact scan");
    assert!(
        reasons.contains(&NotCertifiedReasonCode::PerfCpuEvidenceMissing),
        "perf_diag artifacts imply a micro-optimization claim and must carry asm/llvm/perf evidence"
    );
}

#[test]
fn required_cert_artifacts_perf_diag_claim_with_cpu_evidence_expected() {
    let tmp = tempfile::tempdir().expect("tempdir");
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
    write_perf_diag_artifacts(
        tmp.path(),
        true,
        true,
        true,
        &PERF_DIAG_EVIDENCE_FILES,
        None,
    );

    let reasons =
        validate_required_cert_artifacts(tmp.path(), Some("io_uring")).expect("artifact scan");
    assert!(
        !reasons.contains(&NotCertifiedReasonCode::PerfCpuEvidenceMissing),
        "perf_diag artifacts with required CPU evidence must satisfy assembly reality-check gate"
    );
}

#[test]
fn required_cert_artifacts_perf_diag_available_false_treated_as_unavailable_expected() {
    let tmp = tempfile::tempdir().expect("tempdir");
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
    write_minimal_perf_claim_series(tmp.path());
    std::fs::write(
        tmp.path().join("perf_diag.json"),
        serde_json::to_vec(&json!({
            "bundle_sha256": SHA256_HEX_STUB,
            "perf_diag_available": false
        }))
        .expect("encode perf_diag"),
    )
    .expect("write perf_diag");
    std::fs::write(
        tmp.path().join("perf_diag_unavailable.json"),
        serde_json::to_vec(&json!({"perf_diag_unavailable": true}))
            .expect("encode perf_diag_unavailable"),
    )
    .expect("write perf_diag_unavailable");

    let reasons =
        validate_required_cert_artifacts(tmp.path(), Some("io_uring")).expect("artifact scan");
    assert!(
        !reasons.contains(&NotCertifiedReasonCode::PerfCpuEvidenceMissing),
        "perf_diag_available=false must route perf evidence into the unavailable branch when no bundle is present"
    );
    assert!(
        !reasons.iter().any(|reason| {
            matches!(
                reason,
                NotCertifiedReasonCode::ArtifactSchema { artifact_id }
                    if artifact_id == "perf_diag_unavailable"
            )
        }),
        "perf_diag_available=false must route perf evidence into the unavailable branch when no bundle is present"
    );
}

#[test]
fn required_cert_artifacts_perf_diag_available_false_with_stale_bundle_rejected_expected() {
    let tmp = tempfile::tempdir().expect("tempdir");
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
    write_perf_diag_artifacts(tmp.path(), false, false, false, &[], None);
    std::fs::write(
        tmp.path().join("perf_diag.json"),
        serde_json::to_vec(&json!({
            "bundle_sha256": SHA256_HEX_STUB,
            "perf_diag_available": false
        }))
        .expect("encode perf_diag"),
    )
    .expect("rewrite perf_diag");
    std::fs::write(
        tmp.path().join("perf_diag_unavailable.json"),
        serde_json::to_vec(&json!({"perf_diag_unavailable": true})).expect("encode unavailable"),
    )
    .expect("write perf_diag_unavailable");
    write_minimal_perf_claim_series(tmp.path());

    let reasons =
        validate_required_cert_artifacts(tmp.path(), Some("io_uring")).expect("artifact scan");
    assert!(
        reasons.iter().any(|reason| {
            matches!(
                reason,
                NotCertifiedReasonCode::ArtifactSchema { artifact_id }
                    if artifact_id == "perf_diag_unavailable"
            )
        }),
        "claims-disabled runs must reject perf_diag_unavailable=true when a stale perf_diag_bundle.tar.zst is still present"
    );
}

#[test]
fn required_cert_artifacts_perf_claims_with_stale_perf_diag_unavailable_rejected_expected() {
    let tmp = tempfile::tempdir().expect("tempdir");
    for file_name in required_cert_artifact_filenames(Some("io_uring")) {
        let path = tmp.path().join(file_name);
        if file_name.ends_with(".json") || file_name.ends_with(".jsonl") {
            let payload = if file_name == "tuning_report.json" {
                json!({"performance_claims_enabled": true})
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
    write_perf_diag_artifacts(
        tmp.path(),
        true,
        true,
        true,
        &PERF_DIAG_EVIDENCE_FILES,
        None,
    );
    write_minimal_perf_claim_series(tmp.path());
    std::fs::write(
        tmp.path().join("perf_diag_unavailable.json"),
        serde_json::to_vec(&json!({"perf_diag_unavailable": true}))
            .expect("encode perf_diag_unavailable"),
    )
    .expect("write perf_diag_unavailable");

    let reasons =
        validate_required_cert_artifacts(tmp.path(), Some("io_uring")).expect("artifact scan");
    assert!(
        reasons.iter().any(|reason| {
            matches!(
                reason,
                NotCertifiedReasonCode::ArtifactSchema { artifact_id }
                    if artifact_id == "perf_diag_unavailable"
            )
        }),
        "claims-enabled runs must reject a stale perf_diag_unavailable.json marker when perf_diag evidence is present"
    );
}

#[test]
fn required_cert_artifacts_perf_claims_with_cpu_evidence_expected() {
    let tmp = tempfile::tempdir().expect("tempdir");
    for file_name in required_cert_artifact_filenames(Some("io_uring")) {
        let path = tmp.path().join(file_name);
        if file_name.ends_with(".json") || file_name.ends_with(".jsonl") {
            let payload = if file_name == "tuning_report.json" {
                json!({"performance_claims_enabled": true})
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
    write_perf_diag_artifacts(
        tmp.path(),
        true,
        true,
        true,
        &PERF_DIAG_EVIDENCE_FILES,
        None,
    );

    let reasons =
        validate_required_cert_artifacts(tmp.path(), Some("io_uring")).expect("artifact scan");
    assert!(
        !reasons.contains(&NotCertifiedReasonCode::PerfCpuEvidenceMissing),
        "claims-enabled runs with required CPU evidence must not emit perf-evidence failure"
    );
}

#[test]
fn required_cert_artifacts_perf_claims_bundle_sha_mismatch_schema_expected() {
    let tmp = tempfile::tempdir().expect("tempdir");
    for file_name in required_cert_artifact_filenames(Some("io_uring")) {
        let path = tmp.path().join(file_name);
        if file_name.ends_with(".json") || file_name.ends_with(".jsonl") {
            let payload = if file_name == "tuning_report.json" {
                json!({"performance_claims_enabled": true})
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
    write_perf_diag_artifacts(
        tmp.path(),
        true,
        true,
        true,
        &PERF_DIAG_EVIDENCE_FILES,
        Some("0000000000000000000000000000000000000000000000000000000000000000"),
    );
    write_minimal_perf_claim_series(tmp.path());

    let reasons =
        validate_required_cert_artifacts(tmp.path(), Some("io_uring")).expect("artifact scan");
    assert!(
        reasons.iter().any(|reason| {
            matches!(
                reason,
                NotCertifiedReasonCode::ArtifactSchema { artifact_id }
                    if artifact_id == "perf_diag"
            )
        }),
        "claims-enabled runs must enforce perf_diag.bundle_sha256 matches the evidence bundle"
    );
}

#[test]
fn required_cert_artifacts_perf_claims_missing_asm_file_listing_expected() {
    let tmp = tempfile::tempdir().expect("tempdir");
    for file_name in required_cert_artifact_filenames(Some("io_uring")) {
        let path = tmp.path().join(file_name);
        if file_name.ends_with(".json") || file_name.ends_with(".jsonl") {
            let payload = if file_name == "tuning_report.json" {
                json!({"performance_claims_enabled": true})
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
    write_perf_diag_artifacts(tmp.path(), true, true, true, &["perf_stat.txt"], None);
    write_minimal_perf_claim_series(tmp.path());

    let reasons =
        validate_required_cert_artifacts(tmp.path(), Some("io_uring")).expect("artifact scan");
    assert!(
        reasons.contains(&NotCertifiedReasonCode::PerfCpuEvidenceMissing),
        "claims-enabled runs must require asm and llvm-lines files to be listed in perf_diag.files"
    );
}

#[test]
fn required_cert_artifacts_perf_claims_bundle_missing_cpu_evidence_entry_expected() {
    let tmp = tempfile::tempdir().expect("tempdir");
    for file_name in required_cert_artifact_filenames(Some("io_uring")) {
        let path = tmp.path().join(file_name);
        if file_name.ends_with(".json") || file_name.ends_with(".jsonl") {
            let payload = if file_name == "tuning_report.json" {
                json!({"performance_claims_enabled": true})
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
    write_perf_diag_artifacts_with_bundle_entries(
        tmp.path(),
        true,
        true,
        true,
        &PERF_DIAG_EVIDENCE_FILES,
        &[("perf_stat.txt", b"perf-stat"), ("cargo_asm.txt", b"asm")],
        None,
    );
    write_minimal_perf_claim_series(tmp.path());

    let reasons =
        validate_required_cert_artifacts(tmp.path(), Some("io_uring")).expect("artifact scan");
    assert!(
        reasons.contains(&NotCertifiedReasonCode::PerfCpuEvidenceMissing),
        "claims-enabled runs must fail when listed CPU-evidence files are missing from the perf_diag bundle"
    );
}

#[test]
fn required_cert_artifacts_perf_claims_bundle_zero_length_cpu_evidence_entry_expected() {
    let tmp = tempfile::tempdir().expect("tempdir");
    for file_name in required_cert_artifact_filenames(Some("io_uring")) {
        let path = tmp.path().join(file_name);
        if file_name.ends_with(".json") || file_name.ends_with(".jsonl") {
            let payload = if file_name == "tuning_report.json" {
                json!({"performance_claims_enabled": true})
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
    write_perf_diag_artifacts_with_bundle_entries(
        tmp.path(),
        true,
        true,
        true,
        &PERF_DIAG_EVIDENCE_FILES,
        &[
            ("perf_stat.txt", b"perf-stat"),
            ("cargo_asm.txt", b""),
            ("cargo_llvm_lines.txt", b"llvm-lines"),
        ],
        None,
    );
    write_minimal_perf_claim_series(tmp.path());

    let reasons =
        validate_required_cert_artifacts(tmp.path(), Some("io_uring")).expect("artifact scan");
    assert!(
        reasons.contains(&NotCertifiedReasonCode::PerfCpuEvidenceMissing),
        "claims-enabled runs must fail when required CPU-evidence entries are empty in the perf_diag bundle"
    );
}

#[test]
fn required_cert_artifacts_perf_claims_missing_hot_function_binding_expected() {
    let tmp = tempfile::tempdir().expect("tempdir");
    for file_name in required_cert_artifact_filenames(Some("io_uring")) {
        let path = tmp.path().join(file_name);
        if file_name.ends_with(".json") || file_name.ends_with(".jsonl") {
            let payload = if file_name == "tuning_report.json" {
                json!({"performance_claims_enabled": true})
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
    write_perf_diag_artifacts(
        tmp.path(),
        true,
        true,
        true,
        &PERF_DIAG_EVIDENCE_FILES,
        None,
    );
    let mut perf_diag: Value = serde_json::from_slice(
        &std::fs::read(tmp.path().join("perf_diag.json")).expect("read perf_diag"),
    )
    .expect("decode perf_diag");
    perf_diag
        .as_object_mut()
        .expect("perf_diag object")
        .remove("cargo_asm_hot_functions");
    std::fs::write(
        tmp.path().join("perf_diag.json"),
        serde_json::to_vec(&perf_diag).expect("encode perf_diag"),
    )
    .expect("rewrite perf_diag");
    write_minimal_perf_claim_series(tmp.path());

    let reasons =
        validate_required_cert_artifacts(tmp.path(), Some("io_uring")).expect("artifact scan");
    assert!(
        reasons.contains(&NotCertifiedReasonCode::PerfCpuEvidenceMissing),
        "claims-enabled runs must fail when cargo-asm evidence is not bound to named hot functions"
    );
}

#[test]
fn required_cert_artifacts_perf_claims_disjoint_hot_function_bindings_expected() {
    let tmp = tempfile::tempdir().expect("tempdir");
    for file_name in required_cert_artifact_filenames(Some("io_uring")) {
        let path = tmp.path().join(file_name);
        if file_name.ends_with(".json") || file_name.ends_with(".jsonl") {
            let payload = if file_name == "tuning_report.json" {
                json!({"performance_claims_enabled": true})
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
    write_perf_diag_artifacts(
        tmp.path(),
        true,
        true,
        true,
        &PERF_DIAG_EVIDENCE_FILES,
        None,
    );
    let mut perf_diag: Value = serde_json::from_slice(
        &std::fs::read(tmp.path().join("perf_diag.json")).expect("read perf_diag"),
    )
    .expect("decode perf_diag");
    perf_diag.as_object_mut().expect("perf_diag object").insert(
        "cargo_llvm_lines_hot_functions".to_string(),
        json!(["dcq::runtime::background_tick"]),
    );
    std::fs::write(
        tmp.path().join("perf_diag.json"),
        serde_json::to_vec(&perf_diag).expect("encode perf_diag"),
    )
    .expect("rewrite perf_diag");
    write_minimal_perf_claim_series(tmp.path());

    let reasons =
        validate_required_cert_artifacts(tmp.path(), Some("io_uring")).expect("artifact scan");
    assert!(
        reasons.contains(&NotCertifiedReasonCode::PerfCpuEvidenceMissing),
        "claims-enabled runs must fail when asm and llvm-lines evidence target disjoint hot functions"
    );
}

#[test]
fn required_cert_artifacts_perf_claims_perf_stat_workload_not_bound_expected() {
    let tmp = tempfile::tempdir().expect("tempdir");
    for file_name in required_cert_artifact_filenames(Some("io_uring")) {
        let path = tmp.path().join(file_name);
        if file_name.ends_with(".json") || file_name.ends_with(".jsonl") {
            let payload = if file_name == "tuning_report.json" {
                json!({"performance_claims_enabled": true})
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
    write_perf_diag_artifacts(
        tmp.path(),
        true,
        true,
        true,
        &PERF_DIAG_EVIDENCE_FILES,
        None,
    );
    let mut perf_diag: Value = serde_json::from_slice(
        &std::fs::read(tmp.path().join("perf_diag.json")).expect("read perf_diag"),
    )
    .expect("decode perf_diag");
    perf_diag.as_object_mut().expect("perf_diag object").insert(
        "perf_stat_workload_command".to_string(),
        json!("perf stat true"),
    );
    std::fs::write(
        tmp.path().join("perf_diag.json"),
        serde_json::to_vec(&perf_diag).expect("encode perf_diag"),
    )
    .expect("rewrite perf_diag");
    write_minimal_perf_claim_series(tmp.path());

    let reasons =
        validate_required_cert_artifacts(tmp.path(), Some("io_uring")).expect("artifact scan");
    assert!(
        reasons.contains(&NotCertifiedReasonCode::PerfCpuEvidenceMissing),
        "claims-enabled runs must fail when perf-stat evidence is not bound to a DCQ workload command"
    );
}

#[test]
fn required_cert_artifacts_perf_claims_bundle_missing_asm_hot_function_content_expected() {
    let tmp = tempfile::tempdir().expect("tempdir");
    for file_name in required_cert_artifact_filenames(Some("io_uring")) {
        let path = tmp.path().join(file_name);
        if file_name.ends_with(".json") || file_name.ends_with(".jsonl") {
            let payload = if file_name == "tuning_report.json" {
                json!({"performance_claims_enabled": true})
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
    write_perf_diag_artifacts_with_bundle_entries(
        tmp.path(),
        true,
        true,
        true,
        &PERF_DIAG_EVIDENCE_FILES,
        &[
            (
                "perf_stat.txt",
                default_perf_diag_bundle_entry_bytes("perf_stat.txt"),
            ),
            ("cargo_asm.txt", b"entrypoint_without_expected_hot_function"),
            (
                "cargo_llvm_lines.txt",
                default_perf_diag_bundle_entry_bytes("cargo_llvm_lines.txt"),
            ),
        ],
        None,
    );
    write_minimal_perf_claim_series(tmp.path());

    let reasons =
        validate_required_cert_artifacts(tmp.path(), Some("io_uring")).expect("artifact scan");
    assert!(
        reasons.contains(&NotCertifiedReasonCode::PerfCpuEvidenceMissing),
        "claims-enabled runs must fail when cargo-asm evidence content does not include declared hot functions"
    );
}

#[test]
fn required_cert_artifacts_perf_claims_bundle_missing_perf_stat_counter_content_expected() {
    let tmp = tempfile::tempdir().expect("tempdir");
    for file_name in required_cert_artifact_filenames(Some("io_uring")) {
        let path = tmp.path().join(file_name);
        if file_name.ends_with(".json") || file_name.ends_with(".jsonl") {
            let payload = if file_name == "tuning_report.json" {
                json!({"performance_claims_enabled": true})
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
    write_perf_diag_artifacts_with_bundle_entries(
        tmp.path(),
        true,
        true,
        true,
        &PERF_DIAG_EVIDENCE_FILES,
        &[
            (
                "perf_stat.txt",
                b"Performance counter stats:\n 10 cycles\n 10 instructions\n",
            ),
            (
                "cargo_asm.txt",
                default_perf_diag_bundle_entry_bytes("cargo_asm.txt"),
            ),
            (
                "cargo_llvm_lines.txt",
                default_perf_diag_bundle_entry_bytes("cargo_llvm_lines.txt"),
            ),
        ],
        None,
    );
    write_minimal_perf_claim_series(tmp.path());

    let reasons =
        validate_required_cert_artifacts(tmp.path(), Some("io_uring")).expect("artifact scan");
    assert!(
        reasons.contains(&NotCertifiedReasonCode::PerfCpuEvidenceMissing),
        "claims-enabled runs must fail when perf-stat evidence content omits required counters"
    );
}
