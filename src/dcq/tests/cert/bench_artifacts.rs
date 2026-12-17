use super::*;

#[test]
fn required_cert_artifacts_bench_hist_integrity_expected() {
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
    std::fs::write(
        tmp.path().join("offered_rate_ts.json"),
        serde_json::to_vec(&json!([{"ts_ns":1, "rate_per_sec":100.0}])).expect("encode offered"),
    )
    .expect("write offered");
    std::fs::write(
        tmp.path().join("achieved_rate_ts.json"),
        serde_json::to_vec(&json!([{"ts_ns":1, "rate_per_sec":100.0}])).expect("encode achieved"),
    )
    .expect("write achieved");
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
    assert!(reasons.contains(&NotCertifiedReasonCode::BenchHistIntegrity));
}

#[test]
fn required_cert_artifacts_bench_hist_meta_schema_expected() {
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
    cert_support::write_json_artifact(
        &tmp.path().join("histogram_meta.json"),
        json!({
            "expected_interval": 10_000.0,
            "window_start_ns": 1,
            "window_end_ns": 2,
            "co_correction_applied": true
        }),
    );

    let reasons =
        validate_required_cert_artifacts(tmp.path(), Some("io_uring")).expect("artifact scan");
    assert!(
        reasons.contains(&NotCertifiedReasonCode::BenchHistIntegrity),
        "histogram metadata missing encoding and histogram_id must fail closed"
    );
}

#[test]
fn required_cert_artifacts_bench_hist_window_bounds_expected() {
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
    cert_support::write_json_artifact(
        &tmp.path().join("histogram_meta.json"),
        json!({
            "expected_interval": 10_000.0,
            "encoding": "hdr_v2",
            "window_start_ns": 2,
            "window_end_ns": 2,
            "co_correction_applied": true,
            "histogram_id": "commit_latency_us"
        }),
    );

    let reasons =
        validate_required_cert_artifacts(tmp.path(), Some("io_uring")).expect("artifact scan");
    assert!(
        reasons.contains(&NotCertifiedReasonCode::BenchHistIntegrity),
        "histogram metadata must reject non-positive measurement windows"
    );
}

#[test]
fn required_cert_artifacts_rate_series_timestamp_validation_expected() {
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
    for (file_name, payload) in [
        (
            "offered_rate_ts.json",
            json!([
                {"ts_ns":1, "rate_per_sec":100.0},
                {"ts_ns":3, "rate_per_sec":100.0},
                {"ts_ns":2, "rate_per_sec":100.0}
            ]),
        ),
        (
            "achieved_rate_ts.json",
            json!([
                {"ts_ns":11, "rate_per_sec":100.0},
                {"ts_ns":12, "rate_per_sec":100.0},
                {"ts_ns":13, "rate_per_sec":100.0}
            ]),
        ),
    ] {
        cert_support::write_json_artifact(&tmp.path().join(file_name), payload);
    }
    let reasons =
        validate_required_cert_artifacts(tmp.path(), Some("io_uring")).expect("artifact scan");
    assert!(
        reasons.contains(&NotCertifiedReasonCode::ArtifactMismatch),
        "offered-rate timestamps must remain strictly ordered"
    );

    for (file_name, payload) in [
        (
            "offered_rate_ts.json",
            json!([
                {"ts_ns":1, "rate_per_sec":100.0},
                {"ts_ns":2, "rate_per_sec":100.0},
                {"ts_ns":3, "rate_per_sec":100.0}
            ]),
        ),
        (
            "achieved_rate_ts.json",
            json!([
                {"ts_ns":1, "rate_per_sec":100.0},
                {"ts_ns":3, "rate_per_sec":100.0},
                {"ts_ns":2, "rate_per_sec":100.0}
            ]),
        ),
    ] {
        cert_support::write_json_artifact(&tmp.path().join(file_name), payload);
    }
    let reasons =
        validate_required_cert_artifacts(tmp.path(), Some("io_uring")).expect("artifact scan");
    assert!(
        reasons.contains(&NotCertifiedReasonCode::ArtifactMismatch),
        "achieved-rate timestamps must remain strictly ordered"
    );
}

#[test]
fn required_cert_artifacts_bench_backpressure_expected() {
    let tmp = tempfile::tempdir().expect("tempdir");
    for file_name in required_cert_artifact_filenames(Some("io_uring")) {
        let path = tmp.path().join(file_name);
        if file_name.ends_with(".json") || file_name.ends_with(".jsonl") {
            let payload = if file_name == "tuning_report.json" {
                json!({"performance_claims_enabled": true})
            } else if file_name == "histogram_meta.json" {
                histogram_meta_artifact()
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
        tmp.path().join("offered_rate_ts.json"),
        serde_json::to_vec(&json!([
            {"ts_ns":1, "rate_per_sec":100.0},
            {"ts_ns":2, "rate_per_sec":100.0},
            {"ts_ns":3, "rate_per_sec":100.0},
            {"ts_ns":4, "rate_per_sec":100.0},
            {"ts_ns":5, "rate_per_sec":100.0},
            {"ts_ns":6, "rate_per_sec":100.0}
        ]))
        .expect("encode offered"),
    )
    .expect("write offered");
    std::fs::write(
        tmp.path().join("achieved_rate_ts.json"),
        serde_json::to_vec(&json!([
            {"ts_ns":1, "rate_per_sec":80.0},
            {"ts_ns":2, "rate_per_sec":80.0},
            {"ts_ns":3, "rate_per_sec":80.0},
            {"ts_ns":4, "rate_per_sec":80.0},
            {"ts_ns":5, "rate_per_sec":80.0},
            {"ts_ns":6, "rate_per_sec":80.0}
        ]))
        .expect("encode achieved"),
    )
    .expect("write achieved");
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
        reasons.contains(&NotCertifiedReasonCode::BenchBackpressure),
        "unexpected reasons: {reasons:?}"
    );
}

#[test]
fn required_cert_artifacts_generator_underdrive_expected() {
    let tmp = tempfile::tempdir().expect("tempdir");
    for file_name in required_cert_artifact_filenames(Some("io_uring")) {
        let path = tmp.path().join(file_name);
        if file_name.ends_with(".json") || file_name.ends_with(".jsonl") {
            let payload = if file_name == "tuning_report.json" {
                json!({"performance_claims_enabled": true})
            } else if file_name == "histogram_meta.json" {
                histogram_meta_artifact()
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
        tmp.path().join("offered_rate_ts.json"),
        serde_json::to_vec(&json!([
            {"ts_ns":1, "rate_per_sec":100.0},
            {"ts_ns":2, "rate_per_sec":80.0},
            {"ts_ns":3, "rate_per_sec":100.0},
            {"ts_ns":4, "rate_per_sec":80.0},
            {"ts_ns":5, "rate_per_sec":100.0},
            {"ts_ns":6, "rate_per_sec":80.0}
        ]))
        .expect("encode offered"),
    )
    .expect("write offered");
    std::fs::write(
        tmp.path().join("achieved_rate_ts.json"),
        serde_json::to_vec(&json!([
            {"ts_ns":1, "rate_per_sec":100.0},
            {"ts_ns":2, "rate_per_sec":80.0},
            {"ts_ns":3, "rate_per_sec":100.0},
            {"ts_ns":4, "rate_per_sec":80.0},
            {"ts_ns":5, "rate_per_sec":100.0},
            {"ts_ns":6, "rate_per_sec":80.0}
        ]))
        .expect("encode achieved"),
    )
    .expect("write achieved");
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
    assert!(reasons.contains(&NotCertifiedReasonCode::GeneratorUnderdrive));
}

#[test]
fn required_cert_artifacts_runtime_mandatory_artifacts_schema_validation_expected() {
    for (artifact_name, payload, artifact_id) in [
        ("ceiling_gap_summary.json", json!({}), "ceiling_gap_summary"),
        (
            "ceiling_gap_bundle_v2.jsonl",
            json!({"ts_ns": 1}),
            "ceiling_gap_bundle_v2",
        ),
        (
            "vm_writeback_ts.jsonl",
            json!({"ts_ns": 1}),
            "vm_writeback_ts",
        ),
    ] {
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
        std::fs::write(
            tmp.path().join("perf_diag_unavailable.json"),
            serde_json::to_vec(&json!({"perf_diag_unavailable": true}))
                .expect("encode unavailable"),
        )
        .expect("write perf_diag_unavailable");
        write_minimal_perf_claim_series(tmp.path());
        std::fs::write(
            tmp.path().join(artifact_name),
            serde_json::to_vec(&payload).expect("encode invalid artifact"),
        )
        .expect("rewrite invalid artifact");

        let reasons =
            validate_required_cert_artifacts(tmp.path(), Some("io_uring")).expect("artifact scan");
        assert!(
            reasons.contains(&NotCertifiedReasonCode::ArtifactSchema {
                artifact_id: artifact_id.to_string()
            }),
            "expected schema failure for {artifact_name}, got {reasons:?}"
        );
    }
}

#[test]
fn required_cert_artifacts_writeback_lag_and_psi_pressure_expected() {
    let tmp = tempfile::tempdir().expect("tempdir");
    for file_name in required_cert_artifact_filenames(Some("io_uring")) {
        let path = tmp.path().join(file_name);
        if file_name.ends_with(".json") || file_name.ends_with(".jsonl") {
            let payload = if file_name == "tuning_report.json" {
                json!({
                    "performance_claims_enabled": true,
                    "proactive_writeback_enabled": true,
                    "cpu_pressure_full_avg10_threshold": 0.10,
                    "io_pressure_full_avg10_threshold": 0.10
                })
            } else if file_name == "histogram_meta.json" {
                histogram_meta_artifact()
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
        tmp.path().join("offered_rate_ts.json"),
        serde_json::to_vec(&json!([
            {"ts_ns":1, "rate_per_sec":100.0},
            {"ts_ns":2, "rate_per_sec":100.0},
            {"ts_ns":3, "rate_per_sec":100.0},
            {"ts_ns":4, "rate_per_sec":100.0},
            {"ts_ns":5, "rate_per_sec":100.0},
            {"ts_ns":6, "rate_per_sec":100.0}
        ]))
        .expect("encode offered"),
    )
    .expect("write offered");
    std::fs::write(
        tmp.path().join("achieved_rate_ts.json"),
        serde_json::to_vec(&json!([
            {"ts_ns":1, "rate_per_sec":100.0},
            {"ts_ns":2, "rate_per_sec":100.0},
            {"ts_ns":3, "rate_per_sec":100.0},
            {"ts_ns":4, "rate_per_sec":100.0},
            {"ts_ns":5, "rate_per_sec":100.0},
            {"ts_ns":6, "rate_per_sec":100.0}
        ]))
        .expect("encode achieved"),
    )
    .expect("write achieved");
    let mut ceiling_gap_entry = ceiling_gap_bundle_entry_artifact();
    let ceiling_gap_entry_object = ceiling_gap_entry
        .as_object_mut()
        .expect("ceiling gap bundle object");
    ceiling_gap_entry_object.insert(
        "writeback_lag_bytes_at_barrier_issue_p99".to_string(),
        json!(1.0),
    );
    ceiling_gap_entry_object.insert("cpu_pressure_full_avg10".to_string(), json!(0.20));
    ceiling_gap_entry_object.insert("io_pressure_full_avg10".to_string(), json!(0.20));
    std::fs::write(
        tmp.path().join("ceiling_gap_bundle_v2.jsonl"),
        format!(
            "{}\n{}\n",
            serde_json::to_string(&ceiling_gap_entry).expect("line1"),
            serde_json::to_string(&ceiling_gap_entry).expect("line2")
        ),
    )
    .expect("write ceiling");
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
    assert!(reasons.contains(&NotCertifiedReasonCode::WritebackLag));
    assert!(reasons.contains(&NotCertifiedReasonCode::PsiPressure));
}

#[test]
fn required_cert_artifacts_crc32c_throughput_below_profile_min_expected() {
    let tmp = tempfile::tempdir().expect("tempdir");
    write_profile_validation_artifacts(tmp.path(), 1.0);
    let profile = profile_with_crc32c_mins(10.0);
    let transport_manifest = preflight_transport_manifest();
    write_content_verified_digest_artifacts(tmp.path(), &profile);
    let reasons = validate_required_cert_artifacts_with_profile(
        tmp.path(),
        Some("io_uring"),
        Some(&profile),
        Some(&transport_manifest),
    )
    .expect("artifact scan");
    assert!(reasons.contains(&NotCertifiedReasonCode::BenchCrc32cThroughput));
}

#[test]
fn required_cert_artifacts_crc32c_throughput_meets_profile_min_expected() {
    let tmp = tempfile::tempdir().expect("tempdir");
    write_profile_validation_artifacts(tmp.path(), 2.0);
    let profile = profile_with_crc32c_mins(1.0);
    let transport_manifest = preflight_transport_manifest();
    write_content_verified_digest_artifacts(tmp.path(), &profile);
    let reasons = validate_required_cert_artifacts_with_profile(
        tmp.path(),
        Some("io_uring"),
        Some(&profile),
        Some(&transport_manifest),
    )
    .expect("artifact scan");
    assert!(!reasons.contains(&NotCertifiedReasonCode::BenchCrc32cThroughput));
}

#[test]
fn required_cert_artifacts_profiles_file_digest_content_mismatch_expected() {
    let tmp = tempfile::tempdir().expect("tempdir");
    write_profile_validation_artifacts(tmp.path(), 2.0);
    let profile = profile_with_crc32c_mins(1.0);
    let transport_manifest = preflight_transport_manifest();
    write_content_verified_digest_artifacts(tmp.path(), &profile);

    let mut profiles_digest: Value = serde_json::from_slice(
        &std::fs::read(tmp.path().join("profiles_file_digest.json"))
            .expect("read profiles_file_digest"),
    )
    .expect("decode profiles_file_digest");
    profiles_digest
        .as_object_mut()
        .expect("profiles_file_digest object")
        .insert(
            "digest_sha256".to_string(),
            Value::String(SHA256_HEX_STUB.to_string()),
        );
    std::fs::write(
        tmp.path().join("profiles_file_digest.json"),
        serde_json::to_vec(&profiles_digest).expect("encode profiles_file_digest"),
    )
    .expect("rewrite profiles_file_digest");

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
fn required_cert_artifacts_cert_profile_digest_content_mismatch_expected() {
    let tmp = tempfile::tempdir().expect("tempdir");
    write_profile_validation_artifacts(tmp.path(), 2.0);
    let profile = profile_with_crc32c_mins(1.0);
    let transport_manifest = preflight_transport_manifest();
    write_content_verified_digest_artifacts(tmp.path(), &profile);

    let mut cert_profile_digest: Value = serde_json::from_slice(
        &std::fs::read(tmp.path().join("cert_profile_digest.json"))
            .expect("read cert_profile_digest"),
    )
    .expect("decode cert_profile_digest");
    cert_profile_digest
        .as_object_mut()
        .expect("cert_profile_digest object")
        .insert(
            "digest_sha256".to_string(),
            Value::String(SHA256_HEX_STUB.to_string()),
        );
    std::fs::write(
        tmp.path().join("cert_profile_digest.json"),
        serde_json::to_vec(&cert_profile_digest).expect("encode cert_profile_digest"),
    )
    .expect("rewrite cert_profile_digest");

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
fn runtime_drift_cadence_fixed_30s_expected() {
    validate_runtime_drift_recheck_seconds(30).expect("fixed cadence");
    assert!(validate_runtime_drift_recheck_seconds(29).is_err());
    assert!(!runtime_drift_recheck_due(100, 129));
    assert!(runtime_drift_recheck_due(100, 130));
}
