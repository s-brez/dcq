fn canonicalize_json(value: &Value) -> Value {
    match value {
        Value::Object(map) => {
            let mut out = serde_json::Map::new();
            let mut keys: Vec<_> = map.keys().cloned().collect();
            keys.sort();
            for key in keys {
                out.insert(key.clone(), canonicalize_json(&map[&key]));
            }
            Value::Object(out)
        }
        Value::Array(arr) => Value::Array(arr.iter().map(canonicalize_json).collect()),
        _ => value.clone(),
    }
}

#[cfg(test)]
mod tests {
    use super::{
        cpu_latency_policy_satisfied, forbidden_userspace_env_reason_details,
        normalize_env_reason_detail, nvme_power_policy_satisfied,
        parse_cpu_latency_policy_required, parse_nvme_power_policy_required, StorageProfile,
    };
    #[cfg(target_os = "linux")]
    use super::{io_uring_required_capabilities_satisfied, IoUringRequiredCapabilities};
    use serde_json::{Map, Value};
    use std::collections::HashMap;

    fn profile_with_raw(raw: Map<String, Value>) -> StorageProfile {
        StorageProfile {
            cert_profile_id: "test".to_string(),
            cert_version: Some("v1".to_string()),
            target_cpu: None,
            host_class: Some("bare_metal".to_string()),
            defaults: Map::new(),
            write_profiles_allowed: vec!["mmap_shared_async".to_string()],
            raw,
        }
    }

    #[test]
    fn nvme_power_policy_parse_and_eval_expected() {
        let mut raw = Map::new();
        raw.insert(
            "nvme_power_policy_required".to_string(),
            serde_json::json!({
                "max_latency_us": 100,
                "policy_hint": "nvme_core.default_ps_max_latency_us=100"
            }),
        );
        let profile = profile_with_raw(raw);
        let parsed = parse_nvme_power_policy_required(&profile)
            .expect("parse")
            .expect("required");
        assert_eq!(parsed, 100);
        assert!(nvme_power_policy_satisfied(parsed, Some(99)));
        assert!(!nvme_power_policy_satisfied(parsed, Some(101)));
        assert!(!nvme_power_policy_satisfied(parsed, None));
    }

    #[test]
    fn cpu_latency_policy_parse_and_eval_expected() {
        let mut raw = Map::new();
        raw.insert(
            "cpu_latency_policy_required".to_string(),
            serde_json::json!({
                "governor_required": "performance",
                "pm_qos_cpu_dma_latency_us_max": 0,
                "policy_hint": "hold /dev/cpu_dma_latency"
            }),
        );
        let profile = profile_with_raw(raw);
        let (governor_required, max_latency_us) = parse_cpu_latency_policy_required(&profile)
            .expect("parse")
            .expect("required");
        assert_eq!(governor_required, "performance");
        assert_eq!(max_latency_us, 0);
        assert!(cpu_latency_policy_satisfied(
            "performance",
            &[String::from("performance")],
            Some(0),
        ));
        assert!(!cpu_latency_policy_satisfied(
            "performance",
            &[String::from("powersave")],
            Some(0),
        ));
        assert!(!cpu_latency_policy_satisfied(
            "performance",
            &[String::from("performance")],
            None,
        ));
    }

    #[test]
    fn userspace_env_reason_detail_normalization_expected() {
        assert_eq!(normalize_env_reason_detail("LD_PRELOAD"), "LD_PRELOAD");
        assert_eq!(
            normalize_env_reason_detail("ld-library.path"),
            "LD_LIBRARY_PATH"
        );
        assert_eq!(normalize_env_reason_detail(""), "UNKNOWN");
    }

    #[test]
    fn userspace_env_forbidden_reason_details_expected() {
        let forbidden = vec![
            "LD_PRELOAD".to_string(),
            "glibc.tunables".to_string(),
            "EMPTY".to_string(),
        ];
        let mut snapshot = HashMap::new();
        snapshot.insert("LD_PRELOAD".to_string(), "/tmp/libhook.so".to_string());
        snapshot.insert("glibc.tunables".to_string(), "glibc.foo=1".to_string());
        snapshot.insert("EMPTY".to_string(), "   ".to_string());
        let details = forbidden_userspace_env_reason_details(&forbidden, &snapshot);
        assert_eq!(
            details,
            vec!["LD_PRELOAD".to_string(), "GLIBC_TUNABLES".to_string()]
        );
    }

    #[test]
    fn certification_rejects_uncoupled_evidence_even_with_matching_rates() {
        use super::cert_support as fixture;
        use crate::reason::NotCertifiedReasonCode::ArtifactMismatch;
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path();
        let rate = serde_json::json!([{"ts_ns": 1, "rate_per_sec": 100.0}]);
        fixture::write_json_artifact(&dir.join("offered_rate_ts.json"), rate.clone());
        fixture::write_json_artifact(&dir.join("achieved_rate_ts.json"), rate);
        fixture::write_certification_histogram_artifacts(dir, 1);
        let mut meta = fixture::histogram_meta_artifact(1);
        meta["evidence_kind"] = serde_json::json!("separate_generator_and_barrier_fixture");
        fixture::write_json_artifact(&dir.join("histogram_meta.json"), meta);
        let mut stability = fixture::benchmark_stability_artifact();
        stability["performance_claims_enabled"] = serde_json::json!(false);
        fixture::write_json_artifact(&dir.join("benchmark_stability.json"), stability);

        let mut reasons = Vec::new();
        super::validate_offered_achieved_rate_gates(dir, &mut reasons);
        assert!(reasons.is_empty());
        super::validate_histogram_integrity_artifacts(dir, &mut reasons);
        assert_eq!(reasons, [ArtifactMismatch]);
        reasons.clear();
        super::validate_benchmark_stability_artifacts(dir, None, &mut reasons);
        assert!(reasons.contains(&ArtifactMismatch));
    }

    #[test]
    fn benchmark_stability_artifacts_require_generator_controls_expected() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let run_dir = tmp.path();
        std::fs::write(
            run_dir.join("benchmark_stability.json"),
            serde_json::to_vec(&serde_json::json!({
                "warmup_seconds": 30_u64,
                "measurement_window_seconds": 120_u64,
                "generator_rate_per_sec": 100_u64,
                "benchmark_runs": [
                    {"run_id": "run-1", "p99_us": 150.0, "p99_99_us": 220.0, "measurement_seconds": 120_u64, "generator_duration_seconds": 150_u64},
                    {"run_id": "run-2", "p99_us": 151.0, "p99_99_us": 221.0, "measurement_seconds": 120_u64, "generator_duration_seconds": 150_u64},
                    {"run_id": "run-3", "p99_us": 149.0, "p99_99_us": 219.0, "measurement_seconds": 120_u64, "generator_duration_seconds": 150_u64}
                ],
                "host_class": "shared_vcpu"
            }))
            .expect("encode benchmark stability"),
        )
        .expect("write benchmark stability");

        let mut reasons = Vec::new();
        super::validate_benchmark_stability_artifacts(run_dir, None, &mut reasons);
        assert!(reasons.iter().any(|reason| matches!(
            reason,
            crate::reason::NotCertifiedReasonCode::ArtifactSchema { artifact_id }
                if artifact_id == "benchmark_stability"
        )));
    }

    #[test]
    fn empty_offered_or_achieved_rate_evidence_rejected_expected() {
        let tmp = tempfile::tempdir().unwrap();
        let sample = r#"[{"ts_ns":1,"rate_per_sec":100}]"#;
        for (offered, achieved) in [("[]", sample), (sample, "[]"), ("[]", "[]")] {
            std::fs::write(tmp.path().join("offered_rate_ts.json"), offered).unwrap();
            std::fs::write(tmp.path().join("achieved_rate_ts.json"), achieved).unwrap();
            let mut reasons = Vec::new();
            super::validate_offered_achieved_rate_gates(tmp.path(), &mut reasons);
            assert_eq!(
                reasons,
                [crate::reason::NotCertifiedReasonCode::ArtifactMismatch]
            );
        }
    }

    #[test]
    fn offered_rate_gate_uses_declared_generator_target_expected() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let run_dir = tmp.path();
        std::fs::write(
            run_dir.join("benchmark_stability.json"),
            serde_json::to_vec(&serde_json::json!({
                "warmup_seconds": 30_u64,
                "measurement_window_seconds": 120_u64,
                "generator_rate_per_sec": 100_u64,
                "generator_seed": 0x6d_63_71_2d_73_65_65_64_u64,
                "generator_cpu_set": "0",
                "generator_cpu": 0_u64,
                "benchmark_runs": [
                    {"run_id": "run-1", "p99_us": 150.0, "p99_99_us": 220.0, "measurement_seconds": 120_u64, "generator_duration_seconds": 150_u64},
                    {"run_id": "run-2", "p99_us": 151.0, "p99_99_us": 221.0, "measurement_seconds": 120_u64, "generator_duration_seconds": 150_u64},
                    {"run_id": "run-3", "p99_us": 149.0, "p99_99_us": 219.0, "measurement_seconds": 120_u64, "generator_duration_seconds": 150_u64}
                ],
                "host_class": "shared_vcpu",
                "p99_variation_ratio": 0.013333333333333334_f64,
                "p99_99_variation_ratio": 0.00909090909090909_f64,
                "p99_99_cov": 0.0037113480951260274_f64
            }))
            .expect("encode benchmark stability"),
        )
        .expect("write benchmark stability");
        std::fs::write(
            run_dir.join("offered_rate_ts.json"),
            serde_json::to_vec(&serde_json::json!([
                {"ts_ns": 1_u64, "rate_per_sec": 110.0},
                {"ts_ns": 2_u64, "rate_per_sec": 110.0},
                {"ts_ns": 3_u64, "rate_per_sec": 110.0},
                {"ts_ns": 4_u64, "rate_per_sec": 110.0},
                {"ts_ns": 5_u64, "rate_per_sec": 110.0},
                {"ts_ns": 6_u64, "rate_per_sec": 110.0}
            ]))
            .expect("encode offered"),
        )
        .expect("write offered");
        std::fs::write(
            run_dir.join("achieved_rate_ts.json"),
            serde_json::to_vec(&serde_json::json!([
                {"ts_ns": 1_u64, "rate_per_sec": 110.0},
                {"ts_ns": 2_u64, "rate_per_sec": 110.0},
                {"ts_ns": 3_u64, "rate_per_sec": 110.0},
                {"ts_ns": 4_u64, "rate_per_sec": 110.0},
                {"ts_ns": 5_u64, "rate_per_sec": 110.0},
                {"ts_ns": 6_u64, "rate_per_sec": 110.0}
            ]))
            .expect("encode achieved"),
        )
        .expect("write achieved");

        let mut reasons = Vec::new();
        super::validate_offered_achieved_rate_gates(run_dir, &mut reasons);
        assert!(reasons.contains(&crate::reason::NotCertifiedReasonCode::GeneratorUnderdrive));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn io_uring_required_capabilities_gate_expected() {
        let all_present = IoUringRequiredCapabilities {
            fixed_file_registration_supported: true,
            fixed_file_update_supported: true,
            sync_file_range_opcode_supported: true,
            fsync_opcode_supported: true,
        };
        assert!(io_uring_required_capabilities_satisfied(all_present));

        let missing_fixed_update = IoUringRequiredCapabilities {
            fixed_file_registration_supported: true,
            fixed_file_update_supported: false,
            sync_file_range_opcode_supported: true,
            fsync_opcode_supported: true,
        };
        assert!(!io_uring_required_capabilities_satisfied(
            missing_fixed_update
        ));

        let missing_opcode = IoUringRequiredCapabilities {
            fixed_file_registration_supported: true,
            fixed_file_update_supported: true,
            sync_file_range_opcode_supported: false,
            fsync_opcode_supported: true,
        };
        assert!(!io_uring_required_capabilities_satisfied(missing_opcode));
    }
}
