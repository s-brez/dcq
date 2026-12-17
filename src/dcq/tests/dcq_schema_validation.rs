use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use dcq::{
    evaluate_cert_state, load_storage_profiles_file, select_storage_profile, CertEvaluationInput,
    NotCertifiedReasonCode,
};
use jsonschema::JSONSchema;
use serde_json::Value;

#[allow(dead_code)]
#[path = "support/cert_support.rs"]
mod cert_support;

fn compile_schema(path: &Path) -> JSONSchema {
    let raw = std::fs::read_to_string(path).expect("read schema file");
    let mut schema: Value = serde_json::from_str(&raw).expect("parse schema json");
    if let Value::Object(ref mut map) = schema {
        map.remove("$id");
    }
    JSONSchema::options()
        .compile(&schema)
        .unwrap_or_else(|error| panic!("compile schema {}: {error}", path.display()))
}

fn assert_schema_valid(validator: &JSONSchema, value: &Value, label: &str) {
    if let Err(errors) = validator.validate(value) {
        let details = errors.map(|error| error.to_string()).collect::<Vec<_>>();
        panic!("{label} schema validation failed: {}", details.join("; "));
    }
}

fn assert_schema_invalid(validator: &JSONSchema, value: &Value, label: &str) {
    assert!(
        validator.validate(value).is_err(),
        "{label} schema validation unexpectedly passed"
    );
}

fn validate_json_file(validators: &BTreeMap<String, JSONSchema>, schema_name: &str, path: &Path) {
    let validator = validators
        .get(schema_name)
        .unwrap_or_else(|| panic!("missing validator for schema {schema_name}"));
    let value: Value = serde_json::from_slice(&std::fs::read(path).expect("read artifact json"))
        .unwrap_or_else(|error| panic!("parse artifact {}: {error}", path.display()));
    assert_schema_valid(validator, &value, &path.display().to_string());
}

fn validate_jsonl_file(validators: &BTreeMap<String, JSONSchema>, schema_name: &str, path: &Path) {
    let validator = validators
        .get(schema_name)
        .unwrap_or_else(|| panic!("missing validator for schema {schema_name}"));
    let raw = std::fs::read_to_string(path).expect("read artifact jsonl");
    let mut validated = 0usize;
    for (idx, line) in raw.lines().enumerate() {
        if line.trim().is_empty() {
            continue;
        }
        let value: Value = serde_json::from_str(line).unwrap_or_else(|error| {
            panic!(
                "parse artifact jsonl {} line {}: {error}",
                path.display(),
                idx + 1
            )
        });
        let label = format!("{}:{}", path.display(), idx + 1);
        assert_schema_valid(validator, &value, &label);
        validated += 1;
    }
    assert!(
        validated > 0,
        "artifact {} must contain jsonl rows",
        path.display()
    );
}

#[test]
fn schema_directory_and_artifacts_validation_expected() {
    let schema_dir =
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../docs/specifications/schema/dcq");
    assert!(schema_dir.is_dir(), "schema directory must exist");

    let mut validators = BTreeMap::<String, JSONSchema>::new();
    for entry in std::fs::read_dir(&schema_dir).expect("read schema dir") {
        let entry = entry.expect("schema entry");
        let path = entry.path();
        if path.extension().and_then(|ext| ext.to_str()) != Some("json") {
            continue;
        }
        let schema_name = path
            .file_name()
            .and_then(|name| name.to_str())
            .expect("schema file name")
            .to_string();
        validators.insert(schema_name, compile_schema(&path));
    }
    assert!(
        !validators.is_empty(),
        "schema directory must contain json files"
    );
    let capture_mode_schema = validators
        .get("capture_mode_change.v1.json")
        .expect("capture mode schema");
    let local_retention_capture_mode = serde_json::json!({
        "control_scope_kind": "market_data_surface",
        "control_scope_id": "md.EXAMPLE.market",
        "capture_mode_change_id": "policy-bound-local-retention",
        "capture_mode": "local_retention_mirror",
        "guarantee_claim_active": false,
        "requalification_required": true,
        "reason_code": "local_retention_policy_activated",
        "reason_class": "capture_local_retention_mirror",
        "failure_response_class": "degrade_closed_continue",
        "affected_scope": "md.EXAMPLE.market",
        "closed_authority": "guarantee_claim",
        "continuity_action": "continue_capture_non_guaranteed",
        "claim_impact": "capture_mode_non_guaranteed",
        "human_resume_required": false,
        "resume_evidence_required": [],
        "drill_id": null,
        "local_retention_policy_id": "local-retention-alpha"
    });
    assert_schema_valid(
        capture_mode_schema,
        &local_retention_capture_mode,
        "policy-bound local_retention_mirror capture mode",
    );
    let mut local_retention_missing_policy = local_retention_capture_mode.clone();
    local_retention_missing_policy
        .as_object_mut()
        .expect("local retention capture mode object")
        .remove("local_retention_policy_id");
    assert_schema_invalid(
        capture_mode_schema,
        &local_retention_missing_policy,
        "local_retention_mirror capture mode missing policy id",
    );
    let mut local_retention_guarantee_active = local_retention_capture_mode.clone();
    local_retention_guarantee_active["guarantee_claim_active"] = serde_json::json!(true);
    assert_schema_invalid(
        capture_mode_schema,
        &local_retention_guarantee_active,
        "local_retention_mirror capture mode guarantee active",
    );
    for (label, mut payload) in [
        (
            "dcq capture mode with resume evidence",
            serde_json::json!({
                "control_scope_kind": "market_data_surface",
                "control_scope_id": "md.EXAMPLE.market",
                "capture_mode_change_id": "dcq-resume-evidence",
                "capture_mode": "dcq",
                "guarantee_claim_active": true,
                "requalification_required": false,
                "reason_code": "requalified",
                "reason_class": "capture_mode_dcq_requalified",
                "failure_response_class": "degrade_closed_continue",
                "affected_scope": "md.EXAMPLE.market",
                "closed_authority": "guarantee_claim",
                "continuity_action": "continue_retry_recovery",
                "claim_impact": "guarantee_requalified",
                "human_resume_required": false,
                "resume_evidence_required": ["resume_token"],
                "drill_id": null,
                "requalification_evidence_refs": ["proof:dcq-retention:md.EXAMPLE.market"],
                "requalification_gates": {
                    "dcq_retention_requalified": true
                }
            }),
        ),
        (
            "best_effort_salvage capture mode with resume evidence",
            serde_json::json!({
                "control_scope_kind": "market_data_surface",
                "control_scope_id": "md.EXAMPLE.market",
                "capture_mode_change_id": "salvage-resume-evidence",
                "capture_mode": "best_effort_salvage",
                "guarantee_claim_active": false,
                "requalification_required": true,
                "reason_code": "guarantee_revoked",
                "reason_class": "capture_best_effort_salvage",
                "failure_response_class": "degrade_closed_continue",
                "affected_scope": "md.EXAMPLE.market",
                "closed_authority": "guarantee_claim",
                "continuity_action": "continue_capture_non_guaranteed",
                "claim_impact": "capture_mode_non_guaranteed",
                "human_resume_required": false,
                "resume_evidence_required": ["resume_token"],
                "drill_id": null
            }),
        ),
        (
            "local_retention_mirror capture mode with resume evidence",
            serde_json::json!({
                "control_scope_kind": "market_data_surface",
                "control_scope_id": "md.EXAMPLE.market",
                "capture_mode_change_id": "local-retention-resume-evidence",
                "capture_mode": "local_retention_mirror",
                "guarantee_claim_active": false,
                "requalification_required": true,
                "reason_code": "local_retention_policy_activated",
                "reason_class": "capture_local_retention_mirror",
                "failure_response_class": "degrade_closed_continue",
                "affected_scope": "md.EXAMPLE.market",
                "closed_authority": "guarantee_claim",
                "continuity_action": "continue_capture_non_guaranteed",
                "claim_impact": "capture_mode_non_guaranteed",
                "human_resume_required": false,
                "resume_evidence_required": ["resume_token"],
                "drill_id": null,
                "local_retention_policy_id": "local-retention-alpha"
            }),
        ),
    ] {
        assert_schema_invalid(capture_mode_schema, &payload, label);
        payload["resume_evidence_required"] = serde_json::json!([]);
        assert_schema_valid(capture_mode_schema, &payload, label);
    }
    let missing_drill_id = serde_json::json!({
        "control_scope_kind": "market_data_surface",
        "control_scope_id": "md.EXAMPLE.market",
        "capture_mode_change_id": "salvage-missing-drill",
        "capture_mode": "best_effort_salvage",
        "guarantee_claim_active": false,
        "requalification_required": true,
        "reason_code": "guarantee_revoked",
        "reason_class": "capture_best_effort_salvage",
        "failure_response_class": "degrade_closed_continue",
        "affected_scope": "md.EXAMPLE.market",
        "closed_authority": "guarantee_claim",
        "continuity_action": "continue_capture_non_guaranteed",
        "claim_impact": "capture_mode_non_guaranteed",
        "human_resume_required": false,
        "resume_evidence_required": []
    });
    assert_schema_invalid(
        capture_mode_schema,
        &missing_drill_id,
        "capture mode missing drill_id",
    );
    let local_retention_policy_schema = validators
        .get("local_retention_policy.v1.json")
        .expect("local retention policy schema");
    let local_retention_policy = serde_json::json!({
        "control_scope_kind": "market_data_surface",
        "control_scope_id": "md.EXAMPLE.market",
        "local_retention_policy_id": "local-retention-alpha",
        "venue": "EXAMPLE",
        "surface": "market",
        "node_id": "node-test-1",
        "retain_min_seconds": 900,
        "retain_target_seconds": 1800,
        "disk_reserve_bytes": 1073741824u64,
        "expiry_action": "prune_expired_segments",
        "replay_pin_ttl_seconds": 300,
        "replay_requires_control_authorization": true,
        "guarantee_claim_active": false,
        "egress_budget_bytes": 1048576u64,
        "egress_budget_window_seconds": 60,
        "fresh_until_unix_ns": 1893456000000000000u64,
        "clock_skew_bound_ns": 1000000u64
    });
    assert_schema_valid(
        local_retention_policy_schema,
        &local_retention_policy,
        "local retention policy",
    );
    for (label, field, replacement) in [
        (
            "local retention policy missing id",
            "local_retention_policy_id",
            None,
        ),
        (
            "local retention policy zero retain min",
            "retain_min_seconds",
            Some(serde_json::json!(0)),
        ),
        (
            "local retention policy replay authorization false",
            "replay_requires_control_authorization",
            Some(serde_json::json!(false)),
        ),
        (
            "local retention policy guarantee active",
            "guarantee_claim_active",
            Some(serde_json::json!(true)),
        ),
        (
            "local retention policy wrong expiry action",
            "expiry_action",
            Some(serde_json::json!("delete_unpinned_segments")),
        ),
    ] {
        let mut invalid = local_retention_policy.clone();
        if let Some(value) = replacement {
            invalid[field] = value;
        } else {
            invalid
                .as_object_mut()
                .expect("policy object")
                .remove(field);
        }
        assert_schema_invalid(local_retention_policy_schema, &invalid, label);
    }

    let base_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../target/dcq-schema-validation-artifacts");
    std::fs::create_dir_all(&base_dir).expect("create schema artifact base");
    let run_dir = cert_support::create_run_dir(&base_dir, &cert_support::run_id_v1());
    let eval = evaluate_cert_state(CertEvaluationInput {
        all_gates_passed: false,
        reasons: vec![NotCertifiedReasonCode::Preflight],
        dcq_enabled_partitions: 1,
        os_is_windows: cfg!(windows),
        is_wsl2: dcq::detect_wsl2_environment(),
        durable_ack_attestation_valid: false,
        dual_dc_archival_ready: false,
        replay_index_ready: false,
        windows_crash_coverage_ready: false,
        shared_vcpu_profile: false,
        cpu_signals_unavailable: false,
        claim_scope_override: None,
    })
    .expect("evaluate cert");
    let profiles_path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../docs/specifications/dcq_storage_profiles.v21.json");
    let profiles = load_storage_profiles_file(&profiles_path).expect("load profiles");
    let profile = select_storage_profile(&profiles, &profiles.profiles[0].cert_profile_id)
        .expect("select profile");
    cert_support::emit_minimal_cert_artifacts(&run_dir, &eval, profile);

    let json_artifact_schemas = [
        ("cert_state.json", "cert_state.v1.json"),
        ("cert_claim_scope.json", "cert_claim_scope.v1.json"),
        ("cert_claims_allowed.json", "cert_claims_allowed.v1.json"),
        ("cert_profile_digest.json", "cert_profile_digest.v1.json"),
        ("dcq_env_signature.json", "dcq_env_signature.v1.json"),
        (
            "dcq_preflight_checklist.json",
            "dcq_preflight_checklist.v1.json",
        ),
        ("dcq_probe_results.json", "dcq_probe_results.v1.json"),
        ("dcq_tuning_lock.json", "dcq_tuning_lock.v1.json"),
        ("gate_pack_version.json", "gate_pack_version.v1.json"),
        ("histogram_meta.json", "histogram_meta.v1.json"),
        ("benchmark_stability.json", "benchmark_stability.v1.json"),
        (
            "io_uring_taskwork_summary.json",
            "io_uring_taskwork_summary.v1.json",
        ),
        ("offered_rate_ts.json", "throughput_ts.v1.json"),
        ("achieved_rate_ts.json", "throughput_ts.v1.json"),
        ("capture_mode_change.json", "capture_mode_change.v1.json"),
        ("ceiling_gap_summary.json", "ceiling_gap_summary.v1.json"),
        ("profiles_file_digest.json", "profiles_file_digest.v1.json"),
        ("rtla_osnoise.json", "rtla_osnoise.v1.json"),
        ("rtla_timerlat.json", "rtla_timerlat.v1.json"),
        ("tuning_plan.json", "tuning_plan.v1.json"),
        ("tuning_plan_digest.json", "tuning_plan_digest.v1.json"),
        ("tuning_report.json", "tuning_report.v1.json"),
        (
            "tuning_surface_schema.json",
            "tuning_surface_schema.v1.json",
        ),
        (
            "perf_diag_unavailable.json",
            "perf_diag_unavailable.v1.json",
        ),
        ("perf_diag.json", "perf_diag.v1.json"),
    ];
    for (artifact, schema) in json_artifact_schemas {
        let path = run_dir.join(artifact);
        assert!(path.exists(), "required artifact missing: {artifact}");
        validate_json_file(&validators, schema, &path);
    }

    let jsonl_artifact_schemas = [
        (
            "ceiling_gap_bundle_v2.jsonl",
            "ceiling_gap_bundle_v2.v1.json",
        ),
        ("vm_writeback_ts.jsonl", "vm_writeback_ts.v1.json"),
    ];
    for (artifact, schema) in jsonl_artifact_schemas {
        let path = run_dir.join(artifact);
        assert!(path.exists(), "required artifact missing: {artifact}");
        validate_jsonl_file(&validators, schema, &path);
    }

    for artifact in [
        "histogram_raw.hdr",
        "histogram_co.hdr",
        "generator_jitter_histogram.hdr",
        "perf_diag_bundle.tar.zst",
    ] {
        assert!(
            run_dir.join(artifact).exists(),
            "required non-json artifact missing: {artifact}"
        );
    }

    let mut covered = BTreeSet::new();
    covered.extend(json_artifact_schemas.map(|(_, schema)| schema.to_string()));
    covered.extend(jsonl_artifact_schemas.map(|(_, schema)| schema.to_string()));
    covered.insert("local_retention_policy.v1.json".to_string());
    let available = validators.keys().cloned().collect::<BTreeSet<_>>();
    assert_eq!(
        covered, available,
        "every dcq schema must be exercised by at least one artifact or explicit validation"
    );

    let cert_state: Value = serde_json::from_slice(
        &std::fs::read(run_dir.join("cert_state.json")).expect("read cert_state"),
    )
    .expect("parse cert_state");
    let cert_state_name = cert_state
        .get("cert_state")
        .and_then(Value::as_str)
        .unwrap_or("");
    if cert_state_name != "certified" {
        let reasons = cert_state
            .get("reasons")
            .and_then(Value::as_array)
            .expect("reasons array required when non-certified");
        assert!(
            !reasons.is_empty(),
            "non-certified cert_state must include NOT_CERTIFIED reason codes"
        );
    }
    println!("dcq_schema_validation artifacts: {}", run_dir.display());
}
