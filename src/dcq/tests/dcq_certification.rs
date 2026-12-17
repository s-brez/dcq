use std::collections::HashSet;
use std::io::Cursor;
use std::path::{Path, PathBuf};

use dcq::{
    canonical_json_sha256, cert_profile_digest_sha256, compiled_cert_profile_class,
    evaluate_cert_state, load_storage_profiles_file, profiles_file_digest_sha256,
    required_probe_ids, select_storage_profile, validate_build_tag, CertEvaluationInput,
    CompiledCertProfileClass, NotCertifiedReasonCode,
};
use hdrhistogram::{serialization::Deserializer, Histogram};
use serde_json::Value;

#[allow(dead_code)]
#[path = "support/cert_support.rs"]
mod cert_support;

fn build_tag_reason_code(
    cert_profile_id: &str,
    build_tag: Option<&str>,
) -> Option<NotCertifiedReasonCode> {
    if validate_build_tag(cert_profile_id, build_tag).is_ok() {
        return None;
    }
    Some(match build_tag {
        Some(_) => NotCertifiedReasonCode::BuildTagMismatch,
        None => NotCertifiedReasonCode::BuildMetadataMissing,
    })
}

fn assert_run_id_v1_format(run_id: &str) {
    cert_support::validate_run_id_v1_format(run_id);
}

fn read_json_artifact(path: &Path) -> Value {
    serde_json::from_slice(&std::fs::read(path).expect("read json artifact"))
        .unwrap_or_else(|error| panic!("parse json artifact {}: {error}", path.display()))
}

fn read_histogram_artifact(path: &Path) -> Histogram<u64> {
    let mut deserializer = Deserializer::new();
    deserializer
        .deserialize(&mut Cursor::new(
            std::fs::read(path).expect("read histogram artifact"),
        ))
        .unwrap_or_else(|error| {
            panic!(
                "deserialize histogram artifact {}: {error:?}",
                path.display()
            )
        })
}

fn assert_histogram_artifacts_content(run_dir: &Path) {
    let histogram_meta = read_json_artifact(&run_dir.join("histogram_meta.json"));
    assert_eq!(
        histogram_meta
            .get("expected_interval")
            .and_then(Value::as_f64),
        Some(10_000.0)
    );
    assert_eq!(
        histogram_meta.get("encoding").and_then(Value::as_str),
        Some("hdr_v2")
    );
    assert_eq!(
        histogram_meta
            .get("co_correction_applied")
            .and_then(Value::as_bool),
        Some(true)
    );
    assert_eq!(
        histogram_meta.get("histogram_id").and_then(Value::as_str),
        Some("commit_latency_us")
    );
    assert!(
        histogram_meta
            .get("window_end_ns")
            .and_then(Value::as_u64)
            .unwrap_or_default()
            > histogram_meta
                .get("window_start_ns")
                .and_then(Value::as_u64)
                .unwrap_or_default(),
        "measurement window must be positive"
    );

    let raw = read_histogram_artifact(&run_dir.join("histogram_raw.hdr"));
    let co = read_histogram_artifact(&run_dir.join("histogram_co.hdr"));
    let jitter = read_histogram_artifact(&run_dir.join("generator_jitter_histogram.hdr"));

    let corrected = raw.clone_correct(10_000);
    assert_eq!(
        corrected, co,
        "raw histogram must round-trip to the CO histogram"
    );
    assert!(!raw.is_empty());
    assert!(!co.is_empty());
    assert!(!jitter.is_empty());
    assert!(co.max() >= raw.max());
    assert!(co.len() >= raw.len());
}

fn assert_benchmark_stability_artifacts_content(run_dir: &Path) {
    let stability = read_json_artifact(&run_dir.join("benchmark_stability.json"));
    let expected_generator_cpu_set = cert_support::certification_generator_cpu_set();
    assert_eq!(
        stability.get("warmup_seconds").and_then(Value::as_u64),
        Some(30)
    );
    assert_eq!(
        stability
            .get("measurement_window_seconds")
            .and_then(Value::as_u64),
        Some(120)
    );
    assert_eq!(
        stability
            .get("generator_rate_per_sec")
            .and_then(Value::as_u64),
        Some(100)
    );
    assert_eq!(
        stability.get("generator_seed").and_then(Value::as_u64),
        Some(cert_support::CERTIFICATION_GENERATOR_SEED)
    );
    assert_eq!(
        stability.get("generator_cpu_set").and_then(Value::as_str),
        Some(expected_generator_cpu_set.as_str())
    );
    assert_eq!(
        stability.get("generator_cpu").and_then(Value::as_u64),
        Some(cert_support::certification_generator_cpu_id() as u64)
    );
    assert_eq!(
        stability.get("host_class").and_then(Value::as_str),
        Some("shared_vcpu")
    );
    let runs = stability
        .get("benchmark_runs")
        .and_then(Value::as_array)
        .expect("benchmark_runs array");
    assert_eq!(runs.len(), 3);

    let mut p99_values = Vec::with_capacity(runs.len());
    let mut p99_99_values = Vec::with_capacity(runs.len());
    for run in runs {
        assert_eq!(
            run.get("measurement_seconds").and_then(Value::as_u64),
            Some(120)
        );
        assert_eq!(
            run.get("generator_duration_seconds")
                .and_then(Value::as_u64),
            Some(150)
        );
        assert_eq!(
            run.get("generator_seed").and_then(Value::as_u64),
            Some(cert_support::CERTIFICATION_GENERATOR_SEED)
        );
        assert_eq!(
            run.get("generator_cpu_set").and_then(Value::as_str),
            Some(expected_generator_cpu_set.as_str())
        );
        assert_eq!(
            run.get("generator_cpu").and_then(Value::as_u64),
            Some(cert_support::certification_generator_cpu_id() as u64)
        );
        p99_values.push(run.get("p99_us").and_then(Value::as_f64).expect("p99_us"));
        p99_99_values.push(
            run.get("p99_99_us")
                .and_then(Value::as_f64)
                .expect("p99_99_us"),
        );
    }

    let p99_mean = p99_values.iter().sum::<f64>() / p99_values.len() as f64;
    let p99_99_mean = p99_99_values.iter().sum::<f64>() / p99_99_values.len() as f64;
    let p99_variation = (p99_values.iter().cloned().fold(f64::NEG_INFINITY, f64::max)
        - p99_values.iter().cloned().fold(f64::INFINITY, f64::min))
        / p99_mean;
    let p99_99_variation = (p99_99_values
        .iter()
        .cloned()
        .fold(f64::NEG_INFINITY, f64::max)
        - p99_99_values.iter().cloned().fold(f64::INFINITY, f64::min))
        / p99_99_mean;
    let p99_99_variance = p99_99_values
        .iter()
        .map(|value| {
            let delta = value - p99_99_mean;
            delta * delta
        })
        .sum::<f64>()
        / p99_99_values.len() as f64;
    let p99_99_cov = p99_99_variance.sqrt() / p99_99_mean;
    assert!(
        stability
            .get("measurement_window_seconds")
            .and_then(Value::as_u64)
            .unwrap_or_default()
            > 0
    );
    assert!(
        stability
            .get("generator_rate_per_sec")
            .and_then(Value::as_u64)
            .unwrap_or_default()
            > 0
    );
    assert!(p99_variation <= 3.0);
    assert!(p99_99_variation <= 3.0);
    assert!(p99_99_cov <= 3.0);
}

fn assert_required_probe_results_complete(run_dir: &Path) {
    let probe_results = read_json_artifact(&run_dir.join("dcq_probe_results.json"));
    let probes = probe_results
        .get("probes")
        .and_then(Value::as_array)
        .expect("probe results array");
    let observed: HashSet<String> = probes
        .iter()
        .map(|probe| {
            probe
                .get("probe_id")
                .and_then(Value::as_str)
                .expect("probe_id")
                .to_string()
        })
        .collect();
    let required: HashSet<String> = required_probe_ids()
        .iter()
        .copied()
        .map(str::to_string)
        .collect();
    assert_eq!(
        observed, required,
        "probe results must cover the full required set"
    );
}

#[test]
fn certification_fixture_rejects_missing_durable_completions() {
    let root = tempfile::tempdir().expect("create temporary certification directory");
    let run_dir = cert_support::create_run_dir(root.path(), &cert_support::run_id_v1());
    let build_tag = "linux-ubuntu-22.04-shared-ssd-v21";
    let profiles_path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../docs/specifications/dcq_storage_profiles.v21.json");
    let profiles = load_storage_profiles_file(&profiles_path).expect("load profiles");
    let profile = select_storage_profile(&profiles, build_tag).expect("select profile");

    let mut reasons = vec![NotCertifiedReasonCode::Preflight];
    if let Some(reason) = build_tag_reason_code(&profile.cert_profile_id, Some(build_tag)) {
        reasons.push(reason);
    }

    let evaluation = evaluate_cert_state(CertEvaluationInput {
        all_gates_passed: false,
        reasons: reasons.clone(),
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

    let digests = cert_support::emit_minimal_cert_artifacts(&run_dir, &evaluation, profile);
    cert_support::write_json_artifact(
        &run_dir.join("achieved_rate_ts.json"),
        serde_json::json!([]),
    );
    assert!(!digests.is_empty());
    assert!(run_dir.join("cert_state.json").exists());
    assert!(run_dir.join("tuning_report.json").exists());
    let tuning_report = read_json_artifact(&run_dir.join("tuning_report.json"));
    assert_eq!(tuning_report["performance_claims_enabled"], false);
    assert_eq!(
        read_json_artifact(&run_dir.join("achieved_rate_ts.json")),
        serde_json::json!([])
    );
    assert_histogram_artifacts_content(&run_dir);
    assert_benchmark_stability_artifacts_content(&run_dir);
    assert_required_probe_results_complete(&run_dir);
    cert_support::assert_perf_diag_artifacts_content(&run_dir);

    let validation_reasons = dcq::validate_required_cert_artifacts(&run_dir, Some("io_uring"))
        .expect("validate required cert artifacts");
    assert!(
        !validation_reasons
            .iter()
            .any(|reason| reason == &NotCertifiedReasonCode::PerfCpuEvidenceMissing),
        "generated perf evidence must satisfy the CPU evidence gate"
    );
    assert!(
        !validation_reasons
            .iter()
            .any(|reason| matches!(reason, NotCertifiedReasonCode::ProbeUnavailable { .. })),
        "generated probe evidence must satisfy the mandatory probe completeness gate"
    );

    assert!(
        validation_reasons.contains(&NotCertifiedReasonCode::ArtifactMismatch),
        "the fixture cannot qualify without actual durable completions"
    );
    for expected in reasons.into_iter().map(|reason| reason.code()) {
        assert!(
            evaluation
                .reasons
                .iter()
                .any(|observed| observed == &expected),
            "evaluation reasons missing expected code {expected}"
        );
    }

    let tuning_plan_digest: Value = serde_json::from_slice(
        &std::fs::read(run_dir.join("tuning_plan_digest.json")).expect("read tuning_plan_digest"),
    )
    .expect("parse tuning_plan_digest");
    let tuning_plan_digest = tuning_plan_digest
        .get("tuning_plan_digest")
        .and_then(Value::as_str)
        .expect("tuning_plan_digest field");
    let tuning_plan: Value = read_json_artifact(&run_dir.join("tuning_plan.json"));
    assert_eq!(
        tuning_plan_digest,
        canonical_json_sha256(&tuning_plan).expect("compute tuning plan digest")
    );

    let profiles_digest: Value = serde_json::from_slice(
        &std::fs::read(run_dir.join("profiles_file_digest.json"))
            .expect("read profiles_file_digest"),
    )
    .expect("parse profiles_file_digest");
    let profiles_digest = profiles_digest
        .get("digest_sha256")
        .and_then(Value::as_str)
        .expect("digest_sha256 field");
    assert_eq!(
        profiles_digest,
        profiles_file_digest_sha256(&profiles_path).expect("compute profiles digest")
    );
    let profiles_path_str = profiles_path.display().to_string();
    assert_eq!(
        read_json_artifact(&run_dir.join("profiles_file_digest.json"))
            .get("profiles_file_path")
            .and_then(Value::as_str),
        Some(profiles_path_str.as_str())
    );

    let profile_digest: Value = serde_json::from_slice(
        &std::fs::read(run_dir.join("cert_profile_digest.json")).expect("read cert_profile_digest"),
    )
    .expect("parse cert_profile_digest");
    let profile_digest = profile_digest
        .get("digest_sha256")
        .and_then(Value::as_str)
        .expect("digest_sha256 field");
    assert_eq!(
        profile_digest,
        cert_profile_digest_sha256(profile).expect("compute profile digest")
    );
    assert_eq!(
        read_json_artifact(&run_dir.join("cert_profile_digest.json"))
            .get("cert_profile_id")
            .and_then(Value::as_str),
        Some(profile.cert_profile_id.as_str())
    );

    let gate_pack: Value = serde_json::from_slice(
        &std::fs::read(run_dir.join("gate_pack_version.json")).expect("read gate_pack_version"),
    )
    .expect("parse gate_pack_version");
    let gate_pack_digest = gate_pack
        .get("gate_pack_digest_sha256")
        .and_then(Value::as_str)
        .expect("gate_pack_digest_sha256 field");
    let gate_definitions = serde_json::json!({
        "commit_latency_p99_us_max": 10_000,
        "commit_latency_p99_99_us_max": 20_000,
        "generator_underdrive_ratio_max": 0.01
    });
    let gate_pack_material = serde_json::json!({
        "cert_profile_id": profile.cert_profile_id,
        "cert_version": profiles.cert_version,
        "gate_definitions": gate_definitions,
        "probe_list": [
            "barrier_microbench",
            "metadata_prep_probe",
            "copy_crc_throughput",
            "scheduler_gap",
            "waitpkg_effectiveness",
            "wake_to_run",
            "futex_wait_wake_l_sys",
            "l_fsync_latency_distribution",
            "b_disk_seq_throughput"
        ],
        "probe_contract_version": "v1",
        "probe_set_id": "default-v1"
    });
    assert_eq!(
        gate_pack_digest,
        canonical_json_sha256(&gate_pack_material).expect("compute gate pack digest")
    );
    let gate_definitions_digest = canonical_json_sha256(
        gate_pack_material
            .get("gate_definitions")
            .expect("gate_definitions"),
    )
    .expect("compute gate definitions digest");
    assert_eq!(
        gate_pack
            .get("gate_definitions_digest_sha256")
            .and_then(Value::as_str),
        Some(gate_definitions_digest.as_str())
    );
    let probe_list_digest =
        canonical_json_sha256(gate_pack_material.get("probe_list").expect("probe_list"))
            .expect("compute probe list digest");
    assert_eq!(
        gate_pack
            .get("probe_list_digest_sha256")
            .and_then(Value::as_str),
        Some(probe_list_digest.as_str())
    );
}

#[test]
fn run_id_v1_format_expected() {
    let run_id = cert_support::run_id_v1();
    assert_run_id_v1_format(&run_id);
}

#[test]
#[ignore]
fn reason_code_mapping_expected() {
    let reasons = [
        NotCertifiedReasonCode::EnvWsl2,
        NotCertifiedReasonCode::ArtifactMissing {
            artifact_id: "x".to_string(),
        },
        NotCertifiedReasonCode::ArtifactSchema {
            artifact_id: "x".to_string(),
        },
        NotCertifiedReasonCode::ArtifactMismatch,
        NotCertifiedReasonCode::PerfCpuEvidenceMissing,
        NotCertifiedReasonCode::BenchCrc32cThroughput,
        NotCertifiedReasonCode::BuildTagMismatch,
        NotCertifiedReasonCode::BuildMetadataMissing,
        NotCertifiedReasonCode::OsNoiseCoverage,
        NotCertifiedReasonCode::Preflight,
        NotCertifiedReasonCode::ConfigOverride,
        NotCertifiedReasonCode::StorageKeyAmbiguous,
        NotCertifiedReasonCode::Ext4JournalChecksum,
        NotCertifiedReasonCode::Ext4MaxBatchTime,
        NotCertifiedReasonCode::Ext4MinBatchTime,
        NotCertifiedReasonCode::Ext4JournalIoprio,
        NotCertifiedReasonCode::Ext4DataMode,
        NotCertifiedReasonCode::Ext4Barrier,
        NotCertifiedReasonCode::Ext4FastCommitDisabled,
        NotCertifiedReasonCode::IoringOptionalFlagMissing,
        NotCertifiedReasonCode::VmDirtyRatioConflict,
        NotCertifiedReasonCode::VmStatInterval,
        NotCertifiedReasonCode::NumaBalancing,
        NotCertifiedReasonCode::SysfsRequired,
        NotCertifiedReasonCode::KsmEnabled,
        NotCertifiedReasonCode::Irqbalance,
        NotCertifiedReasonCode::IrqAffinity,
        NotCertifiedReasonCode::KthreadOnIsocpu,
        NotCertifiedReasonCode::ProbeUnavailable {
            probe_id: "probe".to_string(),
        },
        NotCertifiedReasonCode::Env {
            detail: "DRIFT".to_string(),
        },
    ];
    for reason in reasons {
        assert!(reason.code().starts_with("NOT_CERTIFIED_"));
    }
}

#[test]
#[ignore]
fn cert_build_metadata_assertions_expected() {
    if !matches!(
        compiled_cert_profile_class(),
        CompiledCertProfileClass::SharedVcpu
    ) {
        eprintln!(
            "skipping cert_build_metadata_assertions_expected: compiled profile is {:?}",
            compiled_cert_profile_class()
        );
        return;
    }
    let build_tag = std::env::var("DCQ_BUILD_TAG").expect("DCQ_BUILD_TAG is required");
    let target_cpu =
        std::env::var("DCQ_BUILD_TARGET_CPU").expect("DCQ_BUILD_TARGET_CPU is required");
    let panic_strategy =
        std::env::var("DCQ_BUILD_PANIC_STRATEGY").expect("DCQ_BUILD_PANIC_STRATEGY is required");
    let lto = std::env::var("DCQ_BUILD_LTO").expect("DCQ_BUILD_LTO is required");
    let cargo_profile_lto =
        std::env::var("CARGO_PROFILE_RELEASE_LTO").expect("CARGO_PROFILE_RELEASE_LTO is required");
    let cargo_profile_panic = std::env::var("CARGO_PROFILE_RELEASE_PANIC")
        .expect("CARGO_PROFILE_RELEASE_PANIC is required");
    let rustflags = std::env::var("RUSTFLAGS").unwrap_or_default();
    assert_eq!(
        build_tag, "linux-ubuntu-22.04-shared-ssd-v21",
        "certified invocation must use the shared-vCPU build tag"
    );
    assert!(
        matches!(
            compiled_cert_profile_class(),
            CompiledCertProfileClass::SharedVcpu
        ),
        "certified invocation must be built with the shared-vCPU artifact lock"
    );
    assert!(
        rustflags.contains(&format!("-C target-cpu={target_cpu}")),
        "certified invocation must include the selected target-cpu specialization"
    );
    assert_eq!(
        panic_strategy.trim(),
        "abort",
        "certified invocation must advertise panic=abort"
    );
    assert_eq!(
        cargo_profile_panic.trim(),
        panic_strategy.trim(),
        "cargo release profile panic mode must match the certified panic strategy"
    );
    assert_eq!(
        cargo_profile_lto.trim(),
        lto.trim(),
        "cargo release profile LTO mode must match the certified LTO strategy"
    );
}
