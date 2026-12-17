use super::{
    append_shared_vcpu_interference_reason, oscillation_control_trigger,
    record_runtime_cert_gate_failure, resolve_runtime_cert_state_label, throttled_control_trigger,
    validate_runtime_startup_replay_index_checkpoint_policy, CertEvaluationInput,
    RecoveryScanConfig, RuntimeLifecycleController, SchedulerSignals, SchedulerThresholds,
    SharedVcpuInterferenceInput,
};
#[cfg(target_os = "linux")]
use crate::barrier::{
    clear_io_uring_setup_flags_observations_for_tests,
    insert_io_uring_setup_flags_observation_for_tests,
};
use crate::barrier::{decode_incident_ledger_entry, read_ledger_entries, IncidentLedgerReason};
use crate::incident::{ClaimImpact, ClosedAuthority, ContinuityAction, FailureResponseClass};
use crate::NotCertifiedReasonCode;
use crate::TuningReport;
#[cfg(target_os = "linux")]
use nix::libc;
use serde_json::{Map, Value};
#[cfg(target_os = "linux")]
use std::path::Path;
use tempfile::tempdir;

fn thresholds() -> SchedulerThresholds {
    SchedulerThresholds {
        cpu_pressure_some_avg10_threshold: 0.5,
        cpu_pressure_full_avg10_threshold: 0.2,
        io_pressure_some_avg10_threshold: 0.5,
        io_pressure_full_avg10_threshold: 0.2,
        cpu_throttle_ratio_full_threshold: 0.25,
        steal_ratio_threshold: 0.1,
        dirty_headroom_min_bytes: 1024,
        p99_commit_latency_us_max: Some(1_000),
        lag_high_records: Some(10_000),
    }
}

fn interference_signals() -> SchedulerSignals {
    SchedulerSignals {
        cpu_pressure_some_avg10: Some(0.0),
        cpu_pressure_full_avg10: Some(0.3),
        io_pressure_some_avg10: Some(0.0),
        io_pressure_full_avg10: Some(0.0),
        cpu_throttle_ratio: Some(0.0),
        steal_ratio: Some(0.0),
        dirty_headroom_bytes: 4096,
        barrier_duration_p95_us: None,
        barrier_duration_p99_us: None,
        tailer_lag_records: None,

        scheduler_gap_us: None,

        wake_to_run_p99_us: None,
    }
}

#[test]
fn append_shared_vcpu_interference_reason_sustained_threshold_breach_expected() {
    let mut reasons = Vec::new();
    append_shared_vcpu_interference_reason(
        SharedVcpuInterferenceInput {
            certified_requested: true,
            shared_vcpu_profile: true,
            scheduler_signal_blind: false,
            last_drift_check_seconds: 100,
            now_seconds: 130,
            scheduler_thresholds: thresholds(),
            scheduler_signals: interference_signals(),
        },
        &mut reasons,
    );
    assert_eq!(reasons, vec![NotCertifiedReasonCode::Interference]);
}

#[test]
fn append_shared_vcpu_interference_reason_sub_30s_noop_expected() {
    let mut reasons = Vec::new();
    append_shared_vcpu_interference_reason(
        SharedVcpuInterferenceInput {
            certified_requested: true,
            shared_vcpu_profile: true,
            scheduler_signal_blind: false,
            last_drift_check_seconds: 100,
            now_seconds: 129,
            scheduler_thresholds: thresholds(),
            scheduler_signals: interference_signals(),
        },
        &mut reasons,
    );
    assert!(reasons.is_empty());
}

#[test]
fn record_runtime_cert_gate_failure_persists_state_and_incident_expected() {
    let tmp = tempdir().expect("tempdir");
    let cert_paths = [tmp.path()];
    let partition_keys = vec![
            "node-a/2026-03-04/md.EXAMPLE.market/mv2-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/nv2-bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb".to_string(),
        ];
    let cert_evaluation = super::evaluate_cert_state(CertEvaluationInput {
        all_gates_passed: true,
        reasons: vec![NotCertifiedReasonCode::ConfigOverride],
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
    .expect("evaluate cert state");
    record_runtime_cert_gate_failure(
        true,
        &cert_paths,
        &partition_keys,
        "node-a",
        "startup",
        &cert_evaluation,
    )
    .expect("record cert gate failure");

    let cert_state: Value = serde_json::from_slice(
        &std::fs::read(tmp.path().join("cert_state.json")).expect("read cert_state"),
    )
    .expect("parse cert_state");
    assert_eq!(
        cert_state
            .get("cert_state")
            .and_then(Value::as_str)
            .expect("cert_state"),
        "non_certified"
    );
    assert!(cert_state
        .get("reasons")
        .and_then(Value::as_array)
        .expect("reasons")
        .iter()
        .filter_map(Value::as_str)
        .any(|reason| reason == "NOT_CERTIFIED_CONFIG_OVERRIDE"));

    let ledger_entries = read_ledger_entries(&tmp.path().join("ledger.log")).expect("ledger");
    assert_eq!(ledger_entries.len(), 1);
    let decoded = decode_incident_ledger_entry(&ledger_entries[0]).expect("decode incident");
    assert_eq!(
        decoded.reason,
        IncidentLedgerReason::RuntimeCertificationGateFailed
    );
    assert_eq!(
        decoded.incident_response_class,
        FailureResponseClass::DegradeClosedContinue
    );
    assert_eq!(
        decoded.response_class,
        FailureResponseClass::DegradeClosedContinue
    );
    assert_eq!(decoded.closed_authority, ClosedAuthority::CertifiedClaim);
    assert_eq!(
        decoded.continuity_action,
        ContinuityAction::ContinueRetryRecovery
    );
    assert_eq!(decoded.claim_impact, ClaimImpact::CertifiedClaimClosed);
    assert!(!decoded.human_resume_required);
    assert!(decoded.resume_evidence_required.is_empty());
    assert!(decoded
        .detail
        .contains("runtime_startup_cert_gate_certified_claim_closed"));
    assert!(decoded.detail.contains("NOT_CERTIFIED_CONFIG_OVERRIDE"));
}

#[test]
fn resolve_runtime_cert_state_label_rejects_unknown_artifact_value_expected() {
    let tmp = tempdir().expect("tempdir");
    std::fs::write(
        tmp.path().join("cert_state.json"),
        serde_json::to_vec(&serde_json::json!({
            "cert_state": "definitely_certified"
        }))
        .expect("encode cert_state"),
    )
    .expect("write cert_state");

    assert_eq!(
        resolve_runtime_cert_state_label(tmp.path(), None),
        "non_certified"
    );
}

#[test]
fn throttled_control_trigger_uses_barrier_and_blackout_gap_inputs_expected() {
    let base = SchedulerSignals {
        cpu_pressure_full_avg10: Some(0.0),
        ..interference_signals()
    };
    assert!(!throttled_control_trigger(thresholds(), base));

    let barrier_trigger = SchedulerSignals {
        barrier_duration_p99_us: Some(1_500),
        ..base
    };
    assert!(throttled_control_trigger(thresholds(), barrier_trigger));

    let gap_trigger = SchedulerSignals {
        scheduler_gap_us: Some(1_200),
        ..base
    };
    assert!(throttled_control_trigger(thresholds(), gap_trigger));
}

#[test]
fn oscillation_control_trigger_requires_barrier_lag_correlation_expected() {
    let base = interference_signals();
    let barrier_only = SchedulerSignals {
        barrier_duration_p99_us: Some(1_500),
        ..base
    };
    assert!(!oscillation_control_trigger(thresholds(), barrier_only));

    let lag_only = SchedulerSignals {
        tailer_lag_records: Some(20_000),
        ..base
    };
    assert!(!oscillation_control_trigger(thresholds(), lag_only));

    let correlated = SchedulerSignals {
        barrier_duration_p99_us: Some(1_500),
        tailer_lag_records: Some(20_000),
        ..base
    };
    assert!(oscillation_control_trigger(thresholds(), correlated));
}

#[test]
fn validate_runtime_startup_replay_index_checkpoint_policy_expected() {
    let valid = RecoveryScanConfig {
        replay_index_checkpoint_required: true,
        ..RecoveryScanConfig::default()
    };
    validate_runtime_startup_replay_index_checkpoint_policy(valid, true)
        .expect("valid replay index checkpoint policy");

    let missing_required = RecoveryScanConfig {
        replay_index_checkpoint_required: false,
        ..valid
    };
    let err = validate_runtime_startup_replay_index_checkpoint_policy(missing_required, true)
        .expect_err("certified startup must require replay index checkpoints");
    assert!(matches!(err, crate::DcqError::FailClosed(_)));
    assert!(
        err.to_string()
            .contains("replay_index_checkpoint_required=true"),
        "unexpected error: {err}"
    );
}

#[cfg(target_os = "linux")]
#[test]
fn append_thread_seccomp_allowlist_shared_vcpu_wake_only_expected() {
    let allowed = super::append_thread_seccomp_allowlist_syscalls(true, true);
    assert!(allowed.contains(&libc::SYS_futex));
    assert!(allowed.contains(&libc::SYS_sched_yield));
    assert!(allowed.contains(&libc::SYS_exit));
    assert!(allowed.contains(&libc::SYS_exit_group));
    assert!(allowed.contains(&libc::SYS_rt_sigreturn));
    assert!(!allowed.contains(&libc::SYS_clock_gettime));
    assert!(!allowed.contains(&libc::SYS_nanosleep));
    assert!(!allowed.contains(&libc::SYS_getpid));
    assert!(!allowed.contains(&libc::SYS_gettid));
    assert!(!allowed.contains(&libc::SYS_prctl));
}

#[cfg(target_os = "linux")]
#[test]
fn append_thread_seccomp_allowlist_shared_vcpu_without_wait_profile_excludes_wake_expected() {
    let allowed = super::append_thread_seccomp_allowlist_syscalls(true, false);
    assert!(!allowed.contains(&libc::SYS_futex));
    assert!(!allowed.contains(&libc::SYS_sched_yield));
    assert!(allowed.contains(&libc::SYS_exit));
    assert!(allowed.contains(&libc::SYS_exit_group));
    assert!(allowed.contains(&libc::SYS_rt_sigreturn));
}

#[cfg(target_os = "linux")]
#[test]
fn append_thread_seccomp_allowlist_bare_metal_excludes_wake_expected() {
    let allowed = super::append_thread_seccomp_allowlist_syscalls(false, false);
    assert!(!allowed.contains(&libc::SYS_futex));
    assert!(!allowed.contains(&libc::SYS_sched_yield));
    assert!(allowed.contains(&libc::SYS_exit));
    assert!(allowed.contains(&libc::SYS_exit_group));
    assert!(allowed.contains(&libc::SYS_rt_sigreturn));
}

#[cfg(target_os = "linux")]
#[test]
fn emit_control_loop_trace_records_io_uring_setup_flag_observation_expected() {
    clear_io_uring_setup_flags_observations_for_tests();
    insert_io_uring_setup_flags_observation_for_tests(
        Path::new("/tmp/dcq_io_uring_b"),
        linux_raw_sys::io_uring::IORING_SETUP_SQPOLL
            | linux_raw_sys::io_uring::IORING_SETUP_SINGLE_ISSUER
            | linux_raw_sys::io_uring::IORING_SETUP_COOP_TASKRUN
            | linux_raw_sys::io_uring::IORING_SETUP_SQ_AFF,
    )
    .expect("insert observation");
    insert_io_uring_setup_flags_observation_for_tests(
        Path::new("/tmp/dcq_io_uring_a"),
        linux_raw_sys::io_uring::IORING_SETUP_SQPOLL
            | linux_raw_sys::io_uring::IORING_SETUP_SINGLE_ISSUER
            | linux_raw_sys::io_uring::IORING_SETUP_COOP_TASKRUN
            | linux_raw_sys::io_uring::IORING_SETUP_SQ_AFF
            | linux_raw_sys::io_uring::IORING_SETUP_DEFER_TASKRUN,
    )
    .expect("insert observation");

    let controller = RuntimeLifecycleController::new(0);
    let mut report = TuningReport {
        dcq_build_tag: "test".to_string(),
        build_invocation: "cargo test".to_string(),
        roll_guard_bytes_effective: 0,
        segment_prepare_p99_us: 0,
        probe_set_id: "probe-set".to_string(),
        probe_contract_version: "v1".to_string(),
        extra: Map::new(),
    };
    controller.emit_control_loop_trace_to_tuning_report(&mut report);

    let observations = report
        .extra
        .get("io_uring_setup_flags_effective")
        .and_then(Value::as_array)
        .expect("io_uring_setup_flags_effective array");
    assert_eq!(observations.len(), 2);
    let first_storage_key = observations[0]
        .get("storage_key")
        .and_then(Value::as_str)
        .expect("storage key");
    let second_storage_key = observations[1]
        .get("storage_key")
        .and_then(Value::as_str)
        .expect("storage key");
    assert!(first_storage_key.ends_with("/tmp/dcq_io_uring_a"));
    assert!(second_storage_key.ends_with("/tmp/dcq_io_uring_b"));
    assert_eq!(
        observations[0]
            .get("optional_downgraded")
            .and_then(Value::as_bool),
        Some(false)
    );
    assert_eq!(
        observations[1]
            .get("optional_downgraded")
            .and_then(Value::as_bool),
        Some(true)
    );
    clear_io_uring_setup_flags_observations_for_tests();
}
