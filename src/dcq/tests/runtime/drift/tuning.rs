use super::*;

#[test]
fn runtime_drift_tick_certified_not_due_emits_background_artifacts_expected() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let cert_paths = [tmp.path()];
    write_append_hot_path_evidence(tmp.path(), &[], 0);
    std::fs::write(
        tmp.path().join("tuning_plan_digest.json"),
        br#"{"tuning_plan_digest":"digest-a"}"#,
    )
    .expect("write tuning_plan_digest artifact");
    write_runtime_tuning_lock_artifact(
        tmp.path(),
        "digest-a",
        json!({
            "commit_max_delay_us": 50,
            "raw_streaming_store_cutoff_bytes": 0,
            "seal_controller_mode": "seal_by_flag",
            "streaming_store_cutoff_bytes": 0
        }),
    );
    let observed_probe_ids = required_probe_ids_for_test();
    let profile = control_loop_profile_defaults();

    let not_due = run_runtime_drift_tick(RuntimeDriftTickInput {
        certified_requested: true,
        cert_paths: &cert_paths,
        cert_profile: Some(&profile),
        cert_profile_id: None,
        cert_profiles_dir: None,
        observed_probe_ids: Some(observed_probe_ids.as_slice()),
        cert_all_gates_passed: true,
        cert_dcq_enabled_partitions: 1,
        cert_os_is_windows: false,
        cert_is_wsl2: false,
        cert_durable_ack_attestation_valid: true,
        cert_dual_dc_archival_ready: true,
        cert_replay_index_ready: true,
        cert_windows_crash_coverage_ready: true,
        cert_shared_vcpu_profile: false,
        cert_claim_scope_override: None,
        scheduler_thresholds: shared_thresholds(),
        scheduler_signals: normal_signals(),
        maintenance_requests: SchedulerMaintenanceRequests::default(),
        append_hot_path_observed_syscalls: &[],
        append_hot_path_observed_alloc_count: 0,
        append_hot_path_observed_lock_count: 0,
        append_hot_path_observed_formatting_count: 0,
        append_hot_path_observed_atomic_rmw_count: 0,
        runtime_drift_recheck_seconds: 30,
        last_drift_check_seconds: 100,
        now_seconds: 129,
        redundancy_status: None,
        transport_epoch: None,
        prune_gate: None,
    })
    .expect("certified drift tick not due");

    assert!(!not_due.drift_recheck_due);
    let ceiling = std::fs::read_to_string(tmp.path().join("ceiling_gap_bundle_v2.jsonl"))
        .expect("read ceiling gap artifact");
    let ceiling_line = ceiling.lines().last().expect("ceiling jsonl line");
    let ceiling_value: Value = serde_json::from_str(ceiling_line).expect("parse ceiling json");
    assert_eq!(
        ceiling_value
            .get("ceiling_gap_class")
            .and_then(Value::as_str)
            .expect("ceiling gap class"),
        "unknown"
    );
    assert_eq!(
        ceiling_value
            .get("cert_state")
            .and_then(Value::as_str)
            .expect("cert_state"),
        "non_certified"
    );
    assert!(!ceiling_value
        .get("dcq_cert_claims_allowed")
        .and_then(Value::as_bool)
        .expect("dcq_cert_claims_allowed"));
    assert!(!ceiling_value
        .get("dcq_cpu_signals_unavailable")
        .and_then(Value::as_bool)
        .expect("dcq_cpu_signals_unavailable"));
    assert_eq!(
        ceiling_value
            .get("ratio_commit_rc99")
            .and_then(Value::as_f64)
            .expect("ratio_commit_rc99"),
        1.0
    );
    assert_eq!(
        ceiling_value
            .get("flush_floor_p99_us")
            .and_then(Value::as_f64)
            .expect("flush_floor_p99_us"),
        0.0
    );
    assert_eq!(
        ceiling_value
            .get("writeback_lag_bytes_at_barrier_issue_p99")
            .and_then(Value::as_f64)
            .expect("writeback_lag_bytes_at_barrier_issue_p99"),
        0.0
    );
    assert_eq!(
        ceiling_value
            .get("append_minor_faults_delta")
            .and_then(Value::as_f64)
            .expect("append_minor_faults_delta"),
        0.0
    );
    assert_eq!(
        ceiling_value
            .get("commit_latency_p50_us")
            .and_then(Value::as_f64)
            .expect("commit_latency_p50_us"),
        0.0
    );
    assert_eq!(
        ceiling_value
            .get("commit_latency_p99_us")
            .and_then(Value::as_f64)
            .expect("commit_latency_p99_us"),
        0.0
    );
    assert_eq!(
        ceiling_value
            .get("commit_latency_p99_9_us")
            .and_then(Value::as_f64)
            .expect("commit_latency_p99_9_us"),
        0.0
    );
    assert_eq!(
        ceiling_value
            .get("commit_latency_p99_99_us")
            .and_then(Value::as_f64)
            .expect("commit_latency_p99_99_us"),
        0.0
    );
    assert_eq!(
        ceiling_value
            .get("dcq_cpu_steal_ratio")
            .and_then(Value::as_f64)
            .expect("dcq_cpu_steal_ratio"),
        0.0
    );
    assert_eq!(
        ceiling_value
            .get("dcq_cpu_throttle_ratio")
            .and_then(Value::as_f64)
            .expect("dcq_cpu_throttle_ratio"),
        0.0
    );
    assert!(ceiling_value.get("l_cc_p99_ns").is_some());
    let offered = ceiling_value
        .get("offered_rate_bytes_per_sec")
        .and_then(Value::as_u64)
        .expect("offered rate");
    let achieved = ceiling_value
        .get("achieved_rate_bytes_per_sec")
        .and_then(Value::as_u64)
        .expect("achieved rate");
    let gap = ceiling_value
        .get("gap_bytes_per_sec")
        .and_then(Value::as_u64)
        .expect("gap");
    assert!(offered > 0);
    assert!(achieved <= offered);
    assert_eq!(gap, offered - achieved);
    assert!(!ceiling_value
        .get("cpu_signals_unavailable")
        .and_then(Value::as_bool)
        .expect("cpu_signals_unavailable"));
    assert!(!ceiling_value
        .get("scheduler_signal_blind")
        .and_then(Value::as_bool)
        .expect("scheduler_signal_blind"));

    let vm = std::fs::read_to_string(tmp.path().join("vm_writeback_ts.jsonl"))
        .expect("read vm writeback artifact");
    let vm_line = vm.lines().last().expect("vm jsonl line");
    let vm_value: Value = serde_json::from_str(vm_line).expect("parse vm json");
    assert_eq!(
        vm_value
            .get("dirty_bytes")
            .and_then(Value::as_u64)
            .expect("dirty bytes"),
        4096
    );
    assert!(!vm_value
        .get("cpu_signals_unavailable")
        .and_then(Value::as_bool)
        .expect("cpu_signals_unavailable"));
    assert!(!vm_value
        .get("scheduler_signal_blind")
        .and_then(Value::as_bool)
        .expect("scheduler_signal_blind"));

    let tuning_report: Value = serde_json::from_slice(
        &std::fs::read(tmp.path().join("tuning_report.json")).expect("read tuning_report"),
    )
    .expect("parse tuning_report");
    let trace = tuning_report
        .get("scheduler_control_loop_decision_trace_v1")
        .and_then(Value::as_array)
        .expect("control-loop trace array");
    assert_eq!(trace.len(), 1);
    assert_eq!(
        trace[0].get("mode").and_then(Value::as_str).expect("mode"),
        "normal"
    );
    assert!(!trace[0]
        .get("mode_transition")
        .and_then(Value::as_bool)
        .expect("mode_transition"));
    assert!(trace[0]
        .get("output_commit_max_delay_us_resolved")
        .is_some());
    assert!(trace[0].get("input_scheduler_signal_blind").is_some());
    assert!(tuning_report
        .get("scheduler_control_loop_outputs_v1")
        .and_then(Value::as_object)
        .is_some());
}

#[test]
fn runtime_drift_tick_tuning_report_trace_ring_capped_expected() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let cert_paths = [tmp.path()];
    write_append_hot_path_evidence(tmp.path(), &[], 0);
    std::fs::write(
        tmp.path().join("tuning_plan_digest.json"),
        br#"{"tuning_plan_digest":"digest-a"}"#,
    )
    .expect("write tuning_plan_digest artifact");
    write_runtime_tuning_lock_artifact(
        tmp.path(),
        "digest-a",
        json!({
            "commit_max_delay_us": 50,
            "raw_streaming_store_cutoff_bytes": 0,
            "seal_controller_mode": "seal_by_flag",
            "streaming_store_cutoff_bytes": 0
        }),
    );
    std::fs::write(
        tmp.path().join("tuning_report.json"),
        serde_json::to_vec(&json!({
            "scheduler_control_loop_decision_trace_v1": (0..300)
                .map(|idx| json!({
                    "ts_ns": idx,
                    "mode": "normal",
                    "mode_transition": false
                }))
                .collect::<Vec<_>>()
        }))
        .expect("encode tuning report"),
    )
    .expect("write tuning report");
    let observed_probe_ids = required_probe_ids_for_test();
    let profile = control_loop_profile_defaults();

    let not_due = run_runtime_drift_tick(RuntimeDriftTickInput {
        certified_requested: true,
        cert_paths: &cert_paths,
        cert_profile: Some(&profile),
        cert_profile_id: None,
        cert_profiles_dir: None,
        observed_probe_ids: Some(observed_probe_ids.as_slice()),
        cert_all_gates_passed: true,
        cert_dcq_enabled_partitions: 1,
        cert_os_is_windows: false,
        cert_is_wsl2: false,
        cert_durable_ack_attestation_valid: true,
        cert_dual_dc_archival_ready: true,
        cert_replay_index_ready: true,
        cert_windows_crash_coverage_ready: true,
        cert_shared_vcpu_profile: false,
        cert_claim_scope_override: None,
        scheduler_thresholds: shared_thresholds(),
        scheduler_signals: normal_signals(),
        maintenance_requests: SchedulerMaintenanceRequests::default(),
        append_hot_path_observed_syscalls: &[],
        append_hot_path_observed_alloc_count: 0,
        append_hot_path_observed_lock_count: 0,
        append_hot_path_observed_formatting_count: 0,
        append_hot_path_observed_atomic_rmw_count: 0,
        runtime_drift_recheck_seconds: 30,
        last_drift_check_seconds: 100,
        now_seconds: 129,
        redundancy_status: None,
        transport_epoch: None,
        prune_gate: None,
    })
    .expect("certified drift tick not due");

    assert!(!not_due.drift_recheck_due);
    let tuning_report: Value = serde_json::from_slice(
        &std::fs::read(tmp.path().join("tuning_report.json")).expect("read tuning_report"),
    )
    .expect("parse tuning_report");
    let trace = tuning_report
        .get("scheduler_control_loop_decision_trace_v1")
        .and_then(Value::as_array)
        .expect("trace array");
    assert_eq!(trace.len(), 256);
    assert_eq!(trace[0].get("ts_ns").and_then(Value::as_u64), Some(45));
    assert_eq!(
        trace
            .last()
            .and_then(Value::as_object)
            .and_then(|value| value.get("ts_ns"))
            .and_then(Value::as_u64),
        Some(129_000_000_000)
    );
}

#[test]
fn runtime_drift_tick_prefers_rate_artifact_series_for_ceiling_gap_expected() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let cert_paths = [tmp.path()];
    write_append_hot_path_evidence(tmp.path(), &[], 0);
    std::fs::write(
        tmp.path().join("tuning_plan_digest.json"),
        br#"{"tuning_plan_digest":"digest-a"}"#,
    )
    .expect("write tuning_plan_digest artifact");
    write_runtime_tuning_lock_artifact(
        tmp.path(),
        "digest-a",
        json!({
            "commit_max_delay_us": 50,
            "raw_streaming_store_cutoff_bytes": 0,
            "seal_controller_mode": "seal_by_flag",
            "streaming_store_cutoff_bytes": 0
        }),
    );
    std::fs::write(
        tmp.path().join("offered_rate_ts.json"),
        serde_json::to_vec(&json!([
            {"ts_ns":1, "rate_per_sec":111.0},
            {"ts_ns":2, "rate_per_sec":321.0}
        ]))
        .expect("encode offered"),
    )
    .expect("write offered");
    std::fs::write(
        tmp.path().join("achieved_rate_ts.json"),
        serde_json::to_vec(&json!([
            {"ts_ns":1, "rate_per_sec":110.0},
            {"ts_ns":2, "rate_per_sec":300.0}
        ]))
        .expect("encode achieved"),
    )
    .expect("write achieved");
    let observed_probe_ids = required_probe_ids_for_test();
    let profile = control_loop_profile_defaults();

    run_runtime_drift_tick(RuntimeDriftTickInput {
        certified_requested: true,
        cert_paths: &cert_paths,
        cert_profile: Some(&profile),
        cert_profile_id: None,
        cert_profiles_dir: None,
        observed_probe_ids: Some(observed_probe_ids.as_slice()),
        cert_all_gates_passed: true,
        cert_dcq_enabled_partitions: 1,
        cert_os_is_windows: false,
        cert_is_wsl2: false,
        cert_durable_ack_attestation_valid: true,
        cert_dual_dc_archival_ready: true,
        cert_replay_index_ready: true,
        cert_windows_crash_coverage_ready: true,
        cert_shared_vcpu_profile: false,
        cert_claim_scope_override: None,
        scheduler_thresholds: shared_thresholds(),
        scheduler_signals: normal_signals(),
        maintenance_requests: SchedulerMaintenanceRequests::default(),
        append_hot_path_observed_syscalls: &[],
        append_hot_path_observed_alloc_count: 0,
        append_hot_path_observed_lock_count: 0,
        append_hot_path_observed_formatting_count: 0,
        append_hot_path_observed_atomic_rmw_count: 0,
        runtime_drift_recheck_seconds: 30,
        last_drift_check_seconds: 100,
        now_seconds: 129,
        redundancy_status: None,
        transport_epoch: None,
        prune_gate: None,
    })
    .expect("certified drift tick not due");

    let ceiling = std::fs::read_to_string(tmp.path().join("ceiling_gap_bundle_v2.jsonl"))
        .expect("read ceiling gap artifact");
    let ceiling_line = ceiling.lines().last().expect("ceiling jsonl line");
    let ceiling_value: Value = serde_json::from_str(ceiling_line).expect("parse ceiling json");
    assert_eq!(
        ceiling_value
            .get("offered_rate_bytes_per_sec")
            .and_then(Value::as_u64)
            .expect("offered rate"),
        321
    );
    assert_eq!(
        ceiling_value
            .get("achieved_rate_bytes_per_sec")
            .and_then(Value::as_u64)
            .expect("achieved rate"),
        300
    );
    assert_eq!(
        ceiling_value
            .get("gap_bytes_per_sec")
            .and_then(Value::as_u64)
            .expect("gap"),
        21
    );
}

#[test]
fn runtime_drift_tick_certified_not_due_tuning_mismatch_fail_closed_expected() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let cert_paths = [tmp.path()];
    write_append_hot_path_evidence(tmp.path(), &[], 0);
    std::fs::write(
        tmp.path().join("tuning_plan_digest.json"),
        br#"{"tuning_plan_digest":"digest-a"}"#,
    )
    .expect("write tuning_plan_digest artifact");
    write_runtime_tuning_lock_artifact(
        tmp.path(),
        "digest-b",
        json!({
            "commit_max_delay_us": 50,
            "raw_streaming_store_cutoff_bytes": 0,
            "seal_controller_mode": "seal_by_flag",
            "streaming_store_cutoff_bytes": 0
        }),
    );
    let observed_probe_ids = required_probe_ids_for_test();
    let profile = control_loop_profile_defaults();

    let err = run_runtime_drift_tick(RuntimeDriftTickInput {
        certified_requested: true,
        cert_paths: &cert_paths,
        cert_profile: Some(&profile),
        cert_profile_id: None,
        cert_profiles_dir: None,
        observed_probe_ids: Some(observed_probe_ids.as_slice()),
        cert_all_gates_passed: true,
        cert_dcq_enabled_partitions: 1,
        cert_os_is_windows: false,
        cert_is_wsl2: false,
        cert_durable_ack_attestation_valid: true,
        cert_dual_dc_archival_ready: true,
        cert_replay_index_ready: true,
        cert_windows_crash_coverage_ready: true,
        cert_shared_vcpu_profile: false,
        cert_claim_scope_override: None,
        scheduler_thresholds: shared_thresholds(),
        scheduler_signals: normal_signals(),
        maintenance_requests: SchedulerMaintenanceRequests::default(),
        append_hot_path_observed_syscalls: &[],
        append_hot_path_observed_alloc_count: 0,
        append_hot_path_observed_lock_count: 0,
        append_hot_path_observed_formatting_count: 0,
        append_hot_path_observed_atomic_rmw_count: 0,
        runtime_drift_recheck_seconds: 30,
        last_drift_check_seconds: 100,
        now_seconds: 129,
        redundancy_status: None,
        transport_epoch: None,
        prune_gate: None,
    })
    .expect_err("certified drift tick with tuning mismatch must fail closed");

    assert!(matches!(err, DcqError::FailClosed(_)));
    let cert_state: Value = serde_json::from_slice(
        &std::fs::read(tmp.path().join("cert_state.json")).expect("read cert_state"),
    )
    .expect("parse cert_state");
    assert_eq!(
        cert_state
            .get("cert_state")
            .and_then(Value::as_str)
            .expect("cert_state field"),
        "non_certified"
    );
    assert!(cert_state
        .get("reasons")
        .and_then(Value::as_array)
        .expect("reasons")
        .iter()
        .filter_map(Value::as_str)
        .any(|reason| reason == "NOT_CERTIFIED_CONFIG_OVERRIDE"));
    let cert_claims_allowed: Value = serde_json::from_slice(
        &std::fs::read(tmp.path().join("cert_claims_allowed.json"))
            .expect("read cert_claims_allowed"),
    )
    .expect("parse cert_claims_allowed");
    assert_eq!(
        cert_claims_allowed
            .get("dcq_cert_claims_allowed")
            .and_then(Value::as_bool),
        Some(false)
    );

    let entries = read_ledger_entries(&tmp.path().join("ledger.log")).expect("read ledger");
    assert_eq!(entries.len(), 1);
    let incident = decode_incident_ledger_entry(&entries[0]).expect("decode incident");
    assert_eq!(
        incident.reason,
        IncidentLedgerReason::RuntimeCertificationGateFailed
    );
    assert_eq!(
        incident.response_class,
        dcq::incident::FailureResponseClass::DegradeClosedContinue
    );
    assert_eq!(
        incident.closed_authority,
        dcq::incident::ClosedAuthority::CertifiedClaim
    );
    assert_eq!(
        incident.continuity_action,
        dcq::incident::ContinuityAction::ContinueRetryRecovery
    );
    assert_eq!(
        incident.claim_impact,
        dcq::incident::ClaimImpact::CertifiedClaimClosed
    );
    assert!(incident
        .detail
        .contains("runtime_drift_tuning_precheck_cert_gate_certified_claim_closed"));
    assert!(incident.detail.contains("NOT_CERTIFIED_CONFIG_OVERRIDE"));
}
