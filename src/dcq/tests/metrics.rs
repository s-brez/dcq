use dcq::{
    append_ceiling_gap_bundle_v2_jsonl, append_vm_writeback_ts_jsonl, partition_metric_label_hash,
    readiness_headroom_bytes_equivalent, required_cert_metric_families,
    required_ingest_metric_families, validate_required_metric_family_catalog, CeilingGapSampleV2,
    ColdMetricsRegistry, DcqKind, MetricType, VmWritebackSample,
};

#[test]
fn cold_metrics_registry_counter_gauge_hist_expected() {
    let registry = ColdMetricsRegistry::new();
    registry.inc_counter("c", 1).expect("inc1");
    registry.inc_counter("c", 2).expect("inc2");
    registry.set_gauge("g", 10).expect("set");
    registry.record_histogram("h", 100).expect("hist");
    assert_eq!(registry.counter_value("c").expect("counter"), 3);
    assert_eq!(registry.gauge_value("g").expect("gauge"), 10);
    assert_eq!(registry.histogram_count("h").expect("hist count"), 1);
}

#[test]
fn partition_hash_label_and_headroom_expected() {
    let label = partition_metric_label_hash(
        "node-1",
        DcqKind::Candidate,
        "md.EXAMPLE.market",
        "mv2-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        "nv2-bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
    );
    assert!(!label.is_empty());
    assert!(label
        .chars()
        .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit()));
    assert_eq!(
        readiness_headroom_bytes_equivalent(1000, 20, 40),
        800 // min(1000, 20*40)
    );
}

#[test]
fn required_cert_metric_families_present_expected() {
    let required = required_cert_metric_families();
    assert!(required.len() >= 50);
    assert!(required.contains(&(
        "dcq_cert_state{cert_state=\"certified|degraded|non_certified\"}",
        MetricType::Gauge
    )));
    assert!(required.contains(&(
        "dcq_cert_state_reasons_total{reason=...}",
        MetricType::Counter
    )));
    assert!(required.contains(&("dcq_cert_claims_allowed", MetricType::Gauge)));
    assert!(required.contains(&("dcq_append_sched_run_delay_ns_total", MetricType::Counter)));
    assert!(required.contains(&("dcq_cpu_steal_ratio", MetricType::Gauge)));
    assert!(required.contains(&("dcq_barrier_syscalls_total", MetricType::Counter)));
    assert!(required.contains(&("dcq_sqpoll_idle_ratio", MetricType::Gauge)));
    assert!(required.contains(&(
        "dcq_writeback_lag_bytes_at_barrier_issue",
        MetricType::Gauge
    )));
    assert!(required.contains(&("dcq_barrier_duration_us", MetricType::Histogram)));
    assert!(required.contains(&("dcq_recovery_time_us", MetricType::Histogram)));
    assert!(required.contains(&("dcq_recovery_hint_conflicts_total", MetricType::Counter)));
    assert!(required.contains(&("dcq_recovery_hints_degraded_total", MetricType::Counter)));
    assert!(required.contains(&(
        "dcq_transport_capability_mismatch_total{reason=...}",
        MetricType::Counter
    )));
}

#[test]
fn required_ingest_metric_families_present_expected() {
    let required = required_ingest_metric_families();
    assert!(required.contains(&(
        "fastqueue_overwrite_events_total{consumer=\"dcq\"}",
        MetricType::Counter
    )));
    assert!(required.contains(&(
        "fastqueue_consumer_lag_bytes{consumer=\"dcq\"}",
        MetricType::Gauge
    )));
    assert!(required.contains(&(
        "fastqueue_consumer_overwrite_lag_bytes{consumer=\"dcq\"}",
        MetricType::Gauge
    )));
    assert!(required.contains(&("fastqueue_overwritten_bytes_total", MetricType::Counter)));
    assert!(required.contains(&(
        "dcq_ingest_contract_violations_total{mode=\"bp\"}",
        MetricType::Counter
    )));
}

#[test]
fn required_metric_family_catalog_runtime_validation_expected() {
    validate_required_metric_family_catalog().expect("required metric family catalog valid");
}

#[test]
fn ceiling_gap_and_vm_writeback_jsonl_emit_expected() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let ceiling_path = tmp.path().join("ceiling_gap_bundle_v2.jsonl");
    let vm_path = tmp.path().join("vm_writeback_ts.jsonl");
    let ceiling = CeilingGapSampleV2 {
        ts_ns: 1,
        partition_hash: "abc123".to_string(),
        commit_latency_p50_us: 10.0,
        commit_latency_p99_us: 20.0,
        commit_latency_p99_9_us: 30.0,
        commit_latency_p99_99_us: 40.0,
        dcq_cpu_steal_ratio: Some(0.01),
        dcq_cpu_throttle_ratio: Some(0.02),
        l_cc_p99_ns: Some(100.0),
        ratio_commit_rc99: 1.0,
        flush_floor_p99_us: 5.0,
        writeback_lag_bytes_at_barrier_issue_p99: 0.0,
        append_minor_faults_delta: 0.0,
        cert_state: "certified".to_string(),
        dcq_cpu_signals_unavailable: true,
        dcq_cert_claims_allowed: true,
        ceiling_gap_class: "io_bound".to_string(),
        offered_rate_bytes_per_sec: 10_000,
        achieved_rate_bytes_per_sec: 9_000,
        gap_bytes_per_sec: 1_000,
        cpu_signals_unavailable: true,
        scheduler_signal_blind: true,
    };
    append_ceiling_gap_bundle_v2_jsonl(&ceiling_path, &ceiling).expect("append ceiling");
    let vm = VmWritebackSample {
        ts_ns: 2,
        dirty_bytes: 1_024,
        writeback_bytes: 512,
        throttle_ratio_bps: Some(120),
        cpu_signals_unavailable: true,
        scheduler_signal_blind: true,
    };
    append_vm_writeback_ts_jsonl(&vm_path, &vm).expect("append vm");

    let ceiling_data = std::fs::read_to_string(&ceiling_path).expect("read ceiling");
    assert!(ceiling_data.contains("\"ceiling_gap_class\":\"io_bound\""));
    assert!(ceiling_data.contains("\"cpu_signals_unavailable\":true"));
    let vm_data = std::fs::read_to_string(&vm_path).expect("read vm");
    assert!(vm_data.contains("\"dirty_bytes\":1024"));
    assert!(vm_data.contains("\"scheduler_signal_blind\":true"));
}

#[test]
fn ceiling_gap_sample_gap_validation_expected() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let path = tmp.path().join("ceiling_gap_bundle_v2.jsonl");
    let invalid = CeilingGapSampleV2 {
        ts_ns: 1,
        partition_hash: "abc123".to_string(),
        commit_latency_p50_us: 10.0,
        commit_latency_p99_us: 20.0,
        commit_latency_p99_9_us: 30.0,
        commit_latency_p99_99_us: 40.0,
        dcq_cpu_steal_ratio: None,
        dcq_cpu_throttle_ratio: None,
        l_cc_p99_ns: None,
        ratio_commit_rc99: 1.0,
        flush_floor_p99_us: 5.0,
        writeback_lag_bytes_at_barrier_issue_p99: 0.0,
        append_minor_faults_delta: 0.0,
        cert_state: "certified".to_string(),
        dcq_cpu_signals_unavailable: false,
        dcq_cert_claims_allowed: true,
        ceiling_gap_class: "io_bound".to_string(),
        offered_rate_bytes_per_sec: 10_000,
        achieved_rate_bytes_per_sec: 9_000,
        gap_bytes_per_sec: 999,
        cpu_signals_unavailable: false,
        scheduler_signal_blind: false,
    };
    assert!(append_ceiling_gap_bundle_v2_jsonl(&path, &invalid).is_err());
}
