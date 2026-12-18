use dcq::{
    evaluate_scheduler_mode, scheduler_psi_threshold_exceeded, scheduler_signal_blind,
    select_scheduler_maintenance_role, SchedulerDecisionRing, SchedulerDecisionTrace,
    SchedulerMaintenanceInput, SchedulerMaintenanceRequests, SchedulerMaintenanceRole,
    SchedulerMode, SchedulerSignals, SchedulerThresholds,
};

fn scheduler_trace_event(
    ts_ns: u64,
    mode: SchedulerMode,
    reason: &'static str,
) -> SchedulerDecisionTrace {
    SchedulerDecisionTrace {
        ts_ns,
        mode,
        reason,
        previous_mode: None,
        mode_transition: false,
        selected_maintenance_role: None,
        input_cpu_pressure_some_avg10_bps: None,
        input_cpu_pressure_full_avg10_bps: None,
        input_io_pressure_some_avg10_bps: None,
        input_io_pressure_full_avg10_bps: None,
        input_cpu_throttle_ratio_bps: None,
        input_steal_ratio_bps: None,
        input_cpu_signals_unavailable: false,
        input_scheduler_signal_blind: false,
        input_dirty_headroom_bytes: 0,
        output_commit_max_delay_us_resolved: 0,
        output_commit_max_records_resolved: 0,
        output_max_uncommitted_bytes_resolved: 0,
        output_durability_max_delay_us_resolved: 0,
        output_writeback_max_bytes_per_sec_effective: 0,
        output_oscillation_mode: false,
        output_pause_admissions: false,
    }
}

#[test]
fn scheduler_mode_thresholds_expected() {
    let thresholds = SchedulerThresholds {
        cpu_pressure_some_avg10_threshold: 0.5,
        cpu_pressure_full_avg10_threshold: 0.2,
        io_pressure_some_avg10_threshold: 0.5,
        io_pressure_full_avg10_threshold: 0.2,
        cpu_throttle_ratio_full_threshold: 0.1,
        steal_ratio_threshold: 0.1,
        dirty_headroom_min_bytes: 1024,
        p99_commit_latency_us_max: Some(5_000),
        lag_high_records: Some(10_000),
    };
    let normal = evaluate_scheduler_mode(
        false,
        thresholds,
        SchedulerSignals {
            cpu_pressure_some_avg10: Some(0.1),
            cpu_pressure_full_avg10: Some(0.0),
            io_pressure_some_avg10: Some(0.1),
            io_pressure_full_avg10: Some(0.0),
            cpu_throttle_ratio: Some(0.0),
            steal_ratio: Some(0.0),
            dirty_headroom_bytes: 2048,
            barrier_duration_p95_us: None,
            barrier_duration_p99_us: None,
            tailer_lag_records: None,

            scheduler_gap_us: None,

            wake_to_run_p99_us: None,
        },
    )
    .expect("normal");
    assert_eq!(normal, SchedulerMode::Normal);

    let degraded = evaluate_scheduler_mode(
        false,
        thresholds,
        SchedulerSignals {
            cpu_pressure_some_avg10: Some(0.6),
            cpu_pressure_full_avg10: Some(0.0),
            io_pressure_some_avg10: Some(0.1),
            io_pressure_full_avg10: Some(0.0),
            cpu_throttle_ratio: Some(0.0),
            steal_ratio: Some(0.0),
            dirty_headroom_bytes: 2048,
            barrier_duration_p95_us: None,
            barrier_duration_p99_us: None,
            tailer_lag_records: None,

            scheduler_gap_us: None,

            wake_to_run_p99_us: None,
        },
    )
    .expect("degraded");
    assert_eq!(degraded, SchedulerMode::Degraded);
}

#[test]
fn scheduler_mode_recovery_thresholds_expected() {
    let thresholds = SchedulerThresholds {
        cpu_pressure_some_avg10_threshold: 0.5,
        cpu_pressure_full_avg10_threshold: 0.2,
        io_pressure_some_avg10_threshold: 0.5,
        io_pressure_full_avg10_threshold: 0.2,
        cpu_throttle_ratio_full_threshold: 0.1,
        steal_ratio_threshold: 0.1,
        dirty_headroom_min_bytes: 1024,
        p99_commit_latency_us_max: Some(500),
        lag_high_records: Some(100),
    };
    let mode = evaluate_scheduler_mode(
        false,
        thresholds,
        SchedulerSignals {
            cpu_pressure_some_avg10: Some(0.1),
            cpu_pressure_full_avg10: Some(0.0),
            io_pressure_some_avg10: Some(0.0),
            io_pressure_full_avg10: Some(0.0),
            cpu_throttle_ratio: Some(0.0),
            steal_ratio: Some(0.0),
            dirty_headroom_bytes: 2048,
            barrier_duration_p95_us: Some(400),
            barrier_duration_p99_us: Some(750),
            tailer_lag_records: Some(0),

            scheduler_gap_us: None,

            wake_to_run_p99_us: None,
        },
    )
    .expect("recovery mode");
    assert_eq!(mode, SchedulerMode::Recovery);
}

#[test]
fn scheduler_certified_signal_gate_expected() {
    let thresholds = SchedulerThresholds {
        cpu_pressure_some_avg10_threshold: 0.5,
        cpu_pressure_full_avg10_threshold: 0.2,
        io_pressure_some_avg10_threshold: 0.5,
        io_pressure_full_avg10_threshold: 0.2,
        cpu_throttle_ratio_full_threshold: 0.1,
        steal_ratio_threshold: 0.1,
        dirty_headroom_min_bytes: 0,
        p99_commit_latency_us_max: Some(5_000),
        lag_high_records: Some(10_000),
    };
    let mode = evaluate_scheduler_mode(
        true,
        thresholds,
        SchedulerSignals {
            cpu_pressure_some_avg10: None,
            cpu_pressure_full_avg10: None,
            io_pressure_some_avg10: None,
            io_pressure_full_avg10: None,
            cpu_throttle_ratio: None,
            steal_ratio: None,
            dirty_headroom_bytes: 0,
            barrier_duration_p95_us: None,
            barrier_duration_p99_us: None,
            tailer_lag_records: None,

            scheduler_gap_us: None,

            wake_to_run_p99_us: None,
        },
    )
    .expect("both PSI and cgroup CPU unavailable may degrade in certified shared-vCPU mode");
    assert_eq!(mode, SchedulerMode::Degraded);
}

#[test]
fn scheduler_certified_partial_signal_availability_fail_closed_expected() {
    let thresholds = SchedulerThresholds {
        cpu_pressure_some_avg10_threshold: 0.5,
        cpu_pressure_full_avg10_threshold: 0.2,
        io_pressure_some_avg10_threshold: 0.5,
        io_pressure_full_avg10_threshold: 0.2,
        cpu_throttle_ratio_full_threshold: 0.1,
        steal_ratio_threshold: 0.1,
        dirty_headroom_min_bytes: 0,
        p99_commit_latency_us_max: Some(5_000),
        lag_high_records: Some(10_000),
    };
    let err = evaluate_scheduler_mode(
        true,
        thresholds,
        SchedulerSignals {
            cpu_pressure_some_avg10: Some(0.1),
            cpu_pressure_full_avg10: Some(0.0),
            io_pressure_some_avg10: Some(0.0),
            io_pressure_full_avg10: Some(0.0),
            cpu_throttle_ratio: None,
            steal_ratio: None,
            dirty_headroom_bytes: 0,
            barrier_duration_p95_us: None,
            barrier_duration_p99_us: None,
            tailer_lag_records: None,

            scheduler_gap_us: None,

            wake_to_run_p99_us: None,
        },
    )
    .expect_err("partial signal availability must fail closed in certified shared-vCPU mode");
    assert!(matches!(err, dcq::DcqError::FailClosed(_)));
}

#[test]
fn scheduler_decision_ring_overwrite_expected() {
    let mut ring = SchedulerDecisionRing::new(2).expect("ring");
    ring.push(scheduler_trace_event(1, SchedulerMode::Normal, "a"));
    ring.push(scheduler_trace_event(2, SchedulerMode::Degraded, "b"));
    ring.push(scheduler_trace_event(3, SchedulerMode::Normal, "c"));
    let snapshot = ring.snapshot();
    assert_eq!(snapshot.len(), 2);
    assert_eq!(snapshot[0].ts_ns, 2);
    assert_eq!(snapshot[1].ts_ns, 3);
    assert_eq!(ring.latest().map(|event| event.reason), Some("c"));
}

#[test]
fn scheduler_decision_trace_reason_static_through_snapshot_expected() {
    let mut ring = SchedulerDecisionRing::new(2).expect("ring");
    ring.push(scheduler_trace_event(
        1,
        SchedulerMode::Normal,
        "drift_normal",
    ));
    ring.push(scheduler_trace_event(
        2,
        SchedulerMode::Degraded,
        "drift_degraded",
    ));

    let latest = ring.latest().expect("latest event");
    let snapshot = ring.snapshot();
    let snap_last = snapshot.last().expect("snapshot event");

    let _: &'static str = latest.reason;
    let _: &'static str = snap_last.reason;
    assert!(std::ptr::eq(
        latest.reason.as_ptr(),
        snap_last.reason.as_ptr()
    ));
}

#[test]
fn scheduler_maintenance_priority_order_expected() {
    let role = select_scheduler_maintenance_role(SchedulerMaintenanceInput {
        cpu_signals_unavailable: false,
        scheduler_signal_blind: false,
        psi_threshold_exceeded: false,
        requests: SchedulerMaintenanceRequests {
            disk_budget_emergency: false,
            scrubber_deadline: false,
            pruning_headroom: true,
            cache_eviction_behind_downstream_ack: true,
            manifest_maintenance: true,
        },
    });
    assert_eq!(role, Some(SchedulerMaintenanceRole::PruningHeadroom));

    let role = select_scheduler_maintenance_role(SchedulerMaintenanceInput {
        cpu_signals_unavailable: false,
        scheduler_signal_blind: false,
        psi_threshold_exceeded: false,
        requests: SchedulerMaintenanceRequests {
            disk_budget_emergency: true,
            scrubber_deadline: true,
            pruning_headroom: true,
            cache_eviction_behind_downstream_ack: true,
            manifest_maintenance: true,
        },
    });
    assert_eq!(role, Some(SchedulerMaintenanceRole::DiskBudgetEmergency));
}

#[test]
fn scheduler_maintenance_yield_mode_expected() {
    let role = select_scheduler_maintenance_role(SchedulerMaintenanceInput {
        cpu_signals_unavailable: false,
        scheduler_signal_blind: true,
        psi_threshold_exceeded: false,
        requests: SchedulerMaintenanceRequests {
            disk_budget_emergency: false,
            scrubber_deadline: false,
            pruning_headroom: true,
            cache_eviction_behind_downstream_ack: true,
            manifest_maintenance: true,
        },
    });
    assert_eq!(role, None);

    let role = select_scheduler_maintenance_role(SchedulerMaintenanceInput {
        cpu_signals_unavailable: false,
        scheduler_signal_blind: false,
        psi_threshold_exceeded: true,
        requests: SchedulerMaintenanceRequests {
            disk_budget_emergency: false,
            scrubber_deadline: true,
            pruning_headroom: true,
            cache_eviction_behind_downstream_ack: true,
            manifest_maintenance: true,
        },
    });
    assert_eq!(role, Some(SchedulerMaintenanceRole::ScrubberDeadline));

    let role = select_scheduler_maintenance_role(SchedulerMaintenanceInput {
        cpu_signals_unavailable: true,
        scheduler_signal_blind: true,
        psi_threshold_exceeded: true,
        requests: SchedulerMaintenanceRequests {
            disk_budget_emergency: true,
            scrubber_deadline: false,
            pruning_headroom: false,
            cache_eviction_behind_downstream_ack: false,
            manifest_maintenance: false,
        },
    });
    assert_eq!(role, Some(SchedulerMaintenanceRole::DiskBudgetEmergency));
}

#[test]
fn scheduler_signal_blind_and_psi_threshold_helpers_expected() {
    let thresholds = SchedulerThresholds {
        cpu_pressure_some_avg10_threshold: 0.5,
        cpu_pressure_full_avg10_threshold: 0.2,
        io_pressure_some_avg10_threshold: 0.5,
        io_pressure_full_avg10_threshold: 0.2,
        cpu_throttle_ratio_full_threshold: 0.1,
        steal_ratio_threshold: 0.1,
        dirty_headroom_min_bytes: 0,
        p99_commit_latency_us_max: Some(5_000),
        lag_high_records: Some(10_000),
    };
    let signals = SchedulerSignals {
        cpu_pressure_some_avg10: Some(0.0),
        cpu_pressure_full_avg10: Some(0.0),
        io_pressure_some_avg10: Some(0.0),
        io_pressure_full_avg10: Some(0.0),
        cpu_throttle_ratio: None,
        steal_ratio: Some(0.0),
        dirty_headroom_bytes: 0,
        barrier_duration_p95_us: None,
        barrier_duration_p99_us: None,
        tailer_lag_records: None,

        scheduler_gap_us: None,

        wake_to_run_p99_us: None,
    };
    assert!(scheduler_signal_blind(signals));
    let complete = SchedulerSignals {
        cpu_throttle_ratio: Some(0.0),
        ..signals
    };
    assert!(!scheduler_signal_blind(complete));
    let missing_steal = SchedulerSignals {
        steal_ratio: None,
        ..complete
    };
    assert!(scheduler_signal_blind(missing_steal));
    assert_eq!(
        evaluate_scheduler_mode(false, thresholds, missing_steal).unwrap(),
        SchedulerMode::Normal
    );
    let zero_threshold = SchedulerThresholds {
        steal_ratio_threshold: 0.0,
        ..thresholds
    };
    assert_eq!(
        evaluate_scheduler_mode(false, zero_threshold, missing_steal).unwrap(),
        SchedulerMode::Normal
    );
    assert_eq!(
        evaluate_scheduler_mode(false, zero_threshold, complete).unwrap(),
        SchedulerMode::Degraded
    );

    let psi_exceeded = scheduler_psi_threshold_exceeded(
        thresholds,
        SchedulerSignals {
            cpu_pressure_some_avg10: Some(0.6),
            cpu_pressure_full_avg10: Some(0.0),
            io_pressure_some_avg10: Some(0.0),
            io_pressure_full_avg10: Some(0.0),
            cpu_throttle_ratio: Some(0.0),
            steal_ratio: Some(0.0),
            dirty_headroom_bytes: 0,
            barrier_duration_p95_us: None,
            barrier_duration_p99_us: None,
            tailer_lag_records: None,

            scheduler_gap_us: None,

            wake_to_run_p99_us: None,
        },
    );
    assert!(psi_exceeded);
}
