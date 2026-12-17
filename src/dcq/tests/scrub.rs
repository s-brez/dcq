use dcq::{
    append_scrub_ledger_entry, apply_background_io_cgroup_policy,
    apply_background_io_cgroup_policy_outcome, decide_scrub_ioprio, decide_scrub_startup,
    evaluate_background_io_token_bucket, evaluate_scrub_backlog, read_scrub_ledger,
    run_scrub_ioprio_runtime_gate, validate_scrub_startup, BackgroundIoCgroupLane,
    BackgroundIoCgroupPolicy, BackgroundIoTokenBucketInput, BackgroundIoTokenBucketPolicy,
    BackgroundIoTokenBucketState, BackgroundIoWorkCost, ScrubBacklogInput, ScrubConfig,
    ScrubIoPriorityClass, ScrubIoPriorityDecision, ScrubIoPriorityRuntimeInput, ScrubLedgerEntry,
    ScrubStartupDecision, ScrubStartupPolicyInput,
};

#[test]
fn scrub_startup_feasibility_enforced_expected() {
    validate_scrub_startup(ScrubConfig {
        scrub_budget_bytes_per_sec: 100,
        sealed_bytes_per_sec: 90,
        scrub_startup_catchup: false,
        scrub_lag_hard_stop_timeout_s: None,
    })
    .expect("feasible");
    assert!(validate_scrub_startup(ScrubConfig {
        scrub_budget_bytes_per_sec: 100,
        sealed_bytes_per_sec: 101,
        scrub_startup_catchup: false,
        scrub_lag_hard_stop_timeout_s: None,
    })
    .is_err());
    validate_scrub_startup(ScrubConfig {
        scrub_budget_bytes_per_sec: 200,
        sealed_bytes_per_sec: 100,
        scrub_startup_catchup: true,
        scrub_lag_hard_stop_timeout_s: None,
    })
    .expect("catchup flag is valid when other constraints hold");
    assert!(validate_scrub_startup(ScrubConfig {
        scrub_budget_bytes_per_sec: 200,
        sealed_bytes_per_sec: 100,
        scrub_startup_catchup: false,
        scrub_lag_hard_stop_timeout_s: Some(0),
    })
    .is_err());
}

#[test]
fn scrub_ledger_roundtrip_expected() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let path = tmp.path().join("scrub_ledger.log");
    append_scrub_ledger_entry(
        &path,
        ScrubLedgerEntry {
            segment_id: 1,
            segment_gen: 2,
            bytes_committed: 3,
            scrub_completed_ns: 4,
        },
    )
    .expect("append1");
    append_scrub_ledger_entry(
        &path,
        ScrubLedgerEntry {
            segment_id: 5,
            segment_gen: 6,
            bytes_committed: 7,
            scrub_completed_ns: 8,
        },
    )
    .expect("append2");
    let entries = read_scrub_ledger(&path).expect("read");
    assert_eq!(
        entries,
        vec![
            ScrubLedgerEntry {
                segment_id: 1,
                segment_gen: 2,
                bytes_committed: 3,
                scrub_completed_ns: 4
            },
            ScrubLedgerEntry {
                segment_id: 5,
                segment_gen: 6,
                bytes_committed: 7,
                scrub_completed_ns: 8
            },
        ]
    );
}

#[test]
fn scrub_backlog_timeout_policy_expected() {
    let decision = evaluate_scrub_backlog(ScrubBacklogInput {
        scrub_backlog_bytes: 2_000,
        scrub_budget_bytes_per_sec: 200,
        sealed_bytes_per_sec: 100,
        scrub_lag_hard_stop_timeout_s: Some(30),
    })
    .expect("decision");
    assert!(decision.backlog_recoverable);
    assert!(!decision.hard_stop_required);
    assert_eq!(decision.projected_catchup_s, Some(20));

    let hard_stop = evaluate_scrub_backlog(ScrubBacklogInput {
        scrub_backlog_bytes: 5_000,
        scrub_budget_bytes_per_sec: 200,
        sealed_bytes_per_sec: 100,
        scrub_lag_hard_stop_timeout_s: Some(30),
    })
    .expect("decision");
    assert!(hard_stop.hard_stop_required);

    let infeasible = evaluate_scrub_backlog(ScrubBacklogInput {
        scrub_backlog_bytes: 5_000,
        scrub_budget_bytes_per_sec: 100,
        sealed_bytes_per_sec: 100,
        scrub_lag_hard_stop_timeout_s: Some(30),
    })
    .expect("decision");
    assert!(!infeasible.backlog_recoverable);
    assert!(infeasible.hard_stop_required);
}

#[test]
fn scrub_ioprio_escalation_policy_expected() {
    assert_eq!(
        decide_scrub_ioprio(false, false),
        ScrubIoPriorityDecision::KeepIdle
    );
    assert_eq!(
        decide_scrub_ioprio(false, true),
        ScrubIoPriorityDecision::EscalateBestEffortBurst
    );
    assert_eq!(
        decide_scrub_ioprio(true, true),
        ScrubIoPriorityDecision::HardStop
    );
}

#[test]
fn scrub_runtime_ioprio_gate_expected() {
    let err = run_scrub_ioprio_runtime_gate(ScrubIoPriorityRuntimeInput {
        enforce_idle_ioprio: true,
        ioprio_set_attempted: false,
        requested_ioprio_class: ScrubIoPriorityClass::Idle,
        ioprio_set_errno: None,
        shared_vcpu: false,
        scrub_max_interval_would_be_missed: false,
    })
    .expect_err("must attempt ioprio_set when idle enforcement is enabled");
    assert!(err.to_string().contains("fail-closed"));

    let decision = run_scrub_ioprio_runtime_gate(ScrubIoPriorityRuntimeInput {
        enforce_idle_ioprio: true,
        ioprio_set_attempted: true,
        requested_ioprio_class: ScrubIoPriorityClass::Idle,
        ioprio_set_errno: Some(1),
        shared_vcpu: true,
        scrub_max_interval_would_be_missed: true,
    })
    .expect("runtime gate");
    assert_eq!(decision.policy_decision, ScrubIoPriorityDecision::HardStop);
    assert!(decision.degraded_best_effort);
}

#[test]
fn scrub_startup_policy_decisions_expected() {
    assert_eq!(
        decide_scrub_startup(ScrubStartupPolicyInput {
            startup_feasible: true,
            scrub_startup_catchup: false,
            certified: false,
            intake_halted: false,
        }),
        ScrubStartupDecision::Run
    );
    assert_eq!(
        decide_scrub_startup(ScrubStartupPolicyInput {
            startup_feasible: false,
            scrub_startup_catchup: false,
            certified: false,
            intake_halted: false,
        }),
        ScrubStartupDecision::HardStop
    );
    assert_eq!(
        decide_scrub_startup(ScrubStartupPolicyInput {
            startup_feasible: false,
            scrub_startup_catchup: true,
            certified: true,
            intake_halted: true,
        }),
        ScrubStartupDecision::HardStop
    );
    assert_eq!(
        decide_scrub_startup(ScrubStartupPolicyInput {
            startup_feasible: false,
            scrub_startup_catchup: true,
            certified: false,
            intake_halted: true,
        }),
        ScrubStartupDecision::PauseScrubInfeasible
    );
    assert_eq!(
        decide_scrub_startup(ScrubStartupPolicyInput {
            startup_feasible: false,
            scrub_startup_catchup: true,
            certified: false,
            intake_halted: false,
        }),
        ScrubStartupDecision::HardStop
    );
}

#[test]
fn background_io_cgroup_apply_expected() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let cgroup_path = tmp.path().join("bg");
    std::fs::create_dir_all(&cgroup_path).expect("create cgroup dir");
    let cgroup_threads = cgroup_path.join("cgroup.threads");
    let io_max = cgroup_path.join("io.max");
    std::fs::write(&cgroup_threads, "").expect("seed cgroup.threads");
    std::fs::write(&io_max, "").expect("seed io.max");

    let outcome = apply_background_io_cgroup_policy(
        &BackgroundIoCgroupPolicy {
            enabled: true,
            cgroup_path: cgroup_path.clone(),
            read_max_bytes_per_sec: 1000,
            write_max_bytes_per_sec: 2000,
        },
        true,
        BackgroundIoCgroupLane::BackgroundAgent,
        42,
    );
    if !cfg!(target_os = "linux") {
        assert!(matches!(
            outcome,
            Err(dcq::DcqError::FailClosed(
                "background IO cgroup policy is Linux-only in this runtime"
            ))
        ));
        assert!(std::fs::read(cgroup_threads).unwrap().is_empty());
        assert!(std::fs::read(io_max).unwrap().is_empty());
        return;
    }
    let applied = outcome.expect("apply");
    assert!(applied);

    let threads_contents = std::fs::read_to_string(cgroup_threads).expect("read cgroup.threads");
    assert_eq!(threads_contents.trim(), "42");
    let io_max_contents = std::fs::read_to_string(io_max).expect("read io.max");
    assert_eq!(io_max_contents.trim(), "default rbps=1000 wbps=2000");
}

#[test]
fn background_io_cgroup_missing_caps_non_certified_degrades_expected() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let cgroup_path = tmp.path().join("bg");
    std::fs::create_dir_all(&cgroup_path).expect("create cgroup dir");
    std::fs::write(cgroup_path.join("cgroup.threads"), "").expect("seed cgroup.threads");
    let outcome = apply_background_io_cgroup_policy_outcome(
        &BackgroundIoCgroupPolicy {
            enabled: true,
            cgroup_path,
            read_max_bytes_per_sec: 0,
            write_max_bytes_per_sec: 0,
        },
        false,
        BackgroundIoCgroupLane::BackgroundAgent,
        42,
    )
    .expect("degrade");
    assert!(!outcome.applied);
    assert!(outcome.unavailable);
}

#[test]
fn background_io_cgroup_missing_caps_certified_fail_closed_expected() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let cgroup_path = tmp.path().join("bg");
    std::fs::create_dir_all(&cgroup_path).expect("create cgroup dir");
    let err = apply_background_io_cgroup_policy(
        &BackgroundIoCgroupPolicy {
            enabled: true,
            cgroup_path,
            read_max_bytes_per_sec: 0,
            write_max_bytes_per_sec: 0,
        },
        true,
        BackgroundIoCgroupLane::BackgroundAgent,
        42,
    )
    .expect_err("certified missing io.max must fail closed");
    assert!(matches!(err, dcq::DcqError::FailClosed(_)));
}

#[test]
fn background_io_cgroup_non_background_lane_rejected_expected() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let cgroup_path = tmp.path().join("bg");
    std::fs::create_dir_all(&cgroup_path).expect("create cgroup dir");
    std::fs::write(cgroup_path.join("cgroup.threads"), "").expect("seed cgroup.threads");
    std::fs::write(cgroup_path.join("io.max"), "").expect("seed io.max");

    let err = apply_background_io_cgroup_policy(
        &BackgroundIoCgroupPolicy {
            enabled: true,
            cgroup_path,
            read_max_bytes_per_sec: 1000,
            write_max_bytes_per_sec: 2000,
        },
        true,
        BackgroundIoCgroupLane::WriterAppend,
        42,
    )
    .expect_err("writer lane must not join background IO cgroup");
    assert!(matches!(err, dcq::DcqError::FailClosed(_)));
}

#[test]
fn background_io_token_bucket_throttle_and_defer_expected() {
    let decision = evaluate_background_io_token_bucket(BackgroundIoTokenBucketInput {
        policy: BackgroundIoTokenBucketPolicy {
            read_budget_bytes_per_sec: 100,
            syscall_budget_per_sec: 10,
            throttle_factor_some: 0.5,
        },
        state: BackgroundIoTokenBucketState::default(),
        now_seconds: 10,
        cpu_pressure_exceeded: true,
        io_pressure_exceeded: false,
        work_cost: BackgroundIoWorkCost {
            read_bytes: 60,
            syscalls: 4,
            bypass_token_buckets: false,
        },
    })
    .expect("bucket decision");
    assert!(!decision.allow_work);
    assert!(decision.deferred_by_budget);
    assert_eq!(decision.effective_read_budget_bytes_per_sec, 50);
    assert_eq!(decision.effective_syscall_budget_per_sec, 5);
}

#[test]
fn background_io_token_bucket_disk_emergency_bypass_expected() {
    let decision = evaluate_background_io_token_bucket(BackgroundIoTokenBucketInput {
        policy: BackgroundIoTokenBucketPolicy {
            read_budget_bytes_per_sec: 100,
            syscall_budget_per_sec: 10,
            throttle_factor_some: 0.5,
        },
        state: BackgroundIoTokenBucketState::default(),
        now_seconds: 10,
        cpu_pressure_exceeded: true,
        io_pressure_exceeded: true,
        work_cost: BackgroundIoWorkCost {
            read_bytes: 1_000_000,
            syscalls: 1_000_000,
            bypass_token_buckets: true,
        },
    })
    .expect("bucket decision");
    assert!(decision.allow_work);
    assert!(!decision.deferred_by_budget);
}
