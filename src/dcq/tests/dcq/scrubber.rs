use dcq::{
    apply_background_io_cgroup_policy, decide_scrub_ioprio, decide_scrub_startup,
    evaluate_background_io_token_bucket, evaluate_scrub_backlog, run_scrub_ioprio_runtime_gate,
    validate_scrub_startup, BackgroundIoCgroupLane, BackgroundIoCgroupPolicy,
    BackgroundIoTokenBucketInput, BackgroundIoTokenBucketPolicy, BackgroundIoTokenBucketState,
    BackgroundIoWorkCost, ScrubBacklogInput, ScrubConfig, ScrubIoPriorityClass,
    ScrubIoPriorityDecision, ScrubIoPriorityRuntimeInput, ScrubStartupDecision,
    ScrubStartupPolicyInput,
};

#[test]
fn scrub_startup_catchup_config_valid() {
    validate_scrub_startup(ScrubConfig {
        scrub_budget_bytes_per_sec: 200,
        sealed_bytes_per_sec: 100,
        scrub_startup_catchup: true,
        scrub_lag_hard_stop_timeout_s: None,
    })
    .expect("catchup config should be accepted");
}

#[test]
fn scrub_startup_catchup_policy_paths() {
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
            certified: true,
            intake_halted: true,
        }),
        ScrubStartupDecision::HardStop
    );
}

#[test]
fn scrub_backlog_timeout_hard_stop() {
    let decision = evaluate_scrub_backlog(ScrubBacklogInput {
        scrub_backlog_bytes: 100_000,
        scrub_budget_bytes_per_sec: 2_000,
        sealed_bytes_per_sec: 1_000,
        scrub_lag_hard_stop_timeout_s: Some(10),
    })
    .expect("decision");
    assert!(decision.hard_stop_required);
}

#[test]
fn scrub_ioprio_shared_vcpu_never_escalates() {
    assert_eq!(
        decide_scrub_ioprio(true, true),
        ScrubIoPriorityDecision::HardStop
    );
}

#[test]
fn scrub_runtime_ioprio_gate_requires_idle_attempt_expected() {
    let missing_attempt = run_scrub_ioprio_runtime_gate(ScrubIoPriorityRuntimeInput {
        enforce_idle_ioprio: true,
        ioprio_set_attempted: false,
        requested_ioprio_class: ScrubIoPriorityClass::Idle,
        ioprio_set_errno: None,
        shared_vcpu: false,
        scrub_max_interval_would_be_missed: false,
    })
    .expect_err("idle ioprio policy must require an ioprio_set attempt");
    assert!(missing_attempt.to_string().contains("fail-closed"));

    let non_idle = run_scrub_ioprio_runtime_gate(ScrubIoPriorityRuntimeInput {
        enforce_idle_ioprio: true,
        ioprio_set_attempted: true,
        requested_ioprio_class: ScrubIoPriorityClass::BestEffort,
        ioprio_set_errno: None,
        shared_vcpu: false,
        scrub_max_interval_would_be_missed: false,
    })
    .expect_err("idle ioprio policy must reject non-idle class");
    assert!(non_idle.to_string().contains("fail-closed"));

    let decision = run_scrub_ioprio_runtime_gate(ScrubIoPriorityRuntimeInput {
        enforce_idle_ioprio: true,
        ioprio_set_attempted: true,
        requested_ioprio_class: ScrubIoPriorityClass::Idle,
        ioprio_set_errno: Some(1),
        shared_vcpu: false,
        scrub_max_interval_would_be_missed: false,
    })
    .expect("runtime scrub ioprio gate");
    assert_eq!(decision.policy_decision, ScrubIoPriorityDecision::KeepIdle);
    assert!(decision.degraded_best_effort);
}

#[test]
fn background_io_token_budget_defer_expected() {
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
    .expect("token decision");
    assert!(!decision.allow_work);
    assert!(decision.deferred_by_budget);
}

#[test]
fn background_io_cgroup_non_certified_degrade_expected() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let cgroup_path = tmp.path().join("bg");
    std::fs::create_dir_all(&cgroup_path).expect("create cgroup dir");
    std::fs::write(cgroup_path.join("cgroup.threads"), "").expect("seed cgroup.threads");
    let degraded = apply_background_io_cgroup_policy(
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
    .expect("non-certified degrade");
    assert!(!degraded);
}
