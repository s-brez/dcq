//! Scrubber feasibility checks, backlog policies, and scrub-ledger framing.

use std::fs;
use std::fs::OpenOptions;
use std::io::{Read, Write};
use std::path::Path;
use std::path::PathBuf;

use crate::crc32c::crc32c_of;
use crate::error::{DcqError, Result};
use crate::writeback::{CacheEvictionCoordinator, CacheEvictionRequest};

const SCRUB_LEDGER_ENTRY_BYTES: usize = 32;

/// Typed scrub-ledger entry payload.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ScrubLedgerEntry {
    /// Segment id (`(file_id << 16) | segment_gen`) that was scrubbed.
    pub segment_id: u64,
    /// Segment generation at scrub completion.
    pub segment_gen: u64,
    /// Committed end bytes validated by scrubber.
    pub bytes_committed: u64,
    /// Scrub completion timestamp (ns).
    pub scrub_completed_ns: u64,
}

/// Background-agent cgroup and `io.max` policy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BackgroundIoCgroupPolicy {
    /// Enable cgroup IO isolation when true.
    pub enabled: bool,
    /// cgroup v2 path for background-agent membership and IO caps.
    pub cgroup_path: PathBuf,
    /// `rbps` limit written to `io.max` (`0` means `max`).
    pub read_max_bytes_per_sec: u64,
    /// `wbps` limit written to `io.max` (`0` means `max`).
    pub write_max_bytes_per_sec: u64,
}

/// Outcome of applying background-agent cgroup membership and IO caps.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BackgroundIoCgroupApplyOutcome {
    /// True when policy was applied.
    pub applied: bool,
    /// True when policy could not be verified/applied and runtime degraded.
    pub unavailable: bool,
}

/// Runtime lane requesting background IO cgroup membership.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BackgroundIoCgroupLane {
    /// Background-agent maintenance lane.
    BackgroundAgent,
    /// Writer append lane (must never join background IO cgroup).
    WriterAppend,
    /// Barrier lane (must never join background IO cgroup).
    BarrierLane,
    /// Durability-consumer lane (must never join background IO cgroup).
    DurabilityConsumer,
    /// Generic/system lane.
    System,
}

/// Apply background-agent cgroup membership + `io.max` caps.
///
/// Returns `Ok(true)` when policy was applied, `Ok(false)` when disabled or
/// non-certified degradation is allowed, and `Err` on fail-closed violations.
pub fn apply_background_io_cgroup_policy(
    policy: &BackgroundIoCgroupPolicy,
    certified: bool,
    lane: BackgroundIoCgroupLane,
    thread_id: u32,
) -> Result<bool> {
    Ok(apply_background_io_cgroup_policy_outcome(policy, certified, lane, thread_id)?.applied)
}

/// Apply background-agent cgroup membership + `io.max` caps and return full outcome.
pub fn apply_background_io_cgroup_policy_outcome(
    policy: &BackgroundIoCgroupPolicy,
    certified: bool,
    lane: BackgroundIoCgroupLane,
    thread_id: u32,
) -> Result<BackgroundIoCgroupApplyOutcome> {
    if !policy.enabled {
        return Ok(BackgroundIoCgroupApplyOutcome {
            applied: false,
            unavailable: false,
        });
    }
    if lane != BackgroundIoCgroupLane::BackgroundAgent {
        return maybe_fail_closed_background_io(
            certified,
            "background IO cgroup policy may only be applied on background agent lane",
        );
    }
    if policy.cgroup_path.as_os_str().is_empty() || thread_id == 0 {
        return maybe_fail_closed_background_io(
            certified,
            "background IO cgroup policy requires non-empty path and non-zero thread id",
        );
    }

    #[cfg(target_os = "linux")]
    {
        let cgroup_threads_path = policy.cgroup_path.join("cgroup.threads");
        let io_max_path = policy.cgroup_path.join("io.max");
        if !cgroup_threads_path.exists() || !io_max_path.exists() {
            return maybe_fail_closed_background_io(
                certified,
                "background IO cgroup path is missing cgroup.threads or io.max",
            );
        }

        if fs::write(&cgroup_threads_path, format!("{thread_id}\n")).is_err() {
            return maybe_fail_closed_background_io(
                certified,
                "failed to join background IO cgroup via cgroup.threads",
            );
        }

        let rbps = if policy.read_max_bytes_per_sec == 0 {
            "max".to_string()
        } else {
            policy.read_max_bytes_per_sec.to_string()
        };
        let wbps = if policy.write_max_bytes_per_sec == 0 {
            "max".to_string()
        } else {
            policy.write_max_bytes_per_sec.to_string()
        };
        let io_max_line = format!("default rbps={rbps} wbps={wbps}\n");
        if fs::write(&io_max_path, io_max_line).is_err() {
            return maybe_fail_closed_background_io(
                certified,
                "failed to apply background IO cgroup io.max limits",
            );
        }
        Ok(BackgroundIoCgroupApplyOutcome {
            applied: true,
            unavailable: false,
        })
    }

    #[cfg(not(target_os = "linux"))]
    {
        let _ = policy;
        maybe_fail_closed_background_io(
            certified,
            "background IO cgroup policy is Linux-only in this runtime",
        )
    }
}

/// Audit that a non-background lane remains outside `bg_io_cgroup_path`.
///
/// Returns `Ok(unavailable=true)` for non-certified degradations when the audit
/// cannot be completed. Certified runs fail closed.
pub fn audit_background_io_cgroup_residency_outcome(
    policy: &BackgroundIoCgroupPolicy,
    certified: bool,
    lane: BackgroundIoCgroupLane,
    thread_id: u32,
) -> Result<BackgroundIoCgroupApplyOutcome> {
    if !policy.enabled {
        return Ok(BackgroundIoCgroupApplyOutcome {
            applied: false,
            unavailable: false,
        });
    }
    if lane == BackgroundIoCgroupLane::BackgroundAgent {
        return maybe_fail_closed_background_io(
            certified,
            "background IO cgroup residency audit requires non-background lane",
        );
    }
    if policy.cgroup_path.as_os_str().is_empty() || thread_id == 0 {
        return maybe_fail_closed_background_io(
            certified,
            "background IO cgroup residency audit requires non-empty path and non-zero thread id",
        );
    }

    #[cfg(target_os = "linux")]
    {
        let cgroup_threads_path = policy.cgroup_path.join("cgroup.threads");
        if !cgroup_threads_path.exists() {
            return maybe_fail_closed_background_io(
                certified,
                "background IO cgroup residency audit requires cgroup.threads",
            );
        }
        let threads = match fs::read_to_string(&cgroup_threads_path) {
            Ok(contents) => contents,
            Err(_) => {
                return maybe_fail_closed_background_io(
                    certified,
                    "background IO cgroup residency audit failed reading cgroup.threads",
                );
            }
        };
        for line in threads.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            let parsed_tid = match trimmed.parse::<u32>() {
                Ok(tid) => tid,
                Err(_) => {
                    return maybe_fail_closed_background_io(
                        certified,
                        "background IO cgroup residency audit found malformed cgroup.threads entry",
                    );
                }
            };
            if parsed_tid == thread_id {
                return maybe_fail_closed_background_io(
                    certified,
                    "background IO cgroup residency audit detected non-background lane in bg_io_cgroup_path",
                );
            }
        }
        Ok(BackgroundIoCgroupApplyOutcome {
            applied: false,
            unavailable: false,
        })
    }

    #[cfg(not(target_os = "linux"))]
    {
        let _ = policy;
        maybe_fail_closed_background_io(
            certified,
            "background IO cgroup residency audit is Linux-only in this runtime",
        )
    }
}

fn maybe_fail_closed_background_io(
    certified: bool,
    reason: &'static str,
) -> Result<BackgroundIoCgroupApplyOutcome> {
    if certified {
        Err(DcqError::FailClosed(reason))
    } else {
        Ok(BackgroundIoCgroupApplyOutcome {
            applied: false,
            unavailable: true,
        })
    }
}

/// Token-bucket policy for background-agent IO work.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct BackgroundIoTokenBucketPolicy {
    /// Background read-byte budget per second (`0` disables read-byte gating).
    pub read_budget_bytes_per_sec: u64,
    /// Background syscall budget per second (`0` disables syscall gating).
    pub syscall_budget_per_sec: u64,
    /// Shared throttle multiplier applied once when either CPU or IO pressure
    /// exceeds its threshold (`0 < factor <= 1`).
    pub throttle_factor_some: f64,
}

/// One-shot background work estimate used for token-bucket admission.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BackgroundIoWorkCost {
    /// Estimated read bytes for this background action.
    pub read_bytes: u64,
    /// Estimated syscalls for this background action.
    pub syscalls: u64,
    /// When true, bypass token buckets (for disk-budget emergency work).
    pub bypass_token_buckets: bool,
}

/// Mutable token-bucket state.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct BackgroundIoTokenBucketState {
    /// Last refill timestamp in seconds.
    pub last_refill_seconds: u64,
    /// Available read-byte tokens.
    pub read_tokens: u64,
    /// Available syscall tokens.
    pub syscall_tokens: u64,
    /// True once initial budgets were loaded into token counters.
    pub initialized: bool,
}

/// One control-tick input for background token-bucket admission.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct BackgroundIoTokenBucketInput {
    /// Fixed token-bucket policy.
    pub policy: BackgroundIoTokenBucketPolicy,
    /// Current token-bucket state.
    pub state: BackgroundIoTokenBucketState,
    /// Current monotonic timestamp in seconds.
    pub now_seconds: u64,
    /// True when CPU pressure exceeded configured threshold.
    pub cpu_pressure_exceeded: bool,
    /// True when IO pressure exceeded configured threshold.
    pub io_pressure_exceeded: bool,
    /// Estimated work cost for this background action.
    pub work_cost: BackgroundIoWorkCost,
}

/// One control-tick token-bucket decision.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BackgroundIoTokenBucketDecision {
    /// True when background action is admitted.
    pub allow_work: bool,
    /// True when work was deferred by token-bucket limits.
    pub deferred_by_budget: bool,
    /// Effective read-byte budget after throttle-factor application.
    pub effective_read_budget_bytes_per_sec: u64,
    /// Effective syscall budget after throttle-factor application.
    pub effective_syscall_budget_per_sec: u64,
    /// Updated token-bucket state.
    pub next_state: BackgroundIoTokenBucketState,
}

/// Evaluate one token-bucket admission tick for background work.
pub fn evaluate_background_io_token_bucket(
    input: BackgroundIoTokenBucketInput,
) -> Result<BackgroundIoTokenBucketDecision> {
    if !(input.policy.throttle_factor_some > 0.0 && input.policy.throttle_factor_some <= 1.0) {
        return Err(DcqError::InvalidFormat(
            "bg_throttle_factor_some",
            "must be > 0 and <= 1",
        ));
    }

    let throttled = input.cpu_pressure_exceeded || input.io_pressure_exceeded;
    let effective_read_budget = scale_budget(
        input.policy.read_budget_bytes_per_sec,
        input.policy.throttle_factor_some,
        throttled,
    );
    let effective_syscall_budget = scale_budget(
        input.policy.syscall_budget_per_sec,
        input.policy.throttle_factor_some,
        throttled,
    );

    let mut state = input.state;
    if !state.initialized {
        state.read_tokens = effective_read_budget;
        state.syscall_tokens = effective_syscall_budget;
        state.last_refill_seconds = input.now_seconds;
        state.initialized = true;
    } else if input.now_seconds > state.last_refill_seconds {
        let elapsed = input.now_seconds - state.last_refill_seconds;
        if effective_read_budget > 0 {
            state.read_tokens = state
                .read_tokens
                .saturating_add(elapsed.saturating_mul(effective_read_budget))
                .min(effective_read_budget);
        }
        if effective_syscall_budget > 0 {
            state.syscall_tokens = state
                .syscall_tokens
                .saturating_add(elapsed.saturating_mul(effective_syscall_budget))
                .min(effective_syscall_budget);
        }
        state.last_refill_seconds = input.now_seconds;
    }

    if input.work_cost.bypass_token_buckets {
        return Ok(BackgroundIoTokenBucketDecision {
            allow_work: true,
            deferred_by_budget: false,
            effective_read_budget_bytes_per_sec: effective_read_budget,
            effective_syscall_budget_per_sec: effective_syscall_budget,
            next_state: state,
        });
    }

    let read_budget_enforced = effective_read_budget > 0;
    let syscall_budget_enforced = effective_syscall_budget > 0;
    let read_insufficient = read_budget_enforced && input.work_cost.read_bytes > state.read_tokens;
    let syscall_insufficient =
        syscall_budget_enforced && input.work_cost.syscalls > state.syscall_tokens;

    if read_insufficient || syscall_insufficient {
        return Ok(BackgroundIoTokenBucketDecision {
            allow_work: false,
            deferred_by_budget: true,
            effective_read_budget_bytes_per_sec: effective_read_budget,
            effective_syscall_budget_per_sec: effective_syscall_budget,
            next_state: state,
        });
    }

    if read_budget_enforced {
        state.read_tokens = state.read_tokens.saturating_sub(input.work_cost.read_bytes);
    }
    if syscall_budget_enforced {
        state.syscall_tokens = state
            .syscall_tokens
            .saturating_sub(input.work_cost.syscalls);
    }

    Ok(BackgroundIoTokenBucketDecision {
        allow_work: true,
        deferred_by_budget: false,
        effective_read_budget_bytes_per_sec: effective_read_budget,
        effective_syscall_budget_per_sec: effective_syscall_budget,
        next_state: state,
    })
}

fn scale_budget(budget: u64, throttle_factor_some: f64, throttled: bool) -> u64 {
    if budget == 0 || !throttled {
        return budget;
    }
    let scaled = (budget as f64 * throttle_factor_some).floor() as u64;
    scaled.max(1)
}

/// Scrubber config subset.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ScrubConfig {
    /// Bytes scrubbed per second budget.
    pub scrub_budget_bytes_per_sec: u64,
    /// Expected sealed bytes growth per second.
    pub sealed_bytes_per_sec: u64,
    /// Startup catchup mode (`PAUSED_SCRUB_INFEASIBLE` path).
    pub scrub_startup_catchup: bool,
    /// Optional hard-stop timeout for unresolved scrub lag.
    pub scrub_lag_hard_stop_timeout_s: Option<u64>,
}

/// Startup policy input for scrub-feasibility handling.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ScrubStartupPolicyInput {
    /// Whether startup scrub feasibility is currently satisfied.
    pub startup_feasible: bool,
    /// Startup catch-up mode (`PAUSED_SCRUB_INFEASIBLE` path).
    pub scrub_startup_catchup: bool,
    /// Certified/lossless mode flag.
    pub certified: bool,
    /// Whether intake is halted while paused.
    pub intake_halted: bool,
}

/// Startup scrub policy decision.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScrubStartupDecision {
    /// Startup may continue with admissions enabled.
    Run,
    /// Startup may continue only in `PAUSED_SCRUB_INFEASIBLE`.
    PauseScrubInfeasible,
    /// Startup must hard-stop.
    HardStop,
}

/// Validate startup scrub feasibility.
pub fn validate_scrub_startup(config: ScrubConfig) -> Result<()> {
    if config.scrub_budget_bytes_per_sec == 0 {
        return Err(DcqError::InvalidFormat(
            "scrub_budget_bytes_per_sec",
            "must be > 0",
        ));
    }
    if config.scrub_lag_hard_stop_timeout_s == Some(0) {
        return Err(DcqError::InvalidFormat(
            "scrub_lag_hard_stop_timeout_s",
            "must be > 0 when configured",
        ));
    }
    if config.scrub_budget_bytes_per_sec < config.sealed_bytes_per_sec {
        return Err(DcqError::HardStop(
            "SCRUB_INFEASIBLE: scrub budget is below sealed-bytes growth rate",
        ));
    }
    Ok(())
}

/// Decide startup scrub action for feasibility/catch-up policy.
pub fn decide_scrub_startup(input: ScrubStartupPolicyInput) -> ScrubStartupDecision {
    if input.startup_feasible {
        return ScrubStartupDecision::Run;
    }
    if !input.scrub_startup_catchup {
        return ScrubStartupDecision::HardStop;
    }
    if input.certified {
        return ScrubStartupDecision::HardStop;
    }
    if input.intake_halted {
        return ScrubStartupDecision::PauseScrubInfeasible;
    }
    ScrubStartupDecision::HardStop
}

/// Backlog-policy input snapshot.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ScrubBacklogInput {
    /// Existing scrub backlog bytes.
    pub scrub_backlog_bytes: u64,
    /// Scrubber throughput budget bytes/sec.
    pub scrub_budget_bytes_per_sec: u64,
    /// Ongoing sealed-byte growth bytes/sec.
    pub sealed_bytes_per_sec: u64,
    /// Optional hard-stop timeout for unresolved lag.
    pub scrub_lag_hard_stop_timeout_s: Option<u64>,
}

/// Backlog-policy decision.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ScrubBacklogDecision {
    /// Whether backlog can be reduced over time.
    pub backlog_recoverable: bool,
    /// Whether policy requires immediate hard-stop.
    pub hard_stop_required: bool,
    /// Projected catch-up time in seconds when recoverable.
    pub projected_catchup_s: Option<u64>,
}

/// Evaluate scrub backlog feasibility and lag timeout policy.
pub fn evaluate_scrub_backlog(input: ScrubBacklogInput) -> Result<ScrubBacklogDecision> {
    if input.scrub_budget_bytes_per_sec == 0 {
        return Err(DcqError::InvalidFormat(
            "scrub_budget_bytes_per_sec",
            "must be > 0",
        ));
    }
    if input.scrub_lag_hard_stop_timeout_s == Some(0) {
        return Err(DcqError::InvalidFormat(
            "scrub_lag_hard_stop_timeout_s",
            "must be > 0 when configured",
        ));
    }
    if input.scrub_budget_bytes_per_sec <= input.sealed_bytes_per_sec {
        return Ok(ScrubBacklogDecision {
            backlog_recoverable: false,
            hard_stop_required: true,
            projected_catchup_s: None,
        });
    }
    if input.scrub_backlog_bytes == 0 {
        return Ok(ScrubBacklogDecision {
            backlog_recoverable: true,
            hard_stop_required: false,
            projected_catchup_s: Some(0),
        });
    }

    let effective_rate = input
        .scrub_budget_bytes_per_sec
        .saturating_sub(input.sealed_bytes_per_sec);
    let projected_catchup_s = (input.scrub_backlog_bytes.saturating_add(effective_rate - 1))
        .checked_div(effective_rate)
        .unwrap_or(u64::MAX);
    let hard_stop_required = input
        .scrub_lag_hard_stop_timeout_s
        .map(|timeout_s| projected_catchup_s > timeout_s)
        .unwrap_or(false);
    Ok(ScrubBacklogDecision {
        backlog_recoverable: true,
        hard_stop_required,
        projected_catchup_s: Some(projected_catchup_s),
    })
}

/// Scrubber IO-priority action for current interval.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScrubIoPriorityDecision {
    /// Keep `IOPRIO_CLASS_IDLE`.
    KeepIdle,
    /// Bounded `IOPRIO_CLASS_BE` burst (bare-metal only).
    EscalateBestEffortBurst,
    /// Hard-stop instead of escalating priority.
    HardStop,
}

/// Scrubber IO-priority class requested for `ioprio_set`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScrubIoPriorityClass {
    /// `IOPRIO_CLASS_IDLE`.
    Idle,
    /// `IOPRIO_CLASS_BE`.
    BestEffort,
}

/// Runtime scrubber IO-priority gate input.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ScrubIoPriorityRuntimeInput {
    /// Whether runtime must enforce idle ioprio policy.
    pub enforce_idle_ioprio: bool,
    /// Whether `ioprio_set` was attempted for this interval.
    pub ioprio_set_attempted: bool,
    /// IO-priority class requested when applying policy.
    pub requested_ioprio_class: ScrubIoPriorityClass,
    /// Errno from `ioprio_set` when attempted.
    pub ioprio_set_errno: Option<i32>,
    /// Whether host profile is shared-vCPU.
    pub shared_vcpu: bool,
    /// Whether scrubber would miss `scrub_max_interval` without escalation.
    pub scrub_max_interval_would_be_missed: bool,
}

/// Runtime scrubber IO-priority gate decision.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ScrubIoPriorityRuntimeDecision {
    /// Scheduling policy decision for this interval.
    pub policy_decision: ScrubIoPriorityDecision,
    /// Whether `ioprio_set` degraded to best-effort due to errno.
    pub degraded_best_effort: bool,
}

/// Decide whether scrubber may escalate IO priority for deadline protection.
pub fn decide_scrub_ioprio(
    shared_vcpu: bool,
    scrub_max_interval_would_be_missed: bool,
) -> ScrubIoPriorityDecision {
    if !scrub_max_interval_would_be_missed {
        return ScrubIoPriorityDecision::KeepIdle;
    }
    if shared_vcpu {
        ScrubIoPriorityDecision::HardStop
    } else {
        ScrubIoPriorityDecision::EscalateBestEffortBurst
    }
}

/// Execute runtime scrubber IO-priority policy gates.
pub fn run_scrub_ioprio_runtime_gate(
    input: ScrubIoPriorityRuntimeInput,
) -> Result<ScrubIoPriorityRuntimeDecision> {
    if input.enforce_idle_ioprio {
        if !input.ioprio_set_attempted {
            return Err(DcqError::FailClosed(
                "scrubber must attempt ioprio_set under low-interference policy",
            ));
        }
        if input.requested_ioprio_class != ScrubIoPriorityClass::Idle {
            return Err(DcqError::FailClosed(
                "scrubber must request IOPRIO_CLASS_IDLE by default",
            ));
        }
    }
    let policy_decision =
        decide_scrub_ioprio(input.shared_vcpu, input.scrub_max_interval_would_be_missed);
    Ok(ScrubIoPriorityRuntimeDecision {
        policy_decision,
        degraded_best_effort: input.ioprio_set_errno.is_some(),
    })
}

/// Publish one scrub-derived cache-eviction range to the coordinator.
pub fn publish_scrub_cache_eviction_range(
    coordinator: &mut CacheEvictionCoordinator,
    request: CacheEvictionRequest,
    direct_dontneed_attempted: bool,
) -> Result<()> {
    if direct_dontneed_attempted {
        return Err(DcqError::FailClosed(
            "scrubber must not issue direct DONTNEED; publish via cache-eviction coordinator only",
        ));
    }
    coordinator.enqueue(request)
}

/// Encode one typed scrub-ledger payload.
pub fn encode_scrub_ledger_entry(entry: ScrubLedgerEntry) -> [u8; SCRUB_LEDGER_ENTRY_BYTES] {
    let mut payload = [0u8; SCRUB_LEDGER_ENTRY_BYTES];
    payload[0..8].copy_from_slice(&entry.segment_id.to_le_bytes());
    payload[8..16].copy_from_slice(&entry.segment_gen.to_le_bytes());
    payload[16..24].copy_from_slice(&entry.bytes_committed.to_le_bytes());
    payload[24..32].copy_from_slice(&entry.scrub_completed_ns.to_le_bytes());
    payload
}

/// Decode one typed scrub-ledger payload.
pub fn decode_scrub_ledger_entry(payload: &[u8]) -> Result<ScrubLedgerEntry> {
    if payload.len() != SCRUB_LEDGER_ENTRY_BYTES {
        return Err(DcqError::InvalidFormat(
            "scrub_ledger_entry_payload_len",
            "must be exactly 32 bytes",
        ));
    }
    Ok(ScrubLedgerEntry {
        segment_id: u64::from_le_bytes(payload[0..8].try_into().expect("u64")),
        segment_gen: u64::from_le_bytes(payload[8..16].try_into().expect("u64")),
        bytes_committed: u64::from_le_bytes(payload[16..24].try_into().expect("u64")),
        scrub_completed_ns: u64::from_le_bytes(payload[24..32].try_into().expect("u64")),
    })
}

/// Append one typed scrub-ledger entry (`u32 len + payload + u32 crc`).
pub fn append_scrub_ledger_entry(path: &Path, entry: ScrubLedgerEntry) -> Result<()> {
    crate::failpoints::maybe_fail("CP-019")?;
    let payload = encode_scrub_ledger_entry(entry);
    if payload.len() > u32::MAX as usize {
        return Err(DcqError::InvalidFormat(
            "scrub_ledger_payload_len",
            "must fit u32",
        ));
    }
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let mut file = OpenOptions::new().create(true).append(true).open(path)?;
    let len = payload.len() as u32;
    let crc = crc32c_of(&payload);
    file.write_all(&len.to_le_bytes())?;
    file.write_all(&payload)?;
    file.write_all(&crc.to_le_bytes())?;
    file.sync_data()?;
    Ok(())
}

/// Read valid typed scrub-ledger prefix entries.
pub fn read_scrub_ledger(path: &Path) -> Result<Vec<ScrubLedgerEntry>> {
    let mut file = OpenOptions::new().read(true).open(path)?;
    let mut all = Vec::new();
    file.read_to_end(&mut all)?;
    let mut out = Vec::new();
    let mut cursor = 0usize;
    while cursor + 4 <= all.len() {
        let len = u32::from_le_bytes(all[cursor..cursor + 4].try_into().expect("u32")) as usize;
        cursor += 4;
        if cursor + len + 4 > all.len() {
            break;
        }
        let payload = &all[cursor..cursor + len];
        cursor += len;
        let crc = u32::from_le_bytes(all[cursor..cursor + 4].try_into().expect("u32"));
        cursor += 4;
        if crc32c_of(payload) != crc {
            break;
        }
        let decoded = match decode_scrub_ledger_entry(payload) {
            Ok(decoded) => decoded,
            Err(_) => break,
        };
        out.push(decoded);
    }
    Ok(out)
}
