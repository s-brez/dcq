use super::*;

pub(crate) const RUNTIME_BARRIER_QUEUE_CAPACITY: usize = 65_536;
pub(crate) const RUNTIME_BARRIER_QUEUE_CAPACITY_MAX: usize = 262_144;
pub(crate) const RUNTIME_BARRIER_QUEUE_CAPACITY_ENV: &str = "DCQ_RUNTIME_BARRIER_QUEUE_CAPACITY";
pub(crate) const RUNTIME_BARRIER_MAX_COALESCE: usize = 16;
pub(crate) const RUNTIME_BARRIER_MAX_COALESCE_CAP: usize = 4_096;
pub(crate) const RUNTIME_BARRIER_MAX_COALESCE_ENV: &str = "DCQ_RUNTIME_BARRIER_MAX_COALESCE";
static RUNTIME_BARRIER_MAX_COALESCE_OVERRIDE: std::sync::Mutex<Option<usize>> =
    std::sync::Mutex::new(None);
pub(crate) const RUNTIME_BARRIER_READY_BACKLOG_MAX_GROUPS: usize = 0;
pub(crate) const RUNTIME_BARRIER_READY_BACKLOG_MAX_GROUPS_ENV: &str =
    "DCQ_RUNTIME_BARRIER_READY_BACKLOG_MAX_GROUPS";
pub(crate) const RUNTIME_BARRIER_COALESCE_WAIT_NS: u64 = 0;
pub(crate) const RUNTIME_BARRIER_COALESCE_WAIT_NS_ENV: &str =
    "DCQ_RUNTIME_BARRIER_COALESCE_WAIT_NS";
pub(crate) const RUNTIME_BARRIER_DEADLINE_BUDGET_NS: u64 = 0;
pub(crate) const RUNTIME_BARRIER_DEADLINE_BUDGET_NS_ENV: &str =
    "DCQ_RUNTIME_BARRIER_DEADLINE_BUDGET_NS";
static RUNTIME_BARRIER_DEADLINE_BUDGET_OVERRIDE_NS: std::sync::Mutex<Option<u64>> =
    std::sync::Mutex::new(None);
pub(crate) const RUNTIME_RAW_BARRIER_DEADLINE_BUDGET_NS: u64 = 32_000_000;
pub(crate) const RUNTIME_BARRIER_DEADLINE_GUARD_NS: u64 = 2_000_000;
pub(crate) const RUNTIME_BARRIER_DEADLINE_GUARD_NS_ENV: &str =
    "DCQ_RUNTIME_BARRIER_DEADLINE_GUARD_NS";
pub(crate) const RUNTIME_BARRIER_PREFENCE_MAX_WAIT_NS: u64 = 0;
pub(crate) const RUNTIME_BARRIER_PREFENCE_MAX_WAIT_NS_ENV: &str =
    "DCQ_RUNTIME_BARRIER_PREFENCE_MAX_WAIT_NS";
pub(crate) const RUNTIME_BARRIER_RECV_SPIN_NS: u64 = 0;
pub(crate) const RUNTIME_BARRIER_RECV_SPIN_NS_MAX: u64 = 10_000_000;
pub(crate) const RUNTIME_BARRIER_RECV_SPIN_NS_ENV: &str = "DCQ_RUNTIME_BARRIER_RECV_SPIN_NS";
pub(crate) const RUNTIME_COMMIT_INTENT_BATCHING: bool = false;
pub(crate) const RUNTIME_COMMIT_INTENT_BATCHING_ENV: &str = "DCQ_RUNTIME_COMMIT_INTENT_BATCHING";
static RUNTIME_COMMIT_INTENT_BATCHING_OVERRIDE: AtomicU8 = AtomicU8::new(0);
// Keep raw capture immediate by default. Commit-intent batching remains an
// explicit diagnostic/tuning override until counters prove it removes a current
// raw-boundary limiter without hurting capture-tail or no-loss headroom.
pub(crate) const RUNTIME_RAW_COMMIT_INTENT_BATCHING: bool = false;
pub(crate) const RUNTIME_COMMIT_INTENT_MAX_RESIDENCE_NS: u64 = 4_000_000;
pub(crate) const RUNTIME_COMMIT_INTENT_MAX_RESIDENCE_NS_ENV: &str =
    "DCQ_RUNTIME_COMMIT_INTENT_MAX_RESIDENCE_NS";
static RUNTIME_COMMIT_INTENT_MAX_RESIDENCE_OVERRIDE_NS: std::sync::Mutex<Option<u64>> =
    std::sync::Mutex::new(None);
// Keep legacy immediate-commit callers single-flight by default. Production
// raw capture that explicitly enables commit-intent batching defaults out of
// single-flight below so batched groups can feed barrier-worker coalescing.
pub(crate) const RUNTIME_BARRIER_SINGLE_FLIGHT_CONVEYOR: bool = true;
pub(crate) const RUNTIME_BARRIER_SINGLE_FLIGHT_CONVEYOR_ENV: &str =
    "DCQ_RUNTIME_BARRIER_SINGLE_FLIGHT_CONVEYOR";
pub(crate) const RUNTIME_BARRIER_CPU_ENV: &str = "DCQ_RUNTIME_BARRIER_CPU";
pub(crate) const RUNTIME_WRITEBACK_CPU_ENV: &str = "DCQ_RUNTIME_WRITEBACK_CPU";
pub(crate) const RUNTIME_MAPPED_SEGMENT_PRETOUCH_STRIDE_BYTES_DEFAULT: u64 = 4096;
pub(crate) const RUNTIME_MAPPED_SEGMENT_PRETOUCH_ADAPTIVE_ENABLED_DEFAULT: bool = false;
pub(crate) const RUNTIME_MAPPED_SEGMENT_PRETOUCH_CPU_BUDGET_PCT_DEFAULT: u8 = 0;

pub(crate) fn runtime_env_parse<T: std::str::FromStr>(
    env: &str,
    default: T,
    invalid_message: &'static str,
) -> Result<T> {
    let Some(raw) = std::env::var_os(env) else {
        return Ok(default);
    };
    let raw = raw.to_string_lossy();
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(default);
    }
    trimmed
        .parse::<T>()
        .map_err(|_| DcqError::FailClosed(invalid_message))
}

pub(crate) fn runtime_env_bool_override(
    env: &str,
    invalid_message: &'static str,
) -> Result<Option<bool>> {
    let Some(raw) = std::env::var_os(env) else {
        return Ok(None);
    };
    let raw = raw.to_string_lossy();
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    match trimmed.to_ascii_lowercase().as_str() {
        "1" | "true" | "yes" | "on" => Ok(Some(true)),
        "0" | "false" | "no" | "off" => Ok(Some(false)),
        _ => Err(DcqError::FailClosed(invalid_message)),
    }
}

pub(crate) fn runtime_env_bool(
    env: &str,
    default: bool,
    invalid_message: &'static str,
) -> Result<bool> {
    Ok(runtime_env_bool_override(env, invalid_message)?.unwrap_or(default))
}

pub(crate) fn runtime_barrier_queue_capacity() -> Result<usize> {
    let capacity = runtime_env_parse(
        RUNTIME_BARRIER_QUEUE_CAPACITY_ENV,
        RUNTIME_BARRIER_QUEUE_CAPACITY,
        "runtime barrier queue capacity env is invalid",
    )?;
    validate_runtime_barrier_queue_capacity(capacity)
}

pub(crate) fn validate_runtime_barrier_queue_capacity(capacity: usize) -> Result<usize> {
    if capacity == 0 {
        return Err(DcqError::FailClosed(
            "runtime barrier queue capacity must be positive",
        ));
    }
    if capacity > RUNTIME_BARRIER_QUEUE_CAPACITY_MAX {
        return Err(DcqError::FailClosed(
            "runtime barrier queue capacity exceeds safety cap",
        ));
    }
    Ok(capacity)
}

pub(crate) fn runtime_barrier_max_coalesce() -> Result<usize> {
    let override_value = *RUNTIME_BARRIER_MAX_COALESCE_OVERRIDE
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let max_coalesce = if let Some(override_value) = override_value {
        override_value
    } else {
        runtime_env_parse(
            RUNTIME_BARRIER_MAX_COALESCE_ENV,
            RUNTIME_BARRIER_MAX_COALESCE,
            "runtime barrier max coalesce env is invalid",
        )?
    };
    if max_coalesce == 0 {
        return Err(DcqError::FailClosed(
            "runtime barrier max coalesce must be positive",
        ));
    }
    if max_coalesce > RUNTIME_BARRIER_MAX_COALESCE_CAP {
        return Err(DcqError::FailClosed(
            "runtime barrier max coalesce exceeds safety cap",
        ));
    }
    Ok(max_coalesce)
}

/// Override barrier coalescing for diagnostic harnesses without mutating process env.
pub fn set_runtime_barrier_max_coalesce_override_for_diagnostics(value: Option<usize>) {
    *RUNTIME_BARRIER_MAX_COALESCE_OVERRIDE
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner) = value;
}

pub(crate) fn runtime_barrier_ready_backlog_max_groups() -> Result<usize> {
    let max_groups = runtime_env_parse(
        RUNTIME_BARRIER_READY_BACKLOG_MAX_GROUPS_ENV,
        RUNTIME_BARRIER_READY_BACKLOG_MAX_GROUPS,
        "runtime barrier ready backlog env is invalid",
    )?;
    if max_groups > RUNTIME_BARRIER_MAX_COALESCE_CAP {
        return Err(DcqError::FailClosed(
            "runtime barrier ready backlog exceeds safety cap",
        ));
    }
    Ok(max_groups)
}

pub(crate) fn runtime_barrier_coalesce_wait_ns() -> Result<u64> {
    runtime_env_parse(
        RUNTIME_BARRIER_COALESCE_WAIT_NS_ENV,
        RUNTIME_BARRIER_COALESCE_WAIT_NS,
        "runtime barrier coalesce wait env is invalid",
    )
}

pub(crate) const fn runtime_barrier_deadline_budget_default_ns(
    commit_intent_batching: bool,
    dcq_kind: DcqKind,
) -> u64 {
    if commit_intent_batching && matches!(dcq_kind, DcqKind::Raw) {
        RUNTIME_RAW_BARRIER_DEADLINE_BUDGET_NS
    } else {
        RUNTIME_BARRIER_DEADLINE_BUDGET_NS
    }
}

pub(crate) fn runtime_barrier_effective_deadline_budgets(
    commit_intent_batching: bool,
    dcq_kind: DcqKind,
    override_ns: Option<u64>,
) -> (u64, u64) {
    let pre_enqueue_deadline_budget_ns = override_ns.unwrap_or(RUNTIME_BARRIER_DEADLINE_BUDGET_NS);
    let enqueue_deadline_budget_ns = override_ns.unwrap_or(
        runtime_barrier_deadline_budget_default_ns(commit_intent_batching, dcq_kind),
    );
    (pre_enqueue_deadline_budget_ns, enqueue_deadline_budget_ns)
}

pub(crate) fn runtime_barrier_deadline_budget_override_ns() -> Result<Option<u64>> {
    let override_budget = *RUNTIME_BARRIER_DEADLINE_BUDGET_OVERRIDE_NS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if let Some(override_budget) = override_budget {
        return Ok(Some(override_budget));
    }
    let Some(raw) = std::env::var_os(RUNTIME_BARRIER_DEADLINE_BUDGET_NS_ENV) else {
        return Ok(None);
    };
    let raw = raw.to_string_lossy();
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    let budget = trimmed
        .parse::<u64>()
        .map_err(|_| DcqError::FailClosed("runtime barrier deadline budget env is invalid"))?;
    Ok(Some(budget))
}

/// Override the raw barrier deadline budget for diagnostic harnesses without mutating process env.
pub fn set_runtime_barrier_deadline_budget_override_for_diagnostics(value: Option<u64>) {
    *RUNTIME_BARRIER_DEADLINE_BUDGET_OVERRIDE_NS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner) = value;
}

pub(crate) fn runtime_barrier_deadline_guard_ns() -> Result<u64> {
    runtime_env_parse(
        RUNTIME_BARRIER_DEADLINE_GUARD_NS_ENV,
        RUNTIME_BARRIER_DEADLINE_GUARD_NS,
        "runtime barrier deadline guard env is invalid",
    )
}

pub(crate) fn runtime_barrier_prefence_max_wait_ns() -> Result<u64> {
    runtime_env_parse(
        RUNTIME_BARRIER_PREFENCE_MAX_WAIT_NS_ENV,
        RUNTIME_BARRIER_PREFENCE_MAX_WAIT_NS,
        "runtime barrier prefence max wait env is invalid",
    )
}

pub(crate) fn runtime_barrier_recv_spin_default_ns(
    commit_intent_batching: bool,
    commit_intent_max_residence_ns: u64,
    dcq_kind: DcqKind,
) -> u64 {
    if commit_intent_batching && dcq_kind == DcqKind::Raw {
        // Keep the raw barrier worker hot across the commit-intent residence
        // cadence so queue residence does not pay scheduler wake latency for
        // every raw fence.
        commit_intent_max_residence_ns
            .saturating_add(1_000_000)
            .min(RUNTIME_BARRIER_RECV_SPIN_NS_MAX)
    } else {
        RUNTIME_BARRIER_RECV_SPIN_NS
    }
}

pub(crate) fn runtime_barrier_recv_spin_ns(default_spin_ns: u64) -> Result<u64> {
    let spin_ns = runtime_env_parse(
        RUNTIME_BARRIER_RECV_SPIN_NS_ENV,
        default_spin_ns,
        "runtime barrier recv spin env is invalid",
    )?;
    if spin_ns > RUNTIME_BARRIER_RECV_SPIN_NS_MAX {
        return Err(DcqError::FailClosed(
            "runtime barrier recv spin exceeds safety cap",
        ));
    }
    Ok(spin_ns)
}

fn runtime_commit_intent_batching_with_default(default: bool) -> Result<bool> {
    match RUNTIME_COMMIT_INTENT_BATCHING_OVERRIDE.load(Ordering::Acquire) {
        1 => return Ok(false),
        2 => return Ok(true),
        _ => {}
    }
    runtime_env_bool(
        RUNTIME_COMMIT_INTENT_BATCHING_ENV,
        default,
        "runtime commit intent batching env is invalid",
    )
}

#[cfg(test)]
pub(crate) fn runtime_commit_intent_batching() -> Result<bool> {
    runtime_commit_intent_batching_with_default(RUNTIME_COMMIT_INTENT_BATCHING)
}

pub(crate) fn runtime_commit_intent_batching_for_kind(dcq_kind: DcqKind) -> Result<bool> {
    let default = if matches!(dcq_kind, DcqKind::Raw) {
        RUNTIME_RAW_COMMIT_INTENT_BATCHING
    } else {
        RUNTIME_COMMIT_INTENT_BATCHING
    };
    runtime_commit_intent_batching_with_default(default)
}

/// Override raw commit-intent batching for diagnostic harnesses without mutating process env.
pub fn set_runtime_commit_intent_batching_override_for_diagnostics(enabled: Option<bool>) {
    let value = match enabled {
        Some(false) => 1,
        Some(true) => 2,
        None => 0,
    };
    RUNTIME_COMMIT_INTENT_BATCHING_OVERRIDE.store(value, Ordering::Release);
}

pub(crate) fn runtime_commit_intent_max_residence_ns() -> Result<u64> {
    let override_value = *RUNTIME_COMMIT_INTENT_MAX_RESIDENCE_OVERRIDE_NS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if let Some(override_value) = override_value {
        return Ok(override_value);
    }
    runtime_env_parse(
        RUNTIME_COMMIT_INTENT_MAX_RESIDENCE_NS_ENV,
        RUNTIME_COMMIT_INTENT_MAX_RESIDENCE_NS,
        "runtime commit intent max residence env is invalid",
    )
}

/// Override commit-intent residence for diagnostic harnesses without mutating process env.
pub fn set_runtime_commit_intent_max_residence_override_for_diagnostics(value: Option<u64>) {
    *RUNTIME_COMMIT_INTENT_MAX_RESIDENCE_OVERRIDE_NS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner) = value;
}

pub(crate) fn runtime_env_optional_cpu(
    env: &str,
    invalid_message: &'static str,
) -> Result<Option<usize>> {
    let Some(raw) = std::env::var_os(env) else {
        return Ok(None);
    };
    let raw = raw.to_string_lossy();
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    let cpu = trimmed
        .parse::<usize>()
        .map_err(|_| DcqError::FailClosed(invalid_message))?;
    runtime_validate_worker_cpu(cpu)?;
    Ok(Some(cpu))
}

pub(crate) fn runtime_barrier_cpu() -> Result<Option<usize>> {
    runtime_env_optional_cpu(
        RUNTIME_BARRIER_CPU_ENV,
        "runtime barrier CPU env is invalid",
    )
}

pub(crate) fn runtime_writeback_cpu() -> Result<Option<usize>> {
    runtime_env_optional_cpu(
        RUNTIME_WRITEBACK_CPU_ENV,
        "runtime writeback CPU env is invalid",
    )
}

pub(crate) fn runtime_barrier_single_flight_conveyor(commit_intent_batching: bool) -> Result<bool> {
    if crate::barrier::runtime_barrier_preconditioned_single_flight_enabled() {
        return Ok(true);
    }
    if let Some(single_flight) = runtime_env_bool_override(
        RUNTIME_BARRIER_SINGLE_FLIGHT_CONVEYOR_ENV,
        "runtime barrier single-flight conveyor env is invalid",
    )? {
        return Ok(single_flight);
    }
    if commit_intent_batching {
        return Ok(false);
    }
    Ok(RUNTIME_BARRIER_SINGLE_FLIGHT_CONVEYOR)
}

/// Effective raw runtime barrier configuration resolved from defaults and env.
///
/// This is a cold diagnostic snapshot for benchmark/report attribution. It is
/// intentionally not consulted by the hot capture path.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RuntimeRawBarrierEffectiveConfig {
    /// Bounded runtime barrier request queue capacity.
    pub barrier_queue_capacity: usize,
    /// Maximum raw commit groups eligible for one barrier/fence cohort.
    pub barrier_max_coalesce: usize,
    /// Configured backlog size. Zero leaves the coalescing limit in effect.
    pub barrier_ready_backlog_max_groups: usize,
    /// Diagnostic fixed coalescing wait, in nanoseconds.
    pub barrier_coalesce_wait_ns: u64,
    /// Barrier worker pre-enqueue deadline budget, in nanoseconds.
    pub barrier_pre_enqueue_deadline_budget_ns: u64,
    /// Barrier request enqueue-only deadline budget, in nanoseconds.
    pub barrier_enqueue_deadline_budget_ns: u64,
    /// Deadline guard reserved before the raw barrier deadline, in nanoseconds.
    pub barrier_deadline_guard_ns: u64,
    /// Deadline-safe pre-fence wait cap, in nanoseconds.
    pub barrier_prefence_max_wait_ns: u64,
    /// Barrier worker receive-spin budget, in nanoseconds.
    pub barrier_recv_spin_ns: u64,
    /// Whether raw commit intents are batched before barrier submission.
    pub commit_intent_batching: bool,
    /// Maximum commit-intent residence before age-cap release, in nanoseconds.
    pub commit_intent_max_residence_ns: u64,
    /// Whether a single-flight conveyor is active for raw barrier issue.
    pub single_flight_conveyor: bool,
    /// Whether proactive writeback conveyor mode is active.
    pub writeback_conveyor_enabled: bool,
    /// Whether the conveyor preconditions barrier issue on writeback progress.
    pub preconditioned_single_flight_conveyor: bool,
    /// Whether fence isolation mode is active.
    pub fence_isolation_enabled: bool,
}

pub(super) fn runtime_barrier_ready_backlog_limit(configured: usize, max_coalesce: usize) -> usize {
    configured.max(max_coalesce).max(1)
}

impl RuntimeRawBarrierEffectiveConfig {
    /// Maximum number of ready groups the worker can drain together.
    pub fn barrier_ready_backlog_limit(&self) -> usize {
        runtime_barrier_ready_backlog_limit(
            self.barrier_ready_backlog_max_groups,
            self.barrier_max_coalesce,
        )
    }
}

/// Resolve prospective settings for a new raw appender with the default queue.
/// For a live appender use [`RuntimeDurabilityAppender::runtime_barrier_config_for_diagnostics`].
pub fn runtime_raw_barrier_effective_config_for_diagnostics(
) -> Result<RuntimeRawBarrierEffectiveConfig> {
    runtime_barrier_config(DcqKind::Raw, runtime_barrier_queue_capacity()?)
}

pub(super) fn runtime_barrier_config(
    kind: DcqKind,
    barrier_queue_capacity: usize,
) -> Result<RuntimeRawBarrierEffectiveConfig> {
    let commit_intent_batching = runtime_commit_intent_batching_for_kind(kind)?;
    let commit_intent_max_residence_ns = runtime_commit_intent_max_residence_ns()?;
    let barrier_deadline_budget_override_ns = runtime_barrier_deadline_budget_override_ns()?;
    let (barrier_pre_enqueue_deadline_budget_ns, barrier_enqueue_deadline_budget_ns) =
        runtime_barrier_effective_deadline_budgets(
            commit_intent_batching,
            kind,
            barrier_deadline_budget_override_ns,
        );
    Ok(RuntimeRawBarrierEffectiveConfig {
        barrier_queue_capacity,
        barrier_max_coalesce: runtime_barrier_max_coalesce()?,
        barrier_ready_backlog_max_groups: runtime_barrier_ready_backlog_max_groups()?,
        barrier_coalesce_wait_ns: runtime_barrier_coalesce_wait_ns()?,
        barrier_pre_enqueue_deadline_budget_ns,
        barrier_enqueue_deadline_budget_ns,
        barrier_deadline_guard_ns: runtime_barrier_deadline_guard_ns()?,
        barrier_prefence_max_wait_ns: runtime_barrier_prefence_max_wait_ns()?,
        barrier_recv_spin_ns: runtime_barrier_recv_spin_ns(runtime_barrier_recv_spin_default_ns(
            commit_intent_batching,
            commit_intent_max_residence_ns,
            kind,
        ))?,
        commit_intent_batching,
        commit_intent_max_residence_ns,
        single_flight_conveyor: runtime_barrier_single_flight_conveyor(commit_intent_batching)?,
        writeback_conveyor_enabled: crate::barrier::runtime_barrier_writeback_conveyor_enabled(),
        preconditioned_single_flight_conveyor:
            crate::barrier::runtime_barrier_preconditioned_single_flight_enabled(),
        fence_isolation_enabled: crate::barrier::runtime_barrier_fence_isolation_enabled(),
    })
}

#[cfg(target_os = "linux")]
pub(crate) fn runtime_validate_worker_cpu(cpu: usize) -> Result<()> {
    if cpu >= nix::libc::CPU_SETSIZE as usize {
        return Err(DcqError::FailClosed(
            "runtime worker CPU env exceeds Linux CPU_SETSIZE",
        ));
    }
    Ok(())
}

#[cfg(not(target_os = "linux"))]
pub(crate) fn runtime_validate_worker_cpu(_cpu: usize) -> Result<()> {
    Err(DcqError::FailClosed(
        "runtime worker CPU affinity env is only supported on Linux",
    ))
}

#[cfg(target_os = "linux")]
#[allow(unsafe_code)]
pub(crate) fn runtime_pin_current_thread_to_cpu(cpu: usize) -> Result<()> {
    runtime_validate_worker_cpu(cpu)?;
    let mut set = unsafe { std::mem::zeroed::<nix::libc::cpu_set_t>() };
    unsafe {
        nix::libc::CPU_ZERO(&mut set);
        nix::libc::CPU_SET(cpu, &mut set);
    }
    let rc = unsafe {
        nix::libc::sched_setaffinity(
            0,
            std::mem::size_of::<nix::libc::cpu_set_t>(),
            &set as *const nix::libc::cpu_set_t,
        )
    };
    if rc != 0 {
        return Err(DcqError::Io(std::io::Error::last_os_error()));
    }
    Ok(())
}

#[cfg(not(target_os = "linux"))]
pub(crate) fn runtime_pin_current_thread_to_cpu(_cpu: usize) -> Result<()> {
    Err(DcqError::FailClosed(
        "runtime worker CPU affinity is only supported on Linux",
    ))
}

#[cfg(target_os = "linux")]
#[allow(unsafe_code)]
pub(crate) fn runtime_pretouch_page_size_bytes() -> Result<u64> {
    // SAFETY: `sysconf(_SC_PAGESIZE)` has no pointer arguments and does not
    // mutate process state.
    let value = unsafe { nix::libc::sysconf(nix::libc::_SC_PAGESIZE) };
    if value <= 0 {
        return Err(DcqError::FailClosed(
            "runtime pretouch page size discovery failed",
        ));
    }
    Ok(value as u64)
}

#[cfg(not(target_os = "linux"))]
pub(crate) fn runtime_pretouch_page_size_bytes() -> Result<u64> {
    Ok(RUNTIME_MAPPED_SEGMENT_PRETOUCH_STRIDE_BYTES_DEFAULT)
}

pub(crate) fn align_up_u64(value: u64, alignment: u64) -> Result<u64> {
    if alignment == 0 {
        return Err(DcqError::FailClosed(
            "runtime pretouch alignment must be positive",
        ));
    }
    let remainder = value % alignment;
    if remainder == 0 {
        return Ok(value);
    }
    value
        .checked_add(alignment - remainder)
        .ok_or(DcqError::FailClosed("runtime pretouch alignment overflow"))
}

/// Resolved pretouch policy used by runtime segment mappings.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum RuntimeMappedSegmentPretouchMode {
    /// Populate pages before the append cursor reaches them.
    Populate,
    /// Explicitly touch pages before the append cursor reaches them.
    #[default]
    Touch,
    /// Lock touched pages into the resident set.
    Lock,
    /// Request prefetch before the append cursor reaches pages.
    Prefetch,
}

impl RuntimeMappedSegmentPretouchMode {
    /// Stable numeric code for metrics and evidence.
    pub const fn code(self) -> u64 {
        match self {
            Self::Populate => 1,
            Self::Touch => 2,
            Self::Lock => 3,
            Self::Prefetch => 4,
        }
    }

    /// Stable config/evidence label.
    pub const fn label(self) -> &'static str {
        match self {
            Self::Populate => "populate",
            Self::Touch => "touch",
            Self::Lock => "lock",
            Self::Prefetch => "prefetch",
        }
    }

    /// Parse a stable config label.
    pub fn from_label(label: &str) -> Result<Self> {
        match label {
            "populate" => Ok(Self::Populate),
            "touch" => Ok(Self::Touch),
            "lock" => Ok(Self::Lock),
            "prefetch" => Ok(Self::Prefetch),
            _ => Err(DcqError::InvalidFormat(
                "pretouch_mode",
                "must be populate, touch, lock, or prefetch",
            )),
        }
    }
}

/// Snapshot of runtime mapped-segment pretouch policy and progress.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RuntimeMappedSegmentPretouchSnapshot {
    /// Stable mode code from [`RuntimeMappedSegmentPretouchMode::code`].
    pub mode_code: u64,
    /// Whether adaptive pretouch is enabled by the resolved policy.
    pub adaptive_enabled: bool,
    /// Configured pretouch CPU budget percentage.
    pub cpu_budget_pct: u8,
    /// Explicit page-touch stride.
    pub stride_bytes: u64,
    /// Minimum runway window ahead of the write cursor.
    pub window_bytes: u64,
    /// Maximum runway extension target ahead of the write cursor.
    pub window_max_bytes: u64,
    /// Number of offsets explicitly touched in the active mapping.
    pub touched_offsets: u64,
    /// Mapped segment bytes.
    pub mapped_bytes: u64,
    /// Exclusive byte end already pretouched in the active mapping.
    pub pretouched_end_bytes: u64,
}

/// Resolved pretouch policy used by runtime segment mappings.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RuntimeMappedSegmentPretouchConfig {
    mode: RuntimeMappedSegmentPretouchMode,
    window_bytes: u64,
    window_max_bytes: u64,
    stride_bytes: u64,
    adaptive_enabled: bool,
    cpu_budget_pct: u8,
}

impl RuntimeMappedSegmentPretouchConfig {
    /// Resolve a page-aligned default from the append block size.
    pub fn from_append_limits(append_limits: AppendLimits) -> Result<Self> {
        let page_size_bytes = runtime_pretouch_page_size_bytes()?;
        Self::from_append_limits_with_page_size_bytes(append_limits, page_size_bytes)
    }

    pub(crate) fn from_append_limits_with_page_size_bytes(
        append_limits: AppendLimits,
        page_size_bytes: u64,
    ) -> Result<Self> {
        let stride_bytes = page_size_bytes;
        let window_bytes = align_up_u64(
            u64::from(append_limits.block_bytes_total_max)
                .max(page_size_bytes)
                .max(RUNTIME_MAPPED_SEGMENT_PRETOUCH_STRIDE_BYTES_DEFAULT),
            page_size_bytes,
        )?;
        Self::new_with_page_size_bytes(window_bytes, None, stride_bytes, page_size_bytes)
    }

    /// Build a runtime pretouch policy, validating page-size alignment.
    pub fn new(
        window_bytes: u64,
        window_max_bytes: Option<u64>,
        stride_bytes: u64,
    ) -> Result<Self> {
        Self::new_full(
            RuntimeMappedSegmentPretouchMode::default(),
            window_bytes,
            window_max_bytes,
            stride_bytes,
            RUNTIME_MAPPED_SEGMENT_PRETOUCH_ADAPTIVE_ENABLED_DEFAULT,
            RUNTIME_MAPPED_SEGMENT_PRETOUCH_CPU_BUDGET_PCT_DEFAULT,
        )
    }

    /// Build a runtime pretouch policy from the full resolved config surface.
    pub fn new_full(
        mode: RuntimeMappedSegmentPretouchMode,
        window_bytes: u64,
        window_max_bytes: Option<u64>,
        stride_bytes: u64,
        adaptive_enabled: bool,
        cpu_budget_pct: u8,
    ) -> Result<Self> {
        Self::new_full_with_page_size_bytes(
            mode,
            window_bytes,
            window_max_bytes,
            stride_bytes,
            adaptive_enabled,
            cpu_budget_pct,
            runtime_pretouch_page_size_bytes()?,
        )
    }

    pub(crate) fn new_with_page_size_bytes(
        window_bytes: u64,
        window_max_bytes: Option<u64>,
        stride_bytes: u64,
        page_size_bytes: u64,
    ) -> Result<Self> {
        Self::new_full_with_page_size_bytes(
            RuntimeMappedSegmentPretouchMode::default(),
            window_bytes,
            window_max_bytes,
            stride_bytes,
            RUNTIME_MAPPED_SEGMENT_PRETOUCH_ADAPTIVE_ENABLED_DEFAULT,
            RUNTIME_MAPPED_SEGMENT_PRETOUCH_CPU_BUDGET_PCT_DEFAULT,
            page_size_bytes,
        )
    }

    pub(crate) fn new_full_with_page_size_bytes(
        mode: RuntimeMappedSegmentPretouchMode,
        window_bytes: u64,
        window_max_bytes: Option<u64>,
        stride_bytes: u64,
        adaptive_enabled: bool,
        cpu_budget_pct: u8,
        page_size_bytes: u64,
    ) -> Result<Self> {
        if !matches!(mode, RuntimeMappedSegmentPretouchMode::Touch) {
            return Err(DcqError::FailClosed(
                "runtime pretouch mode is not implemented for mapped-segment runway",
            ));
        }
        if cpu_budget_pct > 100 {
            return Err(DcqError::InvalidFormat(
                "pretouch_cpu_budget_pct",
                "must be <= 100",
            ));
        }
        if adaptive_enabled {
            return Err(DcqError::FailClosed(
                "runtime adaptive pretouch CPU budgeting is not implemented",
            ));
        }
        if cpu_budget_pct != 0 {
            return Err(DcqError::InvalidFormat(
                "pretouch_cpu_budget_pct",
                "must be 0 when pretouch_adaptive_enabled=false",
            ));
        }
        let window_max_bytes = match window_max_bytes {
            Some(value) => value,
            None => window_bytes.checked_mul(2).ok_or(DcqError::FailClosed(
                "runtime pretouch default max window overflow",
            ))?,
        };
        crate::writeback::validate_pretouch_policy(crate::writeback::PretouchPolicy {
            stride_bytes,
            window_bytes,
            window_max_bytes: Some(window_max_bytes),
            page_size_bytes,
            latency_p99_us_max: u64::MAX,
        })?;
        Ok(Self {
            mode,
            window_bytes,
            window_max_bytes,
            stride_bytes,
            adaptive_enabled,
            cpu_budget_pct,
        })
    }

    /// Resolved pretouch mode.
    pub const fn mode(self) -> RuntimeMappedSegmentPretouchMode {
        self.mode
    }

    /// Minimum populated bytes ahead of the write head.
    pub const fn window_bytes(self) -> u64 {
        self.window_bytes
    }

    /// Maximum populated bytes ahead of the write head.
    pub const fn window_max_bytes(self) -> u64 {
        self.window_max_bytes
    }

    /// Granularity used for explicit page touches.
    pub const fn stride_bytes(self) -> u64 {
        self.stride_bytes
    }

    /// Whether adaptive pretouch is enabled.
    pub const fn adaptive_enabled(self) -> bool {
        self.adaptive_enabled
    }

    /// Configured pretouch CPU budget percentage.
    pub const fn cpu_budget_pct(self) -> u8 {
        self.cpu_budget_pct
    }
}

pub(crate) fn runtime_elapsed_ns(start: RuntimeTimingStart) -> u64 {
    start.elapsed_ns()
}

pub(crate) fn runtime_duration_ns(start: RuntimeTimingStart, end: RuntimeTimingStart) -> u64 {
    start.duration_until_ns(end)
}
