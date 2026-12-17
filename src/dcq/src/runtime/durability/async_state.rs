use super::*;

pub(crate) struct SingleRawCapturePayload<'a>(pub(crate) &'a [u8]);

impl RawCapturePayloadBatch for SingleRawCapturePayload<'_> {
    #[inline(always)]
    fn raw_capture_payload_count(&self) -> usize {
        1
    }

    #[inline(always)]
    fn raw_capture_payload(&self, index: usize) -> &[u8] {
        debug_assert_eq!(index, 0);
        self.0
    }
}

/// Runtime normalization/eligibility gate input.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RuntimeNormalizationInput<'a> {
    /// Pinned eligibility table loaded from static JSON at startup.
    pub eligibility_table: &'a EligibilityTable,
    /// Surface key used to resolve `(surface, rtype)` policy.
    pub surface: &'a str,
    /// DBN rtype.
    pub rtype: u16,
    /// Normalized `ts_event` value.
    pub ts_event: u64,
    /// Whether payload parsing was invoked.
    pub payload_parsing_invoked: bool,
    /// Whether this check runs on the hot path.
    pub on_hot_path: bool,
}

/// Durability-lane state tracked across barrier commits.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RuntimeDurabilityState {
    /// Next commit-group id to assign.
    pub next_group_id: u64,
    /// Next byte boundary reserved in segment address space.
    pub reserved_end_bytes: u64,
    /// Highest sealed byte boundary copied into the mapped segment.
    pub written_end_bytes: u64,
    /// Highest sealed byte boundary submitted to the barrier lane.
    pub barrier_submitted_end_bytes: u64,
    /// Last committed byte boundary (exclusive).
    pub committed_end_bytes: u64,
    /// Last committed candidate NORMALIZED_DBN record sequence (exclusive).
    pub committed_candidate_seq: u64,
    /// Last committed terminalized candidate sequence (exclusive).
    pub candidate_disposition_seq_next: u64,
    /// Last committed replay record sequence (exclusive).
    pub committed_replay_seq_next: u64,
    /// Next capture sequence on a raw writer. On a candidate writer this is
    /// the durable raw disposition cursor used for recovery and retention.
    pub raw_disposition_seq_next: u64,
}

impl Default for RuntimeDurabilityState {
    fn default() -> Self {
        Self {
            next_group_id: 1,
            reserved_end_bytes: DATA_START as u64,
            written_end_bytes: DATA_START as u64,
            barrier_submitted_end_bytes: DATA_START as u64,
            committed_end_bytes: DATA_START as u64,
            committed_candidate_seq: 0,
            candidate_disposition_seq_next: 0,
            committed_replay_seq_next: 0,
            raw_disposition_seq_next: 0,
        }
    }
}

/// Monotonic async durability cursors for one capture lineage.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RuntimeAsyncDurabilityCursors {
    /// FastQueue-drained records copied into DCQ volatile staging.
    pub staged_seq: u64,
    /// Raw CommitMarker-covered completion cursor.
    pub durable_seq: u64,
    /// Local replay/proof cursor after committed raw has fed terminal candidate work.
    pub proven_seq: u64,
    /// Downstream durable ACK cursor, or the local proof cursor for local-only evaluation.
    pub acked_seq: u64,
}

impl RuntimeAsyncDurabilityCursors {
    /// Validate `acked <= proven <= durable <= staged`.
    pub fn validate(self) -> Result<()> {
        if self.acked_seq > self.proven_seq {
            return Err(DcqError::HardStop(
                "async durability acked cursor exceeds proven cursor",
            ));
        }
        if self.proven_seq > self.durable_seq {
            return Err(DcqError::HardStop(
                "async durability proven cursor exceeds durable cursor",
            ));
        }
        if self.durable_seq > self.staged_seq {
            return Err(DcqError::HardStop(
                "async durability durable cursor exceeds staged cursor",
            ));
        }
        Ok(())
    }

    /// Return record backlogs between adjacent async durability stages.
    pub fn backlog(self) -> Result<RuntimeAsyncDurabilityBacklog> {
        self.validate()?;
        Ok(RuntimeAsyncDurabilityBacklog {
            staged_minus_durable_records: self.staged_seq - self.durable_seq,
            staged_minus_proven_records: self.staged_seq - self.proven_seq,
            durable_minus_proven_records: self.durable_seq - self.proven_seq,
            proven_minus_acked_records: self.proven_seq - self.acked_seq,
        })
    }
}

/// Record backlog between async durability stages.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RuntimeAsyncDurabilityBacklog {
    /// Records staged into DCQ but not yet raw durable.
    pub staged_minus_durable_records: u64,
    /// Records staged into DCQ but not yet replay/proven locally.
    pub staged_minus_proven_records: u64,
    /// Records raw durable but not yet replay/proven locally.
    pub durable_minus_proven_records: u64,
    /// Records locally proven but not downstream ACKed.
    pub proven_minus_acked_records: u64,
}

/// Volatile records/bytes staged toward raw durability but not yet ordered raw
/// durable.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RuntimeAsyncDurabilityVolatileResidence {
    /// Records copied into raw staging or submitted to a raw barrier but not yet durable.
    pub records: u64,
    /// Resident bytes copied into raw staging or submitted to a raw barrier but not yet durable.
    pub bytes: u64,
    /// Age of the oldest staged-not-raw-durable record in nanoseconds.
    pub oldest_age_ns: u64,
}

impl RuntimeAsyncDurabilityBacklog {
    const fn max_u64(left: u64, right: u64) -> u64 {
        if left > right {
            left
        } else {
            right
        }
    }

    /// Raw capture backlog that can threaten the local FQ->DCQ capture chain.
    pub const fn capture_backlog_records(self) -> u64 {
        self.staged_minus_durable_records
    }

    /// Largest adjacent backlog across local capture/proof and downstream ACK stages.
    pub const fn max_records(self) -> u64 {
        Self::max_u64(
            Self::max_u64(
                self.capture_backlog_records(),
                self.durable_minus_proven_records,
            ),
            self.proven_minus_acked_records,
        )
    }
}

/// Coarse async durability state for capture-safety control and telemetry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum RuntimeAsyncDurabilityHealthState {
    /// Backlog is below configured warning thresholds.
    Healthy,
    /// Async durability backlog is visible but still inside warning margins.
    Degraded,
    /// Async durability backlog crossed the configured critical threshold.
    Critical,
    /// Async durability backlog or FastQueue headroom crossed an unsafe threshold.
    Unsafe,
}

impl RuntimeAsyncDurabilityHealthState {
    /// Stable numeric code for low-cardinality metrics.
    pub const fn code(self) -> u64 {
        match self {
            Self::Healthy => 0,
            Self::Degraded => 1,
            Self::Critical => 2,
            Self::Unsafe => 3,
        }
    }

    /// Stable label for logs/readiness payloads.
    pub const fn label(self) -> &'static str {
        match self {
            Self::Healthy => "healthy",
            Self::Degraded => "degraded",
            Self::Critical => "critical",
            Self::Unsafe => "unsafe",
        }
    }
}

/// Static threshold policy for async durability backlog evaluation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RuntimeAsyncDurabilityPolicy {
    /// Backlog where telemetry moves from healthy to degraded. `0` disables.
    pub degraded_backlog_records: u64,
    /// Backlog where health moves to critical. `0` disables.
    pub critical_backlog_records: u64,
    /// Backlog where health moves to unsafe. `0` disables.
    pub unsafe_backlog_records: u64,
    /// Minimum remaining FastQueue overwrite headroom. `0` disables.
    pub min_fq_overwrite_headroom_records: u64,
    /// Volatile staged-not-raw-durable bytes where capture admission is protected. `0` disables.
    pub critical_volatile_residence_bytes: u64,
    /// Volatile staged-not-raw-durable bytes where capture must isolate the scope. `0` disables.
    pub unsafe_volatile_residence_bytes: u64,
    /// Volatile staged-not-raw-durable oldest-record age where capture admission is protected. `0` disables.
    pub critical_volatile_residence_age_ns: u64,
    /// Volatile staged-not-raw-durable oldest-record age where capture must isolate the scope.
    /// `0` disables.
    pub unsafe_volatile_residence_age_ns: u64,
}

impl Default for RuntimeAsyncDurabilityPolicy {
    fn default() -> Self {
        Self {
            degraded_backlog_records: 1_024,
            critical_backlog_records: 8_192,
            unsafe_backlog_records: 65_536,
            min_fq_overwrite_headroom_records: 1,
            critical_volatile_residence_bytes: 0,
            unsafe_volatile_residence_bytes: 0,
            critical_volatile_residence_age_ns: 0,
            unsafe_volatile_residence_age_ns: 0,
        }
    }
}

impl RuntimeAsyncDurabilityPolicy {
    /// Validate enabled thresholds are monotonic.
    pub fn validate(self) -> Result<()> {
        if self.degraded_backlog_records != 0
            && self.critical_backlog_records != 0
            && self.degraded_backlog_records > self.critical_backlog_records
        {
            return Err(DcqError::FailClosed(
                "async durability degraded threshold exceeds critical threshold",
            ));
        }
        if self.critical_backlog_records != 0
            && self.unsafe_backlog_records != 0
            && self.critical_backlog_records > self.unsafe_backlog_records
        {
            return Err(DcqError::FailClosed(
                "async durability critical threshold exceeds unsafe threshold",
            ));
        }
        if self.critical_volatile_residence_bytes != 0
            && self.unsafe_volatile_residence_bytes != 0
            && self.critical_volatile_residence_bytes > self.unsafe_volatile_residence_bytes
        {
            return Err(DcqError::FailClosed(
                "async durability volatile byte critical threshold exceeds unsafe threshold",
            ));
        }
        if self.critical_volatile_residence_age_ns != 0
            && self.unsafe_volatile_residence_age_ns != 0
            && self.critical_volatile_residence_age_ns > self.unsafe_volatile_residence_age_ns
        {
            return Err(DcqError::FailClosed(
                "async durability volatile age critical threshold exceeds unsafe threshold",
            ));
        }
        Ok(())
    }
}

/// Inputs for async durability backlog evaluation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RuntimeAsyncDurabilityInput {
    /// Current durability-stage cursors.
    pub cursors: RuntimeAsyncDurabilityCursors,
    /// Current volatile staged-not-raw-durable residence snapshot.
    pub volatile_residence: RuntimeAsyncDurabilityVolatileResidence,
    /// Remaining FastQueue overwrite headroom in records, if available.
    pub fq_overwrite_headroom_records: Option<u64>,
    /// Static threshold policy.
    pub policy: RuntimeAsyncDurabilityPolicy,
}

/// Async durability backlog classification.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RuntimeAsyncDurabilityDecision {
    /// Validated input cursors.
    pub cursors: RuntimeAsyncDurabilityCursors,
    /// Derived backlog.
    pub backlog: RuntimeAsyncDurabilityBacklog,
    /// Volatile staged-not-raw-durable residence used for the decision.
    pub volatile_residence: RuntimeAsyncDurabilityVolatileResidence,
    /// Current health state.
    pub health: RuntimeAsyncDurabilityHealthState,
    /// True when the runtime must protect capture margins before accepting more work.
    pub capture_protection_required: bool,
    /// True when guarantee-claiming capture requires `isolate_scope_hard_stop`.
    pub isolate_scope_hard_stop_required: bool,
}

/// Evaluate async durability backlog without touching the append hot path.
pub fn evaluate_runtime_async_durability(
    input: RuntimeAsyncDurabilityInput,
) -> Result<RuntimeAsyncDurabilityDecision> {
    input.policy.validate()?;
    let backlog = input.cursors.backlog()?;
    let backlog_records = backlog.max_records();
    let capture_backlog_records = backlog.capture_backlog_records();
    let volatile_residence_bytes_unsafe = input.policy.unsafe_volatile_residence_bytes != 0
        && input.volatile_residence.bytes >= input.policy.unsafe_volatile_residence_bytes;
    let volatile_residence_age_unsafe = input.policy.unsafe_volatile_residence_age_ns != 0
        && input.volatile_residence.oldest_age_ns >= input.policy.unsafe_volatile_residence_age_ns;
    let volatile_residence_unsafe =
        volatile_residence_bytes_unsafe || volatile_residence_age_unsafe;
    let volatile_residence_critical = volatile_residence_unsafe
        || (input.policy.critical_volatile_residence_bytes != 0
            && input.volatile_residence.bytes >= input.policy.critical_volatile_residence_bytes)
        || (input.policy.critical_volatile_residence_age_ns != 0
            && input.volatile_residence.oldest_age_ns
                >= input.policy.critical_volatile_residence_age_ns);
    // Staged->durable lag is the only backlog that directly consumes
    // FastQueue overwrite headroom, but proof/ACK lag is still a bounded
    // operation invariant: once any async durability tier crosses the unsafe
    // backlog threshold, capture must isolate the affected scope instead of
    // treating the lag as telemetry-only.
    let headroom_unsafe = input.policy.min_fq_overwrite_headroom_records != 0
        && input
            .fq_overwrite_headroom_records
            .is_some_and(|headroom| headroom <= input.policy.min_fq_overwrite_headroom_records);
    let backlog_unsafe = input.policy.unsafe_backlog_records != 0
        && backlog_records >= input.policy.unsafe_backlog_records;
    let backlog_critical = backlog_unsafe
        || (input.policy.critical_backlog_records != 0
            && backlog_records >= input.policy.critical_backlog_records);
    let capture_backlog_threatens_fq = input
        .fq_overwrite_headroom_records
        .map(|headroom| capture_backlog_records >= headroom)
        .unwrap_or(true);
    let capture_unsafe = headroom_unsafe
        || (capture_backlog_threatens_fq
            && input.policy.unsafe_backlog_records != 0
            && capture_backlog_records >= input.policy.unsafe_backlog_records);
    let capture_critical = capture_unsafe
        || (capture_backlog_threatens_fq
            && input.policy.critical_backlog_records != 0
            && capture_backlog_records >= input.policy.critical_backlog_records);
    let health = if headroom_unsafe || backlog_unsafe || volatile_residence_unsafe {
        RuntimeAsyncDurabilityHealthState::Unsafe
    } else if (input.policy.critical_backlog_records != 0
        && backlog_records >= input.policy.critical_backlog_records)
        || volatile_residence_critical
    {
        RuntimeAsyncDurabilityHealthState::Critical
    } else if input.policy.degraded_backlog_records != 0
        && backlog_records >= input.policy.degraded_backlog_records
    {
        RuntimeAsyncDurabilityHealthState::Degraded
    } else {
        RuntimeAsyncDurabilityHealthState::Healthy
    };
    Ok(RuntimeAsyncDurabilityDecision {
        cursors: input.cursors,
        backlog,
        volatile_residence: input.volatile_residence,
        health,
        capture_protection_required: capture_critical
            || backlog_critical
            || volatile_residence_critical,
        isolate_scope_hard_stop_required: capture_unsafe
            || backlog_unsafe
            || volatile_residence_unsafe,
    })
}
