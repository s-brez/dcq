//! ReplayAdmission metadata and replay-sequence state.

use std::collections::VecDeque;

use smallvec::{smallvec, SmallVec};

use crate::error::{DcqError, Result};

/// Admit range metadata payload.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReplayAdmitRange {
    /// Inclusive begin candidate sequence.
    pub candidate_seq_begin: u64,
    /// Exclusive end candidate sequence.
    pub candidate_seq_end: u64,
}

/// Exclude range metadata payload.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReplayExcludeRange {
    /// Inclusive begin candidate sequence.
    pub candidate_seq_begin: u64,
    /// Exclusive end candidate sequence.
    pub candidate_seq_end: u64,
}

/// Running replay_admission state.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ReplayAdmissionState {
    /// Last committed candidate sequence (exclusive).
    pub candidate_disposition_seq_next: u64,
    /// Last committed replay sequence (exclusive).
    pub replay_seq: u64,
}

impl ReplayAdmissionState {
    /// Apply one replay-admit range.
    pub fn apply_replay_admit_range(&mut self, range: ReplayAdmitRange) -> Result<()> {
        if range.candidate_seq_end <= range.candidate_seq_begin {
            return Err(DcqError::InvalidFormat(
                "replay_admit_range",
                "end must be greater than begin",
            ));
        }
        if range.candidate_seq_begin != self.candidate_disposition_seq_next {
            return Err(DcqError::HardStop(
                "replay admit range candidate sequence is non-contiguous",
            ));
        }
        let admitted = range
            .candidate_seq_end
            .saturating_sub(range.candidate_seq_begin);
        self.candidate_disposition_seq_next = range.candidate_seq_end;
        self.replay_seq = self.replay_seq.saturating_add(admitted);
        Ok(())
    }

    /// Apply one replay-exclude range.
    pub fn apply_replay_exclude_range(&mut self, range: ReplayExcludeRange) -> Result<()> {
        if range.candidate_seq_end <= range.candidate_seq_begin {
            return Err(DcqError::InvalidFormat(
                "replay_exclude_range",
                "end must be greater than begin",
            ));
        }
        if range.candidate_seq_begin != self.candidate_disposition_seq_next {
            return Err(DcqError::HardStop(
                "replay exclude range candidate sequence is non-contiguous",
            ));
        }
        self.candidate_disposition_seq_next = range.candidate_seq_end;
        Ok(())
    }
}

/// Pending metadata queue for background coalescing/rate limiting.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReplayAdmissionMetadata {
    /// ReplayAdmission metadata record.
    Admit(ReplayAdmitRange),
    /// Exclude metadata record.
    Exclude(ReplayExcludeRange),
}

/// Inline replay-admission metadata records carried through the post-raw
/// proof/admission path before spilling to heap storage.
pub const REPLAY_ADMISSION_INLINE_METADATA: usize = 4;

/// Inline terminal ranges retained by the replay-admission coalescer before
/// spilling to heap storage.
const REPLAY_ADMISSION_INLINE_TERMINAL_RANGES: usize = 4;

/// Fail-closed detail used when the coalescer must emit before accepting more
/// fragmented terminal ranges without spilling to heap storage.
pub const REPLAY_ADMISSION_PENDING_RANGE_CAPACITY_EXHAUSTED: &str =
    "replay_admission coalescer pending range capacity exhausted";

type TerminalRangeBatch = SmallVec<[TerminalRange; REPLAY_ADMISSION_INLINE_TERMINAL_RANGES]>;

/// Bounded replay-admission metadata batch.
///
/// The common production post-raw path emits one homogeneous replay-admission
/// range per coalescer tick. Keep that case inline so the proof/admission
/// follow-up path does not allocate only to carry metadata records.
pub type ReplayAdmissionMetadataBatch =
    SmallVec<[ReplayAdmissionMetadata; REPLAY_ADMISSION_INLINE_METADATA]>;

/// Lane identity used to enforce replay_admission-coalescer placement.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReplayAdmissionLane {
    /// Background agent lane (required).
    BackgroundAgent,
    /// Writer append lane (forbidden for coalescing decisions).
    WriterAppend,
}

/// Terminal disposition for a decided candidate range.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TerminalDisposition {
    /// Admit the range to replay.
    Admit,
    /// Terminally exclude from replay the range.
    Exclude,
}

/// One decided terminal range pending metadata emission.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TerminalRange {
    /// Terminal disposition.
    pub disposition: TerminalDisposition,
    /// Inclusive begin candidate sequence.
    pub candidate_seq_begin: u64,
    /// Exclusive end candidate sequence.
    pub candidate_seq_end: u64,
    /// Pending NORMALIZED_DBN bytes represented by this range.
    pub pending_bytes: u64,
    /// Monotonic timestamp (microseconds) when the range became terminal-decided.
    pub decided_at_us: u64,
}

impl TerminalRange {
    /// Record count in this range.
    pub fn record_count(self) -> u64 {
        self.candidate_seq_end
            .saturating_sub(self.candidate_seq_begin)
    }

    fn to_metadata(self) -> ReplayAdmissionMetadata {
        match self.disposition {
            TerminalDisposition::Admit => ReplayAdmissionMetadata::Admit(ReplayAdmitRange {
                candidate_seq_begin: self.candidate_seq_begin,
                candidate_seq_end: self.candidate_seq_end,
            }),
            TerminalDisposition::Exclude => ReplayAdmissionMetadata::Exclude(ReplayExcludeRange {
                candidate_seq_begin: self.candidate_seq_begin,
                candidate_seq_end: self.candidate_seq_end,
            }),
        }
    }
}

/// Runtime bounds for replay_admission coalescing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReplayAdmissionCoalescerConfig {
    /// Max time (us) between terminal decision and emitted metadata.
    pub replay_admission_max_delay_us: u64,
    /// Max pending terminal-decided records waiting for metadata emission.
    pub replay_admission_max_pending_records: u64,
    /// Max pending terminal-decided payload bytes waiting for metadata emission.
    pub replay_admission_max_pending_bytes: u64,
    /// Minimum record count per metadata record unless forced by bounds.
    pub replay_admission_min_range_records: u64,
    /// Max metadata blocks per 1s window.
    pub replay_admission_blocks_per_sec_max: u64,
}

impl ReplayAdmissionCoalescerConfig {
    fn validate(self) -> Result<Self> {
        if self.replay_admission_max_delay_us == 0
            || self.replay_admission_max_pending_records == 0
            || self.replay_admission_max_pending_bytes == 0
            || self.replay_admission_min_range_records == 0
            || self.replay_admission_blocks_per_sec_max == 0
        {
            return Err(DcqError::FailClosed(
                "replay_admission coalescer config bounds must be > 0",
            ));
        }
        Ok(self)
    }
}

/// Emission outcome for one coalescer tick.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ReplayAdmissionEmitOutcome {
    /// Metadata ranges to append as metadata-only blocks.
    pub emitted: ReplayAdmissionMetadataBatch,
    /// Whether writer NORMALIZED_DBN admission must pause until this emission occurs.
    pub stop_data_admission: bool,
    /// Forced-small metadata emission count in this tick.
    pub forced_small_emissions: u64,
}

/// Deterministic replay_admission coalescer state.
#[derive(Debug)]
pub struct ReplayAdmissionCoalescer {
    config: ReplayAdmissionCoalescerConfig,
    pending: TerminalRangeBatch,
    pending_records: u64,
    pending_bytes: u64,
    forced_small_total: u64,
    rate_window_start_us: Option<u64>,
    emitted_in_window: u64,
    consecutive_rate_violations: u8,
}

impl ReplayAdmissionCoalescer {
    /// Create a coalescer with mandatory bounded configuration.
    pub fn new(config: ReplayAdmissionCoalescerConfig) -> Result<Self> {
        Ok(Self {
            config: config.validate()?,
            pending: TerminalRangeBatch::new(),
            pending_records: 0,
            pending_bytes: 0,
            forced_small_total: 0,
            rate_window_start_us: None,
            emitted_in_window: 0,
            consecutive_rate_violations: 0,
        })
    }

    /// Register one terminal-decided range.
    ///
    /// Coalescing decisions are background-only; writer-lane callers fail closed.
    pub fn register_terminal_range(
        &mut self,
        lane: ReplayAdmissionLane,
        range: TerminalRange,
    ) -> Result<()> {
        if lane != ReplayAdmissionLane::BackgroundAgent {
            return Err(DcqError::FailClosed(
                "replay_admission eligibility/coalescing must run on background agent lane",
            ));
        }
        if range.candidate_seq_end <= range.candidate_seq_begin {
            return Err(DcqError::InvalidFormat(
                "terminal_range",
                "end must be greater than begin",
            ));
        }
        if let Some(last) = self.pending.last().copied() {
            if range.candidate_seq_begin < last.candidate_seq_end {
                return Err(DcqError::HardStop(
                    "terminal range overlap detected in replay_admission coalescer",
                ));
            }
            if range.candidate_seq_begin > last.candidate_seq_end {
                return Err(DcqError::HardStop(
                    "terminal range gap detected in replay_admission coalescer",
                ));
            }
            if range.decided_at_us < last.decided_at_us {
                return Err(DcqError::FailClosed(
                    "terminal range decision timestamps must be monotonic",
                ));
            }
        }
        let record_count = range.record_count();
        let merges_with_last = self.pending.last().is_some_and(|last| {
            last.disposition == range.disposition
                && last.candidate_seq_end == range.candidate_seq_begin
        });
        if merges_with_last {
            self.pending_records = self.pending_records.saturating_add(record_count);
            self.pending_bytes = self.pending_bytes.saturating_add(range.pending_bytes);
            let last = self.pending.last_mut().expect("merge candidate checked");
            last.candidate_seq_end = range.candidate_seq_end;
            last.pending_bytes = last.pending_bytes.saturating_add(range.pending_bytes);
        } else {
            if self.pending.len() >= self.pending.capacity() {
                return Err(DcqError::FailClosed(
                    REPLAY_ADMISSION_PENDING_RANGE_CAPACITY_EXHAUSTED,
                ));
            }
            self.pending_records = self.pending_records.saturating_add(record_count);
            self.pending_bytes = self.pending_bytes.saturating_add(range.pending_bytes);
            self.pending.push(range);
        }
        Ok(())
    }

    /// Emit minimal coalesced replay admission/exclusion metadata ranges when required.
    pub fn emit_ready_ranges(
        &mut self,
        lane: ReplayAdmissionLane,
        now_us: u64,
        certified: bool,
    ) -> Result<ReplayAdmissionEmitOutcome> {
        if lane != ReplayAdmissionLane::BackgroundAgent {
            return Err(DcqError::FailClosed(
                "replay_admission metadata emission must run on background agent lane",
            ));
        }
        if self.pending.is_empty() {
            return Ok(ReplayAdmissionEmitOutcome::default());
        }
        let force_emit = self.force_emit_due(now_us);

        if let Some(range) = self.coalesce_pending_homogeneous_range()? {
            if !force_emit && range.record_count() < self.config.replay_admission_min_range_records
            {
                return Ok(ReplayAdmissionEmitOutcome::default());
            }
            self.apply_emission_rate_gate(now_us, 1, certified)?;
            let forced_small_emissions = u64::from(
                force_emit && range.record_count() < self.config.replay_admission_min_range_records,
            );
            self.forced_small_total = self
                .forced_small_total
                .saturating_add(forced_small_emissions);
            self.clear_pending();
            return Ok(ReplayAdmissionEmitOutcome {
                emitted: smallvec![range.to_metadata()],
                stop_data_admission: force_emit,
                forced_small_emissions,
            });
        }

        let coalesced = self.coalesce_pending_ranges()?;
        if !force_emit
            && coalesced
                .iter()
                .any(|range| range.record_count() < self.config.replay_admission_min_range_records)
        {
            return Ok(ReplayAdmissionEmitOutcome::default());
        }

        let emitted_blocks = coalesced.len() as u64;
        self.apply_emission_rate_gate(now_us, emitted_blocks, certified)?;

        let forced_small_emissions = if force_emit {
            coalesced
                .iter()
                .filter(|range| {
                    range.record_count() < self.config.replay_admission_min_range_records
                })
                .count() as u64
        } else {
            0
        };
        self.forced_small_total = self
            .forced_small_total
            .saturating_add(forced_small_emissions);
        self.clear_pending();

        let mut emitted = ReplayAdmissionMetadataBatch::new();
        for range in coalesced {
            if emitted.len() >= emitted.capacity() {
                return Err(DcqError::FailClosed(
                    "replay_admission metadata emission capacity exhausted",
                ));
            }
            emitted.push(range.to_metadata());
        }

        Ok(ReplayAdmissionEmitOutcome {
            emitted,
            stop_data_admission: force_emit,
            forced_small_emissions,
        })
    }

    /// Total pending terminal-decided records.
    pub fn pending_records(&self) -> u64 {
        self.pending_records
    }

    /// Total pending terminal-decided bytes.
    pub fn pending_bytes(&self) -> u64 {
        self.pending_bytes
    }

    /// Whether pending terminal-decided ranges have reached the hard coalescer
    /// emission boundary.
    pub fn force_emit_due(&self, now_us: u64) -> bool {
        let Some(oldest) = self.pending.first() else {
            return false;
        };
        now_us.saturating_sub(oldest.decided_at_us) >= self.config.replay_admission_max_delay_us
            || self.pending_records() > self.config.replay_admission_max_pending_records
            || self.pending_bytes() > self.config.replay_admission_max_pending_bytes
    }

    /// Whether pending terminal ranges are large enough that a background owner
    /// should prefer completion/admission polling over waiting for the next
    /// coarse dispatch boundary.
    pub fn pending_pressure(&self) -> bool {
        if self.pending.is_empty() {
            return false;
        }
        let record_pressure = self
            .config
            .replay_admission_max_pending_records
            .saturating_div(2)
            .max(1);
        let byte_pressure = self
            .config
            .replay_admission_max_pending_bytes
            .saturating_div(2)
            .max(1);
        self.pending_records() >= record_pressure || self.pending_bytes() >= byte_pressure
    }

    /// Total forced-small emissions since coalescer initialization.
    pub fn forced_small_total(&self) -> u64 {
        self.forced_small_total
    }

    fn coalesce_pending_ranges(&self) -> Result<TerminalRangeBatch> {
        let mut out = TerminalRangeBatch::new();
        for range in &self.pending {
            if let Some(last) = out.last_mut() {
                if last.disposition == range.disposition
                    && last.candidate_seq_end == range.candidate_seq_begin
                {
                    last.candidate_seq_end = range.candidate_seq_end;
                    last.pending_bytes = last.pending_bytes.saturating_add(range.pending_bytes);
                    continue;
                }
            }
            if out.len() >= out.capacity() {
                return Err(DcqError::FailClosed(
                    "replay_admission coalesced range capacity exhausted",
                ));
            }
            out.push(*range);
        }
        if out.is_empty() {
            return Err(DcqError::FailClosed(
                "replay_admission coalescer produced empty output for non-empty pending input",
            ));
        }
        Ok(out)
    }

    fn coalesce_pending_homogeneous_range(&self) -> Result<Option<TerminalRange>> {
        let Some(first) = self.pending.first().copied() else {
            return Err(DcqError::FailClosed(
                "replay_admission coalescer produced empty output for non-empty pending input",
            ));
        };
        let mut out = first;
        for range in self.pending.iter().skip(1).copied() {
            if out.disposition != range.disposition
                || out.candidate_seq_end != range.candidate_seq_begin
            {
                return Ok(None);
            }
            out.candidate_seq_end = range.candidate_seq_end;
            out.pending_bytes = out.pending_bytes.saturating_add(range.pending_bytes);
        }
        Ok(Some(out))
    }

    fn apply_emission_rate_gate(
        &mut self,
        now_us: u64,
        emitted_blocks: u64,
        certified: bool,
    ) -> Result<()> {
        self.update_rate_window(now_us);
        let projected = self.emitted_in_window.saturating_add(emitted_blocks);
        if projected > self.config.replay_admission_blocks_per_sec_max {
            self.consecutive_rate_violations = self.consecutive_rate_violations.saturating_add(1);
            if certified && self.consecutive_rate_violations >= 2 {
                return Err(DcqError::HardStop(
                    "replay_admission metadata block-rate exceeded in consecutive windows",
                ));
            }
        } else {
            self.consecutive_rate_violations = 0;
        }
        self.emitted_in_window = projected;
        Ok(())
    }

    fn update_rate_window(&mut self, now_us: u64) {
        match self.rate_window_start_us {
            Some(start) if now_us.saturating_sub(start) < 1_000_000 => {}
            _ => {
                self.rate_window_start_us = Some(now_us);
                self.emitted_in_window = 0;
            }
        }
    }

    fn clear_pending(&mut self) {
        self.pending.clear();
        self.pending_records = 0;
        self.pending_bytes = 0;
    }
}

#[cfg(test)]
mod tests;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct PendingReplayAdmission {
    metadata: ReplayAdmissionMetadata,
    pending_bytes: u64,
}

/// Pending metadata queue for background coalescing/rate limiting.
#[derive(Debug)]
pub struct ReplayAdmissionQueue {
    pending: VecDeque<PendingReplayAdmission>,
    max_pending_records: usize,
    max_pending_bytes: u64,
    pending_bytes: u64,
}

impl ReplayAdmissionQueue {
    /// Create queue with max pending limit.
    pub fn new(max_pending_records: usize) -> Result<Self> {
        Self::with_limits(max_pending_records, u64::MAX)
    }

    /// Create queue with explicit records/bytes limits.
    pub fn with_limits(max_pending_records: usize, max_pending_bytes: u64) -> Result<Self> {
        if max_pending_records == 0 {
            return Err(DcqError::InvalidFormat(
                "replay_admission_max_pending_records",
                "must be > 0",
            ));
        }
        if max_pending_bytes == 0 {
            return Err(DcqError::InvalidFormat(
                "replay_admission_max_pending_bytes",
                "must be > 0",
            ));
        }
        let mut pending = VecDeque::new();
        pending
            .try_reserve_exact(max_pending_records)
            .map_err(|_| {
                DcqError::ResourceExhausted("replay_admission queue preallocation failed")
            })?;
        Ok(Self {
            pending,
            max_pending_records,
            max_pending_bytes,
            pending_bytes: 0,
        })
    }

    /// Enqueue replay-admit range with associated pending NORMALIZED_DBN bytes.
    pub fn enqueue_admit(&mut self, range: ReplayAdmitRange, pending_bytes: u64) -> Result<()> {
        self.enqueue(ReplayAdmissionMetadata::Admit(range), pending_bytes)
    }

    /// Enqueue replay-exclude range with associated pending NORMALIZED_DBN bytes.
    pub fn enqueue_exclude(&mut self, range: ReplayExcludeRange, pending_bytes: u64) -> Result<()> {
        self.enqueue(ReplayAdmissionMetadata::Exclude(range), pending_bytes)
    }

    /// Enqueue metadata record.
    pub fn enqueue(&mut self, metadata: ReplayAdmissionMetadata, pending_bytes: u64) -> Result<()> {
        if self.pending.len() >= self.max_pending_records {
            return Err(DcqError::HardStop("replay_admission queue exhausted"));
        }
        if self.pending_bytes.saturating_add(pending_bytes) > self.max_pending_bytes {
            return Err(DcqError::HardStop(
                "replay_admission pending bytes exceeded configured max",
            ));
        }
        self.pending.push_back(PendingReplayAdmission {
            metadata,
            pending_bytes,
        });
        self.pending_bytes = self.pending_bytes.saturating_add(pending_bytes);
        Ok(())
    }

    /// Dequeue one metadata record.
    pub fn dequeue(&mut self) -> Option<ReplayAdmissionMetadata> {
        let item = self.pending.pop_front()?;
        self.pending_bytes = self.pending_bytes.saturating_sub(item.pending_bytes);
        Some(item.metadata)
    }

    /// Current pending NORMALIZED_DBN byte span represented by queued metadata.
    pub const fn pending_bytes(&self) -> u64 {
        self.pending_bytes
    }
}
