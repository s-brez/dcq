//! The sole appender publishes accepted write origins into its bounded barrier ring.
//! The device worker advances physical prefixes independently of completion delivery.
use crate::{DcqError, Result};
use std::sync::atomic::{
    AtomicBool, AtomicU64, AtomicU8,
    Ordering::{Acquire, Relaxed, Release},
};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct SelectedFile {
    pub(crate) inode: u64,
    pub(crate) file_id: u64,
    pub(crate) generation: u16,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct WriteWindow {
    pub(crate) file: SelectedFile,
    mapping: u64,
    pub(crate) first: u64,
    pub(crate) last: u64,
    pub(crate) origin: Instant,
    pub(crate) deadline: Instant,
}
impl WriteWindow {
    pub(crate) fn append(self, next: Self) -> Result<Self> {
        if self.file != next.file
            || self.mapping != next.mapping
            || self.last.checked_add(1) != Some(next.first)
        {
            return Err(DcqError::HardStop("noncontiguous partition write windows"));
        }
        Ok(Self {
            last: next.last,
            origin: self.origin.min(next.origin),
            deadline: self.deadline.min(next.deadline),
            ..self
        })
    }
}
#[derive(Default, Debug)]
struct ReservedGroup {
    first_fill: AtomicU64,
    group: AtomicU64,
    mapping: AtomicU64,
    origin: AtomicU64,
}

// One release publication closes the clock and preserves the first failure
// site. This diagnostic tag carries no authority to retry or isolate a writer.
#[repr(u8)]
#[derive(Debug, Clone, Copy)]
enum ClockFailure {
    DeviceWorker = 1,
    DeadlineCheck,
    FenceStart,
    Unsubmitted,
    Reservation,
    Fill,
    Recovery,
    Selection,
    FenceLock,
}
impl ClockFailure {
    fn name(value: u8) -> Option<&'static str> {
        use ClockFailure::*;
        [
            (DeviceWorker, "device_worker"),
            (DeadlineCheck, "deadline_check"),
            (FenceStart, "fence_start"),
            (Unsubmitted, "unsubmitted"),
            (Reservation, "reservation"),
            (Fill, "fill"),
            (Recovery, "recovery"),
            (Selection, "selection"),
            (FenceLock, "fence_lock"),
        ]
        .into_iter()
        .find_map(|(site, label)| (site as u8 == value).then_some(label))
    }
}

#[derive(Debug)]
pub(crate) struct WriteClock {
    measured_limits: Option<(Instant, Duration)>,
    trace_first_fill: AtomicBool,
    open_first_fill: AtomicU64,
    seal_requested_at: AtomicU64,
    epoch: Instant,
    delay: Duration,
    // The owner initializes capacity from the appender's admitted barrier queue before startup.
    // A cell cannot be reused until the device publishes physical completion for its group.
    slots: OnceLock<Box<[ReservedGroup]>>,
    selected_inode: AtomicU64,
    selected_file_id: AtomicU64,
    selected_generation: AtomicU64,
    mapping_sequence: AtomicU64,
    open_mapping: AtomicU64,
    open_group: AtomicU64,
    open_origin: AtomicU64,
    busy_origin: AtomicU64,
    pending_fill: AtomicBool,
    initialized: AtomicBool,
    issued: AtomicU64,
    started: AtomicU64,
    completed: AtomicU64,
    completion_time: AtomicU64,
    // Issued only by the queue owner at a rejection before any device work.
    // The registration must separately confirm release of the same request.
    pub(super) queue_expired_before_writeback: OnceLock<(WriteWindow, Arc<()>)>,
    pub(super) device_progress: super::device_worker::DeviceProgress,
    pub(super) device_failure: OnceLock<super::device_worker::DeviceFailure>,
    failure: AtomicU8,
    // Recovery establishes the prefix before the device worker and deadline observer use it.
    fence_start: Mutex<()>,
}
impl WriteClock {
    #[cfg(test)]
    pub(crate) fn new(delay: Duration) -> Self {
        Self::with_measured_limits(delay, None)
    }
    #[cfg(test)]
    pub(crate) fn with_empty_prefix_for_test(delay: Duration, measured: bool) -> Self {
        let limits = measured.then(|| (Instant::now() + delay + delay, Duration::from_millis(4)));
        let clock = Self::with_measured_limits(delay, limits);
        clock.recover_prefix(1, || Ok(())).unwrap();
        clock
    }
    pub(crate) fn with_measured_limits(
        delay: Duration,
        measured_limits: Option<(Instant, Duration)>,
    ) -> Self {
        Self {
            measured_limits,
            trace_first_fill: false.into(),
            open_first_fill: 0.into(),
            seal_requested_at: 0.into(),
            epoch: Instant::now(),
            delay,
            slots: OnceLock::new(),
            selected_inode: 0.into(),
            selected_file_id: 0.into(),
            selected_generation: 0.into(),
            mapping_sequence: 0.into(),
            open_mapping: 0.into(),
            open_group: 0.into(),
            open_origin: 0.into(),
            busy_origin: 0.into(),
            pending_fill: false.into(),
            initialized: false.into(),
            issued: 0.into(),
            started: 0.into(),
            completed: 0.into(),
            completion_time: 0.into(),
            queue_expired_before_writeback: OnceLock::new(),
            device_progress: super::device_worker::DeviceProgress::default(),
            device_failure: OnceLock::new(),
            failure: 0.into(),
            fence_start: Mutex::new(()),
        }
    }
    pub(super) fn recover_prefix(
        &self,
        next_group: u64,
        fence: impl FnOnce() -> Result<()>,
    ) -> Result<()> {
        let _guard = self
            .fence_start
            .lock()
            .map_err(|_| DcqError::HardStop("partition recovery fence lock poisoned"))?;
        let prior = next_group
            .checked_sub(1)
            .ok_or(DcqError::HardStop("invalid recovered commit group"))?;
        if self.initialized.load(Acquire) || self.failed() || self.busy() {
            return Err(DcqError::FailClosed(
                "partition recovery already active or failed",
            ));
        }
        if let Err(error) = fence() {
            self.fail_at(ClockFailure::Recovery);
            return Err(error);
        }
        self.completed.store(prior, Release);
        self.started.store(prior, Release);
        self.issued.store(prior, Release);
        self.initialized.store(true, Release);
        Ok(())
    }
    fn set_capacity(&self, capacity: usize) -> Result<()> {
        if capacity == 0 {
            return Err(DcqError::HardStop("partition barrier capacity is zero"));
        }
        let cells = self
            .slots
            .get_or_init(|| (0..capacity).map(|_| ReservedGroup::default()).collect());
        if cells.len() != capacity {
            return Err(DcqError::HardStop(
                "partition barrier capacity changed during rotation",
            ));
        }
        Ok(())
    }
    fn slot(&self, group: u64) -> Option<&ReservedGroup> {
        let slots = self.slots.get()?;
        slots.get((group.checked_sub(1)? % slots.len() as u64) as usize)
    }
    pub(super) fn diagnostic_offset(&self, at: Instant) -> u64 {
        self.offset(at).unwrap_or_default()
    }

    fn offset(&self, at: Instant) -> Result<u64> {
        at.checked_duration_since(self.epoch)
            .and_then(|d| u64::try_from(d.as_nanos()).ok())
            .and_then(|n| n.checked_add(1))
            .ok_or(DcqError::HardStop("invalid partition clock offset"))
    }
    fn window(
        &self,
        file: SelectedFile,
        mapping: u64,
        group: u64,
        offset: u64,
    ) -> Result<WriteWindow> {
        let origin = offset
            .checked_sub(1)
            .and_then(|n| self.epoch.checked_add(Duration::from_nanos(n)))
            .ok_or(DcqError::HardStop("invalid partition write origin"))?;
        let deadline = origin
            .checked_add(self.delay)
            .ok_or(DcqError::HardStop("partition deadline overflow"))?;
        Ok(WriteWindow {
            file,
            mapping,
            first: group,
            last: group,
            origin,
            deadline,
        })
    }
    fn selected(&self, file: SelectedFile) -> bool {
        self.selected_inode.load(Acquire) == file.inode
            && self.selected_file_id.load(Relaxed) == file.file_id
            && self.selected_generation.load(Relaxed) == u64::from(file.generation)
    }
    pub(super) fn busy(&self) -> bool {
        self.open_origin.load(Acquire) != 0
            || self.pending_fill.load(Acquire)
            || self.issued.load(Acquire) != self.completed.load(Acquire)
    }
    pub(crate) fn select(&self, file: SelectedFile) -> Result<()> {
        if file.inode == 0 || self.failed() || self.busy() {
            return Err(DcqError::FailClosed(
                "cannot rotate a failed partition or outstanding writes",
            ));
        }
        self.selected_inode.store(0, Release);
        self.selected_file_id.store(file.file_id, Relaxed);
        self.selected_generation
            .store(u64::from(file.generation), Relaxed);
        self.selected_inode.store(file.inode, Release);
        Ok(())
    }
    pub(crate) fn deselect(&self, file: SelectedFile) {
        if self.selected(file) {
            if self.busy() {
                self.fail_at(ClockFailure::Selection);
            }
            self.selected_inode.store(0, Release);
        }
    }
    #[inline]
    fn failed(&self) -> bool {
        self.failure.load(Acquire) != 0
    }

    #[cold]
    fn fail_at(&self, site: ClockFailure) {
        // Preserve every failure's release publication, including late worker evidence.
        let _ = self.failure.fetch_update(Release, Relaxed, |first| {
            Some(if first == 0 { site as u8 } else { first })
        });
    }

    #[cold]
    pub(crate) fn fail(&self) {
        self.fail_at(ClockFailure::DeviceWorker);
    }

    // Read only on a terminal path. These observations never advance or
    // validate a prefix. A physical completion can race this snapshot.
    #[cold]
    pub(super) fn failure_snapshot(&self) -> serde_json::Value {
        let now = Instant::now();
        let age_ns = |offset| {
            self.first_fill(offset)
                .and_then(|at| now.checked_duration_since(at))
                .map(|age| age.as_nanos().min(u128::from(u64::MAX)) as u64)
        };
        let completed = self.completed.load(Acquire);
        let started = self.started.load(Acquire);
        let issued = self.issued.load(Acquire);
        let next = completed.checked_add(1).filter(|id| *id <= issued);
        let slot = next.and_then(|id| self.slot(id).filter(|s| s.group.load(Acquire) == id));
        let origin = slot.and_then(|s| age_ns(s.origin.load(Acquire)));
        let fill = slot.and_then(|s| age_ns(s.first_fill.load(Acquire)));
        let prior = age_ns(self.completion_time.load(Acquire));
        let failure = self.failure.load(Acquire);
        let open = self.open_mapping.load(Acquire) != 0;
        let device_job = self.device_progress.snapshot(age_ns);
        serde_json::json!({
            "issued": issued,
            "started": started,
            "completed": completed,
            "next_physical_group": next,
            "next_origin_age_ns": origin,
            "next_first_fill_age_ns": fill,
            "last_completion_age_ns": prior,
            "open_origin_age_ns": age_ns(self.open_origin.load(Acquire)),
            "calibrated": self.measured_limits.is_some(),
            "delay_ns": self.delay.as_nanos().min(u128::from(u64::MAX)) as u64,
            "failed": failure!=0,
            "failure_origin": ClockFailure::name(failure),
            "initialized": self.initialized.load(Acquire),
            "slots_configured": self.slots.get().is_some(),
            "pending_fill": self.pending_fill.load(Acquire),
            "open_group": open.then(|| self.open_group.load(Relaxed)),
            "open_fill_age_ns": (open && self.observe_fill())
                .then(||age_ns(self.open_first_fill.load(Acquire))).flatten(),
            "prefix_changed": completed != self.completed.load(Acquire)
                || started != self.started.load(Acquire) || issued != self.issued.load(Acquire),
            "last_device_job": device_job,
            "device_failure": self.device_failure.get(),
        })
    }
    fn origin_overdue(&self, origin: u64, now: Instant) -> bool {
        origin
            .checked_sub(1)
            .and_then(|n| self.epoch.checked_add(Duration::from_nanos(n)))
            .and_then(|at| at.checked_add(self.delay))
            .is_some_and(|due| now > due)
    }
    pub(super) fn enable_first_fill_trace(&self) -> Result<()> {
        if self.busy()
            || self.mapping_sequence.load(Acquire) != 0
            || self
                .trace_first_fill
                .swap(true, std::sync::atomic::Ordering::AcqRel)
        {
            return Err(DcqError::FailClosed(
                "scratch observation requires a fresh writer",
            ));
        }
        Ok(())
    }
    fn observe_fill(&self) -> bool {
        self.measured_limits.is_some() || self.trace_first_fill.load(Acquire)
    }

    // Scratch observation only. Never substitute an inherited physical
    // origin for the producer's first copy into this particular group.
    pub(super) fn reserved_first_fill(&self, w: WriteWindow) -> Option<Instant> {
        if !self.observe_fill() {
            return None;
        }
        let slot = self.slot(w.first)?;
        if slot.group.load(Acquire) != w.first || slot.mapping.load(Acquire) != w.mapping {
            return None;
        }
        self.first_fill(slot.first_fill.load(Acquire))
    }

    fn first_fill(&self, offset: u64) -> Option<Instant> {
        offset
            .checked_sub(1)
            .and_then(|n| self.epoch.checked_add(Duration::from_nanos(n)))
    }

    fn request_seal_if_due(&self, now: Instant) {
        let Some((_, commit)) = self.measured_limits else {
            return;
        };
        if self.open_mapping.load(Acquire) == 0 {
            return;
        }
        let fill = self.open_first_fill.load(Acquire);
        if fill == 0 || self.seal_requested_at.load(Acquire) == fill {
            return;
        }
        let origin = self.open_origin.load(Acquire);
        // The fill timer controls visibility. A follower can inherit a much
        // earlier physical origin. Leave at least one calibrated commit
        // interval for submission and device service when it is still available.
        // Neither origin nor the hard start deadline changes here.
        let due = self
            .first_fill(fill)
            .and_then(|at| at.checked_add(commit))
            .is_some_and(|at| now >= at);
        let urgent = self
            .first_fill(origin)
            .and_then(|at| at.checked_add(self.delay.saturating_sub(commit)))
            .is_some_and(|at| now >= at);
        if due || urgent {
            // An old observer must not overwrite a newer group's request.
            self.seal_requested_at.fetch_max(fill, Release);
        }
    }
    // Called only for a prospective metadata grant. A writer can owe
    // a barrier before the corresponding job has reached the dispatcher.
    pub(super) fn urgent_before_metadata(&self, now: Instant, epoch: Duration) -> bool {
        let Some((_, commit)) = self.measured_limits else {
            return false;
        };
        if self.failed() {
            return false;
        }
        let protect = self.delay.saturating_sub(commit.saturating_add(epoch));
        let urgent = |origin| {
            self.first_fill(origin)
                .and_then(|at| at.checked_add(protect))
                .is_some_and(|due| now >= due)
        };
        if urgent(self.open_origin.load(Acquire)) {
            return true;
        }
        let Some(id) = self.started.load(Acquire).checked_add(1) else {
            return true;
        };
        if id > self.issued.load(Acquire) {
            // Withdrawal restores open_origin before reducing issued.
            // The first open load may predate that publication.
            return urgent(self.open_origin.load(Acquire));
        }
        self.slot(id)
            .is_none_or(|slot| slot.group.load(Acquire) != id || urgent(slot.origin.load(Acquire)))
    }

    pub(super) fn healthy_at(&self, now: Instant) -> bool {
        self.initialized.load(Acquire) && !self.failed() && !self.overdue(now)
    }

    fn overdue(&self, now: Instant) -> bool {
        let expired = |origin| self.origin_overdue(origin, now);
        if expired(self.open_origin.load(Acquire)) {
            return true;
        }
        let started = self.started.load(Acquire);
        if started >= self.issued.load(Acquire) {
            return false;
        }
        let next = started + 1;
        self.slot(next)
            .is_some_and(|s| s.group.load(Acquire) == next && expired(s.origin.load(Relaxed)))
    }
    pub(crate) fn overdue_or_failed(&self, now: Instant) -> bool {
        self.request_seal_if_due(now);
        if self.failed() {
            return true;
        }
        if self.overdue(now) {
            if let Ok(_guard) = self.fence_start.lock() {
                if self.overdue(now) {
                    self.fail_at(ClockFailure::DeadlineCheck);
                }
            } else {
                self.fail_at(ClockFailure::FenceLock);
            }
        }
        self.failed()
    }
    fn verify_prefix(&self, w: WriteWindow) -> Result<()> {
        let done = self.completed.load(Acquire);
        let issued = self.issued.load(Acquire);
        if self.failed()
            || !self.selected(w.file)
            || done != self.started.load(Acquire)
            || done.checked_add(1) != Some(w.first)
            || w.last < w.first
            || w.last > issued
        {
            return Err(DcqError::HardStop(
                "physical fence differs from reserved group range",
            ));
        }
        let mut oldest = u64::MAX;
        for group in w.first..=w.last {
            let s = self
                .slot(group)
                .ok_or(DcqError::HardStop("unregistered barrier ring"))?;
            if s.group.load(Acquire) != group || s.mapping.load(Relaxed) != w.mapping {
                return Err(DcqError::HardStop(
                    "physical fence differs from reserved segment",
                ));
            }
            oldest = oldest.min(s.origin.load(Relaxed));
        }
        let first = self.window(w.file, w.mapping, w.first, oldest)?;
        if first.origin != w.origin || first.deadline != w.deadline {
            return Err(DcqError::HardStop(
                "physical fence differs from original write deadline",
            ));
        }
        Ok(())
    }
    pub(crate) fn verify_reserved(&self, w: WriteWindow, now: Instant) -> Result<()> {
        self.verify_prefix(w)?;
        if now > w.deadline {
            self.fail_at(ClockFailure::FenceStart);
            return Err(DcqError::HardStop("partition missed physical fence start"));
        }
        Ok(())
    }
    pub(crate) fn start_fence(
        &self,
        w: WriteWindow,
        bound: Instant,
        now: impl FnOnce() -> Instant,
    ) -> Result<Instant> {
        let _guard = self
            .fence_start
            .lock()
            .map_err(|_| DcqError::HardStop("physical fence start lock poisoned"))?;
        self.verify_prefix(w)?;
        let started = now();
        if started > w.deadline.min(bound) || self.overdue(started) {
            self.fail_at(ClockFailure::FenceStart);
            return Err(DcqError::HardStop("device missed physical fence start"));
        }
        self.started.store(w.last, Release);
        Ok(started)
    }
    pub(crate) fn finish_fence(&self, w: WriteWindow, at: Instant) -> Result<()> {
        if self.started.load(Acquire) != w.last
            || self.completed.load(Acquire).checked_add(1) != Some(w.first)
        {
            return Err(DcqError::HardStop(
                "physical fence completion differs from start",
            ));
        }
        self.completion_time.store(self.offset(at)?, Release);
        self.completed.store(w.last, Release);
        if self.overdue_or_failed(at) {
            return Err(DcqError::HardStop("partition fence failed"));
        }
        Ok(())
    }
}

#[derive(Debug)]
pub(crate) struct MappedWriteClock {
    clock: Arc<WriteClock>,
    file: SelectedFile,
    token: u64,
}
impl WriteClock {
    #[cold]
    pub(super) fn rejection_for(&self, error: &DcqError) -> Option<WriteWindow> {
        let DcqError::DeviceQueueStartDeadline { receipt } = error else {
            return None;
        };
        let (stopped, expected) = self.queue_expired_before_writeback.get()?;
        Arc::ptr_eq(receipt, expected).then_some(*stopped)
    }
}

impl MappedWriteClock {
    #[cold]
    pub(crate) fn rejected_by(&self, error: &DcqError) -> bool {
        self.clock
            .rejection_for(error)
            .is_some_and(|stopped| self.file == stopped.file && self.token == stopped.mapping)
    }

    pub(super) fn matches_stopped_prefix(
        &self,
        registered: &Arc<WriteClock>,
        stopped: WriteWindow,
    ) -> bool {
        let clock = &self.clock;
        let prior = clock.completed.load(Acquire);
        Arc::ptr_eq(clock, registered)
            && clock.failed()
            && self.file == stopped.file
            && clock.selected(self.file)
            && self.token == stopped.mapping
            && clock
                .queue_expired_before_writeback
                .get()
                .is_some_and(|(window, _)| *window == stopped)
            && prior.checked_add(1) == Some(stopped.first)
            && clock.started.load(Acquire) == prior
            && stopped.first <= stopped.last
            && stopped.last == clock.issued.load(Acquire)
            && clock.open_origin.load(Acquire) == 0
            && (stopped.first..=stopped.last).all(|id| {
                clock.slot(id).is_some_and(|slot| {
                    slot.group.load(Acquire) == id && slot.mapping.load(Acquire) == self.token
                })
            })
    }

    #[cold]
    pub(crate) fn failure_snapshot(&self) -> serde_json::Value {
        self.clock.failure_snapshot()
    }

    pub(crate) fn new(clock: Arc<WriteClock>, file: SelectedFile) -> Result<Self> {
        let n = clock
            .mapping_sequence
            .fetch_update(Relaxed, Relaxed, |n| n.checked_add(1))
            .map_err(|_| DcqError::HardStop("partition mapping sequence overflow"))?;
        Ok(Self {
            clock,
            file,
            token: n + 1,
        })
    }
    pub(crate) fn set_capacity(&self, cap: usize) -> Result<()> {
        self.clock.set_capacity(cap)
    }
    fn start(&self, group: u64, now: impl FnOnce() -> Instant) -> Result<bool> {
        let c = &self.clock;
        if group == 0 {
            return Err(DcqError::FailClosed(
                "partition writer group cannot be zero",
            ));
        }
        if c.slots.get().is_none()
            || !c.initialized.load(Acquire)
            || c.failed()
            || c.pending_fill.load(Acquire)
        {
            return Err(DcqError::FailClosed(
                "partition lacks a ready writer or has an unresolved fill",
            ));
        }
        if c.open_mapping.load(Acquire) == self.token && c.open_group.load(Relaxed) == group {
            return Ok(false);
        }
        if !c.selected(self.file) || c.open_origin.load(Acquire) != 0 {
            return Err(DcqError::FailClosed(
                "write differs from selected segment or open group",
            ));
        }
        let issued = c.issued.load(Acquire);
        if issued.checked_add(1) != Some(group) {
            return Err(DcqError::HardStop(
                "partition commit group is not consecutive",
            ));
        }
        let done = c.completed.load(Acquire);
        // Keep time reads off subsequent records in an open group. A new group must
        // fit its entire physical start window before the calibration expires.
        let observe_fill = c.observe_fill();
        let observed = (done == issued || observe_fill).then(now);
        if let (Some(at), Some((end, _))) = (observed, c.measured_limits) {
            if at.checked_add(c.delay).is_none_or(|latest| latest >= end) {
                return Err(DcqError::FailClosed(
                    "edge storage calibration expires before a new physical group",
                ));
            }
        }
        let origin = if done == issued {
            let t =
                c.offset(observed.ok_or(DcqError::HardStop("idle write lacks a clock origin"))?)?;
            c.busy_origin.store(t, Relaxed);
            t
        } else {
            c.busy_origin
                .load(Relaxed)
                .max(c.completion_time.load(Acquire))
        };
        if origin == 0 || done > issued {
            return Err(DcqError::HardStop("invalid physical completion prefix"));
        }
        if let (Some(at), true) = (observed, observe_fill) {
            c.open_first_fill.store(c.offset(at)?, Release);
        }
        c.open_group.store(group, Relaxed);
        c.open_origin.store(origin, Release);
        c.open_mapping.store(self.token, Release);
        if let (Some(at), Some(_)) = (observed, c.measured_limits) {
            // The observer's next sweep may itself be too late. Reuse the
            // first-fill clock read and keep subsequent copies clock-free.
            c.request_seal_if_due(at);
        }
        Ok(true)
    }
    pub(crate) fn provisional(&self, group: u64) -> Result<ProvisionalWrite> {
        let fresh = self.start(group, Instant::now)?;
        self.clock.pending_fill.store(true, Release);
        Ok(ProvisionalWrite {
            clock: self.clock.clone(),
            token: self.token,
            group,
            clear_origin: fresh,
        })
    }
    pub(crate) fn window(&self, group: u64) -> Result<WriteWindow> {
        let c = &self.clock;
        if c.failed()
            || c.open_mapping.load(Acquire) != self.token
            || c.pending_fill.load(Acquire)
            || c.open_group.load(Relaxed) != group
        {
            return Err(DcqError::HardStop(
                "commit lacks matching accepted mapped writes",
            ));
        }
        let w = c.window(self.file, self.token, group, c.open_origin.load(Acquire))?;
        if Instant::now() > w.deadline {
            c.fail_at(ClockFailure::Unsubmitted);
            return Err(DcqError::HardStop("unsubmitted group missed fence start"));
        }
        Ok(w)
    }
    pub(crate) fn reserve(&self, w: WriteWindow) -> Result<()> {
        let c = &self.clock;
        if w != self.window(w.first)? || c.issued.load(Acquire).checked_add(1) != Some(w.first) {
            return Err(DcqError::HardStop(
                "cannot reserve a different mapped write",
            ));
        }
        let done = c.completed.load(Acquire);
        let slots = c
            .slots
            .get()
            .ok_or(DcqError::HardStop("partition barrier ring absent"))?;
        if w.first
            .checked_sub(done)
            .is_none_or(|count| count > slots.len() as u64)
        {
            return Err(DcqError::ResourceExhausted(
                "partition barrier ring is full",
            ));
        }
        let s = c
            .slot(w.first)
            .ok_or(DcqError::HardStop("partition barrier slot absent"))?;
        if c.observe_fill() {
            s.first_fill.store(c.open_first_fill.load(Acquire), Relaxed);
        }
        s.origin.store(c.open_origin.load(Acquire), Relaxed);
        s.mapping.store(self.token, Relaxed);
        s.group.store(w.first, Release);
        c.issued.store(w.first, Release);
        c.open_mapping.store(0, Release);
        c.open_origin.store(0, Release);
        Ok(())
    }
    pub(crate) fn withdraw_unsent(&self, w: WriteWindow) -> Result<()> {
        let c = &self.clock;
        if w.file != self.file
            || w.mapping != self.token
            || w.first != w.last
            || c.issued.load(Acquire) != w.last
            || c.started.load(Acquire) >= w.first
            || c.open_origin.load(Acquire) != 0
        {
            c.fail_at(ClockFailure::Reservation);
            return Err(DcqError::HardStop(
                "cannot withdraw a different or started reservation",
            ));
        }
        let slot = c
            .slot(w.first)
            .ok_or(DcqError::HardStop("partition barrier ring absent"))?;
        if slot.group.load(Acquire) != w.first || slot.mapping.load(Relaxed) != self.token {
            c.fail_at(ClockFailure::Reservation);
            return Err(DcqError::HardStop("unsent reservation differs from slot"));
        }
        if c.observe_fill() {
            c.open_first_fill
                .store(slot.first_fill.load(Relaxed), Release);
        }
        c.open_group.store(w.first, Relaxed);
        c.open_origin.store(slot.origin.load(Acquire), Release);
        c.open_mapping.store(self.token, Release);
        c.issued.store(w.first - 1, Release);
        Ok(())
    }
    pub(crate) fn seal_requested(&self) -> bool {
        if self.clock.measured_limits.is_none() {
            return false;
        }
        let origin = self.clock.open_first_fill.load(Acquire);
        origin != 0
            && self.clock.seal_requested_at.load(Acquire) == origin
            && self.clock.open_mapping.load(Acquire) == self.token
    }

    pub(crate) fn requested_seal_deadline(&self) -> Option<Instant> {
        if !self.seal_requested() {
            return None;
        }
        self.clock
            .first_fill(self.clock.open_origin.load(Acquire))?
            .checked_add(self.clock.delay)
    }

    pub(crate) fn first_fill(&self) -> Option<Instant> {
        if self.clock.measured_limits.is_some()
            && self.clock.open_mapping.load(Acquire) == self.token
        {
            self.clock
                .first_fill(self.clock.open_first_fill.load(Acquire))
        } else {
            None
        }
    }
    pub(crate) fn has_pending_work(&self) -> bool {
        self.clock.busy()
    }
}
#[derive(Debug)]
pub(crate) struct ProvisionalWrite {
    clock: Arc<WriteClock>,
    token: u64,
    group: u64,
    clear_origin: bool,
}
impl ProvisionalWrite {
    pub(crate) fn matches(&self, map: Option<&MappedWriteClock>, group: u64) -> bool {
        map.is_some_and(|m| {
            m.token == self.token && group == self.group && Arc::ptr_eq(&self.clock, &m.clock)
        })
    }
    pub(crate) fn accept(&mut self) {
        self.clear_origin = false;
    }
}
impl Drop for ProvisionalWrite {
    fn drop(&mut self) {
        if self.clear_origin {
            if self.clock.open_mapping.load(Acquire) != self.token
                || self.clock.open_group.load(Relaxed) != self.group
            {
                self.clock.fail_at(ClockFailure::Fill);
            } else {
                let origin = self.clock.open_origin.load(Acquire);
                if self.clock.origin_overdue(origin, Instant::now()) {
                    self.clock.fail_at(ClockFailure::Fill);
                }
                self.clock.open_mapping.store(0, Release);
                self.clock.open_origin.store(0, Release);
            }
        }
        self.clock.pending_fill.store(false, Release);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn fixture(delay: Duration, next_group: u64) -> (Arc<WriteClock>, MappedWriteClock) {
        let clock = Arc::new(WriteClock::new(delay));
        let file = SelectedFile {
            inode: 70,
            file_id: 5,
            generation: 2,
        };
        clock.set_capacity(8).unwrap();
        clock.select(file).unwrap();
        let map = MappedWriteClock::new(clock.clone(), file).unwrap();
        assert!(map.start(next_group, Instant::now).is_err());
        clock.recover_prefix(next_group, || Ok(())).unwrap();
        (clock, map)
    }
    fn stage(map: &MappedWriteClock, group: u64, at: Instant) -> WriteWindow {
        assert!(map.start(group, || at).unwrap());
        let w = map.window(group).unwrap();
        map.reserve(w).unwrap();
        w
    }
    #[test]
    fn idle_write_and_overlapping_group_deadlines_follow_the_physical_prefix() {
        let d = Duration::from_secs(5);
        let (clock, map) = fixture(d, 734);
        let start = Instant::now() + Duration::from_secs(300);
        let first = stage(&map, 734, start);
        let second = stage(&map, 735, start + Duration::from_secs(1));
        assert_eq!((first.deadline, second.deadline), (start + d, start + d));
        assert!(clock
            .verify_reserved(
                WriteWindow {
                    first: 733,
                    last: 733,
                    ..first
                },
                start
            )
            .is_err());
        clock.start_fence(first, first.deadline, || start).unwrap();
        let done = start + Duration::from_secs(2);
        clock.finish_fence(first, done).unwrap();
        let third = stage(&map, 736, start + Duration::from_secs(3));
        assert_eq!(third.deadline, done + d);
        let batch = second.append(third).unwrap();
        assert_eq!(batch.deadline, first.deadline);
        clock.start_fence(batch, batch.deadline, || done).unwrap();
        assert!(!clock.overdue_or_failed(start + 2 * d));
        clock.finish_fence(batch, start + 3 * d).unwrap();
        let quiet = start + Duration::from_secs(300);
        assert_eq!(stage(&map, 737, quiet).deadline, quiet + d);
    }
    #[test]
    fn prior_physical_work_retains_its_deadline_while_new_seal_uses_actual_first_fill() {
        let delay = Duration::from_secs(4);
        let commit = Duration::from_secs(1);
        let at = Instant::now() + delay;
        let clock = Arc::new(WriteClock::with_measured_limits(
            delay,
            Some((at + 4 * delay, commit)),
        ));
        clock.set_capacity(4).unwrap();
        let file = SelectedFile {
            inode: 43,
            file_id: 81,
            generation: 2,
        };
        clock.select(file).unwrap();
        let map = MappedWriteClock::new(clock.clone(), file).unwrap();
        clock.recover_prefix(72, || Ok(())).unwrap();
        let prior = stage(&map, 72, at);
        let first = at + commit / 2;
        assert!(map.start(73, || first).unwrap());
        assert_eq!(map.first_fill(), Some(first));
        assert_eq!(map.window(73).unwrap().deadline, prior.deadline);
        assert!(!clock.overdue_or_failed(first + commit - Duration::from_nanos(1)));
        assert!(!map.seal_requested());
        assert!(!clock.overdue_or_failed(first + commit));
        assert!(map.seal_requested());
        let accepted = map.window(73).unwrap();
        map.reserve(accepted).unwrap();
        assert!(!map.seal_requested());
        map.withdraw_unsent(accepted).unwrap();
        assert_eq!(map.first_fill(), Some(first));
        assert!(map.seal_requested());
    }

    #[test]
    fn uncalibrated_scratch_trace_observes_follower_fill_without_changing_deadlines() {
        let clock = Arc::new(WriteClock::new(Duration::from_micros(48_424)));
        let file = SelectedFile {
            inode: 9,
            file_id: 4,
            generation: 3,
        };
        clock.recover_prefix(1, || Ok(())).unwrap();
        clock.enable_first_fill_trace().unwrap();
        assert!(clock.enable_first_fill_trace().is_err());
        clock.select(file).unwrap();
        let map = MappedWriteClock::new(clock.clone(), file).unwrap();
        map.set_capacity(2).unwrap();
        // Two groups distinguish the later fill from the inherited origin.
        let at = Instant::now() + Duration::from_secs(1);
        let fill = at + Duration::from_micros(42_000);
        let first = stage(&map, 1, at);
        assert!(map.start(2, || fill).unwrap());
        assert_eq!(map.first_fill(), None);
        assert!(!map.seal_requested());
        let next = map.window(2).unwrap();
        assert_eq!((next.origin, next.deadline), (first.origin, first.deadline));
        map.reserve(next).unwrap();
        assert_eq!(clock.reserved_first_fill(first), Some(at));
        assert_eq!(clock.reserved_first_fill(next), Some(fill));
        map.withdraw_unsent(next).unwrap();
        map.reserve(next).unwrap();
        assert_eq!(clock.reserved_first_fill(next), Some(fill));
        assert_eq!(clock.failure_snapshot()["calibrated"], false);
        assert!(clock.overdue_or_failed(first.deadline + Duration::from_nanos(1)));
    }

    #[test]
    fn late_follower_requests_seal_on_the_original_physical_clock() {
        // A single open follower is enough to test each nanosecond boundary.
        // Use a future instant so no sleep or test CPU stall selects a branch.
        let delay = Duration::from_millis(40);
        let commit = Duration::from_millis(4);
        let ns = Duration::from_nanos(1);
        let at = Instant::now() + Duration::from_secs(8);
        for age in [delay - commit - ns, delay - commit, delay - commit / 2] {
            for late in [false, true] {
                let clock = Arc::new(WriteClock::with_measured_limits(
                    delay,
                    Some((at + delay * 4, commit)),
                ));
                clock.set_capacity(4).unwrap();
                let file = SelectedFile {
                    inode: 43,
                    file_id: 81,
                    generation: 2,
                };
                clock.select(file).unwrap();
                let map = MappedWriteClock::new(clock.clone(), file).unwrap();
                clock.recover_prefix(72, || Ok(())).unwrap();
                let first = stage(&map, 72, at);
                clock
                    .start_fence(first, first.deadline, || at + commit)
                    .unwrap();
                let fill = at + age;
                assert!(map.start(73, || fill).unwrap());
                assert_eq!(map.first_fill(), Some(fill));
                assert_eq!(map.seal_requested(), age >= delay - commit, "age={age:?}");
                let due = first.deadline - commit;
                assert!(!clock.overdue_or_failed(fill.max(due)));
                assert!(map.seal_requested());
                let next = map.window(73).unwrap();
                assert_eq!(next.deadline, first.deadline);
                assert_eq!(map.requested_seal_deadline(), Some(first.deadline));
                map.reserve(next).unwrap();
                assert_eq!(clock.reserved_first_fill(next), Some(fill));
                assert!(fill > next.origin);
                assert!(!map.seal_requested());
                map.withdraw_unsent(next).unwrap();
                assert!(map.seal_requested());
                map.reserve(next).unwrap();
                if late {
                    assert!(clock.finish_fence(first, first.deadline + ns).is_err());
                    assert_eq!(clock.completed.load(Acquire), 72);
                    assert!(clock.overdue_or_failed(first.deadline + ns));
                    assert!(clock
                        .start_fence(next, next.deadline, || next.deadline + ns)
                        .is_err());
                } else {
                    clock.finish_fence(first, first.deadline - ns).unwrap();
                    clock
                        .start_fence(next, next.deadline, || next.deadline)
                        .unwrap();
                    clock.finish_fence(next, next.deadline + ns).unwrap();
                    assert_eq!(clock.completed.load(Acquire), 73);
                }
            }
        }
    }

    #[test]
    fn metadata_observes_upstream_unsubmitted_and_reserved_followers() {
        // One open and one reserved group distinguish the two sides of publication.
        let delay = Duration::from_millis(40);
        let commit = Duration::from_millis(4);
        let epoch = Duration::from_millis(1);
        let ns = Duration::from_nanos(1);
        let at = Instant::now() + Duration::from_secs(8);
        let clock = Arc::new(WriteClock::with_measured_limits(
            delay,
            Some((at + 4 * delay, commit)),
        ));
        clock.set_capacity(2).unwrap();
        let file = SelectedFile {
            inode: 9,
            file_id: 8,
            generation: 1,
        };
        clock.select(file).unwrap();
        let map = MappedWriteClock::new(clock.clone(), file).unwrap();
        clock.recover_prefix(1, || Ok(())).unwrap();
        let first = stage(&map, 1, at);
        let cut = first.deadline - commit - epoch;
        assert!(!clock.urgent_before_metadata(cut - ns, epoch));
        assert!(clock.urgent_before_metadata(cut, epoch));
        clock
            .start_fence(first, first.deadline, || at + commit)
            .unwrap();
        assert!(!clock.urgent_before_metadata(cut, epoch));
        assert!(map.start(2, || cut).unwrap());
        assert!(clock.urgent_before_metadata(cut, epoch));
        let follower = map.window(2).unwrap();
        map.reserve(follower).unwrap();
        assert!(clock.urgent_before_metadata(cut, epoch));
        map.withdraw_unsent(follower).unwrap();
        assert!(clock.urgent_before_metadata(cut, epoch));
        map.reserve(follower).unwrap();
        clock.finish_fence(first, cut + ns).unwrap();
        assert!(clock.urgent_before_metadata(cut + ns, epoch));
        clock
            .start_fence(follower, follower.deadline, || cut + ns * 2)
            .unwrap();
        clock.finish_fence(follower, cut + ns * 3).unwrap();
        assert!(!clock.urgent_before_metadata(cut + ns * 4, epoch));
    }

    #[test]
    fn calibration_expiry_refuses_the_next_group_and_preserves_reserved_work() {
        let delay = Duration::from_secs(2);
        let end = Instant::now() + 5 * delay;
        let clock = Arc::new(WriteClock::with_measured_limits(
            delay,
            Some((end, delay / 2)),
        ));
        let file = SelectedFile {
            inode: 51,
            file_id: 9,
            generation: 1,
        };
        clock.set_capacity(4).unwrap();
        clock.select(file).unwrap();
        let map = MappedWriteClock::new(clock.clone(), file).unwrap();
        clock.recover_prefix(8, || Ok(())).unwrap();
        let first = stage(&map, 8, end - 2 * delay);
        assert!(map.start(9, || end - delay).is_err());
        clock
            .start_fence(first, first.deadline, || end - delay)
            .unwrap();
        clock.finish_fence(first, end).unwrap();
        assert!(map.start(9, || end).is_err());
        assert!(!clock.overdue_or_failed(end));
    }

    #[test]
    fn pending_fill_refusal_and_latched_physical_stop_are_distinct() {
        // Two attempts in one group distinguish an outstanding fill from a failed clock.
        let (clock, map) = fixture(Duration::from_secs(30), 79);
        assert!(matches!(
            map.provisional(0),
            Err(DcqError::FailClosed(
                "partition writer group cannot be zero"
            ))
        ));
        let pending = map.provisional(79).unwrap();
        assert!(matches!(map.provisional(79), Err(DcqError::FailClosed(_))));
        let snapshot = map.failure_snapshot();
        assert_eq!(snapshot["pending_fill"], true);
        assert_eq!(snapshot["failed"], false);
        assert!(snapshot["failure_origin"].is_null());
        assert_eq!(snapshot["open_group"], 79);
        drop(pending);
        let released = map.failure_snapshot();
        assert_eq!(released["pending_fill"], false);
        assert!(released["open_group"].is_null());
        let w = stage(&map, 79, Instant::now());
        assert!(clock
            .verify_reserved(w, w.deadline + Duration::from_nanos(1))
            .is_err());
        clock.fail();
        let failed = map.failure_snapshot();
        assert_eq!(failed["failure_origin"], "fence_start");
        assert_eq!(failed["issued"], 79);
        assert_eq!(failed["completed"], 78);
        assert!(map.provisional(80).is_err());
    }

    #[test]
    fn watchdog_observes_an_unsubmitted_group_and_exempts_only_the_started_prefix() {
        let d = Duration::from_secs(5);
        let (clock, map) = fixture(d, 79);
        let now = Instant::now() + d;
        let w = stage(&map, 79, now);
        clock.start_fence(w, w.deadline, || now).unwrap();
        assert!(map.start(80, || now).unwrap());
        assert!(clock.overdue_or_failed(now + d + Duration::from_nanos(1)));
        assert!(clock.finish_fence(w, now + 2 * d).is_err());
        assert!(map.window(80).is_err());
        let (clock, map) = fixture(d, 459);
        let fill = map.provisional(459).unwrap();
        assert!(clock.overdue_or_failed(Instant::now() + 2 * d));
        drop(fill);
        assert!(clock.overdue_or_failed(Instant::now()));
    }
    #[test]
    fn returned_submission_and_unreachable_tail_preserve_prior_accepted_writes() {
        let (clock, map) = fixture(Duration::from_secs(5), 42);
        let failed_seal = map.provisional(42).unwrap();
        drop(failed_seal);
        assert!(!map.has_pending_work());
        let mut first = map.provisional(42).unwrap();
        first.accept();
        drop(first);
        let w = map.window(42).unwrap();
        drop(map.provisional(42).unwrap());
        map.reserve(w).unwrap();
        map.withdraw_unsent(w).unwrap();
        assert_eq!(map.window(42).unwrap(), w);
        map.reserve(w).unwrap();
        // The consumer runs to completion after publication and before the producer returns.
        clock.start_fence(w, w.deadline, Instant::now).unwrap();
        clock.finish_fence(w, Instant::now()).unwrap();
        assert!(!map.has_pending_work());
        assert!(clock.verify_reserved(w, Instant::now()).is_err());
    }
    #[test]
    fn recycled_inode_rejects_old_mapping_window_and_split_fill() {
        let (clock, map) = fixture(Duration::from_secs(5), 800);
        let successor = SelectedFile {
            generation: 3,
            ..map.file
        };
        let other = MappedWriteClock::new(clock.clone(), successor).unwrap();
        let fill = map.provisional(800).unwrap();
        assert!(!fill.matches(Some(&other), 800));
        assert!(clock.select(successor).is_err());
        drop(fill);
        let old = stage(&map, 800, Instant::now());
        clock.start_fence(old, old.deadline, Instant::now).unwrap();
        clock.finish_fence(old, Instant::now()).unwrap();
        clock.select(successor).unwrap();
        assert!(map.provisional(801).is_err());
        assert!(other.provisional(800).is_err());
        let current = stage(&other, 801, Instant::now());
        assert!(clock.verify_reserved(old, Instant::now()).is_err());
        clock.verify_reserved(current, Instant::now()).unwrap();
    }
    #[test]
    fn a_full_ring_retains_the_first_write_through_retry_and_generation_change_is_refused() {
        let clock = Arc::new(WriteClock::new(Duration::from_secs(5)));
        let file = SelectedFile {
            inode: 70,
            file_id: 5,
            generation: 2,
        };
        clock.set_capacity(1).unwrap();
        clock.select(file).unwrap();
        let map = MappedWriteClock::new(clock.clone(), file).unwrap();
        clock.recover_prefix(720, || Ok(())).unwrap();
        let now = Instant::now() + Duration::from_secs(2);
        let first = stage(&map, 720, now);
        map.start(721, || now + Duration::from_secs(1)).unwrap();
        let second = map.window(721).unwrap();
        assert!(matches!(
            map.reserve(second),
            Err(DcqError::ResourceExhausted(_))
        ));
        assert_eq!(map.window(721).unwrap(), second);
        assert!(clock
            .select(SelectedFile {
                generation: 3,
                ..file
            })
            .is_err());
        let (sent, received) = std::sync::mpsc::sync_channel(1);
        let physical = clock.clone();
        let worker = std::thread::spawn(move || {
            let w = received.recv().unwrap();
            physical.start_fence(w, first.deadline, || now).unwrap();
            physical
                .finish_fence(w, now + Duration::from_secs(1))
                .unwrap();
        });
        sent.send(first).unwrap();
        worker.join().unwrap();
        map.reserve(second).unwrap();
        assert_eq!(second.deadline, first.deadline);
        clock
            .verify_reserved(second, now + Duration::from_secs(1))
            .unwrap();
    }
}
