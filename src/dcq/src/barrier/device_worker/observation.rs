//! Queue state and diagnostic observations. Diagnostics never authorize device work.
use super::super::write_deadline::WriteClock;
use super::{CommitIoTiming, CommitJob, DcqError, Duration, Instant, WritebackPages};
use std::sync::atomic::{
    AtomicBool, AtomicU64,
    Ordering::{Acquire, Relaxed, Release},
};
use std::sync::{Arc, OnceLock};

fn ns(duration: Duration) -> u64 {
    duration.as_nanos().min(u128::from(u64::MAX)) as u64
}

fn bytes(pages: &WritebackPages) -> u64 {
    // The two page intervals are disjoint and bounded by the segment end.
    pages
        .required_ranges()
        .into_iter()
        .map(|r| r.end - r.start)
        .sum()
}

#[derive(Debug, serde::Serialize)]
struct WritebackSubmission {
    required_bytes: u64,
    accepted_bytes: u64,
    state: &'static str,
}

impl WritebackSubmission {
    fn new(required_bytes: u64, accepted_bytes: u64) -> Self {
        let state = if accepted_bytes > required_bytes {
            "inconsistent"
        } else if accepted_bytes == required_bytes {
            "complete"
        } else if accepted_bytes == 0 {
            "none"
        } else {
            "partial"
        };
        Self {
            required_bytes,
            accepted_bytes,
            state,
        }
    }
}

// Keep the most recent returned interval per phase on two distinct partitions.
// A previous call may have ended before this job even entered the queue.
// Never sum these samples or infer a device stall from wall time alone.
#[derive(Clone, Copy)]
struct Call {
    directory: (u64, u64),
    inode: u64,
    first_group: u64,
    start: Instant,
    end: Instant,
    success: bool,
}

#[derive(Default)]
pub(super) struct RecentCalls {
    latest: Option<Call>,
    other: Option<Call>,
}

#[derive(Debug, serde::Serialize)]
struct PeerCall {
    filesystem: u64,
    directory_inode: u64,
    inode: u64,
    wall_ns: u64,
    end_age_ns: u64,
    overlap_since_dispatch_attempt_ns: u64,
    success: bool,
}

impl RecentCalls {
    pub(super) fn observe(&mut self, job: &CommitJob, start: Instant, end: Instant, success: bool) {
        let inode = job.writes.file.inode;
        let directory = job.directory;
        if self.latest.is_some_and(|call| call.directory != directory) {
            self.other = self.latest;
        }
        self.latest = Some(Call {
            directory,
            inode,
            first_group: job.sequence,
            start,
            end,
            success,
        });
    }

    fn peer(&self, job: &CommitJob, now: Instant) -> Option<PeerCall> {
        let call = self
            .latest
            .filter(|c| c.directory != job.directory)
            .or(self.other)?;
        Some(PeerCall {
            filesystem: call.directory.0,
            directory_inode: call.directory.1,
            inode: call.inode,
            wall_ns: ns(call.end.saturating_duration_since(call.start)),
            end_age_ns: ns(now.checked_duration_since(call.end)?),
            overlap_since_dispatch_attempt_ns: ns(call
                .end
                .saturating_duration_since(call.start.max(job.dispatch))),
            success: call.success,
        })
    }

    fn current(&self, job: &CommitJob) -> Option<Call> {
        let call = self.latest?;
        (call.directory == job.directory
            && call.inode == job.writes.file.inode
            && call.first_group == job.sequence
            && call.start >= job.dispatch)
            .then_some(call)
    }
    fn current_wall(&self, job: &CommitJob) -> Option<u64> {
        self.current(job)
            .map(|call| ns(call.end.saturating_duration_since(call.start)))
    }
}

#[derive(Default)]
pub(super) struct QueueHistory {
    pub(super) metadata_send_return: Option<Instant>,
    pub(super) metadata_dispatch: Option<Instant>,
    pub(super) last_release: Option<Instant>,
    pub(super) last_fence: Option<(Instant, CommitIoTiming)>,
    pub(super) writeback: RecentCalls,
    pub(super) wait_after: RecentCalls,
    pub(super) sync_data: RecentCalls,
}

// All ages are relative to the worker observing the failure. The metadata
// interval measures the grant until the worker observes its release.
#[derive(Debug, serde::Serialize)]
pub(in crate::barrier) struct DeviceFailure {
    worker_tid: u64,
    root_cause_hypothesis: &'static str,
    worker_cpu_and_scheduler_delay: &'static str,
    stage: &'static str,
    reason: Option<&'static str>,
    errno: Option<i32>,
    groups: [u64; 2],
    filesystem: u64,
    directory_inode: u64,
    inode: u64,
    file_id: u64,
    generation: u16,
    origin_age_ns: u64,
    submission_age_ns: u64,
    dispatch_attempt_age_ns: u64,
    submission_to_dispatch_ns: Option<u64>,
    accepted_before_first_sweep_min_ns: Option<u64>,
    queue_admission: &'static str,
    first_sweep_age_ns: Option<u64>,
    attempt_to_first_sweep_wall_ns: Option<u64>,
    expired_by_ns: Option<u64>,
    queue_depth_at_sweep: usize,
    writeback_submission: WritebackSubmission,
    metadata_active: bool,
    metadata_dispatch_age_ns: Option<u64>,
    metadata_grant_age_ns: Option<u64>,
    metadata_received_age_ns: Option<u64>,
    metadata_send_return_age_ns: Option<u64>,
    metadata_sync_errno: Option<i32>,
    metadata_close_ok: Option<bool>,
    metadata_close_errno: Option<i32>,
    metadata_release_age_ns: Option<u64>,
    metadata_call_age_ns: Option<u64>,
    metadata_return_age_ns: Option<u64>,
    metadata_sync_ok: Option<bool>,
    last_device_success_age_ns: Option<u64>,
    last_device_success_wait_wall_ns: Option<u64>,
    last_device_success_authorization_to_return_wall_ns: Option<u64>,
    writeback_wall_ns: Option<u64>,
    wait_after_wall_ns: Option<u64>,
    sync_data_wall_ns: Option<u64>,
    sync_start_age_ns: Option<u64>,
    sync_return_age_ns: Option<u64>,
    sync_ok: Option<bool>,
    #[serde(skip)]
    physical_call: Option<(Instant, Instant, bool)>,
    last_peer_writeback: Option<PeerCall>,
    last_peer_wait_after: Option<PeerCall>,
    last_peer_sync_data: Option<PeerCall>,
}

impl DeviceFailure {
    pub(in crate::barrier) fn physical_call_for(
        &self,
        w: super::super::write_deadline::WriteWindow,
    ) -> Option<(Instant, Instant, bool)> {
        (self.groups == [w.first, w.last]
            && self.inode == w.file.inode
            && self.file_id == w.file.file_id
            && self.generation == w.file.generation)
            .then_some(self.physical_call)
            .flatten()
    }
}

impl QueueHistory {
    #[cold]
    pub(super) fn record_failure(
        &self,
        job: &CommitJob,
        error: &DcqError,
        stage: &'static str,
        depth: usize,
        metadata_active: bool,
    ) {
        let now = Instant::now();
        let age = |at| ns(now.saturating_duration_since(at));
        let (reason, errno) = match error {
            DcqError::HardStop(reason) | DcqError::FailClosed(reason) => (Some(*reason), None),
            DcqError::DeviceQueueStartDeadline { .. } => {
                (Some("device barrier missed its start deadline"), None)
            }
            DcqError::Io(error) => (None, error.raw_os_error()),
            _ => (None, None),
        };
        let required = bytes(&job.required);
        let call = job
            .clock
            .device_progress
            .registration
            .get()
            .and_then(|owner| owner.queue.metadata_call.try_lock().ok().map(|call| *call))
            .filter(|call| {
                self.metadata_dispatch
                    .zip(call.start)
                    .is_some_and(|(dispatch, start)| dispatch <= start && start <= now)
            });
        let returned = call
            .as_ref()
            .and_then(|c| c.returned)
            .filter(|(end, _)| *end <= now);
        let local_sync = self.sync_data.current(job);
        let sample = DeviceFailure {
            worker_tid: job.clock.device_progress.worker_tid.load(Acquire),
            root_cause_hypothesis: "unproven_cause",
            worker_cpu_and_scheduler_delay: "unobserved",
            stage,
            reason,
            errno,
            groups: [job.sequence, job.last_group],
            filesystem: job.directory.0,
            directory_inode: job.directory.1,
            inode: job.writes.file.inode,
            file_id: job.writes.file.file_id,
            generation: job.writes.file.generation,
            origin_age_ns: age(job.writes.origin),
            submission_age_ns: age(job.submitted),
            dispatch_attempt_age_ns: age(job.dispatch),
            submission_to_dispatch_ns: job.dispatch.checked_duration_since(job.submitted).map(ns),
            accepted_before_first_sweep_min_ns: job
                .clock
                .device_progress
                .minimum_accepted_wait(job),
            queue_admission: "accepted",
            first_sweep_age_ns: job.first_sweep.map(age),
            attempt_to_first_sweep_wall_ns: job
                .first_sweep
                .and_then(|sweep| sweep.checked_duration_since(job.dispatch))
                .map(ns),
            expired_by_ns: now.checked_duration_since(job.deadline).map(ns),
            queue_depth_at_sweep: depth,
            writeback_submission: WritebackSubmission::new(
                required,
                required.saturating_sub(bytes(&job.pages)),
            ),
            metadata_active,
            metadata_dispatch_age_ns: self.metadata_dispatch.map(age),
            metadata_grant_age_ns: call.and_then(|c| c.start).map(age),
            metadata_received_age_ns: call.and_then(|c| c.received).map(age),
            metadata_send_return_age_ns: self.metadata_send_return.map(age),
            metadata_sync_errno: returned.and_then(|_| call?.sync_errno),
            metadata_close_ok: returned.and_then(|_| call?.close_ok),
            metadata_close_errno: returned.and_then(|_| call?.close_errno),
            metadata_release_age_ns: self.last_release.map(age),
            metadata_call_age_ns: call.as_ref().and_then(|c| c.start).map(age),
            metadata_return_age_ns: returned.map(|(at, _)| age(at)),
            metadata_sync_ok: returned.map(|(_, ok)| ok),
            last_device_success_age_ns: self.last_fence.map(|(end, _)| age(end)),
            last_device_success_wait_wall_ns: self.last_fence.map(|(_, timing)| ns(timing.wait)),
            last_device_success_authorization_to_return_wall_ns: self
                .last_fence
                .map(|(_, timing)| ns(timing.fence)),
            writeback_wall_ns: (job.clock.device_progress.last_writeback.load(Acquire) != 0)
                .then(|| ns(job.timing.write)),
            wait_after_wall_ns: self.wait_after.current_wall(job),
            sync_data_wall_ns: self.sync_data.current_wall(job),
            sync_start_age_ns: local_sync.map(|c| age(c.start)),
            sync_return_age_ns: local_sync.map(|c| age(c.end)),
            sync_ok: local_sync.map(|c| c.success),
            physical_call: local_sync.map(|c| (c.start, c.end, c.success)),
            last_peer_writeback: self.writeback.peer(job, now),
            last_peer_wait_after: self.wait_after.peer(job, now),
            last_peer_sync_data: self.sync_data.peer(job, now),
        };
        let _ = job.clock.device_failure.set(sample);
    }
}

// The worker publishes a registration and phase together. The two low
// bits describe a phase, including possible preemption before kernel entry.
// Only the terminal reader consults this word. No phase implies a cause.
pub(super) type ObservedClocks = Arc<std::sync::Mutex<Vec<std::sync::Weak<WriteClock>>>>;

#[derive(Debug, Default, Clone, Copy)]
pub(super) struct MetadataCall {
    pub(super) received: Option<Instant>,
    pub(super) start: Option<Instant>,
    pub(super) returned: Option<(Instant, bool)>,
    pub(super) sync_errno: Option<i32>,
    pub(super) close_ok: Option<bool>,
    pub(super) close_errno: Option<i32>,
}

#[cfg(test)]
type TestPause = OnceLock<(
    crossbeam_channel::Sender<()>,
    crossbeam_channel::Receiver<()>,
    AtomicBool,
)>;

#[cfg(test)]
pub(super) fn test_pause(point: &TestPause) {
    if let Some((arrived, resume, used)) = point.get() {
        if !used.swap(true, Relaxed) {
            arrived.try_send(()).unwrap();
            resume.recv_timeout(Duration::from_secs(5)).unwrap();
        }
    }
}

#[derive(Debug, Default)]
pub(super) struct QueueState {
    pub(super) failed: AtomicBool,
    pub(super) pending_commits: AtomicU64,
    #[cfg(test)]
    pub(super) before_send: TestPause,
    #[cfg(test)]
    pub(super) before_metadata: TestPause,
    #[cfg(test)]
    pub(super) in_metadata: TestPause,
    #[cfg(test)]
    pub(super) after_wait: TestPause,
    pub(super) clocks: OnceLock<ObservedClocks>,
    #[cfg(test)]
    pub(super) deferred: AtomicU64,
    pub(super) metadata_call: std::sync::Mutex<MetadataCall>,
    next_registration: AtomicU64,
    active: AtomicU64,
}

#[derive(Debug)]
struct Registration {
    queue: Arc<QueueState>,
    token: u64,
}

impl Registration {
    fn phase_at_read(&self) -> Option<serde_json::Value> {
        let active = self.queue.active.load(Acquire);
        let phase = match active & 3 {
            1 => "writeback",
            2 => "wait_after",
            3 => "sync_data_authorized",
            _ => return None,
        };
        Some(serde_json::json!({
            "phase": phase,
            "other_partition": active & !3 != self.token,
        }))
    }
}

// Registration permits one in-flight job on this clock. Publish its bounds
// before enqueue. The sender publishes admission after try_send returns.
// Only the device thread adds progress and accepted bytes. The first
// group strictly increases on this writer, including across segment rolls.
// A snapshot crossing a handoff is discarded. No reader spins or waits.
#[derive(Default, Debug)]
#[repr(align(64))]
pub(in crate::barrier) struct DeviceProgress {
    registration: OnceLock<Registration>,
    first: AtomicU64,
    last: AtomicU64,
    dispatch: AtomicU64,
    admission: AtomicU64,
    send_wall_ns: AtomicU64,
    required_bytes: AtomicU64,
    accepted_bytes: AtomicU64,
    sweep: AtomicU64,
    last_writeback: AtomicU64,
    last_writeback_return: AtomicU64,
    wait: AtomicU64,
    waited: AtomicU64,
    fence: AtomicU64,
    worker_tid: AtomicU64,
    metadata_at_sweep: AtomicU64,
}

impl DeviceProgress {
    const ACCEPTED: u64 = 1;
    const REJECTED: u64 = 2;

    pub(super) fn bind(&self, queue: &Arc<QueueState>, tid: i32) {
        self.worker_tid.store(tid as u64, Release);
        if let Ok(token) = queue
            .next_registration
            .fetch_update(Relaxed, Relaxed, |n| n.checked_add(4))
        {
            let _ = self.registration.set(Registration {
                queue: Arc::clone(queue),
                token,
            });
        }
    }

    fn enter(&self, phase: u64) {
        if let Some(owner) = self.registration.get() {
            owner.queue.active.store(owner.token | phase, Release);
        }
    }

    pub(super) fn leave(&self) {
        if let Some(owner) = self.registration.get() {
            owner.queue.active.store(0, Release);
        }
    }

    fn minimum_accepted_wait(&self, job: &CommitJob) -> Option<u64> {
        if self.admission.load(Acquire) != Self::ACCEPTED
            || self.first.load(Acquire) != job.sequence
        {
            return None;
        }
        ns(job.first_sweep?.checked_duration_since(job.dispatch)?)
            .checked_sub(self.send_wall_ns.load(Acquire))
    }

    pub(super) fn dispatch_attempt(&self, job: &CommitJob) {
        self.first.store(0, Release);
        self.required_bytes.store(bytes(&job.required), Release);
        self.last.store(job.last_group, Release);
        self.dispatch
            .store(job.clock.diagnostic_offset(job.dispatch), Release);
        for slot in [
            &self.admission,
            &self.send_wall_ns,
            &self.accepted_bytes,
            &self.sweep,
            &self.last_writeback,
            &self.wait,
            &self.waited,
            &self.fence,
            &self.last_writeback_return,
            &self.metadata_at_sweep,
        ] {
            slot.store(0, Release);
        }
        self.first.store(job.sequence, Release);
    }

    pub(super) fn admission_result(&self, accepted: bool, elapsed: Duration) {
        self.send_wall_ns.store(ns(elapsed), Release);
        self.admission.store(
            if accepted {
                Self::ACCEPTED
            } else {
                Self::REJECTED
            },
            Release,
        );
    }

    pub(super) fn writeback_returned(&self, clock: &WriteClock, at: Instant, accepted: u64) {
        self.leave();
        self.last_writeback_return
            .store(clock.diagnostic_offset(at), Release);
        // Each epoch advances disjoint intervals. The sender cannot reuse
        // the clock until this worker returns the terminal receipt.
        let prior = self.accepted_bytes.load(Relaxed);
        self.accepted_bytes
            .store(prior.saturating_add(accepted), Release);
    }

    pub(super) fn first_sweep(&self, job: &CommitJob, at: Instant, tid: u64, metadata: bool) {
        self.worker_tid.store(tid, Release);
        self.metadata_at_sweep.store(u64::from(metadata), Release);
        self.sweep.store(job.clock.diagnostic_offset(at), Release);
    }

    pub(super) fn writeback(&self, clock: &WriteClock, at: Instant) {
        self.last_writeback
            .store(clock.diagnostic_offset(at), Release);
        self.enter(1);
    }

    pub(super) fn wait_after(&self, clock: &WriteClock, at: Instant) {
        self.wait.store(clock.diagnostic_offset(at), Release);
        self.enter(2);
    }

    pub(super) fn wait_returned(&self, clock: &WriteClock, at: Instant) {
        self.leave();
        self.waited.store(clock.diagnostic_offset(at), Release);
    }

    pub(super) fn fence_authorized(&self, clock: &WriteClock, at: Instant) {
        self.fence.store(clock.diagnostic_offset(at), Release);
        self.enter(3);
    }

    #[cold]
    pub(in crate::barrier) fn snapshot(
        &self,
        age: impl Fn(u64) -> Option<u64>,
    ) -> Option<serde_json::Value> {
        let first = self.first.load(Acquire);
        if first == 0 {
            return None;
        }
        // Read end to start. Seeing a later release includes every earlier
        // phase on the same channel. Discard the sample if any observed
        // nonzero offset falls beyond the terminal reader's time cutoff.
        let read = |slot: &AtomicU64| match slot.load(Acquire) {
            0 => Some(None),
            at => age(at).map(Some),
        };
        let fence = read(&self.fence)?;
        let waited = read(&self.waited)?;
        let wait = read(&self.wait)?;
        let accepted = self.accepted_bytes.load(Acquire);
        let required = self.required_bytes.load(Acquire);
        let returned = read(&self.last_writeback_return)?;
        let writeback = read(&self.last_writeback)?;
        let sweep = read(&self.sweep)?;
        if accepted != 0 && (returned.is_none() || writeback.is_none() || sweep.is_none()) {
            return None;
        }
        // The receiver can service a job before the sender runs again.
        let status = self.admission.load(Acquire);
        let admission = match status {
            Self::ACCEPTED => "accepted",
            Self::REJECTED => "rejected",
            _ if sweep.is_some() => "accepted",
            _ => "pending",
        };
        let tid = self.worker_tid.load(Acquire);
        let metadata = self.metadata_at_sweep.load(Acquire);
        let dispatch = age(self.dispatch.load(Acquire));
        let send_wall_ns = (status != 0).then(|| self.send_wall_ns.load(Acquire));
        // Send and receive may overlap. A lower bound exists only when
        // the sender observed acceptance by the time of the first sweep.
        let send_return = match send_wall_ns {
            Some(span) => Some(dispatch?.checked_sub(span)?),
            None => None,
        };
        let minimum_wait = if status == Self::ACCEPTED {
            send_return
                .zip(sweep)
                .and_then(|(returned, observed)| returned.checked_sub(observed))
        } else {
            None
        };
        let last = self.last.load(Acquire);
        if self.first.load(Acquire) != first || last < first || dispatch.is_none() {
            return None;
        }
        Some(serde_json::json!({
            "groups": [first, last],
            "dispatch_attempt_age_ns": dispatch,
            "queue_admission": admission,
            "send_return_age_ns": send_return,
            "dispatch_to_send_return_ns": send_wall_ns,
            "accepted_before_first_sweep_min_ns": minimum_wait,
            "writeback_submission": WritebackSubmission::new(required, accepted),
            "sweep_age_ns": sweep,
            "worker_tid": (tid != 0).then_some(tid),
            "worker_phase_at_read": self.registration.get().and_then(Registration::phase_at_read),
            "worker_cpu_and_scheduler_delay": "unobserved",
            "metadata_at_first_sweep": sweep.map(|_| metadata != 0),
            "last_writeback_call_age_ns": writeback,
            "last_writeback_return_age_ns": returned,
            "wait_after_age_ns": wait,
            "wait_return_age_ns": waited,
            "fence_authorized_age_ns": fence,
        }))
    }
}
