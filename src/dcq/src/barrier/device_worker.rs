//! One Linux syscall barrier lane for a shared block queue.

use super::device_epoch::{partition_order, submit_writeback_epoch, WritebackPages};
use super::{call_sync_file_range, DcqError, Result};
use crate::identity::PartitionKey;
use crossbeam_channel::{bounded, Receiver, Sender};
use std::fs::File;
use std::io;
use std::ops::Range;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

mod observation;
pub(super) use observation::{DeviceFailure, DeviceProgress};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct DeviceEpochConfig {
    pub(super) window: Duration,
    pub(super) metadata_start_bound: Duration,
    pub(super) max_bytes: u64,
    pub(super) page_bytes: u64,
    pub(super) slots: usize,
}

#[derive(Clone, Copy, Debug, Default)]
pub(super) struct CommitIoTiming {
    pub(super) write: Duration,
    pub(super) wait: Duration,
    pub(super) fence: Duration,
    pub(super) sync_wall: Duration,
}

#[cfg(test)]
#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub(super) enum InjectedIoFault {
    Writeback,
    Wait,
    Sync,
    DelayedReturn,
}

// Admission starts before publishing to the bounded mailbox. The same
// ticket follows a request into the device lane and leaves on every exit,
// including rejected publication, expiry, shared failure and unwinding.
pub(super) struct CommitAdmission(Arc<observation::QueueState>);

impl Drop for CommitAdmission {
    fn drop(&mut self) {
        self.0.pending_commits.fetch_sub(1, Ordering::Release);
    }
}

pub(super) struct CommitJob {
    pub(super) admission: Option<CommitAdmission>,
    #[cfg(test)]
    pub(super) fault: Option<InjectedIoFault>,
    pub(super) writes: super::write_deadline::WriteWindow,
    pub(super) clock: Arc<super::write_deadline::WriteClock>,
    pub(super) generation: Arc<super::SegmentGenerationKey>,
    pub(super) phase: Option<Arc<super::PreparedBarrierPhaseState>>,
    pub(super) last_group: u64,
    pub(super) target: u64,
    pub(super) file: Arc<File>,
    pub(super) partition: Arc<PartitionKey>,
    pub(super) directory: (u64, u64),
    pub(super) sequence: u64,
    pub(super) deadline: Instant,
    pub(super) submitted: Instant,
    pub(super) dispatch: Instant,
    pub(super) first_sweep: Option<Instant>,
    pub(super) pages: WritebackPages,
    pub(super) required: WritebackPages,
    pub(super) completion: Sender<Result<(Instant, CommitIoTiming)>>,
    pub(super) timing: CommitIoTiming,
    pub(super) error: Option<DcqError>,
}

pub(super) struct MetadataJob {
    pub(super) file: File,
    pub(super) full: bool,
    pub(super) start_by: Instant,
    pub(super) start: Sender<()>,
    pub(super) completion: Sender<Result<()>>,
}

pub(super) struct QueueWorker {
    pub(super) config: DeviceEpochConfig,
    commits: Option<Sender<CommitJob>>,
    metadata: Option<Sender<MetadataJob>>,
    exited: Receiver<()>,
    state: Arc<observation::QueueState>,
    thread: Option<JoinHandle<()>>,
    pub(super) barrier_tid: i32,
}

fn stopped() -> DcqError {
    DcqError::HardStop("storage queue barrier worker stopped")
}

impl QueueWorker {
    pub(super) fn start(config: DeviceEpochConfig) -> Result<Self> {
        if config.slots == 0
            || config.window.is_zero()
            || config.metadata_start_bound.is_zero()
            || !config.page_bytes.is_power_of_two()
            || config.max_bytes == 0
            || !config.max_bytes.is_multiple_of(config.page_bytes)
        {
            return Err(DcqError::FailClosed(
                "invalid shared storage queue configuration",
            ));
        }
        let (commit_tx, commit_rx) = bounded(config.slots);
        let (metadata_tx, metadata_rx) = bounded(config.slots);
        let (remaining, exited) = bounded::<()>(0);
        let cpu = crate::runtime::device_barrier_cpu()?;
        let (ready, startup) = bounded(1);
        let state = Arc::new(observation::QueueState::default());
        let device_state = Arc::clone(&state);
        let queue_state = Arc::clone(&state);
        let worker = thread::Builder::new()
            .name("dcq-disk-fence".into())
            .spawn(move || {
                if let Err(error) = cpu.map_or(Ok(()), crate::runtime::pin_device_barrier_cpu) {
                    let _ = ready.send(Err(error));
                    return;
                }
                thread::scope(|scope| {
                    let (grant, granted) = bounded::<MetadataJob>(0);
                    let (done, completed) = bounded::<Option<MetadataJob>>(0);
                    let meta = thread::Builder::new()
                        .name("dcq-meta-sync".into())
                        .spawn_scoped(scope, move || {
                            while let Ok(job) = granted.recv() {
                                let received = Instant::now();
                                #[cfg(test)]
                                observation::test_pause(&device_state.before_metadata);
                                // Never hold the fence lane waiting for either receiver.
                                // A withheld handoff keeps its original owner and cut.
                                let urgent = || {
                                    defer_metadata(&device_state, Instant::now(), config.window)
                                        || device_state.pending_commits.load(Ordering::Acquire) != 0
                                };
                                if received >= job.start_by
                                    || device_state.failed.load(Ordering::Acquire)
                                {
                                    device_state.failed.store(true, Ordering::Release);
                                    break;
                                }
                                if urgent() {
                                    if done.send(Some(job)).is_err() {
                                        break;
                                    }
                                    continue;
                                }
                                match job.start.try_send(()) {
                                    Ok(()) => {}
                                    Err(crossbeam_channel::TrySendError::Full(_)) => {
                                        if done.send(Some(job)).is_err() {
                                            break;
                                        }
                                        continue;
                                    }
                                    Err(crossbeam_channel::TrySendError::Disconnected(_)) => {
                                        device_state.failed.store(true, Ordering::Release);
                                        break;
                                    }
                                }
                                let start = Instant::now();
                                if start >= job.start_by
                                    || device_state.failed.load(Ordering::Acquire)
                                {
                                    device_state.failed.store(true, Ordering::Release);
                                    let _ = job.completion.try_send(Err(DcqError::HardStop(
                                        "metadata grant expired before sync",
                                    )));
                                    break;
                                }
                                if let Ok(mut call) = device_state.metadata_call.try_lock() {
                                    *call = observation::MetadataCall {
                                        received: Some(received),
                                        start: Some(start),
                                        ..Default::default()
                                    };
                                }
                                #[cfg(test)]
                                observation::test_pause(&device_state.in_metadata);
                                let sync = if job.full {
                                    job.file.sync_all()
                                } else {
                                    job.file.sync_data()
                                };
                                let end = Instant::now();
                                use std::os::fd::IntoRawFd;
                                let close = nix::unistd::close(job.file.into_raw_fd());
                                if let Ok(mut call) = device_state.metadata_call.try_lock() {
                                    *call = observation::MetadataCall {
                                        received: Some(received),
                                        start: Some(start),
                                        returned: Some((end, sync.is_ok())),
                                        sync_errno: sync
                                            .as_ref()
                                            .err()
                                            .and_then(io::Error::raw_os_error),
                                        close_ok: Some(close.is_ok()),
                                        close_errno: close.as_ref().err().map(|e| *e as i32),
                                    };
                                }
                                let result = sync.map_err(DcqError::Io).and(close.map_err(|_| {
                                    super::durability_hard_stop(
                                        super::BARRIER_HARD_STOP_SEGMENT_CLOSE,
                                    )
                                }));
                                let success = result.is_ok();
                                if !success {
                                    device_state.failed.store(true, Ordering::Release);
                                }
                                let _ = job.completion.try_send(result);
                                if !success || done.send(None).is_err() {
                                    break;
                                }
                            }
                        });
                    if let Err(error) = meta {
                        let _ = ready.send(Err(DcqError::Io(error)));
                        return;
                    }
                    // Close the dispatcher receipt before joining any in-flight
                    // metadata syscall. The receiver belongs solely to this lane.
                    let _dispatcher_lifetime = remaining;
                    if ready.send(Ok(nix::unistd::gettid().as_raw())).is_ok() {
                        run_queue(
                            config,
                            commit_rx,
                            metadata_rx,
                            &grant,
                            completed,
                            &queue_state,
                        );
                    }
                    // Closing the dispatch channel releases the metadata receiver before
                    // the scope joins the syscall thread, including on startup failure.
                });
            })?;
        let barrier_tid = match startup.recv() {
            Ok(Ok(tid)) => tid,
            result => {
                let _ = worker.join();
                return Err(result.ok().and_then(Result::err).unwrap_or_else(stopped));
            }
        };
        Ok(Self {
            config,
            barrier_tid,
            commits: Some(commit_tx),
            metadata: Some(metadata_tx),
            exited,
            state,
            thread: Some(worker),
        })
    }

    pub(super) fn running(&self) -> bool {
        !self.state.failed.load(Ordering::Acquire)
            && self
                .thread
                .as_ref()
                .is_some_and(|worker| !worker.is_finished())
    }

    pub(super) fn bind_progress(
        &self,
        progress: &DeviceProgress,
        clocks: &observation::ObservedClocks,
    ) -> Result<()> {
        let existing = self.state.clocks.get_or_init(|| clocks.clone());
        if !Arc::ptr_eq(existing, clocks) {
            return Err(DcqError::HardStop("device deadline observer changed"));
        }
        progress.bind(&self.state, self.barrier_tid);
        Ok(())
    }

    pub(super) fn commit(
        &self,
        mut job: CommitJob,
        progress: &DeviceProgress,
        receipt: &Receiver<Result<(Instant, CommitIoTiming)>>,
        observed_enqueued: Option<&mut Option<Instant>>,
    ) -> Result<(Instant, CommitIoTiming)> {
        debug_assert!(std::ptr::eq(progress, &job.clock.device_progress));
        // Bracket the actual send. The caller can be descheduled between
        // preparing the marker and reaching the shared queue.
        let attempt = Instant::now();
        job.dispatch = attempt;
        progress.dispatch_attempt(&job);
        self.state.pending_commits.fetch_add(1, Ordering::AcqRel);
        job.admission = Some(CommitAdmission(self.state.clone()));
        #[cfg(test)]
        observation::test_pause(&self.state.before_send);
        let queued = self
            .commits
            .as_ref()
            .filter(|_| self.running())
            .ok_or_else(stopped)
            .and_then(|sender| {
                sender
                    .try_send(job)
                    .map_err(|_| DcqError::HardStop("shared storage queue commit admission failed"))
            });
        let returned = Instant::now();
        progress.admission_result(queued.is_ok(), returned.saturating_duration_since(attempt));
        queued?;
        if let Some(observed) = observed_enqueued {
            *observed = Some(returned);
        }
        crossbeam_channel::select_biased! {
            recv(receipt) -> result => result.map_err(|_| stopped())?,
            recv(self.exited) -> _ => Err(stopped()),
        }
    }

    pub(super) fn metadata(&self, file: &File, full: bool) -> Result<()> {
        if !self.running() {
            return Err(stopped());
        }
        let (completion, receipt) = bounded(1);
        let (start, granted) = bounded(0);
        let start_by = Instant::now()
            .checked_add(self.config.metadata_start_bound)
            .ok_or(DcqError::FailClosed("metadata start deadline overflow"))?;
        let job = MetadataJob {
            file: file.try_clone()?,
            full,
            start_by,
            start,
            completion,
        };
        self.metadata
            .as_ref()
            .ok_or_else(stopped)?
            .try_send(job)
            .map_err(|_| DcqError::HardStop("shared storage queue metadata admission failed"))?;
        // The background syscall cannot start after the waiting owner withdraws its grant.
        if granted.recv_deadline(start_by).is_err() {
            self.state.failed.store(true, Ordering::Release);
            return Err(DcqError::HardStop(
                "metadata fence missed its start deadline",
            ));
        }
        crossbeam_channel::select_biased! {
            recv(receipt) -> result => result.map_err(|_| stopped())?,
            recv(self.exited) -> _ => Err(stopped()),
        }
    }
}

impl Drop for QueueWorker {
    fn drop(&mut self) {
        self.commits.take();
        self.metadata.take();
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

fn order_at_fence(a: &CommitJob, b: &CommitJob) -> std::cmp::Ordering {
    a.deadline
        .cmp(&b.deadline)
        .then(a.sequence.cmp(&b.sequence))
        .then_with(|| partition_order(&a.partition, &b.partition))
}

// Only a proven descriptor-local rejection can exclude the filesystem.
// Never infer that an I/O error on an ordinary file is isolated to its path.
fn device_io_failure(file: &File, error: &DcqError) -> bool {
    let DcqError::Io(error) = error else {
        return false;
    };
    let unsupported = matches!(
        error.raw_os_error(),
        Some(nix::libc::ESPIPE | nix::libc::EINVAL)
    );
    !(unsupported && file.metadata().is_ok_and(|meta| !meta.is_file()))
}

fn reject_device_work(
    work: &mut Vec<CommitJob>,
    history: &observation::QueueHistory,
    metadata_active: bool,
) {
    let depth = work.len();
    for mut job in work.drain(..) {
        let (stage, error) = job
            .error
            .take()
            .map_or(("shared_device", stopped()), |error| ("writeback", error));
        history.record_failure(&job, &error, stage, depth, metadata_active);
        job.clock.fail();
        let _ = job.completion.try_send(Err(error));
    }
}

fn defer_metadata(state: &observation::QueueState, now: Instant, epoch: Duration) -> bool {
    let Some(clocks) = state.clocks.get() else {
        return false;
    };
    let Ok(entries) = clocks.try_lock() else {
        return true;
    };
    entries
        .iter()
        .filter_map(std::sync::Weak::upgrade)
        .any(|clock| clock.urgent_before_metadata(now, epoch))
}

fn run_queue(
    config: DeviceEpochConfig,
    commit_rx: Receiver<CommitJob>,
    metadata_rx: Receiver<MetadataJob>,
    grant: &Sender<MetadataJob>,
    completed: Receiver<Option<MetadataJob>>,
    state: &observation::QueueState,
) {
    let mut work: Vec<CommitJob> = Vec::with_capacity(config.slots);
    let mut pending_metadata: Option<MetadataJob> = None;
    let mut metadata_active = false;
    // A request can time out before submission to the device. Be conservative
    // if a metadata grant, writeback or physical fence could have blocked it.
    let mut last_busy = None;
    let mut served_device = false;
    let mut shared_error = false;
    let mut history = observation::QueueHistory::default();
    let worker_tid = nix::unistd::gettid().as_raw() as u64;
    let mut next_epoch = None;
    let no_commit = crossbeam_channel::never();
    let no_metadata = crossbeam_channel::never();
    let no_completion = crossbeam_channel::never();
    let mut retry_after = None;
    loop {
        if metadata_active {
            served_device = true;
            match completed.try_recv() {
                Ok(deferred) => {
                    metadata_active = false;
                    if let Some(job) = deferred {
                        retry_after = Some(Instant::now() + config.window);
                        pending_metadata = Some(job);
                    } else {
                        history.last_release = Some(Instant::now());
                    }
                }
                Err(crossbeam_channel::TryRecvError::Disconnected) => {
                    state.failed.store(true, Ordering::Release);
                }
                Err(crossbeam_channel::TryRecvError::Empty) => {}
            }
        }
        while work.len() < config.slots {
            match commit_rx.try_recv() {
                Ok(job) => work.push(job),
                Err(crossbeam_channel::TryRecvError::Disconnected) => return,
                Err(crossbeam_channel::TryRecvError::Empty) => break,
            }
        }
        #[cfg(all(feature = "failpoints", debug_assertions))]
        for job in work.iter().filter(|job| job.first_sweep.is_none()) {
            super::device_registration::fault_exercise::delay_first_sweep(job);
        }
        let now = Instant::now();
        if std::mem::take(&mut served_device) {
            last_busy = Some(now);
        }
        if state.failed.load(Ordering::Acquire) {
            reject_device_work(&mut work, &history, metadata_active);
            // Include all requests already in the bounded mailbox. No
            // additional dispatcher sweep is possible after shared failure.
            work.extend(commit_rx.try_iter().take(config.slots));
            reject_device_work(&mut work, &history, metadata_active);
            return;
        }
        let depth = work.len();
        work.retain_mut(|job| {
            if job.first_sweep.is_none() {
                job.first_sweep = Some(now);
                job.clock
                    .device_progress
                    .first_sweep(job, now, worker_tid, metadata_active);
            }
            let stage = if job.error.is_some() {
                "writeback"
            } else {
                "queue"
            };
            let error = if let Some(error) = job.error.take() {
                shared_error = true;
                Some(error)
            } else if now > job.deadline {
                if !shared_error
                    && !metadata_active
                    && last_busy.is_none_or(|at| at < job.writes.origin)
                    && job.pages == job.required
                    && job.sequence == job.writes.first
                    && job.last_group == job.writes.last
                    && job.deadline <= job.writes.deadline
                {
                    let receipt = Arc::new(());
                    if job
                        .clock
                        .queue_expired_before_writeback
                        .set((job.writes, Arc::clone(&receipt)))
                        .is_ok()
                    {
                        Some(DcqError::DeviceQueueStartDeadline { receipt })
                    } else {
                        shared_error = true;
                        Some(DcqError::HardStop(
                            "conflicting device queue deadline receipts",
                        ))
                    }
                } else {
                    Some(DcqError::HardStop(
                        "device barrier missed its start deadline",
                    ))
                }
            } else {
                None
            };
            match error {
                Some(error) => {
                    history.record_failure(job, &error, stage, depth, metadata_active);
                    job.clock.fail();
                    let _ = job.completion.try_send(Err(error));
                    false
                }
                None => true,
            }
        });
        // Reconsider all queued deadlines at every fence boundary.
        let first = work
            .iter()
            .enumerate()
            .min_by(|(_, a), (_, b)| order_at_fence(a, b))
            .map(|(i, _)| i);
        if let Some(i) = first.filter(|&i| !metadata_active && work[i].pages.complete()) {
            served_device = true;
            let mut job = work.swap_remove(i);
            let result = finish_commit(&mut job, &mut history, state).map_err(|(stage, error)| {
                shared_error = true;
                if device_io_failure(&job.file, &error) {
                    state.failed.store(true, Ordering::Release);
                }
                history.record_failure(&job, &error, stage, work.len() + 1, metadata_active);
                job.clock.fail();
                error
            });
            if let Ok(completed) = &result {
                history.last_fence = Some(*completed);
            }
            let _ = job.completion.try_send(result);
            continue;
        }
        let needs_writes = work.iter().filter(|job| !job.pages.complete());
        let due = needs_writes
            .map(|job| {
                let gather = job.submitted + config.window;
                gather.min(job.deadline.checked_sub(config.window).unwrap_or(now))
            })
            .min()
            .map(|gather| next_epoch.map_or(gather, |start: Instant| start.max(gather)));
        if due.is_some_and(|due| due <= now) {
            work.sort_unstable_by(|a, b| {
                partition_order(&a.partition, &b.partition).then(a.sequence.cmp(&b.sequence))
            });
            served_device = true;
            if submit_writeback_epoch(
                &mut work,
                config.max_bytes,
                config.page_bytes,
                |j| &mut j.pages,
                |j, range| {
                    if state.failed.load(Ordering::Acquire) {
                        return Ok(false);
                    }
                    if j.error.is_none() {
                        if Instant::now() > j.deadline {
                            j.error = Some(DcqError::HardStop(
                                "device barrier deadline missed during writeback",
                            ));
                        } else if let Err(error) = start_writeback(j, range, &mut history) {
                            if device_io_failure(&j.file, &error) {
                                state.failed.store(true, Ordering::Release);
                            }
                            j.error = Some(error);
                        }
                    }
                    Ok(j.error.is_none())
                },
            )
            .is_err()
            {
                return;
            }
            next_epoch = now.checked_add(config.window);
            continue;
        }
        let mut retry_metadata = None;
        if work.is_empty() && !metadata_active {
            if let Some(job) = pending_metadata.take() {
                let now = Instant::now();
                if now >= job.start_by {
                    state.failed.store(true, Ordering::Release);
                    continue;
                }
                if retry_after.is_some_and(|at| now < at)
                    || state.pending_commits.load(Ordering::Acquire) != 0
                    || defer_metadata(state, now, config.window)
                {
                    #[cfg(test)]
                    state.deferred.fetch_add(1, Ordering::Release);
                    // No new grant or deadline. Recheck the original request
                    // at the next epoch or on an earlier commit arrival.
                    retry_metadata = Some(
                        job.start_by.min(
                            retry_after
                                .filter(|at| *at > now)
                                .unwrap_or(now + config.window),
                        ),
                    );
                    pending_metadata = Some(job);
                } else {
                    retry_after = None;
                    let dispatch = Instant::now();
                    match grant.try_send(job) {
                        Ok(()) => {
                            metadata_active = true;
                            history.metadata_dispatch = Some(dispatch);
                            history.metadata_send_return = Some(Instant::now());
                            history.last_release = None;
                            continue;
                        }
                        Err(crossbeam_channel::TrySendError::Full(job)) => {
                            retry_metadata = Some(job.start_by.min(now + config.window));
                            pending_metadata = Some(job);
                        }
                        Err(crossbeam_channel::TrySendError::Disconnected(_)) => {
                            state.failed.store(true, Ordering::Release);
                            continue;
                        }
                    }
                }
            }
        }
        // Each registered partition has at most one in-flight request. Accept
        // a new deadline or completion even while background metadata is syncing.
        let incoming = if work.len() < config.slots {
            &commit_rx
        } else {
            &no_commit
        };
        let meta = if pending_metadata.is_none() && !metadata_active && work.is_empty() {
            &metadata_rx
        } else {
            &no_metadata
        };
        let done = if metadata_active {
            &completed
        } else {
            &no_completion
        };
        let wake = work
            .iter()
            .map(|job| job.deadline)
            .chain(due)
            .chain(retry_metadata)
            .min();
        if let Some(wake) = wake {
            crossbeam_channel::select_biased! {
                recv(done) -> result => match result {
                    Ok(deferred)=>{
                        served_device=true;
                        metadata_active=false;
                        if let Some(job)=deferred {
                            retry_after=Some(Instant::now()+config.window);
                            pending_metadata=Some(job);
                        } else {history.last_release=Some(Instant::now());}
                    }
                    Err(_)=>state.failed.store(true,Ordering::Release),
                },
                recv(incoming) -> job => match job { Ok(job)=>work.push(job), Err(_)=>return },
                default(wake.saturating_duration_since(Instant::now())) => {}
            }
        } else {
            crossbeam_channel::select_biased! {
                recv(done) -> result => match result {
                    Ok(deferred)=>{
                        served_device=true;
                        metadata_active=false;
                        if let Some(job)=deferred {
                            retry_after=Some(Instant::now()+config.window);
                            pending_metadata=Some(job);
                        } else {history.last_release=Some(Instant::now());}
                    }
                    Err(_)=>state.failed.store(true,Ordering::Release),
                },
                recv(incoming) -> job => match job { Ok(job)=>work.push(job), Err(_)=>return },
                recv(meta) -> job => match job { Ok(job)=>pending_metadata=Some(job), Err(_)=>return }
            }
        }
    }
}

fn sync_range(file: &File, range: &Range<u64>, flags: nix::libc::c_uint) -> Result<()> {
    let offset =
        i64::try_from(range.start).map_err(|_| DcqError::HardStop("writeback offset overflow"))?;
    let len = i64::try_from(range.end - range.start)
        .map_err(|_| DcqError::HardStop("writeback length overflow"))?;
    if len != 0 && call_sync_file_range(file, offset, len, flags) != 0 {
        return Err(io::Error::last_os_error().into());
    }
    Ok(())
}

fn start_writeback(
    job: &mut CommitJob,
    range: Range<u64>,
    history: &mut observation::QueueHistory,
) -> Result<()> {
    let started = Instant::now();
    job.clock.device_progress.writeback(&job.clock, started);
    #[cfg(test)]
    let result = if job.fault == Some(InjectedIoFault::Writeback) {
        Err(io::Error::from_raw_os_error(nix::libc::EIO).into())
    } else {
        sync_range(&job.file, &range, nix::libc::SYNC_FILE_RANGE_WRITE)
    };
    #[cfg(not(test))]
    let result = sync_range(&job.file, &range, nix::libc::SYNC_FILE_RANGE_WRITE);
    let returned = Instant::now();
    let accepted = if result.is_ok() {
        range.end - range.start
    } else {
        0
    };
    job.clock
        .device_progress
        .writeback_returned(&job.clock, returned, accepted);
    job.timing.write += returned.duration_since(started);
    history
        .writeback
        .observe(job, started, returned, result.is_ok());
    result
}

fn finish_commit(
    job: &mut CommitJob,
    history: &mut observation::QueueHistory,
    state: &observation::QueueState,
) -> std::result::Result<(Instant, CommitIoTiming), (&'static str, DcqError)> {
    let waiting = Instant::now();
    job.clock.device_progress.wait_after(&job.clock, waiting);
    let wait = || {
        job.required
            .required_ranges()
            .into_iter()
            .try_for_each(|range| {
                sync_range(&job.file, range, nix::libc::SYNC_FILE_RANGE_WAIT_AFTER)
            })
    };
    #[cfg(test)]
    let waited = if job.fault == Some(InjectedIoFault::Wait) {
        Err(io::Error::from_raw_os_error(nix::libc::EIO).into())
    } else {
        wait()
    };
    #[cfg(not(test))]
    let waited = wait();
    #[cfg(test)]
    observation::test_pause(&state.after_wait);
    let returned = Instant::now();
    job.clock
        .device_progress
        .wait_returned(&job.clock, returned);
    job.timing.wait += returned.duration_since(waiting);
    history
        .wait_after
        .observe(job, waiting, returned, waited.is_ok());
    waited.map_err(|error| ("wait_after", error))?;
    if state.failed.load(Ordering::Acquire) {
        return Err(("shared_device", stopped()));
    }
    if let Some(phase) = &job.phase {
        phase.enter(
            super::PREPARED_BARRIER_PHASE_DURABILITY_FENCE,
            job.sequence,
            job.last_group,
            job.target,
        );
    }
    let _generation_fence = super::enter_barrier_fence_inflight(&job.generation)
        .map_err(|error| ("generation", error))?;
    let started = job
        .clock
        .start_fence(job.writes, job.deadline, Instant::now)
        .map_err(|error| ("clock_start", error))?;
    job.clock
        .device_progress
        .fence_authorized(&job.clock, started);
    let call_check = Instant::now();
    if state.failed.load(Ordering::Acquire) {
        job.clock.device_progress.leave();
        return Err(("shared_device", stopped()));
    }
    if call_check > job.deadline {
        job.clock.device_progress.leave();
        job.clock.fail();
        return Err((
            "syscall_start",
            DcqError::HardStop("device missed syscall fence start"),
        ));
    }
    #[cfg(test)]
    let synced = if job.fault == Some(InjectedIoFault::Sync) {
        Err(io::Error::from_raw_os_error(nix::libc::EIO))
    } else {
        job.file.sync_data()
    };
    #[cfg(not(test))]
    let synced = job.file.sync_data();
    #[cfg(test)]
    if job.fault == Some(InjectedIoFault::DelayedReturn) {
        // Deschedule after the OS result, before userspace observes it.
        // This is wall time, never a claim about physical device time.
        let gap = (job.writes.deadline + Duration::from_millis(1))
            .saturating_duration_since(Instant::now());
        assert!(gap <= Duration::from_millis(53));
        thread::sleep(gap);
    }
    let completed = Instant::now();
    job.clock.device_progress.leave();
    job.timing.fence = completed.duration_since(started);
    job.timing.sync_wall = completed.duration_since(call_check);
    history
        .sync_data
        .observe(job, call_check, completed, synced.is_ok());
    if let Err(error) = synced {
        job.clock.fail();
        return Err(("sync_data", error.into()));
    }
    job.clock
        .finish_fence(job.writes, completed)
        .map_err(|error| ("physical_prefix", error))?;
    if state.failed.load(Ordering::Acquire) {
        return Err(("shared_device", stopped()));
    }
    Ok((completed, job.timing))
}

#[cfg(test)]
mod tests {
    use super::super::SegmentGenerationKey;
    use super::*;
    use crate::constants::DATA_START;
    use crate::identity::{DcqIdentity, DcqKind};
    use std::os::fd::OwnedFd;
    use std::os::unix::net::UnixStream;

    fn job(
        label: &str,
        file: File,
        sequence: u64,
        deadline: Instant,
    ) -> (CommitJob, Receiver<Result<(Instant, CommitIoTiming)>>) {
        let pages =
            WritebackPages::new(0, DATA_START as u64, DATA_START as u64 + 4096, 4096).unwrap();
        let (completion, receipt) = bounded(1);
        let key = PartitionKey::new(
            DcqIdentity::new(label, "md.TEST.market", "m1", "n1").unwrap(),
            DcqKind::Raw,
        );
        use super::super::write_deadline::{MappedWriteClock, SelectedFile, WriteClock};
        use std::os::unix::fs::MetadataExt;
        let clock = Arc::new(WriteClock::new(Duration::from_secs(60)));
        clock.recover_prefix(sequence, || Ok(())).unwrap();
        let id = SelectedFile {
            inode: file.metadata().unwrap().ino(),
            file_id: 0,
            generation: 0,
        };
        clock.select(id).unwrap();
        let map = MappedWriteClock::new(clock.clone(), id).unwrap();
        map.set_capacity(2).unwrap();
        let mut fill = map.provisional(sequence).unwrap();
        fill.accept();
        drop(fill);
        let writes = map.window(sequence).unwrap();
        map.reserve(writes).unwrap();
        (
            CommitJob {
                admission: None,
                fault: None,
                writes,
                clock,
                file: Arc::new(file),
                partition: Arc::new(key),
                directory: (0, id.inode),
                sequence,
                deadline,
                submitted: Instant::now(),
                dispatch: Instant::now(),
                first_sweep: None,
                generation: Arc::new(SegmentGenerationKey {
                    canonical_path: label.into(),
                    file_id: 0,
                    segment_gen: 0,
                }),
                phase: None,
                last_group: sequence,
                target: DATA_START as u64 + 4096,
                required: pages.clone(),
                pages,
                completion,
                timing: CommitIoTiming::default(),
                error: None,
            },
            receipt,
        )
    }

    #[test]
    fn delayed_successful_sync_keeps_physical_evidence_when_the_follower_expires() {
        // Followers share the first write deadline until physical completion.
        delayed_leader(2);
        delayed_leader(10);
    }

    #[test]
    fn late_sync_return_without_an_overdue_follower_preserves_success() {
        delayed_leader(1);
    }

    fn delayed_leader(depth: usize) {
        use super::super::write_deadline::{MappedWriteClock, WriteClock};
        let worker = QueueWorker::start(DeviceEpochConfig {
            window: Duration::from_micros(150),
            metadata_start_bound: Duration::from_secs(2),
            max_bytes: 65536,
            page_bytes: 4096,
            slots: 2,
        })
        .unwrap();
        let file = tempfile::tempfile().unwrap();
        file.set_len(DATA_START as u64 + 4096).unwrap();
        let (mut request, receipt) =
            job("delayed", file, 1, Instant::now() + Duration::from_secs(2));
        let clock = Arc::new(WriteClock::new(Duration::from_millis(50)));
        let selected = request.writes.file;
        clock.recover_prefix(1, || Ok(())).unwrap();
        clock.select(selected).unwrap();
        let map = MappedWriteClock::new(clock.clone(), selected).unwrap();
        map.set_capacity(depth).unwrap();
        let stage = |id| {
            let mut fill = map.provisional(id).unwrap();
            fill.accept();
            drop(fill);
            let window = map.window(id).unwrap();
            map.reserve(window).unwrap();
            window
        };
        let first = stage(1);
        let followers: Vec<_> = (2..=depth as u64).map(stage).collect();
        for follower in &followers {
            assert_eq!(first.deadline, follower.deadline);
        }
        request.writes = first;
        request.deadline = first.deadline;
        request.clock = clock.clone();
        request.fault = Some(InjectedIoFault::DelayedReturn);
        let result = worker.commit(request, &clock.device_progress, &receipt, None);
        let sample = clock.failure_snapshot();
        assert_eq!(sample["issued"], depth);
        assert_eq!(sample["started"], 1);
        assert_eq!(sample["completed"], 1);
        assert!(clock.queue_expired_before_writeback.get().is_none());
        assert!(worker.running());
        if followers.is_empty() {
            let (observed, _) = result.unwrap();
            assert!(observed > first.deadline);
            assert_eq!(sample["failed"], false);
            assert!(clock.device_failure.get().is_none());
            return;
        }
        assert!(result.is_err());
        assert_eq!(sample["failed"], true);
        assert_eq!(sample["device_failure"]["stage"], "physical_prefix");
        assert_eq!(sample["device_failure"]["sync_ok"], true);
        let evidence = clock.device_failure.get().unwrap();
        let (check, observed, ok) = evidence.physical_call_for(first).unwrap();
        assert!(ok && check <= first.deadline && observed > first.deadline);
        for follower in followers {
            assert!(evidence.physical_call_for(follower).is_none());
        }
        // A missed partition start leaves the shared worker able to
        // serve a new, independently timed request on a different file.
        let peer_file = tempfile::tempfile().unwrap();
        peer_file.set_len(DATA_START as u64 + 4096).unwrap();
        let (peer, reply) = job(
            "after-delay",
            peer_file,
            1,
            Instant::now() + Duration::from_secs(2),
        );
        let peer_clock = peer.clock.clone();
        worker
            .commit(peer, &peer_clock.device_progress, &reply, None)
            .unwrap();
        assert_eq!(peer_clock.failure_snapshot()["completed"], 1);
        assert_eq!(clock.failure_snapshot()["completed"], 1);
    }

    #[test]
    fn only_pre_sweep_send_return_bounds_accepted_residence() {
        let request = job(
            "overlap",
            tempfile::tempfile().unwrap(),
            1,
            Instant::now() + Duration::from_secs(1),
        )
        .0;
        let clock = &request.clock;
        let progress = &clock.device_progress;
        let at = |n| request.dispatch + Duration::from_nanos(n);
        let view = |n| {
            let until = clock.diagnostic_offset(at(n));
            progress.snapshot(|offset| until.checked_sub(offset))
        };
        for delay in [4, 10, 12] {
            progress.dispatch_attempt(&request);
            progress.first_sweep(&request, at(10), 11, false);
            assert!(view(11).unwrap()["send_return_age_ns"].is_null());
            progress.admission_result(true, Duration::from_nanos(delay));
            assert!(view(delay - 1).is_none());
            let report = view(20).unwrap();
            assert_eq!(report["send_return_age_ns"], 20 - delay);
            assert_eq!(
                report["accepted_before_first_sweep_min_ns"].as_u64(),
                10u64.checked_sub(delay)
            );
        }
    }

    #[test]
    fn progress_discards_sweeps_and_accepted_bytes_after_cutoff_expected() {
        // Fixed offsets force the reader before sweep and inside WRITE.
        let file = tempfile::tempfile().unwrap();
        let request = job("cutoff", file, 1, Instant::now() + Duration::from_secs(5)).0;
        let clock = &request.clock;
        let progress = &clock.device_progress;
        let at = |ns| request.dispatch + Duration::from_nanos(ns);
        let snapshot = |cutoff| {
            let end = clock.diagnostic_offset(at(cutoff));
            progress.snapshot(|offset| end.checked_sub(offset))
        };
        progress.dispatch_attempt(&request);
        progress.first_sweep(&request, at(10), 11, false);
        assert!(snapshot(9).is_none());
        progress.writeback(clock, at(20));
        progress.writeback_returned(clock, at(30), 4096);
        assert!(snapshot(25).is_none());
        let current = snapshot(30).unwrap();
        assert_eq!(current["queue_admission"], "accepted");
        assert_eq!(current["last_writeback_return_age_ns"], 0);
        assert_eq!(current["writeback_submission"]["accepted_bytes"], 4096);
    }

    #[test]
    fn terminal_reader_observes_peer_phase_before_first_sweep_expected() {
        // Two registered clocks share one worker. Freeze the peer between
        // fence authorization and return, without assuming kernel entry.
        let queue = Arc::new(observation::QueueState::default());
        let prepare = |name| {
            let file = tempfile::tempfile().unwrap();
            let request = job(name, file, 1, Instant::now() + Duration::from_secs(5)).0;
            request.clock.device_progress.bind(&queue, 23);
            request.clock.device_progress.dispatch_attempt(&request);
            request
        };
        let local = prepare("queued");
        let peer = prepare("peer");
        let active = &peer.clock.device_progress;
        active.fence_authorized(&peer.clock, Instant::now());
        let snapshot = local.clock.failure_snapshot();
        let observed = &snapshot["last_device_job"];
        assert!(observed["sweep_age_ns"].is_null());
        assert_eq!(observed["worker_tid"], 23);
        assert_eq!(
            observed["worker_phase_at_read"]["phase"],
            "sync_data_authorized"
        );
        assert_eq!(observed["worker_phase_at_read"]["other_partition"], true);
        assert_eq!(observed["worker_cpu_and_scheduler_delay"], "unobserved");
        let own = peer.clock.failure_snapshot();
        assert_eq!(
            own["last_device_job"]["worker_phase_at_read"]["other_partition"],
            false
        );
        active.leave();
        let after = local.clock.failure_snapshot();
        assert!(after["last_device_job"]["worker_phase_at_read"].is_null());
    }

    #[test]
    fn writeback_partial_epoch_preserves_the_exact_accepted_byte_count_expected() {
        // A one-page budget splits a real job across epochs. No readback
        // or durability credit follows from a successful WRITE submission.
        let file = tempfile::tempfile().unwrap();
        file.set_len(DATA_START as u64 + 4096).unwrap();
        let (mut request, _receipt) =
            job("partial", file, 1, Instant::now() + Duration::from_secs(5));
        let clock = request.clock.clone();
        let progress = &clock.device_progress;
        progress.dispatch_attempt(&request);
        progress.admission_result(true, request.dispatch.elapsed());
        let before = clock.failure_snapshot();
        assert_eq!(before["last_device_job"]["queue_admission"], "accepted");
        assert!(before["last_device_job"]["sweep_age_ns"].is_null());
        progress.first_sweep(&request, Instant::now(), 11, false);
        let mut history = observation::QueueHistory::default();
        let accepted = submit_writeback_epoch(
            std::slice::from_mut(&mut request),
            4096,
            4096,
            |j| &mut j.pages,
            |j, range| start_writeback(j, range, &mut history).map(|()| true),
        )
        .unwrap();
        assert_eq!(accepted, 4096);
        assert!(!request.pages.complete());
        let expected = serde_json::json!({
            "state": "partial", "required_bytes": DATA_START as u64 + 4096, "accepted_bytes": 4096
        });
        assert_eq!(
            clock.failure_snapshot()["last_device_job"]["writeback_submission"],
            expected
        );
        history.record_failure(
            &request,
            &DcqError::HardStop("later epoch failed"),
            "writeback",
            1,
            false,
        );
        let partial = clock.failure_snapshot();
        let event = &partial["device_failure"];
        assert_eq!(event["writeback_submission"], expected);
        assert!(event["writeback_wall_ns"].is_u64());
        assert!(event["wait_after_wall_ns"].is_null());
        assert!(event["sync_data_wall_ns"].is_null());
        assert!(event["last_peer_writeback"].is_null());
        assert_eq!(partial["started"], 0);
        assert_eq!(partial["completed"], 0);
    }

    #[test]
    fn queue_history_separates_peer_overlap_from_earlier_and_local_calls_expected() {
        // Deterministic wall intervals distinguish an older preflush,
        // overlapping peer sync and a later wait on this job's own inode.
        let prepare = |name| {
            let file = tempfile::tempfile().unwrap();
            job(name, file, 1, Instant::now() + Duration::from_secs(5)).0
        };
        let mut local = prepare("local");
        let mut peer = prepare("peer");
        // Reuse the same inode numbers on a different filesystem and
        // roll the local segment while retaining the registered directory.
        let mut predecessor = prepare("predecessor");
        local.directory = (10, 3);
        predecessor.directory = local.directory;
        peer.directory = (11, 3);
        peer.writes.file.inode = local.writes.file.inode;
        let now = Instant::now();
        let ago = |ns| now - Duration::from_nanos(ns);
        local.dispatch = ago(30);
        local.first_sweep = Some(ago(10));
        let mut history = observation::QueueHistory::default();
        history.writeback.observe(&peer, ago(60), ago(50), true);
        history.wait_after.observe(&peer, ago(50), ago(40), true);
        history.sync_data.observe(&peer, ago(40), ago(10), true);
        history
            .sync_data
            .observe(&predecessor, ago(9), ago(8), true);
        history.wait_after.observe(&local, ago(9), ago(6), true);
        history.wait_after.observe(&local, ago(5), ago(2), false);
        history.record_failure(
            &local,
            &DcqError::HardStop("wait failed"),
            "wait_after",
            1,
            false,
        );
        let snapshot = local.clock.failure_snapshot();
        let event = &snapshot["device_failure"];
        assert_eq!(
            event["last_peer_writeback"]["overlap_since_dispatch_attempt_ns"],
            0
        );
        assert_eq!(
            event["last_peer_wait_after"]["inode"],
            peer.writes.file.inode
        );
        assert_eq!(event["last_peer_wait_after"]["wall_ns"], 10);
        assert_eq!(event["last_peer_sync_data"]["wall_ns"], 30);
        assert_eq!(event["last_peer_sync_data"]["filesystem"], 11);
        assert_eq!(
            event["last_peer_sync_data"]["overlap_since_dispatch_attempt_ns"],
            20
        );
        assert_eq!(event["attempt_to_first_sweep_wall_ns"], 20);
        assert_eq!(event["wait_after_wall_ns"], 3);
        assert!(event["sync_data_wall_ns"].is_null());
        assert_eq!(event["worker_cpu_and_scheduler_delay"], "unobserved");
        assert_eq!(event["root_cause_hypothesis"], "unproven_cause");
    }

    #[test]
    fn untouched_queue_expiry_preserves_the_failed_prefix_and_the_next_writer() {
        // Two single-group jobs exercise the sweep before any writeback.
        let config = DeviceEpochConfig {
            window: Duration::from_millis(1),
            metadata_start_bound: Duration::from_secs(5),
            max_bytes: 64 << 10,
            page_bytes: 4096,
            slots: 2,
        };
        let (tx, rx) = bounded(2);
        let (_metadata, metas) = bounded(2);
        let (grant, _background) = bounded(0);
        let (_done, completed) = bounded(0);
        let budget = Duration::from_secs(5);
        let prepare = |id| {
            let file = tempfile::tempfile().unwrap();
            file.set_len(DATA_START as u64 + 4096).unwrap();
            job(id, file, 1, Instant::now() + budget)
        };
        let (mut miss, failed) = prepare("late");
        let (peer, success) = prepare("healthy");
        let clock = miss.clock.clone();
        let healthy = peer.clock.clone();
        let original = miss.writes;
        miss.deadline = original.origin;
        tx.send(miss).unwrap();
        tx.send(peer).unwrap();
        let owner = thread::spawn(move || {
            run_queue(config, rx, metas, &grant, completed, &Default::default())
        });
        let Err(error) = failed.recv_timeout(budget).unwrap() else {
            panic!("expected queue rejection")
        };
        assert_eq!(clock.rejection_for(&error), Some(original));
        assert_eq!(healthy.rejection_for(&error), None);
        // An identical report from another appender, or a racing refill
        // error, cannot consume the physical failure's local stop receipt.
        let foreign = DcqError::DeviceQueueStartDeadline {
            receipt: Arc::new(()),
        };
        assert_eq!(error.to_string(), foreign.to_string());
        assert_eq!(clock.rejection_for(&foreign), None);
        assert_eq!(
            clock.rejection_for(&DcqError::HardStop(
                "device barrier missed its start deadline"
            )),
            None
        );
        assert_eq!(
            clock.rejection_for(&DcqError::Io(std::io::Error::other("refill"))),
            None
        );
        assert_eq!(clock.failure_snapshot()["started"], 0);
        assert_eq!(clock.failure_snapshot()["completed"], 0);
        assert!(!clock.healthy_at(Instant::now()));
        assert!(clock
            .start_fence(original, original.deadline, Instant::now)
            .is_err());
        success.recv_timeout(budget).unwrap().unwrap();
        assert!(healthy.queue_expired_before_writeback.get().is_none());
        assert!(healthy.healthy_at(Instant::now()));
        assert_eq!(healthy.failure_snapshot()["completed"], 1);
        drop(tx);
        owner.join().unwrap();
    }

    #[test]
    fn shared_device_dispatch_preserves_edf_and_contains_writeback_failure() {
        // Three requests put both healthy partitions and one failed file in one epoch.
        let config = DeviceEpochConfig {
            window: Duration::from_millis(1),
            metadata_start_bound: Duration::from_secs(5),
            max_bytes: 65536,
            page_bytes: 4096,
            slots: 3,
        };
        let (commit, commits) = bounded(3);
        let (_metadata, metas) = bounded(3);
        let (grant, _background) = bounded(0);
        let (_closed, completed) = bounded(0);
        let deadline = Instant::now() + Duration::from_secs(15);
        let prepare = |id, seq, ds| {
            let file = tempfile::tempfile().unwrap();
            file.set_len(DATA_START as u64 + 4096).unwrap();
            job(id, file, seq, ds)
        };
        let (late, late_receipt) = prepare("a", 1, deadline);
        let (early, early_receipt) = prepare("b", 2, deadline - Duration::from_secs(1));
        let (stream, _peer) = UnixStream::pair().unwrap();
        let fd: OwnedFd = stream.into();
        let (bad, bad_receipt) = job("c", fd.into(), 3, deadline);
        let bad_clock = bad.clock.clone();
        for request in [late, bad, early] {
            commit.send(request).unwrap();
        }
        let thread = thread::spawn(move || {
            run_queue(
                config,
                commits,
                metas,
                &grant,
                completed,
                &Default::default(),
            )
        });
        let limit = Duration::from_secs(5);
        let (early_end, _) = early_receipt.recv_timeout(limit).unwrap().unwrap();
        let (late_end, _) = late_receipt.recv_timeout(limit).unwrap().unwrap();
        assert!(early_end <= late_end);
        assert!(bad_receipt.recv_timeout(limit).unwrap().is_err());
        let failed = bad_clock.failure_snapshot();
        let observation = &failed["device_failure"];
        assert_eq!(observation["stage"], "writeback");
        assert_eq!(observation["writeback_submission"]["state"], "none");
        assert_eq!(observation["writeback_submission"]["accepted_bytes"], 0);
        assert!(observation["writeback_wall_ns"].is_u64());
        assert!(observation["sync_data_wall_ns"].is_null());
        assert!(bad_clock.queue_expired_before_writeback.get().is_none());
        drop(commit);
        thread.join().unwrap();
    }

    #[test]
    fn metadata_deferral_accepts_commit_arrivals_and_preserves_original_expiry() {
        // One held registration models the observer updating clocks. Two
        // separate queues distinguish release from terminal grant expiry.
        for expire in [false, true] {
            let config = DeviceEpochConfig {
                window: Duration::from_millis(1),
                metadata_start_bound: if expire {
                    Duration::from_millis(100)
                } else {
                    Duration::from_secs(3)
                },
                max_bytes: 65536,
                page_bytes: 4096,
                slots: 2,
            };
            let worker = QueueWorker::start(config).unwrap();
            let file = tempfile::tempfile().unwrap();
            file.set_len(DATA_START as u64 + 4096).unwrap();
            let deadline = Instant::now() + Duration::from_secs(2);
            let (request, receipt) = job("urgent", file, 1, deadline);
            let clock = request.clock.clone();
            let clocks = Arc::new(std::sync::Mutex::new(vec![Arc::downgrade(&clock)]));
            worker
                .bind_progress(&clock.device_progress, &clocks)
                .unwrap();
            let guard = clocks.lock().unwrap();
            let metadata = tempfile::tempfile().unwrap();
            thread::scope(|scope| {
                let sync = scope.spawn(|| worker.metadata(&metadata, true));
                while worker.state.deferred.load(Ordering::Acquire) == 0 {
                    assert!(Instant::now() < deadline);
                    thread::yield_now();
                }
                assert!(worker.state.metadata_call.lock().unwrap().start.is_none());
                if expire {
                    assert!(sync.join().unwrap().is_err());
                    assert!(!worker.running());
                    assert!(worker.state.metadata_call.lock().unwrap().start.is_none());
                    assert_eq!(clock.failure_snapshot()["completed"], 0);
                    return;
                }
                let completed = worker
                    .commit(request, &clock.device_progress, &receipt, None)
                    .unwrap()
                    .0;
                assert!(!sync.is_finished());
                drop(guard);
                sync.join().unwrap().unwrap();
                assert!(worker.running());
                let call = worker.state.metadata_call.lock().unwrap();
                let start = call.start.unwrap();
                let (returned, ok) = call.returned.unwrap();
                assert!(ok && completed <= start && start <= returned);
            });
        }
    }

    #[test]
    fn metadata_wait_ends_with_two_pending_partition_commits() {
        let config = DeviceEpochConfig {
            window: Duration::from_secs(2),
            metadata_start_bound: Duration::from_millis(50),
            max_bytes: 4096,
            page_bytes: 4096,
            slots: 2,
        };
        let worker = QueueWorker::start(config).unwrap();
        let mut receipts = Vec::new();
        for name in ["first", "second"] {
            let segment = tempfile::tempfile().unwrap();
            segment.set_len(DATA_START as u64 + 4096).unwrap();
            let deadline = Instant::now() + Duration::from_secs(15);
            let (request, receipt) = job(name, segment, 1, deadline);
            worker.commits.as_ref().unwrap().send(request).unwrap();
            receipts.push(receipt);
        }
        let prepared = tempfile::tempfile().unwrap();
        assert!(matches!(
            worker.metadata(&prepared, true),
            Err(DcqError::HardStop(
                "metadata fence missed its start deadline"
            ))
        ));
        for receipt in receipts {
            assert!(receipt
                .recv_timeout(Duration::from_secs(4))
                .unwrap()
                .is_err());
        }
        assert!(!worker.running());
    }

    #[test]
    fn device_io_failure_fences_queued_and_subsequent_writers_only_on_its_device() {
        // Two simultaneous jobs distinguish an already admitted peer from
        // a later admission. No real device fault or shared mount is required.
        for fault in [
            InjectedIoFault::Writeback,
            InjectedIoFault::Wait,
            InjectedIoFault::Sync,
        ] {
            let config = DeviceEpochConfig {
                window: Duration::from_millis(1),
                metadata_start_bound: Duration::from_secs(5),
                max_bytes: 65536,
                page_bytes: 4096,
                slots: 2,
            };
            let (tx, rx) = bounded(2);
            let (metadata, metas) = bounded(2);
            let (grant, _background) = bounded(0);
            let (_done, completed) = bounded(0);
            let (life, exited) = bounded::<()>(0);
            let budget = Duration::from_secs(5);
            let deadline = Instant::now() + budget;
            let prepare = |label, until| {
                let file = tempfile::tempfile().unwrap();
                file.set_len(DATA_START as u64 + 4096).unwrap();
                job(label, file, 1, until)
            };
            let (mut first, result) = prepare("fault", deadline);
            first.fault = Some(fault);
            let clock = first.clock.clone();
            let (sibling, peer_result) = prepare("peer", deadline + budget);
            let peer = sibling.clock.clone();
            tx.send(first).unwrap();
            tx.send(sibling).unwrap();
            let state = Arc::new(observation::QueueState::default());
            let queue = state.clone();
            let owner = thread::spawn(move || {
                let _life = life;
                run_queue(config, rx, metas, &grant, completed, &queue);
            });
            let worker = QueueWorker {
                config,
                commits: Some(tx),
                metadata: Some(metadata),
                exited,
                state,
                thread: Some(owner),
                barrier_tid: 0,
            };
            assert!(
                matches!(result.recv_timeout(budget).unwrap(),Err(DcqError::Io(err)) if err.raw_os_error()==Some(nix::libc::EIO))
            );
            assert!(worker.state.failed.load(Ordering::Acquire));
            assert!(!worker.running());
            assert!(peer_result.recv_timeout(budget).unwrap().is_err());
            for writer in [clock, peer] {
                let snapshot = writer.failure_snapshot();
                assert_eq!(snapshot["completed"], 0);
                assert_eq!(snapshot["failed"], true);
                assert!(writer.queue_expired_before_writeback.get().is_none());
            }
            let (next, receipt) = prepare("next", Instant::now() + budget);
            let blocked = next.clock.clone();
            assert!(worker
                .commit(next, &blocked.device_progress, &receipt, None)
                .is_err());
            assert!(worker
                .metadata(&tempfile::tempfile().unwrap(), false)
                .is_err());
            let independent = QueueWorker::start(config).unwrap();
            let (other, receipt) = prepare("other", Instant::now() + budget);
            let healthy = other.clock.clone();
            independent
                .commit(other, &healthy.device_progress, &receipt, None)
                .unwrap();
            assert_eq!(healthy.failure_snapshot()["completed"], 1);
        }
    }

    #[test]
    fn commit_during_metadata_handoff_preempts_sync_and_failed_sync_rejects_queued_work() {
        // One pending commit distinguishes a grant still in transit from
        // a sync in progress on the same physical queue.
        let limit = Duration::from_secs(4);
        for before in [true, false] {
            let config = DeviceEpochConfig {
                window: Duration::from_millis(1),
                metadata_start_bound: limit,
                max_bytes: 65536,
                page_bytes: 4096,
                slots: 2,
            };
            let worker = QueueWorker::start(config).unwrap();
            let file = tempfile::tempfile().unwrap();
            file.set_len(DATA_START as u64 + 4096).unwrap();
            let end = Instant::now() + limit;
            let (request, receipt) = job("peer", file, 1, end);
            let clock = request.clock.clone();
            let clocks = Arc::new(std::sync::Mutex::new(vec![Arc::downgrade(&clock)]));
            worker
                .bind_progress(&clock.device_progress, &clocks)
                .unwrap();
            let (entered, arrived) = bounded(1);
            let (release, resume) = bounded(1);
            let held = if before {
                &worker.state.before_metadata
            } else {
                &worker.state.in_metadata
            };
            held.set((entered, resume, false.into())).unwrap();
            let (stream, _peer) = UnixStream::pair().unwrap();
            let fd: OwnedFd = stream.into();
            let meta = if before {
                tempfile::tempfile().unwrap()
            } else {
                File::from(fd)
            };
            thread::scope(|s| {
                let sync = s.spawn(|| worker.metadata(&meta, true));
                arrived.recv_deadline(end).unwrap();
                let commit =
                    s.spawn(|| worker.commit(request, &clock.device_progress, &receipt, None));
                while clock.failure_snapshot()["last_device_job"]["queue_admission"] != "accepted" {
                    assert!(Instant::now() < end);
                    thread::yield_now();
                }
                release.try_send(()).unwrap();
                let result = commit.join().unwrap();
                let synced = sync.join().unwrap();
                if before {
                    let (done, _) = result.unwrap();
                    synced.unwrap();
                    let call = *worker.state.metadata_call.lock().unwrap();
                    assert!(call.received.unwrap() <= call.start.unwrap());
                    assert!(done <= call.start.unwrap());
                    assert_eq!(clock.failure_snapshot()["completed"], 1);
                } else {
                    assert!(result.is_err() && synced.is_err() && !worker.running());
                    let report = clock.failure_snapshot();
                    assert_eq!(report["completed"], 0);
                    assert_eq!(report["failed"], true);
                    let failure = &report["device_failure"];
                    assert_eq!(failure["stage"], "shared_device");
                    assert!(failure["metadata_grant_age_ns"].is_u64());
                    assert!(
                        failure["metadata_dispatch_age_ns"].as_u64()
                            >= failure["metadata_received_age_ns"].as_u64()
                    );
                    assert!(
                        failure["metadata_received_age_ns"].as_u64()
                            >= failure["metadata_grant_age_ns"].as_u64()
                    );
                    assert_eq!(failure["metadata_sync_ok"], false);
                    assert!(failure["metadata_sync_errno"].is_i64());
                    assert_eq!(failure["metadata_close_ok"], true);
                    assert!(failure["sync_data_wall_ns"].is_null());
                }
            });
        }
    }

    #[test]
    fn admission_paused_before_enqueue_still_blocks_metadata_until_commit() {
        // The producer pauses before publication, across multiple dispatcher
        // sweeps. Its priority must survive transfer into the work list.
        let limit = Duration::from_secs(4);
        let worker = QueueWorker::start(DeviceEpochConfig {
            window: Duration::from_millis(1),
            metadata_start_bound: limit,
            max_bytes: 65536,
            page_bytes: 4096,
            slots: 2,
        })
        .unwrap();
        let file = tempfile::tempfile().unwrap();
        file.set_len(DATA_START as u64 + 4096).unwrap();
        let deadline = Instant::now() + limit;
        let (request, receipt) = job("sender", file, 1, deadline);
        let clock = request.clock.clone();
        let (entered, arrived) = bounded(1);
        let (release, resume) = bounded(1);
        worker
            .state
            .before_send
            .set((entered, resume, false.into()))
            .unwrap();
        let meta = tempfile::tempfile().unwrap();
        thread::scope(|s| {
            let commit = s.spawn(|| worker.commit(request, &clock.device_progress, &receipt, None));
            arrived.recv_deadline(deadline).unwrap();
            let sync = s.spawn(|| worker.metadata(&meta, true));
            while worker.state.deferred.load(Ordering::Acquire) < 2 {
                assert!(Instant::now() < deadline);
                thread::yield_now();
            }
            assert_eq!(worker.state.pending_commits.load(Ordering::Acquire), 1);
            assert!(worker.state.metadata_call.lock().unwrap().start.is_none());
            release.try_send(()).unwrap();
            let (completed, _) = commit.join().unwrap().unwrap();
            sync.join().unwrap().unwrap();
            assert!(completed <= worker.state.metadata_call.lock().unwrap().start.unwrap());
            assert_eq!(worker.state.pending_commits.load(Ordering::Acquire), 0);
        });
    }

    #[test]
    fn device_closure_during_wait_after_forbids_physical_start() {
        // One withheld WAIT_AFTER crosses the original metadata deadline.
        let limit = Duration::from_secs(4);
        let worker = QueueWorker::start(DeviceEpochConfig {
            window: Duration::from_millis(1),
            metadata_start_bound: Duration::from_millis(80),
            max_bytes: 65536,
            page_bytes: 4096,
            slots: 2,
        })
        .unwrap();
        let file = tempfile::tempfile().unwrap();
        file.set_len(DATA_START as u64 + 4096).unwrap();
        let (request, receipt) = job("waiting", file, 1, Instant::now() + limit);
        let clock = request.clock.clone();
        let (entered, arrived) = bounded(1);
        let (release, resume) = bounded(1);
        worker
            .state
            .after_wait
            .set((entered, resume, false.into()))
            .unwrap();
        thread::scope(|s| {
            let commit = s.spawn(|| worker.commit(request, &clock.device_progress, &receipt, None));
            arrived.recv_timeout(limit).unwrap();
            assert!(worker
                .metadata(&tempfile::tempfile().unwrap(), false)
                .is_err());
            assert!(!worker.running());
            release.try_send(()).unwrap();
            assert!(commit.join().unwrap().is_err());
            let report = clock.failure_snapshot();
            assert_eq!(report["started"], 0);
            assert_eq!(report["completed"], 0);
            assert_eq!(report["failed"], true);
            assert_eq!(report["device_failure"]["stage"], "shared_device");
            assert!(report["device_failure"]["sync_data_wall_ns"].is_null());
        });
    }

    #[test]
    fn failed_metadata_fence_closes_the_device_to_all_writers() {
        let config = DeviceEpochConfig {
            window: Duration::from_millis(1),
            metadata_start_bound: Duration::from_secs(5),
            max_bytes: 4096,
            page_bytes: 4096,
            slots: 2,
        };
        let worker = QueueWorker::start(config).unwrap();
        let (stream, _peer) = UnixStream::pair().unwrap();
        let fd: OwnedFd = stream.into();
        assert!(worker.metadata(&File::from(fd), true).is_err());
        assert!(!worker.running());
        let healthy = tempfile::tempfile().unwrap();
        assert!(worker.metadata(&healthy, false).is_err());
        let (request, receipt) = job("b", healthy, 2, Instant::now() + Duration::from_secs(2));
        let clock = request.clock.clone();
        assert!(worker
            .commit(request, &clock.device_progress, &receipt, None)
            .is_err());
        let snapshot = clock.failure_snapshot();
        let progress = &snapshot["last_device_job"];
        assert_eq!(progress["queue_admission"], "rejected");
        assert!(progress["sweep_age_ns"].is_null());
        assert_eq!(progress["writeback_submission"]["accepted_bytes"], 0);
        assert!(snapshot["device_failure"].is_null());
    }

    #[test]
    fn held_metadata_expires_one_commit_without_advancing_it_or_failing_the_peer() {
        // Two jobs isolate the missed deadline from the independently eligible peer.
        let limit = Duration::from_secs(5);
        let config = DeviceEpochConfig {
            window: Duration::from_millis(1),
            metadata_start_bound: limit,
            max_bytes: 65536,
            page_bytes: 4096,
            slots: 2,
        };
        let (commit, commits) = bounded(2);
        let (metadata, metas) = bounded(1);
        let (grant, background) = bounded(0);
        let (done, completed) = bounded(0);
        let (completion, _receipt) = bounded(1);
        let (start, _granted) = bounded(0);
        metadata
            .send(MetadataJob {
                file: tempfile::tempfile().unwrap(),
                full: true,
                start_by: Instant::now() + limit,
                start,
                completion,
            })
            .unwrap();
        let worker = thread::spawn(move || {
            run_queue(
                config,
                commits,
                metas,
                &grant,
                completed,
                &Default::default(),
            )
        });
        let metadata_job = background.recv_timeout(limit).unwrap();
        let prepare = |label, duration| {
            let file = tempfile::tempfile().unwrap();
            file.set_len(DATA_START as u64 + 4096).unwrap();
            job(label, file, 1, Instant::now() + duration)
        };
        let (miss, failed) = prepare("a", Duration::from_millis(25));
        let clock = miss.clock.clone();
        let (peer, success) = prepare("b", limit);
        let healthy = peer.clock.clone();
        miss.clock.device_progress.dispatch_attempt(&miss);
        peer.clock.device_progress.dispatch_attempt(&peer);
        let entering = healthy.failure_snapshot();
        assert_eq!(entering["last_device_job"]["queue_admission"], "pending");
        assert!(entering["last_device_job"]["dispatch_attempt_age_ns"].is_u64());
        assert!(entering["last_device_job"]["sweep_age_ns"].is_null());
        commit.send(miss).unwrap();
        commit.send(peer).unwrap();
        assert!(matches!(
            failed.recv_timeout(limit).unwrap(),
            Err(
                DcqError::HardStop("device barrier missed its start deadline")
                    | DcqError::HardStop("device barrier deadline missed during writeback")
            )
        ));
        assert!(success.is_empty());
        let delayed = clock.failure_snapshot();
        let job = &delayed["last_device_job"];
        assert_eq!(job["queue_admission"], "accepted");
        assert!(clock.queue_expired_before_writeback.get().is_none());
        assert_eq!(job["metadata_at_first_sweep"], true);
        assert!(job["worker_tid"].is_u64());
        assert_eq!(job["groups"], serde_json::json!([1, 1]));
        assert!(job["wait_after_age_ns"].is_null());
        assert!(job["fence_authorized_age_ns"].is_null());
        metadata_job.file.sync_all().unwrap();
        done.send_timeout(None, limit).unwrap();
        success.recv_timeout(limit).unwrap().unwrap();
        drop(commit);
        worker.join().unwrap();
        let report = clock.failure_snapshot();
        assert_eq!(report["issued"], 1);
        assert_eq!(report["started"], 0);
        assert_eq!(report["completed"], 0);
        assert_eq!(report["failed"], true);
        let queue = &report["device_failure"];
        assert_eq!(queue["groups"], serde_json::json!([1, 1]));
        assert_eq!(queue["metadata_active"], true);
        // The simulated receiver holds the offer before owner acceptance.
        assert!(queue["metadata_dispatch_age_ns"].is_u64());
        assert!(queue["metadata_send_return_age_ns"].is_u64());
        assert!(queue["metadata_grant_age_ns"].is_null());
        assert!(queue["expired_by_ns"].is_u64());
        assert!(queue["first_sweep_age_ns"].is_u64());
        assert!(queue["sync_data_wall_ns"].is_null());
        assert_eq!(queue["root_cause_hypothesis"], "unproven_cause");
        let report = healthy.failure_snapshot();
        assert_eq!(report["completed"], 1);
        assert_eq!(report["failed"], false);
        assert!(report["device_failure"].is_null());
        let progress = &report["last_device_job"];
        assert_eq!(progress["writeback_submission"]["state"], "complete");
        assert_eq!(
            progress["writeback_submission"]["accepted_bytes"],
            DATA_START as u64 + 4096
        );
        let mut previous = u64::MAX;
        for key in [
            "dispatch_attempt_age_ns",
            "sweep_age_ns",
            "last_writeback_call_age_ns",
            "wait_after_age_ns",
            "wait_return_age_ns",
            "fence_authorized_age_ns",
        ] {
            let age = progress[key].as_u64().expect("complete physical timing");
            assert!(age <= previous, "{key} must follow its predecessor");
            previous = age;
        }
        assert!(report["last_completion_age_ns"].as_u64().unwrap() <= previous);
    }

    #[test]
    fn active_metadata_grant_holds_device_commit_until_background_completion() {
        let config = DeviceEpochConfig {
            window: Duration::from_millis(1),
            metadata_start_bound: Duration::from_secs(5),
            max_bytes: 65536,
            page_bytes: 4096,
            slots: 2,
        };
        let (commit, commits) = bounded(2);
        let (metadata, metas) = bounded(2);
        let (grant, background) = bounded(0);
        let (done, completed) = bounded(0);
        let (completion, _receipt) = bounded(1);
        let (start, _granted) = bounded(0);
        metadata
            .send(MetadataJob {
                file: tempfile::tempfile().unwrap(),
                full: true,
                start_by: Instant::now() + config.metadata_start_bound,
                start,
                completion,
            })
            .unwrap();
        let worker = thread::spawn(move || {
            run_queue(
                config,
                commits,
                metas,
                &grant,
                completed,
                &Default::default(),
            )
        });
        let limit = Duration::from_secs(5);
        let metadata_job = background.recv_timeout(limit).unwrap();
        let file = tempfile::tempfile().unwrap();
        file.set_len(DATA_START as u64 + 4096).unwrap();
        let (request, receipt) = job("a", file, 1, Instant::now() + limit);
        commit.send(request).unwrap();
        assert!(receipt.try_recv().is_err());
        metadata_job.file.sync_all().unwrap();
        done.send(None).unwrap();
        receipt.recv_timeout(limit).unwrap().unwrap();
        drop(commit);
        worker.join().unwrap();
    }
}
