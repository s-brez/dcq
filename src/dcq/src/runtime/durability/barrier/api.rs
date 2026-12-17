use super::*;

impl RuntimeBarrierWorker {
    pub(super) fn recv_first_request<T>(
        request_rx: &barrier_channel::Receiver<T>,
        recv_spin_ns: u64,
    ) -> Option<T> {
        if recv_spin_ns > 0 {
            let spin_started = RuntimeTimingStart::capture_always();
            loop {
                match request_rx.try_recv() {
                    Ok(request) => return Some(request),
                    Err(barrier_channel::TryRecvError::Disconnected) => return None,
                    Err(barrier_channel::TryRecvError::Empty) => {
                        if runtime_elapsed_ns(spin_started) >= recv_spin_ns {
                            break;
                        }
                        std::hint::spin_loop();
                    }
                }
            }
        }
        request_rx.recv().ok()
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn spawn(
        thread_label: &str,
        segment_path: PathBuf,
        commit_progress: Arc<CommitProgress>,
        ordered_single_flight: bool,
        queue_capacity: usize,
        max_coalesce: usize,
        ready_backlog_max_groups: usize,
        coalesce_wait_ns: u64,
        deadline_budget_ns: u64,
        enqueue_deadline_budget_ns: u64,
        deadline_guard_ns: u64,
        prefence_max_wait_ns: u64,
        recv_spin_ns: u64,
    ) -> Result<Self> {
        let (request_tx, request_rx) =
            barrier_channel::bounded::<RuntimeBarrierRequest>(queue_capacity);
        let (completion_tx, completion_rx) =
            barrier_channel::bounded::<RuntimeBarrierCompletion>(queue_capacity);
        let worker_cpu = runtime_barrier_cpu()?;
        let (startup_tx, startup_rx) = barrier_channel::bounded::<Result<()>>(1);
        let failed = Arc::new(AtomicBool::new(false));
        let failed_for_thread = failed.clone();
        let failed_reason = Arc::new(AtomicU8::new(Self::FAILED_REASON_NONE));
        let failed_reason_for_thread = failed_reason.clone();
        let coalesced_pairs = Arc::new(AtomicU64::new(0));
        let coalesced_pairs_for_thread = coalesced_pairs.clone();
        let redundant_fences_avoided_for_thread = Arc::new(AtomicU64::new(0));
        let phase_state = Arc::new(PreparedBarrierPhaseState::new(
            crate::barrier::runtime_durability_timing_enabled(),
        ));
        let phase_state_for_thread = phase_state.clone();
        // Lock the active segment before the worker reports its startup receipt.
        let segment_file = PreparedBarrierSegmentFile::open(&segment_path)?;
        let (release_tx, release_rx) = if ordered_single_flight && segment_file.is_registered() {
            let (tx, rx) = barrier_channel::bounded(1);
            (Some(tx), Some(rx))
        } else {
            (None, None)
        };
        let thread_name = format!("dcq-barrier-{thread_label}");
        let join_handle = thread::Builder::new()
            .name(thread_name)
            .spawn(move || {
                let startup = match worker_cpu {
                    Some(cpu) => runtime_pin_current_thread_to_cpu(cpu),
                    None => Ok(()),
                };
                #[cfg(target_os = "linux")]
                let _ = phase_state_for_thread
                    .worker_tid
                    .set(nix::unistd::gettid().as_raw() as u32);
                let startup_failed = startup.is_err();
                let _ = startup_tx.send(startup);
                if startup_failed {
                    Self::mark_failed(
                        failed_for_thread.as_ref(),
                        failed_reason_for_thread.as_ref(),
                        Self::FAILED_REASON_NONE,
                    );
                    return;
                }
                Self::run_worker_loop(
                    segment_file,
                    release_rx,
                    request_rx,
                    completion_tx,
                    commit_progress,
                    failed_for_thread,
                    failed_reason_for_thread,
                    coalesced_pairs_for_thread,
                    redundant_fences_avoided_for_thread,
                    phase_state_for_thread,
                    max_coalesce,
                    ready_backlog_max_groups,
                    coalesce_wait_ns,
                    deadline_guard_ns,
                    prefence_max_wait_ns,
                    recv_spin_ns,
                );
            })
            .map_err(DcqError::Io)?;
        match startup_rx.recv() {
            Ok(Ok(())) => {}
            Ok(Err(error)) => {
                let _ = join_handle.join();
                return Err(error);
            }
            Err(_) => {
                let _ = join_handle.join();
                return Err(DcqError::FailClosed(
                    "runtime barrier worker startup handshake failed",
                ));
            }
        }
        Ok(Self {
            request_tx: Some(request_tx),
            release_tx,
            completion_rx,
            join_handle: Some(join_handle),
            failed,
            failed_reason,
            coalesced_pairs,
            phase_state,
            deadline_budget_ns,
            enqueue_deadline_budget_ns,
        })
    }

    pub(crate) fn ensure_not_failed(&self) -> Result<()> {
        if self.failed.load(Ordering::Acquire) {
            return Err(Self::failure_error(
                self.failed_reason.load(Ordering::Acquire),
            ));
        }
        Ok(())
    }

    pub(crate) fn coalesced_pairs(&self) -> u64 {
        self.coalesced_pairs.load(Ordering::Relaxed)
    }

    pub(crate) fn in_flight_phase_snapshot(&self) -> PreparedBarrierInFlightSnapshot {
        self.phase_state.snapshot()
    }

    #[cfg(test)]
    pub(crate) fn submit(
        &self,
        operation: PreparedBarrierOperation,
        mut submitted: RuntimeSubmittedCommit,
    ) -> Result<()> {
        let request = self.prepare_request(operation, &mut submitted)?;
        self.submit_request(request)
    }

    pub(crate) fn prepare_request(
        &self,
        operation: PreparedBarrierOperation,
        submitted: &mut RuntimeSubmittedCommit,
    ) -> Result<RuntimeBarrierRequest> {
        self.ensure_not_failed()?;
        if self.request_tx.is_none() {
            return Err(DcqError::HardStop("runtime barrier worker sender missing"));
        }
        let submitted_at = RuntimeTimingStart::capture();
        let residence_started_at = RuntimeTimingStart::capture_always();
        submitted.timing.deadline_budget_ns = self.deadline_budget_ns;
        submitted.timing.deadline_slack_at_enqueue_ns = self.deadline_budget_ns;
        let deadline_started_at = if self.deadline_budget_ns == 0 {
            residence_started_at
        } else {
            RuntimeTimingStart::capture_always()
        };
        let mut request = RuntimeBarrierRequest {
            operation,
            submitted: *submitted,
            submitted_at,
            residence_started_at,
            deadline_started_at,
            deadline_budget_ns: self.deadline_budget_ns,
        };
        #[cfg(target_os = "linux")]
        if let Some(writes) = request.submitted.writes {
            let original = if request.deadline_budget_ns == 0 {
                None
            } else {
                request
                    .deadline_started_at
                    .deadline_after_ns(request.deadline_budget_ns)
            };
            let deadline = original.map_or(writes.deadline, |d| d.min(writes.deadline));
            request.deadline_started_at = RuntimeTimingStart::from_instant(writes.origin);
            request.deadline_budget_ns =
                u64::try_from(deadline.saturating_duration_since(writes.origin).as_nanos())
                    .map_err(|_| DcqError::HardStop("device deadline duration overflow"))?
                    .max(1);
            request.submitted.timing.deadline_budget_ns = request.deadline_budget_ns;
            request.submitted.timing.deadline_slack_at_enqueue_ns = deadline
                .saturating_duration_since(std::time::Instant::now())
                .as_nanos()
                .min(u128::from(u64::MAX))
                as u64;
        }
        Ok(request)
    }

    #[inline(always)]
    fn arm_enqueue_deadline(&self, request: &mut RuntimeBarrierRequest) {
        #[cfg(target_os = "linux")]
        if request.submitted.writes.is_some() && self.enqueue_deadline_budget_ns != 0 {
            let now = std::time::Instant::now();
            let Some(queue_limit) =
                now.checked_add(Duration::from_nanos(self.enqueue_deadline_budget_ns))
            else {
                return;
            };
            let since = request.deadline_started_at.instant_or_now();
            if request
                .deadline_started_at
                .deadline_after_ns(request.deadline_budget_ns)
                .is_some_and(|d| queue_limit < d)
            {
                request.deadline_budget_ns = queue_limit
                    .saturating_duration_since(since)
                    .as_nanos()
                    .min(u128::from(u64::MAX)) as u64;
                request.submitted.timing.deadline_budget_ns = request.deadline_budget_ns;
                request.submitted.timing.deadline_slack_at_enqueue_ns =
                    self.enqueue_deadline_budget_ns;
            }
            return;
        }
        if request.deadline_budget_ns != 0 || self.enqueue_deadline_budget_ns == 0 {
            return;
        }
        request.deadline_budget_ns = self.enqueue_deadline_budget_ns;
        request.submitted.timing.deadline_budget_ns = self.enqueue_deadline_budget_ns;
        request.submitted.timing.deadline_slack_at_enqueue_ns = self.enqueue_deadline_budget_ns;
        request.deadline_started_at = RuntimeTimingStart::capture_always();
    }

    pub(crate) fn submit_request(&self, request: RuntimeBarrierRequest) -> Result<()> {
        if self.release_tx.is_some() {
            return Err(DcqError::HardStop(
                "registered barrier requires an ordered release",
            ));
        }
        self.enqueue_request(request)
    }

    // Single-flight has no competing sender or unconsumed prior cohort.
    // Publish the count last, so even a preempted producer cannot expose
    // half a release. There is no gathering timeout or new issue allowance.
    pub(in crate::runtime::durability) fn submit_ordered_release(
        &self,
        requests: impl ExactSizeIterator<Item = RuntimeBarrierRequest>,
    ) -> Result<()> {
        self.ensure_not_failed()?;
        let release = self.release_tx.as_ref().ok_or(DcqError::HardStop(
            "registered barrier release channel missing",
        ))?;
        let count = requests.len();
        let result = (|| {
            if count == 0
                || !release.is_empty()
                || self.request_tx.as_ref().is_none_or(|tx| !tx.is_empty())
            {
                return Err(DcqError::HardStop("conflicting registered barrier release"));
            }
            for request in requests {
                self.enqueue_request(request)?;
            }
            release
                .try_send(count)
                .map_err(|_| DcqError::HardStop("registered barrier release publication failed"))
        })();
        if result.is_err() {
            // Staged entries stay unreachable. Never publish them with a
            // later release or repeat any uncertain request.
            Self::mark_failed(&self.failed, &self.failed_reason, Self::FAILED_REASON_NONE);
        }
        result
    }

    fn enqueue_request(&self, mut request: RuntimeBarrierRequest) -> Result<()> {
        self.ensure_not_failed()?;
        let Some(request_tx) = self.request_tx.as_ref() else {
            return Err(DcqError::HardStop("runtime barrier worker sender missing"));
        };
        self.arm_enqueue_deadline(&mut request);
        request_tx.try_send(request).map_err(|error| {
            Self::mark_failed(&self.failed, &self.failed_reason, Self::FAILED_REASON_NONE);
            match error {
                barrier_channel::TrySendError::Full(_) => DcqError::HardStop(
                    "RAW_BARRIER_READY_RING_STARVED: runtime barrier submission ring full",
                ),
                barrier_channel::TrySendError::Disconnected(_) => {
                    DcqError::HardStop("runtime barrier worker thread stopped")
                }
            }
        })
    }

    pub(crate) fn try_recv_completion(
        &self,
    ) -> std::result::Result<Option<RuntimeBarrierCompletion>, barrier_channel::TryRecvError> {
        match self.completion_rx.try_recv() {
            Ok(completion) => Ok(Some(completion)),
            Err(barrier_channel::TryRecvError::Empty) => Ok(None),
            Err(error @ barrier_channel::TryRecvError::Disconnected) => Err(error),
        }
    }

    #[inline(always)]
    pub(crate) fn completion_or_failure_may_be_observable(&self) -> bool {
        !self.completion_rx.is_empty() || self.failed.load(Ordering::Acquire)
    }

    pub(crate) fn recv_completion(&self) -> Result<RuntimeBarrierCompletion> {
        self.completion_rx
            .recv()
            .map_err(|_| DcqError::HardStop("runtime barrier worker dropped completion channel"))
    }
}

pub(super) fn runtime_barrier_queue_wait_split(
    submitted_at: RuntimeTimingStart,
    worker_started: RuntimeTimingStart,
    worker_available_at: RuntimeTimingStart,
) -> (u64, u64, u64) {
    let total_ns = runtime_duration_ns(submitted_at, worker_started);
    let prior_fence_ns = runtime_duration_ns(submitted_at, worker_available_at).min(total_ns);
    let worker_scheduling_ns = total_ns.saturating_sub(prior_fence_ns);
    (total_ns, prior_fence_ns, worker_scheduling_ns)
}

impl RuntimeDurabilityAppender {
    /// Stop new diagnostic dispatch without flushing producer-side intents.
    pub fn stop_diagnostic_dispatch(&mut self) {
        self.barrier_worker.release_tx.take();
        self.barrier_worker.request_tx.take();
    }

    /// Drain already-issued results without dispatching new work and join only an exited worker.
    pub fn poll_diagnostic_close(
        &mut self,
        mut observe: impl FnMut(u64, u64, Result<()>),
    ) -> Result<bool> {
        let worker = &mut self.barrier_worker;
        if worker.request_tx.is_some() {
            return Err(DcqError::FailClosed(
                "scratch appender dispatch is still open",
            ));
        }
        for c in self.ready_commits.drain(..) {
            observe(c.committed_group_id, c.committed_end_bytes, Ok(()));
        }
        for c in self.ordered_completions.drain(..) {
            observe(
                c.submitted.group_id,
                c.submitted.committed_end_bytes,
                c.result,
            );
        }
        let exited = worker.join_handle.as_ref().is_none_or(|t| t.is_finished());
        while let Ok(c) = worker.completion_rx.try_recv() {
            observe(
                c.submitted.group_id,
                c.submitted.committed_end_bytes,
                c.result,
            );
        }
        if exited {
            if let Some(thread) = worker.join_handle.take() {
                thread
                    .join()
                    .map_err(|_| DcqError::HardStop("scratch appender worker panicked"))?;
            }
        }
        Ok(exited)
    }
}

impl Drop for RuntimeBarrierWorker {
    fn drop(&mut self) {
        let _ = self.release_tx.take();
        let _ = self.request_tx.take();
        if let Some(join_handle) = self.join_handle.take() {
            if join_handle.is_finished() {
                let _ = join_handle.join();
            }
        }
    }
}
