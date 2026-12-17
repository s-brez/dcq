use super::*;

impl RuntimeBarrierWorker {
    // The release is visible only after all sends. Never wait for another
    // member or turn an incomplete batch into a smaller physical fence.
    pub(in crate::runtime::durability) fn take_ordered_release(
        requests: &barrier_channel::Receiver<RuntimeBarrierRequest>,
        count: usize,
        limit: usize,
        pending: &mut Vec<RuntimeBarrierRequest>,
    ) -> bool {
        if count == 0
            || count > limit
            || count > pending.capacity()
            || !pending.is_empty()
            || requests.len() != count
        {
            return false;
        }
        for _ in 0..count {
            let Ok(request) = requests.try_recv() else {
                return false;
            };
            pending.push(request);
        }
        true
    }

    pub(in crate::runtime::durability) fn gather_open_batch(
        ordered: bool,
        request_rx: &barrier_channel::Receiver<RuntimeBarrierRequest>,
        pending: &mut Vec<RuntimeBarrierRequest>,
        max_coalesce: usize,
        coalesce_wait_ns: u64,
        deadline_guard_ns: u64,
        prefence_max_wait_ns: u64,
    ) -> (u64, u64) {
        if ordered {
            // Only ordered completion permits another release. Neither
            // wait can discover a new member of this closed batch.
            return (0, 0);
        }
        if coalesce_wait_ns > 0 {
            (
                Self::wait_for_diagnostic_coalesce_window(
                    request_rx,
                    pending,
                    max_coalesce,
                    coalesce_wait_ns,
                ),
                0,
            )
        } else {
            (
                0,
                Self::wait_for_deadline_safe_pre_fence_window(
                    request_rx,
                    pending,
                    max_coalesce,
                    deadline_guard_ns,
                    prefence_max_wait_ns,
                ),
            )
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub(in crate::runtime::durability) fn run_worker_loop(
        mut segment_file: PreparedBarrierSegmentFile,
        release_rx: Option<barrier_channel::Receiver<usize>>,
        request_rx: barrier_channel::Receiver<RuntimeBarrierRequest>,
        completion_tx: barrier_channel::Sender<RuntimeBarrierCompletion>,
        commit_progress: Arc<CommitProgress>,
        failed_for_thread: Arc<AtomicBool>,
        failed_reason_for_thread: Arc<AtomicU8>,
        coalesced_pairs_for_thread: Arc<AtomicU64>,
        redundant_fences_avoided_for_thread: Arc<AtomicU64>,
        phase_state: Arc<PreparedBarrierPhaseState>,
        max_coalesce: usize,
        ready_backlog_max_groups: usize,
        coalesce_wait_ns: u64,
        deadline_guard_ns: u64,
        prefence_max_wait_ns: u64,
        recv_spin_ns: u64,
    ) {
        let max_coalesce = max_coalesce.max(1);
        let ready_backlog_limit =
            config::runtime_barrier_ready_backlog_limit(ready_backlog_max_groups, max_coalesce);
        let mut pending = Vec::with_capacity(ready_backlog_limit);
        let mut batch = Vec::with_capacity(ready_backlog_limit);
        let mut operation_scratch = Vec::with_capacity(ready_backlog_limit);
        let mut batch_timings = Vec::with_capacity(ready_backlog_limit);
        let mut worker_available_at = RuntimeTimingStart::capture();
        'worker: loop {
            if let Some(release) = &release_rx {
                let Some(count) = Self::recv_first_request(release, recv_spin_ns) else {
                    break;
                };
                if !Self::take_ordered_release(&request_rx, count, max_coalesce, &mut pending) {
                    Self::mark_failed(
                        &failed_for_thread,
                        &failed_reason_for_thread,
                        Self::FAILED_REASON_NONE,
                    );
                    break;
                }
            } else {
                let Some(request) = Self::recv_first_request(&request_rx, recv_spin_ns) else {
                    break;
                };
                pending.push(request);
            }
            loop {
                if release_rx.is_none() {
                    Self::drain_available_requests(&request_rx, &mut pending, ready_backlog_limit);
                }
                pending.sort_by(Self::compare_commit_requests);
                if !Self::complete_requests_covered_by_progress(
                    &mut pending,
                    &completion_tx,
                    commit_progress.as_ref(),
                    worker_available_at,
                ) {
                    Self::mark_failed(
                        failed_for_thread.as_ref(),
                        failed_reason_for_thread.as_ref(),
                        Self::FAILED_REASON_NONE,
                    );
                    break 'worker;
                }
                if pending.is_empty() {
                    worker_available_at = RuntimeTimingStart::capture();
                    break;
                }
                let (intentional_coalesce_wait_ns, pre_fence_coordination_wait_ns) =
                    Self::gather_open_batch(
                        release_rx.is_some(),
                        &request_rx,
                        &mut pending,
                        max_coalesce,
                        coalesce_wait_ns,
                        deadline_guard_ns,
                        prefence_max_wait_ns,
                    );
                pending.sort_by(Self::compare_commit_requests);
                if !Self::complete_requests_covered_by_progress(
                    &mut pending,
                    &completion_tx,
                    commit_progress.as_ref(),
                    worker_available_at,
                ) {
                    Self::mark_failed(
                        failed_for_thread.as_ref(),
                        failed_reason_for_thread.as_ref(),
                        Self::FAILED_REASON_NONE,
                    );
                    break 'worker;
                }
                if pending.is_empty() {
                    worker_available_at = RuntimeTimingStart::capture();
                    break;
                }

                let mut prefix_len = Self::coalescible_prefix_len(
                    &pending,
                    ready_backlog_limit,
                    RuntimeTimingStart::capture(),
                )
                .max(1);
                // Keep the previous marker intact until the new one is durable.
                // Adjacent groups alternate slots. Leave the last request in
                // this worker's pending list with its original write window.
                if prefix_len > 1
                    && commit_progress.replaces_durable_marker(
                        pending[prefix_len - 1].operation.committed_group_id,
                    )
                {
                    prefix_len -= 1;
                }
                operation_scratch.clear();
                batch_timings.clear();
                batch.clear();
                batch.extend(pending.drain(..prefix_len));

                if batch.len() > 1 {
                    let worker_started = RuntimeTimingStart::capture();
                    if batch
                        .iter()
                        .any(|request| Self::deadline_missed_at_start(request, worker_started))
                    {
                        let reason_code = Self::deadline_miss_reason_code_for_batch(
                            &batch,
                            worker_started,
                            worker_available_at,
                            intentional_coalesce_wait_ns,
                            pre_fence_coordination_wait_ns,
                        );
                        if !Self::send_deadline_miss_completions(
                            &batch,
                            &completion_tx,
                            worker_started,
                            worker_available_at,
                            intentional_coalesce_wait_ns,
                            pre_fence_coordination_wait_ns,
                            reason_code,
                        ) {
                            Self::mark_failed(
                                failed_for_thread.as_ref(),
                                failed_reason_for_thread.as_ref(),
                                reason_code,
                            );
                        }
                        Self::mark_failed(
                            failed_for_thread.as_ref(),
                            failed_reason_for_thread.as_ref(),
                            reason_code,
                        );
                        break 'worker;
                    }
                    for request in &batch {
                        operation_scratch.push(request.operation);
                    }
                    let batch_result = (|| {
                        let mut window = batch[0].submission_window()?;
                        for request in batch.iter().skip(1) {
                            let next = request.submission_window()?;
                            #[cfg(target_os = "linux")]
                            {
                                window.writes = match (window.writes, next.writes) {
                                    (Some(first), Some(next)) => Some(first.append(next)?),
                                    (None, None) => None,
                                    _ => {
                                        return Err(DcqError::HardStop(
                                            "coalescing would lose a device write window",
                                        ))
                                    }
                                };
                            }
                            window.submitted = window.submitted.min(next.submitted);
                            if let Some(deadline) = next.deadline {
                                window.deadline =
                                    Some(window.deadline.map_or(deadline, |v| v.min(deadline)));
                            }
                        }
                        segment_file
                            .apply_many_with_marker_checkpoint_snapshot_timed_into_with_phase(
                                &operation_scratch,
                                commit_progress.as_ref(),
                                &mut batch_timings,
                                Some(&phase_state),
                                Some(window),
                            )
                    })();
                    match batch_result {
                        Ok(()) => {
                            if batch_timings.len() != batch.len() {
                                Self::mark_failed(
                                    failed_for_thread.as_ref(),
                                    failed_reason_for_thread.as_ref(),
                                    Self::FAILED_REASON_NONE,
                                );
                                break 'worker;
                            }
                            let worker_completed = RuntimeTimingStart::capture();
                            let coalesced = batch.len().saturating_sub(1) as u64;
                            coalesced_pairs_for_thread.fetch_add(coalesced, Ordering::Relaxed);
                            if let (Some(first), Some(last)) = (batch.first(), batch.last()) {
                                phase_state.enter(
                                    crate::barrier::PREPARED_BARRIER_PHASE_COMPLETION_PUBLISH,
                                    first.operation.committed_group_id,
                                    last.operation.committed_group_id,
                                    last.operation.committed_end_bytes,
                                );
                            }
                            for (request, barrier_timing) in
                                batch.iter().zip(batch_timings.iter().copied())
                            {
                                if barrier_timing.redundant_fence_avoided_count > 0 {
                                    redundant_fences_avoided_for_thread.fetch_add(
                                        barrier_timing.redundant_fence_avoided_count,
                                        Ordering::Relaxed,
                                    );
                                }
                                let timing = Self::timing_for_request(
                                    request,
                                    worker_started,
                                    worker_completed,
                                    worker_available_at,
                                    intentional_coalesce_wait_ns,
                                    pre_fence_coordination_wait_ns,
                                    barrier_timing,
                                );
                                if !Self::send_completion(
                                    &completion_tx,
                                    RuntimeBarrierCompletion {
                                        submitted: request.submitted,
                                        result: Ok(()),
                                        timing,
                                        completed_at: RuntimeTimingStart::capture(),
                                    },
                                ) {
                                    Self::mark_failed(
                                        failed_for_thread.as_ref(),
                                        failed_reason_for_thread.as_ref(),
                                        Self::FAILED_REASON_NONE,
                                    );
                                    break 'worker;
                                }
                            }
                            phase_state.idle();
                        }
                        Err(err) => {
                            let worker_completed = RuntimeTimingStart::capture();
                            let mut maybe_error = Some(err);
                            if let (Some(first), Some(last)) = (batch.first(), batch.last()) {
                                phase_state.enter(
                                    crate::barrier::PREPARED_BARRIER_PHASE_COMPLETION_PUBLISH,
                                    first.operation.committed_group_id,
                                    last.operation.committed_group_id,
                                    last.operation.committed_end_bytes,
                                );
                            }
                            for request in &batch {
                                let timing = Self::timing_for_request(
                                    request,
                                    worker_started,
                                    worker_completed,
                                    worker_available_at,
                                    intentional_coalesce_wait_ns,
                                    pre_fence_coordination_wait_ns,
                                    PreparedBarrierTiming::default(),
                                );
                                let result = match maybe_error.take() {
                                    Some(error) => Err(error),
                                    None => Err(DcqError::HardStop(
                                        "coalesced barrier failed before group completion",
                                    )),
                                };
                                if !Self::send_completion(
                                    &completion_tx,
                                    RuntimeBarrierCompletion {
                                        submitted: request.submitted,
                                        result,
                                        timing,
                                        completed_at: RuntimeTimingStart::capture(),
                                    },
                                ) {
                                    Self::mark_failed(
                                        failed_for_thread.as_ref(),
                                        failed_reason_for_thread.as_ref(),
                                        Self::FAILED_REASON_NONE,
                                    );
                                    break 'worker;
                                }
                            }
                            phase_state.enter(
                                crate::barrier::PREPARED_BARRIER_PHASE_FAILED,
                                0,
                                0,
                                0,
                            );
                            Self::mark_failed(
                                failed_for_thread.as_ref(),
                                failed_reason_for_thread.as_ref(),
                                Self::FAILED_REASON_NONE,
                            );
                            break 'worker;
                        }
                    }
                } else {
                    let request = batch
                        .pop()
                        .expect("single barrier request batch must contain request");
                    let worker_started = RuntimeTimingStart::capture();
                    if Self::deadline_missed_at_start(&request, worker_started) {
                        let reason_code = Self::deadline_miss_reason_code(
                            &request,
                            worker_started,
                            worker_available_at,
                            intentional_coalesce_wait_ns,
                            pre_fence_coordination_wait_ns,
                        );
                        if !Self::send_deadline_miss_completions(
                            std::slice::from_ref(&request),
                            &completion_tx,
                            worker_started,
                            worker_available_at,
                            intentional_coalesce_wait_ns,
                            pre_fence_coordination_wait_ns,
                            reason_code,
                        ) {
                            Self::mark_failed(
                                failed_for_thread.as_ref(),
                                failed_reason_for_thread.as_ref(),
                                reason_code,
                            );
                        }
                        Self::mark_failed(
                            failed_for_thread.as_ref(),
                            failed_reason_for_thread.as_ref(),
                            reason_code,
                        );
                        break 'worker;
                    }
                    let barrier_result = Self::apply_request(
                        &mut segment_file,
                        &request,
                        commit_progress.as_ref(),
                        &phase_state,
                    );
                    let worker_completed = RuntimeTimingStart::capture();
                    let (result, timing) = match barrier_result {
                        Ok(barrier_timing) => (
                            Ok(()),
                            Self::timing_for_request(
                                &request,
                                worker_started,
                                worker_completed,
                                worker_available_at,
                                intentional_coalesce_wait_ns,
                                pre_fence_coordination_wait_ns,
                                barrier_timing,
                            ),
                        ),
                        Err(err) => (
                            Err(err),
                            Self::timing_for_request(
                                &request,
                                worker_started,
                                worker_completed,
                                worker_available_at,
                                intentional_coalesce_wait_ns,
                                pre_fence_coordination_wait_ns,
                                PreparedBarrierTiming::default(),
                            ),
                        ),
                    };
                    let failed = result.is_err();
                    phase_state.enter(
                        crate::barrier::PREPARED_BARRIER_PHASE_COMPLETION_PUBLISH,
                        request.operation.committed_group_id,
                        request.operation.committed_group_id,
                        request.operation.committed_end_bytes,
                    );
                    if !Self::send_completion(
                        &completion_tx,
                        RuntimeBarrierCompletion {
                            submitted: request.submitted,
                            result,
                            timing,
                            completed_at: RuntimeTimingStart::capture(),
                        },
                    ) {
                        Self::mark_failed(
                            failed_for_thread.as_ref(),
                            failed_reason_for_thread.as_ref(),
                            Self::FAILED_REASON_NONE,
                        );
                        break 'worker;
                    }
                    if failed {
                        phase_state.enter(crate::barrier::PREPARED_BARRIER_PHASE_FAILED, 0, 0, 0);
                        Self::mark_failed(
                            failed_for_thread.as_ref(),
                            failed_reason_for_thread.as_ref(),
                            Self::FAILED_REASON_NONE,
                        );
                        break 'worker;
                    }
                    phase_state.idle();
                }
                worker_available_at = RuntimeTimingStart::capture();
                if pending.is_empty() {
                    break;
                }
            }
        }
    }
}
