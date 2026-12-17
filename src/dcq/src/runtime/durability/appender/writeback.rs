use super::super::*;
#[cfg(target_os = "linux")]
use std::collections::VecDeque;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Instant;

#[cfg(target_os = "linux")]
const RUNTIME_WRITEBACK_PIPELINE_WRITE_LEAD_LIMIT: usize = 16;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct RuntimeWritebackRequest {
    pub(super) start_bytes: u64,
    pub(super) end_bytes: u64,
}

pub(crate) struct RuntimeWritebackWorker {
    request_tx: Option<barrier_channel::Sender<RuntimeWritebackRequest>>,
    join_handle: Option<std::thread::JoinHandle<()>>,
    failed: Arc<AtomicBool>,
    runway: Arc<RuntimeWritebackRunwayState>,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct RuntimeWritebackRunwaySnapshot {
    pub(crate) enqueued_end_bytes: u64,
    pub(crate) submission_started_end_bytes: u64,
    pub(crate) barrier_submitted_end_bytes: u64,
    pub(crate) completed_end_bytes: u64,
    pub(crate) submission_lead_spin_budget_ns: u64,
    pub(crate) submission_lead_spin_ns: u64,
    pub(crate) submission_lead_spin_iterations: u64,
    pub(crate) submission_lead_spin_progress_bytes: u64,
    pub(crate) submission_lead_spin_progress_observed: bool,
    pub(crate) submission_lead_spin_target_submitted: bool,
    pub(crate) submission_lead_spin_suppressed: bool,
    pub(crate) worker_active: bool,
    pub(crate) worker_idle_while_lagging: bool,
    pub(crate) active_op_code: u64,
    pub(crate) active_range_start_bytes: u64,
    pub(crate) active_range_end_bytes: u64,
    pub(crate) active_op_elapsed_ns: u64,
    pub(crate) last_progress_age_ns: u64,
    pub(crate) effective_bytes_per_sec: u64,
}

struct RuntimeWritebackRunwayState {
    origin: Instant,
    enqueued_end_bytes: AtomicU64,
    submission_started_end_bytes: AtomicU64,
    barrier_submitted_end_bytes: AtomicU64,
    completed_end_bytes: AtomicU64,
    worker_active: AtomicBool,
    active_op_code: AtomicU64,
    active_range_start_bytes: AtomicU64,
    active_range_end_bytes: AtomicU64,
    active_op_started_ns: AtomicU64,
    last_progress_ns: AtomicU64,
}

impl RuntimeWritebackWorker {
    pub(super) fn spawn(
        thread_label: &str,
        segment_path: PathBuf,
        queue_capacity: usize,
        completed_end_bytes: u64,
    ) -> Result<Self> {
        let (request_tx, request_rx) =
            barrier_channel::bounded::<RuntimeWritebackRequest>(queue_capacity.max(1));
        let worker_cpu = runtime_writeback_cpu()?;
        let (startup_tx, startup_rx) = barrier_channel::bounded::<Result<()>>(1);
        let failed = Arc::new(AtomicBool::new(false));
        let thread_failed = failed.clone();
        let runway = Arc::new(RuntimeWritebackRunwayState {
            origin: Instant::now(),
            enqueued_end_bytes: AtomicU64::new(completed_end_bytes),
            submission_started_end_bytes: AtomicU64::new(completed_end_bytes),
            barrier_submitted_end_bytes: AtomicU64::new(completed_end_bytes),
            completed_end_bytes: AtomicU64::new(completed_end_bytes),
            worker_active: AtomicBool::new(false),
            active_op_code: AtomicU64::new(RUNTIME_WRITEBACK_ACTIVE_OP_IDLE),
            active_range_start_bytes: AtomicU64::new(completed_end_bytes),
            active_range_end_bytes: AtomicU64::new(completed_end_bytes),
            active_op_started_ns: AtomicU64::new(0),
            last_progress_ns: AtomicU64::new(0),
        });
        let thread_runway = runway.clone();
        let thread_name = format!("dcq-wb-{thread_label}");
        let join_handle = std::thread::Builder::new()
            .name(thread_name)
            .spawn(move || {
                let startup = match worker_cpu {
                    Some(cpu) => runtime_pin_current_thread_to_cpu(cpu),
                    None => Ok(()),
                };
                let startup_failed = startup.is_err();
                let _ = startup_tx.send(startup);
                if startup_failed {
                    thread_failed.store(true, Ordering::Release);
                    return;
                }
                if let Err(_error) =
                    runtime_writeback_worker_loop(segment_path, request_rx, thread_runway)
                {
                    thread_failed.store(true, Ordering::Release);
                }
            })
            .map_err(|_| DcqError::FailClosed("runtime writeback worker spawn failed"))?;
        match startup_rx.recv() {
            Ok(Ok(())) => {}
            Ok(Err(error)) => {
                let _ = join_handle.join();
                return Err(error);
            }
            Err(_) => {
                let _ = join_handle.join();
                return Err(DcqError::FailClosed(
                    "runtime writeback worker startup handshake failed",
                ));
            }
        }
        Ok(Self {
            request_tx: Some(request_tx),
            join_handle: Some(join_handle),
            failed,
            runway,
        })
    }

    #[inline(always)]
    pub(super) fn submit_sealed_range(&self, request: RuntimeWritebackRequest) -> Result<()> {
        self.ensure_healthy()?;
        let Some(request_tx) = &self.request_tx else {
            return Err(DcqError::HardStop("runtime writeback worker stopped"));
        };
        if request.end_bytes <= request.start_bytes {
            return Ok(());
        }
        request_tx.try_send(request).map_err(|error| match error {
            barrier_channel::TrySendError::Full(_) => {
                DcqError::HardStop("runtime writeback worker queue full")
            }
            barrier_channel::TrySendError::Disconnected(_) => {
                DcqError::HardStop("runtime writeback worker stopped")
            }
        })?;
        atomic_max_u64(&self.runway.enqueued_end_bytes, request.end_bytes);
        Ok(())
    }

    #[inline(always)]
    pub(super) fn ensure_healthy(&self) -> Result<()> {
        if self.failed.load(Ordering::Acquire) {
            return Err(DcqError::HardStop("runtime writeback worker failed"));
        }
        Ok(())
    }

    pub(super) fn reset_runway(&self, completed_end_bytes: u64) {
        self.runway
            .enqueued_end_bytes
            .store(completed_end_bytes, Ordering::Release);
        self.runway
            .submission_started_end_bytes
            .store(completed_end_bytes, Ordering::Release);
        self.runway
            .barrier_submitted_end_bytes
            .store(completed_end_bytes, Ordering::Release);
        self.runway
            .completed_end_bytes
            .store(completed_end_bytes, Ordering::Release);
        self.runway.worker_active.store(false, Ordering::Release);
        self.runway
            .active_op_code
            .store(RUNTIME_WRITEBACK_ACTIVE_OP_IDLE, Ordering::Release);
        self.runway
            .active_range_start_bytes
            .store(completed_end_bytes, Ordering::Release);
        self.runway
            .active_range_end_bytes
            .store(completed_end_bytes, Ordering::Release);
        self.runway.active_op_started_ns.store(0, Ordering::Release);
        self.runway.last_progress_ns.store(0, Ordering::Release);
    }

    #[inline(always)]
    pub(super) fn snapshot_runway(&self) -> RuntimeWritebackRunwaySnapshot {
        let enqueued_end_bytes = self.runway.enqueued_end_bytes.load(Ordering::Acquire);
        let submission_started_end_bytes = self
            .runway
            .submission_started_end_bytes
            .load(Ordering::Acquire);
        let barrier_submitted_end_bytes = self
            .runway
            .barrier_submitted_end_bytes
            .load(Ordering::Acquire);
        let completed_end_bytes = self.runway.completed_end_bytes.load(Ordering::Acquire);
        let worker_active = self.runway.worker_active.load(Ordering::Acquire);
        let active_op_code = self.runway.active_op_code.load(Ordering::Acquire);
        let active_range_start_bytes = self.runway.active_range_start_bytes.load(Ordering::Acquire);
        let active_range_end_bytes = self.runway.active_range_end_bytes.load(Ordering::Acquire);
        let now_ns = self.runway.now_ns();
        let active_op_started_ns = self.runway.active_op_started_ns.load(Ordering::Acquire);
        let last_progress_ns = self.runway.last_progress_ns.load(Ordering::Acquire);
        let active_op_elapsed_ns =
            if active_op_code == RUNTIME_WRITEBACK_ACTIVE_OP_IDLE || active_op_started_ns == 0 {
                0
            } else {
                now_ns.saturating_sub(active_op_started_ns)
            };
        let last_progress_age_ns = if last_progress_ns == 0 {
            0
        } else {
            now_ns.saturating_sub(last_progress_ns)
        };
        let effective_bytes_per_sec = if now_ns == 0 {
            0
        } else {
            let completed_bytes = completed_end_bytes.saturating_sub(DATA_START as u64) as u128;
            completed_bytes
                .saturating_mul(1_000_000_000u128)
                .checked_div(now_ns as u128)
                .unwrap_or(0)
                .min(u64::MAX as u128) as u64
        };
        RuntimeWritebackRunwaySnapshot {
            enqueued_end_bytes,
            submission_started_end_bytes,
            barrier_submitted_end_bytes,
            completed_end_bytes,
            submission_lead_spin_budget_ns: 0,
            submission_lead_spin_ns: 0,
            submission_lead_spin_iterations: 0,
            submission_lead_spin_progress_bytes: 0,
            submission_lead_spin_progress_observed: false,
            submission_lead_spin_target_submitted: false,
            submission_lead_spin_suppressed: false,
            worker_active,
            worker_idle_while_lagging: enqueued_end_bytes > completed_end_bytes && !worker_active,
            active_op_code,
            active_range_start_bytes,
            active_range_end_bytes,
            active_op_elapsed_ns,
            last_progress_age_ns,
            effective_bytes_per_sec,
        }
    }

    #[inline(always)]
    pub(super) fn completed_end_bytes(&self) -> u64 {
        self.runway.completed_end_bytes.load(Ordering::Acquire)
    }

    #[inline(always)]
    pub(super) fn completed_end_covers(&self, target_end_bytes: u64) -> bool {
        self.completed_end_bytes() >= target_end_bytes
    }
}

impl RuntimeWritebackRunwayState {
    #[inline(always)]
    fn now_ns(&self) -> u64 {
        self.origin.elapsed().as_nanos().min(u64::MAX as u128) as u64
    }

    #[inline(always)]
    fn mark_progress(&self) {
        self.last_progress_ns
            .store(self.now_ns(), Ordering::Release);
    }

    #[inline(always)]
    fn set_active_op(&self, op_code: u64, start_bytes: u64, end_bytes: u64) {
        self.active_range_start_bytes
            .store(start_bytes, Ordering::Release);
        self.active_range_end_bytes
            .store(end_bytes, Ordering::Release);
        self.active_op_started_ns
            .store(self.now_ns(), Ordering::Release);
        self.active_op_code.store(op_code, Ordering::Release);
        if op_code == RUNTIME_WRITEBACK_ACTIVE_OP_WRITE {
            atomic_max_u64(&self.submission_started_end_bytes, end_bytes);
        }
    }

    #[inline(always)]
    fn clear_active_op(&self, cursor_bytes: u64) {
        self.active_range_start_bytes
            .store(cursor_bytes, Ordering::Release);
        self.active_range_end_bytes
            .store(cursor_bytes, Ordering::Release);
        self.active_op_started_ns.store(0, Ordering::Release);
        self.active_op_code
            .store(RUNTIME_WRITEBACK_ACTIVE_OP_IDLE, Ordering::Release);
    }
}

impl Drop for RuntimeWritebackWorker {
    fn drop(&mut self) {
        let _ = self.request_tx.take();
        if let Some(join_handle) = self.join_handle.take() {
            if join_handle.is_finished() {
                let _ = join_handle.join();
            }
        }
    }
}

fn runtime_writeback_worker_loop(
    segment_path: PathBuf,
    request_rx: barrier_channel::Receiver<RuntimeWritebackRequest>,
    runway: Arc<RuntimeWritebackRunwayState>,
) -> Result<()> {
    #[cfg(target_os = "linux")]
    {
        let file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(&segment_path)
            .map_err(|_| DcqError::HardStop("runtime writeback worker failed to open segment"))?;
        let mut pending_wait_after =
            VecDeque::with_capacity(RUNTIME_WRITEBACK_PIPELINE_WRITE_LEAD_LIMIT + 1);
        while let Ok(request) = request_rx.recv() {
            debug_assert!(pending_wait_after.is_empty());
            runway.worker_active.store(true, Ordering::Release);
            let result: Result<()> = (|| {
                submit_writeback_write_range(
                    &segment_path,
                    &file,
                    &runway,
                    request,
                    &mut pending_wait_after,
                )?;
                pump_available_writeback_writes(
                    &segment_path,
                    &file,
                    &request_rx,
                    &runway,
                    &mut pending_wait_after,
                    RUNTIME_WRITEBACK_PIPELINE_WRITE_LEAD_LIMIT.saturating_sub(1),
                )?;
                while !pending_wait_after.is_empty() {
                    complete_writeback_wait_after_run(
                        &segment_path,
                        &file,
                        &runway,
                        &mut pending_wait_after,
                    )?;
                    pump_available_writeback_writes(
                        &segment_path,
                        &file,
                        &request_rx,
                        &runway,
                        &mut pending_wait_after,
                        RUNTIME_WRITEBACK_PIPELINE_WRITE_LEAD_LIMIT,
                    )?;
                }
                Ok(())
            })();
            let completed_end_bytes = runway.completed_end_bytes.load(Ordering::Acquire);
            runway.clear_active_op(completed_end_bytes);
            runway.worker_active.store(false, Ordering::Release);
            result?;
        }
        Ok(())
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (segment_path, request_rx);
        Err(DcqError::FailClosed(
            "runtime writeback worker requires Linux sync_file_range",
        ))
    }
}

#[cfg(target_os = "linux")]
fn pump_available_writeback_writes(
    segment_path: &Path,
    file: &std::fs::File,
    request_rx: &barrier_channel::Receiver<RuntimeWritebackRequest>,
    runway: &Arc<RuntimeWritebackRunwayState>,
    pending_wait_after: &mut VecDeque<RuntimeWritebackRequest>,
    max_writes: usize,
) -> Result<usize> {
    let mut submitted = 0usize;
    for _ in 0..max_writes {
        match request_rx.try_recv() {
            Ok(request) => {
                if submit_writeback_write_range(
                    segment_path,
                    file,
                    runway,
                    request,
                    pending_wait_after,
                )? {
                    submitted = submitted.saturating_add(1);
                }
            }
            Err(barrier_channel::TryRecvError::Empty) => break,
            Err(barrier_channel::TryRecvError::Disconnected) => break,
        }
    }
    Ok(submitted)
}

#[cfg(target_os = "linux")]
fn submit_writeback_write_range(
    segment_path: &Path,
    file: &std::fs::File,
    runway: &Arc<RuntimeWritebackRunwayState>,
    request: RuntimeWritebackRequest,
    pending_wait_after: &mut VecDeque<RuntimeWritebackRequest>,
) -> Result<bool> {
    let barrier_submitted_end_bytes = runway.barrier_submitted_end_bytes.load(Ordering::Acquire);
    let Some(request) =
        normalize_writeback_request_for_submitted_cursor(request, barrier_submitted_end_bytes)?
    else {
        return Ok(false);
    };
    runway.set_active_op(
        RUNTIME_WRITEBACK_ACTIVE_OP_FENCE_IDLE_WAIT,
        request.start_bytes,
        request.end_bytes,
    );
    crate::barrier::wait_for_barrier_fence_idle_before_writeback(segment_path)?;
    runway.mark_progress();
    let _overlap_guard = crate::barrier::observe_writeback_fence_overlap(
        segment_path,
        request.start_bytes,
        request.end_bytes,
    )?;
    runway.set_active_op(
        RUNTIME_WRITEBACK_ACTIVE_OP_WRITE,
        request.start_bytes,
        request.end_bytes,
    );
    crate::barrier::runtime_proactive_writeback_sealed_range_write(
        file,
        request.start_bytes,
        request.end_bytes,
    )?;
    atomic_max_u64(&runway.barrier_submitted_end_bytes, request.end_bytes);
    runway.mark_progress();
    pending_wait_after.push_back(request);
    Ok(true)
}

#[cfg(target_os = "linux")]
fn complete_writeback_wait_after(
    segment_path: &Path,
    file: &std::fs::File,
    runway: &Arc<RuntimeWritebackRunwayState>,
    request: RuntimeWritebackRequest,
) -> Result<()> {
    if request.end_bytes <= runway.completed_end_bytes.load(Ordering::Acquire) {
        return Ok(());
    }
    runway.set_active_op(
        RUNTIME_WRITEBACK_ACTIVE_OP_WAIT_AFTER,
        request.start_bytes,
        request.end_bytes,
    );
    crate::barrier::runtime_proactive_writeback_sealed_range_wait_after(
        file,
        request.start_bytes,
        request.end_bytes,
    )?;
    crate::barrier::record_writeback_completed_end_with_publish(
        segment_path,
        request.end_bytes,
        || {
            atomic_max_u64(&runway.completed_end_bytes, request.end_bytes);
        },
    )?;
    runway.mark_progress();
    Ok(())
}

#[cfg(target_os = "linux")]
fn complete_writeback_wait_after_run(
    segment_path: &Path,
    file: &std::fs::File,
    runway: &Arc<RuntimeWritebackRunwayState>,
    pending_wait_after: &mut VecDeque<RuntimeWritebackRequest>,
) -> Result<()> {
    let Some(request) = pop_contiguous_writeback_wait_after_run(pending_wait_after)? else {
        return Ok(());
    };
    complete_writeback_wait_after(segment_path, file, runway, request)
}

#[inline(always)]
fn atomic_max_u64(target: &AtomicU64, value: u64) {
    let mut current = target.load(Ordering::Relaxed);
    while value > current {
        match target.compare_exchange_weak(current, value, Ordering::AcqRel, Ordering::Relaxed) {
            Ok(_) => break,
            Err(observed) => current = observed,
        }
    }
}

fn normalize_writeback_request_for_submitted_cursor(
    request: RuntimeWritebackRequest,
    barrier_submitted_end_bytes: u64,
) -> Result<Option<RuntimeWritebackRequest>> {
    if request.end_bytes <= request.start_bytes || request.end_bytes <= barrier_submitted_end_bytes
    {
        return Ok(None);
    }
    if request.start_bytes > barrier_submitted_end_bytes {
        return Err(DcqError::HardStop(
            "runtime writeback worker observed non-contiguous sealed range",
        ));
    }
    Ok(Some(request))
}

#[cfg(target_os = "linux")]
fn pop_contiguous_writeback_wait_after_run(
    pending_wait_after: &mut VecDeque<RuntimeWritebackRequest>,
) -> Result<Option<RuntimeWritebackRequest>> {
    let Some(mut merged) = pending_wait_after.pop_front() else {
        return Ok(None);
    };
    while let Some(next) = pending_wait_after.front().copied() {
        if next.end_bytes <= merged.end_bytes {
            pending_wait_after.pop_front();
            continue;
        }
        if next.start_bytes > merged.end_bytes {
            return Err(DcqError::HardStop(
                "runtime writeback worker observed non-contiguous wait-after range",
            ));
        }
        merged.end_bytes = next.end_bytes;
        pending_wait_after.pop_front();
    }
    Ok(Some(merged))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(target_os = "linux")]
    use std::collections::VecDeque;

    #[test]
    fn runtime_writeback_accepts_contiguous_next_range_expected() {
        let request = RuntimeWritebackRequest {
            start_bytes: 20,
            end_bytes: 40,
        };
        let normalized = normalize_writeback_request_for_submitted_cursor(request, 20)
            .expect("contiguous request is valid")
            .expect("contiguous request needs writeback");

        assert_eq!(normalized, request);
    }

    #[test]
    fn runtime_writeback_accepts_overlapping_forward_range_expected() {
        let request = RuntimeWritebackRequest {
            start_bytes: 16,
            end_bytes: 40,
        };
        let normalized = normalize_writeback_request_for_submitted_cursor(request, 20)
            .expect("overlapping request is valid")
            .expect("overlapping request still extends writeback");

        assert_eq!(normalized, request);
    }

    #[test]
    fn runtime_writeback_skips_already_submitted_range_expected() {
        let normalized = normalize_writeback_request_for_submitted_cursor(
            RuntimeWritebackRequest {
                start_bytes: 16,
                end_bytes: 20,
            },
            20,
        )
        .expect("already-submitted request is valid");

        assert_eq!(normalized, None);
    }

    #[test]
    fn runtime_writeback_rejects_gap_after_submitted_cursor_expected() {
        let error = normalize_writeback_request_for_submitted_cursor(
            RuntimeWritebackRequest {
                start_bytes: 21,
                end_bytes: 40,
            },
            20,
        )
        .expect_err("gapped range must fail closed");

        assert!(matches!(error, DcqError::HardStop(_)));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn runtime_writeback_wait_after_merges_contiguous_pending_ranges_expected() {
        let mut pending = VecDeque::from([
            RuntimeWritebackRequest {
                start_bytes: 20,
                end_bytes: 40,
            },
            RuntimeWritebackRequest {
                start_bytes: 40,
                end_bytes: 60,
            },
            RuntimeWritebackRequest {
                start_bytes: 55,
                end_bytes: 80,
            },
        ]);

        let merged = pop_contiguous_writeback_wait_after_run(&mut pending)
            .expect("contiguous pending ranges are valid")
            .expect("merged range is present");

        assert_eq!(
            merged,
            RuntimeWritebackRequest {
                start_bytes: 20,
                end_bytes: 80,
            }
        );
        assert!(pending.is_empty());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn runtime_writeback_wait_after_rejects_gap_between_pending_ranges_expected() {
        let mut pending = VecDeque::from([
            RuntimeWritebackRequest {
                start_bytes: 20,
                end_bytes: 40,
            },
            RuntimeWritebackRequest {
                start_bytes: 41,
                end_bytes: 60,
            },
        ]);

        let error = pop_contiguous_writeback_wait_after_run(&mut pending)
            .expect_err("gapped wait-after range must fail closed");

        assert!(matches!(error, DcqError::HardStop(_)));
    }
}
