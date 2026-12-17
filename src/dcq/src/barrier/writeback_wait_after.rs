/// The wait relied on the proactive writeback conveyor for sealed data.
pub const BARRIER_WRITEBACK_WAIT_AFTER_REASON_CONVEYOR: u64 = 1 << 6;
/// The wait skipped sealed-data WAIT_AFTER because the mode asserts the
/// sealed-data writeback acceptance cursor is already satisfied before the barrier.
pub const BARRIER_WRITEBACK_WAIT_AFTER_REASON_ZERO_LAG_SKIP: u64 = 1 << 7;

#[cfg(target_os = "linux")]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct PreparedBarrierWritebackRange {
    start_bytes: u64,
    len_bytes: u64,
}

#[cfg(target_os = "linux")]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct PreparedBarrierWritebackWaitAfterContext {
    invoked: u64,
    mode_code: u64,
    reason_code: u64,
    range_start_bytes: u64,
    range_len_bytes: u64,
    segment_header_bytes: u64,
    commit_marker_bytes: u64,
    sealed_data_bytes: u64,
    repeated_wait_after_bytes: u64,
    writeback_cursor_bytes: u64,
    writeback_submitted_end_bytes: u64,
    writeback_completed_end_before_wait_bytes: u64,
    writeback_completed_end_after_wait_bytes: u64,
    target_minus_completed_before_wait_bytes: u64,
    sealed_data_wait_start_bytes: u64,
    sealed_data_wait_end_bytes: u64,
    sealed_data_wait_len_bytes: u64,
    commit_marker_wait_start_bytes: u64,
    commit_marker_wait_end_bytes: u64,
    commit_marker_wait_len_bytes: u64,
    segment_header_wait_start_bytes: u64,
    segment_header_wait_end_bytes: u64,
    segment_header_wait_len_bytes: u64,
    wait_ranges: [PreparedBarrierWritebackRange; 3],
    wait_range_count: usize,
}

#[cfg(target_os = "linux")]
fn overlap_len(start: u64, end: u64, range_start: u64, range_end: u64) -> u64 {
    end.min(range_end).saturating_sub(start.max(range_start))
}

#[cfg(target_os = "linux")]
fn push_prepared_wait_range(
    ranges: &mut [PreparedBarrierWritebackRange; 3],
    range_count: &mut usize,
    start_bytes: u64,
    len_bytes: u64,
) {
    if len_bytes == 0 || *range_count >= ranges.len() {
        return;
    }
    ranges[*range_count] = PreparedBarrierWritebackRange {
        start_bytes,
        len_bytes,
    };
    *range_count += 1;
}

#[cfg(target_os = "linux")]
fn barrier_lane_writeback_completed_end_registry(
) -> &'static Mutex<HashMap<SegmentGenerationKey, u64>> {
    BARRIER_LANE_WRITEBACK_COMPLETED_END_REGISTRY.get_or_init(|| Mutex::new(HashMap::new()))
}

#[cfg(target_os = "linux")]
fn barrier_lane_writeback_completed_end_before_wait(
    segment_key: &SegmentGenerationKey,
) -> Result<u64> {
    let guard = barrier_lane_writeback_completed_end_registry()
        .lock()
        .map_err(|_| DcqError::FailClosed("barrier-lane writeback registry mutex poisoned"))?;
    Ok(guard.get(segment_key).copied().unwrap_or(DATA_START as u64))
}

#[cfg(target_os = "linux")]
fn record_barrier_lane_writeback_completed_end(
    segment_key: &SegmentGenerationKey,
    completed_end_bytes: u64,
) -> Result<()> {
    let mut guard = barrier_lane_writeback_completed_end_registry()
        .lock()
        .map_err(|_| DcqError::FailClosed("barrier-lane writeback registry mutex poisoned"))?;
    if let Some(previous) = guard.get(segment_key) {
        if completed_end_bytes < *previous {
            return Err(DcqError::HardStop(
                "barrier-lane writeback completed_end regressed",
            ));
        }
    }
    guard.insert(segment_key.clone(), completed_end_bytes);
    Ok(())
}

#[cfg(target_os = "linux")]
fn prepared_barrier_writeback_wait_after_context(
    segment_key: &SegmentGenerationKey,
    committed_end_bytes_target: u64,
    writeback_range_start: u64,
    include_wait_after: bool,
    mode: BarrierWaitAfterMode,
    writeback_completed_end_before_wait: u64,
) -> Result<PreparedBarrierWritebackWaitAfterContext> {
    if !include_wait_after {
        return Ok(PreparedBarrierWritebackWaitAfterContext::default());
    }
    let previous_completed_end = match mode {
        BarrierWaitAfterMode::Baseline | BarrierWaitAfterMode::Incremental => {
            barrier_lane_writeback_completed_end_before_wait(segment_key)?
        }
        BarrierWaitAfterMode::Conveyor
        | BarrierWaitAfterMode::ConveyorFailClosed
        | BarrierWaitAfterMode::FenceIsolatedConveyor
        | BarrierWaitAfterMode::PreconditionedSingleFlight => writeback_completed_end_before_wait,
        BarrierWaitAfterMode::ZeroLagSkip => {
            if writeback_completed_end_before_wait < committed_end_bytes_target {
                return Err(DcqError::HardStop(
                    "zero-lag writeback completed-end precondition not satisfied",
                ));
            }
            writeback_completed_end_before_wait
        }
    };
    let (range_start, range_len) =
        barrier_writeback_range_parts(committed_end_bytes_target, writeback_range_start)?;
    let range_end = range_start.saturating_add(range_len);
    let segment_header_bytes = overlap_len(0, SEGMENT_HEADER_BYTES as u64, range_start, range_end);
    let commit_marker_bytes = overlap_len(
        SEGMENT_HEADER_BYTES as u64,
        DATA_START as u64,
        range_start,
        range_end,
    );
    let sealed_data_bytes = overlap_len(
        DATA_START as u64,
        committed_end_bytes_target.max(DATA_START as u64),
        range_start,
        range_end,
    );
    let previous_completed_end = previous_completed_end.min(committed_end_bytes_target);
    let target_minus_completed_before_wait =
        committed_end_bytes_target.saturating_sub(previous_completed_end);
    let mut wait_ranges = [PreparedBarrierWritebackRange::default(); 3];
    let mut wait_range_count = 0usize;
    let sealed_data_wait_start_bytes;
    let sealed_data_wait_end_bytes;
    let sealed_data_wait_len_bytes;
    let commit_marker_wait_start_bytes = writeback_range_start.max(SEGMENT_HEADER_BYTES as u64);
    let commit_marker_wait_end_bytes = DATA_START as u64;
    let commit_marker_wait_len_bytes =
        commit_marker_wait_end_bytes.saturating_sub(commit_marker_wait_start_bytes);
    let segment_header_wait_start_bytes = if writeback_range_start == 0 {
        0
    } else {
        DATA_START as u64
    };
    let segment_header_wait_end_bytes = if writeback_range_start == 0 {
        SEGMENT_HEADER_BYTES as u64
    } else {
        DATA_START as u64
    };
    let segment_header_wait_len_bytes =
        segment_header_wait_end_bytes.saturating_sub(segment_header_wait_start_bytes);
    let mut wait_after_range_start_bytes = range_start;
    let mut wait_after_range_len_bytes = range_len;
    let repeated_wait_after_bytes;
    match mode {
        BarrierWaitAfterMode::Baseline => {
            push_prepared_wait_range(
                &mut wait_ranges,
                &mut wait_range_count,
                range_start,
                range_len,
            );
            sealed_data_wait_start_bytes = DATA_START as u64;
            sealed_data_wait_end_bytes = committed_end_bytes_target.max(DATA_START as u64);
            sealed_data_wait_len_bytes =
                sealed_data_wait_end_bytes.saturating_sub(sealed_data_wait_start_bytes);
            repeated_wait_after_bytes = overlap_len(
                DATA_START as u64,
                previous_completed_end,
                range_start,
                range_end,
            );
        }
        BarrierWaitAfterMode::Incremental => {
            let marker_range_start = writeback_range_start.min(DATA_START as u64);
            let marker_range_len = DATA_START as u64 - marker_range_start;
            push_prepared_wait_range(
                &mut wait_ranges,
                &mut wait_range_count,
                marker_range_start,
                marker_range_len,
            );
            sealed_data_wait_start_bytes = previous_completed_end.max(DATA_START as u64);
            sealed_data_wait_end_bytes = committed_end_bytes_target.max(DATA_START as u64);
            sealed_data_wait_len_bytes =
                sealed_data_wait_end_bytes.saturating_sub(sealed_data_wait_start_bytes);
            push_prepared_wait_range(
                &mut wait_ranges,
                &mut wait_range_count,
                sealed_data_wait_start_bytes,
                sealed_data_wait_len_bytes,
            );
            wait_after_range_start_bytes = marker_range_start;
            wait_after_range_len_bytes =
                marker_range_len.saturating_add(sealed_data_wait_len_bytes);
            repeated_wait_after_bytes = 0;
        }
        BarrierWaitAfterMode::Conveyor
        | BarrierWaitAfterMode::ConveyorFailClosed
        | BarrierWaitAfterMode::FenceIsolatedConveyor
        | BarrierWaitAfterMode::PreconditionedSingleFlight => {
            let marker_range_start = writeback_range_start.min(DATA_START as u64);
            let marker_range_len = DATA_START as u64 - marker_range_start;
            push_prepared_wait_range(
                &mut wait_ranges,
                &mut wait_range_count,
                marker_range_start,
                marker_range_len,
            );
            sealed_data_wait_start_bytes = previous_completed_end.max(DATA_START as u64);
            sealed_data_wait_end_bytes = committed_end_bytes_target.max(DATA_START as u64);
            sealed_data_wait_len_bytes =
                sealed_data_wait_end_bytes.saturating_sub(sealed_data_wait_start_bytes);
            if matches!(
                mode,
                BarrierWaitAfterMode::Conveyor | BarrierWaitAfterMode::FenceIsolatedConveyor
            ) {
                push_prepared_wait_range(
                    &mut wait_ranges,
                    &mut wait_range_count,
                    sealed_data_wait_start_bytes,
                    sealed_data_wait_len_bytes,
                );
            }
            wait_after_range_start_bytes = marker_range_start;
            wait_after_range_len_bytes =
                marker_range_len.saturating_add(sealed_data_wait_len_bytes);
            repeated_wait_after_bytes = 0;
        }
        BarrierWaitAfterMode::ZeroLagSkip => {
            let marker_range_start = writeback_range_start.min(DATA_START as u64);
            let marker_range_len = DATA_START as u64 - marker_range_start;
            push_prepared_wait_range(
                &mut wait_ranges,
                &mut wait_range_count,
                marker_range_start,
                marker_range_len,
            );
            sealed_data_wait_start_bytes = committed_end_bytes_target.max(DATA_START as u64);
            sealed_data_wait_end_bytes = sealed_data_wait_start_bytes;
            sealed_data_wait_len_bytes = 0;
            wait_after_range_start_bytes = marker_range_start;
            wait_after_range_len_bytes = marker_range_len;
            repeated_wait_after_bytes = 0;
        }
    }
    let mut reason_code = if mode == BarrierWaitAfterMode::ZeroLagSkip {
        BARRIER_WRITEBACK_WAIT_AFTER_REASON_ZERO_LAG_SKIP
    } else {
        BARRIER_WRITEBACK_WAIT_AFTER_REASON_CATCHUP
    };
    if mode == BarrierWaitAfterMode::Incremental {
        reason_code |= BARRIER_WRITEBACK_WAIT_AFTER_REASON_INCREMENTAL;
    }
    if matches!(
        mode,
        BarrierWaitAfterMode::Conveyor
            | BarrierWaitAfterMode::ConveyorFailClosed
            | BarrierWaitAfterMode::FenceIsolatedConveyor
            | BarrierWaitAfterMode::PreconditionedSingleFlight
    ) {
        reason_code |= BARRIER_WRITEBACK_WAIT_AFTER_REASON_CONVEYOR;
    }
    if segment_header_wait_len_bytes > 0 {
        reason_code |= BARRIER_WRITEBACK_WAIT_AFTER_REASON_SEGMENT_HEADER_PAGE;
    }
    if commit_marker_wait_len_bytes > 0 {
        reason_code |= BARRIER_WRITEBACK_WAIT_AFTER_REASON_COMMIT_MARKER_PAGE;
    }
    if sealed_data_wait_len_bytes > 0 {
        reason_code |= BARRIER_WRITEBACK_WAIT_AFTER_REASON_SEALED_DATA;
    }
    if range_len > 0
        && segment_header_bytes == 0
        && commit_marker_bytes == 0
        && sealed_data_bytes == 0
    {
        reason_code |= BARRIER_WRITEBACK_WAIT_AFTER_REASON_UNCONDITIONAL;
    }
    Ok(PreparedBarrierWritebackWaitAfterContext {
        invoked: 1,
        mode_code: mode.code(),
        reason_code,
        range_start_bytes: wait_after_range_start_bytes,
        range_len_bytes: wait_after_range_len_bytes,
        segment_header_bytes,
        commit_marker_bytes,
        sealed_data_bytes: match mode {
            BarrierWaitAfterMode::Baseline => sealed_data_bytes,
            BarrierWaitAfterMode::Incremental
            | BarrierWaitAfterMode::Conveyor
            | BarrierWaitAfterMode::ConveyorFailClosed
            | BarrierWaitAfterMode::FenceIsolatedConveyor
            | BarrierWaitAfterMode::PreconditionedSingleFlight
            | BarrierWaitAfterMode::ZeroLagSkip => sealed_data_wait_len_bytes,
        },
        repeated_wait_after_bytes,
        writeback_cursor_bytes: previous_completed_end,
        writeback_submitted_end_bytes: committed_end_bytes_target,
        writeback_completed_end_before_wait_bytes: previous_completed_end,
        writeback_completed_end_after_wait_bytes: committed_end_bytes_target,
        target_minus_completed_before_wait_bytes: target_minus_completed_before_wait,
        sealed_data_wait_start_bytes,
        sealed_data_wait_end_bytes,
        sealed_data_wait_len_bytes,
        commit_marker_wait_start_bytes,
        commit_marker_wait_end_bytes,
        commit_marker_wait_len_bytes,
        segment_header_wait_start_bytes,
        segment_header_wait_end_bytes,
        segment_header_wait_len_bytes,
        wait_ranges,
        wait_range_count,
    })
}
