#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct PreparedBarrierFenceTiming {
    writeback_start_ns: u64,
    writeback_wait_after_ns: u64,
    writeback_wait_after_invoked: u64,
    writeback_wait_after_mode_code: u64,
    writeback_wait_after_reason_code: u64,
    writeback_wait_after_range_start_bytes: u64,
    writeback_wait_after_range_len_bytes: u64,
    writeback_wait_after_segment_header_bytes: u64,
    writeback_wait_after_commit_marker_bytes: u64,
    writeback_wait_after_sealed_data_bytes: u64,
    writeback_wait_after_repeated_bytes: u64,
    writeback_cursor_bytes: u64,
    writeback_submitted_end_bytes: u64,
    writeback_completed_end_before_wait_bytes: u64,
    writeback_completed_end_after_wait_bytes: u64,
    writeback_target_minus_completed_before_wait_bytes: u64,
    writeback_sealed_data_wait_start_bytes: u64,
    writeback_sealed_data_wait_end_bytes: u64,
    writeback_sealed_data_wait_len_bytes: u64,
    writeback_commit_marker_wait_start_bytes: u64,
    writeback_commit_marker_wait_end_bytes: u64,
    writeback_commit_marker_wait_len_bytes: u64,
    writeback_segment_header_wait_start_bytes: u64,
    writeback_segment_header_wait_end_bytes: u64,
    writeback_segment_header_wait_len_bytes: u64,
    writeback_wait_ns: u64,
    writeback_lag_bytes_at_issue: u64,
    durability_fence_ns: u64,
}

struct SyscallBarrierApply<'a> {
    #[cfg(target_os = "linux")]
    segment_key: &'a SegmentGenerationKey,
    file: &'a std::fs::File,
    committed_end_bytes_target: u64,
    include_wait_after: bool,
    writeback_range_start: u64,
    #[cfg(target_os = "linux")]
    writeback_wait_after_context: &'a PreparedBarrierWritebackWaitAfterContext,
    phase_state: Option<&'a PreparedBarrierPhaseState>,
    target_group_start_id: u64,
    target_group_end_id: u64,
}

impl SyscallBarrierApply<'_> {
    fn enter_phase(&self, phase_code: u64) {
        if let Some(phase_state) = self.phase_state {
            phase_state.enter(
                phase_code,
                self.target_group_start_id,
                self.target_group_end_id,
                self.committed_end_bytes_target,
            );
        }
    }
}

#[cfg(target_os = "linux")]
fn effective_barrier_wait_after_mode(
    requested: BarrierWaitAfterMode,
    observed_writeback_completed_end_before_wait: u64,
    committed_end_bytes_target: u64,
) -> BarrierWaitAfterMode {
    if requested == BarrierWaitAfterMode::ZeroLagSkip
        && observed_writeback_completed_end_before_wait < committed_end_bytes_target
    {
        BarrierWaitAfterMode::Incremental
    } else {
        requested
    }
}

fn apply_prepared_barrier_durability_fence_with_file_timed(
    file: &mut File,
    input: &PreparedBarrierSlotApply<'_>,
    prevalidated_writeback_completed_end: Option<u64>,
) -> Result<PreparedBarrierFenceTiming> {
    enforce_certified_backend_lock(input.backend)?;
    input.enter_phase(PREPARED_BARRIER_PHASE_WRITEBACK_WAIT);
    #[cfg(not(target_os = "linux"))]
    let _ = prevalidated_writeback_completed_end;
    // Mandatory two-phase barrier invariant: writeback completed-end cursor must already
    // cover the full durability target before issuing the durability fence.
    let writeback_range_start = resolve_barrier_writeback_range_start_for_key(input.segment_key)?;
    let include_wait_after = matches!(
        input.writeback_coverage,
        BarrierWritebackCoverage::CatchUpOnBarrierLane
            | BarrierWritebackCoverage::ConveyorCatchUp
            | BarrierWritebackCoverage::ConveyorFailClosed
    );
    #[cfg(target_os = "linux")]
    let include_wait_after = include_wait_after || input.device.is_some();
    #[cfg(target_os = "linux")]
    let observed_writeback_completed_end_before_wait = match input.writeback_coverage {
        BarrierWritebackCoverage::ObservedRegistry => prevalidated_writeback_completed_end
            .unwrap_or(observed_writeback_completed_end(input.segment_key)?),
        BarrierWritebackCoverage::CatchUpOnBarrierLane => {
            barrier_lane_writeback_completed_end_before_wait(input.segment_key)?
        }
        BarrierWritebackCoverage::ConveyorCatchUp => {
            observed_writeback_completed_end_or_initial(input.segment_key)?
        }
        BarrierWritebackCoverage::ConveyorFailClosed => prevalidated_writeback_completed_end
            .unwrap_or(observed_writeback_completed_end_or_initial(
                input.segment_key,
            )?),
    };
    #[cfg(target_os = "linux")]
    let requested_wait_after_mode = if input.device.is_some() {
        BarrierWaitAfterMode::Incremental
    } else if input.backend == BarrierBackend::IoUring {
        BarrierWaitAfterMode::Baseline
    } else {
        match input.writeback_coverage {
            BarrierWritebackCoverage::ConveyorCatchUp => {
                let runtime_mode = runtime_barrier_wait_after_mode();
                if runtime_mode == BarrierWaitAfterMode::FenceIsolatedConveyor {
                    BarrierWaitAfterMode::FenceIsolatedConveyor
                } else {
                    BarrierWaitAfterMode::Conveyor
                }
            }
            BarrierWritebackCoverage::ConveyorFailClosed => {
                if runtime_barrier_preconditioned_single_flight_enabled() {
                    BarrierWaitAfterMode::PreconditionedSingleFlight
                } else {
                    BarrierWaitAfterMode::ConveyorFailClosed
                }
            }
            BarrierWritebackCoverage::ObservedRegistry
            | BarrierWritebackCoverage::CatchUpOnBarrierLane => runtime_barrier_wait_after_mode(),
        }
    };
    #[cfg(target_os = "linux")]
    let wait_after_mode = effective_barrier_wait_after_mode(
        requested_wait_after_mode,
        observed_writeback_completed_end_before_wait,
        input.committed_end_bytes_target,
    );
    #[cfg(target_os = "linux")]
    let writeback_completed_end = match input.writeback_coverage {
        BarrierWritebackCoverage::ObservedRegistry => observed_writeback_completed_end_before_wait,
        BarrierWritebackCoverage::CatchUpOnBarrierLane => {
            if wait_after_mode == BarrierWaitAfterMode::ZeroLagSkip {
                observed_writeback_completed_end_before_wait
            } else {
                input.committed_end_bytes_target
            }
        }
        BarrierWritebackCoverage::ConveyorCatchUp => {
            observed_writeback_completed_end_before_wait.max(input.committed_end_bytes_target)
        }
        BarrierWritebackCoverage::ConveyorFailClosed => {
            observed_writeback_completed_end_before_wait
        }
    };
    #[cfg(target_os = "linux")]
    let writeback_wait_after_context = prepared_barrier_writeback_wait_after_context(
        input.segment_key,
        input.committed_end_bytes_target,
        writeback_range_start,
        include_wait_after,
        wait_after_mode,
        observed_writeback_completed_end_before_wait,
    )?;
    #[cfg(target_os = "linux")]
    validate_writeback_invariants(
        input.committed_end_bytes_target,
        writeback_completed_end,
        writeback_range_start,
    )?;
    #[cfg(not(target_os = "linux"))]
    validate_barrier_writeback_range(input.committed_end_bytes_target, writeback_range_start)?;
    #[cfg(target_os = "linux")]
    let writeback_lag_bytes_at_issue = input
        .committed_end_bytes_target
        .saturating_sub(writeback_completed_end);
    #[cfg(target_os = "linux")]
    debug_assert_eq!(
        writeback_lag_bytes_at_issue, 0,
        "writeback lag should be zero after mandatory completed-end gate"
    );
    // Non-Linux backends do not expose the Linux writeback cursor. Zero means
    // unreported here. Windows still requires both flush calls before publication.
    #[cfg(not(target_os = "linux"))]
    let writeback_lag_bytes_at_issue = 0;
    let mut flush_sequence = BarrierFlushSequence::new();

    let mut fence_timing = match input.backend {
        #[cfg(target_os = "linux")]
        BarrierBackend::Syscall if input.device.is_some() => {
            let device = input.device.expect("coordinated syscall");
            let timing = device.commit(
                input,
                writeback_range_start,
                writeback_wait_after_context.writeback_completed_end_before_wait_bytes,
            )?;
            flush_sequence.mark_writeback_prepared()?;
            flush_sequence.mark_durability_fenced()?;
            let ns = |duration: Duration| duration.as_nanos().min(u128::from(u64::MAX)) as u64;
            PreparedBarrierFenceTiming {
                writeback_start_ns: ns(timing.write),
                writeback_wait_after_ns: ns(timing.wait),
                writeback_wait_ns: ns(timing.write.saturating_add(timing.wait)),
                durability_fence_ns: ns(timing.fence),
                ..PreparedBarrierFenceTiming::default()
            }
        }
        BarrierBackend::Syscall => apply_syscall_barrier(
            SyscallBarrierApply {
                #[cfg(target_os = "linux")]
                segment_key: input.segment_key,
                file,
                committed_end_bytes_target: input.committed_end_bytes_target,
                include_wait_after,
                writeback_range_start,
                #[cfg(target_os = "linux")]
                writeback_wait_after_context: &writeback_wait_after_context,
                phase_state: input.phase_state.map(Arc::as_ref),
                target_group_start_id: input.target_group_start_id,
                target_group_end_id: input.target_group_end_id,
            },
            &mut flush_sequence,
        )?,
        BarrierBackend::IoUring => {
            input.enter_phase(PREPARED_BARRIER_PHASE_WRITEBACK_WAIT);
            let started = RuntimeTimingStart::capture();
            apply_io_uring_barrier(
                input.segment_path,
                input.committed_end_bytes_target,
                include_wait_after,
                writeback_range_start,
                &mut flush_sequence,
            )?;
            PreparedBarrierFenceTiming {
                writeback_start_ns: 0,
                writeback_wait_after_ns: 0,
                #[cfg(target_os = "linux")]
                writeback_wait_after_invoked: writeback_wait_after_context.invoked,
                #[cfg(not(target_os = "linux"))]
                writeback_wait_after_invoked: 0,
                #[cfg(target_os = "linux")]
                writeback_wait_after_mode_code: writeback_wait_after_context.mode_code,
                #[cfg(not(target_os = "linux"))]
                writeback_wait_after_mode_code: 0,
                #[cfg(target_os = "linux")]
                writeback_wait_after_reason_code: writeback_wait_after_context.reason_code,
                #[cfg(not(target_os = "linux"))]
                writeback_wait_after_reason_code: BARRIER_WRITEBACK_WAIT_AFTER_REASON_NONE,
                #[cfg(target_os = "linux")]
                writeback_wait_after_range_start_bytes: writeback_wait_after_context
                    .range_start_bytes,
                #[cfg(not(target_os = "linux"))]
                writeback_wait_after_range_start_bytes: 0,
                #[cfg(target_os = "linux")]
                writeback_wait_after_range_len_bytes: writeback_wait_after_context.range_len_bytes,
                #[cfg(not(target_os = "linux"))]
                writeback_wait_after_range_len_bytes: 0,
                #[cfg(target_os = "linux")]
                writeback_wait_after_segment_header_bytes: writeback_wait_after_context
                    .segment_header_bytes,
                #[cfg(not(target_os = "linux"))]
                writeback_wait_after_segment_header_bytes: 0,
                #[cfg(target_os = "linux")]
                writeback_wait_after_commit_marker_bytes: writeback_wait_after_context
                    .commit_marker_bytes,
                #[cfg(not(target_os = "linux"))]
                writeback_wait_after_commit_marker_bytes: 0,
                #[cfg(target_os = "linux")]
                writeback_wait_after_sealed_data_bytes: writeback_wait_after_context
                    .sealed_data_bytes,
                #[cfg(not(target_os = "linux"))]
                writeback_wait_after_sealed_data_bytes: 0,
                #[cfg(target_os = "linux")]
                writeback_wait_after_repeated_bytes: writeback_wait_after_context
                    .repeated_wait_after_bytes,
                #[cfg(not(target_os = "linux"))]
                writeback_wait_after_repeated_bytes: 0,
                #[cfg(target_os = "linux")]
                writeback_cursor_bytes: writeback_wait_after_context.writeback_cursor_bytes,
                #[cfg(not(target_os = "linux"))]
                writeback_cursor_bytes: 0,
                #[cfg(target_os = "linux")]
                writeback_submitted_end_bytes: writeback_wait_after_context
                    .writeback_submitted_end_bytes,
                #[cfg(not(target_os = "linux"))]
                writeback_submitted_end_bytes: 0,
                #[cfg(target_os = "linux")]
                writeback_completed_end_before_wait_bytes: writeback_wait_after_context
                    .writeback_completed_end_before_wait_bytes,
                #[cfg(not(target_os = "linux"))]
                writeback_completed_end_before_wait_bytes: 0,
                #[cfg(target_os = "linux")]
                writeback_completed_end_after_wait_bytes: writeback_wait_after_context
                    .writeback_completed_end_after_wait_bytes,
                #[cfg(not(target_os = "linux"))]
                writeback_completed_end_after_wait_bytes: 0,
                #[cfg(target_os = "linux")]
                writeback_target_minus_completed_before_wait_bytes: writeback_wait_after_context
                    .target_minus_completed_before_wait_bytes,
                #[cfg(not(target_os = "linux"))]
                writeback_target_minus_completed_before_wait_bytes: 0,
                #[cfg(target_os = "linux")]
                writeback_sealed_data_wait_start_bytes: writeback_wait_after_context
                    .sealed_data_wait_start_bytes,
                #[cfg(not(target_os = "linux"))]
                writeback_sealed_data_wait_start_bytes: 0,
                #[cfg(target_os = "linux")]
                writeback_sealed_data_wait_end_bytes: writeback_wait_after_context
                    .sealed_data_wait_end_bytes,
                #[cfg(not(target_os = "linux"))]
                writeback_sealed_data_wait_end_bytes: 0,
                #[cfg(target_os = "linux")]
                writeback_sealed_data_wait_len_bytes: writeback_wait_after_context
                    .sealed_data_wait_len_bytes,
                #[cfg(not(target_os = "linux"))]
                writeback_sealed_data_wait_len_bytes: 0,
                #[cfg(target_os = "linux")]
                writeback_commit_marker_wait_start_bytes: writeback_wait_after_context
                    .commit_marker_wait_start_bytes,
                #[cfg(not(target_os = "linux"))]
                writeback_commit_marker_wait_start_bytes: 0,
                #[cfg(target_os = "linux")]
                writeback_commit_marker_wait_end_bytes: writeback_wait_after_context
                    .commit_marker_wait_end_bytes,
                #[cfg(not(target_os = "linux"))]
                writeback_commit_marker_wait_end_bytes: 0,
                #[cfg(target_os = "linux")]
                writeback_commit_marker_wait_len_bytes: writeback_wait_after_context
                    .commit_marker_wait_len_bytes,
                #[cfg(not(target_os = "linux"))]
                writeback_commit_marker_wait_len_bytes: 0,
                #[cfg(target_os = "linux")]
                writeback_segment_header_wait_start_bytes: writeback_wait_after_context
                    .segment_header_wait_start_bytes,
                #[cfg(not(target_os = "linux"))]
                writeback_segment_header_wait_start_bytes: 0,
                #[cfg(target_os = "linux")]
                writeback_segment_header_wait_end_bytes: writeback_wait_after_context
                    .segment_header_wait_end_bytes,
                #[cfg(not(target_os = "linux"))]
                writeback_segment_header_wait_end_bytes: 0,
                #[cfg(target_os = "linux")]
                writeback_segment_header_wait_len_bytes: writeback_wait_after_context
                    .segment_header_wait_len_bytes,
                #[cfg(not(target_os = "linux"))]
                writeback_segment_header_wait_len_bytes: 0,
                writeback_wait_ns: 0,
                writeback_lag_bytes_at_issue,
                durability_fence_ns: elapsed_ns(started),
            }
        }
    };
    fence_timing.writeback_lag_bytes_at_issue = writeback_lag_bytes_at_issue;
    #[cfg(target_os = "linux")]
    {
        fence_timing.writeback_wait_after_invoked = writeback_wait_after_context.invoked;
        fence_timing.writeback_wait_after_mode_code = writeback_wait_after_context.mode_code;
        fence_timing.writeback_wait_after_reason_code = writeback_wait_after_context.reason_code;
        fence_timing.writeback_wait_after_range_start_bytes =
            writeback_wait_after_context.range_start_bytes;
        fence_timing.writeback_wait_after_range_len_bytes =
            writeback_wait_after_context.range_len_bytes;
        fence_timing.writeback_wait_after_segment_header_bytes =
            writeback_wait_after_context.segment_header_bytes;
        fence_timing.writeback_wait_after_commit_marker_bytes =
            writeback_wait_after_context.commit_marker_bytes;
        fence_timing.writeback_wait_after_sealed_data_bytes =
            writeback_wait_after_context.sealed_data_bytes;
        fence_timing.writeback_wait_after_repeated_bytes =
            writeback_wait_after_context.repeated_wait_after_bytes;
        fence_timing.writeback_cursor_bytes = writeback_wait_after_context.writeback_cursor_bytes;
        fence_timing.writeback_submitted_end_bytes =
            writeback_wait_after_context.writeback_submitted_end_bytes;
        fence_timing.writeback_completed_end_before_wait_bytes =
            writeback_wait_after_context.writeback_completed_end_before_wait_bytes;
        fence_timing.writeback_completed_end_after_wait_bytes =
            writeback_wait_after_context.writeback_completed_end_after_wait_bytes;
        fence_timing.writeback_target_minus_completed_before_wait_bytes =
            writeback_wait_after_context.target_minus_completed_before_wait_bytes;
        fence_timing.writeback_sealed_data_wait_start_bytes =
            writeback_wait_after_context.sealed_data_wait_start_bytes;
        fence_timing.writeback_sealed_data_wait_end_bytes =
            writeback_wait_after_context.sealed_data_wait_end_bytes;
        fence_timing.writeback_sealed_data_wait_len_bytes =
            writeback_wait_after_context.sealed_data_wait_len_bytes;
        fence_timing.writeback_commit_marker_wait_start_bytes =
            writeback_wait_after_context.commit_marker_wait_start_bytes;
        fence_timing.writeback_commit_marker_wait_end_bytes =
            writeback_wait_after_context.commit_marker_wait_end_bytes;
        fence_timing.writeback_commit_marker_wait_len_bytes =
            writeback_wait_after_context.commit_marker_wait_len_bytes;
        fence_timing.writeback_segment_header_wait_start_bytes =
            writeback_wait_after_context.segment_header_wait_start_bytes;
        fence_timing.writeback_segment_header_wait_end_bytes =
            writeback_wait_after_context.segment_header_wait_end_bytes;
        fence_timing.writeback_segment_header_wait_len_bytes =
            writeback_wait_after_context.segment_header_wait_len_bytes;
        if include_wait_after {
            record_barrier_lane_writeback_completed_end(
                input.segment_key,
                input.committed_end_bytes_target,
            )?;
        }
    }
    flush_sequence.ensure_complete()?;
    clear_segment_header_writeback_dirty(input.segment_key)?;
    crate::failpoints::maybe_fail("CP-004")?;
    crate::failpoints::maybe_fail("CP-012")?;
    Ok(fence_timing)
}

fn open_barrier_segment_file(segment_path: &Path) -> Result<File> {
    OpenOptions::new()
        .read(true)
        .write(true)
        .open(segment_path)
        .map_err(|_| durability_hard_stop("barrier lane failed to open segment file"))
}

#[cfg(unix)]
fn write_all_at_positioned(
    file: &File,
    offset: u64,
    bytes: &[u8],
    error: &'static str,
) -> Result<()> {
    use std::os::unix::fs::FileExt;

    file.write_all_at(bytes, offset)
        .map_err(|_| durability_hard_stop(error))
}

#[cfg(windows)]
fn write_all_at_positioned(
    file: &File,
    mut offset: u64,
    mut bytes: &[u8],
    error: &'static str,
) -> Result<()> {
    use std::os::windows::fs::FileExt;

    while !bytes.is_empty() {
        let written = file
            .seek_write(bytes, offset)
            .map_err(|_| durability_hard_stop(error))?;
        if written == 0 {
            return Err(durability_hard_stop(error));
        }
        offset = offset.saturating_add(written as u64);
        bytes = &bytes[written..];
    }
    Ok(())
}

#[cfg(not(any(unix, windows)))]
fn write_all_at_positioned(
    file: &mut File,
    offset: u64,
    bytes: &[u8],
    error: &'static str,
) -> Result<()> {
    file.seek(SeekFrom::Start(offset))
        .map_err(|_| durability_hard_stop(error))?;
    file.write_all(bytes)
        .map_err(|_| durability_hard_stop(error))
}

fn apply_checkpoint_snapshot_encoding(
    marker_bytes: &mut [u8; COMMIT_MARKER_SLOT_BYTES],
    encoding: CheckpointSnapshotEncoding,
    snapshot_bytes: &[u8],
) -> Result<()> {
    if encoding.checkpoint_entry_bytes != DCS_COMMIT_MARKER_ENTRY_BYTES {
        return Err(DcqError::InvalidFormat(
            "checkpoint_entry_bytes",
            "must be 320 for DCS",
        ));
    }
    if encoding.checkpoint_snapshot_len
        != (encoding.checkpoint_entry_count as usize)
            .saturating_mul(DCS_COMMIT_MARKER_ENTRY_BYTES as usize)
    {
        return Err(DcqError::InvalidFormat(
            "checkpoint_snapshot_len",
            "must equal checkpoint_entry_count * checkpoint_entry_bytes",
        ));
    }
    if encoding.checkpoint_snapshot_len > DCS_MAX_CHECKPOINT_SNAPSHOT_BYTES {
        return Err(DcqError::TooLong {
            field: "checkpoint_snapshot",
            len: encoding.checkpoint_snapshot_len,
            max: DCS_MAX_CHECKPOINT_SNAPSHOT_BYTES,
        });
    }
    if snapshot_bytes.len() < encoding.checkpoint_snapshot_len {
        return Err(DcqError::InvalidFormat(
            "checkpoint_snapshot",
            "encoded snapshot bytes shorter than declared snapshot length",
        ));
    }
    marker_bytes[COMMIT_MARKER_HEADER_LEN as usize..].fill(0);
    marker_bytes[48..52].copy_from_slice(&encoding.checkpoint_entry_bytes.to_le_bytes());
    marker_bytes[52..56].copy_from_slice(&encoding.checkpoint_entry_count.to_le_bytes());
    marker_bytes[56..60].copy_from_slice(&(encoding.checkpoint_snapshot_len as u32).to_le_bytes());
    marker_bytes[60..64].fill(0);
    marker_bytes[COMMIT_MARKER_HEADER_LEN as usize
        ..COMMIT_MARKER_HEADER_LEN as usize + encoding.checkpoint_snapshot_len]
        .copy_from_slice(&snapshot_bytes[..encoding.checkpoint_snapshot_len]);
    Ok(())
}

fn close_barrier_segment_file(file: File) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::fd::IntoRawFd;

        close_barrier_segment_fd(file.into_raw_fd())
    }

    #[cfg(not(unix))]
    {
        drop(file);
        Ok(())
    }
}

#[cfg(unix)]
fn close_barrier_segment_fd(fd: std::os::fd::RawFd) -> Result<()> {
    nix::unistd::close(fd).map_err(|_| durability_hard_stop(BARRIER_HARD_STOP_SEGMENT_CLOSE))
}

#[cfg(target_os = "linux")]
#[allow(unsafe_code)]
fn apply_io_uring_barrier(
    segment_path: &Path,
    committed_end_bytes_target: u64,
    include_wait_after: bool,
    writeback_range_start: u64,
    flush_sequence: &mut BarrierFlushSequence,
) -> Result<()> {
    let storage_key = io_uring_storage_key(segment_path)?;
    let completion =
        IO_URING_BARRIER_REGISTRY.with(|registry| -> Result<IoUringBarrierCompletion> {
            let mut registry = registry.borrow_mut();
            if !registry.contains_key(&storage_key) {
                let state = IoUringBarrierState::new(segment_path)?;
                registry.insert(storage_key.clone(), state);
            }
            let state = registry.get_mut(&storage_key).ok_or(DcqError::HardStop(
                "io_uring barrier state missing after init",
            ))?;
            state.ensure_active_segment(segment_path)?;
            state.submit_barrier(
                committed_end_bytes_target,
                include_wait_after,
                writeback_range_start,
            )
        })?;
    if !completion.saw_write {
        return Err(DcqError::HardStop(
            "io_uring barrier missing writeback completion CQE",
        ));
    }
    flush_sequence.mark_writeback_prepared()?;
    if !completion.saw_fsync {
        return Err(DcqError::HardStop(
            "io_uring barrier missing fsync completion CQE",
        ));
    }
    flush_sequence.mark_durability_fenced()?;
    Ok(())
}

fn apply_syscall_barrier(
    input: SyscallBarrierApply<'_>,
    flush_sequence: &mut BarrierFlushSequence,
) -> Result<PreparedBarrierFenceTiming> {
    let mut timing = PreparedBarrierFenceTiming::default();
    #[cfg(target_os = "linux")]
    {
        input.enter_phase(PREPARED_BARRIER_PHASE_WRITEBACK_WAIT);
        let writeback_timing = apply_sync_file_range_phase_timed(
            input.file,
            input.committed_end_bytes_target,
            input.include_wait_after,
            input.writeback_range_start,
            input.writeback_wait_after_context,
        )?;
        timing.writeback_start_ns = writeback_timing.writeback_start_ns;
        timing.writeback_wait_after_ns = writeback_timing.writeback_wait_after_ns;
        timing.writeback_wait_ns = writeback_timing.writeback_wait_ns();
    }
    #[cfg(not(target_os = "linux"))]
    let _ = (input.include_wait_after, input.writeback_range_start);
    #[cfg(all(not(target_os = "linux"), not(windows)))]
    let _ = (
        input.committed_end_bytes_target,
        input.include_wait_after,
        input.writeback_range_start,
    );
    flush_sequence.mark_writeback_prepared()?;
    input.enter_phase(PREPARED_BARRIER_PHASE_DURABILITY_FENCE);
    #[cfg(windows)]
    {
        let started = RuntimeTimingStart::capture();
        crate::windows_fs::durability_fence_flush_view_and_file(
            input.file,
            input.committed_end_bytes_target,
        )?;
        timing.durability_fence_ns = elapsed_ns(started);
    }
    #[cfg(not(windows))]
    {
        #[cfg(target_os = "linux")]
        let _fence_inflight_guard = enter_barrier_fence_inflight(input.segment_key)?;
        let started = RuntimeTimingStart::capture();
        input
            .file
            .sync_data()
            .map_err(|_| durability_hard_stop("durability fence fdatasync/fsync failed"))?;
        timing.durability_fence_ns = elapsed_ns(started);
    }
    flush_sequence.mark_durability_fenced()?;
    Ok(timing)
}
