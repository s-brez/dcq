#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BarrierCheckpointSnapshotPolicy {
    AllowMarkerSnapshotFallback,
    RequireRegisteredTailerStates,
}

#[cold]
#[inline(never)]
fn missing_registered_checkpoint_state_hard_stop() -> DcqError {
    DcqError::HardStop(
        "barrier requires registered runtime tailer checkpoint states before marker publication",
    )
}

/// Write one commit marker slot and execute durability barrier.
pub fn apply_barrier(
    segment_path: &Path,
    operation: &BarrierOperation,
    progress: &CommitProgress,
) -> Result<()> {
    apply_barrier_with_required_tailer_ids_internal(
        segment_path,
        operation,
        progress,
        &REQUIRED_TAILER_IDS_V1,
        BarrierCheckpointSnapshotPolicy::AllowMarkerSnapshotFallback,
    )
}

/// Diagnostic timings for one prepared CommitMarker barrier.
///
/// These timings are emitted by benchmark/proof harnesses only. They do not
/// relax the durability boundary: commit progress is still published only after
/// the configured durability fence completes.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PreparedBarrierTiming {
    /// Time spent writing the CommitMarker slot, including CRC-last publish.
    pub marker_write_ns: u64,
    /// Time spent issuing the writeback-start hint before the durability fence.
    pub writeback_start_ns: u64,
    /// Time spent waiting for writeback completion before the durability fence.
    pub writeback_wait_after_ns: u64,
    /// Whether the pre-fence `SYNC_FILE_RANGE_WAIT_AFTER`/equivalent wait ran.
    pub writeback_wait_after_invoked: u64,
    /// `0` for cumulative baseline WAIT_AFTER, `1` for incremental catch-up,
    /// `2` for proactive writeback conveyor with catch-up, `3` for
    /// conveyor fail-closed, `4` for zero-lag sealed-data skip, `5`
    /// for fence-isolated conveyor, and `6` for preconditioned single-flight.
    pub writeback_wait_after_mode_code: u64,
    /// Bitmask describing which byte classes the wait covered.
    pub writeback_wait_after_reason_code: u64,
    /// Start offset of the range covered by the wait-after phase.
    pub writeback_wait_after_range_start_bytes: u64,
    /// Total byte length covered by the wait-after phase.
    pub writeback_wait_after_range_len_bytes: u64,
    /// SegmentHeader bytes covered by the wait-after phase.
    pub writeback_wait_after_segment_header_bytes: u64,
    /// CommitMarker bytes covered by the wait-after phase.
    pub writeback_wait_after_commit_marker_bytes: u64,
    /// Sealed data bytes covered by the wait-after phase.
    pub writeback_wait_after_sealed_data_bytes: u64,
    /// Sealed data bytes waited again despite prior barrier-lane coverage.
    pub writeback_wait_after_repeated_bytes: u64,
    /// Barrier-lane writeback cursor before catch-up.
    pub writeback_cursor_bytes: u64,
    /// Writeback submitted end for this barrier catch-up.
    pub writeback_submitted_end_bytes: u64,
    /// Completed writeback end before the wait-after phase.
    pub writeback_completed_end_before_wait_bytes: u64,
    /// Completed writeback end after the wait-after phase.
    pub writeback_completed_end_after_wait_bytes: u64,
    /// Target bytes not covered by the completed cursor before wait-after.
    pub writeback_target_minus_completed_before_wait_bytes: u64,
    /// Start offset of the sealed-data WAIT_AFTER range.
    pub writeback_sealed_data_wait_start_bytes: u64,
    /// End offset of the sealed-data WAIT_AFTER range.
    pub writeback_sealed_data_wait_end_bytes: u64,
    /// Byte length of the sealed-data WAIT_AFTER range.
    pub writeback_sealed_data_wait_len_bytes: u64,
    /// Start offset of the CommitMarker WAIT_AFTER range.
    pub writeback_commit_marker_wait_start_bytes: u64,
    /// End offset of the CommitMarker WAIT_AFTER range.
    pub writeback_commit_marker_wait_end_bytes: u64,
    /// Byte length of the CommitMarker WAIT_AFTER range.
    pub writeback_commit_marker_wait_len_bytes: u64,
    /// Start offset of the SegmentHeader WAIT_AFTER range.
    pub writeback_segment_header_wait_start_bytes: u64,
    /// End offset of the SegmentHeader WAIT_AFTER range.
    pub writeback_segment_header_wait_end_bytes: u64,
    /// Byte length of the SegmentHeader WAIT_AFTER range.
    pub writeback_segment_header_wait_len_bytes: u64,
    /// Time spent in the writeback-visible/wait phase before the durability fence.
    pub writeback_wait_ns: u64,
    /// Bytes still ahead of the observed writeback completed-end cursor immediately before
    /// the durability fence was issued.
    pub writeback_lag_bytes_at_issue: u64,
    /// Time spent in the durability fence (`fdatasync`/`fsync` or equivalent).
    pub durability_fence_ns: u64,
    /// Time spent publishing internal committed progress after the fence returns.
    pub progress_publish_ns: u64,
    /// End-to-end barrier worker time for this request.
    pub total_ns: u64,
    /// Number of consecutive commit groups covered by the durability fence.
    pub groups_covered_by_fence: u64,
    /// Number of other COMMIT requests attached to the same durability fence.
    pub coalesced_waiter_count: u64,
    /// Number of times this fence target was extended to cover a later COMMIT.
    pub target_extended_count: u64,
    /// Number of redundant durability fences avoided for this request because
    /// another CommitMarker-covered fence made the range durable.
    pub redundant_fence_avoided_count: u64,
    /// First group covered by the durability fence that made this request durable.
    pub target_group_start_id: u64,
    /// Last group covered by the durability fence that made this request durable.
    pub target_group_end_id: u64,
}

pub(crate) struct PreparedBarrierSegmentFile {
    _pin: CommitMarkerPin,
    segment_path: PathBuf,
    segment_key: SegmentGenerationKey,
    #[cfg(target_os = "linux")]
    device: Option<device_registration::SegmentBinding>,
    file: File,
}

impl PreparedBarrierSegmentFile {
    pub(crate) fn is_registered(&self) -> bool {
        #[cfg(target_os = "linux")]
        {
            self.device.is_some()
        }
        #[cfg(not(target_os = "linux"))]
        {
            false
        }
    }

    pub(crate) fn open(segment_path: &Path) -> Result<Self> {
        // Derive generation and lock ownership from the same opened file.
        let mut file = open_barrier_segment_file(segment_path)?;
        let mut bytes = [0; SEGMENT_HEADER_BYTES];
        file.read_exact(&mut bytes)
            .map_err(|_| durability_hard_stop("barrier segment header read failed"))?;
        let (segment_key, _) =
            segment_key_from_header(segment_path, &crate::SegmentHeader::from_bytes(&bytes)?);
        let pin = lock_and_validate_marker_pages(&file, segment_path)?;
        #[cfg(target_os = "linux")]
        let device = device_registration::SegmentBinding::open(segment_path, &file, &segment_key)?;
        Ok(Self {
            _pin: pin,
            #[cfg(target_os = "linux")]
            device,
            segment_path: segment_path.to_path_buf(),
            segment_key,
            file,
        })
    }

    #[cfg(test)]
    pub(crate) fn apply_with_marker_checkpoint_snapshot_timed(
        &mut self,
        operation: &PreparedBarrierOperation,
        progress: &CommitProgress,
    ) -> Result<PreparedBarrierTiming> {
        self.apply_with_marker_checkpoint_snapshot_timed_with_phase(operation, progress, None, None)
    }

    pub(crate) fn apply_with_marker_checkpoint_snapshot_timed_with_phase(
        &mut self,
        operation: &PreparedBarrierOperation,
        progress: &CommitProgress,
        phase_state: Option<&Arc<PreparedBarrierPhaseState>>,
        window: Option<BarrierSubmissionWindow>,
    ) -> Result<PreparedBarrierTiming> {
        let marker_bytes_without_crc = prepared_marker_slot_without_crc(operation);
        apply_prepared_barrier_slot_with_file_timed(
            &mut self.file,
            PreparedBarrierSlotApply {
                segment_path: &self.segment_path,
                segment_key: &self.segment_key,
                #[cfg(target_os = "linux")]
                device: self.device.as_ref(),
                window,
                backend: operation.backend,
                committed_group_id: operation.committed_group_id,
                target_group_start_id: operation.committed_group_id,
                target_group_end_id: operation.committed_group_id,
                committed_end_bytes_target: operation.committed_end_bytes,
                writeback_coverage: runtime_prepared_barrier_writeback_coverage(),
                marker_bytes: &marker_bytes_without_crc,
                progress,
                phase_state,
            },
        )
    }

    #[cfg(test)]
    #[allow(dead_code)]
    pub(crate) fn apply_many_with_marker_checkpoint_snapshot_timed_into(
        &mut self,
        operations: &[PreparedBarrierOperation],
        progress: &CommitProgress,
        timings: &mut Vec<PreparedBarrierTiming>,
    ) -> Result<()> {
        self.apply_many_with_marker_checkpoint_snapshot_timed_into_with_phase(
            operations, progress, timings, None, None,
        )
    }

    pub(crate) fn apply_many_with_marker_checkpoint_snapshot_timed_into_with_phase(
        &mut self,
        operations: &[PreparedBarrierOperation],
        progress: &CommitProgress,
        timings: &mut Vec<PreparedBarrierTiming>,
        phase_state: Option<&Arc<PreparedBarrierPhaseState>>,
        window: Option<BarrierSubmissionWindow>,
    ) -> Result<()> {
        timings.clear();
        let Some(first) = operations.first().copied() else {
            return Err(DcqError::HardStop(
                "coalesced runtime barrier batch must be non-empty",
            ));
        };
        if timings.capacity() < operations.len() {
            return Err(DcqError::ResourceExhausted(
                "runtime barrier timing scratch capacity exhausted",
            ));
        }
        if operations.len() == 1 {
            timings.push(self.apply_with_marker_checkpoint_snapshot_timed_with_phase(
                &first,
                progress,
                phase_state,
                window,
            )?);
            return Ok(());
        }

        let backend = first.backend;
        let mut previous_group_id = first.committed_group_id;
        let mut previous_end_bytes = first.committed_end_bytes;
        for operation in operations.iter().copied().skip(1) {
            if operation.backend != backend {
                return Err(DcqError::HardStop(
                    "coalesced runtime barriers must use the same backend",
                ));
            }
            if operation.committed_group_id != previous_group_id.saturating_add(1) {
                return Err(DcqError::HardStop(
                    "coalesced runtime barriers must be consecutive",
                ));
            }
            if operation.committed_end_bytes < previous_end_bytes {
                return Err(DcqError::HardStop(
                    "coalesced runtime barrier committed_end regressed",
                ));
            }
            previous_group_id = operation.committed_group_id;
            previous_end_bytes = operation.committed_end_bytes;
        }

        let last = operations
            .last()
            .copied()
            .expect("non-empty barrier operation batch");
        let batch_started = RuntimeTimingStart::capture();
        let last_marker_bytes_without_crc = prepared_marker_slot_without_crc(&last);
        let last_apply = PreparedBarrierSlotApply {
            segment_path: &self.segment_path,
            segment_key: &self.segment_key,
            #[cfg(target_os = "linux")]
            device: self.device.as_ref(),
            window,
            backend: last.backend,
            committed_group_id: last.committed_group_id,
            target_group_start_id: first.committed_group_id,
            target_group_end_id: last.committed_group_id,
            committed_end_bytes_target: last.committed_end_bytes,
            writeback_coverage: runtime_prepared_barrier_writeback_coverage(),
            marker_bytes: &last_marker_bytes_without_crc,
            progress,
            phase_state,
        };
        last_apply.enter_phase(PREPARED_BARRIER_PHASE_MARKER_PRECONDITION);
        let prevalidated_writeback_completed_end =
            validate_commit_marker_publication_precondition(&last_apply)?;
        last_apply.enter_phase(PREPARED_BARRIER_PHASE_MARKER_WRITE);
        let marker_started = RuntimeTimingStart::capture();
        write_prepared_barrier_marker_with_file(&mut self.file, &last_apply)?;
        let marker_write_ns = elapsed_ns(marker_started);
        let fence_timing = apply_prepared_barrier_durability_fence_with_file_timed(
            &mut self.file,
            &last_apply,
            prevalidated_writeback_completed_end,
        )?;
        last_apply.enter_phase(PREPARED_BARRIER_PHASE_PROGRESS_PUBLISH);
        let progress_publish_started = RuntimeTimingStart::capture();
        // The durable last CommitMarker covers the validated contiguous prefix.
        progress.publish_release(last.committed_group_id, last.committed_end_bytes);
        let progress_publish_ns = elapsed_ns(progress_publish_started);
        let total_ns = elapsed_ns(batch_started);
        let groups_covered_by_fence = operations.len() as u64;
        let coalesced_waiter_count = groups_covered_by_fence.saturating_sub(1);
        for operation in operations.iter().copied() {
            let is_leader = operation.committed_group_id == last.committed_group_id;
            timings.push(PreparedBarrierTiming {
                marker_write_ns: if is_leader { marker_write_ns } else { 0 },
                writeback_start_ns: fence_timing.writeback_start_ns,
                writeback_wait_after_ns: fence_timing.writeback_wait_after_ns,
                writeback_wait_after_invoked: fence_timing.writeback_wait_after_invoked,
                writeback_wait_after_mode_code: fence_timing.writeback_wait_after_mode_code,
                writeback_wait_after_reason_code: fence_timing.writeback_wait_after_reason_code,
                writeback_wait_after_range_start_bytes: fence_timing
                    .writeback_wait_after_range_start_bytes,
                writeback_wait_after_range_len_bytes: fence_timing
                    .writeback_wait_after_range_len_bytes,
                writeback_wait_after_segment_header_bytes: fence_timing
                    .writeback_wait_after_segment_header_bytes,
                writeback_wait_after_commit_marker_bytes: fence_timing
                    .writeback_wait_after_commit_marker_bytes,
                writeback_wait_after_sealed_data_bytes: fence_timing
                    .writeback_wait_after_sealed_data_bytes,
                writeback_wait_after_repeated_bytes: fence_timing
                    .writeback_wait_after_repeated_bytes,
                writeback_cursor_bytes: fence_timing.writeback_cursor_bytes,
                writeback_submitted_end_bytes: fence_timing.writeback_submitted_end_bytes,
                writeback_completed_end_before_wait_bytes: fence_timing
                    .writeback_completed_end_before_wait_bytes,
                writeback_completed_end_after_wait_bytes: fence_timing
                    .writeback_completed_end_after_wait_bytes,
                writeback_target_minus_completed_before_wait_bytes: fence_timing
                    .writeback_target_minus_completed_before_wait_bytes,
                writeback_sealed_data_wait_start_bytes: fence_timing
                    .writeback_sealed_data_wait_start_bytes,
                writeback_sealed_data_wait_end_bytes: fence_timing
                    .writeback_sealed_data_wait_end_bytes,
                writeback_sealed_data_wait_len_bytes: fence_timing
                    .writeback_sealed_data_wait_len_bytes,
                writeback_commit_marker_wait_start_bytes: fence_timing
                    .writeback_commit_marker_wait_start_bytes,
                writeback_commit_marker_wait_end_bytes: fence_timing
                    .writeback_commit_marker_wait_end_bytes,
                writeback_commit_marker_wait_len_bytes: fence_timing
                    .writeback_commit_marker_wait_len_bytes,
                writeback_segment_header_wait_start_bytes: fence_timing
                    .writeback_segment_header_wait_start_bytes,
                writeback_segment_header_wait_end_bytes: fence_timing
                    .writeback_segment_header_wait_end_bytes,
                writeback_segment_header_wait_len_bytes: fence_timing
                    .writeback_segment_header_wait_len_bytes,
                writeback_wait_ns: fence_timing.writeback_wait_ns,
                writeback_lag_bytes_at_issue: fence_timing.writeback_lag_bytes_at_issue,
                durability_fence_ns: fence_timing.durability_fence_ns,
                progress_publish_ns: if is_leader { progress_publish_ns } else { 0 },
                total_ns,
                groups_covered_by_fence,
                coalesced_waiter_count,
                target_extended_count: if is_leader { coalesced_waiter_count } else { 0 },
                redundant_fence_avoided_count: u64::from(!is_leader),
                target_group_start_id: first.committed_group_id,
                target_group_end_id: last.committed_group_id,
            });
        }
        Ok(())
    }
}

fn prepared_marker_slot_without_crc(
    operation: &PreparedBarrierOperation,
) -> [u8; COMMIT_MARKER_SLOT_BYTES] {
    let mut out = [0u8; COMMIT_MARKER_SLOT_BYTES];
    out[0..4].copy_from_slice(&DCS_COMMIT_MARKER_MAGIC.to_le_bytes());
    out[4..6].copy_from_slice(&DCS_COMMIT_MARKER_VERSION.to_le_bytes());
    out[6..8].copy_from_slice(&COMMIT_MARKER_HEADER_LEN.to_le_bytes());
    out[8..16].copy_from_slice(&operation.committed_group_id.to_le_bytes());
    out[16..24].copy_from_slice(&operation.committed_end_bytes.to_le_bytes());
    out[24..32].copy_from_slice(&operation.committed_candidate_seq.to_le_bytes());
    out[32..40].copy_from_slice(&operation.committed_replay_seq_next.to_le_bytes());
    out[40..44].copy_from_slice(&operation.last_unit_crc32c.to_le_bytes());
    out[48..52].copy_from_slice(&DCS_COMMIT_MARKER_ENTRY_BYTES.to_le_bytes());
    out[52..56].copy_from_slice(&2u32.to_le_bytes());
    out[56..60].copy_from_slice(&(PREPARED_BARRIER_CHECKPOINT_SNAPSHOT_BYTES as u32).to_le_bytes());
    out[COMMIT_MARKER_HEADER_LEN as usize
        ..COMMIT_MARKER_HEADER_LEN as usize + PREPARED_BARRIER_CHECKPOINT_SNAPSHOT_BYTES]
        .copy_from_slice(&operation.checkpoint_snapshot);
    out
}

/// Write one commit marker slot and execute durability barrier, requiring
/// registered in-process tailer checkpoint state publication.
pub fn apply_barrier_with_registered_tailer_states(
    segment_path: &Path,
    operation: &BarrierOperation,
    progress: &CommitProgress,
) -> Result<()> {
    apply_barrier_with_required_tailer_ids_internal(
        segment_path,
        operation,
        progress,
        &REQUIRED_TAILER_IDS_V1,
        BarrierCheckpointSnapshotPolicy::RequireRegisteredTailerStates,
    )
}

/// Write one commit marker slot and execute durability barrier with
/// profile-required committed tailer IDs.
pub fn apply_barrier_with_required_tailer_ids(
    segment_path: &Path,
    operation: &BarrierOperation,
    progress: &CommitProgress,
    profile_required_tailer_ids: &[u32],
) -> Result<()> {
    apply_barrier_with_required_tailer_ids_internal(
        segment_path,
        operation,
        progress,
        profile_required_tailer_ids,
        BarrierCheckpointSnapshotPolicy::AllowMarkerSnapshotFallback,
    )
}

fn apply_barrier_with_required_tailer_ids_internal(
    segment_path: &Path,
    operation: &BarrierOperation,
    progress: &CommitProgress,
    profile_required_tailer_ids: &[u32],
    checkpoint_snapshot_policy: BarrierCheckpointSnapshotPolicy,
) -> Result<()> {
    enforce_certified_backend_lock(operation.backend)?;
    let marker = &operation.marker;
    let mut snapshot_out = [0u8; DCS_MAX_CHECKPOINT_SNAPSHOT_BYTES];
    let snapshot_encoding = match checkpoint_snapshot_policy {
        BarrierCheckpointSnapshotPolicy::AllowMarkerSnapshotFallback
        | BarrierCheckpointSnapshotPolicy::RequireRegisteredTailerStates => {
            let snapshot_encoding =
                snapshot_tailer_checkpoint_snapshot_bytes_with_required_tailer_ids(
                    segment_path,
                    marker.committed_end_bytes,
                    profile_required_tailer_ids,
                    &mut snapshot_out,
                )?;
            if snapshot_encoding.is_none() {
                match checkpoint_snapshot_policy {
                    BarrierCheckpointSnapshotPolicy::AllowMarkerSnapshotFallback => {
                        if profile_required_tailer_ids == REQUIRED_TAILER_IDS_V1.as_slice() {
                            validate_marker_checkpoint_snapshot(marker)?;
                        } else {
                            validate_marker_checkpoint_snapshot_with_required_tailer_ids(
                                marker,
                                profile_required_tailer_ids,
                            )?;
                        }
                    }
                    BarrierCheckpointSnapshotPolicy::RequireRegisteredTailerStates => {
                        return Err(missing_registered_checkpoint_state_hard_stop());
                    }
                }
            }
            snapshot_encoding
        }
    };

    let mut marker_bytes = marker.to_bytes_without_marker_crc()?;
    if let Some(encoding) = snapshot_encoding {
        apply_checkpoint_snapshot_encoding(&mut marker_bytes, encoding, &snapshot_out)?;
    }
    apply_prepared_barrier_slot_internal(
        segment_path,
        operation.backend,
        marker.committed_group_id,
        marker.committed_end_bytes,
        BarrierWritebackCoverage::ObservedRegistry,
        &marker_bytes,
        progress,
    )
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BarrierWritebackCoverage {
    ObservedRegistry,
    CatchUpOnBarrierLane,
    ConveyorCatchUp,
    ConveyorFailClosed,
}

fn runtime_prepared_barrier_writeback_coverage() -> BarrierWritebackCoverage {
    match runtime_barrier_wait_after_mode() {
        BarrierWaitAfterMode::Conveyor | BarrierWaitAfterMode::FenceIsolatedConveyor => {
            BarrierWritebackCoverage::ConveyorCatchUp
        }
        BarrierWaitAfterMode::ConveyorFailClosed
        | BarrierWaitAfterMode::PreconditionedSingleFlight => {
            BarrierWritebackCoverage::ConveyorFailClosed
        }
        BarrierWaitAfterMode::Baseline
        | BarrierWaitAfterMode::Incremental
        | BarrierWaitAfterMode::ZeroLagSkip => BarrierWritebackCoverage::CatchUpOnBarrierLane,
    }
}

fn apply_prepared_barrier_slot_internal(
    segment_path: &Path,
    backend: BarrierBackend,
    committed_group_id: u64,
    committed_end_bytes_target: u64,
    writeback_coverage: BarrierWritebackCoverage,
    marker_bytes: &[u8; COMMIT_MARKER_SLOT_BYTES],
    progress: &CommitProgress,
) -> Result<()> {
    let mut segment = PreparedBarrierSegmentFile::open(segment_path)?;
    if segment.is_registered() {
        return Err(DcqError::HardStop(
            "registered partition requires its running barrier worker",
        ));
    }
    apply_prepared_barrier_slot_with_file(
        &mut segment.file,
        PreparedBarrierSlotApply {
            segment_path,
            segment_key: &segment.segment_key,
            #[cfg(target_os = "linux")]
            device: None,
            window: None,
            backend,
            committed_group_id,
            target_group_start_id: committed_group_id,
            target_group_end_id: committed_group_id,
            committed_end_bytes_target,
            writeback_coverage,
            marker_bytes,
            progress,
            phase_state: None,
        },
    )?;
    close_barrier_segment_file(segment.file)?;
    Ok(())
}

struct PreparedBarrierSlotApply<'a> {
    segment_path: &'a Path,
    segment_key: &'a SegmentGenerationKey,
    backend: BarrierBackend,
    committed_group_id: u64,
    target_group_start_id: u64,
    target_group_end_id: u64,
    committed_end_bytes_target: u64,
    writeback_coverage: BarrierWritebackCoverage,
    marker_bytes: &'a [u8; COMMIT_MARKER_SLOT_BYTES],
    progress: &'a CommitProgress,
    phase_state: Option<&'a Arc<PreparedBarrierPhaseState>>,
    #[cfg(target_os = "linux")]
    device: Option<&'a device_registration::SegmentBinding>,
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    window: Option<BarrierSubmissionWindow>,
}

impl PreparedBarrierSlotApply<'_> {
    #[inline(always)]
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

fn apply_prepared_barrier_slot_with_file(
    file: &mut File,
    input: PreparedBarrierSlotApply<'_>,
) -> Result<()> {
    apply_prepared_barrier_slot_with_file_timed(file, input).map(|_| ())
}

fn apply_prepared_barrier_slot_with_file_timed(
    file: &mut File,
    input: PreparedBarrierSlotApply<'_>,
) -> Result<PreparedBarrierTiming> {
    let total_started = RuntimeTimingStart::capture();
    input.enter_phase(PREPARED_BARRIER_PHASE_MARKER_PRECONDITION);
    let prevalidated_writeback_completed_end =
        validate_commit_marker_publication_precondition(&input)?;
    input.enter_phase(PREPARED_BARRIER_PHASE_MARKER_WRITE);
    let marker_started = total_started;
    write_prepared_barrier_marker_with_file(file, &input)?;
    let marker_write_ns = elapsed_ns(marker_started);
    let fence_timing = apply_prepared_barrier_durability_fence_with_file_timed(
        file,
        &input,
        prevalidated_writeback_completed_end,
    )?;
    input.enter_phase(PREPARED_BARRIER_PHASE_PROGRESS_PUBLISH);
    let progress_publish_started = RuntimeTimingStart::capture();
    input
        .progress
        .publish_release(input.committed_group_id, input.committed_end_bytes_target);
    let progress_publish_ns = elapsed_ns(progress_publish_started);
    Ok(PreparedBarrierTiming {
        marker_write_ns,
        writeback_start_ns: fence_timing.writeback_start_ns,
        writeback_wait_after_ns: fence_timing.writeback_wait_after_ns,
        writeback_wait_after_invoked: fence_timing.writeback_wait_after_invoked,
        writeback_wait_after_mode_code: fence_timing.writeback_wait_after_mode_code,
        writeback_wait_after_reason_code: fence_timing.writeback_wait_after_reason_code,
        writeback_wait_after_range_start_bytes: fence_timing.writeback_wait_after_range_start_bytes,
        writeback_wait_after_range_len_bytes: fence_timing.writeback_wait_after_range_len_bytes,
        writeback_wait_after_segment_header_bytes: fence_timing
            .writeback_wait_after_segment_header_bytes,
        writeback_wait_after_commit_marker_bytes: fence_timing
            .writeback_wait_after_commit_marker_bytes,
        writeback_wait_after_sealed_data_bytes: fence_timing.writeback_wait_after_sealed_data_bytes,
        writeback_wait_after_repeated_bytes: fence_timing.writeback_wait_after_repeated_bytes,
        writeback_cursor_bytes: fence_timing.writeback_cursor_bytes,
        writeback_submitted_end_bytes: fence_timing.writeback_submitted_end_bytes,
        writeback_completed_end_before_wait_bytes: fence_timing
            .writeback_completed_end_before_wait_bytes,
        writeback_completed_end_after_wait_bytes: fence_timing
            .writeback_completed_end_after_wait_bytes,
        writeback_target_minus_completed_before_wait_bytes: fence_timing
            .writeback_target_minus_completed_before_wait_bytes,
        writeback_sealed_data_wait_start_bytes: fence_timing.writeback_sealed_data_wait_start_bytes,
        writeback_sealed_data_wait_end_bytes: fence_timing.writeback_sealed_data_wait_end_bytes,
        writeback_sealed_data_wait_len_bytes: fence_timing.writeback_sealed_data_wait_len_bytes,
        writeback_commit_marker_wait_start_bytes: fence_timing
            .writeback_commit_marker_wait_start_bytes,
        writeback_commit_marker_wait_end_bytes: fence_timing.writeback_commit_marker_wait_end_bytes,
        writeback_commit_marker_wait_len_bytes: fence_timing.writeback_commit_marker_wait_len_bytes,
        writeback_segment_header_wait_start_bytes: fence_timing
            .writeback_segment_header_wait_start_bytes,
        writeback_segment_header_wait_end_bytes: fence_timing
            .writeback_segment_header_wait_end_bytes,
        writeback_segment_header_wait_len_bytes: fence_timing
            .writeback_segment_header_wait_len_bytes,
        writeback_wait_ns: fence_timing.writeback_wait_ns,
        writeback_lag_bytes_at_issue: fence_timing.writeback_lag_bytes_at_issue,
        durability_fence_ns: fence_timing.durability_fence_ns,
        progress_publish_ns,
        total_ns: elapsed_ns(total_started),
        groups_covered_by_fence: 1,
        coalesced_waiter_count: 0,
        target_extended_count: 0,
        redundant_fence_avoided_count: 0,
        target_group_start_id: input.committed_group_id,
        target_group_end_id: input.committed_group_id,
    })
}

#[cfg(target_os = "linux")]
fn validate_commit_marker_publication_precondition(
    input: &PreparedBarrierSlotApply<'_>,
) -> Result<Option<u64>> {
    if let Some(device) = input.device {
        device.verify_marker(input)?;
    }
    if input.device.is_some()
        && (input.backend != BarrierBackend::Syscall || input.window.is_none())
    {
        return Err(DcqError::HardStop(
            "registered block queue requires a bounded syscall barrier",
        ));
    }
    let observed_writeback_completed_end = match input.writeback_coverage {
        BarrierWritebackCoverage::ObservedRegistry => {
            Some(observed_writeback_completed_end(input.segment_key)?)
        }
        BarrierWritebackCoverage::ConveyorFailClosed => Some(
            observed_writeback_completed_end_or_initial(input.segment_key)?,
        ),
        BarrierWritebackCoverage::CatchUpOnBarrierLane
        | BarrierWritebackCoverage::ConveyorCatchUp => None,
    };
    let Some(observed_writeback_completed_end) = observed_writeback_completed_end else {
        return Ok(None);
    };
    if observed_writeback_completed_end < input.committed_end_bytes_target {
        return Err(DcqError::HardStop(
            "writeback_completed_end below committed_end_bytes_target before CommitMarker publication",
        ));
    }
    Ok(Some(observed_writeback_completed_end))
}

#[cfg(not(target_os = "linux"))]
fn validate_commit_marker_publication_precondition(
    _input: &PreparedBarrierSlotApply<'_>,
) -> Result<Option<u64>> {
    Ok(None)
}

impl CommitProgress {
    // A batch publishes only its final marker. A torn update of the most
    // recent slot can strand an acknowledged prefix. At DATA_START the
    // recovery floor is empty even if the first marker is interrupted.
    pub(crate) fn replaces_durable_marker(&self, target_group: u64) -> bool {
        let (group, end) = self.snapshot_acquire();
        end > DATA_START as u64 && (target_group & 1) == (group & 1)
    }
}

fn write_prepared_barrier_marker_with_file(
    file: &mut File,
    input: &PreparedBarrierSlotApply<'_>,
) -> Result<()> {
    enforce_certified_backend_lock(input.backend)?;
    validate_mmap_write_policy(MmapWritePolicyInput {
        msync_used: false,
        durability_boundary_is_sync_only: true,
        committed_mapping_fault_observed: false,
    })?;

    if input
        .progress
        .replaces_durable_marker(input.committed_group_id)
    {
        return Err(DcqError::HardStop(
            "CommitMarker target would overwrite the last durable prefix",
        ));
    }
    let slot_offset = SEGMENT_HEADER_BYTES as u64
        + ((input.committed_group_id & 1) * COMMIT_MARKER_SLOT_BYTES as u64);
    let marker_region_before = if marker_dirty_self_test_required(input.segment_key) {
        Some(read_commit_marker_region(file)?)
    } else {
        None
    };
    crate::failpoints::maybe_fail("CP-018")?;

    // CRC-last commit marker publication: write all bytes except marker_crc32c,
    // then write marker_crc32c last.
    write_all_at_positioned(
        file,
        slot_offset,
        &input.marker_bytes[..COMMIT_MARKER_CRC32C_OFFSET],
        "CommitMarker payload write failed",
    )?;
    write_all_at_positioned(
        file,
        slot_offset + COMMIT_MARKER_CRC32C_OFFSET as u64 + 4,
        &input.marker_bytes[COMMIT_MARKER_CRC32C_OFFSET + 4..],
        "CommitMarker suffix write failed",
    )?;
    crate::failpoints::maybe_fail("CP-011")?;
    crate::failpoints::maybe_fail("CP-001")?;
    let marker_crc = CommitMarker::marker_crc32c(input.marker_bytes)?;
    write_all_at_positioned(
        file,
        slot_offset + COMMIT_MARKER_CRC32C_OFFSET as u64,
        &marker_crc.to_le_bytes(),
        "CommitMarker CRC write failed",
    )?;
    crate::failpoints::maybe_fail("CP-002")?;
    crate::failpoints::maybe_fail("CP-014")?;
    if let Some(before) = marker_region_before {
        let after = read_commit_marker_region(file)?;
        validate_marker_pages_dirtied(marker_pages_dirtied(&before, &after))?;
        mark_marker_dirty_self_test_done(input.segment_key);
    }

    // Marker fields + CRC are in place before durability barrier.
    fence(Ordering::Release);
    crate::failpoints::maybe_fail("CP-003")?;
    Ok(())
}
