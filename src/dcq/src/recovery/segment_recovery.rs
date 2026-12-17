/// Select best valid marker with fallback to older slot on validation failure.
pub fn select_valid_commit_marker(
    slot0: &CommitMarker,
    slot1: &CommitMarker,
    validator: impl Fn(&CommitMarker) -> bool,
) -> CommitMarker {
    let (newer, older) = if slot0.committed_group_id >= slot1.committed_group_id {
        (slot0, slot1)
    } else {
        (slot1, slot0)
    };
    if validator(newer) {
        return newer.clone();
    }
    if validator(older) {
        return older.clone();
    }
    CommitMarker::empty()
}

/// Durable terminal of a pruned raw segment after its record region was reclaimed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PrunedRawTerminal {
    /// Exclusive raw sequence at the original sealed boundary.
    pub raw_seq_next: u64,
    /// Commit group that published the retained marker.
    pub committed_group_id: u64,
}

/// Validate a pruned raw segment's retained footer and raw-terminal checkpoint.
pub fn inspect_pruned_raw_terminal(
    path: &Path,
    header: &SegmentHeader,
) -> Result<Option<PrunedRawTerminal>> {
    if header.dcq_kind != DcqKind::Raw || header.segment_state != SegmentState::Pruned {
        return Err(DcqError::FailClosed("expected a pruned raw segment"));
    }
    let footer = crate::lifecycle::read_retained_segment_footer(path, header)?;
    retained_raw_terminal(path, &footer)
}

fn retained_raw_terminal(
    path: &Path,
    footer: &crate::layout::SegmentFooter,
) -> Result<Option<PrunedRawTerminal>> {
    let terminal = raw_terminal_at_seal(path, footer)?;
    if terminal.is_none() && footer.record_count != 0 {
        return Err(DcqError::FailClosed(
            "pruned raw terminal does not cover the sealed extent",
        ));
    }
    Ok(terminal)
}

// A registered tailer can lag the marker. Live records remain scannable,
// but an older checkpoint cannot stand in for reclaimed records.
fn raw_terminal_at_seal(
    path: &Path,
    footer: &crate::layout::SegmentFooter,
) -> Result<Option<PrunedRawTerminal>> {
    use crate::checkpoint::{
        decode_checkpoint_snapshot, validate_marker_checkpoint_snapshot_with_required_tailer_ids,
    };

    if footer.record_count == 0 {
        if footer.bytes_committed != DATA_START as u64 {
            return Err(DcqError::FailClosed(
                "empty raw footer covers nonempty data",
            ));
        }
        return Ok(None);
    }
    let marker = newest_parseable_commit_marker(path)?.ok_or(DcqError::FailClosed(
        "pruned raw segment has no retained commit marker",
    ))?;
    if marker.committed_end_bytes != footer.bytes_committed {
        return Err(DcqError::FailClosed(
            "pruned raw marker differs from the retained footer",
        ));
    }
    validate_marker_checkpoint_snapshot_with_required_tailer_ids(&marker, &REQUIRED_TAILER_IDS_V1)?;
    let checkpoint = decode_checkpoint_snapshot(&marker.checkpoint_snapshot)?
        .into_iter()
        .filter(|entry| entry.tailer_id == TAILER_ID_RAW_TERMINAL)
        .max_by_key(|entry| (entry.epoch, entry.seq))
        .ok_or(DcqError::FailClosed(
            "pruned raw segment has no terminal checkpoint",
        ))?;
    let raw_seq_next = decode_raw_terminal_checkpoint_payload(&checkpoint.payload).ok_or(
        DcqError::FailClosed("invalid pruned raw terminal checkpoint"),
    )?;
    if checkpoint.end_bytes_at_emit != marker.committed_end_bytes
        || checkpoint.seq != marker.committed_group_id
        || raw_seq_next < footer.record_count
    {
        return Ok(None);
    }
    Ok(Some(PrunedRawTerminal {
        raw_seq_next,
        committed_group_id: marker.committed_group_id,
    }))
}

#[cfg(test)]
mod pruned_raw_tests {
    use super::*;
    use crate::checkpoint::{
        encode_checkpoint_snapshot, encode_publisher_checkpoint_payload,
        encode_raw_terminal_checkpoint_payload,
    };

    #[test]
    fn inspect_pruned_raw_terminal_validates_retained_checkpoint_without_writing() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("seg.000000000000");
        let end = DATA_START as u64 + 4096;
        let header = SegmentHeader::new(crate::SegmentHeaderInput {
            dcq_kind: DcqKind::Raw,
            file_id: 0,
            segment_gen: 0,
            segment_state: SegmentState::Pruned,
            created_ns: 1,
            capacity_bytes: end + 4096,
            committed_end_bytes: end,
            identity: crate::DcqIdentity::new("node-a", "md.EXAMPLE.market", "market", "norm")?,
        })?;
        let checkpoint = |tailer_id, payload| CheckpointEntry {
            tailer_id,
            flags: 0,
            epoch: 1,
            seq: 3,
            end_bytes_at_emit: end,
            payload,
        };
        let mut marker = CommitMarker::empty();
        marker.committed_group_id = 3;
        marker.committed_end_bytes = end;
        marker.checkpoint_entry_count = 2;
        marker.checkpoint_snapshot = encode_checkpoint_snapshot(&[
            checkpoint(
                TAILER_ID_PUBLISHER,
                encode_publisher_checkpoint_payload(0, 0).to_vec(),
            ),
            checkpoint(
                TAILER_ID_RAW_TERMINAL,
                encode_raw_terminal_checkpoint_payload(17).to_vec(),
            ),
        ])?;
        let footer = crate::SegmentFooter {
            segment_id: header.segment_id,
            record_count: 5,
            data_record_count: 0,
            bytes_committed: end,
            candidate_seq_max: u64::MAX,
        };
        let mut file = File::create(&path)?;
        file.set_len(header.capacity_bytes)?;
        file.write_all(&header.to_bytes())?;
        let marker_offset =
            crate::SEGMENT_HEADER_BYTES + marker.slot_index() * COMMIT_MARKER_SLOT_BYTES;
        file.seek(SeekFrom::Start(marker_offset as u64))?;
        file.write_all(&marker.to_bytes()?)?;
        file.seek(SeekFrom::Start(end))?;
        file.write_all(&footer.to_bytes()?)?;
        file.sync_all()?;
        let original = std::fs::read(&path)?;
        assert_eq!(
            inspect_pruned_raw_terminal(&path, &header)?,
            Some(PrunedRawTerminal {
                raw_seq_next: 17,
                committed_group_id: 3
            })
        );
        assert_eq!(std::fs::read(&path)?, original);
        file.seek(SeekFrom::Start(marker_offset as u64))?;
        file.write_all(&[0])?;
        let corrupt = std::fs::read(&path)?;
        assert!(inspect_pruned_raw_terminal(&path, &header).is_err());
        assert_eq!(std::fs::read(&path)?, corrupt);
        Ok(())
    }
}

/// Recover committed boundary from one segment file.
pub fn recover_segment(segment_path: &Path) -> Result<RecoveryScanResult> {
    recover_segment_with_config_and_required_tailer_ids(
        segment_path,
        RecoveryScanConfig::default(),
        &REQUIRED_TAILER_IDS_V1,
    )
}

fn check_recovery_segment_ids(ordered: &[crate::lifecycle::SegmentInventoryEntry]) -> Result<()> {
    let mut previous_segment_id: Option<u64> = None;
    for entry in ordered {
        if let Some(previous) = previous_segment_id {
            let previous_file_component = extract_file_id(previous);
            let current_file_component = extract_file_id(entry.segment_id);
            if current_file_component > previous_file_component.saturating_add(1) {
                return Err(DcqError::HardStop(
                    "unexpected gap in segment_id sequence during recovery enumeration",
                ));
            }
        }
        previous_segment_id = Some(entry.segment_id);
    }

    Ok(())
}

fn recovery_terminal(state: SegmentState) -> bool {
    matches!(
        state,
        SegmentState::Pruned | SegmentState::InvalidatedGap | SegmentState::CorruptChecksum
    )
}

/// Enumerate raw recovery inputs under the caller's existing close deadline.
/// Terminal segments prove file continuity but never supply reclaimed records.
/// This grants no committed boundary. Inspect each retained segment before replay.
pub fn scan_raw_recovery_segments_until(
    partition_dir: &Path,
    deadline: impl Into<RecoveryScanLimit>,
) -> Result<Vec<crate::lifecycle::SegmentInventoryEntry>> {
    let deadline = deadline.into();
    let mut entries =
        crate::lifecycle::scan_partition_segments_with_limit(partition_dir, Some(&deadline))?;
    check_recovery_segment_ids(&entries)?;
    entries.retain(|entry| !recovery_terminal(entry.segment_state));
    if !entries.is_empty()
        && crate::segment::partition_key_from_partition_dir(partition_dir)?.dcq_kind != DcqKind::Raw
    {
        return Err(DcqError::FailClosed("expected raw replay inventory"));
    }
    check_scan_limit(Some(&deadline))?;
    Ok(entries)
}

/// Outcomes for one bounded raw replay turn.
pub enum RawReplayStep {
    /// This segment still needs inspection.
    Pending,
    /// Reclamation evidence proves this generation precedes the requested gap.
    BeforeGap,
    /// A complete validated segment for the ordered gap check.
    Inspected(Box<PartitionRecoverySegmentResult>),
}

// The durable disposition already covers the excluded prefix. Neither a
// footer alone nor a changed physical generation grants an exclusion.
fn before_raw_gap(
    entry: &crate::lifecycle::SegmentInventoryEntry,
    file: &mut File,
    floor: u64,
    limit: &RecoveryScanLimit,
) -> Result<bool> {
    use crate::segment::{partition_key_from_partition_dir, validate_header_partition_path};
    let header = crate::lifecycle::read_cold_header_with_limit(&entry.path, Some(limit))?;
    if matches!(
        header.segment_state,
        SegmentState::Sealed | SegmentState::Pruned
    ) && crate::lifecycle::mutation::read_locked_segment_header(file)? != header
    {
        return Err(DcqError::FailClosed(
            "raw replay identity differs under the segment lock",
        ));
    }
    if header.dcq_kind != DcqKind::Raw
        || header.file_id != entry.file_id
        || header.segment_id != entry.segment_id
        || header.segment_gen != entry.segment_gen
        || header.created_ns != entry.created_ns
    {
        return Err(DcqError::FailClosed(
            "raw replay generation changed under mutation lock",
        ));
    }
    let parent = entry
        .path
        .parent()
        .ok_or(DcqError::FailClosed("raw partition missing"))?;
    validate_header_partition_path(
        &header,
        &partition_key_from_partition_dir(parent)?,
        &entry.path,
    )?;
    if header.segment_state == SegmentState::Pruned {
        if !matches!(
            entry.segment_state,
            SegmentState::Sealed
                | SegmentState::Sealing
                | SegmentState::Active
                | SegmentState::Prepared
        ) {
            return Err(DcqError::FailClosed("unexpected pruned generation"));
        }
        if inspect_pruned_raw_terminal(&entry.path, &header)?
            .is_some_and(|terminal| terminal.raw_seq_next > floor)
        {
            return Err(DcqError::FailClosed(
                "pruned segment overlaps the pending raw gap",
            ));
        }
        return Ok(true);
    }
    if header.segment_state != SegmentState::Sealed || floor == 0 {
        return Ok(false);
    }
    if !entry.is_validated_sealed() {
        return Ok(false);
    }
    let footer = crate::lifecycle::read_retained_segment_footer(&entry.path, &header)?;
    let Some(terminal) = raw_terminal_at_seal(&entry.path, &footer)? else {
        return Ok(footer.record_count == 0);
    };
    if terminal.raw_seq_next > floor {
        return Ok(false);
    }
    sealed_raw_range_matches(file, &footer, terminal)
}

// Check the evidence that will survive reclamation against both endpoints.
// The caller separately proves disposition eligibility.
pub(crate) fn validate_raw_terminal_before_prune(
    path: &Path,
    file: &mut File,
    footer: &crate::layout::SegmentFooter,
) -> Result<()> {
    if let Some(terminal) = retained_raw_terminal(path, footer)? {
        if !sealed_raw_range_matches(file, footer, terminal)? {
            return Err(DcqError::FailClosed(
                "raw replay floor disagrees with sealed range",
            ));
        }
    }
    Ok(())
}

fn sealed_raw_range_matches(
    file: &mut File,
    footer: &crate::layout::SegmentFooter,
    terminal: PrunedRawTerminal,
) -> Result<bool> {
    file.seek(SeekFrom::Start(DATA_START as u64))?;
    let mut bytes = [0; BLOCK_HEADER_BYTES];
    file.read_exact(&mut bytes)?;
    let first = BlockHeader::from_bytes(&bytes)?;
    let first_end = DATA_START as u64 + u64::from(first.block_bytes_total);
    if first.record_kind != RecordKind::RawCapture
        || first.record_count == 0
        || u64::from(first.record_count) > footer.record_count
        || first_end > footer.bytes_committed
        || first.record_seq_start.checked_add(footer.record_count) != Some(terminal.raw_seq_next)
    {
        return Ok(false);
    }
    if first_end == footer.bytes_committed {
        return Ok(u64::from(first.record_count) == footer.record_count
            && first.group_id == terminal.committed_group_id);
    }

    // Check the other endpoint independently. The footer count and
    // checkpoint can agree with each other while dropping a final block.
    file.seek(SeekFrom::Start(
        footer.bytes_committed - BLOCK_FOOTER_BYTES as u64,
    ))?;
    let mut trailer = [0; BLOCK_FOOTER_BYTES];
    file.read_exact(&mut trailer)?;
    let last_footer = BlockFooter::from_bytes(&trailer)?;
    let size = u64::from(last_footer.block_bytes_total_copy);
    if size < (BLOCK_HEADER_BYTES + BLOCK_FOOTER_BYTES) as u64
        || size > footer.bytes_committed - first_end
        || u64::from(first.record_count) + u64::from(last_footer.record_count_copy)
            > footer.record_count
    {
        return Ok(false);
    }
    file.seek(SeekFrom::Start(footer.bytes_committed - size))?;
    file.read_exact(&mut bytes)?;
    let last = BlockHeader::from_bytes(&bytes)?;
    Ok(last.record_kind == RecordKind::RawCapture
        && last.record_count != 0
        && last.block_bytes_total == last_footer.block_bytes_total_copy
        && last.record_count == last_footer.record_count_copy
        && last.group_id == terminal.committed_group_id
        && last
            .record_seq_start
            .checked_add(u64::from(last.record_count))
            == Some(terminal.raw_seq_next))
}

/// One read-only raw inspection. Each turn yields after at most eight
/// sequential blocks or the first block crossing 256 KiB. Selecting the
/// marker can additionally validate one referenced block per slot.
pub struct RawReplayInspection {
    entry: crate::lifecycle::SegmentInventoryEntry,
    config: RecoveryScanConfig,
    scan: Option<SegmentScan>,
    floor: u64,
    busy_until: Option<Instant>,
    finished: bool,
}

impl RawReplayInspection {
    /// Start from an existing validated inventory. No open file is shared
    /// between independent inspections.
    pub fn new(
        entry: crate::lifecycle::SegmentInventoryEntry,
        config: RecoveryScanConfig,
        floor: u64,
    ) -> Self {
        Self {
            entry,
            config,
            scan: None,
            floor,
            busy_until: None,
            finished: false,
        }
    }

    /// Yield on a bounded scan slice or a forward lifecycle transition.
    /// The caller supplies its remaining cut on every turn. Success and
    /// failure both consume this inspection.
    pub fn step(&mut self, limit: RecoveryScanLimit) -> Result<RawReplayStep> {
        if std::mem::replace(&mut self.finished, true) {
            return Err(DcqError::FailClosed("raw inspection already concluded"));
        }
        check_scan_limit(Some(&limit))?;
        if self.busy_until.is_some_and(|until| Instant::now() < until) {
            self.finished = false;
            return Ok(RawReplayStep::Pending);
        }
        let Some(mut file) = crate::lifecycle::mutation::try_lock_segment_file(&self.entry.path)?
        else {
            self.busy_until = Instant::now().checked_add(std::time::Duration::from_millis(1));
            self.finished = false;
            return Ok(RawReplayStep::Pending);
        };
        self.busy_until = None;
        if before_raw_gap(&self.entry, &mut file, self.floor, &limit)? {
            check_scan_limit(Some(&limit))?;
            return Ok(RawReplayStep::BeforeGap);
        }
        let mut scan = match self.scan.take() {
            Some(scan) => scan,
            None => {
                self.entry.refresh_raw_replay_state(&limit)?;
                let scan = SegmentScan::start(
                    &self.entry.path,
                    self.config,
                    &REQUIRED_TAILER_IDS_V1,
                    CorruptionStatePolicy::ReadOnly,
                    RecoveryCursorInput::Initial,
                    Some(limit.clone()),
                )?;
                if scan.header.dcq_kind != DcqKind::Raw
                    || scan.header.segment_id != self.entry.segment_id
                    || scan.header.segment_gen != self.entry.segment_gen
                    || scan.header.created_ns != self.entry.created_ns
                {
                    return Err(DcqError::FailClosed(
                        "raw generation changed during marker selection",
                    ));
                }
                scan
            }
        };
        scan.reader.deadline = Some(limit.clone());
        let Some(tail) = scan.advance(&self.entry.path, 8, 256 * 1024)? else {
            self.scan = Some(scan);
            self.finished = false;
            return Ok(RawReplayStep::Pending);
        };
        let result = scan.finish(&self.entry.path, tail)?.result;
        if self.entry.refresh_raw_replay_state(&limit)? {
            self.finished = false;
            return Ok(RawReplayStep::Pending);
        }
        Ok(RawReplayStep::Inspected(Box::new(
            PartitionRecoverySegmentResult {
                segment_id: self.entry.segment_id,
                segment_path: self.entry.path.clone(),
                result,
            },
        )))
    }
}

/// Recover all live segment files in one partition directory in segment-id order.
///
/// Startup enumeration includes durable terminal segments when checking
/// file-id continuity, but their retired data regions are not recovery inputs.
/// Enumeration fails closed on unexpected file-id gaps.
pub fn recover_partition(
    partition_dir: &Path,
    config: RecoveryScanConfig,
) -> Result<Vec<PartitionRecoverySegmentResult>> {
    recover_partition_with_required_tailer_ids(partition_dir, config, &REQUIRED_TAILER_IDS_V1)
}

/// Recover all segment files in one partition directory in segment-id order
/// with profile-required committed tailer IDs.
pub fn recover_partition_with_required_tailer_ids(
    partition_dir: &Path,
    config: RecoveryScanConfig,
    profile_required_tailer_ids: &[u32],
) -> Result<Vec<PartitionRecoverySegmentResult>> {
    recover_partition_for_startup(partition_dir, config, profile_required_tailer_ids)
        .map(|(segments, _)| segments)
}

pub(crate) enum PartitionHead {
    Raw(u64),
    Candidate(crate::runtime::RuntimeDurabilityState),
    Other,
}

pub(crate) fn recover_partition_for_startup(
    partition_dir: &Path,
    config: RecoveryScanConfig,
    profile_required_tailer_ids: &[u32],
) -> Result<(Vec<PartitionRecoverySegmentResult>, PartitionHead)> {
    let ordered = scan_partition_segments(partition_dir)?;
    check_recovery_segment_ids(&ordered)?;

    if let Some(first) = ordered.first() {
        if read_segment_header(&first.path)?.dcq_kind == DcqKind::Candidate {
            return candidate_partition::recover_candidate_partition_for_startup(
                partition_dir,
                &ordered,
                config,
                profile_required_tailer_ids,
            )
            .map(|(segments, head)| (segments, PartitionHead::Candidate(head)));
        }
    }

    let mut out = Vec::with_capacity(ordered.len());
    let mut raw_ranges = Vec::new();
    for entry in ordered {
        if recovery_terminal(entry.segment_state) {
            continue;
        }
        let result = recover_segment_with_config_and_required_tailer_ids(
            &entry.path,
            config,
            profile_required_tailer_ids,
        )?;
        if let Some(range) = &result.raw_record_range {
            raw_ranges.push((entry.created_ns, range.clone()));
        }
        out.push(PartitionRecoverySegmentResult {
            segment_id: entry.segment_id,
            segment_path: entry.path,
            result,
        });
    }
    // Physical IDs can be recycled. Check live generations in creation order
    // without changing enumeration order or assuming a zero retained floor.
    raw_ranges.sort_unstable_by_key(|(created_ns, _)| *created_ns);
    for pair in raw_ranges.windows(2) {
        if pair[0].0 == pair[1].0 || pair[0].1.end != pair[1].1.start {
            return Err(DcqError::HardStop(
                "raw recovery requires unambiguous contiguous generations",
            ));
        }
    }
    let head = raw_ranges
        .last()
        .map_or(PartitionHead::Other, |(_, range)| {
            PartitionHead::Raw(range.end)
        });
    Ok((out, head))
}

/// Recover committed boundary using explicit bounded scan configuration.
pub fn recover_segment_with_config(
    segment_path: &Path,
    config: RecoveryScanConfig,
) -> Result<RecoveryScanResult> {
    recover_segment_with_config_and_required_tailer_ids(
        segment_path,
        config,
        &REQUIRED_TAILER_IDS_V1,
    )
}

/// Recover one segment using a validated partition-global cursor floor.
pub fn recover_segment_with_config_and_cursor_floor(
    segment_path: &Path,
    config: RecoveryScanConfig,
    cursor_floor: RecoveryCursorFloor,
) -> Result<RecoveryScanResult> {
    recover_segment_with_config_and_required_tailer_ids_inner(
        segment_path,
        config,
        &REQUIRED_TAILER_IDS_V1,
        CorruptionStatePolicy::Persist,
        RecoveryCursorInput::Exact(cursor_floor.validate()?),
        None,
    )
    .map(|outcome| outcome.result)
}

/// Recover committed boundary using explicit bounded scan configuration with
/// profile-required committed tailer IDs.
pub fn recover_segment_with_config_and_required_tailer_ids(
    segment_path: &Path,
    config: RecoveryScanConfig,
    profile_required_tailer_ids: &[u32],
) -> Result<RecoveryScanResult> {
    recover_segment_with_config_and_required_tailer_ids_inner(
        segment_path,
        config,
        profile_required_tailer_ids,
        CorruptionStatePolicy::Persist,
        RecoveryCursorInput::Initial,
        None,
    )
    .map(|outcome| outcome.result)
}

/// Inspect committed segment truth without mutating segment state.
///
/// This performs the same bounded marker, committed-region, checkpoint, replay,
/// footer, and tail validation as startup recovery, but corruption remains a
/// returned hard-stop instead of publishing `CORRUPT_CHECKSUM`.
pub fn inspect_segment_read_only_with_config(
    segment_path: &Path,
    config: RecoveryScanConfig,
) -> Result<RecoveryScanResult> {
    inspect_segment_read_only(segment_path, config, None)
}

/// Inspect a segment read-only, checking the deadline at each scanned block.
pub fn inspect_segment_read_only_until(
    segment_path: &Path,
    config: RecoveryScanConfig,
    deadline: impl Into<RecoveryScanLimit>,
) -> Result<RecoveryScanResult> {
    inspect_segment_read_only(segment_path, config, Some(deadline.into()))
}

fn inspect_segment_read_only(
    segment_path: &Path,
    config: RecoveryScanConfig,
    deadline: Option<RecoveryScanLimit>,
) -> Result<RecoveryScanResult> {
    recover_segment_with_config_and_required_tailer_ids_inner(
        segment_path,
        config,
        &REQUIRED_TAILER_IDS_V1,
        CorruptionStatePolicy::ReadOnly,
        RecoveryCursorInput::Initial,
        deadline,
    )
    .map(|outcome| outcome.result)
}

/// Inspect one segment using a validated partition-global cursor floor without
/// mutating segment lifecycle state.
pub fn inspect_segment_read_only_with_config_and_cursor_floor(
    segment_path: &Path,
    config: RecoveryScanConfig,
    cursor_floor: RecoveryCursorFloor,
) -> Result<RecoveryScanResult> {
    recover_segment_with_config_and_required_tailer_ids_inner(
        segment_path,
        config,
        &REQUIRED_TAILER_IDS_V1,
        CorruptionStatePolicy::ReadOnly,
        RecoveryCursorInput::Exact(cursor_floor.validate()?),
        None,
    )
    .map(|outcome| outcome.result)
}

/// Inspect the first candidate segment in an exact retained island after its
/// predecessor evidence has been compacted.
///
/// The candidate start and replay terminal come from the authoritative durable
/// replay-candidate index. The missing replay start is derived from the first
/// CRC-validated admission record in this segment, then the ordinary strict
/// recovery scan validates the complete segment and terminal cursors.
pub fn inspect_segment_read_only_with_config_and_retained_horizon(
    segment_path: &Path,
    config: RecoveryScanConfig,
    committed_candidate_seq: u64,
    committed_replay_seq_end: u64,
) -> Result<(RecoveryCursorFloor, RecoveryScanResult)> {
    let outcome = recover_segment_with_config_and_required_tailer_ids_inner(
        segment_path,
        config,
        &REQUIRED_TAILER_IDS_V1,
        CorruptionStatePolicy::ReadOnly,
        RecoveryCursorInput::RetainedHorizon {
            committed_candidate_seq,
            committed_replay_seq_end,
        },
        None,
    )?;
    let cursor_floor = outcome.cursor_floor.ok_or(DcqError::HardStop(
        "retained horizon recovery did not resolve a cursor floor",
    ))?;
    Ok((cursor_floor, outcome.result))
}

fn recover_segment_with_config_and_required_tailer_ids_inner(
    segment_path: &Path,
    config: RecoveryScanConfig,
    profile_required_tailer_ids: &[u32],
    corruption_state_policy: CorruptionStatePolicy,
    cursor_input: RecoveryCursorInput,
    deadline: Option<RecoveryScanLimit>,
) -> Result<RecoveryScanOutcome> {
    let mut scan = SegmentScan::start(
        segment_path,
        config,
        profile_required_tailer_ids,
        corruption_state_policy,
        cursor_input,
        deadline,
    )?;
    let tail = scan
        .advance(segment_path, usize::MAX, u64::MAX)?
        .ok_or(DcqError::FailClosed(
            "full segment inspection stopped early",
        ))?;
    scan.finish(segment_path, tail)
}

// Startup and cooperative post-commit replay must pick the same marker and
// perform identical validation. Keep only owned scan state across turns.
struct SegmentScan {
    config: RecoveryScanConfig,
    header: SegmentHeader,
    marker: CommitMarker,
    reader: RecoveryScanReader,
    backend: ResolvedScanBackend,
    committed_hints_degraded: bool,
    startup_scan_pipeline: ResolvedStartupScanPipeline,
    cursor_floor: Option<RecoveryCursorFloor>,
    corruption_state_policy: CorruptionStatePolicy,
    required_tailer_ids: Vec<u32>,
    allowed_tailer_ids: Vec<u32>,
    committed: CommittedScanResult,
    scratch: Vec<u8>,
    tail: Option<CheckedPrefix>,
}

struct CheckedPrefix {
    scan: TailScan,
    replay_truth: ReplayTruth,
    replay_audit: RecoveryAuditTrace,
    checkpoint_snapshot_entries: Vec<CheckpointEntry>,
    tail_hints_degraded: bool,
}

impl SegmentScan {
    fn start(
        segment_path: &Path,
        config: RecoveryScanConfig,
        profile_required_tailer_ids: &[u32],
        corruption_state_policy: CorruptionStatePolicy,
        cursor_input: RecoveryCursorInput,
        deadline: Option<RecoveryScanLimit>,
    ) -> Result<Self> {
        check_scan_limit(deadline.as_ref())?;
        crate::failpoints::maybe_fail("CP-016")?;
        let config = config.validate()?;
        let startup_scan_pipeline = resolve_startup_scan_pipeline(config)?;
        let required_tailer_ids =
            resolve_required_checkpoint_tailer_ids(profile_required_tailer_ids)?;
        let allowed_tailer_ids =
            resolve_allowed_checkpoint_tailer_ids(profile_required_tailer_ids)?;
        let mut backend = resolve_scan_backend(config.scan_io_backend);

        let header = read_segment_header(segment_path)?;
        let markers = read_commit_marker_slots(segment_path)?;
        let mut scan_reader = RecoveryScanReader::open(segment_path, backend.effective, deadline)?;
        if backend.effective == RecoveryScanIoBackend::MmapPrefault
            && scan_reader.mmap_setup_failed()
        {
            backend.fallback_reason = Some("mmap_setup_failed_positioned_read_fallback");
        }
        let slot0_referenced_block_valid = validate_marker_slot_referenced_block(
            &mut scan_reader,
            &header,
            &markers.slot0,
            markers.slot0_parse_ok,
            config.block_bytes_total_max,
        )
        .map_err(|err| {
            persist_corrupt_state_on_hard_stop(segment_path, &header, err, corruption_state_policy)
        })?;
        let slot1_referenced_block_valid = validate_marker_slot_referenced_block(
            &mut scan_reader,
            &header,
            &markers.slot1,
            markers.slot1_parse_ok,
            config.block_bytes_total_max,
        )
        .map_err(|err| {
            persist_corrupt_state_on_hard_stop(segment_path, &header, err, corruption_state_policy)
        })?;
        let selected_marker =
            select_valid_commit_marker(&markers.slot0, &markers.slot1, |marker| {
                if std::ptr::eq(marker, &markers.slot0) {
                    slot0_referenced_block_valid
                } else if std::ptr::eq(marker, &markers.slot1) {
                    slot1_referenced_block_valid
                } else {
                    false
                }
            });
        let cursor_floor = match cursor_input {
            RecoveryCursorInput::Initial => None,
            RecoveryCursorInput::Exact(cursor_floor) => Some(cursor_floor),
            RecoveryCursorInput::RetainedHorizon {
                committed_candidate_seq,
                committed_replay_seq_end,
            } => Some(
                infer_retained_horizon_cursor_floor(
                    &mut scan_reader,
                    &header,
                    selected_marker.committed_end_bytes,
                    config.block_bytes_total_max,
                    committed_candidate_seq,
                    committed_replay_seq_end,
                )
                .map_err(|err| {
                    persist_corrupt_state_on_hard_stop(
                        segment_path,
                        &header,
                        err,
                        corruption_state_policy,
                    )
                })?,
            ),
        };

        let committed_hints_degraded = match backend.effective {
            RecoveryScanIoBackend::MmapPrefault => issue_scan_read_hints(
                scan_reader.hint_file(),
                DATA_START as u64,
                selected_marker.committed_end_bytes,
                config.page_size,
                ScanHintMode::SequentialOnly,
            ),
            RecoveryScanIoBackend::Pread => false,
            RecoveryScanIoBackend::PreadDontcache => issue_scan_read_hints(
                scan_reader.hint_file(),
                DATA_START as u64,
                selected_marker.committed_end_bytes,
                config.page_size,
                ScanHintMode::SequentialAndNoReuse,
            ),
        };
        if backend.effective == RecoveryScanIoBackend::PreadDontcache && committed_hints_degraded {
            backend.effective = RecoveryScanIoBackend::MmapPrefault;
            backend.fallback_reason = Some("hint_unsupported_fallback");
            scan_reader.switch_backend(backend.effective);
        }
        if selected_marker.committed_end_bytes < DATA_START as u64
            || selected_marker.committed_end_bytes > header.capacity_bytes
        {
            return Err(DcqError::HardStop(
                "committed boundary outside segment capacity",
            ));
        }
        Ok(Self {
            config,
            header,
            marker: selected_marker,
            reader: scan_reader,
            backend,
            committed_hints_degraded,
            startup_scan_pipeline,
            cursor_floor,
            corruption_state_policy,
            required_tailer_ids,
            allowed_tailer_ids,
            committed: CommittedScanResult {
                validated_end: DATA_START as u64,
                committed_candidate_seq: cursor_floor
                    .map(|floor| floor.committed_candidate_seq)
                    .unwrap_or_default(),
                ..Default::default()
            },
            scratch: Vec::new(),
            tail: None,
        })
    }

    fn advance(
        &mut self,
        segment_path: &Path,
        max_blocks: usize,
        max_bytes: u64,
    ) -> Result<Option<TailScanOutcome>> {
        self.reader.check_deadline()?;
        let mut remaining = max_bytes;
        for _ in 0..max_blocks {
            if self.committed.validated_end < self.marker.committed_end_bytes {
                let before = self.committed.validated_end;
                self.inspect_committed_block().map_err(|err| {
                    persist_corrupt_state_on_hard_stop(
                        segment_path,
                        &self.header,
                        err,
                        self.corruption_state_policy,
                    )
                })?;
                remaining = remaining.saturating_sub(self.committed.validated_end - before);
            } else {
                if self.tail.is_none() {
                    self.tail = Some(self.start_tail(segment_path)?);
                }
                let scan = &mut self
                    .tail
                    .as_mut()
                    .ok_or(DcqError::FailClosed("tail scan missing"))?
                    .scan;
                let before = scan.offset;
                if let Some(outcome) = scan.inspect_block(
                    &mut self.reader,
                    self.config.block_bytes_total_max,
                    self.startup_scan_pipeline,
                    &mut self.scratch,
                )? {
                    return Ok(Some(outcome));
                }
                remaining = remaining.saturating_sub(scan.offset - before);
            }
            if remaining == 0 {
                break;
            }
        }
        self.reader.check_deadline()?;
        Ok(None)
    }

    fn start_tail(&mut self, segment_path: &Path) -> Result<CheckedPrefix> {
        let Self {
            header,
            marker: selected_marker,
            reader: scan_reader,
            backend,
            committed: committed_scan,
            required_tailer_ids,
            allowed_tailer_ids,
            ..
        } = self;
        let config = self.config;
        let committed_corruption = |reason| {
            committed_corruption_hard_stop(
                segment_path,
                header,
                reason,
                self.corruption_state_policy,
            )
        };
        let cursor_floor = self.cursor_floor;
        if committed_scan.validated_end != selected_marker.committed_end_bytes {
            return Err(committed_corruption(
                "CommitMarker committed_end_bytes mismatch with scan truth",
            ));
        }

        if committed_scan.committed_candidate_seq != selected_marker.committed_candidate_seq {
            return Err(committed_corruption(
                "CommitMarker committed_candidate_seq mismatch with scan truth",
            ));
        }

        let (replay_index_hint, checkpoint_snapshot_entries) = validate_checkpoint_snapshot_bounds(
            selected_marker,
            required_tailer_ids,
            allowed_tailer_ids,
            committed_corruption,
        )?;
        let (replay_truth, replay_audit) = reconstruct_replay_truth(
            scan_reader,
            header.dcq_kind,
            selected_marker.committed_end_bytes,
            committed_scan.committed_candidate_seq,
            &committed_scan.replay_index_checkpoints,
            replay_index_hint,
            config,
            cursor_floor,
        )?;

        if replay_truth.committed_replay_seq_next != selected_marker.committed_replay_seq_next {
            return Err(committed_corruption(
                "CommitMarker committed_replay_seq_next mismatch with scan truth",
            ));
        }

        if header.segment_state == SegmentState::Sealed {
            let footer = crate::lifecycle::read_retained_segment_footer(segment_path, header)
                .map_err(|_| {
                    committed_corruption("sealed segment footer mismatch during recovery")
                })?;
            if header.committed_end_bytes != selected_marker.committed_end_bytes
                || (header.dcq_kind == DcqKind::Raw
                    && footer.record_count
                        != committed_scan
                            .raw_record_range
                            .as_ref()
                            .map_or(0, |range| range.end - range.start))
            {
                return Err(committed_corruption(
                    "sealed segment footer mismatch during recovery",
                ));
            }
        }

        let tail_scan_bound = if header.segment_state == SegmentState::Sealed {
            selected_marker.committed_end_bytes
        } else {
            selected_marker
                .committed_end_bytes
                .saturating_add(config.tail_scan_bytes_max())
                .min(header.capacity_bytes)
        };
        let tail_hints_degraded = match backend.effective {
            RecoveryScanIoBackend::MmapPrefault => issue_scan_read_hints(
                scan_reader.hint_file(),
                selected_marker.committed_end_bytes,
                tail_scan_bound,
                config.page_size,
                ScanHintMode::SequentialOnly,
            ),
            RecoveryScanIoBackend::Pread => false,
            RecoveryScanIoBackend::PreadDontcache => issue_scan_read_hints(
                scan_reader.hint_file(),
                selected_marker.committed_end_bytes,
                tail_scan_bound,
                config.page_size,
                ScanHintMode::SequentialAndNoReuse,
            ),
        };
        if backend.effective == RecoveryScanIoBackend::PreadDontcache && tail_hints_degraded {
            backend.effective = RecoveryScanIoBackend::MmapPrefault;
            backend.fallback_reason = Some("hint_unsupported_fallback");
            scan_reader.switch_backend(backend.effective);
        }
        let scan = TailScan::start(
            scan_reader,
            selected_marker.committed_end_bytes,
            tail_scan_bound,
            self.startup_scan_pipeline,
        )?;
        Ok(CheckedPrefix {
            scan,
            replay_audit,
            replay_truth,
            checkpoint_snapshot_entries,
            tail_hints_degraded,
        })
    }

    fn finish(
        self,
        segment_path: &Path,
        tail_scan: TailScanOutcome,
    ) -> Result<RecoveryScanOutcome> {
        let Self {
            header,
            marker: selected_marker,
            reader: scan_reader,
            mut backend,
            committed: committed_scan,
            cursor_floor,
            corruption_state_policy,
            committed_hints_degraded,
            tail,
            ..
        } = self;
        let CheckedPrefix {
            replay_truth,
            replay_audit,
            checkpoint_snapshot_entries,
            tail_hints_degraded,
            ..
        } = tail.ok_or(DcqError::FailClosed("missing checked segment prefix"))?;
        scan_reader.check_deadline()?;

        let mut corruption = None;
        if let Some(failure_offset) = tail_scan.first_failure_offset {
            let class =
                classify_recovery_failure(failure_offset, selected_marker.committed_end_bytes);
            if class == CorruptionClass::CorruptCommitted {
                return Err(committed_corruption_hard_stop(
                    segment_path,
                    &header,
                    "recovery detected corruption in committed range",
                    corruption_state_policy,
                ));
            }
            if header.segment_state == SegmentState::Sealed {
                return Err(committed_corruption_hard_stop(
                    segment_path,
                    &header,
                    "sealed segment tail failure treated as committed corruption",
                    corruption_state_policy,
                ));
            }
            corruption = Some(
                if tail_scan.scan_validated_end > selected_marker.committed_end_bytes {
                    CorruptionClass::TailUncommitted
                } else {
                    CorruptionClass::TailIncomplete
                },
            );
        } else if tail_scan.scan_validated_end > selected_marker.committed_end_bytes {
            corruption = Some(CorruptionClass::TailUncommitted);
        }

        let mut audit_trace = replay_audit;
        if let Some(range) = &committed_scan.raw_record_range {
            // Lag is legal. A raw checkpoint ahead of capture cannot seed a writer.
            if checkpoint_snapshot_entries
                .iter()
                .find(|entry| entry.tailer_id == TAILER_ID_RAW_TERMINAL)
                .and_then(|entry| decode_raw_terminal_checkpoint_payload(&entry.payload))
                .is_some_and(|seq| seq > range.end)
            {
                audit_trace.hint_reject_reason = Some("raw_terminal_ahead_of_capture");
            }
        }
        if backend.effective == RecoveryScanIoBackend::MmapPrefault
            && scan_reader.positioned_fallback_used()
            && backend.fallback_reason.is_none()
        {
            backend.fallback_reason = Some("mmap_range_unavailable_positioned_read_fallback");
        }
        audit_trace.read_hints_degraded = committed_hints_degraded
            || tail_hints_degraded
            || tail_scan.pipeline_hints_degraded
            || backend.fallback_reason.is_some();
        audit_trace.scan_backend_requested = backend.requested;
        audit_trace.scan_backend_effective = backend.effective;
        audit_trace.scan_backend_fallback_reason = backend.fallback_reason;

        let boundary = resolve_mmap_shared_async_committed_boundary(
            selected_marker.committed_end_bytes,
            tail_scan.scan_validated_end,
            Some(tail_scan.scan_validated_end),
        )?;
        audit_trace.publication_cache_hint_conflict = boundary.publication_cache_hint_ignored;

        Ok(RecoveryScanOutcome {
            result: RecoveryScanResult {
                committed_group_id: selected_marker.committed_group_id,
                committed_candidate_seq: committed_scan.committed_candidate_seq,
                candidate_disposition_seq_next: replay_truth.candidate_disposition_seq_next,
                committed_replay_seq_next: replay_truth.committed_replay_seq_next,
                durable_committed_end_bytes: boundary.durable_committed_end_bytes,
                scan_validated_end: tail_scan.scan_validated_end,
                committed_end_bytes: boundary.committed_end_bytes,
                corruption,
                raw_record_range: committed_scan.raw_record_range,
                checkpoint_snapshot_entries,
                audit_trace,
            },
            cursor_floor,
        })
    }
}

fn validate_marker_slot_referenced_block(
    scan_reader: &mut RecoveryScanReader,
    header: &SegmentHeader,
    marker: &CommitMarker,
    slot_parse_ok: bool,
    block_bytes_total_max: u64,
) -> Result<bool> {
    if !slot_parse_ok {
        return Ok(false);
    }
    if marker.committed_end_bytes < DATA_START as u64
        || marker.committed_end_bytes > header.capacity_bytes
    {
        return Ok(false);
    }
    validate_marker_referenced_block(scan_reader, header, marker, block_bytes_total_max)
}

fn validate_marker_referenced_block(
    scan_reader: &mut RecoveryScanReader,
    header: &SegmentHeader,
    marker: &CommitMarker,
    block_bytes_total_max: u64,
) -> Result<bool> {
    if marker.committed_end_bytes == DATA_START as u64 {
        return Ok(marker.last_unit_crc32c == 0);
    }
    if marker.committed_end_bytes
        < DATA_START as u64 + (BLOCK_HEADER_BYTES + BLOCK_FOOTER_BYTES) as u64
        || marker.committed_end_bytes > header.capacity_bytes
    {
        return Ok(false);
    }

    let footer_offset = marker.committed_end_bytes - BLOCK_FOOTER_BYTES as u64;
    let mut footer_bytes = [0u8; BLOCK_FOOTER_BYTES];
    read_exact_at_backend(scan_reader, footer_offset, &mut footer_bytes)
        .map_err(|_| committed_read_fault_hard_stop())?;
    let footer = BlockFooter::from_bytes(&footer_bytes).map_err(|_| {
        DcqError::HardStop("valid CommitMarker referenced block footer is malformed")
    })?;
    let block_total = footer.block_bytes_total_copy as u64;
    if block_total < (BLOCK_HEADER_BYTES + BLOCK_FOOTER_BYTES) as u64
        || block_total > block_bytes_total_max
        || block_total > marker.committed_end_bytes
    {
        return Err(DcqError::HardStop(
            "valid CommitMarker referenced block size is out of bounds",
        ));
    }
    let block_start = marker.committed_end_bytes - block_total;
    if block_start < DATA_START as u64 || block_start + block_total != marker.committed_end_bytes {
        return Err(DcqError::HardStop(
            "valid CommitMarker referenced block range is inconsistent",
        ));
    }

    let mut header_bytes = [0u8; BLOCK_HEADER_BYTES];
    read_exact_at_backend(scan_reader, block_start, &mut header_bytes)
        .map_err(|_| committed_read_fault_hard_stop())?;
    let block_header = BlockHeader::from_bytes(&header_bytes).map_err(|_| {
        DcqError::HardStop("valid CommitMarker referenced block header is malformed")
    })?;
    if block_header.block_bytes_total != footer.block_bytes_total_copy
        || block_header.record_count != footer.record_count_copy
        || block_header.block_bytes_total as u64 != block_total
    {
        return Err(DcqError::HardStop(
            "valid CommitMarker referenced block header/footer mismatch",
        ));
    }
    validate_block_layout_bounds(&block_header, block_total, block_bytes_total_max)?;

    let records_len = block_header.records_bytes as usize;
    let records_offset = block_start + BLOCK_HEADER_BYTES as u64;
    let mut records_scratch = Vec::new();
    let records = scan_reader
        .read_range_at(records_offset, records_len, &mut records_scratch)
        .map_err(|_| committed_read_fault_hard_stop())?;

    let crc = crate::crc32c::crc32c_of(records);
    if crc != footer.block_crc32c || crc != marker.last_unit_crc32c {
        return Err(DcqError::HardStop(
            "valid CommitMarker referenced block recomputed CRC mismatch",
        ));
    }
    validate_tail_pad_zero(records, block_header.tail_pad_bytes)?;

    Ok(true)
}

fn committed_read_fault_hard_stop() -> DcqError {
    DcqError::HardStop("committed-byte read fault treated as CORRUPT_COMMITTED")
}

fn map_committed_scan_error(err: DcqError, structural_error: &'static str) -> DcqError {
    match err {
        DcqError::Io(_) => committed_read_fault_hard_stop(),
        DcqError::HardStop(_) => DcqError::HardStop(structural_error),
        other => other,
    }
}
