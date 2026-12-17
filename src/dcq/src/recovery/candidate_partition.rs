//! Candidate partition reconstruction shared by startup, append and replay.

use super::*;
use crate::runtime::RuntimeDurabilityState;
use std::fs::OpenOptions;

#[derive(Clone, Copy)]
struct CandidateRecoveryScan<'a> {
    config: RecoveryScanConfig,
    required_tailer_ids: &'a [u32],
    corruption_state_policy: CorruptionStatePolicy,
    inspect_metadata: bool,
    deadline: Option<Instant>,
}

impl CandidateRecoveryScan<'_> {
    fn inspect_predecessor(
        self,
        path: &Path,
        cursor: RecoveryCursorFloor,
    ) -> Result<RecoveryScanOutcome> {
        Self {
            corruption_state_policy: CorruptionStatePolicy::ReadOnly,
            ..self
        }
        .recover(path, RecoveryCursorInput::Exact(cursor.validate()?))
    }

    fn candidate_index(
        self,
        path: &Path,
    ) -> Result<std::collections::HashMap<u64, crate::ReplayCandidateIndexEntry>> {
        check_recovery_deadline(self.deadline)?;
        if self.inspect_metadata {
            match path.try_exists()? {
                true => crate::prune::read_candidate_index_with_limit(path, 64 << 20),
                false => Ok(std::collections::HashMap::new()),
            }
        } else {
            crate::rebuild_replay_candidate_index(path)
        }
    }

    fn raw_floor(self, path: &Path) -> Result<u64> {
        if !self.inspect_metadata {
            return rebuild_recovery_sequence_floor(path);
        }
        inspect_sequence_floor(path, 64 << 20, self.deadline)
    }

    fn read_only(config: RecoveryScanConfig) -> Self {
        Self {
            config,
            required_tailer_ids: &REQUIRED_TAILER_IDS_V1,
            corruption_state_policy: CorruptionStatePolicy::ReadOnly,
            inspect_metadata: false,
            deadline: None,
        }
    }

    fn recover(self, path: &Path, cursor: RecoveryCursorInput) -> Result<RecoveryScanOutcome> {
        recover_segment_with_config_and_required_tailer_ids_inner(
            path,
            self.config,
            self.required_tailer_ids,
            self.corruption_state_policy,
            cursor,
            self.deadline.map(RecoveryScanLimit::Deadline),
        )
    }
}

pub(super) fn recover_candidate_partition_for_startup(
    partition_dir: &Path,
    inventory: &[crate::SegmentInventoryEntry],
    config: RecoveryScanConfig,
    required_tailer_ids: &[u32],
) -> Result<(Vec<PartitionRecoverySegmentResult>, RuntimeDurabilityState)> {
    let scan = CandidateRecoveryScan {
        config,
        required_tailer_ids,
        corruption_state_policy: CorruptionStatePolicy::Persist,
        inspect_metadata: false,
        deadline: None,
    };
    let chain = recover_candidate_chain_from_inventory(partition_dir, inventory, scan)?;
    let mut recovered = chain.indexed_segments;
    recovered.extend(chain.segments.into_iter().map(|segment| segment.recovered));
    for entry in inventory {
        if matches!(
            entry.segment_state,
            SegmentState::Pruned | SegmentState::InvalidatedGap | SegmentState::CorruptChecksum
        ) || recovered
            .iter()
            .any(|segment| segment.segment_id == entry.segment_id)
            || newest_parseable_commit_marker(&entry.path)?
                .is_some_and(|marker| marker.committed_end_bytes > DATA_START as u64)
        {
            continue;
        }
        recovered.push(PartitionRecoverySegmentResult {
            segment_id: entry.segment_id,
            segment_path: entry.path.clone(),
            result: scan
                .recover(&entry.path, RecoveryCursorInput::Initial)?
                .result,
        });
    }
    recovered.sort_by_key(|segment| segment.segment_id);
    Ok((recovered, chain.terminal_state))
}

const SEQ_FLOOR_LOG_ENTRY_BYTES: usize = 24;
const SEQ_FLOOR_LOG_VERSION_V1: u64 = 1;

fn replay_candidate_index_path(partition_dir: &Path) -> PathBuf {
    partition_dir.join("replay_candidate_index.v1.log")
}

fn base_raw_terminal_floor_path(partition_dir: &Path) -> PathBuf {
    partition_dir.with_extension("raw_terminal_floor.v1.log")
}

/// Select the greatest structurally valid marker for recovery ordering.
/// Its referenced committed bytes still require validation before granting authority.
pub fn newest_parseable_commit_marker(path: &Path) -> Result<Option<crate::CommitMarker>> {
    let markers = read_commit_marker_slots(path)?;
    let mut newest = None;
    for (parse_ok, marker) in [
        (markers.slot0_parse_ok, markers.slot0),
        (markers.slot1_parse_ok, markers.slot1),
    ] {
        if !parse_ok {
            continue;
        }
        let replace = newest
            .as_ref()
            .map(|current: &crate::CommitMarker| {
                (
                    marker.committed_group_id,
                    marker.committed_end_bytes,
                    marker.committed_candidate_seq,
                    marker.committed_replay_seq_next,
                ) > (
                    current.committed_group_id,
                    current.committed_end_bytes,
                    current.committed_candidate_seq,
                    current.committed_replay_seq_next,
                )
            })
            .unwrap_or(true);
        if replace {
            newest = Some(marker);
        }
    }
    Ok(newest)
}

fn raw_disposition_seq_from_recovery(recovered: &crate::RecoveryScanResult) -> Result<u64> {
    recovered
        .checkpoint_snapshot_entries
        .iter()
        .find(|checkpoint| checkpoint.tailer_id == TAILER_ID_RAW_TERMINAL)
        .and_then(|checkpoint| decode_raw_terminal_checkpoint_payload(&checkpoint.payload))
        .ok_or(DcqError::HardStop(
            "recovery missing valid raw terminal checkpoint payload",
        ))
}

/// Convert validated recovery into the partition state for a new append segment.
///
/// A raw writer resumes at the end of the scanned records. Its checkpoint may
/// describe an older tailer position. Only the matching candidate chain supplies
/// durable disposition progress for startup and retention.
pub fn recovered_runtime_durability_state(
    recovered: &crate::RecoveryScanResult,
) -> Result<RuntimeDurabilityState> {
    let checkpoint = raw_disposition_seq_from_recovery(recovered)?;
    Ok(RuntimeDurabilityState {
        next_group_id: recovered
            .committed_group_id
            .checked_add(1)
            .ok_or(DcqError::HardStop("commit group id overflow"))?,
        reserved_end_bytes: DATA_START as u64,
        written_end_bytes: DATA_START as u64,
        barrier_submitted_end_bytes: DATA_START as u64,
        committed_end_bytes: DATA_START as u64,
        committed_candidate_seq: recovered.committed_candidate_seq,
        candidate_disposition_seq_next: recovered.candidate_disposition_seq_next,
        committed_replay_seq_next: recovered.committed_replay_seq_next,
        raw_disposition_seq_next: recovered
            .raw_record_range
            .as_ref()
            .map_or(checkpoint, |range| range.end),
    })
}

fn decode_seq_floor_log_entry(payload: &[u8]) -> Result<u64> {
    let version = u64::from_le_bytes(payload[0..8].try_into().expect("u64"));
    if version != SEQ_FLOOR_LOG_VERSION_V1 {
        return Err(DcqError::HardStop(
            "seq floor log entry_version must be 1 for v1",
        ));
    }
    let seq = u64::from_le_bytes(payload[8..16].try_into().expect("u64"));
    let seq_complement = u64::from_le_bytes(payload[16..24].try_into().expect("u64"));
    if seq ^ seq_complement != u64::MAX {
        return Err(DcqError::HardStop("seq floor log complement mismatch"));
    }
    Ok(seq)
}

/// Read the last complete entry of a bounded floor log without repairing its suffix.
pub fn inspect_recovery_sequence_floor(path: &Path, maximum_bytes: u64) -> Result<u64> {
    inspect_sequence_floor(path, maximum_bytes, None)
}

/// Read a bounded complete floor log without changing the file or passing the deadline between buffers.
pub fn inspect_recovery_sequence_floor_until(
    path: &Path,
    maximum_bytes: u64,
    deadline: Instant,
) -> Result<u64> {
    inspect_sequence_floor(path, maximum_bytes, Some(deadline))
}

fn inspect_sequence_floor(
    path: &Path,
    maximum_bytes: u64,
    deadline: Option<Instant>,
) -> Result<u64> {
    check_recovery_deadline(deadline)?;
    let file = match std::fs::File::open(path) {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(0),
        Err(error) => return Err(error.into()),
    };
    let length = file.metadata()?.len();
    if length > maximum_bytes || length % SEQ_FLOOR_LOG_ENTRY_BYTES as u64 != 0 {
        return Err(DcqError::FailClosed(
            "invalid read-only sequence floor length",
        ));
    }
    let mut input = std::io::BufReader::new(file);
    let mut bytes = [0; SEQ_FLOOR_LOG_ENTRY_BYTES * 512];
    let mut floor = 0;
    let mut remaining = length;
    while remaining != 0 {
        check_recovery_deadline(deadline)?;
        let count = remaining.min(bytes.len() as u64) as usize;
        std::io::Read::read_exact(&mut input, &mut bytes[..count])?;
        for entry in bytes[..count].chunks_exact(SEQ_FLOOR_LOG_ENTRY_BYTES) {
            let next = decode_seq_floor_log_entry(entry)?;
            if next < floor {
                return Err(DcqError::FailClosed("read-only sequence floor regressed"));
            }
            floor = next;
        }
        remaining -= count as u64;
    }
    check_recovery_deadline(deadline)?;
    if input.get_ref().metadata()?.len() != length {
        return Err(DcqError::FailClosed("sequence floor changed during read"));
    }
    Ok(floor)
}

#[cfg(test)]
mod sequence_floor_tests {
    use super::inspect_recovery_sequence_floor;

    #[test]
    fn inspect_recovery_sequence_floor_rejects_regression_and_preserves_torn_suffix() {
        let storage = tempfile::tempdir().unwrap();
        let path = storage.path().join("floor.log");
        let encode = |sequence: u64| {
            [1_u64, sequence, !sequence]
                .into_iter()
                .flat_map(u64::to_le_bytes)
        };
        let complete = encode(3).chain(encode(7)).collect::<Vec<_>>();
        std::fs::write(&path, &complete).unwrap();
        assert_eq!(inspect_recovery_sequence_floor(&path, 48).unwrap(), 7);
        assert!(inspect_recovery_sequence_floor(&path, 47).is_err());

        let mut torn = complete;
        torn.push(1);
        std::fs::write(&path, &torn).unwrap();
        assert!(inspect_recovery_sequence_floor(&path, 72).is_err());
        assert_eq!(std::fs::read(&path).unwrap(), torn);

        let regressed = encode(7).chain(encode(3)).collect::<Vec<_>>();
        std::fs::write(&path, &regressed).unwrap();
        assert!(inspect_recovery_sequence_floor(&path, 48).is_err());
        assert_eq!(std::fs::read(&path).unwrap(), regressed);
    }
}

/// Recover an existing sequence-floor log and truncate only its incomplete suffix.
pub fn rebuild_recovery_sequence_floor(path: &Path) -> Result<u64> {
    if !path.exists() {
        return Ok(0);
    }
    let mut file = OpenOptions::new().read(true).write(true).open(path)?;
    let mut all = Vec::new();
    std::io::Read::read_to_end(&mut file, &mut all)?;

    let mut cursor = 0usize;
    let mut valid_end = 0usize;
    let mut latest = 0u64;
    while cursor + SEQ_FLOOR_LOG_ENTRY_BYTES <= all.len() {
        let payload = &all[cursor..cursor + SEQ_FLOOR_LOG_ENTRY_BYTES];
        let seq = match decode_seq_floor_log_entry(payload) {
            Ok(seq) => seq,
            Err(_) => break,
        };
        latest = seq;
        cursor += SEQ_FLOOR_LOG_ENTRY_BYTES;
        valid_end = cursor;
    }
    if valid_end < all.len() {
        file.set_len(valid_end as u64)?;
        crate::sync_storage_metadata(&file, path, false)?;
    }
    Ok(latest)
}

fn is_recoverable_base_history_entry(entry: &crate::SegmentInventoryEntry) -> bool {
    entry.is_validated_sealed() || matches!(entry.segment_state, SegmentState::Pruned)
}

#[derive(Debug, Clone)]
struct ReachableCandidateState {
    committed_group_id: u64,
    state: RuntimeDurabilityState,
    segments: Vec<CandidateRecoverySegment>,
}

/// A live candidate generation and its validated predecessor.
#[derive(Debug, Clone)]
pub struct CandidateRecoverySegment {
    /// Validated state before this generation.
    pub predecessor_state: RuntimeDurabilityState,
    /// Validated state at the selected committed head.
    pub terminal_state: RuntimeDurabilityState,
    /// Committed scan evidence for this generation.
    pub recovered: crate::PartitionRecoverySegmentResult,
}

/// Authoritative retained-history floor and reachable live candidate generations.
#[derive(Debug, Clone)]
pub struct CandidateRecoveryChain {
    indexed_segments: Vec<PartitionRecoverySegmentResult>,
    /// Complete durable replay-index history floor.
    pub history_floor: RuntimeDurabilityState,
    /// Validated state at the selected committed head.
    pub terminal_state: RuntimeDurabilityState,
    /// Ordered scan-validated generations.
    pub segments: Vec<CandidateRecoverySegment>,
}

/// Contiguous retained candidate bytes available for replay.
#[derive(Debug, Clone)]
pub struct CandidateReplayRecoveryChain {
    /// Cursor immediately before the available replay suffix.
    pub retained_floor: RuntimeDurabilityState,
    /// Validated state at the selected committed head.
    pub terminal_state: RuntimeDurabilityState,
    /// Ordered scan-validated generations.
    pub segments: Vec<crate::PartitionRecoverySegmentResult>,
}

/// Recover the authoritative candidate chain without changing segment dispositions.
pub fn recover_candidate_partition_chain(
    partition_dir: &Path,
    recovery_cfg: RecoveryScanConfig,
) -> Result<CandidateRecoveryChain> {
    let scan = CandidateRecoveryScan::read_only(recovery_cfg);
    let inventory = scan_partition_segments(partition_dir)?;
    recover_candidate_chain_from_inventory(partition_dir, &inventory, scan)
}

/// Recover the contiguous retained replay suffix and authoritative live head.
pub fn recover_candidate_partition_replay_chain(
    partition_dir: &Path,
    recovery_cfg: RecoveryScanConfig,
) -> Result<CandidateReplayRecoveryChain> {
    candidate_partition_replay_chain(
        partition_dir,
        CandidateRecoveryScan::read_only(recovery_cfg),
    )
}

/// Inspect the contiguous retained replay suffix without creating or repairing metadata.
pub fn inspect_candidate_partition_replay_chain(
    partition_dir: &Path,
    recovery_cfg: RecoveryScanConfig,
) -> Result<CandidateReplayRecoveryChain> {
    inspect_candidate_replay_chain(partition_dir, recovery_cfg, None)
}

/// Inspect the retained replay chain without mutation, with deadline checks in recovery scans.
pub fn inspect_candidate_partition_replay_chain_until(
    partition_dir: &Path,
    recovery_cfg: RecoveryScanConfig,
    deadline: Instant,
) -> Result<CandidateReplayRecoveryChain> {
    inspect_candidate_replay_chain(partition_dir, recovery_cfg, Some(deadline))
}

fn inspect_candidate_replay_chain(
    partition_dir: &Path,
    recovery_cfg: RecoveryScanConfig,
    deadline: Option<Instant>,
) -> Result<CandidateReplayRecoveryChain> {
    candidate_partition_replay_chain(
        partition_dir,
        CandidateRecoveryScan {
            inspect_metadata: true,
            deadline,
            ..CandidateRecoveryScan::read_only(recovery_cfg)
        },
    )
}

fn candidate_partition_replay_chain(
    partition_dir: &Path,
    scan: CandidateRecoveryScan<'_>,
) -> Result<CandidateReplayRecoveryChain> {
    let inventory =
        crate::lifecycle::scan_partition_segments_with_deadline(partition_dir, scan.deadline)?;
    let authoritative = recover_candidate_chain_from_inventory(partition_dir, &inventory, scan)?;
    let index = scan.candidate_index(&replay_candidate_index_path(partition_dir))?;
    let mut indexed = index.values().copied().collect::<Vec<_>>();
    check_recovery_deadline(scan.deadline)?;
    indexed.sort_by_key(|entry| {
        (
            entry.candidate_seq_start,
            entry.candidate_seq_end,
            entry.replay_seq_end,
            entry.segment_id,
        )
    });
    let indexed_cursor_floors = candidate_index_cursor_floors(&index)?;

    let inventory_by_segment_id = inventory
        .iter()
        .map(|entry| (entry.segment_id, entry))
        .collect::<std::collections::HashMap<_, _>>();
    let last_unavailable = indexed.iter().rposition(|index_entry| {
        !inventory_by_segment_id
            .get(&index_entry.segment_id)
            .is_some_and(|entry| entry.is_validated_sealed())
    });
    let last_island_start = indexed
        .windows(2)
        .enumerate()
        .filter_map(|(position, entries)| {
            (entries[1].candidate_seq_start > entries[0].candidate_seq_end)
                .then_some(position.saturating_add(1))
        })
        .next_back();
    let retained_start = last_unavailable
        .map_or(0, |position| position.saturating_add(1))
        .max(last_island_start.unwrap_or(0));
    let mut retained_floor = RuntimeDurabilityState {
        next_group_id: 1,
        reserved_end_bytes: DATA_START as u64,
        written_end_bytes: DATA_START as u64,
        barrier_submitted_end_bytes: DATA_START as u64,
        committed_end_bytes: DATA_START as u64,
        ..RuntimeDurabilityState::default()
    };
    let mut retained_horizon_recovery = None;
    if let Some(entry) = indexed.get(retained_start) {
        let inventory_entry =
            inventory_by_segment_id
                .get(&entry.segment_id)
                .ok_or(DcqError::HardStop(
                    "retained candidate replay index lost exact sealed inventory",
                ))?;
        let (cursor_floor, recovered) = recover_candidate_indexed_segment(
            entry,
            &inventory_entry.path,
            scan,
            &indexed_cursor_floors,
        )?;
        retained_horizon_recovery = Some((entry.segment_id, recovered));
        retained_floor.committed_candidate_seq = cursor_floor.committed_candidate_seq;
        retained_floor.candidate_disposition_seq_next = cursor_floor.candidate_disposition_seq_next;
        retained_floor.committed_replay_seq_next = cursor_floor.committed_replay_seq_next;
    } else if let Some(position) = last_unavailable {
        let entry = indexed[position];
        retained_floor.committed_candidate_seq = entry.candidate_seq_end;
        retained_floor.candidate_disposition_seq_next = entry.candidate_seq_end;
        retained_floor.committed_replay_seq_next = entry.replay_seq_end;
    }

    let mut recovered_state = retained_floor;
    let mut segments = Vec::new();
    for entry in indexed.iter().skip(retained_start) {
        check_recovery_deadline(scan.deadline)?;
        if entry.candidate_seq_start != recovered_state.committed_candidate_seq {
            return Err(DcqError::HardStop(
                "retained candidate replay index is non-contiguous",
            ));
        }
        let inventory_entry =
            inventory_by_segment_id
                .get(&entry.segment_id)
                .ok_or(DcqError::HardStop(
                    "retained candidate replay index lost exact sealed inventory",
                ))?;
        if !inventory_entry.is_validated_sealed() {
            return Err(DcqError::HardStop(
                "retained candidate replay segment is not validated SEALED",
            ));
        }
        let (cursor_floor, recovered) = match retained_horizon_recovery.take() {
            Some((segment_id, recovered)) if segment_id == entry.segment_id => (
                crate::RecoveryCursorFloor {
                    committed_candidate_seq: retained_floor.committed_candidate_seq,
                    candidate_disposition_seq_next: retained_floor.candidate_disposition_seq_next,
                    committed_replay_seq_next: retained_floor.committed_replay_seq_next,
                },
                recovered,
            ),
            Some(_) => {
                return Err(DcqError::HardStop(
                    "retained horizon recovery segment identity changed",
                ))
            }
            None => recover_candidate_indexed_segment(
                entry,
                &inventory_entry.path,
                scan,
                &indexed_cursor_floors,
            )?,
        };
        if !(cursor_floor.committed_candidate_seq == recovered_state.committed_candidate_seq
            && cursor_floor.candidate_disposition_seq_next
                == recovered_state.candidate_disposition_seq_next
            && cursor_floor.committed_replay_seq_next == recovered_state.committed_replay_seq_next)
        {
            return Err(DcqError::HardStop(
                "retained candidate replay segment predecessor cursor changed",
            ));
        }
        if recovered.committed_candidate_seq != entry.candidate_seq_end
            || recovered.candidate_disposition_seq_next != entry.candidate_seq_end
            || recovered.committed_replay_seq_next != entry.replay_seq_end
        {
            return Err(DcqError::HardStop(
                "retained candidate replay segment differs from its durable index terminal",
            ));
        }
        recovered_state = recovered_runtime_durability_state(&recovered)?;
        segments.push(crate::PartitionRecoverySegmentResult {
            segment_id: inventory_entry.segment_id,
            segment_path: inventory_entry.path.clone(),
            result: recovered,
        });
    }

    if recovered_state.committed_candidate_seq
        != authoritative.history_floor.committed_candidate_seq
        || recovered_state.candidate_disposition_seq_next
            != authoritative.history_floor.candidate_disposition_seq_next
        || recovered_state.committed_replay_seq_next
            != authoritative.history_floor.committed_replay_seq_next
    {
        return Err(DcqError::HardStop("retained candidate replay suffix does not reach the authoritative indexed-history floor"));
    }
    for segment in authoritative.segments {
        check_recovery_deadline(scan.deadline)?;
        if segment.predecessor_state.committed_candidate_seq
            != recovered_state.committed_candidate_seq
            || segment.predecessor_state.candidate_disposition_seq_next
                != recovered_state.candidate_disposition_seq_next
            || segment.predecessor_state.committed_replay_seq_next
                != recovered_state.committed_replay_seq_next
        {
            return Err(DcqError::HardStop(
                "live candidate replay generation is non-contiguous with retained indexed history",
            ));
        }
        recovered_state = segment.terminal_state;
        segments.push(segment.recovered);
    }
    if recovered_state.committed_candidate_seq
        != authoritative.terminal_state.committed_candidate_seq
        || recovered_state.candidate_disposition_seq_next
            != authoritative.terminal_state.candidate_disposition_seq_next
        || recovered_state.committed_replay_seq_next
            != authoritative.terminal_state.committed_replay_seq_next
    {
        return Err(DcqError::HardStop(
            "candidate replay suffix does not reach the authoritative terminal",
        ));
    }

    Ok(CandidateReplayRecoveryChain {
        retained_floor,
        terminal_state: authoritative.terminal_state,
        segments,
    })
}

/// Recover a candidate chain from validated, ordered partition inventory.
pub fn recover_candidate_partition_chain_from_inventory(
    partition_dir: &Path,
    inventory: &[crate::SegmentInventoryEntry],
    recovery_cfg: RecoveryScanConfig,
) -> Result<CandidateRecoveryChain> {
    let scan = CandidateRecoveryScan::read_only(recovery_cfg);
    recover_candidate_chain_from_inventory(partition_dir, inventory, scan)
}

fn recover_candidate_chain_from_inventory(
    partition_dir: &Path,
    inventory: &[crate::SegmentInventoryEntry],
    scan: CandidateRecoveryScan<'_>,
) -> Result<CandidateRecoveryChain> {
    let index_path = replay_candidate_index_path(partition_dir);
    let index_exists = index_path.exists();
    let mut recoverable_history = inventory
        .iter()
        .filter(|entry| is_recoverable_base_history_entry(entry))
        .peekable();
    if recoverable_history.peek().is_some() && !index_exists {
        return Err(DcqError::HardStop(
            "candidate retained history is missing replay_candidate_index coverage",
        ));
    }
    if recoverable_history.peek().is_none() && !index_exists {
        return recover_candidate_live_generations(
            inventory,
            scan,
            RuntimeDurabilityState::default(),
            &std::collections::HashMap::new(),
        );
    }
    let index = scan.candidate_index(&index_path)?;
    if recoverable_history.peek().is_none() && index.is_empty() {
        return recover_candidate_live_generations(
            inventory,
            scan,
            RuntimeDurabilityState::default(),
            &index,
        );
    }
    let indexed_cursor_floors = candidate_index_cursor_floors(&index)?;
    let mut indexed_segments = Vec::new();
    let mut scanned_candidate_seq = 0u64;
    let mut scanned_replay_seq = 0u64;
    let mut scanned_raw_disposition_seq_next =
        scan.raw_floor(&base_raw_terminal_floor_path(partition_dir))?;
    for entry in recoverable_history {
        check_recovery_deadline(scan.deadline)?;
        let Some(index_entry) = index.get(&entry.segment_id).copied() else {
            return Err(DcqError::HardStop("candidate segment missing replay_candidate_index coverage for pruned-history recovery"));
        };
        if index_entry.file_id != entry.file_id
            || index_entry.segment_gen != u64::from(entry.segment_gen)
            || index_entry.segment_id != entry.segment_id
            || index_entry.created_ns != entry.created_ns
            || (index_entry.flags & 1) == 0
        {
            return Err(DcqError::HardStop(
                "replay_candidate_index metadata mismatch during pruned-history recovery",
            ));
        }
        let header = crate::read_segment_header(&entry.path)?;
        if header.committed_end_bytes != index_entry.sealed_end_bytes {
            return Err(DcqError::HardStop(
                "replay_candidate_index sealed_end_bytes mismatch during pruned-history recovery",
            ));
        }
        if entry.is_validated_sealed() {
            let (_, recovered) = recover_candidate_indexed_segment(
                &index_entry,
                &entry.path,
                scan,
                &indexed_cursor_floors,
            )?;
            if recovered.committed_candidate_seq != index_entry.candidate_seq_end
                || recovered.candidate_disposition_seq_next != index_entry.candidate_seq_end
                || recovered.committed_replay_seq_next != index_entry.replay_seq_end
            {
                return Err(DcqError::HardStop(
                    "sealed candidate segment differs from its authoritative indexed terminal",
                ));
            }
            scanned_candidate_seq = scanned_candidate_seq.max(recovered.committed_candidate_seq);
            scanned_replay_seq = scanned_replay_seq.max(recovered.committed_replay_seq_next);
            scanned_raw_disposition_seq_next = scanned_raw_disposition_seq_next
                .max(raw_disposition_seq_from_recovery(&recovered)?);
            indexed_segments.push(PartitionRecoverySegmentResult {
                segment_id: entry.segment_id,
                segment_path: entry.path.clone(),
                result: recovered,
            });
        }
    }
    let index_head = index.values().max_by_key(|entry| {
        (
            entry.candidate_seq_end,
            entry.finalized_ns,
            entry.segment_id,
        )
    });
    let committed_candidate_seq = index_head.map(|entry| entry.candidate_seq_end).unwrap_or(0);
    let committed_replay_seq_next = index_head.map(|entry| entry.replay_seq_end).unwrap_or(0);
    let indexed_candidate_seq_max = index
        .values()
        .map(|entry| entry.candidate_seq_end)
        .max()
        .unwrap_or(0);
    let indexed_replay_seq_max = index
        .values()
        .map(|entry| entry.replay_seq_end)
        .max()
        .unwrap_or(0);
    if committed_candidate_seq != indexed_candidate_seq_max
        || committed_replay_seq_next != indexed_replay_seq_max
        || committed_replay_seq_next > committed_candidate_seq
        || scanned_candidate_seq > indexed_candidate_seq_max
        || scanned_replay_seq > indexed_replay_seq_max
    {
        return Err(DcqError::HardStop(
            "replay_candidate_index lost pruned-history floor coverage during candidate recovery",
        ));
    }

    let history_floor = RuntimeDurabilityState {
        next_group_id: 1,
        reserved_end_bytes: DATA_START as u64,
        written_end_bytes: DATA_START as u64,
        barrier_submitted_end_bytes: DATA_START as u64,
        committed_end_bytes: DATA_START as u64,
        committed_candidate_seq,
        candidate_disposition_seq_next: committed_candidate_seq,
        committed_replay_seq_next,
        raw_disposition_seq_next: scanned_raw_disposition_seq_next,
    };
    let mut chain = recover_candidate_live_generations(inventory, scan, history_floor, &index)?;
    chain.indexed_segments = indexed_segments;
    Ok(chain)
}

fn candidate_index_cursor_floors(
    index: &std::collections::HashMap<u64, crate::ReplayCandidateIndexEntry>,
) -> Result<std::collections::HashMap<u64, Option<crate::RecoveryCursorFloor>>> {
    let mut ordered = index.values().copied().collect::<Vec<_>>();
    ordered.sort_by_key(|entry| {
        (
            entry.candidate_seq_start,
            entry.candidate_seq_end,
            entry.replay_seq_end,
            entry.segment_id,
        )
    });

    let mut cursor: Option<crate::RecoveryCursorFloor> = None;
    let mut by_segment_id = std::collections::HashMap::with_capacity(ordered.len());
    for entry in ordered {
        if entry.flags != 1 {
            return Err(DcqError::HardStop(
                "candidate recovery index contains a non-authoritative segment state",
            ));
        }
        let predecessor = match cursor {
            Some(cursor) => {
                if entry.candidate_seq_start < cursor.committed_candidate_seq {
                    return Err(DcqError::HardStop(
                        "candidate recovery index overlaps or regresses",
                    ));
                }
                if entry.replay_seq_end < cursor.committed_replay_seq_next {
                    return Err(DcqError::HardStop(
                        "candidate recovery index replay cursor regressed",
                    ));
                }
                (entry.candidate_seq_start == cursor.committed_candidate_seq).then_some(cursor)
            }
            None if entry.candidate_seq_start == 0 => Some(crate::RecoveryCursorFloor::default()),
            None => None,
        };
        by_segment_id.insert(entry.segment_id, predecessor);
        cursor = Some(
            crate::RecoveryCursorFloor {
                committed_candidate_seq: entry.candidate_seq_end,
                candidate_disposition_seq_next: entry.candidate_seq_end,
                committed_replay_seq_next: entry.replay_seq_end,
            }
            .validate()?,
        );
    }
    Ok(by_segment_id)
}

fn recover_candidate_indexed_segment(
    index_entry: &crate::ReplayCandidateIndexEntry,
    segment_path: &Path,
    scan: CandidateRecoveryScan<'_>,
    indexed_cursor_floors: &std::collections::HashMap<u64, Option<crate::RecoveryCursorFloor>>,
) -> Result<(crate::RecoveryCursorFloor, crate::RecoveryScanResult)> {
    match indexed_cursor_floors
        .get(&index_entry.segment_id)
        .ok_or(DcqError::HardStop(
            "candidate segment missing indexed predecessor cursor",
        ))? {
        Some(cursor_floor) => {
            let recovered = scan
                .recover(segment_path, RecoveryCursorInput::Exact(*cursor_floor))?
                .result;
            Ok((*cursor_floor, recovered))
        }
        None => {
            let outcome = scan.recover(
                segment_path,
                RecoveryCursorInput::RetainedHorizon {
                    committed_candidate_seq: index_entry.candidate_seq_start,
                    committed_replay_seq_end: index_entry.replay_seq_end,
                },
            )?;
            let floor = outcome.cursor_floor.ok_or(DcqError::HardStop(
                "retained horizon recovery did not resolve a cursor floor",
            ))?;
            Ok((floor, outcome.result))
        }
    }
}

fn recover_candidate_live_generations(
    inventory: &[crate::SegmentInventoryEntry],
    scan: CandidateRecoveryScan<'_>,
    history_floor: RuntimeDurabilityState,
    index: &std::collections::HashMap<u64, crate::ReplayCandidateIndexEntry>,
) -> Result<CandidateRecoveryChain> {
    let mut live = Vec::new();
    for entry in inventory {
        check_recovery_deadline(scan.deadline)?;
        if index.contains_key(&entry.segment_id)
            || matches!(
                entry.segment_state,
                SegmentState::Pruned | SegmentState::InvalidatedGap | SegmentState::CorruptChecksum
            )
        {
            continue;
        }
        let Some(marker) = newest_parseable_commit_marker(&entry.path)? else {
            continue;
        };
        if marker.committed_end_bytes <= DATA_START as u64 {
            continue;
        }
        live.push((marker, entry));
    }
    live.sort_by_key(|(marker, entry)| (marker.committed_group_id, entry.segment_id));

    let mut reachable = vec![ReachableCandidateState {
        committed_group_id: 0,
        state: history_floor,
        segments: Vec::new(),
    }];
    for (marker, entry) in &live {
        check_recovery_deadline(scan.deadline)?;
        let predecessors = reachable.clone();
        for predecessor in predecessors {
            check_recovery_deadline(scan.deadline)?;
            if marker.committed_group_id <= predecessor.committed_group_id
                || marker.committed_candidate_seq < predecessor.state.committed_candidate_seq
                || marker.committed_replay_seq_next < predecessor.state.committed_replay_seq_next
            {
                continue;
            }
            let cursor_floor = crate::RecoveryCursorFloor {
                committed_candidate_seq: predecessor.state.committed_candidate_seq,
                candidate_disposition_seq_next: predecessor.state.candidate_disposition_seq_next,
                committed_replay_seq_next: predecessor.state.committed_replay_seq_next,
            };
            let Ok(outcome) = scan.inspect_predecessor(&entry.path, cursor_floor) else {
                continue;
            };
            let recovered = outcome.result;
            if recovered.committed_group_id <= predecessor.committed_group_id {
                continue;
            }
            let state = recovered_runtime_durability_state(&recovered)?;
            if state.raw_disposition_seq_next < predecessor.state.raw_disposition_seq_next {
                continue;
            }
            let mut segments = predecessor.segments;
            segments.push(CandidateRecoverySegment {
                predecessor_state: predecessor.state,
                terminal_state: state,
                recovered: crate::PartitionRecoverySegmentResult {
                    segment_id: entry.segment_id,
                    segment_path: entry.path.clone(),
                    result: recovered,
                },
            });
            let candidate = ReachableCandidateState {
                committed_group_id: state.next_group_id.saturating_sub(1),
                state,
                segments,
            };
            if !reachable.iter().any(|current| {
                current.committed_group_id == candidate.committed_group_id
                    && current.state.committed_candidate_seq
                        == candidate.state.committed_candidate_seq
                    && current.state.candidate_disposition_seq_next
                        == candidate.state.candidate_disposition_seq_next
                    && current.state.committed_replay_seq_next
                        == candidate.state.committed_replay_seq_next
                    && current.state.raw_disposition_seq_next
                        == candidate.state.raw_disposition_seq_next
            }) {
                reachable.push(candidate);
            }
        }
    }

    let best = reachable
        .into_iter()
        .max_by_key(|candidate| {
            (
                candidate.committed_group_id,
                candidate.state.committed_candidate_seq,
                candidate.state.candidate_disposition_seq_next,
                candidate.state.committed_replay_seq_next,
                candidate.state.raw_disposition_seq_next,
            )
        })
        .expect("history floor always produces one reachable candidate state");

    for (marker, entry) in live {
        check_recovery_deadline(scan.deadline)?;
        if marker.committed_group_id > best.committed_group_id
            && marker.committed_candidate_seq >= best.state.committed_candidate_seq
            && marker.committed_replay_seq_next >= best.state.committed_replay_seq_next
        {
            scan.recover(
                &entry.path,
                RecoveryCursorInput::Exact(crate::RecoveryCursorFloor {
                    committed_candidate_seq: best.state.committed_candidate_seq,
                    candidate_disposition_seq_next: best.state.candidate_disposition_seq_next,
                    committed_replay_seq_next: best.state.committed_replay_seq_next,
                }),
            )?;
            return Err(DcqError::HardStop(
                "candidate segment has an unreachable non-regressing commit-group head",
            ));
        }
        if marker.committed_group_id < best.committed_group_id
            && (marker.committed_candidate_seq > best.state.committed_candidate_seq
                || marker.committed_replay_seq_next > best.state.committed_replay_seq_next)
        {
            return Err(DcqError::HardStop(
                "candidate segment regresses commit-group order relative to sequence cursors",
            ));
        }
    }
    Ok(CandidateRecoveryChain {
        indexed_segments: Vec::new(),
        history_floor,
        terminal_state: best.state,
        segments: best.segments,
    })
}
