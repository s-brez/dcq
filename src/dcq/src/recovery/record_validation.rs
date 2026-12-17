/// Parsed DCS record-region payloads and count interpretation.
#[derive(Debug, Clone)]
pub struct DcsRecordRegion<'a> {
    /// Physical framed payloads present in the DCS record region.
    pub payloads: Vec<&'a [u8]>,
    /// Count of physical DCS record frames.
    pub framed_record_count: u32,
    /// Logical record count represented by the frames.
    pub logical_record_count: u32,
}

/// Parse a DCS record region by physical frame cursor and derive logical counts.
pub fn parse_dcs_record_region<'a>(
    records: &'a [u8],
    record_kind: RecordKind,
    tail_pad_bytes: u32,
) -> Result<DcsRecordRegion<'a>> {
    if tail_pad_bytes as usize > records.len() {
        return Err(DcqError::HardStop(
            "tail_pad_bytes exceeds block record region",
        ));
    }
    let parse_end = records.len() - tail_pad_bytes as usize;
    if records[parse_end..].iter().any(|byte| *byte != 0) {
        return Err(DcqError::HardStop(
            "tail_pad_bytes must be zero-filled inside committed region",
        ));
    }

    let mut payloads = Vec::new();
    let mut cursor = 0usize;
    let mut framed_record_count = 0u32;
    let mut logical_record_count = 0u32;
    while cursor < parse_end {
        if cursor + DCS_RECORD_HEADER_BYTES > parse_end {
            return Err(DcqError::HardStop(
                "record header truncated inside committed region",
            ));
        }
        let mut header_bytes = [0u8; DCS_RECORD_HEADER_BYTES];
        header_bytes.copy_from_slice(&records[cursor..cursor + DCS_RECORD_HEADER_BYTES]);
        let record_header = RecordHeader::from_bytes(&header_bytes)
            .map_err(|_| DcqError::HardStop("invalid record header inside committed region"))?;
        let payload_len = record_header.record_len_bytes as usize;
        let stride = align_up(DCS_RECORD_HEADER_BYTES + payload_len, RECORD_ALIGN_BYTES);
        if cursor + stride > parse_end {
            return Err(DcqError::HardStop(
                "record stride exceeds block record region",
            ));
        }
        if records[cursor + DCS_RECORD_HEADER_BYTES + payload_len..cursor + stride]
            .iter()
            .any(|byte| *byte != 0)
        {
            return Err(DcqError::HardStop(
                "record padding must be zero inside committed region",
            ));
        }
        framed_record_count = framed_record_count
            .checked_add(1)
            .ok_or(DcqError::HardStop("committed framed record_count overflow"))?;
        let payload = &records
            [cursor + DCS_RECORD_HEADER_BYTES..cursor + DCS_RECORD_HEADER_BYTES + payload_len];
        if record_kind == RecordKind::NormalizedDbn {
            let max_record_bytes = u32::try_from(payload_len)
                .map_err(|_| DcqError::HardStop("NORMALIZED_DBN payload length exceeds u32"))?;
            let metadata =
                crate::append::derive_upstream_dbn_payload_metadata(payload, max_record_bytes)
                    .map_err(|_| {
                        DcqError::HardStop("invalid NORMALIZED_DBN payload in committed region")
                    })?;
            logical_record_count = logical_record_count
                .checked_add(metadata.record_count)
                .ok_or(DcqError::HardStop(
                    "committed NORMALIZED_DBN logical record_count overflow",
                ))?;
        } else {
            logical_record_count =
                logical_record_count
                    .checked_add(1)
                    .ok_or(DcqError::HardStop(
                        "committed logical record_count overflow",
                    ))?;
        }
        payloads.push(payload);
        cursor += stride;
    }
    if cursor != parse_end {
        return Err(DcqError::HardStop(
            "record-region length mismatch with parsed records",
        ));
    }
    Ok(DcsRecordRegion {
        payloads,
        framed_record_count,
        logical_record_count,
    })
}

/// Validate a DCS record region against the logical count in its block header.
pub fn validate_dcs_record_region<'a>(
    records: &'a [u8],
    record_kind: RecordKind,
    record_count: u32,
    tail_pad_bytes: u32,
) -> Result<DcsRecordRegion<'a>> {
    let parsed = parse_dcs_record_region(records, record_kind, tail_pad_bytes)?;
    if parsed.logical_record_count != record_count {
        return Err(DcqError::HardStop(
            "record-region logical record_count mismatch",
        ));
    }
    if record_kind != RecordKind::NormalizedDbn && parsed.framed_record_count != record_count {
        return Err(DcqError::HardStop(
            "record-region framed record_count mismatch",
        ));
    }
    Ok(parsed)
}

fn iter_record_payloads(
    records: &[u8],
    record_kind: RecordKind,
    record_count: u32,
    tail_pad_bytes: u32,
) -> Result<Vec<&[u8]>> {
    Ok(validate_dcs_record_region(records, record_kind, record_count, tail_pad_bytes)?.payloads)
}

fn validate_record_region_structure(
    records: &[u8],
    record_kind: RecordKind,
    record_count: u32,
    tail_pad_bytes: u32,
) -> Result<()> {
    validate_dcs_record_region(records, record_kind, record_count, tail_pad_bytes).map(|_| ())
}

fn validate_checkpoint_snapshot_bounds(
    marker: &CommitMarker,
    required_tailer_ids: &[u32],
    allowed_tailer_ids: &[u32],
    committed_corruption: impl FnOnce(&'static str) -> DcqError,
) -> Result<(Option<ReplayIndexCheckpointHint>, Vec<CheckpointEntry>)> {
    if marker.checkpoint_entry_count == 0 || marker.checkpoint_snapshot.is_empty() {
        if marker.committed_group_id == 0 && marker.committed_end_bytes == DATA_START as u64 {
            return Ok((None, Vec::new()));
        }
        return Err(DcqError::HardStop(
            "checkpoint snapshot missing required committed tailers",
        ));
    }

    if marker.checkpoint_entry_count < required_tailer_ids.len() as u32 {
        return Err(DcqError::HardStop(
            "checkpoint_entry_count too small for required committed tailers",
        ));
    }

    let entries = decode_checkpoint_snapshot_valid_entries(&marker.checkpoint_snapshot)?;
    let newest = select_newest_checkpoint_entries(
        marker,
        &entries,
        required_tailer_ids,
        allowed_tailer_ids,
        committed_corruption,
    )?;
    let newest_entries: Vec<CheckpointEntry> = newest.values().cloned().collect();
    validate_required_tailer_ids(&newest_entries, required_tailer_ids)?;

    let publisher_entry = newest.get(&TAILER_ID_PUBLISHER).ok_or(DcqError::HardStop(
        "required publisher checkpoint missing from snapshot",
    ))?;
    if decode_publisher_checkpoint_payload(&publisher_entry.payload).is_none() {
        return Err(DcqError::HardStop(
            "publisher checkpoint payload schema invalid",
        ));
    }

    let raw_terminal_entry = newest
        .get(&TAILER_ID_RAW_TERMINAL)
        .ok_or(DcqError::HardStop(
            "required raw_terminal checkpoint missing from snapshot",
        ))?;
    if decode_raw_terminal_checkpoint_payload(&raw_terminal_entry.payload).is_none() {
        return Err(DcqError::HardStop(
            "raw_terminal checkpoint payload schema invalid",
        ));
    }

    let Some(replay_index_hint_entry) = newest.get(&TAILER_ID_REPLAY_INDEX_HINT) else {
        return Ok((None, newest_entries));
    };
    Ok((
        decode_replay_index_checkpoint_hint(&replay_index_hint_entry.payload),
        newest_entries,
    ))
}

fn select_newest_checkpoint_entries(
    marker: &CommitMarker,
    entries: &[CheckpointEntry],
    required_tailer_ids: &[u32],
    allowed_tailer_ids: &[u32],
    committed_corruption: impl FnOnce(&'static str) -> DcqError,
) -> Result<BTreeMap<u32, CheckpointEntry>> {
    let mut newest_by_tailer: BTreeMap<u32, CheckpointEntry> = BTreeMap::new();
    for entry in entries {
        if !allowed_tailer_ids.contains(&entry.tailer_id) {
            return Err(DcqError::HardStop(
                "checkpoint snapshot contains unsupported tailer_id",
            ));
        }
        if entry.end_bytes_at_emit > marker.committed_end_bytes {
            if required_tailer_ids.contains(&entry.tailer_id) {
                return Err(committed_corruption(
                    "required checkpoint end_bytes_at_emit exceeds committed_end_bytes",
                ));
            }
            continue;
        }
        let replace = newest_by_tailer
            .get(&entry.tailer_id)
            .map(|current| (entry.epoch, entry.seq) > (current.epoch, current.seq))
            .unwrap_or(true);
        if replace {
            newest_by_tailer.insert(entry.tailer_id, entry.clone());
        }
    }
    Ok(newest_by_tailer)
}

fn decode_replay_index_checkpoint_hint(payload: &[u8]) -> Option<ReplayIndexCheckpointHint> {
    if payload.len() != 40 {
        return None;
    }
    let reserved = u32::from_le_bytes(payload[36..40].try_into().expect("u32"));
    if reserved != 0 {
        return None;
    }
    Some(ReplayIndexCheckpointHint {
        replay_index_checkpoint_end_bytes_at_emit: u64::from_le_bytes(
            payload[0..8].try_into().expect("u64"),
        ),
        replay_index_checkpoint_candidate_disposition_seq_next: u64::from_le_bytes(
            payload[8..16].try_into().expect("u64"),
        ),
        replay_index_checkpoint_replay_seq: u64::from_le_bytes(
            payload[16..24].try_into().expect("u64"),
        ),
        replay_index_checkpoint_group_id_at_emit: u64::from_le_bytes(
            payload[24..32].try_into().expect("u64"),
        ),
        replay_index_checkpoint_record_crc32c: u32::from_le_bytes(
            payload[32..36].try_into().expect("u32"),
        ),
    })
}

fn validate_replay_index_checkpoint_hint(
    scan_reader: &mut RecoveryScanReader,
    committed_end_bytes: u64,
    hint: ReplayIndexCheckpointHint,
    block_bytes_total_max: u64,
) -> Result<bool> {
    if hint.replay_index_checkpoint_end_bytes_at_emit > committed_end_bytes {
        return Ok(false);
    }
    if hint.replay_index_checkpoint_end_bytes_at_emit
        < DATA_START as u64 + (BLOCK_HEADER_BYTES + BLOCK_FOOTER_BYTES) as u64
    {
        return Ok(false);
    }
    let footer_offset = hint.replay_index_checkpoint_end_bytes_at_emit - BLOCK_FOOTER_BYTES as u64;
    let mut footer_bytes = [0u8; BLOCK_FOOTER_BYTES];
    read_exact_at_backend(scan_reader, footer_offset, &mut footer_bytes)
        .map_err(|_| committed_read_fault_hard_stop())?;
    let footer = match BlockFooter::from_bytes(&footer_bytes) {
        Ok(footer) => footer,
        Err(_) => return Ok(false),
    };
    let block_total = footer.block_bytes_total_copy as u64;
    if block_total < (BLOCK_HEADER_BYTES + BLOCK_FOOTER_BYTES) as u64
        || block_total > block_bytes_total_max
        || block_total > hint.replay_index_checkpoint_end_bytes_at_emit
    {
        return Ok(false);
    }
    let block_start = hint.replay_index_checkpoint_end_bytes_at_emit - block_total;
    if block_start < DATA_START as u64 {
        return Ok(false);
    }

    let mut records_scratch = Vec::new();
    let (block_header, meta, records) = match read_valid_block(
        scan_reader,
        block_start,
        committed_end_bytes,
        block_bytes_total_max,
        &mut records_scratch,
    ) {
        Ok(block) => block,
        Err(DcqError::Io(_)) => return Err(committed_read_fault_hard_stop()),
        Err(DcqError::HardStop(_)) => return Ok(false),
        Err(error) => return Err(error),
    };
    if meta.block_end != hint.replay_index_checkpoint_end_bytes_at_emit {
        return Ok(false);
    }
    if block_header.group_id != hint.replay_index_checkpoint_group_id_at_emit {
        return Ok(false);
    }
    if block_header.record_kind != RecordKind::ReplayIndexCheckpoint {
        return Ok(false);
    }

    for payload in iter_record_payloads(
        records,
        block_header.record_kind,
        block_header.record_count,
        block_header.tail_pad_bytes,
    )? {
        if payload.len() != 32 {
            continue;
        }
        if crc32c_of(payload) != hint.replay_index_checkpoint_record_crc32c {
            continue;
        }
        let candidate_disposition_seq_next =
            u64::from_le_bytes(payload[0..8].try_into().expect("u64"));
        let replay_seq = u64::from_le_bytes(payload[8..16].try_into().expect("u64"));
        let _group_id_at_emit = u64::from_le_bytes(payload[16..24].try_into().expect("u64"));
        let end_bytes_at_emit = u64::from_le_bytes(payload[24..32].try_into().expect("u64"));
        if candidate_disposition_seq_next
            != hint.replay_index_checkpoint_candidate_disposition_seq_next
            || replay_seq != hint.replay_index_checkpoint_replay_seq
            || end_bytes_at_emit != hint.replay_index_checkpoint_end_bytes_at_emit
        {
            continue;
        }
        return Ok(true);
    }

    Ok(false)
}

fn validate_tail_pad_zero(records: &[u8], tail_pad_bytes: u32) -> Result<()> {
    if tail_pad_bytes == 0 {
        return Ok(());
    }
    if tail_pad_bytes as usize > records.len() {
        return Err(DcqError::HardStop(
            "tail_pad_bytes exceeds block record region",
        ));
    }
    let tail_start = records.len() - tail_pad_bytes as usize;
    if records[tail_start..].iter().any(|byte| *byte != 0) {
        return Err(DcqError::HardStop(
            "tail_pad_bytes must be zero-filled inside committed region",
        ));
    }
    Ok(())
}

/// Classify a recovery parse failure.
pub fn classify_recovery_failure(failure_offset: u64, committed_end_bytes: u64) -> CorruptionClass {
    if failure_offset < committed_end_bytes {
        CorruptionClass::CorruptCommitted
    } else if failure_offset == committed_end_bytes {
        CorruptionClass::TailIncomplete
    } else {
        CorruptionClass::TailUncommitted
    }
}

/// Read raw marker slots for crash-harness debugging.
pub fn read_raw_marker_slots(
    segment_path: &Path,
) -> Result<(
    [u8; COMMIT_MARKER_SLOT_BYTES],
    [u8; COMMIT_MARKER_SLOT_BYTES],
)> {
    let mut file = File::open(segment_path)?;
    file.seek(SeekFrom::Start(SEGMENT_HEADER_BYTES as u64))?;
    let mut slot0 = [0u8; COMMIT_MARKER_SLOT_BYTES];
    let mut slot1 = [0u8; COMMIT_MARKER_SLOT_BYTES];
    file.read_exact(&mut slot0)?;
    file.read_exact(&mut slot1)?;
    Ok((slot0, slot1))
}

use crate::constants::SEGMENT_HEADER_BYTES;
