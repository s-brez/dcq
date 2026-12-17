impl SegmentScan {
    fn inspect_committed_block(&mut self) -> Result<()> {
        let scan_reader = &mut self.reader;
        let offset = self.committed.validated_end;
        let committed_end_bytes = self.marker.committed_end_bytes;
        let block_bytes_total_max = self.config.block_bytes_total_max;
        let header = &self.header;
        scan_reader.check_deadline()?;
        let (block_header, meta, records) = read_valid_block(
            scan_reader,
            offset,
            committed_end_bytes,
            block_bytes_total_max,
            &mut self.scratch,
        )
        .map_err(|err| map_committed_scan_error(err, "invalid block inside committed region"))?;
        update_committed_scan_truth(
            &mut self.committed,
            &block_header,
            records,
            meta.block_end,
            committed_end_bytes,
            header.dcq_kind,
            self.cursor_floor.is_some(),
        )?;
        self.committed.validated_end = meta.block_end;
        Ok(())
    }
}

fn validate_block_layout_bounds(
    block_header: &BlockHeader,
    block_total: u64,
    block_bytes_total_max: u64,
) -> Result<()> {
    if block_total > block_bytes_total_max {
        return Err(DcqError::HardStop(
            "committed block exceeds configured block_bytes_total_max",
        ));
    }
    let expected_total = (BLOCK_HEADER_BYTES as u64)
        .checked_add(block_header.records_bytes as u64)
        .and_then(|value| value.checked_add(BLOCK_FOOTER_BYTES as u64))
        .ok_or(DcqError::HardStop("committed block layout overflow"))?;
    if expected_total != block_total {
        return Err(DcqError::HardStop(
            "committed block records_bytes does not match block total",
        ));
    }
    if block_header.tail_pad_bytes > block_header.records_bytes {
        return Err(DcqError::HardStop(
            "committed block tail_pad_bytes exceeds records_bytes",
        ));
    }
    Ok(())
}

fn read_valid_block<'a>(
    scan_reader: &'a mut RecoveryScanReader,
    offset: u64,
    upper_bound: u64,
    block_bytes_total_max: u64,
    records_scratch: &'a mut Vec<u8>,
) -> Result<(BlockHeader, ParsedBlockMeta, &'a [u8])> {
    if offset + BLOCK_HEADER_BYTES as u64 > upper_bound {
        return Err(DcqError::HardStop("truncated block header"));
    }

    let mut header_bytes = [0u8; BLOCK_HEADER_BYTES];
    read_exact_at_backend(scan_reader, offset, &mut header_bytes)?;
    let block_header = BlockHeader::from_bytes(&header_bytes)
        .map_err(|_| DcqError::HardStop("invalid block header"))?;

    let block_total = block_header.block_bytes_total as u64;
    if block_total < (BLOCK_HEADER_BYTES + BLOCK_FOOTER_BYTES) as u64 {
        return Err(DcqError::HardStop("invalid block size"));
    }
    validate_block_layout_bounds(&block_header, block_total, block_bytes_total_max)?;
    if offset + block_total > upper_bound {
        return Err(DcqError::HardStop("block exceeds upper bound"));
    }

    let footer_offset = offset + block_total - BLOCK_FOOTER_BYTES as u64;
    let mut footer_bytes = [0u8; BLOCK_FOOTER_BYTES];
    read_exact_at_backend(scan_reader, footer_offset, &mut footer_bytes)?;
    let footer = BlockFooter::from_bytes(&footer_bytes)
        .map_err(|_| DcqError::HardStop("invalid block footer"))?;
    if footer.block_bytes_total_copy != block_header.block_bytes_total
        || footer.record_count_copy != block_header.record_count
    {
        return Err(DcqError::HardStop("block header/footer mismatch"));
    }

    let records_len = block_header.records_bytes as usize;
    let records_offset = offset + BLOCK_HEADER_BYTES as u64;
    let records = scan_reader.read_range_at(records_offset, records_len, records_scratch)?;

    if crc32c_of(records) != footer.block_crc32c {
        return Err(DcqError::HardStop("record-region CRC mismatch"));
    }
    validate_record_region_structure(
        records,
        block_header.record_kind,
        block_header.record_count,
        block_header.tail_pad_bytes,
    )?;
    validate_tail_pad_zero(records, block_header.tail_pad_bytes)?;

    Ok((
        block_header,
        ParsedBlockMeta {
            block_end: offset + block_total,
        },
        records,
    ))
}

fn update_committed_scan_truth(
    out: &mut CommittedScanResult,
    block_header: &BlockHeader,
    records: &[u8],
    block_end: u64,
    committed_end_bytes: u64,
    dcq_kind: DcqKind,
    enforce_partition_cursor_continuity: bool,
) -> Result<()> {
    if dcq_kind == DcqKind::Raw {
        if block_header.record_kind != RecordKind::RawCapture || block_header.record_count == 0 {
            return Err(DcqError::HardStop(
                "raw recovery requires nonempty RAW_CAPTURE blocks",
            ));
        }
        let next = block_header
            .record_seq_start
            .checked_add(u64::from(block_header.record_count))
            .ok_or(DcqError::HardStop(
                "raw sequence overflow during recovery scan",
            ))?;
        match &mut out.raw_record_range {
            Some(range) => {
                if range.end != block_header.record_seq_start {
                    return Err(DcqError::HardStop(
                        "raw committed records are not contiguous",
                    ));
                }
                range.end = next;
            }
            None => out.raw_record_range = Some(block_header.record_seq_start..next),
        }
    } else if dcq_kind == DcqKind::Candidate {
        // A raw writer checkpoint cannot prove candidate disposition.
        crate::tier::validate_tier_record_kind(dcq_kind, block_header.record_kind)?;
    }
    match block_header.record_kind {
        RecordKind::NormalizedDbn => {
            let end = block_header
                .record_seq_start
                .checked_add(block_header.record_count as u64)
                .ok_or(DcqError::HardStop(
                    "record sequence overflow during recovery scan",
                ))?;
            if dcq_kind == DcqKind::Candidate
                && enforce_partition_cursor_continuity
                && block_header.record_seq_start != out.committed_candidate_seq
            {
                return Err(DcqError::HardStop(
                    "NORMALIZED_DBN candidate sequence is non-contiguous with partition floor",
                ));
            }
            out.committed_candidate_seq = out.committed_candidate_seq.max(end);
        }
        RecordKind::QuarRaw | RecordKind::QuarDbn => {
            let end = block_header
                .record_seq_start
                .checked_add(block_header.record_count as u64)
                .ok_or(DcqError::HardStop(
                    "record sequence overflow during recovery scan",
                ))?;
            out.committed_candidate_seq = out.committed_candidate_seq.max(end);
        }
        RecordKind::ReplayIndexCheckpoint => {
            if block_header.record_seq_start != 0 {
                return Err(DcqError::HardStop(
                    "REPLAY_INDEX_CHECKPOINT block record_seq_start must be zero",
                ));
            }
            for payload in iter_record_payloads(
                records,
                block_header.record_kind,
                block_header.record_count,
                block_header.tail_pad_bytes,
            )? {
                let checkpoint = decode_replay_index_checkpoint_record(
                    payload,
                    block_header.group_id,
                    block_end,
                    committed_end_bytes,
                )?;
                let replace = out
                    .replay_index_checkpoints
                    .first()
                    .map(|current| {
                        checkpoint.replay_index_checkpoint_end_bytes_at_emit
                            > current.replay_index_checkpoint_end_bytes_at_emit
                    })
                    .unwrap_or(true);
                if replace {
                    out.replay_index_checkpoints.clear();
                    out.replay_index_checkpoints.push(checkpoint);
                }
            }
        }
        RecordKind::ReplayAdmitRange | RecordKind::ReplayExcludeRange | RecordKind::RawCapture => {}
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn reconstruct_replay_truth(
    scan_reader: &mut RecoveryScanReader,
    dcq_kind: DcqKind,
    committed_end_bytes: u64,
    committed_candidate_seq: u64,
    replay_index_checkpoints: &[ReplayIndexCheckpointHint],
    replay_index_hint: Option<ReplayIndexCheckpointHint>,
    config: RecoveryScanConfig,
    cursor_floor: Option<RecoveryCursorFloor>,
) -> Result<(ReplayTruth, RecoveryAuditTrace)> {
    if dcq_kind != DcqKind::Candidate {
        return Ok((ReplayTruth::default(), empty_replay_audit_trace()));
    }

    let partition_floor = cursor_floor.unwrap_or_default();
    let mut hint_reject_reason = None;
    let mut seed = ReplaySeed {
        source: if cursor_floor.is_some() {
            ReplaySeedSource::PartitionFloor
        } else {
            ReplaySeedSource::None
        },
        start_offset: DATA_START as u64,
        candidate_disposition_seq_next: partition_floor.candidate_disposition_seq_next,
        replay_seq: partition_floor.committed_replay_seq_next,
    };

    if let Some(hint) = replay_index_hint {
        if validate_replay_index_checkpoint_hint(
            scan_reader,
            committed_end_bytes,
            hint,
            config.block_bytes_total_max,
        )? {
            if hint.replay_index_checkpoint_candidate_disposition_seq_next
                < partition_floor.candidate_disposition_seq_next
                || hint.replay_index_checkpoint_replay_seq
                    < partition_floor.committed_replay_seq_next
            {
                hint_reject_reason = Some("hint_regressed_partition_floor");
            } else {
                seed = ReplaySeed {
                    source: ReplaySeedSource::Hint,
                    start_offset: hint.replay_index_checkpoint_end_bytes_at_emit,
                    candidate_disposition_seq_next: hint
                        .replay_index_checkpoint_candidate_disposition_seq_next,
                    replay_seq: hint.replay_index_checkpoint_replay_seq,
                };
            }
        } else {
            hint_reject_reason = Some("invalid_hint_reference");
        }
    }

    if matches!(
        seed.source,
        ReplaySeedSource::None | ReplaySeedSource::PartitionFloor
    ) {
        let lower_bound = if config.replay_index_checkpoint_required {
            committed_end_bytes.saturating_sub(config.replay_recovery_scan_bytes_max)
        } else {
            DATA_START as u64
        };
        if let Some(checkpoint) = replay_index_checkpoints
            .iter()
            .filter(|checkpoint| {
                checkpoint.replay_index_checkpoint_end_bytes_at_emit >= lower_bound
                    && checkpoint.replay_index_checkpoint_end_bytes_at_emit <= committed_end_bytes
                    && checkpoint.replay_index_checkpoint_candidate_disposition_seq_next
                        >= partition_floor.candidate_disposition_seq_next
                    && checkpoint.replay_index_checkpoint_replay_seq
                        >= partition_floor.committed_replay_seq_next
            })
            .max_by_key(|checkpoint| checkpoint.replay_index_checkpoint_end_bytes_at_emit)
        {
            seed = ReplaySeed {
                source: ReplaySeedSource::Scan,
                start_offset: checkpoint.replay_index_checkpoint_end_bytes_at_emit,
                candidate_disposition_seq_next: checkpoint
                    .replay_index_checkpoint_candidate_disposition_seq_next,
                replay_seq: checkpoint.replay_index_checkpoint_replay_seq,
            };
        }
    }

    let scan_bytes = committed_end_bytes.saturating_sub(seed.start_offset);
    if scan_bytes > config.replay_recovery_scan_bytes_max {
        return Err(DcqError::HardStop(
            "replay reconstruction exceeded bounded scan window",
        ));
    }

    let truth = scan_replay_from_seed(
        scan_reader,
        seed.start_offset,
        committed_end_bytes,
        committed_candidate_seq,
        seed.candidate_disposition_seq_next,
        seed.replay_seq,
        config.block_bytes_total_max,
    )?;

    let audit_trace = RecoveryAuditTrace {
        replay_seed_source: match seed.source {
            ReplaySeedSource::Hint => RecoveryReplaySeed::Hint,
            ReplaySeedSource::Scan => RecoveryReplaySeed::Scan,
            ReplaySeedSource::PartitionFloor => RecoveryReplaySeed::PartitionFloor,
            ReplaySeedSource::None => RecoveryReplaySeed::None,
        },
        hint_reject_reason,
        replay_scan_bytes_total: scan_bytes,
        read_hints_degraded: false,
        scan_backend_requested: RecoveryScanIoBackend::MmapPrefault,
        scan_backend_effective: RecoveryScanIoBackend::MmapPrefault,
        scan_backend_fallback_reason: None,
        publication_cache_hint_conflict: false,
    };
    Ok((truth, audit_trace))
}

fn empty_replay_audit_trace() -> RecoveryAuditTrace {
    RecoveryAuditTrace {
        replay_seed_source: RecoveryReplaySeed::None,
        hint_reject_reason: None,
        replay_scan_bytes_total: 0,
        read_hints_degraded: false,
        scan_backend_requested: RecoveryScanIoBackend::MmapPrefault,
        scan_backend_effective: RecoveryScanIoBackend::MmapPrefault,
        scan_backend_fallback_reason: None,
        publication_cache_hint_conflict: false,
    }
}

fn infer_retained_horizon_cursor_floor(
    scan_reader: &mut RecoveryScanReader,
    header: &SegmentHeader,
    committed_end_bytes: u64,
    block_bytes_total_max: u64,
    committed_candidate_seq: u64,
    committed_replay_seq_end: u64,
) -> Result<RecoveryCursorFloor> {
    if header.dcq_kind != DcqKind::Candidate {
        return Err(DcqError::HardStop(
            "retained horizon cursor inference requires a candidate segment",
        ));
    }
    if committed_end_bytes < DATA_START as u64 || committed_end_bytes > header.capacity_bytes {
        return Err(DcqError::HardStop(
            "retained horizon committed boundary outside segment capacity",
        ));
    }

    let mut records_scratch = Vec::new();
    let mut offset = DATA_START as u64;
    while offset < committed_end_bytes {
        scan_reader.check_deadline()?;
        let (block_header, meta, records) = read_valid_block(
            scan_reader,
            offset,
            committed_end_bytes,
            block_bytes_total_max,
            &mut records_scratch,
        )
        .map_err(|err| {
            map_committed_scan_error(
                err,
                "retained horizon inference observed malformed committed block",
            )
        })?;
        if block_header.record_kind == RecordKind::ReplayAdmitRange {
            if let Some(payload) = iter_record_payloads(
                records,
                block_header.record_kind,
                block_header.record_count,
                block_header.tail_pad_bytes,
            )?
            .into_iter()
            .next()
            {
                if payload.len() != 32 {
                    return Err(DcqError::HardStop(
                        "REPLAY_ADMIT_RANGE payload length must be 32 bytes",
                    ));
                }
                let committed_replay_seq_next =
                    u64::from_le_bytes(payload[16..24].try_into().expect("u64"));
                return RecoveryCursorFloor {
                    committed_candidate_seq,
                    candidate_disposition_seq_next: committed_candidate_seq,
                    committed_replay_seq_next,
                }
                .validate();
            }
        }
        offset = meta.block_end;
    }

    RecoveryCursorFloor {
        committed_candidate_seq,
        candidate_disposition_seq_next: committed_candidate_seq,
        committed_replay_seq_next: committed_replay_seq_end,
    }
    .validate()
}

fn scan_replay_from_seed(
    scan_reader: &mut RecoveryScanReader,
    scan_start: u64,
    committed_end_bytes: u64,
    committed_candidate_seq: u64,
    mut candidate_disposition_seq_next: u64,
    mut committed_replay_seq_next: u64,
    block_bytes_total_max: u64,
) -> Result<ReplayTruth> {
    if scan_start < DATA_START as u64 || scan_start > committed_end_bytes {
        return Err(DcqError::HardStop(
            "replay reconstruction start offset outside committed range",
        ));
    }

    let mut records_scratch = Vec::new();
    let mut offset = scan_start;
    while offset < committed_end_bytes {
        scan_reader.check_deadline()?;
        let (block_header, meta, records) = read_valid_block(
            scan_reader,
            offset,
            committed_end_bytes,
            block_bytes_total_max,
            &mut records_scratch,
        )
        .map_err(|err| {
            map_committed_scan_error(
                err,
                "replay reconstruction observed malformed committed block",
            )
        })?;

        match block_header.record_kind {
            RecordKind::ReplayAdmitRange => {
                if block_header.record_seq_start != 0 {
                    return Err(DcqError::HardStop(
                        "REPLAY_ADMIT_RANGE block record_seq_start must be zero",
                    ));
                }
                for payload in iter_record_payloads(
                    records,
                    block_header.record_kind,
                    block_header.record_count,
                    block_header.tail_pad_bytes,
                )? {
                    if payload.len() != 32 {
                        return Err(DcqError::HardStop(
                            "REPLAY_ADMIT_RANGE payload length must be 32 bytes",
                        ));
                    }
                    let candidate_seq_start =
                        u64::from_le_bytes(payload[0..8].try_into().expect("u64"));
                    let record_count = u32::from_le_bytes(payload[8..12].try_into().expect("u32"));
                    let flags = u32::from_le_bytes(payload[12..16].try_into().expect("u32"));
                    let replay_seq_start =
                        u64::from_le_bytes(payload[16..24].try_into().expect("u64"));
                    let reserved0 = u64::from_le_bytes(payload[24..32].try_into().expect("u64"));

                    if record_count == 0 {
                        return Err(DcqError::HardStop(
                            "REPLAY_ADMIT_RANGE record_count must be > 0",
                        ));
                    }
                    if flags != 0 || reserved0 != 0 {
                        return Err(DcqError::HardStop(
                            "REPLAY_ADMIT_RANGE flags/reserved fields invalid",
                        ));
                    }
                    if candidate_seq_start != candidate_disposition_seq_next {
                        return Err(DcqError::HardStop(
                            "REPLAY_ADMIT_RANGE candidate sequence is non-contiguous",
                        ));
                    }
                    if replay_seq_start != committed_replay_seq_next {
                        return Err(DcqError::HardStop(
                            "REPLAY_ADMIT_RANGE replay sequence is non-contiguous",
                        ));
                    }

                    let base_end = candidate_seq_start.checked_add(record_count as u64).ok_or(
                        DcqError::HardStop("REPLAY_ADMIT_RANGE candidate range overflow"),
                    )?;
                    if base_end > committed_candidate_seq {
                        return Err(DcqError::HardStop(
                            "REPLAY_ADMIT_RANGE range exceeds committed NORMALIZED_DBN extent",
                        ));
                    }

                    let replay_seq_end = replay_seq_start.checked_add(record_count as u64).ok_or(
                        DcqError::HardStop("REPLAY_ADMIT_RANGE replay range overflow"),
                    )?;

                    candidate_disposition_seq_next = base_end;
                    committed_replay_seq_next = replay_seq_end;
                }
            }
            RecordKind::ReplayExcludeRange => {
                if block_header.record_seq_start != 0 {
                    return Err(DcqError::HardStop(
                        "REPLAY_EXCLUDE_RANGE block record_seq_start must be zero",
                    ));
                }
                for payload in iter_record_payloads(
                    records,
                    block_header.record_kind,
                    block_header.record_count,
                    block_header.tail_pad_bytes,
                )? {
                    if payload.len() != 32 {
                        return Err(DcqError::HardStop(
                            "REPLAY_EXCLUDE_RANGE payload length must be 32 bytes",
                        ));
                    }
                    let candidate_seq_start =
                        u64::from_le_bytes(payload[0..8].try_into().expect("u64"));
                    let record_count = u32::from_le_bytes(payload[8..12].try_into().expect("u32"));
                    let reason_code = u32::from_le_bytes(payload[12..16].try_into().expect("u32"));
                    let reserved0 = u64::from_le_bytes(payload[16..24].try_into().expect("u64"));
                    let reserved1 = u64::from_le_bytes(payload[24..32].try_into().expect("u64"));

                    if record_count == 0 {
                        return Err(DcqError::HardStop(
                            "REPLAY_EXCLUDE_RANGE record_count must be > 0",
                        ));
                    }
                    if reason_code == 0 || reserved0 != 0 || reserved1 != 0 {
                        return Err(DcqError::HardStop(
                            "REPLAY_EXCLUDE_RANGE reason_code/reserved fields invalid",
                        ));
                    }
                    if candidate_seq_start != candidate_disposition_seq_next {
                        return Err(DcqError::HardStop(
                            "REPLAY_EXCLUDE_RANGE candidate sequence is non-contiguous",
                        ));
                    }

                    let base_end = candidate_seq_start.checked_add(record_count as u64).ok_or(
                        DcqError::HardStop("REPLAY_EXCLUDE_RANGE candidate range overflow"),
                    )?;
                    if base_end > committed_candidate_seq {
                        return Err(DcqError::HardStop(
                            "REPLAY_EXCLUDE_RANGE range exceeds committed NORMALIZED_DBN extent",
                        ));
                    }
                    candidate_disposition_seq_next = base_end;
                }
            }
            RecordKind::ReplayIndexCheckpoint => {
                if block_header.record_seq_start != 0 {
                    return Err(DcqError::HardStop(
                        "REPLAY_INDEX_CHECKPOINT block record_seq_start must be zero",
                    ));
                }
                for payload in iter_record_payloads(
                    records,
                    block_header.record_kind,
                    block_header.record_count,
                    block_header.tail_pad_bytes,
                )? {
                    let _ = decode_replay_index_checkpoint_record(
                        payload,
                        block_header.group_id,
                        meta.block_end,
                        committed_end_bytes,
                    )?;
                }
            }
            RecordKind::NormalizedDbn
            | RecordKind::RawCapture
            | RecordKind::QuarRaw
            | RecordKind::QuarDbn => {}
        }

        offset = meta.block_end;
    }

    Ok(ReplayTruth {
        candidate_disposition_seq_next,
        committed_replay_seq_next,
    })
}
