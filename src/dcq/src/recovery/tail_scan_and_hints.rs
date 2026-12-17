fn decode_replay_index_checkpoint_record(
    payload: &[u8],
    block_group_id: u64,
    block_end: u64,
    committed_end_bytes: u64,
) -> Result<ReplayIndexCheckpointHint> {
    if payload.len() != 32 {
        return Err(DcqError::HardStop(
            "REPLAY_INDEX_CHECKPOINT payload length must be 32 bytes",
        ));
    }

    let candidate_disposition_seq_next = u64::from_le_bytes(payload[0..8].try_into().expect("u64"));
    let replay_seq = u64::from_le_bytes(payload[8..16].try_into().expect("u64"));
    let group_id_at_emit = u64::from_le_bytes(payload[16..24].try_into().expect("u64"));
    let end_bytes_at_emit = u64::from_le_bytes(payload[24..32].try_into().expect("u64"));

    if group_id_at_emit != block_group_id {
        return Err(DcqError::HardStop(
            "REPLAY_INDEX_CHECKPOINT group_id_at_emit mismatch",
        ));
    }
    if end_bytes_at_emit > committed_end_bytes || end_bytes_at_emit > block_end {
        return Err(DcqError::HardStop(
            "REPLAY_INDEX_CHECKPOINT end_bytes_at_emit beyond committed boundary",
        ));
    }
    if end_bytes_at_emit != block_end {
        return Err(DcqError::HardStop(
            "REPLAY_INDEX_CHECKPOINT end_bytes_at_emit must match block end",
        ));
    }

    Ok(ReplayIndexCheckpointHint {
        replay_index_checkpoint_end_bytes_at_emit: end_bytes_at_emit,
        replay_index_checkpoint_candidate_disposition_seq_next: candidate_disposition_seq_next,
        replay_index_checkpoint_replay_seq: replay_seq,
        replay_index_checkpoint_group_id_at_emit: group_id_at_emit,
        replay_index_checkpoint_record_crc32c: crc32c_of(payload),
    })
}

struct TailScan {
    offset: u64,
    bound: u64,
    pipeline_head: u64,
    pipeline_tail: u64,
    pipeline_hints_degraded: bool,
}

impl TailScan {
    fn start(
        scan_reader: &RecoveryScanReader,
        scan_start: u64,
        scan_bound: u64,
        startup_scan_pipeline: ResolvedStartupScanPipeline,
    ) -> Result<Self> {
        if scan_bound < scan_start {
            return Err(tail_scan_fail_closed_bound_error());
        }

        let mut pipeline_hints_degraded = false;
        let mut pipeline_head = scan_start;
        let mut pipeline_tail = scan_start;
        if startup_scan_pipeline.enabled && startup_scan_pipeline.window_bytes != 0 {
            for _ in 0..startup_scan_pipeline.pipeline_depth {
                if pipeline_head >= scan_bound {
                    break;
                }
                let window_end = pipeline_head
                    .saturating_add(startup_scan_pipeline.window_bytes)
                    .min(scan_bound);
                pipeline_hints_degraded |= issue_scan_read_hints(
                    scan_reader.hint_file(),
                    pipeline_head,
                    window_end,
                    startup_scan_pipeline.page_size,
                    ScanHintMode::SequentialOnly,
                );
                pipeline_head = window_end;
            }
            pipeline_tail = scan_start
                .saturating_add(startup_scan_pipeline.window_bytes)
                .min(scan_bound);
        }

        Ok(Self {
            offset: scan_start,
            bound: scan_bound,
            pipeline_head,
            pipeline_tail,
            pipeline_hints_degraded,
        })
    }

    fn inspect_block(
        &mut self,
        scan_reader: &mut RecoveryScanReader,
        block_bytes_total_max: u64,
        startup_scan_pipeline: ResolvedStartupScanPipeline,
        records_scratch: &mut Vec<u8>,
    ) -> Result<Option<TailScanOutcome>> {
        let offset = self.offset;
        let scan_bound = self.bound;
        if offset == scan_bound {
            return Ok(Some(tail_scan_complete(
                offset,
                self.pipeline_hints_degraded,
            )));
        }
        scan_reader.check_deadline()?;
        if startup_scan_pipeline.enabled && offset >= self.pipeline_tail {
            self.pipeline_tail = self
                .pipeline_tail
                .saturating_add(startup_scan_pipeline.window_bytes)
                .min(scan_bound);
            if self.pipeline_head < scan_bound {
                let next_window_end = self
                    .pipeline_head
                    .saturating_add(startup_scan_pipeline.window_bytes)
                    .min(scan_bound);
                self.pipeline_hints_degraded |= issue_scan_read_hints(
                    scan_reader.hint_file(),
                    self.pipeline_head,
                    next_window_end,
                    startup_scan_pipeline.page_size,
                    ScanHintMode::SequentialOnly,
                );
                self.pipeline_head = next_window_end;
            }
            debug_assert!(self.pipeline_head >= self.pipeline_tail);
        }

        if offset + BLOCK_HEADER_BYTES as u64 > scan_bound {
            return Ok(Some(tail_scan_complete(
                scan_bound,
                self.pipeline_hints_degraded,
            )));
        }

        let mut header_bytes = [0u8; BLOCK_HEADER_BYTES];
        if read_exact_at_backend(scan_reader, offset, &mut header_bytes).is_err() {
            return Ok(Some(tail_scan_corruption_at(
                offset,
                self.pipeline_hints_degraded,
            )));
        }

        let block_header = match BlockHeader::from_bytes(&header_bytes) {
            Ok(header) => header,
            Err(_) => {
                return Ok(Some(tail_scan_corruption_at(
                    offset,
                    self.pipeline_hints_degraded,
                )));
            }
        };

        let block_total = block_header.block_bytes_total as u64;
        if block_total < (BLOCK_HEADER_BYTES + BLOCK_FOOTER_BYTES) as u64 {
            return Ok(Some(tail_scan_corruption_at(
                offset,
                self.pipeline_hints_degraded,
            )));
        }
        if offset + block_total > scan_bound {
            return Ok(Some(tail_scan_complete(
                scan_bound,
                self.pipeline_hints_degraded,
            )));
        }
        if block_total > block_bytes_total_max {
            return Ok(Some(tail_scan_corruption_at(
                offset,
                self.pipeline_hints_degraded,
            )));
        }

        let footer_offset = offset + block_total - BLOCK_FOOTER_BYTES as u64;
        let mut footer_bytes = [0u8; BLOCK_FOOTER_BYTES];
        if read_exact_at_backend(scan_reader, footer_offset, &mut footer_bytes).is_err() {
            return Ok(Some(tail_scan_corruption_at(
                offset,
                self.pipeline_hints_degraded,
            )));
        }

        let footer = match BlockFooter::from_bytes(&footer_bytes) {
            Ok(footer) => footer,
            Err(_) => {
                return Ok(Some(tail_scan_corruption_at(
                    offset,
                    self.pipeline_hints_degraded,
                )));
            }
        };

        if footer.block_bytes_total_copy != block_header.block_bytes_total
            || footer.record_count_copy != block_header.record_count
        {
            return Ok(Some(tail_scan_corruption_at(
                offset,
                self.pipeline_hints_degraded,
            )));
        }

        let records_len = block_header.records_bytes as usize;
        let records_offset = offset + BLOCK_HEADER_BYTES as u64;
        let records = match scan_reader.read_range_at(records_offset, records_len, records_scratch)
        {
            Ok(records) => records,
            Err(_) => {
                return Ok(Some(tail_scan_corruption_at(
                    offset,
                    self.pipeline_hints_degraded,
                )))
            }
        };

        if validate_tail_pad_zero(records, block_header.tail_pad_bytes).is_err() {
            return Ok(Some(tail_scan_corruption_at(
                offset,
                self.pipeline_hints_degraded,
            )));
        }

        if crc32c_of(records) != footer.block_crc32c {
            return Ok(Some(tail_scan_corruption_at(
                offset,
                self.pipeline_hints_degraded,
            )));
        }

        if validate_record_region_structure(
            records,
            block_header.record_kind,
            block_header.record_count,
            block_header.tail_pad_bytes,
        )
        .is_err()
        {
            return Ok(Some(tail_scan_corruption_at(
                offset,
                self.pipeline_hints_degraded,
            )));
        }

        self.offset += block_total;
        Ok(None)
    }
}

/// Return true when an OS errno indicates hint unsupported degradation.
pub fn recovery_hint_errno_is_unsupported(errno: i32) -> bool {
    #[cfg(unix)]
    {
        errno == nix::libc::EINVAL || errno == nix::libc::ENOSYS
    }
    #[cfg(not(unix))]
    {
        let _ = errno;
        false
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ScanHintMode {
    SequentialOnly,
    SequentialAndNoReuse,
}

fn read_exact_at_backend(
    scan_reader: &mut RecoveryScanReader,
    offset: u64,
    out: &mut [u8],
) -> std::io::Result<()> {
    scan_reader.read_exact_at(offset, out)
}

#[cfg(unix)]
fn read_exact_at_platform(file: &File, mut offset: u64, mut out: &mut [u8]) -> std::io::Result<()> {
    use std::os::unix::fs::FileExt;
    while !out.is_empty() {
        let n = file.read_at(out, offset)?;
        if n == 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                "unexpected EOF",
            ));
        }
        offset = offset.saturating_add(n as u64);
        out = &mut out[n..];
    }
    Ok(())
}

#[cfg(windows)]
fn read_exact_at_platform(file: &File, mut offset: u64, mut out: &mut [u8]) -> std::io::Result<()> {
    use std::os::windows::fs::FileExt;
    while !out.is_empty() {
        let n = file.seek_read(out, offset)?;
        if n == 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                "unexpected EOF",
            ));
        }
        offset = offset.saturating_add(n as u64);
        out = &mut out[n..];
    }
    Ok(())
}

#[cfg(not(any(unix, windows)))]
fn read_exact_at_platform(file: &File, offset: u64, out: &mut [u8]) -> std::io::Result<()> {
    let mut clone = file.try_clone()?;
    clone.seek(SeekFrom::Start(offset))?;
    clone.read_exact(out)
}

fn issue_scan_read_hints(
    hint_file: Option<&File>,
    range_start: u64,
    range_end: u64,
    page_size: u64,
    hint_mode: ScanHintMode,
) -> bool {
    #[cfg(unix)]
    let Some((aligned_offset, aligned_len)) = aligned_hint_range(range_start, range_end, page_size) else {
        return false;
    };

    #[cfg(not(unix))]
    let _ = (range_start, range_end, page_size, hint_mode);

    #[cfg(unix)]
    {
        let Ok(offset) = i64::try_from(aligned_offset) else {
            return true;
        };
        let Ok(len) = i64::try_from(aligned_len) else {
            return true;
        };
        let Some(hint_file) = hint_file else {
            return true;
        };

        let fd = hint_file.as_raw_fd();
        let mut degraded = false;
        if posix_fadvise(fd, offset, len, PosixFadviseAdvice::POSIX_FADV_SEQUENTIAL).is_err() {
            degraded = true;
        }

        if hint_mode == ScanHintMode::SequentialAndNoReuse {
            #[cfg(target_os = "linux")]
            {
                if let Err(errno) =
                    posix_fadvise(fd, offset, len, PosixFadviseAdvice::POSIX_FADV_NOREUSE)
                {
                    let _unsupported = recovery_hint_errno_is_unsupported(errno as i32);
                    degraded = true;
                }
            }
        }

        degraded
    }
    #[cfg(not(unix))]
    {
        let _ = hint_file;
        false
    }
}

#[cfg(unix)]
fn aligned_hint_range(range_start: u64, range_end: u64, page_size: u64) -> Option<(u64, u64)> {
    if page_size == 0 || range_end <= range_start {
        return None;
    }
    let aligned_start = range_start - (range_start % page_size);
    let aligned_end = range_end
        .checked_add(page_size - 1)?
        .checked_div(page_size)?
        .checked_mul(page_size)?;
    let aligned_len = aligned_end.saturating_sub(aligned_start);
    if aligned_len == 0 {
        return None;
    }
    Some((aligned_start, aligned_len))
}
