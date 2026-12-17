use super::*;

/// Resolved writeback bounds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ResolvedWritebackBounds {
    /// Proactive writeback stride.
    pub stride_bytes: u64,
    /// Proactive writeback window.
    pub window_bytes: u64,
    /// Effective writeback bytes/sec cap.
    pub max_bytes_per_sec: u64,
}

/// Input values for writeback bound resolution.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WritebackBoundsInput {
    /// Proactive writeback stride.
    pub stride_bytes: u64,
    /// Proactive writeback window.
    pub window_bytes: u64,
    /// Effective writeback bytes/sec cap.
    pub max_bytes_per_sec: u64,
    /// Optional adaptive stride minimum.
    pub stride_min: Option<u64>,
    /// Optional adaptive stride maximum.
    pub stride_max: Option<u64>,
    /// Optional adaptive window minimum.
    pub window_min: Option<u64>,
    /// Optional adaptive window maximum.
    pub window_max: Option<u64>,
    /// Optional adaptive rate minimum.
    pub rate_min: Option<u64>,
    /// Optional adaptive rate maximum.
    pub rate_max: Option<u64>,
    /// Runtime page size.
    pub page_size_bytes: u64,
    /// Whether adaptive bounds are enabled.
    pub adaptive_enabled: bool,
}

/// Resolve proactive writeback bounds with mandatory clamp rules.
pub fn resolve_writeback_bounds(input: WritebackBoundsInput) -> Result<ResolvedWritebackBounds> {
    let WritebackBoundsInput {
        stride_bytes,
        window_bytes,
        max_bytes_per_sec,
        stride_min,
        stride_max,
        window_min,
        window_max,
        rate_min,
        rate_max,
        page_size_bytes,
        adaptive_enabled,
    } = input;
    if page_size_bytes == 0 {
        return Err(DcqError::InvalidFormat("page_size_bytes", "must be > 0"));
    }
    if stride_bytes == 0
        || window_bytes == 0
        || max_bytes_per_sec == 0
        || stride_bytes % page_size_bytes != 0
        || window_bytes % page_size_bytes != 0
    {
        return Err(DcqError::FailClosed(
            "writeback stride/window/rate must be >0 and page-aligned",
        ));
    }
    if window_bytes > stride_bytes {
        return Err(DcqError::FailClosed(
            "proactive_writeback_window_bytes must be <= proactive_writeback_stride_bytes",
        ));
    }

    let mut resolved_stride = stride_bytes;
    let mut resolved_window = window_bytes;
    let mut resolved_rate = max_bytes_per_sec;
    if adaptive_enabled {
        let Some(stride_min) = stride_min else {
            return Err(DcqError::FailClosed(
                "adaptive writeback requires proactive_writeback_stride_bytes_min",
            ));
        };
        let Some(stride_max) = stride_max else {
            return Err(DcqError::FailClosed(
                "adaptive writeback requires proactive_writeback_stride_bytes_max",
            ));
        };
        let Some(window_min) = window_min else {
            return Err(DcqError::FailClosed(
                "adaptive writeback requires proactive_writeback_window_bytes_min",
            ));
        };
        let Some(window_max) = window_max else {
            return Err(DcqError::FailClosed(
                "adaptive writeback requires proactive_writeback_window_bytes_max",
            ));
        };
        let Some(rate_min) = rate_min else {
            return Err(DcqError::FailClosed(
                "adaptive writeback requires writeback_max_bytes_per_sec_min",
            ));
        };
        let Some(rate_max) = rate_max else {
            return Err(DcqError::FailClosed(
                "adaptive writeback requires writeback_max_bytes_per_sec_max",
            ));
        };
        validate_minmax_u64_bounds(
            "proactive_writeback_stride_bytes_[min|max]",
            stride_min,
            stride_max,
        )?;
        validate_minmax_u64_bounds(
            "proactive_writeback_window_bytes_[min|max]",
            window_min,
            window_max,
        )?;
        validate_minmax_u64_bounds("writeback_max_bytes_per_sec_[min|max]", rate_min, rate_max)?;
        if stride_min % page_size_bytes != 0
            || stride_max % page_size_bytes != 0
            || window_min % page_size_bytes != 0
            || window_max % page_size_bytes != 0
        {
            return Err(DcqError::FailClosed(
                "adaptive writeback min/max bounds must be page-aligned",
            ));
        }
        resolved_stride = resolved_stride.clamp(stride_min, stride_max);
        resolved_window = resolved_window.clamp(window_min, window_max);
        resolved_rate = resolved_rate.clamp(rate_min, rate_max);
    }

    if resolved_window > resolved_stride {
        return Err(DcqError::FailClosed(
            "resolved proactive_writeback_window_bytes must be <= resolved stride",
        ));
    }
    Ok(ResolvedWritebackBounds {
        stride_bytes: resolved_stride,
        window_bytes: resolved_window,
        max_bytes_per_sec: resolved_rate,
    })
}

/// Validate roll guard safety-factor lower bound.
pub fn validate_roll_guard_safety_factor(roll_guard_safety_factor: f64) -> Result<()> {
    if !roll_guard_safety_factor.is_finite() {
        return Err(DcqError::FailClosed(
            "roll_guard_safety_factor must be finite and >= 1.0",
        ));
    }
    if roll_guard_safety_factor < 1.0 {
        return Err(DcqError::FailClosed(
            "roll_guard_safety_factor must be >= 1.0",
        ));
    }
    Ok(())
}

/// Validate block-bytes-total upper bound (`u32` fit).
pub fn validate_block_bytes_total_max_u32(block_bytes_total_max: u64) -> Result<()> {
    if block_bytes_total_max > u32::MAX as u64 {
        return Err(DcqError::FailClosed(
            "block_bytes_total_max must fit in u32",
        ));
    }
    Ok(())
}

/// Validate barrier coordinator in-flight bounds.
pub fn validate_barrier_coordinator_inflight(
    barrier_coordinator_enabled: bool,
    barrier_coordinator_max_in_flight: u64,
    barrier_coordinator_max_in_flight_min: Option<u64>,
    barrier_coordinator_max_in_flight_max: Option<u64>,
) -> Result<()> {
    if barrier_coordinator_enabled && barrier_coordinator_max_in_flight == 0 {
        return Err(DcqError::FailClosed(
            "barrier_coordinator_max_in_flight must be >= 1 when enabled",
        ));
    }
    if let (Some(min), Some(max)) = (
        barrier_coordinator_max_in_flight_min,
        barrier_coordinator_max_in_flight_max,
    ) {
        validate_minmax_u64_bounds("barrier_coordinator_max_in_flight_[min|max]", min, max)?;
        if barrier_coordinator_max_in_flight < min || barrier_coordinator_max_in_flight > max {
            return Err(DcqError::FailClosed(
                "barrier_coordinator_max_in_flight outside configured bounds",
            ));
        }
    }
    Ok(())
}

/// Validate mandatory single-pass CRC setting.
pub fn validate_single_pass_crc_required(require_single_pass_crc32c: bool) -> Result<()> {
    if !require_single_pass_crc32c {
        return Err(DcqError::FailClosed(
            "require_single_pass_crc32c must be true",
        ));
    }
    Ok(())
}

/// Validate records-region upper bound formula.
pub fn validate_records_bytes_max_bound(
    records_bytes_max: u64,
    commit_max_records: u64,
    record_stride_max: u64,
    tail_pad_bytes_max: u64,
) -> Result<()> {
    if records_bytes_max == 0 || commit_max_records == 0 || record_stride_max == 0 {
        return Err(DcqError::FailClosed(
            "records_bytes_max/commit_max_records/record_stride_max must be > 0",
        ));
    }
    let max_allowed = commit_max_records
        .checked_mul(record_stride_max)
        .and_then(|value| value.checked_add(tail_pad_bytes_max))
        .ok_or(DcqError::FailClosed(
            "records_bytes_max bound arithmetic overflow",
        ))?;
    if records_bytes_max > max_allowed {
        return Err(DcqError::FailClosed(
            "records_bytes_max exceeds derived upper bound",
        ));
    }
    Ok(())
}

/// Validate commit-max-bytes constraints by tier and source kind.
pub fn validate_commit_max_bytes_bounds(
    dcq_kind: DcqKind,
    source_kind: SourceKind,
    commit_max_bytes: u64,
    max_record_bytes: u32,
    max_raw_record_bytes: u32,
    quar_diag_max_bytes: u32,
) -> Result<()> {
    if commit_max_bytes > u32::MAX as u64 {
        return Err(DcqError::FailClosed("commit_max_bytes must fit in u32"));
    }
    if source_kind == SourceKind::UpstreamDbn && max_raw_record_bytes < max_record_bytes {
        return Err(DcqError::FailClosed(
            "source_kind=upstream_dbn requires max_raw_record_bytes >= max_record_bytes",
        ));
    }
    if commit_max_bytes == 0 {
        return Ok(());
    }
    let required_min = match dcq_kind {
        DcqKind::Raw => max_raw_record_bytes as u64,
        DcqKind::Candidate => max_record_bytes as u64,
        DcqKind::Quarantine => (max_record_bytes.max(max_raw_record_bytes) as u64)
            .saturating_add(quar_diag_max_bytes as u64),
    };
    if commit_max_bytes < required_min {
        return Err(DcqError::FailClosed(
            "commit_max_bytes below mandatory tier minimum",
        ));
    }
    Ok(())
}

/// Validate fastqueue capacity/stride relationship.
pub fn validate_fastqueue_capacity(
    fastqueue_capacity_bytes: u64,
    fastqueue_header_bytes: u64,
    record_stride_bytes: u64,
) -> Result<()> {
    if fastqueue_capacity_bytes <= fastqueue_header_bytes {
        return Err(DcqError::FailClosed(
            "fastqueue_capacity_bytes must exceed fastqueue header bytes",
        ));
    }
    if record_stride_bytes > fastqueue_capacity_bytes {
        return Err(DcqError::FailClosed(
            "record_stride_bytes cannot exceed fastqueue_capacity_bytes",
        ));
    }
    Ok(())
}

/// Validate no-bp FastQueue payload/capacity invariants before ingest starts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FastQueueNoBpPayloadContractInput {
    /// Configured FastQueue capacity bytes.
    pub fastqueue_capacity_bytes: u64,
    /// ABI header `queue_bytes` read from FastQueue.
    pub fastqueue_queue_bytes_header: u64,
    /// Configured maximum FastQueue payload bytes.
    pub fastqueue_max_payload_bytes: u64,
    /// FastQueue ABI block-alignment bytes.
    pub fastqueue_block_alignment_bytes: u64,
    /// FastQueue ABI write-counter reservation block bytes; 0 disables caching.
    pub fastqueue_write_block_bytes: u64,
    /// Maximum FastQueue record stride bytes for the payload bound.
    pub fastqueue_record_stride_bytes: u64,
    /// Adapter scratch buffer capacity bytes.
    pub adapter_scratch_bytes: u64,
    /// Raw-ingress sink capacity bytes.
    pub sink_capacity_bytes: u64,
    /// Expected peak ingest bytes/sec.
    pub expected_peak_ingest_bytes_per_sec: u64,
    /// Tolerated no-bp consumer stall window in microseconds.
    pub consumer_stall_budget_us: u64,
}

/// Validate full no-bp FastQueue startup geometry and peak-stall capacity.
pub fn validate_fastqueue_no_bp_payload_contract(
    input: FastQueueNoBpPayloadContractInput,
) -> Result<()> {
    validate_fastqueue_capacity_matches_header(
        input.fastqueue_capacity_bytes,
        input.fastqueue_queue_bytes_header,
    )?;
    if input.fastqueue_max_payload_bytes == 0 {
        return Err(DcqError::FailClosed(
            "fastqueue_max_payload_bytes must be > 0 for no_bp ingest",
        ));
    }
    if input.fastqueue_record_stride_bytes == 0 {
        return Err(DcqError::FailClosed(
            "fastqueue_record_stride_bytes must be > 0 for no_bp ingest",
        ));
    }
    if input.fastqueue_record_stride_bytes > input.fastqueue_capacity_bytes {
        return Err(DcqError::FailClosed(
            "fastqueue_record_stride_bytes cannot exceed fastqueue_capacity_bytes",
        ));
    }
    let block_alignment = u32::try_from(input.fastqueue_block_alignment_bytes)
        .map_err(|_| DcqError::FailClosed("fastqueue_block_alignment_bytes exceeds u32"))?;
    if !fastqueue::is_power_of_two_u32(block_alignment) || block_alignment < 8 {
        return Err(DcqError::FailClosed(
            "fastqueue_block_alignment_bytes must be a power of two and >= 8",
        ));
    }
    if !input
        .fastqueue_capacity_bytes
        .is_multiple_of(input.fastqueue_block_alignment_bytes)
    {
        return Err(DcqError::FailClosed(
            "fastqueue_capacity_bytes must be a multiple of fastqueue_block_alignment_bytes",
        ));
    }
    validate_fastqueue_write_block_bytes(
        input.fastqueue_write_block_bytes,
        input.fastqueue_block_alignment_bytes,
        input.fastqueue_capacity_bytes,
    )?;
    let max_payload_bytes = usize::try_from(input.fastqueue_max_payload_bytes)
        .map_err(|_| DcqError::FailClosed("fastqueue_max_payload_bytes exceeds platform usize"))?;
    let minimum_stride = fastqueue::record_stride_bytes(max_payload_bytes, block_alignment as usize)
        .ok_or(DcqError::FailClosed(
            "fastqueue max payload and alignment overflow no_bp stride proof",
        ))? as u64;
    if input.fastqueue_record_stride_bytes < minimum_stride {
        return Err(DcqError::FailClosed(
            "fastqueue_record_stride_bytes must cover aligned max-payload FastQueue stride",
        ));
    }
    if input.adapter_scratch_bytes < input.fastqueue_max_payload_bytes {
        return Err(DcqError::FailClosed(
            "no_bp FastQueue adapter scratch capacity must cover FastQueue max payload bytes",
        ));
    }
    if input.sink_capacity_bytes < input.fastqueue_max_payload_bytes {
        return Err(DcqError::FailClosed(
            "no_bp raw-capture sink capacity must cover FastQueue max payload bytes",
        ));
    }
    validate_fastqueue_no_bp_peak_stall_capacity(
        input.fastqueue_capacity_bytes,
        input.fastqueue_record_stride_bytes,
        input.fastqueue_block_alignment_bytes,
        input.fastqueue_write_block_bytes,
        input.expected_peak_ingest_bytes_per_sec,
        input.consumer_stall_budget_us,
    )?;
    Ok(())
}

/// Validate no-bp FastQueue write-counter block sizing against the ABI and capacity.
pub fn validate_fastqueue_write_block_bytes(
    fastqueue_write_block_bytes: u64,
    fastqueue_block_alignment_bytes: u64,
    fastqueue_capacity_bytes: u64,
) -> Result<()> {
    if fastqueue_write_block_bytes == 0 {
        return Ok(());
    }
    let write_block = u32::try_from(fastqueue_write_block_bytes)
        .map_err(|_| DcqError::FailClosed("fastqueue_write_block_bytes exceeds u32"))?;
    if !fastqueue::is_power_of_two_u32(write_block) {
        return Err(DcqError::FailClosed(
            "fastqueue_write_block_bytes must be 0 or a power of two",
        ));
    }
    if fastqueue_write_block_bytes < fastqueue_block_alignment_bytes {
        return Err(DcqError::FailClosed(
            "fastqueue_write_block_bytes must be >= fastqueue_block_alignment_bytes when enabled",
        ));
    }
    if !fastqueue_write_block_bytes.is_multiple_of(fastqueue_block_alignment_bytes) {
        return Err(DcqError::FailClosed(
            "fastqueue_write_block_bytes must be a multiple of fastqueue_block_alignment_bytes",
        ));
    }
    if fastqueue_write_block_bytes > fastqueue_capacity_bytes {
        return Err(DcqError::FailClosed(
            "fastqueue_write_block_bytes cannot exceed fastqueue_capacity_bytes",
        ));
    }
    Ok(())
}

/// Validate no-bp FastQueue capacity against expected peak ingest and a bounded
/// durability-consumer stall window before ingest starts.
pub fn validate_fastqueue_no_bp_peak_stall_capacity(
    fastqueue_capacity_bytes: u64,
    fastqueue_record_stride_bytes: u64,
    fastqueue_block_alignment_bytes: u64,
    fastqueue_write_block_bytes: u64,
    expected_peak_ingest_bytes_per_sec: u64,
    consumer_stall_budget_us: u64,
) -> Result<()> {
    if expected_peak_ingest_bytes_per_sec == 0 {
        return Err(DcqError::FailClosed(
            "expected_peak_ingest_bytes_per_sec must be > 0 for no_bp FastQueue sizing",
        ));
    }
    if consumer_stall_budget_us == 0 {
        return Err(DcqError::FailClosed(
            "consumer_stall_budget_us must be > 0 for no_bp FastQueue sizing",
        ));
    }
    validate_fastqueue_write_block_bytes(
        fastqueue_write_block_bytes,
        fastqueue_block_alignment_bytes,
        fastqueue_capacity_bytes,
    )?;
    let bytes_at_peak = (u128::from(expected_peak_ingest_bytes_per_sec)
        .saturating_mul(u128::from(consumer_stall_budget_us))
        .saturating_add(999_999))
        / 1_000_000;
    let write_counter_reservation_slack_bytes =
        fastqueue_write_block_bytes.saturating_sub(fastqueue_block_alignment_bytes);
    let required = u128::from(fastqueue_record_stride_bytes)
        .saturating_add(u128::from(write_counter_reservation_slack_bytes))
        .saturating_add(bytes_at_peak);
    if required > u128::from(fastqueue_capacity_bytes) {
        return Err(DcqError::FailClosed(
            "fastqueue_capacity_bytes cannot cover expected peak ingest during the configured no_bp consumer stall budget",
        ));
    }
    Ok(())
}

/// Validate strict FastQueue capacity equality against ABI header `queue_bytes`.
pub fn validate_fastqueue_capacity_matches_header(
    fastqueue_capacity_bytes: u64,
    fastqueue_queue_bytes_header: u64,
) -> Result<()> {
    if fastqueue_capacity_bytes == 0 || fastqueue_queue_bytes_header == 0 {
        return Err(DcqError::FailClosed(
            "fastqueue capacity and header queue_bytes must be > 0",
        ));
    }
    if fastqueue_capacity_bytes != fastqueue_queue_bytes_header {
        return Err(DcqError::FailClosed(
            "fastqueue_capacity_bytes must equal FastQueue ABI queue_bytes",
        ));
    }
    Ok(())
}

/// Reject forbidden legacy FastQueue / tailer-prefault configuration keys.
pub fn validate_legacy_fastqueue_keys_absent(config: &Map<String, Value>) -> Result<()> {
    for key in LEGACY_FASTQUEUE_FORBIDDEN_KEYS {
        if config.contains_key(*key) {
            return Err(DcqError::FailClosed(
                "legacy fastqueue/tailer-prefault config key is forbidden",
            ));
        }
    }
    Ok(())
}
