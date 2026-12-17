/// Recovery audit trace for hint and bounded-scan behavior.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecoveryAuditTrace {
    /// Replay reconstruction seed source.
    pub replay_seed_source: RecoveryReplaySeed,
    /// Reason a replay index or raw terminal hint was rejected, when present.
    pub hint_reject_reason: Option<&'static str>,
    /// Bytes scanned during replay reconstruction.
    pub replay_scan_bytes_total: u64,
    /// True when optional startup read hints degraded/unsupported.
    pub read_hints_degraded: bool,
    /// Requested startup scan backend from config.
    pub scan_backend_requested: RecoveryScanIoBackend,
    /// Effective startup scan backend after runtime fallback resolution.
    pub scan_backend_effective: RecoveryScanIoBackend,
    /// Backend fallback reason when effective backend differs from requested.
    pub scan_backend_fallback_reason: Option<&'static str>,
    /// True when a non-authoritative publication-cache hint conflicted with
    /// CommitMarker + scan truth and was discarded.
    pub publication_cache_hint_conflict: bool,
}

/// Validated partition cursor floor supplied to one segment recovery scan.
///
/// Candidate and replay cursors are partition-global, while DCS data offsets
/// restart at [`DATA_START`] for every segment generation. A non-initial
/// candidate segment therefore requires preceding durable partition state to
/// cross-check carried CommitMarker cursors.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct RecoveryCursorFloor {
    /// Exclusive committed candidate-record sequence before this segment.
    pub committed_candidate_seq: u64,
    /// Exclusive terminalized candidate-record sequence before this segment.
    pub candidate_disposition_seq_next: u64,
    /// Exclusive replay-record sequence before this segment.
    pub committed_replay_seq_next: u64,
}

impl RecoveryCursorFloor {
    /// Validate the partition-global cursor ordering invariant.
    pub fn validate(self) -> Result<Self> {
        if self.candidate_disposition_seq_next > self.committed_candidate_seq {
            return Err(DcqError::HardStop(
                "recovery cursor floor candidate disposition exceeds committed candidate",
            ));
        }
        if self.committed_replay_seq_next > self.candidate_disposition_seq_next {
            return Err(DcqError::HardStop(
                "recovery cursor floor replay exceeds candidate disposition",
            ));
        }
        Ok(self)
    }
}

/// Recovery corruption class.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CorruptionClass {
    /// Corruption occurred within committed bytes.
    CorruptCommitted,
    /// Tail bytes are incomplete/truncated past committed boundary.
    TailIncomplete,
    /// Uncommitted tail bytes present.
    TailUncommitted,
}

/// Recovery result for one segment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecoveryScanResult {
    /// Selected committed group id.
    pub committed_group_id: u64,
    /// Reconstructed exclusive candidate-record sequence cursor.
    pub committed_candidate_seq: u64,
    /// Reconstructed exclusive terminalized candidate-record sequence cursor.
    pub candidate_disposition_seq_next: u64,
    /// Reconstructed exclusive replay-record sequence cursor.
    pub committed_replay_seq_next: u64,
    /// Durable committed boundary from CommitMarker validation.
    pub durable_committed_end_bytes: u64,
    /// Forward validated boundary in bounded tail scan.
    pub scan_validated_end: u64,
    /// Derived committed end bytes.
    pub committed_end_bytes: u64,
    /// Contiguous raw record range validated from committed blocks, when present.
    pub raw_record_range: Option<std::ops::Range<u64>>,
    /// Corruption class when classification is non-clean.
    pub corruption: Option<CorruptionClass>,
    /// Newest validated checkpoint snapshot entries bounded by committed bytes.
    pub checkpoint_snapshot_entries: Vec<CheckpointEntry>,
    /// Recovery audit trace.
    pub audit_trace: RecoveryAuditTrace,
}

/// Authoritative committed-boundary resolution for `mmap_shared_async`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MmapSharedAsyncBoundary {
    /// Durable committed boundary from validated CommitMarker evidence.
    pub durable_committed_end_bytes: u64,
    /// Committed boundary allowed for external side effects.
    pub committed_end_bytes: u64,
    /// True when an internal publication-cache hint was ignored.
    pub publication_cache_hint_ignored: bool,
}

/// Resolve the side-effect boundary from committed and visible progress.
///
/// `sealed_end_bytes` is internal-only and may be ahead of committed
/// durability. External side effects must never advance beyond committed bytes.
pub fn resolve_external_side_effect_boundary(
    committed_end_bytes: u64,
    sealed_end_bytes: u64,
) -> Result<u64> {
    if committed_end_bytes < DATA_START as u64 {
        return Err(DcqError::HardStop(
            "committed_end_bytes below DATA_START in side-effect boundary resolution",
        ));
    }
    if sealed_end_bytes < committed_end_bytes {
        return Err(DcqError::HardStop(
            "sealed_end_bytes regressed below committed_end_bytes",
        ));
    }
    Ok(committed_end_bytes)
}

/// Resolve authoritative committed boundary for `mmap_shared_async`.
///
/// Boundary authority is CommitMarker + scan truth. Publication-cache hints are
/// non-authoritative and may only be treated as internal hints.
pub fn resolve_mmap_shared_async_committed_boundary(
    marker_committed_end_bytes: u64,
    scan_validated_end: u64,
    publication_cache_committed_end_hint: Option<u64>,
) -> Result<MmapSharedAsyncBoundary> {
    if marker_committed_end_bytes < DATA_START as u64 {
        return Err(DcqError::HardStop(
            "CommitMarker committed_end_bytes below DATA_START",
        ));
    }
    if scan_validated_end < marker_committed_end_bytes {
        return Err(DcqError::HardStop(
            "scan_validated_end regressed below CommitMarker committed_end_bytes",
        ));
    }

    let committed_end_bytes =
        resolve_external_side_effect_boundary(marker_committed_end_bytes, scan_validated_end)?;
    let publication_cache_hint_ignored = publication_cache_committed_end_hint
        .map(|hint| hint != committed_end_bytes)
        .unwrap_or(false);

    Ok(MmapSharedAsyncBoundary {
        durable_committed_end_bytes: marker_committed_end_bytes,
        committed_end_bytes,
        publication_cache_hint_ignored,
    })
}

/// Recovery summary for one segment discovered in partition scan.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PartitionRecoverySegmentResult {
    /// Segment id.
    pub segment_id: u64,
    /// Segment file path.
    pub segment_path: PathBuf,
    /// Recovery output for this segment.
    pub result: RecoveryScanResult,
}

/// Bounded recovery scan knobs resolved at startup.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RecoveryScanConfig {
    /// Resolved maximum uncommitted bytes window.
    pub max_uncommitted_bytes_resolved: u64,
    /// Resolved maximum block size.
    pub block_bytes_total_max: u64,
    /// Runtime page size in bytes.
    pub page_size: u64,
    /// Maximum bytes allowed for replay reconstruction scan.
    pub replay_recovery_scan_bytes_max: u64,
    /// Require checkpoint-bounded replay reconstruction when true.
    pub replay_index_checkpoint_required: bool,
    /// Startup scan backend selection.
    pub scan_io_backend: RecoveryScanIoBackend,
    /// Optional startup scan pipeline window bytes (`0` disables pipeline mode).
    pub startup_scan_window_bytes: u64,
    /// Optional startup scan pipeline depth (`>=1`).
    pub startup_scan_pipeline_depth: u32,
}

/// Recovery startup scan backend selection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecoveryScanIoBackend {
    /// Baseline mmap-prefault scan path.
    MmapPrefault,
    /// Linux-only pread scan path.
    Pread,
    /// Linux-only pread scan path with dontcache hints.
    PreadDontcache,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct ResolvedScanBackend {
    requested: RecoveryScanIoBackend,
    effective: RecoveryScanIoBackend,
    fallback_reason: Option<&'static str>,
}

#[derive(Debug)]
struct RecoveryScanReader {
    file: File,
    deadline: Option<RecoveryScanLimit>,
    hint_file: Option<File>,
    scan_io_backend: RecoveryScanIoBackend,
    mmap: Option<Mmap>,
    mmap_setup_failed: bool,
    positioned_fallback_used: bool,
}
