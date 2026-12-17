use dcq_hot_metrics::MetricCatalogId;

use crate::identity::DcqKind;

pub(super) const DCQ_KIND_COUNT: usize = 3;
pub(super) const DCQ_INCIDENT_REASON_CLASS_COUNT: usize = 17;
pub(super) const DCQ_COMMIT_LATENCY_BUCKET_COUNT: usize = 12;
pub(super) const DCQ_TAILER_COUNT: usize = 2;

/// Fixed commit-latency histogram buckets in microseconds.
pub const DCQ_COMMIT_LATENCY_US_BUCKETS: [u64; DCQ_COMMIT_LATENCY_BUCKET_COUNT] = [
    10, 25, 50, 100, 250, 500, 1_000, 2_500, 5_000, 10_000, 50_000, 60_000_000,
];

/// DCQ hot metric catalog id.
///
/// This fixed identity is intentionally independent of Prometheus names and
/// JSON fields. Cold adapters map records to presentation surfaces.
pub const DCQ_HOT_METRIC_CATALOG_ID: MetricCatalogId =
    MetricCatalogId::from_u128(0xdc01_0000_0000_0000_0000_0000_0000_0001);

/// Snapshot freshness bound used by the initial in-process cold publisher.
pub const DCQ_HOT_METRIC_FRESHNESS_BOUND_NS: u64 = 1_000_000_000;

/// Maximum records in the current DCQ M0 hot metric snapshot.
pub const DCQ_HOT_METRIC_MAX_RECORDS: usize = 1
    + DCQ_INCIDENT_REASON_CLASS_COUNT
    + (DCQ_KIND_COUNT * (6 + DCQ_COMMIT_LATENCY_BUCKET_COUNT))
    + 1
    + DCQ_TAILER_COUNT
    + 2
    + 2
    + 1
    + 1
    + 5
    + 4
    + 3
    + 1;

pub(super) const DCQ_PARTITION_STATE_ID: u32 = 1;
pub(super) const DCQ_INCIDENT_TOTAL_BASE_ID: u32 = 10;
pub(super) const DCQ_BYTES_WRITTEN_TOTAL_BASE_ID: u32 = 30;
pub(super) const DCQ_RECORDS_TOTAL_BASE_ID: u32 = 40;
pub(super) const DCQ_COMMIT_LATENCY_US_BASE_ID: u32 = 50;
pub(super) const DCQ_UNCOMMITTED_BYTES_BASE_ID: u32 = 70;
pub(super) const DCQ_UNCOMMITTED_AGE_US_BASE_ID: u32 = 80;
pub(super) const DCQ_RAW_COMPLETION_LAG_GROUPS_ID: u32 = 90;
pub(super) const DCQ_PREPARED_SEGMENTS_AVAILABLE_BASE_ID: u32 = 100;
pub(super) const DCQ_TAILER_LAG_RECORDS_BASE_ID: u32 = 110;
pub(super) const DCQ_REPLAY_ADMISSION_PENDING_RECORDS_ID: u32 = 120;
pub(super) const DCQ_REPLAY_ADMISSION_PENDING_BYTES_ID: u32 = 121;
pub(super) const DCQ_RETENTION_HEADROOM_SECONDS_ID: u32 = 130;
pub(super) const DCQ_RETENTION_FEASIBLE_ID: u32 = 131;
pub(super) const DCQ_DISK_FREE_BYTES_BASE_ID: u32 = 140;
pub(super) const DCQ_QUARANTINE_BYTES_ID: u32 = 150;
pub(super) const DCQ_METRIC_SAMPLES_DROPPED_TOTAL_BASE_ID: u32 = 160;
pub(super) const FASTQUEUE_CONSUMER_OVERWRITE_LAG_BYTES_ID: u32 = 170;
pub(super) const FASTQUEUE_CONSUMER_LAG_BYTES_ID: u32 = 171;
pub(super) const FASTQUEUE_INGEST_BYTES_PER_SEC_ID: u32 = 172;
pub(super) const FASTQUEUE_OVERWRITE_EVENTS_TOTAL_ID: u32 = 173;
pub(super) const FASTQUEUE_OVERWRITTEN_BYTES_TOTAL_ID: u32 = 174;
pub(super) const DCQ_INGEST_QUEUE_OCCUPANCY_BYTES_BP_ID: u32 = 180;
pub(super) const DCQ_INGEST_BACKPRESSURE_ACTIVE_BP_ID: u32 = 181;
pub(super) const DCQ_INGEST_BACKPRESSURE_BLOCK_US_TOTAL_BP_ID: u32 = 182;
pub(super) const DCQ_INGEST_CONTRACT_VIOLATIONS_TOTAL_BP_ID: u32 = 183;
pub(super) const DCQ_REPLAY_ADMISSION_FORCED_SMALL_TOTAL_ID: u32 = 190;
pub(super) const DCQ_VOLATILE_STAGED_NOT_RAW_DURABLE_RECORDS_ID: u32 = 191;
pub(super) const DCQ_VOLATILE_STAGED_NOT_RAW_DURABLE_BYTES_ID: u32 = 192;
pub(super) const DCQ_VOLATILE_STAGED_NOT_RAW_DURABLE_OLDEST_AGE_US_ID: u32 = 193;

/// Fixed producer lane for a DCQ hot metric shard.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DcqHotMetricLane {
    /// Publish every M0 catalog record from a single aggregate shard.
    All,
    /// Raw ordered-completion lane.
    RawCompletion,
    /// Post-raw replay-admission lane.
    PostRawReplayAdmission,
    /// No-backpressure ingest lane.
    NoBpIngest,
}

impl DcqHotMetricLane {
    pub(super) const fn index(self) -> u32 {
        match self {
            Self::All => 0,
            Self::RawCompletion => 1,
            Self::PostRawReplayAdmission => 2,
            Self::NoBpIngest => 3,
        }
    }

    pub(super) const fn from_index(index: u32) -> Option<Self> {
        match index {
            0 => Some(Self::All),
            1 => Some(Self::RawCompletion),
            2 => Some(Self::PostRawReplayAdmission),
            3 => Some(Self::NoBpIngest),
            _ => None,
        }
    }

    pub(super) const fn label(self) -> &'static str {
        match self {
            Self::All => "all",
            Self::RawCompletion => "raw_completion",
            Self::PostRawReplayAdmission => "post_raw_replay_admission",
            Self::NoBpIngest => "no_bp_ingest",
        }
    }

    pub(super) const fn publish_partition_state(self) -> bool {
        matches!(self, Self::All)
    }

    pub(super) const fn publish_incidents(self) -> bool {
        matches!(self, Self::All)
    }

    pub(super) const fn publish_commit_progress(self, dcq_kind: DcqKind) -> bool {
        matches!((self, dcq_kind), (Self::RawCompletion, DcqKind::Raw))
    }

    pub(super) const fn publish_raw_pressure(self, dcq_kind: DcqKind) -> bool {
        matches!((self, dcq_kind), (Self::RawCompletion, DcqKind::Raw))
    }

    pub(super) const fn publish_disk_free(self) -> bool {
        matches!(self, Self::All)
    }

    pub(super) const fn publish_raw_completion_lag(self) -> bool {
        matches!(self, Self::RawCompletion)
    }

    pub(super) const fn publish_volatile_staged_not_raw_durable(self) -> bool {
        matches!(self, Self::RawCompletion)
    }

    pub(super) const fn publish_tailers(self) -> bool {
        matches!(self, Self::All)
    }

    pub(super) const fn publish_replay_admission_pending(self) -> bool {
        matches!(self, Self::PostRawReplayAdmission)
    }

    pub(super) const fn publish_retention(self) -> bool {
        matches!(self, Self::All)
    }

    pub(super) const fn publish_quarantine(self) -> bool {
        matches!(self, Self::All)
    }

    pub(super) const fn publish_metric_samples_dropped(self) -> bool {
        true
    }

    pub(super) const fn publish_no_bp_fastqueue(self) -> bool {
        matches!(self, Self::NoBpIngest)
    }

    pub(super) const fn publish_bp_ingest(self) -> bool {
        matches!(self, Self::NoBpIngest)
    }

    pub(super) const fn publish_replay_admission_forced_small(self) -> bool {
        matches!(self, Self::PostRawReplayAdmission)
    }
}

/// Operator-facing partition state code for `dcq_partition_state`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u64)]
pub enum DcqPartitionStateMetric {
    /// Partition is running.
    Running = 1,
    /// Partition is paused.
    Paused = 2,
    /// Partition is recovering.
    Recovering = 3,
    /// Partition is hard-stopped.
    HardStopped = 4,
    /// Partition is non-certified or degraded.
    NonCertifiedDegraded = 5,
}

/// Bounded incident reason class for `dcq_incident_total`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum DcqIncidentReasonClass {
    /// Durability failure.
    DurabilityFailure = 0,
    /// Corruption or data-integrity failure.
    Corruption = 1,
    /// Capacity, full, or retention safety failure.
    Capacity = 2,
    /// Upstream loss such as FastQueue overwrite.
    UpstreamLoss = 3,
    /// Ingest contract violation.
    IngestContractViolation = 4,
    /// Transport capability mismatch.
    TransportCapabilityMismatch = 5,
    /// Certification runtime limit failure.
    CertificationRuntimeLimit = 6,
    /// Quarantine exhaustion.
    QuarantineExhaustion = 7,
    /// Segment roll starvation.
    RollStarvation = 8,
    /// Guarantee, salvage, or requalification state transition.
    ClaimStateTransition = 9,
    /// Local-retention mirror policy or range event.
    LocalRetentionPolicy = 10,
    /// Exclusive ownership or writer-lock conflict.
    OwnershipConflict = 11,
    /// Retention floor or reclamation authority failure.
    RetentionReclamation = 12,
    /// Startup recovery hint audit event.
    RecoveryHintAudit = 13,
    /// Runtime gate paused an authority while recovery continued.
    RuntimeGatePause = 14,
    /// Transport capability retry window paused publish/ACK progress.
    TransportCapabilityPause = 15,
    /// Aggregator lane-assignment evidence rejected ACK/progress authority.
    AggregatorLaneAssignment = 16,
}

impl DcqIncidentReasonClass {
    pub(super) const fn index(self) -> usize {
        self as usize
    }
}

/// Bounded committed tailer role for M0 lag metrics.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum DcqMetricTailer {
    /// Publisher committed tailer.
    Publisher = 0,
    /// Raw terminal committed tailer.
    RawTerminal = 1,
}

impl DcqMetricTailer {
    pub(super) const fn index(self) -> usize {
        self as usize
    }
}

pub(super) const fn kind_index(dcq_kind: DcqKind) -> usize {
    match dcq_kind {
        DcqKind::Raw => 0,
        DcqKind::Candidate => 1,
        DcqKind::Quarantine => 2,
    }
}

pub(super) const fn kind_metric_id(base: u32, dcq_kind: DcqKind) -> u32 {
    base + kind_index(dcq_kind) as u32
}

pub(super) const fn lane_metric_id(base: u32, lane: DcqHotMetricLane) -> u32 {
    base + lane.index()
}

pub(super) fn metric_id_to_kind(metric_id: u32, base: u32) -> Option<DcqKind> {
    match metric_id.checked_sub(base)? {
        0 => Some(DcqKind::Raw),
        1 => Some(DcqKind::Candidate),
        2 => Some(DcqKind::Quarantine),
        _ => None,
    }
}

pub(super) fn metric_id_to_lane(metric_id: u32, base: u32) -> Option<DcqHotMetricLane> {
    DcqHotMetricLane::from_index(metric_id.checked_sub(base)?)
}

pub(super) fn incident_reason_from_metric_id(metric_id: u32) -> Option<DcqIncidentReasonClass> {
    match metric_id.checked_sub(DCQ_INCIDENT_TOTAL_BASE_ID)? {
        0 => Some(DcqIncidentReasonClass::DurabilityFailure),
        1 => Some(DcqIncidentReasonClass::Corruption),
        2 => Some(DcqIncidentReasonClass::Capacity),
        3 => Some(DcqIncidentReasonClass::UpstreamLoss),
        4 => Some(DcqIncidentReasonClass::IngestContractViolation),
        5 => Some(DcqIncidentReasonClass::TransportCapabilityMismatch),
        6 => Some(DcqIncidentReasonClass::CertificationRuntimeLimit),
        7 => Some(DcqIncidentReasonClass::QuarantineExhaustion),
        8 => Some(DcqIncidentReasonClass::RollStarvation),
        9 => Some(DcqIncidentReasonClass::ClaimStateTransition),
        10 => Some(DcqIncidentReasonClass::LocalRetentionPolicy),
        11 => Some(DcqIncidentReasonClass::OwnershipConflict),
        12 => Some(DcqIncidentReasonClass::RetentionReclamation),
        13 => Some(DcqIncidentReasonClass::RecoveryHintAudit),
        14 => Some(DcqIncidentReasonClass::RuntimeGatePause),
        15 => Some(DcqIncidentReasonClass::TransportCapabilityPause),
        16 => Some(DcqIncidentReasonClass::AggregatorLaneAssignment),
        _ => None,
    }
}

pub(super) fn tailer_from_metric_id(metric_id: u32) -> Option<DcqMetricTailer> {
    match metric_id.checked_sub(DCQ_TAILER_LAG_RECORDS_BASE_ID)? {
        0 => Some(DcqMetricTailer::Publisher),
        1 => Some(DcqMetricTailer::RawTerminal),
        _ => None,
    }
}
