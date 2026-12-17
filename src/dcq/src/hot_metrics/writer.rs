use dcq_hot_metrics::{HotMetricShard, MetricSnapshotError};

use crate::identity::DcqKind;
use crate::ingest::{BpIngestMetrics, NoBpIngestMetrics};
use crate::runtime::RuntimeDurabilityCommitCompletion;

use super::catalog::{
    kind_index, DcqHotMetricLane, DcqIncidentReasonClass, DcqMetricTailer, DcqPartitionStateMetric,
    DCQ_HOT_METRIC_CATALOG_ID,
};
use super::cells::DcqHotMetricCells;
use super::reader::DcqHotMetricReader;
use super::{DcqHotMetricSnapshotPublisher, DcqPublishedMetricSnapshot};

/// DCQ writer-owned hot metrics.
///
/// The writer updates typed cells only. Updates do not allocate, lock, format,
/// perform syscalls, touch async runtimes, or return `Result`.
#[derive(Debug)]
pub struct DcqHotMetrics {
    shard: HotMetricShard<DcqHotMetricCells>,
    lane: DcqHotMetricLane,
    reader: DcqHotMetricReader,
}

impl DcqHotMetrics {
    /// Create a DCQ hot metrics shard for a startup-resolved label-set id.
    pub fn new(label_set_id: u32) -> Self {
        Self::new_for_lane(label_set_id, DcqHotMetricLane::All)
    }

    /// Create a DCQ hot metrics shard for a fixed producer lane.
    pub fn new_for_lane(label_set_id: u32, lane: DcqHotMetricLane) -> Self {
        let cells = DcqHotMetricCells::default();
        let reader = DcqHotMetricReader::new(label_set_id, lane, cells.reader());
        Self {
            shard: HotMetricShard::new(DCQ_HOT_METRIC_CATALOG_ID, label_set_id, cells),
            lane,
            reader,
        }
    }

    /// Create a raw ordered-completion hot metric shard.
    pub fn for_raw_completion(label_set_id: u32) -> Self {
        Self::new_for_lane(label_set_id, DcqHotMetricLane::RawCompletion)
    }

    /// Create a post-raw replay-admission hot metric shard.
    pub fn for_post_raw_replay_admission(label_set_id: u32) -> Self {
        Self::new_for_lane(label_set_id, DcqHotMetricLane::PostRawReplayAdmission)
    }

    /// Create a no-backpressure ingest hot metric shard.
    pub fn for_no_bp_ingest(label_set_id: u32) -> Self {
        Self::new_for_lane(label_set_id, DcqHotMetricLane::NoBpIngest)
    }

    /// Return the fixed producer lane for this shard.
    pub const fn lane(&self) -> DcqHotMetricLane {
        self.lane
    }

    /// Return a cloneable cold reader for this hot shard.
    pub fn reader(&self) -> DcqHotMetricReader {
        self.reader.clone()
    }

    /// Store the partition state gauge.
    #[inline(always)]
    pub fn store_partition_state(&mut self, state: DcqPartitionStateMetric) {
        self.shard.cells_mut().partition_state.store(state as u64);
    }

    /// Record a bounded incident counter.
    #[inline(always)]
    pub fn record_incident(&mut self, reason_class: DcqIncidentReasonClass, by: u64) {
        if by == 0 {
            return;
        }
        self.shard.cells_mut().incident_total[reason_class.index()].add(by);
    }

    /// Record bytes written for a DCQ tier.
    #[inline(always)]
    pub fn record_bytes_written(&mut self, dcq_kind: DcqKind, bytes: u64) {
        if bytes == 0 {
            return;
        }
        self.shard.cells_mut().bytes_written_total[kind_index(dcq_kind)].add(bytes);
    }

    /// Record records written for a DCQ tier.
    #[inline(always)]
    pub fn record_records(&mut self, dcq_kind: DcqKind, records: u64) {
        if records == 0 {
            return;
        }
        self.shard.cells_mut().records_total[kind_index(dcq_kind)].add(records);
    }

    /// Record one commit-latency sample in microseconds.
    #[inline]
    pub fn record_commit_latency_us(&mut self, dcq_kind: DcqKind, latency_us: u64) {
        if !self.shard.cells_mut().commit_latency_us[kind_index(dcq_kind)].record_fixed(latency_us)
        {
            self.record_metric_samples_dropped(1);
        }
    }

    /// Record one ordered durability completion.
    #[inline]
    pub fn record_commit_completion(
        &mut self,
        dcq_kind: DcqKind,
        completion: &RuntimeDurabilityCommitCompletion,
        record_count: u64,
    ) {
        self.record_bytes_written(dcq_kind, completion.committed_block_bytes);
        self.record_records(dcq_kind, record_count);
        match commit_completion_latency_us(completion) {
            Some(latency_us) => self.record_commit_latency_us(dcq_kind, latency_us),
            None => self.record_metric_samples_dropped(1),
        }
    }

    /// Record one ordered durability completion with a pre-measured batch latency.
    #[inline]
    pub fn record_commit_completion_with_latency_us(
        &mut self,
        dcq_kind: DcqKind,
        completion: &RuntimeDurabilityCommitCompletion,
        record_count: u64,
        latency_us: u64,
    ) {
        self.record_bytes_written(dcq_kind, completion.committed_block_bytes);
        self.record_records(dcq_kind, record_count);
        self.record_commit_latency_us(dcq_kind, latency_us);
    }

    /// Store uncommitted bytes for a DCQ tier.
    #[inline(always)]
    pub fn store_uncommitted_bytes(&mut self, dcq_kind: DcqKind, bytes: u64) {
        self.shard.cells_mut().uncommitted_bytes[kind_index(dcq_kind)].store(bytes);
    }

    /// Store oldest uncommitted age in microseconds for a DCQ tier.
    #[inline(always)]
    pub fn store_uncommitted_age_us(&mut self, dcq_kind: DcqKind, age_us: u64) {
        self.shard.cells_mut().uncommitted_age_us[kind_index(dcq_kind)].store(age_us);
    }

    /// Store ordered raw-completion lag in groups.
    #[inline(always)]
    pub fn store_raw_completion_lag_groups(&mut self, groups: u64) {
        self.shard
            .cells_mut()
            .raw_completion_lag_groups
            .store(groups);
    }

    /// Store prepared segment availability for a DCQ tier.
    #[inline(always)]
    pub fn store_prepared_segments_available(&mut self, dcq_kind: DcqKind, available: u64) {
        self.shard.cells_mut().prepared_segments_available[kind_index(dcq_kind)].store(available);
    }

    /// Store committed tailer lag in records.
    #[inline(always)]
    pub fn store_tailer_lag_records(&mut self, tailer: DcqMetricTailer, records: u64) {
        self.shard.cells_mut().tailer_lag_records[tailer.index()].store(records);
    }

    /// Store replay-admission pending records and bytes.
    #[inline(always)]
    pub fn store_replay_admission_pending(&mut self, records: u64, bytes: u64) {
        let cells = self.shard.cells_mut();
        cells.replay_admission_pending_records.store(records);
        cells.replay_admission_pending_bytes.store(bytes);
    }

    /// Store the no-bp raw capture exposure that has left FastQueue but is not ordered durable.
    #[inline(always)]
    pub fn store_volatile_staged_not_raw_durable(
        &mut self,
        records: u64,
        bytes: u64,
        oldest_age_us: u64,
    ) {
        let cells = self.shard.cells_mut();
        cells.volatile_staged_not_raw_durable_records.store(records);
        cells.volatile_staged_not_raw_durable_bytes.store(bytes);
        cells
            .volatile_staged_not_raw_durable_oldest_age_us
            .store(oldest_age_us);
    }

    /// Store retention headroom and feasibility.
    #[inline(always)]
    pub fn store_retention_state(&mut self, headroom_seconds: u64, feasible: bool) {
        let cells = self.shard.cells_mut();
        cells.retention_headroom_seconds.store(headroom_seconds);
        cells.retention_feasible.store(u64::from(feasible));
    }

    /// Store disk-free bytes for a DCQ tier.
    #[inline(always)]
    pub fn store_disk_free_bytes(&mut self, dcq_kind: DcqKind, bytes: u64) {
        self.shard.cells_mut().disk_free_bytes[kind_index(dcq_kind)].store(bytes);
    }

    /// Store quarantine byte usage.
    #[inline(always)]
    pub fn store_quarantine_bytes(&mut self, bytes: u64) {
        self.shard.cells_mut().quarantine_bytes.store(bytes);
    }

    /// Store no-bp FastQueue lag and rate gauges.
    #[inline(always)]
    pub fn store_no_bp_fastqueue_headroom(
        &mut self,
        consumer_lag_bytes: u64,
        consumer_overwrite_lag_bytes: u64,
        ingest_bytes_per_sec: u64,
    ) {
        let cells = self.shard.cells_mut();
        cells.fastqueue_consumer_lag_bytes.store(consumer_lag_bytes);
        cells
            .fastqueue_consumer_overwrite_lag_bytes
            .store(consumer_overwrite_lag_bytes);
        cells
            .fastqueue_ingest_bytes_per_sec
            .store(ingest_bytes_per_sec);
    }

    /// Record no-bp FastQueue overwrite events and overwritten bytes.
    #[inline(always)]
    pub fn record_no_bp_fastqueue_overwrite(&mut self, events: u64, bytes: u64) {
        if events > 0 {
            self.shard
                .cells_mut()
                .fastqueue_overwrite_events_total
                .add(events);
        }
        if bytes > 0 {
            self.shard
                .cells_mut()
                .fastqueue_overwritten_bytes_total
                .add(bytes);
        }
    }

    /// Store a cold no-bp ingest snapshot as absolute hot-published values.
    #[inline]
    pub fn store_no_bp_ingest_metrics(&mut self, metrics: &NoBpIngestMetrics) {
        let cells = self.shard.cells_mut();
        cells
            .fastqueue_consumer_lag_bytes
            .store(metrics.fastqueue_consumer_lag_bytes);
        cells
            .fastqueue_consumer_overwrite_lag_bytes
            .store(metrics.fastqueue_consumer_overwrite_lag_bytes);
        cells
            .fastqueue_ingest_bytes_per_sec
            .store(metrics.fastqueue_ingest_bytes_per_sec);
        cells
            .fastqueue_overwrite_events_total
            .store_absolute(metrics.fastqueue_overwrite_events_total);
        cells
            .fastqueue_overwritten_bytes_total
            .store_absolute(metrics.fastqueue_overwritten_bytes_total);
    }

    /// Store BP ingest queue occupancy and backpressure active state.
    #[inline(always)]
    pub fn store_bp_ingest_queue_state(&mut self, occupancy_bytes: u64, backpressure_active: bool) {
        let cells = self.shard.cells_mut();
        cells
            .dcq_ingest_queue_occupancy_bytes_bp
            .store(occupancy_bytes);
        cells
            .dcq_ingest_backpressure_active_bp
            .store(u64::from(backpressure_active));
    }

    /// Record BP backpressure blocked time in microseconds.
    #[inline(always)]
    pub fn record_bp_backpressure_block_us(&mut self, blocked_us: u64) {
        if blocked_us == 0 {
            return;
        }
        self.shard
            .cells_mut()
            .dcq_ingest_backpressure_block_us_total_bp
            .add(blocked_us);
    }

    /// Record BP ingest contract violations.
    #[inline(always)]
    pub fn record_bp_contract_violations(&mut self, by: u64) {
        if by == 0 {
            return;
        }
        self.shard
            .cells_mut()
            .dcq_ingest_contract_violations_total_bp
            .add(by);
    }

    /// Store a cold BP ingest snapshot as absolute hot-published values.
    #[inline]
    pub fn store_bp_ingest_metrics(&mut self, metrics: &BpIngestMetrics) {
        let cells = self.shard.cells_mut();
        cells
            .dcq_ingest_queue_occupancy_bytes_bp
            .store(metrics.dcq_ingest_queue_occupancy_bytes);
        cells
            .dcq_ingest_backpressure_active_bp
            .store(u64::from(metrics.dcq_ingest_backpressure_active));
        cells
            .dcq_ingest_backpressure_block_us_total_bp
            .store_absolute(metrics.dcq_ingest_backpressure_block_us_total);
        cells
            .dcq_ingest_contract_violations_total_bp
            .store_absolute(metrics.dcq_ingest_contract_violations_total);
    }

    /// Record forced-small replay-admission emissions.
    #[inline(always)]
    pub fn record_replay_admission_forced_small(&mut self, by: u64) {
        if by == 0 {
            return;
        }
        self.shard
            .cells_mut()
            .replay_admission_forced_small_total
            .add(by);
    }

    /// Record dropped diagnostic metric samples.
    #[inline(always)]
    pub fn record_metric_samples_dropped(&mut self, by: u64) {
        if by == 0 {
            return;
        }
        self.shard.cells_mut().metric_samples_dropped_total.add(by);
    }

    /// Current replay-admission forced-small counter.
    pub fn replay_admission_forced_small_total(&self) -> u64 {
        self.shard
            .cells()
            .replay_admission_forced_small_total
            .load()
    }

    /// Current dropped metric sample counter.
    pub fn metric_samples_dropped_total(&self) -> u64 {
        self.shard.cells().metric_samples_dropped_total.load()
    }

    /// Current bytes-written counter for a DCQ tier.
    pub fn bytes_written_total(&self, dcq_kind: DcqKind) -> u64 {
        self.shard.cells().bytes_written_total[kind_index(dcq_kind)].load()
    }

    /// Current records counter for a DCQ tier.
    pub fn records_total(&self, dcq_kind: DcqKind) -> u64 {
        self.shard.cells().records_total[kind_index(dcq_kind)].load()
    }

    /// Current raw ordered-completion lag in pending groups.
    pub fn raw_completion_lag_groups(&self) -> u64 {
        self.shard.cells().raw_completion_lag_groups.load()
    }

    /// Publish a cold snapshot for this shard.
    #[cold]
    #[inline(never)]
    pub fn publish_snapshot(
        &self,
        publisher: &mut DcqHotMetricSnapshotPublisher,
        produced_at_monotonic_ns: u64,
    ) -> std::result::Result<DcqPublishedMetricSnapshot, MetricSnapshotError> {
        self.reader
            .publish_snapshot(publisher, produced_at_monotonic_ns)
    }
}

impl Default for DcqHotMetrics {
    fn default() -> Self {
        Self::new(0)
    }
}

fn commit_completion_latency_us(completion: &RuntimeDurabilityCommitCompletion) -> Option<u64> {
    let latency_ns = completion
        .timing
        .barrier_end_to_end_ns
        .saturating_add(completion.timing.completion_observation_lag_ns)
        .saturating_add(completion.timing.ordered_cursor_advance_ns);
    if latency_ns == 0 {
        return None;
    }
    Some(latency_ns.saturating_add(999) / 1_000)
}
