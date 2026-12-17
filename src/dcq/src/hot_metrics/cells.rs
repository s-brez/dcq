use std::array;

use dcq_hot_metrics::{
    FixedBucketHistogram, FixedBucketHistogramReader, HotCounter, HotCounterReader, HotGauge,
    HotGaugeReader,
};

use super::catalog::{
    DCQ_COMMIT_LATENCY_BUCKET_COUNT, DCQ_COMMIT_LATENCY_US_BUCKETS,
    DCQ_INCIDENT_REASON_CLASS_COUNT, DCQ_KIND_COUNT, DCQ_TAILER_COUNT,
};

/// Fixed DCQ hot cells for one writer-owned lane.
#[derive(Debug)]
pub(super) struct DcqHotMetricCells {
    pub(super) partition_state: HotGauge,
    pub(super) incident_total: [HotCounter; DCQ_INCIDENT_REASON_CLASS_COUNT],
    pub(super) bytes_written_total: [HotCounter; DCQ_KIND_COUNT],
    pub(super) records_total: [HotCounter; DCQ_KIND_COUNT],
    pub(super) commit_latency_us:
        [FixedBucketHistogram<DCQ_COMMIT_LATENCY_BUCKET_COUNT>; DCQ_KIND_COUNT],
    pub(super) uncommitted_bytes: [HotGauge; DCQ_KIND_COUNT],
    pub(super) uncommitted_age_us: [HotGauge; DCQ_KIND_COUNT],
    pub(super) raw_completion_lag_groups: HotGauge,
    pub(super) prepared_segments_available: [HotGauge; DCQ_KIND_COUNT],
    pub(super) tailer_lag_records: [HotGauge; DCQ_TAILER_COUNT],
    pub(super) replay_admission_pending_records: HotGauge,
    pub(super) replay_admission_pending_bytes: HotGauge,
    pub(super) retention_headroom_seconds: HotGauge,
    pub(super) retention_feasible: HotGauge,
    pub(super) disk_free_bytes: [HotGauge; DCQ_KIND_COUNT],
    pub(super) quarantine_bytes: HotGauge,
    pub(super) metric_samples_dropped_total: HotCounter,
    pub(super) fastqueue_consumer_overwrite_lag_bytes: HotGauge,
    pub(super) fastqueue_consumer_lag_bytes: HotGauge,
    pub(super) fastqueue_ingest_bytes_per_sec: HotGauge,
    pub(super) fastqueue_overwrite_events_total: HotCounter,
    pub(super) fastqueue_overwritten_bytes_total: HotCounter,
    pub(super) dcq_ingest_queue_occupancy_bytes_bp: HotGauge,
    pub(super) dcq_ingest_backpressure_active_bp: HotGauge,
    pub(super) dcq_ingest_backpressure_block_us_total_bp: HotCounter,
    pub(super) dcq_ingest_contract_violations_total_bp: HotCounter,
    pub(super) volatile_staged_not_raw_durable_records: HotGauge,
    pub(super) volatile_staged_not_raw_durable_bytes: HotGauge,
    pub(super) volatile_staged_not_raw_durable_oldest_age_us: HotGauge,
    pub(super) replay_admission_forced_small_total: HotCounter,
}

impl Default for DcqHotMetricCells {
    fn default() -> Self {
        Self {
            partition_state: HotGauge::default(),
            incident_total: array::from_fn(|_| HotCounter::default()),
            bytes_written_total: array::from_fn(|_| HotCounter::default()),
            records_total: array::from_fn(|_| HotCounter::default()),
            commit_latency_us: array::from_fn(|_| {
                FixedBucketHistogram::new(DCQ_COMMIT_LATENCY_US_BUCKETS)
                    .expect("DCQ commit latency buckets are monotonic")
            }),
            uncommitted_bytes: array::from_fn(|_| HotGauge::default()),
            uncommitted_age_us: array::from_fn(|_| HotGauge::default()),
            raw_completion_lag_groups: HotGauge::default(),
            prepared_segments_available: array::from_fn(|_| HotGauge::default()),
            tailer_lag_records: array::from_fn(|_| HotGauge::default()),
            replay_admission_pending_records: HotGauge::default(),
            replay_admission_pending_bytes: HotGauge::default(),
            retention_headroom_seconds: HotGauge::default(),
            retention_feasible: HotGauge::default(),
            disk_free_bytes: array::from_fn(|_| HotGauge::default()),
            quarantine_bytes: HotGauge::default(),
            metric_samples_dropped_total: HotCounter::default(),
            fastqueue_consumer_overwrite_lag_bytes: HotGauge::default(),
            fastqueue_consumer_lag_bytes: HotGauge::default(),
            fastqueue_ingest_bytes_per_sec: HotGauge::default(),
            fastqueue_overwrite_events_total: HotCounter::default(),
            fastqueue_overwritten_bytes_total: HotCounter::default(),
            dcq_ingest_queue_occupancy_bytes_bp: HotGauge::default(),
            dcq_ingest_backpressure_active_bp: HotGauge::default(),
            dcq_ingest_backpressure_block_us_total_bp: HotCounter::default(),
            dcq_ingest_contract_violations_total_bp: HotCounter::default(),
            volatile_staged_not_raw_durable_records: HotGauge::default(),
            volatile_staged_not_raw_durable_bytes: HotGauge::default(),
            volatile_staged_not_raw_durable_oldest_age_us: HotGauge::default(),
            replay_admission_forced_small_total: HotCounter::default(),
        }
    }
}

/// Cloneable cold readers for one DCQ hot metric shard.
#[derive(Clone, Debug)]
pub(super) struct DcqHotMetricReadCells {
    pub(super) partition_state: HotGaugeReader,
    pub(super) incident_total: [HotCounterReader; DCQ_INCIDENT_REASON_CLASS_COUNT],
    pub(super) bytes_written_total: [HotCounterReader; DCQ_KIND_COUNT],
    pub(super) records_total: [HotCounterReader; DCQ_KIND_COUNT],
    pub(super) commit_latency_us:
        [FixedBucketHistogramReader<DCQ_COMMIT_LATENCY_BUCKET_COUNT>; DCQ_KIND_COUNT],
    pub(super) uncommitted_bytes: [HotGaugeReader; DCQ_KIND_COUNT],
    pub(super) uncommitted_age_us: [HotGaugeReader; DCQ_KIND_COUNT],
    pub(super) raw_completion_lag_groups: HotGaugeReader,
    pub(super) prepared_segments_available: [HotGaugeReader; DCQ_KIND_COUNT],
    pub(super) tailer_lag_records: [HotGaugeReader; DCQ_TAILER_COUNT],
    pub(super) replay_admission_pending_records: HotGaugeReader,
    pub(super) replay_admission_pending_bytes: HotGaugeReader,
    pub(super) retention_headroom_seconds: HotGaugeReader,
    pub(super) retention_feasible: HotGaugeReader,
    pub(super) disk_free_bytes: [HotGaugeReader; DCQ_KIND_COUNT],
    pub(super) quarantine_bytes: HotGaugeReader,
    pub(super) metric_samples_dropped_total: HotCounterReader,
    pub(super) fastqueue_consumer_overwrite_lag_bytes: HotGaugeReader,
    pub(super) fastqueue_consumer_lag_bytes: HotGaugeReader,
    pub(super) fastqueue_ingest_bytes_per_sec: HotGaugeReader,
    pub(super) fastqueue_overwrite_events_total: HotCounterReader,
    pub(super) fastqueue_overwritten_bytes_total: HotCounterReader,
    pub(super) dcq_ingest_queue_occupancy_bytes_bp: HotGaugeReader,
    pub(super) dcq_ingest_backpressure_active_bp: HotGaugeReader,
    pub(super) dcq_ingest_backpressure_block_us_total_bp: HotCounterReader,
    pub(super) dcq_ingest_contract_violations_total_bp: HotCounterReader,
    pub(super) volatile_staged_not_raw_durable_records: HotGaugeReader,
    pub(super) volatile_staged_not_raw_durable_bytes: HotGaugeReader,
    pub(super) volatile_staged_not_raw_durable_oldest_age_us: HotGaugeReader,
    pub(super) replay_admission_forced_small_total: HotCounterReader,
}

impl DcqHotMetricCells {
    pub(super) fn reader(&self) -> DcqHotMetricReadCells {
        DcqHotMetricReadCells {
            partition_state: self.partition_state.reader(),
            incident_total: array::from_fn(|index| self.incident_total[index].reader()),
            bytes_written_total: array::from_fn(|index| self.bytes_written_total[index].reader()),
            records_total: array::from_fn(|index| self.records_total[index].reader()),
            commit_latency_us: array::from_fn(|index| self.commit_latency_us[index].reader()),
            uncommitted_bytes: array::from_fn(|index| self.uncommitted_bytes[index].reader()),
            uncommitted_age_us: array::from_fn(|index| self.uncommitted_age_us[index].reader()),
            raw_completion_lag_groups: self.raw_completion_lag_groups.reader(),
            prepared_segments_available: array::from_fn(|index| {
                self.prepared_segments_available[index].reader()
            }),
            tailer_lag_records: array::from_fn(|index| self.tailer_lag_records[index].reader()),
            replay_admission_pending_records: self.replay_admission_pending_records.reader(),
            replay_admission_pending_bytes: self.replay_admission_pending_bytes.reader(),
            retention_headroom_seconds: self.retention_headroom_seconds.reader(),
            retention_feasible: self.retention_feasible.reader(),
            disk_free_bytes: array::from_fn(|index| self.disk_free_bytes[index].reader()),
            quarantine_bytes: self.quarantine_bytes.reader(),
            metric_samples_dropped_total: self.metric_samples_dropped_total.reader(),
            fastqueue_consumer_overwrite_lag_bytes: self
                .fastqueue_consumer_overwrite_lag_bytes
                .reader(),
            fastqueue_consumer_lag_bytes: self.fastqueue_consumer_lag_bytes.reader(),
            fastqueue_ingest_bytes_per_sec: self.fastqueue_ingest_bytes_per_sec.reader(),
            fastqueue_overwrite_events_total: self.fastqueue_overwrite_events_total.reader(),
            fastqueue_overwritten_bytes_total: self.fastqueue_overwritten_bytes_total.reader(),
            dcq_ingest_queue_occupancy_bytes_bp: self.dcq_ingest_queue_occupancy_bytes_bp.reader(),
            dcq_ingest_backpressure_active_bp: self.dcq_ingest_backpressure_active_bp.reader(),
            dcq_ingest_backpressure_block_us_total_bp: self
                .dcq_ingest_backpressure_block_us_total_bp
                .reader(),
            dcq_ingest_contract_violations_total_bp: self
                .dcq_ingest_contract_violations_total_bp
                .reader(),
            volatile_staged_not_raw_durable_records: self
                .volatile_staged_not_raw_durable_records
                .reader(),
            volatile_staged_not_raw_durable_bytes: self
                .volatile_staged_not_raw_durable_bytes
                .reader(),
            volatile_staged_not_raw_durable_oldest_age_us: self
                .volatile_staged_not_raw_durable_oldest_age_us
                .reader(),
            replay_admission_forced_small_total: self.replay_admission_forced_small_total.reader(),
        }
    }
}
