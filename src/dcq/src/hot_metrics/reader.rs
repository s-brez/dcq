use dcq_hot_metrics::{MetricRecord, MetricSnapshotError};

use crate::identity::DcqKind;

use super::catalog::{
    kind_index, kind_metric_id, lane_metric_id, DcqHotMetricLane, DCQ_BYTES_WRITTEN_TOTAL_BASE_ID,
    DCQ_COMMIT_LATENCY_US_BASE_ID, DCQ_DISK_FREE_BYTES_BASE_ID, DCQ_HOT_METRIC_MAX_RECORDS,
    DCQ_INCIDENT_REASON_CLASS_COUNT, DCQ_INGEST_BACKPRESSURE_ACTIVE_BP_ID,
    DCQ_INGEST_BACKPRESSURE_BLOCK_US_TOTAL_BP_ID, DCQ_INGEST_CONTRACT_VIOLATIONS_TOTAL_BP_ID,
    DCQ_INGEST_QUEUE_OCCUPANCY_BYTES_BP_ID, DCQ_METRIC_SAMPLES_DROPPED_TOTAL_BASE_ID,
    DCQ_PARTITION_STATE_ID, DCQ_PREPARED_SEGMENTS_AVAILABLE_BASE_ID, DCQ_QUARANTINE_BYTES_ID,
    DCQ_RAW_COMPLETION_LAG_GROUPS_ID, DCQ_RECORDS_TOTAL_BASE_ID,
    DCQ_REPLAY_ADMISSION_FORCED_SMALL_TOTAL_ID, DCQ_REPLAY_ADMISSION_PENDING_BYTES_ID,
    DCQ_REPLAY_ADMISSION_PENDING_RECORDS_ID, DCQ_RETENTION_FEASIBLE_ID,
    DCQ_RETENTION_HEADROOM_SECONDS_ID, DCQ_TAILER_COUNT, DCQ_TAILER_LAG_RECORDS_BASE_ID,
    DCQ_UNCOMMITTED_AGE_US_BASE_ID, DCQ_UNCOMMITTED_BYTES_BASE_ID,
    DCQ_VOLATILE_STAGED_NOT_RAW_DURABLE_BYTES_ID,
    DCQ_VOLATILE_STAGED_NOT_RAW_DURABLE_OLDEST_AGE_US_ID,
    DCQ_VOLATILE_STAGED_NOT_RAW_DURABLE_RECORDS_ID, FASTQUEUE_CONSUMER_LAG_BYTES_ID,
    FASTQUEUE_CONSUMER_OVERWRITE_LAG_BYTES_ID, FASTQUEUE_INGEST_BYTES_PER_SEC_ID,
    FASTQUEUE_OVERWRITE_EVENTS_TOTAL_ID, FASTQUEUE_OVERWRITTEN_BYTES_TOTAL_ID,
};
use super::cells::DcqHotMetricReadCells;
use super::{DcqHotMetricSnapshotPublisher, DcqPublishedMetricSnapshot};

/// Cloneable cold reader for a DCQ hot metric shard.
#[derive(Clone, Debug)]
pub struct DcqHotMetricReader {
    label_set_id: u32,
    lane: DcqHotMetricLane,
    cells: DcqHotMetricReadCells,
}

impl DcqHotMetricReader {
    pub(super) fn new(
        label_set_id: u32,
        lane: DcqHotMetricLane,
        cells: DcqHotMetricReadCells,
    ) -> Self {
        Self {
            label_set_id,
            lane,
            cells,
        }
    }

    /// Return the fixed producer lane for this reader.
    pub const fn lane(&self) -> DcqHotMetricLane {
        self.lane
    }

    /// Return the startup-resolved label-set id for this reader.
    pub const fn label_set_id(&self) -> u32 {
        self.label_set_id
    }

    /// Current dropped metric sample counter.
    pub fn metric_samples_dropped_total(&self) -> u64 {
        self.cells.metric_samples_dropped_total.load()
    }

    /// Publish a cold snapshot for this shard.
    #[cold]
    #[inline(never)]
    pub fn publish_snapshot(
        &self,
        publisher: &mut DcqHotMetricSnapshotPublisher,
        produced_at_monotonic_ns: u64,
    ) -> std::result::Result<DcqPublishedMetricSnapshot, MetricSnapshotError> {
        let label_set_id = self.label_set_id;
        let cells = &self.cells;
        let mut records = [MetricRecord::default(); DCQ_HOT_METRIC_MAX_RECORDS];
        let mut cursor = 0usize;

        if self.lane.publish_partition_state() {
            push_record(
                &mut records,
                &mut cursor,
                MetricRecord::gauge(
                    DCQ_PARTITION_STATE_ID,
                    label_set_id,
                    cells.partition_state.load(),
                ),
            );
        }
        if self.lane.publish_incidents() {
            for index in 0..DCQ_INCIDENT_REASON_CLASS_COUNT {
                push_record(
                    &mut records,
                    &mut cursor,
                    MetricRecord::counter(
                        super::catalog::DCQ_INCIDENT_TOTAL_BASE_ID + index as u32,
                        label_set_id,
                        cells.incident_total[index].load(),
                    ),
                );
            }
        }
        for kind in [DcqKind::Raw, DcqKind::Candidate, DcqKind::Quarantine] {
            let index = kind_index(kind);
            if self.lane.publish_commit_progress(kind) {
                push_record(
                    &mut records,
                    &mut cursor,
                    MetricRecord::counter(
                        kind_metric_id(DCQ_BYTES_WRITTEN_TOTAL_BASE_ID, kind),
                        label_set_id,
                        cells.bytes_written_total[index].load(),
                    ),
                );
                push_record(
                    &mut records,
                    &mut cursor,
                    MetricRecord::counter(
                        kind_metric_id(DCQ_RECORDS_TOTAL_BASE_ID, kind),
                        label_set_id,
                        cells.records_total[index].load(),
                    ),
                );
                cursor += cells.commit_latency_us[index].write_records_into(
                    kind_metric_id(DCQ_COMMIT_LATENCY_US_BASE_ID, kind),
                    label_set_id,
                    &mut records[cursor..],
                );
            }
            if self.lane.publish_raw_pressure(kind) {
                push_record(
                    &mut records,
                    &mut cursor,
                    MetricRecord::gauge(
                        kind_metric_id(DCQ_UNCOMMITTED_BYTES_BASE_ID, kind),
                        label_set_id,
                        cells.uncommitted_bytes[index].load(),
                    ),
                );
                push_record(
                    &mut records,
                    &mut cursor,
                    MetricRecord::gauge(
                        kind_metric_id(DCQ_UNCOMMITTED_AGE_US_BASE_ID, kind),
                        label_set_id,
                        cells.uncommitted_age_us[index].load(),
                    ),
                );
                push_record(
                    &mut records,
                    &mut cursor,
                    MetricRecord::gauge(
                        kind_metric_id(DCQ_PREPARED_SEGMENTS_AVAILABLE_BASE_ID, kind),
                        label_set_id,
                        cells.prepared_segments_available[index].load(),
                    ),
                );
            }
            if self.lane.publish_disk_free() {
                push_record(
                    &mut records,
                    &mut cursor,
                    MetricRecord::gauge(
                        kind_metric_id(DCQ_DISK_FREE_BYTES_BASE_ID, kind),
                        label_set_id,
                        cells.disk_free_bytes[index].load(),
                    ),
                );
            }
        }
        if self.lane.publish_raw_completion_lag() {
            push_record(
                &mut records,
                &mut cursor,
                MetricRecord::gauge(
                    DCQ_RAW_COMPLETION_LAG_GROUPS_ID,
                    label_set_id,
                    cells.raw_completion_lag_groups.load(),
                ),
            );
        }
        if self.lane.publish_volatile_staged_not_raw_durable() {
            push_record(
                &mut records,
                &mut cursor,
                MetricRecord::gauge(
                    DCQ_VOLATILE_STAGED_NOT_RAW_DURABLE_RECORDS_ID,
                    label_set_id,
                    cells.volatile_staged_not_raw_durable_records.load(),
                ),
            );
            push_record(
                &mut records,
                &mut cursor,
                MetricRecord::gauge(
                    DCQ_VOLATILE_STAGED_NOT_RAW_DURABLE_BYTES_ID,
                    label_set_id,
                    cells.volatile_staged_not_raw_durable_bytes.load(),
                ),
            );
            push_record(
                &mut records,
                &mut cursor,
                MetricRecord::gauge(
                    DCQ_VOLATILE_STAGED_NOT_RAW_DURABLE_OLDEST_AGE_US_ID,
                    label_set_id,
                    cells.volatile_staged_not_raw_durable_oldest_age_us.load(),
                ),
            );
        }
        if self.lane.publish_tailers() {
            for index in 0..DCQ_TAILER_COUNT {
                push_record(
                    &mut records,
                    &mut cursor,
                    MetricRecord::gauge(
                        DCQ_TAILER_LAG_RECORDS_BASE_ID + index as u32,
                        label_set_id,
                        cells.tailer_lag_records[index].load(),
                    ),
                );
            }
        }
        if self.lane.publish_replay_admission_pending() {
            push_record(
                &mut records,
                &mut cursor,
                MetricRecord::gauge(
                    DCQ_REPLAY_ADMISSION_PENDING_RECORDS_ID,
                    label_set_id,
                    cells.replay_admission_pending_records.load(),
                ),
            );
            push_record(
                &mut records,
                &mut cursor,
                MetricRecord::gauge(
                    DCQ_REPLAY_ADMISSION_PENDING_BYTES_ID,
                    label_set_id,
                    cells.replay_admission_pending_bytes.load(),
                ),
            );
        }
        if self.lane.publish_retention() {
            push_record(
                &mut records,
                &mut cursor,
                MetricRecord::gauge(
                    DCQ_RETENTION_HEADROOM_SECONDS_ID,
                    label_set_id,
                    cells.retention_headroom_seconds.load(),
                ),
            );
            push_record(
                &mut records,
                &mut cursor,
                MetricRecord::gauge(
                    DCQ_RETENTION_FEASIBLE_ID,
                    label_set_id,
                    cells.retention_feasible.load(),
                ),
            );
        }
        if self.lane.publish_quarantine() {
            push_record(
                &mut records,
                &mut cursor,
                MetricRecord::gauge(
                    DCQ_QUARANTINE_BYTES_ID,
                    label_set_id,
                    cells.quarantine_bytes.load(),
                ),
            );
        }
        if self.lane.publish_metric_samples_dropped() {
            push_record(
                &mut records,
                &mut cursor,
                MetricRecord::drop_counter(
                    lane_metric_id(DCQ_METRIC_SAMPLES_DROPPED_TOTAL_BASE_ID, self.lane),
                    label_set_id,
                    cells.metric_samples_dropped_total.load(),
                ),
            );
        }
        if self.lane.publish_no_bp_fastqueue() {
            push_record(
                &mut records,
                &mut cursor,
                MetricRecord::gauge(
                    FASTQUEUE_CONSUMER_OVERWRITE_LAG_BYTES_ID,
                    label_set_id,
                    cells.fastqueue_consumer_overwrite_lag_bytes.load(),
                ),
            );
            push_record(
                &mut records,
                &mut cursor,
                MetricRecord::gauge(
                    FASTQUEUE_CONSUMER_LAG_BYTES_ID,
                    label_set_id,
                    cells.fastqueue_consumer_lag_bytes.load(),
                ),
            );
            push_record(
                &mut records,
                &mut cursor,
                MetricRecord::gauge(
                    FASTQUEUE_INGEST_BYTES_PER_SEC_ID,
                    label_set_id,
                    cells.fastqueue_ingest_bytes_per_sec.load(),
                ),
            );
            push_record(
                &mut records,
                &mut cursor,
                MetricRecord::counter(
                    FASTQUEUE_OVERWRITE_EVENTS_TOTAL_ID,
                    label_set_id,
                    cells.fastqueue_overwrite_events_total.load(),
                ),
            );
            push_record(
                &mut records,
                &mut cursor,
                MetricRecord::counter(
                    FASTQUEUE_OVERWRITTEN_BYTES_TOTAL_ID,
                    label_set_id,
                    cells.fastqueue_overwritten_bytes_total.load(),
                ),
            );
        }
        if self.lane.publish_bp_ingest() {
            push_record(
                &mut records,
                &mut cursor,
                MetricRecord::gauge(
                    DCQ_INGEST_QUEUE_OCCUPANCY_BYTES_BP_ID,
                    label_set_id,
                    cells.dcq_ingest_queue_occupancy_bytes_bp.load(),
                ),
            );
            push_record(
                &mut records,
                &mut cursor,
                MetricRecord::gauge(
                    DCQ_INGEST_BACKPRESSURE_ACTIVE_BP_ID,
                    label_set_id,
                    cells.dcq_ingest_backpressure_active_bp.load(),
                ),
            );
            push_record(
                &mut records,
                &mut cursor,
                MetricRecord::counter(
                    DCQ_INGEST_BACKPRESSURE_BLOCK_US_TOTAL_BP_ID,
                    label_set_id,
                    cells.dcq_ingest_backpressure_block_us_total_bp.load(),
                ),
            );
            push_record(
                &mut records,
                &mut cursor,
                MetricRecord::counter(
                    DCQ_INGEST_CONTRACT_VIOLATIONS_TOTAL_BP_ID,
                    label_set_id,
                    cells.dcq_ingest_contract_violations_total_bp.load(),
                ),
            );
        }
        if self.lane.publish_replay_admission_forced_small() {
            push_record(
                &mut records,
                &mut cursor,
                MetricRecord::counter(
                    DCQ_REPLAY_ADMISSION_FORCED_SMALL_TOTAL_ID,
                    label_set_id,
                    cells.replay_admission_forced_small_total.load(),
                ),
            );
        }

        publisher.publish(
            produced_at_monotonic_ns,
            self.metric_samples_dropped_total(),
            0,
            &records[..cursor],
        )
    }
}

fn push_record(
    records: &mut [MetricRecord; DCQ_HOT_METRIC_MAX_RECORDS],
    cursor: &mut usize,
    record: MetricRecord,
) {
    debug_assert!(*cursor < records.len());
    records[*cursor] = record;
    *cursor += 1;
}
