use dcq_hot_metrics::MetricRecordKind;

use crate::error::Result;
use crate::identity::DcqKind;
use crate::metrics::{runtime_gate_metrics_registry, ColdMetricsRegistry};

use super::catalog::{
    incident_reason_from_metric_id, metric_id_to_kind, metric_id_to_lane, tailer_from_metric_id,
    DcqIncidentReasonClass, DcqMetricTailer, DCQ_BYTES_WRITTEN_TOTAL_BASE_ID,
    DCQ_COMMIT_LATENCY_US_BASE_ID, DCQ_DISK_FREE_BYTES_BASE_ID,
    DCQ_INGEST_BACKPRESSURE_ACTIVE_BP_ID, DCQ_INGEST_BACKPRESSURE_BLOCK_US_TOTAL_BP_ID,
    DCQ_INGEST_CONTRACT_VIOLATIONS_TOTAL_BP_ID, DCQ_INGEST_QUEUE_OCCUPANCY_BYTES_BP_ID,
    DCQ_METRIC_SAMPLES_DROPPED_TOTAL_BASE_ID, DCQ_PARTITION_STATE_ID,
    DCQ_PREPARED_SEGMENTS_AVAILABLE_BASE_ID, DCQ_QUARANTINE_BYTES_ID,
    DCQ_RAW_COMPLETION_LAG_GROUPS_ID, DCQ_RECORDS_TOTAL_BASE_ID,
    DCQ_REPLAY_ADMISSION_FORCED_SMALL_TOTAL_ID, DCQ_REPLAY_ADMISSION_PENDING_BYTES_ID,
    DCQ_REPLAY_ADMISSION_PENDING_RECORDS_ID, DCQ_RETENTION_FEASIBLE_ID,
    DCQ_RETENTION_HEADROOM_SECONDS_ID, DCQ_UNCOMMITTED_AGE_US_BASE_ID,
    DCQ_UNCOMMITTED_BYTES_BASE_ID, DCQ_VOLATILE_STAGED_NOT_RAW_DURABLE_BYTES_ID,
    DCQ_VOLATILE_STAGED_NOT_RAW_DURABLE_OLDEST_AGE_US_ID,
    DCQ_VOLATILE_STAGED_NOT_RAW_DURABLE_RECORDS_ID, FASTQUEUE_CONSUMER_LAG_BYTES_ID,
    FASTQUEUE_CONSUMER_OVERWRITE_LAG_BYTES_ID, FASTQUEUE_INGEST_BYTES_PER_SEC_ID,
    FASTQUEUE_OVERWRITE_EVENTS_TOTAL_ID, FASTQUEUE_OVERWRITTEN_BYTES_TOTAL_ID,
};
use super::DcqPublishedMetricSnapshot;

/// Publish a DCQ hot snapshot into a cold registry adapter.
#[cold]
#[inline(never)]
pub fn publish_dcq_hot_snapshot_to_registry(
    registry: &ColdMetricsRegistry,
    snapshot: &DcqPublishedMetricSnapshot,
) -> Result<()> {
    for record in snapshot.records() {
        if record.kind == MetricRecordKind::HistogramBucket as u8 {
            if let Some(dcq_kind) =
                metric_id_to_kind(record.metric_id, DCQ_COMMIT_LATENCY_US_BASE_ID)
            {
                let labels = format!("dcq_kind=\"{}\",le=\"{}\"", dcq_kind.as_str(), record.aux);
                let name = metric_name_with_labels(
                    "dcq_commit_latency_us_fixed_bucket_count",
                    record.label_set_id,
                    &labels,
                );
                registry.set_gauge(&name, record.value)?;
            }
            continue;
        }

        match record.metric_id {
            DCQ_PARTITION_STATE_ID => registry.set_gauge(
                &metric_name("dcq_partition_state", record.label_set_id),
                record.value,
            )?,
            DCQ_RAW_COMPLETION_LAG_GROUPS_ID => registry.set_gauge(
                &metric_name("dcq_raw_completion_lag_groups", record.label_set_id),
                record.value,
            )?,
            DCQ_REPLAY_ADMISSION_PENDING_RECORDS_ID => registry.set_gauge(
                &metric_name("dcq_replay_admission_pending_records", record.label_set_id),
                record.value,
            )?,
            DCQ_REPLAY_ADMISSION_PENDING_BYTES_ID => registry.set_gauge(
                &metric_name("dcq_replay_admission_pending_bytes", record.label_set_id),
                record.value,
            )?,
            DCQ_RETENTION_HEADROOM_SECONDS_ID => registry.set_gauge(
                &metric_name("dcq_retention_headroom_seconds", record.label_set_id),
                record.value,
            )?,
            DCQ_RETENTION_FEASIBLE_ID => registry.set_gauge(
                &metric_name("dcq_retention_feasible", record.label_set_id),
                record.value,
            )?,
            DCQ_QUARANTINE_BYTES_ID => registry.set_gauge(
                &metric_name("dcq_quarantine_bytes", record.label_set_id),
                record.value,
            )?,
            FASTQUEUE_CONSUMER_OVERWRITE_LAG_BYTES_ID => registry.set_gauge(
                &metric_name_with_labels(
                    "fastqueue_consumer_overwrite_lag_bytes",
                    record.label_set_id,
                    "consumer=\"dcq\"",
                ),
                record.value,
            )?,
            FASTQUEUE_CONSUMER_LAG_BYTES_ID => registry.set_gauge(
                &metric_name_with_labels(
                    "fastqueue_consumer_lag_bytes",
                    record.label_set_id,
                    "consumer=\"dcq\"",
                ),
                record.value,
            )?,
            FASTQUEUE_INGEST_BYTES_PER_SEC_ID => registry.set_gauge(
                &metric_name("fastqueue_ingest_bytes_per_sec", record.label_set_id),
                record.value,
            )?,
            FASTQUEUE_OVERWRITE_EVENTS_TOTAL_ID => registry.set_counter(
                &metric_name_with_labels(
                    "fastqueue_overwrite_events_total",
                    record.label_set_id,
                    "consumer=\"dcq\"",
                ),
                record.value,
            )?,
            FASTQUEUE_OVERWRITTEN_BYTES_TOTAL_ID => registry.set_counter(
                &metric_name("fastqueue_overwritten_bytes_total", record.label_set_id),
                record.value,
            )?,
            DCQ_INGEST_QUEUE_OCCUPANCY_BYTES_BP_ID => registry.set_gauge(
                &metric_name_with_labels(
                    "dcq_ingest_queue_occupancy_bytes",
                    record.label_set_id,
                    "mode=\"bp\"",
                ),
                record.value,
            )?,
            DCQ_INGEST_BACKPRESSURE_ACTIVE_BP_ID => registry.set_gauge(
                &metric_name_with_labels(
                    "dcq_ingest_backpressure_active",
                    record.label_set_id,
                    "mode=\"bp\"",
                ),
                record.value,
            )?,
            DCQ_INGEST_BACKPRESSURE_BLOCK_US_TOTAL_BP_ID => registry.set_counter(
                &metric_name_with_labels(
                    "dcq_ingest_backpressure_block_us_total",
                    record.label_set_id,
                    "mode=\"bp\"",
                ),
                record.value,
            )?,
            DCQ_INGEST_CONTRACT_VIOLATIONS_TOTAL_BP_ID => registry.set_counter(
                &metric_name_with_labels(
                    "dcq_ingest_contract_violations_total",
                    record.label_set_id,
                    "mode=\"bp\"",
                ),
                record.value,
            )?,
            DCQ_REPLAY_ADMISSION_FORCED_SMALL_TOTAL_ID => registry.set_counter(
                &metric_name(
                    "dcq_replay_admission_forced_small_total",
                    record.label_set_id,
                ),
                record.value,
            )?,
            DCQ_VOLATILE_STAGED_NOT_RAW_DURABLE_RECORDS_ID => registry.set_gauge(
                &metric_name(
                    "dcq_volatile_staged_not_raw_durable_records",
                    record.label_set_id,
                ),
                record.value,
            )?,
            DCQ_VOLATILE_STAGED_NOT_RAW_DURABLE_BYTES_ID => registry.set_gauge(
                &metric_name(
                    "dcq_volatile_staged_not_raw_durable_bytes",
                    record.label_set_id,
                ),
                record.value,
            )?,
            DCQ_VOLATILE_STAGED_NOT_RAW_DURABLE_OLDEST_AGE_US_ID => registry.set_gauge(
                &metric_name(
                    "dcq_volatile_staged_not_raw_durable_oldest_age_us",
                    record.label_set_id,
                ),
                record.value,
            )?,
            id if metric_id_to_kind(id, DCQ_BYTES_WRITTEN_TOTAL_BASE_ID).is_some() => {
                let dcq_kind =
                    metric_id_to_kind(id, DCQ_BYTES_WRITTEN_TOTAL_BASE_ID).expect("kind checked");
                registry.set_counter(
                    &kind_name("dcq_bytes_written_total", dcq_kind, record.label_set_id),
                    record.value,
                )?
            }
            id if metric_id_to_kind(id, DCQ_RECORDS_TOTAL_BASE_ID).is_some() => {
                let dcq_kind =
                    metric_id_to_kind(id, DCQ_RECORDS_TOTAL_BASE_ID).expect("kind checked");
                registry.set_counter(
                    &kind_name("dcq_records_total", dcq_kind, record.label_set_id),
                    record.value,
                )?
            }
            id if metric_id_to_kind(id, DCQ_UNCOMMITTED_BYTES_BASE_ID).is_some() => {
                let dcq_kind =
                    metric_id_to_kind(id, DCQ_UNCOMMITTED_BYTES_BASE_ID).expect("kind checked");
                registry.set_gauge(
                    &kind_name("dcq_uncommitted_bytes", dcq_kind, record.label_set_id),
                    record.value,
                )?
            }
            id if metric_id_to_kind(id, DCQ_UNCOMMITTED_AGE_US_BASE_ID).is_some() => {
                let dcq_kind =
                    metric_id_to_kind(id, DCQ_UNCOMMITTED_AGE_US_BASE_ID).expect("kind checked");
                registry.set_gauge(
                    &kind_name("dcq_uncommitted_age_us", dcq_kind, record.label_set_id),
                    record.value,
                )?
            }
            id if metric_id_to_kind(id, DCQ_PREPARED_SEGMENTS_AVAILABLE_BASE_ID).is_some() => {
                let dcq_kind = metric_id_to_kind(id, DCQ_PREPARED_SEGMENTS_AVAILABLE_BASE_ID)
                    .expect("kind checked");
                registry.set_gauge(
                    &kind_name(
                        "dcq_prepared_segments_available",
                        dcq_kind,
                        record.label_set_id,
                    ),
                    record.value,
                )?
            }
            id if metric_id_to_kind(id, DCQ_DISK_FREE_BYTES_BASE_ID).is_some() => {
                let dcq_kind =
                    metric_id_to_kind(id, DCQ_DISK_FREE_BYTES_BASE_ID).expect("kind checked");
                registry.set_gauge(
                    &kind_name("dcq_disk_free_bytes", dcq_kind, record.label_set_id),
                    record.value,
                )?
            }
            id if metric_id_to_lane(id, DCQ_METRIC_SAMPLES_DROPPED_TOTAL_BASE_ID).is_some() => {
                let lane = metric_id_to_lane(id, DCQ_METRIC_SAMPLES_DROPPED_TOTAL_BASE_ID)
                    .expect("lane checked");
                registry.set_counter(
                    &metric_name_with_labels(
                        "dcq_metric_samples_dropped_total",
                        record.label_set_id,
                        &format!("lane=\"{}\"", lane.label()),
                    ),
                    record.value,
                )?
            }
            id if incident_reason_from_metric_id(id).is_some() => {
                let reason = incident_reason_from_metric_id(id).expect("reason checked");
                registry.set_counter(&incident_name(reason, record.label_set_id), record.value)?
            }
            id if tailer_from_metric_id(id).is_some() => {
                let tailer = tailer_from_metric_id(id).expect("tailer checked");
                registry.set_gauge(&tailer_name(tailer, record.label_set_id), record.value)?
            }
            _ => {}
        }
    }
    Ok(())
}

/// Publish a DCQ hot snapshot into the runtime-gate cold registry adapter.
#[cold]
#[inline(never)]
pub fn publish_dcq_hot_snapshot_to_runtime_gate_registry(
    snapshot: &DcqPublishedMetricSnapshot,
) -> Result<()> {
    publish_dcq_hot_snapshot_to_registry(runtime_gate_metrics_registry(), snapshot)
}

fn metric_name(metric: &'static str, label_set_id: u32) -> String {
    format!("{metric}{{partition_label_set_id=\"{label_set_id}\"}}")
}

fn metric_name_with_labels(metric: &'static str, label_set_id: u32, labels: &str) -> String {
    format!("{metric}{{partition_label_set_id=\"{label_set_id}\",{labels}}}")
}

fn kind_name(metric: &'static str, dcq_kind: DcqKind, label_set_id: u32) -> String {
    metric_name_with_labels(
        metric,
        label_set_id,
        &format!("dcq_kind=\"{}\"", dcq_kind.as_str()),
    )
}

fn incident_name(reason: DcqIncidentReasonClass, label_set_id: u32) -> String {
    let reason_class = match reason {
        DcqIncidentReasonClass::DurabilityFailure => "durability_failure",
        DcqIncidentReasonClass::Corruption => "corruption",
        DcqIncidentReasonClass::Capacity => "capacity",
        DcqIncidentReasonClass::UpstreamLoss => "upstream_loss",
        DcqIncidentReasonClass::IngestContractViolation => "ingest_contract_violation",
        DcqIncidentReasonClass::TransportCapabilityMismatch => "transport_capability_mismatch",
        DcqIncidentReasonClass::CertificationRuntimeLimit => "certification_runtime_limit",
        DcqIncidentReasonClass::QuarantineExhaustion => "quarantine_exhaustion",
        DcqIncidentReasonClass::RollStarvation => "roll_starvation",
        DcqIncidentReasonClass::ClaimStateTransition => "claim_state_transition",
        DcqIncidentReasonClass::LocalRetentionPolicy => "local_retention_policy",
        DcqIncidentReasonClass::OwnershipConflict => "ownership_conflict",
        DcqIncidentReasonClass::RetentionReclamation => "retention_reclamation",
        DcqIncidentReasonClass::RecoveryHintAudit => "recovery_hint_audit",
        DcqIncidentReasonClass::RuntimeGatePause => "runtime_gate_pause",
        DcqIncidentReasonClass::TransportCapabilityPause => "transport_capability_pause",
        DcqIncidentReasonClass::AggregatorLaneAssignment => "aggregator_lane_assignment",
    };
    metric_name_with_labels(
        "dcq_incident_total",
        label_set_id,
        &format!("reason_class=\"{reason_class}\""),
    )
}

fn tailer_name(tailer: DcqMetricTailer, label_set_id: u32) -> String {
    let tailer = match tailer {
        DcqMetricTailer::Publisher => "publisher",
        DcqMetricTailer::RawTerminal => "raw_terminal",
    };
    metric_name_with_labels(
        "dcq_tailer_lag_records",
        label_set_id,
        &format!("tailer=\"{tailer}\""),
    )
}
