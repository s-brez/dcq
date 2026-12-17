use crate::identity::DcqKind;
use crate::ingest::{BpIngestMetrics, NoBpIngestMetrics};
use crate::metrics::ColdMetricsRegistry;
use crate::runtime::{RuntimeDurabilityCommitCompletion, RuntimeDurabilityCommitTiming};

use super::*;

#[test]
fn dcq_hot_metrics_publish_fixed_m0_snapshot_expected() {
    let mut metrics = DcqHotMetrics::new(7);
    metrics.store_partition_state(DcqPartitionStateMetric::Running);
    metrics.record_incident(DcqIncidentReasonClass::Capacity, 2);
    metrics.record_bytes_written(DcqKind::Raw, 4_096);
    metrics.record_records(DcqKind::Raw, 8);
    metrics.record_commit_latency_us(DcqKind::Raw, 25);
    metrics.store_uncommitted_bytes(DcqKind::Raw, 128);
    metrics.store_uncommitted_age_us(DcqKind::Raw, 11);
    metrics.store_raw_completion_lag_groups(3);
    metrics.store_tailer_lag_records(DcqMetricTailer::Publisher, 5);
    metrics.store_replay_admission_pending(13, 377);
    metrics.store_retention_state(60, true);
    metrics.store_no_bp_fastqueue_headroom(10, 20, 30);
    metrics.record_no_bp_fastqueue_overwrite(1, 64);
    metrics.record_replay_admission_forced_small(2);

    let mut publisher = dcq_hot_metric_snapshot_publisher();
    let snapshot = metrics
        .publish_snapshot(&mut publisher, 42)
        .expect("publish snapshot");

    assert_eq!(snapshot.header.catalog_id, DCQ_HOT_METRIC_CATALOG_ID);
    let aggregate_lane_record_count = 1 // partition state
        + 17 // incident reason counters
        + 3 // disk-free gauges by DCQ kind
        + 2 // committed tailer lag gauges
        + 2 // retention gauges
        + 1 // quarantine bytes gauge
        + 1; // dropped metric sample counter
    assert_eq!(
        snapshot.header.record_count as usize,
        aggregate_lane_record_count
    );
    assert_eq!(snapshot.header.produced_at_monotonic_ns, 42);
    assert_eq!(metrics.bytes_written_total(DcqKind::Raw), 4_096);
    assert_eq!(metrics.records_total(DcqKind::Raw), 8);
    assert_eq!(metrics.replay_admission_forced_small_total(), 2);
}

#[test]
fn dcq_hot_snapshot_cold_registry_adapter_sets_absolute_values_expected() {
    let mut metrics = DcqHotMetrics::for_raw_completion(0);
    let mut publisher = dcq_hot_metric_snapshot_publisher();
    let registry = ColdMetricsRegistry::new();

    metrics.record_bytes_written(DcqKind::Raw, 2);
    metrics.record_records(DcqKind::Raw, 1);
    metrics.record_commit_latency_us(DcqKind::Raw, 10);
    metrics.store_volatile_staged_not_raw_durable(4, 2_048, 17);
    let first = metrics
        .publish_snapshot(&mut publisher, 1)
        .expect("publish first");
    publish_dcq_hot_snapshot_to_registry(&registry, &first).expect("publish first registry");
    assert_eq!(
        registry
            .counter_value("dcq_bytes_written_total{partition_label_set_id=\"0\",dcq_kind=\"raw\"}")
            .unwrap(),
        2
    );
    assert_eq!(
        registry
            .gauge_value("dcq_commit_latency_us_fixed_bucket_count{partition_label_set_id=\"0\",dcq_kind=\"raw\",le=\"10\"}")
            .unwrap(),
        1
    );
    assert_eq!(
        registry
            .gauge_value(
                "dcq_volatile_staged_not_raw_durable_records{partition_label_set_id=\"0\"}"
            )
            .unwrap(),
        4
    );
    assert_eq!(
        registry
            .gauge_value("dcq_volatile_staged_not_raw_durable_bytes{partition_label_set_id=\"0\"}")
            .unwrap(),
        2_048
    );
    assert_eq!(
        registry
            .gauge_value(
                "dcq_volatile_staged_not_raw_durable_oldest_age_us{partition_label_set_id=\"0\"}"
            )
            .unwrap(),
        17
    );

    metrics.record_bytes_written(DcqKind::Raw, 3);
    let second = metrics
        .publish_snapshot(&mut publisher, 2)
        .expect("publish second");
    publish_dcq_hot_snapshot_to_registry(&registry, &second).expect("publish second registry");
    assert_eq!(
        registry
            .counter_value("dcq_bytes_written_total{partition_label_set_id=\"0\",dcq_kind=\"raw\"}")
            .unwrap(),
        5
    );
}

#[test]
fn dcq_hot_snapshot_publishes_aggregator_lane_assignment_incident_class_expected() {
    let mut metrics = DcqHotMetrics::new(4);
    let mut publisher = dcq_hot_metric_snapshot_publisher();
    let registry = ColdMetricsRegistry::new();

    metrics.record_incident(DcqIncidentReasonClass::AggregatorLaneAssignment, 1);
    let snapshot = metrics
        .publish_snapshot(&mut publisher, 1)
        .expect("publish snapshot");
    publish_dcq_hot_snapshot_to_registry(&registry, &snapshot).expect("publish registry");

    assert_eq!(
        registry
            .counter_value("dcq_incident_total{partition_label_set_id=\"4\",reason_class=\"aggregator_lane_assignment\"}")
            .unwrap(),
        1
    );
}

#[test]
fn dcq_hot_snapshot_lane_shards_do_not_zero_each_other_expected() {
    let mut raw_metrics = DcqHotMetrics::for_raw_completion(3);
    let mut post_metrics = DcqHotMetrics::for_post_raw_replay_admission(3);
    let mut maintenance_metrics = DcqHotMetrics::new(3);
    let mut publisher = dcq_hot_metric_snapshot_publisher();
    let registry = ColdMetricsRegistry::new();

    raw_metrics.record_bytes_written(DcqKind::Raw, 512);
    raw_metrics.record_records(DcqKind::Raw, 4);
    raw_metrics.record_commit_latency_us(DcqKind::Raw, 25);
    post_metrics.record_replay_admission_forced_small(2);
    maintenance_metrics.store_partition_state(DcqPartitionStateMetric::Running);
    maintenance_metrics.store_disk_free_bytes(DcqKind::Raw, 4_096);
    maintenance_metrics.store_retention_state(60, true);

    let raw_snapshot = raw_metrics
        .publish_snapshot(&mut publisher, 1)
        .expect("publish raw snapshot");
    let post_snapshot = post_metrics
        .publish_snapshot(&mut publisher, 2)
        .expect("publish post snapshot");
    let maintenance_snapshot = maintenance_metrics
        .publish_snapshot(&mut publisher, 3)
        .expect("publish maintenance snapshot");
    publish_dcq_hot_snapshot_to_registry(&registry, &raw_snapshot).expect("publish raw registry");
    publish_dcq_hot_snapshot_to_registry(&registry, &post_snapshot).expect("publish post registry");
    publish_dcq_hot_snapshot_to_registry(&registry, &maintenance_snapshot)
        .expect("publish maintenance registry");

    assert_eq!(
        registry
            .counter_value("dcq_bytes_written_total{partition_label_set_id=\"3\",dcq_kind=\"raw\"}")
            .unwrap(),
        512
    );
    assert_eq!(
        registry
            .counter_value("dcq_records_total{partition_label_set_id=\"3\",dcq_kind=\"raw\"}")
            .unwrap(),
        4
    );
    assert_eq!(
        registry
            .counter_value("dcq_replay_admission_forced_small_total{partition_label_set_id=\"3\"}")
            .unwrap(),
        2
    );
    assert_eq!(
        registry
            .gauge_value("dcq_partition_state{partition_label_set_id=\"3\"}")
            .unwrap(),
        DcqPartitionStateMetric::Running as u64
    );
    assert_eq!(
        registry
            .gauge_value("dcq_disk_free_bytes{partition_label_set_id=\"3\",dcq_kind=\"raw\"}")
            .unwrap(),
        4_096
    );
}

#[test]
fn dcq_cold_metric_publisher_reads_hot_reader_and_publishes_latest_expected() {
    let mut metrics = DcqHotMetrics::for_raw_completion(9);
    let mut cold_publisher = DcqColdMetricPublisher::new(metrics.reader());
    let registry = ColdMetricsRegistry::new();

    metrics.record_bytes_written(DcqKind::Raw, 64);
    metrics.record_records(DcqKind::Raw, 1);
    metrics.record_metric_samples_dropped(2);

    let snapshot = cold_publisher.publish(10).expect("publish cold snapshot");
    assert_eq!(snapshot.header.snapshot_sequence, 1);
    assert_eq!(
        cold_publisher
            .latest_snapshot()
            .expect("latest snapshot")
            .header
            .snapshot_sequence,
        1
    );

    cold_publisher
        .publish_latest_to_registry(&registry)
        .expect("publish latest to registry");
    assert_eq!(
        registry
            .counter_value(
                "dcq_metric_samples_dropped_total{partition_label_set_id=\"9\",lane=\"raw_completion\"}"
            )
            .unwrap(),
        2
    );
    assert_eq!(
        registry
            .counter_value("dcq_bytes_written_total{partition_label_set_id=\"9\",dcq_kind=\"raw\"}")
            .unwrap(),
        64
    );
}

#[test]
fn dcq_metric_samples_dropped_is_lane_labeled_expected() {
    let mut post_metrics = DcqHotMetrics::for_post_raw_replay_admission(3);
    let mut publisher = dcq_hot_metric_snapshot_publisher();
    let registry = ColdMetricsRegistry::new();

    post_metrics.record_metric_samples_dropped(4);
    let post_snapshot = post_metrics
        .publish_snapshot(&mut publisher, 1)
        .expect("publish post snapshot");
    publish_dcq_hot_snapshot_to_registry(&registry, &post_snapshot).expect("publish post registry");

    assert_eq!(
        registry
            .counter_value(
                "dcq_metric_samples_dropped_total{partition_label_set_id=\"3\",lane=\"post_raw_replay_admission\"}"
            )
            .unwrap(),
        4
    );
}

#[test]
fn dcq_ingest_snapshot_bridges_store_absolute_values_expected() {
    let mut metrics = DcqHotMetrics::for_no_bp_ingest(4);
    let mut publisher = dcq_hot_metric_snapshot_publisher();
    let registry = ColdMetricsRegistry::new();
    let no_bp = NoBpIngestMetrics {
        fastqueue_consumer_lag_bytes: 10,
        fastqueue_consumer_overwrite_lag_bytes: 20,
        fastqueue_ingest_bytes_per_sec: 30,
        fastqueue_overwrite_events_total: 3,
        fastqueue_overwritten_bytes_total: 40,
        ..NoBpIngestMetrics::default()
    };
    let bp = BpIngestMetrics {
        dcq_ingest_queue_occupancy_bytes: 50,
        dcq_ingest_backpressure_active: true,
        dcq_ingest_backpressure_block_us_total: 60,
        dcq_ingest_contract_violations_total: 7,
        ..BpIngestMetrics::default()
    };

    metrics.store_no_bp_ingest_metrics(&no_bp);
    metrics.store_no_bp_ingest_metrics(&no_bp);
    metrics.store_bp_ingest_metrics(&bp);
    metrics.store_bp_ingest_metrics(&bp);
    let snapshot = metrics
        .publish_snapshot(&mut publisher, 1)
        .expect("publish snapshot");
    publish_dcq_hot_snapshot_to_registry(&registry, &snapshot).expect("publish registry");

    assert_eq!(
        registry
            .counter_value(
                "fastqueue_overwrite_events_total{partition_label_set_id=\"4\",consumer=\"dcq\"}"
            )
            .unwrap(),
        3
    );
    assert_eq!(
        registry
            .counter_value("fastqueue_overwritten_bytes_total{partition_label_set_id=\"4\"}")
            .unwrap(),
        40
    );
    assert_eq!(
        registry
            .counter_value(
                "dcq_ingest_backpressure_block_us_total{partition_label_set_id=\"4\",mode=\"bp\"}"
            )
            .unwrap(),
        60
    );
    assert_eq!(
        registry
            .counter_value(
                "dcq_ingest_contract_violations_total{partition_label_set_id=\"4\",mode=\"bp\"}"
            )
            .unwrap(),
        7
    );
}

#[test]
fn dcq_hot_metrics_records_completion_without_registry_expected() {
    let mut metrics = DcqHotMetrics::for_raw_completion(0);
    let mut publisher = dcq_hot_metric_snapshot_publisher();
    let registry = ColdMetricsRegistry::new();
    let completion = RuntimeDurabilityCommitCompletion {
        committed_group_id: 1,
        committed_end_bytes: 10_000,
        committed_block_bytes: 256,
        committed_candidate_seq: 0,
        candidate_disposition_seq_next: 0,
        committed_replay_seq_next: 0,
        raw_disposition_seq_next: 4,
        timing: RuntimeDurabilityCommitTiming {
            barrier_end_to_end_ns: 1_500,
            completion_observation_lag_ns: 200,
            ordered_cursor_advance_ns: 300,
            ..RuntimeDurabilityCommitTiming::default()
        },
    };

    metrics.record_commit_completion(DcqKind::Raw, &completion, 4);

    assert_eq!(metrics.bytes_written_total(DcqKind::Raw), 256);
    assert_eq!(metrics.records_total(DcqKind::Raw), 4);
    assert_eq!(metrics.metric_samples_dropped_total(), 0);
    let snapshot = metrics
        .publish_snapshot(&mut publisher, 1)
        .expect("publish snapshot");
    publish_dcq_hot_snapshot_to_registry(&registry, &snapshot).expect("publish registry");
    assert_eq!(
        registry
            .gauge_value("dcq_commit_latency_us_fixed_bucket_count{partition_label_set_id=\"0\",dcq_kind=\"raw\",le=\"10\"}")
            .unwrap(),
        1
    );
}

#[test]
fn dcq_hot_metrics_records_supplied_completion_latency_without_timing_expected() {
    let mut metrics = DcqHotMetrics::for_raw_completion(0);
    let mut publisher = dcq_hot_metric_snapshot_publisher();
    let registry = ColdMetricsRegistry::new();
    let completion = RuntimeDurabilityCommitCompletion {
        committed_group_id: 1,
        committed_end_bytes: 10_000,
        committed_block_bytes: 256,
        committed_candidate_seq: 0,
        candidate_disposition_seq_next: 0,
        committed_replay_seq_next: 0,
        raw_disposition_seq_next: 4,
        timing: RuntimeDurabilityCommitTiming::default(),
    };

    metrics.record_commit_completion_with_latency_us(DcqKind::Raw, &completion, 4, 2_000);

    assert_eq!(metrics.bytes_written_total(DcqKind::Raw), 256);
    assert_eq!(metrics.records_total(DcqKind::Raw), 4);
    assert_eq!(metrics.metric_samples_dropped_total(), 0);
    let snapshot = metrics
        .publish_snapshot(&mut publisher, 1)
        .expect("publish snapshot");
    publish_dcq_hot_snapshot_to_registry(&registry, &snapshot).expect("publish registry");
    assert_eq!(
        registry
            .gauge_value("dcq_commit_latency_us_fixed_bucket_count{partition_label_set_id=\"0\",dcq_kind=\"raw\",le=\"2500\"}")
            .unwrap(),
        1
    );
}

#[test]
fn dcq_hot_metrics_skip_commit_latency_when_timing_inactive_expected() {
    let mut metrics = DcqHotMetrics::for_raw_completion(0);
    let mut publisher = dcq_hot_metric_snapshot_publisher();
    let registry = ColdMetricsRegistry::new();
    let completion = RuntimeDurabilityCommitCompletion {
        committed_group_id: 1,
        committed_end_bytes: 10_000,
        committed_block_bytes: 256,
        committed_candidate_seq: 0,
        candidate_disposition_seq_next: 0,
        committed_replay_seq_next: 0,
        raw_disposition_seq_next: 4,
        timing: RuntimeDurabilityCommitTiming::default(),
    };

    metrics.record_commit_completion(DcqKind::Raw, &completion, 4);

    assert_eq!(metrics.bytes_written_total(DcqKind::Raw), 256);
    assert_eq!(metrics.records_total(DcqKind::Raw), 4);
    assert_eq!(metrics.metric_samples_dropped_total(), 1);
    let snapshot = metrics
        .publish_snapshot(&mut publisher, 1)
        .expect("publish snapshot");
    publish_dcq_hot_snapshot_to_registry(&registry, &snapshot).expect("publish registry");
    assert_eq!(
        registry
            .gauge_value("dcq_commit_latency_us_fixed_bucket_count{partition_label_set_id=\"0\",dcq_kind=\"raw\",le=\"10\"}")
            .unwrap(),
        0
    );
}
