//! DCQ typed hot metric wrappers.

use dcq_hot_metrics::{
    ColdPublishedMetricSnapshotStore, MetricSnapshotPublisher, PublishedMetricSnapshot,
};

mod catalog;
mod cells;
mod publisher;
mod reader;
mod registry;
#[cfg(test)]
mod tests;
mod writer;

pub use catalog::{
    DcqHotMetricLane, DcqIncidentReasonClass, DcqMetricTailer, DcqPartitionStateMetric,
    DCQ_COMMIT_LATENCY_US_BUCKETS, DCQ_HOT_METRIC_CATALOG_ID, DCQ_HOT_METRIC_FRESHNESS_BOUND_NS,
    DCQ_HOT_METRIC_MAX_RECORDS,
};
pub use publisher::{dcq_hot_metric_snapshot_publisher, DcqColdMetricPublisher};
pub use reader::DcqHotMetricReader;
pub use registry::{
    publish_dcq_hot_snapshot_to_registry, publish_dcq_hot_snapshot_to_runtime_gate_registry,
};
pub use writer::DcqHotMetrics;

/// DCQ hot metric snapshot publisher.
pub type DcqHotMetricSnapshotPublisher = MetricSnapshotPublisher<DCQ_HOT_METRIC_MAX_RECORDS>;

/// DCQ published metric snapshot.
pub type DcqPublishedMetricSnapshot = PublishedMetricSnapshot<DCQ_HOT_METRIC_MAX_RECORDS>;

/// DCQ cold-published metric snapshot store.
pub type DcqPublishedMetricSnapshotStore =
    ColdPublishedMetricSnapshotStore<DCQ_HOT_METRIC_MAX_RECORDS>;
