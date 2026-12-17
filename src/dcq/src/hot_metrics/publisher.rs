use dcq_hot_metrics::MetricSnapshotError;

use crate::error::{DcqError, Result};
use crate::metrics::ColdMetricsRegistry;

use super::catalog::{DCQ_HOT_METRIC_CATALOG_ID, DCQ_HOT_METRIC_FRESHNESS_BOUND_NS};
use super::reader::DcqHotMetricReader;
use super::registry::publish_dcq_hot_snapshot_to_registry;
use super::{
    DcqHotMetricSnapshotPublisher, DcqPublishedMetricSnapshot, DcqPublishedMetricSnapshotStore,
};

/// Cold publisher for one DCQ hot metric reader.
#[derive(Debug)]
pub struct DcqColdMetricPublisher {
    reader: DcqHotMetricReader,
    publisher: DcqHotMetricSnapshotPublisher,
    store: DcqPublishedMetricSnapshotStore,
}

impl DcqColdMetricPublisher {
    /// Create a cold publisher for a DCQ hot reader.
    pub fn new(reader: DcqHotMetricReader) -> Self {
        Self::with_magic(reader, dcq_hot_metrics::METRIC_SNAPSHOT_MAGIC)
    }

    /// Select the same identity for the initial and all subsequent snapshots.
    pub fn with_magic(reader: DcqHotMetricReader, magic: u64) -> Self {
        Self {
            reader,
            publisher: dcq_hot_metric_snapshot_publisher().with_magic(magic),
            store: DcqPublishedMetricSnapshotStore::with_magic(magic),
        }
    }

    /// Return the reader sampled by this cold publisher.
    pub const fn reader(&self) -> &DcqHotMetricReader {
        &self.reader
    }

    /// Publish from hot readers into the cold-published snapshot store.
    #[cold]
    #[inline(never)]
    pub fn publish(
        &mut self,
        produced_at_monotonic_ns: u64,
    ) -> std::result::Result<DcqPublishedMetricSnapshot, MetricSnapshotError> {
        let snapshot = self
            .reader
            .publish_snapshot(&mut self.publisher, produced_at_monotonic_ns)?;
        self.store.publish(snapshot.clone())?;
        Ok(snapshot)
    }

    /// Return the latest cold-published snapshot.
    pub fn latest_snapshot(
        &self,
    ) -> std::result::Result<DcqPublishedMetricSnapshot, MetricSnapshotError> {
        self.store.snapshot()
    }

    /// Publish the latest cold-published snapshot into a presentation registry.
    #[cold]
    #[inline(never)]
    pub fn publish_latest_to_registry(&self, registry: &ColdMetricsRegistry) -> Result<()> {
        let snapshot = self
            .store
            .snapshot()
            .map_err(|_| DcqError::FailClosed("dcq_metric_snapshot_store_poisoned"))?;
        publish_dcq_hot_snapshot_to_registry(registry, &snapshot)
    }
}

/// Create a DCQ hot metric snapshot publisher.
pub fn dcq_hot_metric_snapshot_publisher() -> DcqHotMetricSnapshotPublisher {
    DcqHotMetricSnapshotPublisher::new(DCQ_HOT_METRIC_CATALOG_ID, DCQ_HOT_METRIC_FRESHNESS_BOUND_NS)
}
