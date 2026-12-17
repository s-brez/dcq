#![deny(unsafe_code)]
#![deny(rustdoc::broken_intra_doc_links)]
#![warn(missing_docs)]

//! Hot/cold metric publication primitives for latency-sensitive lanes.
//!
//! This crate owns fixed hot cells and fixed-layout cold snapshot publication
//! metadata only. It does not own Prometheus formatting, JSON formatting,
//! readiness, control decisions, dynamic labels, async scheduling, or benchmark
//! timing machinery.
//!
//! # Example
//! ```
//! use dcq_hot_metrics::{
//!     HotCounter, MetricCatalogId, MetricRecord, MetricSnapshotPublisher,
//! };
//!
//! let mut counter = HotCounter::default();
//! counter.add(3);
//!
//! let mut publisher =
//!     MetricSnapshotPublisher::<1>::new(MetricCatalogId::from_u128(7), 1_000_000);
//! let snapshot = publisher
//!     .publish(
//!         42,
//!         0,
//!         0,
//!         &[MetricRecord::counter(1, 0, counter.load())],
//!     )
//!     .expect("snapshot fits");
//! assert_eq!(snapshot.header.record_count, 1);
//! ```

use std::array;
use std::mem;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, RwLock};

/// Snapshot magic for hot metric snapshots.
pub const METRIC_SNAPSHOT_MAGIC: u64 = u64::from_be_bytes(*b"DCHMETR1");

/// Snapshot layout version.
pub const METRIC_SNAPSHOT_VERSION: u16 = 1;

/// Little-endian snapshot byte order.
pub const METRIC_SNAPSHOT_ENDIAN_LITTLE: u8 = 1;

/// Fixed metric catalog identity.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[repr(transparent)]
pub struct MetricCatalogId(u128);

impl MetricCatalogId {
    /// Construct a metric catalog id from a precomputed fixed value.
    pub const fn from_u128(value: u128) -> Self {
        Self(value)
    }

    /// Return the raw catalog id value.
    pub const fn as_u128(self) -> u128 {
        self.0
    }
}

/// Fixed snapshot metric record kind.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum MetricRecordKind {
    /// Monotonic counter value.
    Counter = 1,
    /// Last stored gauge value.
    Gauge = 2,
    /// Fixed histogram bucket count.
    HistogramBucket = 3,
    /// Diagnostic sample/drop counter.
    DropCounter = 4,
}

impl MetricRecordKind {
    const fn code(self) -> u8 {
        self as u8
    }
}

/// One fixed-layout metric value in a published snapshot.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[repr(C)]
pub struct MetricRecord {
    /// Fixed metric id resolved before hot execution.
    pub metric_id: u32,
    /// Fixed label-set id resolved before hot execution.
    pub label_set_id: u32,
    /// [`MetricRecordKind`] numeric code.
    pub kind: u8,
    /// Reserved for domain flags.
    pub flags: u8,
    /// Histogram bucket index, or zero for non-histogram records.
    pub bucket_index: u16,
    /// Metric value or bucket count.
    pub value: u64,
    /// Auxiliary fixed payload, such as histogram upper bound.
    pub aux: u64,
}

impl MetricRecord {
    /// Build a counter metric record.
    pub const fn counter(metric_id: u32, label_set_id: u32, value: u64) -> Self {
        Self {
            metric_id,
            label_set_id,
            kind: MetricRecordKind::Counter.code(),
            flags: 0,
            bucket_index: 0,
            value,
            aux: 0,
        }
    }

    /// Build a gauge metric record.
    pub const fn gauge(metric_id: u32, label_set_id: u32, value: u64) -> Self {
        Self {
            metric_id,
            label_set_id,
            kind: MetricRecordKind::Gauge.code(),
            flags: 0,
            bucket_index: 0,
            value,
            aux: 0,
        }
    }

    /// Build a diagnostic drop-counter metric record.
    pub const fn drop_counter(metric_id: u32, label_set_id: u32, value: u64) -> Self {
        Self {
            metric_id,
            label_set_id,
            kind: MetricRecordKind::DropCounter.code(),
            flags: 0,
            bucket_index: 0,
            value,
            aux: 0,
        }
    }

    /// Build one fixed histogram bucket metric record.
    pub const fn histogram_bucket(
        metric_id: u32,
        label_set_id: u32,
        bucket_index: u16,
        upper_bound: u64,
        count: u64,
    ) -> Self {
        Self {
            metric_id,
            label_set_id,
            kind: MetricRecordKind::HistogramBucket.code(),
            flags: 0,
            bucket_index,
            value: count,
            aux: upper_bound,
        }
    }
}

/// Cacheline-padded atomic u64 used for cold-published hot cells.
#[derive(Debug, Default)]
#[repr(align(64))]
pub struct CachePaddedAtomicU64 {
    value: AtomicU64,
}

impl CachePaddedAtomicU64 {
    /// Create a new padded atomic value.
    pub const fn new(value: u64) -> Self {
        Self {
            value: AtomicU64::new(value),
        }
    }

    /// Store an independent telemetry value.
    ///
    /// Relaxed ordering is intentional: these cells are telemetry state, not
    /// cursor authority, durable visibility, or control evidence.
    pub fn store_relaxed(&self, value: u64) {
        self.value.store(value, Ordering::Relaxed);
    }

    /// Load an independent telemetry value for cold publication.
    pub fn load_relaxed(&self) -> u64 {
        self.value.load(Ordering::Relaxed)
    }
}

/// Single-writer hot counter.
///
/// Updates require mutable access, keep the writer-local value in ordinary
/// memory, and publish the coalesced value with a relaxed store. The hot update
/// path performs no allocation, locking, formatting, syscalls, map lookup, or
/// shared atomic read-modify-write.
#[derive(Debug)]
pub struct HotCounter {
    local: u64,
    published: Arc<CachePaddedAtomicU64>,
}

impl Default for HotCounter {
    fn default() -> Self {
        Self {
            local: 0,
            published: Arc::new(CachePaddedAtomicU64::default()),
        }
    }
}

impl HotCounter {
    /// Add to the counter with saturating arithmetic.
    #[inline(always)]
    pub fn add(&mut self, by: u64) {
        self.local = self.local.saturating_add(by);
        self.published.store_relaxed(self.local);
    }

    /// Store an absolute counter value.
    ///
    /// This is for cold snapshot bridge code that already receives an absolute
    /// monotonic value from another bounded telemetry primitive. Common hot
    /// increment paths should use [`add`](Self::add).
    #[inline(always)]
    pub fn store_absolute(&mut self, value: u64) {
        self.local = value;
        self.published.store_relaxed(value);
    }

    /// Return a cold reader for the published counter value.
    pub fn reader(&self) -> HotCounterReader {
        HotCounterReader {
            published: Arc::clone(&self.published),
        }
    }

    /// Return the cold-published value.
    #[inline(always)]
    pub fn load(&self) -> u64 {
        self.published.load_relaxed()
    }
}

/// Cloneable cold reader for a hot counter cell.
///
/// Readers are created during startup or setup. Cold publishers may clone and
/// move them to publication lanes without borrowing the active hot writer.
#[derive(Clone, Debug)]
pub struct HotCounterReader {
    published: Arc<CachePaddedAtomicU64>,
}

impl HotCounterReader {
    /// Return the currently published counter value.
    #[inline(always)]
    pub fn load(&self) -> u64 {
        self.published.load_relaxed()
    }
}

/// Single-writer hot gauge.
#[derive(Debug)]
pub struct HotGauge {
    local: u64,
    published: Arc<CachePaddedAtomicU64>,
}

impl Default for HotGauge {
    fn default() -> Self {
        Self {
            local: 0,
            published: Arc::new(CachePaddedAtomicU64::default()),
        }
    }
}

impl HotGauge {
    /// Store the gauge value.
    #[inline(always)]
    pub fn store(&mut self, value: u64) {
        self.local = value;
        self.published.store_relaxed(value);
    }

    /// Return a cold reader for the published gauge value.
    pub fn reader(&self) -> HotGaugeReader {
        HotGaugeReader {
            published: Arc::clone(&self.published),
        }
    }

    /// Return the cold-published value.
    #[inline(always)]
    pub fn load(&self) -> u64 {
        self.published.load_relaxed()
    }
}

/// Cloneable cold reader for a hot gauge cell.
#[derive(Clone, Debug)]
pub struct HotGaugeReader {
    published: Arc<CachePaddedAtomicU64>,
}

impl HotGaugeReader {
    /// Return the currently published gauge value.
    #[inline(always)]
    pub fn load(&self) -> u64 {
        self.published.load_relaxed()
    }
}

/// Fixed preallocated hot histogram.
///
/// The histogram uses caller-provided upper bounds. Values above the largest
/// bound are not recorded into a bucket; they increment the overflow/drop
/// counter so diagnostic loss is visible without blocking the hot lane.
#[derive(Debug)]
pub struct FixedBucketHistogram<const BUCKETS: usize> {
    upper_bounds: [u64; BUCKETS],
    buckets: [HotCounter; BUCKETS],
    overflow: HotCounter,
}

impl<const BUCKETS: usize> FixedBucketHistogram<BUCKETS> {
    /// Create a fixed histogram with monotonic upper bounds.
    ///
    /// This is startup-only validation. Hot recording does not return
    /// [`Result`].
    pub fn new(upper_bounds: [u64; BUCKETS]) -> Result<Self, MetricSnapshotError> {
        if BUCKETS == 0 {
            return Err(MetricSnapshotError::EmptyHistogram);
        }
        for pair in upper_bounds.windows(2) {
            if pair[0] >= pair[1] {
                return Err(MetricSnapshotError::NonMonotonicHistogramBounds);
            }
        }
        Ok(Self {
            upper_bounds,
            buckets: array::from_fn(|_| HotCounter::default()),
            overflow: HotCounter::default(),
        })
    }

    /// Record one value into the first bucket whose upper bound covers it.
    ///
    /// Returns `true` when the value was recorded and `false` when it exceeded
    /// every configured bucket and was counted as overflow.
    #[inline]
    pub fn record_fixed(&mut self, value: u64) -> bool {
        for index in 0..BUCKETS {
            if value <= self.upper_bounds[index] {
                self.buckets[index].add(1);
                return true;
            }
        }
        self.overflow.add(1);
        false
    }

    /// Return the bucket count at `index`.
    pub fn bucket_count(&self, index: usize) -> Option<u64> {
        self.buckets.get(index).map(HotCounter::load)
    }

    /// Return the overflow/drop count.
    pub fn overflow_count(&self) -> u64 {
        self.overflow.load()
    }

    /// Return a cold reader for the published histogram values.
    pub fn reader(&self) -> FixedBucketHistogramReader<BUCKETS> {
        FixedBucketHistogramReader {
            upper_bounds: self.upper_bounds,
            buckets: array::from_fn(|index| self.buckets[index].reader()),
            overflow: self.overflow.reader(),
        }
    }

    /// Write fixed histogram bucket records into `out`.
    ///
    /// Returns the number of records written. If `out` is smaller than the
    /// bucket count, only the prefix that fits is written.
    pub fn write_records_into(
        &self,
        metric_id: u32,
        label_set_id: u32,
        out: &mut [MetricRecord],
    ) -> usize {
        let count = BUCKETS.min(out.len());
        for (index, record) in out.iter_mut().take(count).enumerate() {
            let bucket_index = u16::try_from(index).expect("histogram bucket index fits u16");
            *record = MetricRecord::histogram_bucket(
                metric_id,
                label_set_id,
                bucket_index,
                self.upper_bounds[index],
                self.buckets[index].load(),
            );
        }
        count
    }
}

/// Cloneable cold reader for a fixed hot histogram.
#[derive(Clone, Debug)]
pub struct FixedBucketHistogramReader<const BUCKETS: usize> {
    upper_bounds: [u64; BUCKETS],
    buckets: [HotCounterReader; BUCKETS],
    overflow: HotCounterReader,
}

impl<const BUCKETS: usize> FixedBucketHistogramReader<BUCKETS> {
    /// Return the bucket count at `index`.
    pub fn bucket_count(&self, index: usize) -> Option<u64> {
        self.buckets.get(index).map(HotCounterReader::load)
    }

    /// Return the overflow/drop count.
    pub fn overflow_count(&self) -> u64 {
        self.overflow.load()
    }

    /// Write fixed histogram bucket records into `out`.
    ///
    /// Returns the number of records written. If `out` is smaller than the
    /// bucket count, only the prefix that fits is written.
    pub fn write_records_into(
        &self,
        metric_id: u32,
        label_set_id: u32,
        out: &mut [MetricRecord],
    ) -> usize {
        let count = BUCKETS.min(out.len());
        for (index, record) in out.iter_mut().take(count).enumerate() {
            let bucket_index = u16::try_from(index).expect("histogram bucket index fits u16");
            *record = MetricRecord::histogram_bucket(
                metric_id,
                label_set_id,
                bucket_index,
                self.upper_bounds[index],
                self.buckets[index].load(),
            );
        }
        count
    }
}

/// Writer-owned hot metric shard for a domain-defined cell set.
#[derive(Debug)]
pub struct HotMetricShard<C> {
    catalog_id: MetricCatalogId,
    label_set_id: u32,
    cells: C,
}

impl<C> HotMetricShard<C> {
    /// Create a startup-resolved writer-owned shard.
    pub const fn new(catalog_id: MetricCatalogId, label_set_id: u32, cells: C) -> Self {
        Self {
            catalog_id,
            label_set_id,
            cells,
        }
    }

    /// Fixed catalog identity for this shard.
    pub const fn catalog_id(&self) -> MetricCatalogId {
        self.catalog_id
    }

    /// Fixed label-set id for this shard.
    pub const fn label_set_id(&self) -> u32 {
        self.label_set_id
    }

    /// Borrow shard cells.
    pub const fn cells(&self) -> &C {
        &self.cells
    }

    /// Mutably borrow shard cells for the single writer.
    pub fn cells_mut(&mut self) -> &mut C {
        &mut self.cells
    }
}

/// Fixed snapshot header.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(C)]
pub struct PublishedMetricSnapshotHeader {
    /// Snapshot magic.
    pub magic: u64,
    /// Snapshot version.
    pub version: u16,
    /// Endian marker.
    pub endian: u8,
    /// Compatibility flags.
    pub compatibility_flags: u64,
    /// Header byte length.
    pub header_len: u16,
    /// Metric record byte length.
    pub record_len: u16,
    /// Total layout byte length.
    pub layout_len: u32,
    /// Fixed catalog id.
    pub catalog_id: MetricCatalogId,
    /// Snapshot sequence.
    pub snapshot_sequence: u64,
    /// Produced-at monotonic timestamp in nanoseconds.
    pub produced_at_monotonic_ns: u64,
    /// Declared freshness bound in nanoseconds.
    pub freshness_bound_ns: u64,
    /// Payload byte length.
    pub payload_len: u32,
    /// Number of records in the payload.
    pub record_count: u32,
    /// Dropped diagnostic sample total.
    pub dropped_diagnostic_samples: u64,
}

impl Default for PublishedMetricSnapshotHeader {
    fn default() -> Self {
        Self {
            magic: METRIC_SNAPSHOT_MAGIC,
            version: METRIC_SNAPSHOT_VERSION,
            endian: METRIC_SNAPSHOT_ENDIAN_LITTLE,
            compatibility_flags: 0,
            header_len: u16::try_from(mem::size_of::<PublishedMetricSnapshotHeader>())
                .expect("snapshot header fits u16"),
            record_len: u16::try_from(mem::size_of::<MetricRecord>())
                .expect("snapshot record fits u16"),
            layout_len: 0,
            catalog_id: MetricCatalogId::default(),
            snapshot_sequence: 0,
            produced_at_monotonic_ns: 0,
            freshness_bound_ns: 0,
            payload_len: 0,
            record_count: 0,
            dropped_diagnostic_samples: 0,
        }
    }
}

/// Fixed-capacity published metric snapshot.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PublishedMetricSnapshot<const MAX_RECORDS: usize> {
    /// Snapshot header.
    pub header: PublishedMetricSnapshotHeader,
    /// Fixed metric records. Valid entries are `0..header.record_count`.
    pub records: [MetricRecord; MAX_RECORDS],
}

impl<const MAX_RECORDS: usize> Default for PublishedMetricSnapshot<MAX_RECORDS> {
    fn default() -> Self {
        Self {
            header: PublishedMetricSnapshotHeader::default(),
            records: [MetricRecord::default(); MAX_RECORDS],
        }
    }
}

impl<const MAX_RECORDS: usize> PublishedMetricSnapshot<MAX_RECORDS> {
    /// Return the valid metric records.
    pub fn records(&self) -> &[MetricRecord] {
        &self.records[..self.header.record_count as usize]
    }
}

/// Cold-published snapshot store for presentation and export adapters.
///
/// This store is intentionally not a hot primitive. A cold publisher writes a
/// completed fixed snapshot here after sampling hot readers. Exporters,
/// readiness, tests, and diagnostics read this store instead of reading active
/// hot cells directly.
#[derive(Debug)]
pub struct ColdPublishedMetricSnapshotStore<const MAX_RECORDS: usize> {
    snapshot: RwLock<PublishedMetricSnapshot<MAX_RECORDS>>,
}

impl<const MAX_RECORDS: usize> Default for ColdPublishedMetricSnapshotStore<MAX_RECORDS> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const MAX_RECORDS: usize> ColdPublishedMetricSnapshotStore<MAX_RECORDS> {
    /// Create an empty cold-published snapshot store.
    pub fn new() -> Self {
        Self::with_magic(METRIC_SNAPSHOT_MAGIC)
    }

    /// Initialise the empty snapshot with the consumer protocol identifier.
    pub fn with_magic(magic: u64) -> Self {
        let mut snapshot = PublishedMetricSnapshot::default();
        snapshot.header.magic = magic;
        Self {
            snapshot: RwLock::new(snapshot),
        }
    }

    /// Store a completed cold-published snapshot.
    pub fn publish(
        &self,
        snapshot: PublishedMetricSnapshot<MAX_RECORDS>,
    ) -> Result<(), MetricSnapshotError> {
        let mut guard = self
            .snapshot
            .write()
            .map_err(|_| MetricSnapshotError::SnapshotStorePoisoned)?;
        *guard = snapshot;
        Ok(())
    }

    /// Return the most recent cold-published snapshot.
    pub fn snapshot(&self) -> Result<PublishedMetricSnapshot<MAX_RECORDS>, MetricSnapshotError> {
        let guard = self
            .snapshot
            .read()
            .map_err(|_| MetricSnapshotError::SnapshotStorePoisoned)?;
        Ok(guard.clone())
    }
}

/// Cold snapshot publisher.
///
/// The publisher has no scheduling policy. Owners call [`publish`](Self::publish)
/// from a cold lane at their declared cadence.
#[derive(Debug)]
pub struct MetricSnapshotPublisher<const MAX_RECORDS: usize> {
    magic: u64,
    catalog_id: MetricCatalogId,
    sequence: u64,
    freshness_bound_ns: u64,
    compatibility_flags: u64,
}

impl<const MAX_RECORDS: usize> MetricSnapshotPublisher<MAX_RECORDS> {
    /// Select the consumer protocol identifier before publishing.
    pub const fn with_magic(mut self, magic: u64) -> Self {
        self.magic = magic;
        self
    }

    /// Create a publisher for one fixed catalog.
    pub const fn new(catalog_id: MetricCatalogId, freshness_bound_ns: u64) -> Self {
        Self {
            magic: METRIC_SNAPSHOT_MAGIC,
            catalog_id,
            sequence: 0,
            freshness_bound_ns,
            compatibility_flags: 0,
        }
    }

    /// Set compatibility flags.
    pub const fn with_compatibility_flags(mut self, compatibility_flags: u64) -> Self {
        self.compatibility_flags = compatibility_flags;
        self
    }

    /// Publish a fixed-layout snapshot from cold code.
    pub fn publish(
        &mut self,
        produced_at_monotonic_ns: u64,
        dropped_diagnostic_samples: u64,
        compatibility_flags: u64,
        records: &[MetricRecord],
    ) -> Result<PublishedMetricSnapshot<MAX_RECORDS>, MetricSnapshotError> {
        if records.len() > MAX_RECORDS {
            return Err(MetricSnapshotError::RecordCapacityExceeded {
                capacity: MAX_RECORDS,
                requested: records.len(),
            });
        }
        self.sequence = self.sequence.saturating_add(1);
        let record_count =
            u32::try_from(records.len()).map_err(|_| MetricSnapshotError::RecordCountOverflow)?;
        let record_len = mem::size_of::<MetricRecord>();
        let payload_len = records
            .len()
            .checked_mul(record_len)
            .and_then(|len| u32::try_from(len).ok())
            .ok_or(MetricSnapshotError::PayloadLengthOverflow)?;
        let layout_len = mem::size_of::<PublishedMetricSnapshotHeader>()
            .checked_add(payload_len as usize)
            .and_then(|len| u32::try_from(len).ok())
            .ok_or(MetricSnapshotError::LayoutLengthOverflow)?;
        let header = PublishedMetricSnapshotHeader {
            magic: self.magic,
            version: METRIC_SNAPSHOT_VERSION,
            endian: METRIC_SNAPSHOT_ENDIAN_LITTLE,
            compatibility_flags: self.compatibility_flags | compatibility_flags,
            header_len: u16::try_from(mem::size_of::<PublishedMetricSnapshotHeader>())
                .expect("snapshot header fits u16"),
            record_len: u16::try_from(record_len).expect("snapshot record fits u16"),
            layout_len,
            catalog_id: self.catalog_id,
            snapshot_sequence: self.sequence,
            produced_at_monotonic_ns,
            freshness_bound_ns: self.freshness_bound_ns,
            payload_len,
            record_count,
            dropped_diagnostic_samples,
        };
        let mut snapshot_records = [MetricRecord::default(); MAX_RECORDS];
        snapshot_records[..records.len()].copy_from_slice(records);
        Ok(PublishedMetricSnapshot {
            header,
            records: snapshot_records,
        })
    }
}

/// Snapshot publication error.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MetricSnapshotError {
    /// Histogram bounds were empty.
    EmptyHistogram,
    /// Histogram bounds must be strictly increasing.
    NonMonotonicHistogramBounds,
    /// Snapshot records exceeded fixed capacity.
    RecordCapacityExceeded {
        /// Fixed snapshot capacity.
        capacity: usize,
        /// Requested record count.
        requested: usize,
    },
    /// Record count did not fit the snapshot header.
    RecordCountOverflow,
    /// Payload length did not fit the snapshot header.
    PayloadLengthOverflow,
    /// Layout length did not fit the snapshot header.
    LayoutLengthOverflow,
    /// Cold-published snapshot store lock was poisoned.
    SnapshotStorePoisoned,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hot_counter_uses_store_not_shared_fetch_add_shape_expected() {
        let mut counter = HotCounter::default();
        let reader = counter.reader();
        counter.add(2);
        counter.add(3);
        assert_eq!(counter.load(), 5);
        assert_eq!(reader.load(), 5);
        counter.store_absolute(11);
        assert_eq!(reader.load(), 11);
    }

    #[test]
    fn fixed_histogram_records_buckets_and_overflow_expected() {
        let mut histogram = FixedBucketHistogram::<3>::new([10, 100, 1_000]).unwrap();
        histogram.record_fixed(1);
        histogram.record_fixed(50);
        histogram.record_fixed(999);
        histogram.record_fixed(2_000);

        assert_eq!(histogram.bucket_count(0), Some(1));
        assert_eq!(histogram.bucket_count(1), Some(1));
        assert_eq!(histogram.bucket_count(2), Some(1));
        assert_eq!(histogram.overflow_count(), 1);
        let reader = histogram.reader();
        assert_eq!(reader.bucket_count(0), Some(1));
        assert_eq!(reader.overflow_count(), 1);
    }

    #[test]
    fn publisher_produces_fixed_layout_snapshot_expected() {
        let mut publisher = MetricSnapshotPublisher::<2>::new(MetricCatalogId::from_u128(9), 100);
        let snapshot = publisher
            .publish(
                55,
                1,
                0,
                &[
                    MetricRecord::counter(1, 7, 3),
                    MetricRecord::drop_counter(2, 7, 1),
                ],
            )
            .unwrap();

        assert_eq!(snapshot.header.magic, METRIC_SNAPSHOT_MAGIC);
        assert_eq!(snapshot.header.catalog_id.as_u128(), 9);
        assert_eq!(snapshot.header.snapshot_sequence, 1);
        assert_eq!(snapshot.header.produced_at_monotonic_ns, 55);
        assert_eq!(snapshot.header.dropped_diagnostic_samples, 1);
        assert_eq!(snapshot.records().len(), 2);
    }

    #[test]
    fn publisher_rejects_capacity_overflow_expected() {
        let mut publisher = MetricSnapshotPublisher::<1>::new(MetricCatalogId::from_u128(9), 100);
        let err = publisher
            .publish(
                55,
                0,
                0,
                &[
                    MetricRecord::counter(1, 0, 3),
                    MetricRecord::counter(2, 0, 4),
                ],
            )
            .unwrap_err();

        assert_eq!(
            err,
            MetricSnapshotError::RecordCapacityExceeded {
                capacity: 1,
                requested: 2
            }
        );
    }

    #[test]
    fn cold_published_snapshot_store_returns_latest_snapshot_expected() {
        let store = ColdPublishedMetricSnapshotStore::<1>::new();
        let mut publisher = MetricSnapshotPublisher::<1>::new(MetricCatalogId::from_u128(9), 100);
        let snapshot = publisher
            .publish(55, 0, 0, &[MetricRecord::counter(1, 0, 3)])
            .unwrap();

        store.publish(snapshot).unwrap();
        let latest = store.snapshot().unwrap();

        assert_eq!(latest.header.snapshot_sequence, 1);
        assert_eq!(latest.records()[0].value, 3);
    }

    #[test]
    fn consumer_magic_applies_before_and_after_first_publish() {
        const MAGIC: u64 = 0x1122334455667788;
        let store = ColdPublishedMetricSnapshotStore::<1>::with_magic(MAGIC);
        let mut publisher =
            MetricSnapshotPublisher::<1>::new(MetricCatalogId::from_u128(9), 100).with_magic(MAGIC);
        assert_eq!(store.snapshot().unwrap().header.magic, MAGIC);
        store
            .publish(
                publisher
                    .publish(55, 0, 0, &[MetricRecord::counter(1, 0, 3)])
                    .unwrap(),
            )
            .unwrap();
        assert_eq!(store.snapshot().unwrap().header.magic, MAGIC);
        assert_ne!(METRIC_SNAPSHOT_MAGIC, MAGIC);
    }
}
