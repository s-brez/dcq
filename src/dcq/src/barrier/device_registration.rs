//! Lifetime and file-descriptor bindings for device-wide Linux barriers.

#[cfg(all(feature = "failpoints", debug_assertions))]
pub(super) mod fault_exercise;

use super::device_epoch::WritebackPages;
use super::device_worker::{CommitIoTiming, CommitJob, DeviceEpochConfig, QueueWorker};
use super::write_deadline::{SelectedFile, WriteClock, WriteWindow};
use crate::constants::SEGMENT_HEADER_BYTES;
use crate::error::{DcqError, Result};
use crate::identity::PartitionKey;
use crate::layout::SegmentHeader;
use crate::segment::{partition_key_from_partition_dir, validate_header_partition_path};
use crate::storage_queue::LinuxStorageQueue;
use crossbeam_channel::{bounded, Receiver, Sender};
use std::fs::{self, File};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{FileExt, MetadataExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock, Weak};
use std::time::{Duration, Instant};

/// Observe missed starts even if the appender or the physical fence thread is blocked.
struct DeadlineObserver {
    clocks: Arc<Mutex<Vec<Weak<WriteClock>>>>,
    close: Option<Sender<()>>,
    thread: Option<std::thread::JoinHandle<()>>,
}
impl DeadlineObserver {
    fn start(period: Duration) -> Result<Self> {
        let clocks = Arc::new(Mutex::new(Vec::<Weak<WriteClock>>::new()));
        let observed = clocks.clone();
        let (close, rx) = bounded::<()>(0);
        let thread = std::thread::Builder::new()
            .name("dcq-fence-watch".into())
            .spawn(move || {
                while matches!(
                    rx.recv_timeout(period),
                    Err(crossbeam_channel::RecvTimeoutError::Timeout)
                ) {
                    let now = Instant::now();
                    let Ok(mut entries) = observed.lock() else {
                        return;
                    };
                    entries.retain(|entry| {
                        if let Some(clock) = entry.upgrade() {
                            clock.overdue_or_failed(now);
                            true
                        } else {
                            false
                        }
                    });
                }
            })?;
        Ok(Self {
            clocks,
            close: Some(close),
            thread: Some(thread),
        })
    }
    fn watch(&self, clock: &Arc<WriteClock>) -> Result<()> {
        if self.thread.as_ref().is_none_or(|t| t.is_finished()) {
            return Err(DcqError::HardStop("device deadline observer stopped"));
        }
        self.clocks
            .lock()
            .map_err(|_| poisoned())?
            .push(Arc::downgrade(clock));
        Ok(())
    }
    fn running(&self) -> bool {
        self.thread.as_ref().is_some_and(|t| !t.is_finished())
    }
}
impl Drop for DeadlineObserver {
    fn drop(&mut self) {
        self.close.take();
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

fn segment_identity(file: &File) -> Result<SelectedFile> {
    let mut bytes = [0u8; SEGMENT_HEADER_BYTES];
    file.read_exact_at(&mut bytes, 0)?;
    let h = SegmentHeader::from_bytes(&bytes)?;
    Ok(SelectedFile {
        inode: file.metadata()?.ino(),
        file_id: h.file_id,
        generation: h.segment_gen,
    })
}

fn sync_recovered_segment(
    entry: &crate::SegmentInventoryEntry,
    key: &PartitionKey,
    directory: (u64, u64),
    sync: impl FnOnce(&File) -> Result<()>,
) -> Result<()> {
    let parent = entry
        .path
        .parent()
        .ok_or(DcqError::HardStop("recovered segment has no partition"))?;
    let parent = fs::metadata(parent)?;
    if (parent.dev(), parent.ino()) != directory {
        return Err(DcqError::HardStop("recovered segment partition changed"));
    }
    let file = File::options().read(true).write(true).open(&entry.path)?;
    fs2::FileExt::try_lock_shared(&file)?;
    let metadata = file.metadata()?;
    let mut bytes = [0u8; SEGMENT_HEADER_BYTES];
    file.read_exact_at(&mut bytes, 0)?;
    let header = SegmentHeader::from_bytes(&bytes)?;
    validate_header_partition_path(&header, key, &entry.path)?;
    if metadata.dev() != directory.0
        || header.file_id != entry.file_id
        || header.segment_gen != entry.segment_gen
        || header.segment_id != entry.segment_id
        || header.created_ns != entry.created_ns
        || header.segment_state != entry.segment_state
    {
        return Err(DcqError::HardStop("recovered segment generation changed"));
    }
    sync(&file)?;
    let named = fs::symlink_metadata(&entry.path)?;
    let mut after = [0u8; SEGMENT_HEADER_BYTES];
    file.read_exact_at(&mut after, 0)?;
    if (named.dev(), named.ino()) != (metadata.dev(), metadata.ino()) || after != bytes {
        return Err(DcqError::HardStop(
            "recovered segment changed during its fence",
        ));
    }
    Ok(())
}
/// Physical bytes which must remain available after each segment or reserve allocation.
#[derive(Clone)]
pub struct LinuxAllocationFloor {
    /// Unspendable residual, disk reserves and structural overhead.
    pub minimum_available_bytes: u64,
    /// Exact capture files that can occupy the signed retention allocation.
    pub retention: Option<Arc<LinuxRetentionPopulation>>,
    /// This device closes its capture scope before an unsafe allocation.
    pub isolation_required: Arc<AtomicBool>,
}

/// Raw and candidate directories and pending publication files for the selected cohort.
pub struct LinuxRetentionPopulation {
    /// Records a physical space or quota refusal independently of ownership and I/O errors.
    pub capacity_exhausted: AtomicBool,
    /// Combined physical capacity needed for the configured retention period.
    pub required_bytes: u64,
    /// Exact raw and candidate partition directories.
    pub segment_dirs: Vec<PathBuf>,
    /// Exact data and index filenames derived from the active publication lineages.
    pub pending_files: Vec<PathBuf>,
}

impl LinuxRetentionPopulation {
    /// Return the remaining capacity needed after counting the selected private extents.
    pub fn remaining_bytes(&self, filesystem: u64) -> Result<u64> {
        let mut remaining = self.required_bytes;
        let mut seen = std::collections::HashSet::new();
        let mut credit =
            |path: &Path, entry: Option<&crate::SegmentInventoryEntry>| -> Result<()> {
                use std::os::unix::fs::OpenOptionsExt;
                let file = match File::options()
                    .read(true)
                    .custom_flags(nix::libc::O_NOFOLLOW | nix::libc::O_NONBLOCK)
                    .open(path)
                {
                    Ok(file) => file,
                    Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
                    Err(error) => return Err(error.into()),
                };
                let meta = file.metadata()?;
                if !meta.is_file()
                    || meta.nlink() != 1
                    || meta.dev() != filesystem
                    || !seen.insert(meta.ino())
                {
                    return Err(DcqError::FailClosed(
                        "retention file ownership differs from the selected population",
                    ));
                }
                if let Some(entry) = entry {
                    let header = crate::read_segment_header_at_cold_retry(&file, None)?;
                    if header.segment_id != entry.segment_id
                        || header.created_ns != entry.created_ns
                        || header.capacity_bytes != meta.len()
                        || !(header.segment_state == entry.segment_state
                            || matches!(
                                (entry.segment_state, header.segment_state),
                                (crate::SegmentState::Prepared, crate::SegmentState::Active)
                            ))
                    {
                        return Ok(());
                    }
                }
                remaining =
                    remaining.saturating_sub(crate::prune::mapped_data_bytes(&file, meta.len())?);
                Ok(())
            };
        for dir in &self.segment_dirs {
            for entry in crate::scan_partition_segments(dir)? {
                if matches!(
                    entry.segment_state,
                    crate::SegmentState::Prepared
                        | crate::SegmentState::Active
                        | crate::SegmentState::Sealing
                        | crate::SegmentState::Sealed
                        | crate::SegmentState::Pruned
                ) {
                    credit(&entry.path, Some(&entry))?;
                }
            }
        }
        for path in &self.pending_files {
            credit(path, None)?;
        }
        Ok(remaining)
    }
}

impl LinuxAllocationFloor {
    fn matches(&self, other: &Self) -> bool {
        self.minimum_available_bytes == other.minimum_available_bytes
            && match (&self.retention, &other.retention) {
                (Some(a), Some(b)) => Arc::ptr_eq(a, b),
                (None, None) => true,
                _ => false,
            }
            && Arc::ptr_eq(&self.isolation_required, &other.isolation_required)
    }

    fn admit(&self, available: u64, charge: u64) -> Result<()> {
        if self.isolation_required.load(Ordering::Acquire) {
            return Err(DcqError::HardStop("capture allocation scope is isolated"));
        }
        if available.saturating_sub(charge) <= self.minimum_available_bytes {
            let error =
                DcqError::StorageCapacityExhausted("signed retention floor would be reached");
            self.close_on_error(&error);
            return Err(error);
        }
        Ok(())
    }

    fn close_on_error(&self, error: &DcqError) {
        if matches!(error, DcqError::StorageCapacityExhausted(_)) {
            if let Some(population) = &self.retention {
                population.capacity_exhausted.store(true, Ordering::Release);
            }
        }
        self.isolation_required.store(true, Ordering::Release);
    }

    fn admit_unretained(&self, available: u64, filesystem: u64, charge: u64) -> Result<()> {
        self.admit(available, charge)?;
        if let Some(population) = &self.retention {
            if available.saturating_sub(charge)
                <= self
                    .minimum_available_bytes
                    .saturating_add(population.required_bytes)
            {
                let remaining = population.remaining_bytes(filesystem)?;
                self.admit(available.saturating_sub(remaining), charge)?;
            }
        }
        Ok(())
    }
}

struct Device {
    calibration: Option<Arc<crate::LinuxStorageCalibration>>,
    allocation_floor: Option<LinuxAllocationFloor>,
    allocation_filesystem: u64,
    allocation_lock: Mutex<()>,
    // The queue limit can exceed the live cohort. Record the actual
    // startup identities independently of the deadline observer.
    participants: OnceLock<Vec<Weak<Partition>>>,
    participants_rebound: std::sync::atomic::AtomicBool,
    deadlines: DeadlineObserver,
    worker: QueueWorker,
    queue: LinuxStorageQueue,
    _exclusive: File,
}

/// Hold the physical queue before startup recovery can write partition state.
pub struct LinuxBarrierDevice(Arc<Device>);

static DEVICES: OnceLock<Mutex<Vec<Weak<Device>>>> = OnceLock::new();

impl LinuxBarrierDevice {
    /// Acquire or join the queue that backs the nearest existing ancestor.
    pub fn reserve(root: &Path, profile: &crate::StorageProfile, slots: usize) -> Result<Self> {
        Self::reserve_with_allocation_floor(root, profile, slots, None)
    }

    /// Join the queue only when every writer shares its allocation floor and isolation latch.
    pub fn reserve_with_allocation_floor(
        root: &Path,
        profile: &crate::StorageProfile,
        slots: usize,
        floor: Option<&LinuxAllocationFloor>,
    ) -> Result<Self> {
        Self::reserve_with_calibration(root, profile, slots, floor, None)
    }

    /// Check the selected storage device before recovery can create or modify a partition.
    pub fn reserve_with_calibration(
        root: &Path,
        profile: &crate::StorageProfile,
        slots: usize,
        floor: Option<&LinuxAllocationFloor>,
        calibration: Option<&Arc<crate::LinuxStorageCalibration>>,
    ) -> Result<Self> {
        let mut path = root;
        let device = loop {
            match fs::metadata(path) {
                Ok(dir) if dir.is_dir() => break dir.dev(),
                Ok(_) => {
                    return Err(DcqError::HardStop(
                        "storage root ancestor is not a directory",
                    ))
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                    path = path
                        .parent()
                        .ok_or(DcqError::HardStop("storage root has no existing ancestor"))?;
                }
                Err(e) => return Err(e.into()),
            }
        };
        let queue = LinuxStorageQueue::for_device(device)?;
        let page_bytes = u64::from(LinuxPartitionBarrier::block_page_bytes()?);
        if super::runtime_barrier_writeback_conveyor_enabled()
            || profile
                .defaults
                .get("proactive_writeback_enabled")
                .and_then(serde_json::Value::as_bool)
                != Some(false)
        {
            return Err(DcqError::FailClosed(
                "shared syscall epochs require exclusive ownership of writeback",
            ));
        }
        let integer = |name: &str| {
            profile
                .defaults
                .get(name)
                .and_then(serde_json::Value::as_u64)
                .ok_or(DcqError::FailClosed(
                    "shared device barrier profile field missing",
                ))
        };
        let epoch_us = integer("barrier_epoch_us")?;
        if let Some(value) = calibration {
            value.verify_mount(path, profile)?;
            if value.applied.timing.epoch_us != epoch_us {
                return Err(DcqError::FailClosed(
                    "loaded exercise differs from the packaged device epoch",
                ));
            }
        }
        let max_bytes = integer("barrier_epoch_max_bytes")?;
        crate::validate_barrier_epoch_bounds(
            true,
            epoch_us,
            integer("barrier_epoch_us_min")?,
            integer("barrier_epoch_us_max")?,
            max_bytes,
            page_bytes,
        )?;
        if integer("barrier_coordinator_max_in_flight")? != 1
            || profile
                .defaults
                .get("barrier_backend")
                .and_then(serde_json::Value::as_str)
                != Some("syscall")
        {
            return Err(DcqError::FailClosed(
                "shared device requires a single syscall durability fence",
            ));
        }
        let epoch = Duration::from_micros(epoch_us);
        let admitted_slots = u32::try_from(slots)
            .ok()
            .and_then(|n| n.checked_add(1))
            .ok_or(DcqError::FailClosed("metadata scheduling bound overflow"))?;
        let config = DeviceEpochConfig {
            window: epoch,
            metadata_start_bound: Duration::from_micros(integer("durability_max_delay_us_max")?)
                .checked_mul(admitted_slots)
                .ok_or(DcqError::FailClosed("metadata scheduling bound overflow"))?,
            max_bytes,
            page_bytes,
            slots,
        };
        let mut entries = DEVICES
            .get_or_init(Default::default)
            .lock()
            .map_err(|_| poisoned())?;
        entries.retain(|entry| entry.strong_count() != 0);
        for existing in entries.iter().filter_map(Weak::upgrade) {
            if existing.queue.device == queue.device {
                let same_floor = match (&existing.allocation_floor, floor) {
                    (None, None) => true,
                    (Some(selected), Some(requested)) => selected.matches(requested),
                    _ => false,
                };
                if existing.queue != queue
                    || existing.calibration.as_ref().map(|v| &v.applied)
                        != calibration.map(|v| &v.applied)
                    || existing.worker.config != config
                    || !same_floor
                    || (floor.is_some() && existing.allocation_filesystem != device)
                {
                    return Err(DcqError::FailClosed(
                        "conflicting barrier profiles on one block queue",
                    ));
                }
                return Ok(Self(existing));
            }
        }
        let exclusive = File::open(queue.sysfs_path().join("dev"))?;
        fs2::FileExt::try_lock_exclusive(&exclusive).map_err(|_| {
            DcqError::FailClosed("block queue barrier owner already active or unavailable")
        })?;
        if let Some(floor) = floor {
            floor
                .admit_unretained(fs2::available_space(path)?, device, 0)
                .inspect_err(|error| floor.close_on_error(error))?;
        }
        let owner = Arc::new(Device {
            participants: OnceLock::new(),
            participants_rebound: std::sync::atomic::AtomicBool::new(false),
            calibration: calibration.cloned(),
            allocation_floor: floor.cloned(),
            allocation_filesystem: device,
            allocation_lock: Mutex::new(()),
            worker: QueueWorker::start(config)?,
            deadlines: DeadlineObserver::start(calibration.map_or(config.window, |v| {
                config
                    .window
                    .min(Duration::from_micros(v.applied.timing.commit_max_delay_us))
            }))?,
            queue,
            _exclusive: exclusive,
        });
        entries.push(Arc::downgrade(&owner));
        Ok(Self(owner))
    }
}

/// Serialize cold allocations. Only a locked, durably pruned generation can supply reusable blocks.
pub(crate) fn allocate_with_retention_floor(
    file: &File,
    bytes: u64,
    locked_pruned: Option<&SegmentHeader>,
    retained: bool,
    allocate: impl FnOnce() -> Result<()>,
) -> Result<()> {
    let Some(device) = reserved_device(file)? else {
        return allocate();
    };
    let Some(floor) = &device.allocation_floor else {
        return allocate();
    };
    let result = (|| {
        if file.metadata()?.dev() != device.allocation_filesystem {
            return Err(DcqError::FailClosed(
                "segment allocation differs from its registered filesystem",
            ));
        }
        let _guard = device.allocation_lock.lock().map_err(|_| poisoned())?;
        if !retained {
            let fs = nix::sys::statvfs::fstatvfs(file).map_err(std::io::Error::from)?;
            let charge = bytes.saturating_sub(match locked_pruned {
                Some(header) => crate::prune::locked_pruned_extent_bytes(file, header)?,
                None => 0,
            });
            floor.admit_unretained(
                (fs.blocks_available() as u64).saturating_mul(fs.fragment_size() as u64),
                device.allocation_filesystem,
                charge,
            )?;
        }
        allocate_above_floor(floor, file, bytes, locked_pruned)
    })();
    result.inspect_err(|error| floor.close_on_error(error))
}

fn allocate_above_floor(
    floor: &LinuxAllocationFloor,
    file: &File,
    bytes: u64,
    locked_pruned: Option<&SegmentHeader>,
) -> Result<()> {
    let space = nix::sys::statvfs::fstatvfs(file).map_err(std::io::Error::from)?;
    let fragment = space.fragment_size() as u64;
    if fragment == 0 {
        floor.isolation_required.store(true, Ordering::Release);
        return Err(DcqError::HardStop(
            "allocation has no filesystem block size",
        ));
    }
    let available = (space.blocks_available() as u64).saturating_mul(fragment);
    allocate_above_observed_floor(floor, file, bytes, locked_pruned, fragment, available)
}

pub(crate) fn allocate_above_observed_floor(
    floor: &LinuxAllocationFloor,
    file: &File,
    bytes: u64,
    locked_pruned: Option<&SegmentHeader>,
    fragment: u64,
    available: u64,
) -> Result<()> {
    let reusable = match locked_pruned {
        Some(header) if header.capacity_bytes == bytes => {
            crate::prune::locked_pruned_extent_bytes(file, header)?
        }
        Some(_) => return Err(DcqError::FailClosed("recycled segment capacity changed")),
        None => 0,
    };
    let charge = bytes
        .saturating_sub(reusable)
        .div_ceil(fragment)
        .checked_mul(fragment)
        .ok_or(DcqError::FailClosed("allocation charge overflow"))?;
    floor.admit(available, charge)?;
    let length = i64::try_from(bytes)
        .map_err(|_| DcqError::InvalidFormat("capacity_bytes", "must fit fallocate"))?;
    nix::fcntl::fallocate(
        file.as_raw_fd(),
        nix::fcntl::FallocateFlags::empty(),
        0,
        length,
    )
    .map_err(|err| {
        crate::error::storage_allocation_error(
            std::io::Error::from(err),
            "governed physical allocation failed",
        )
    })?;
    let metadata = file.metadata()?;
    if metadata.len() != bytes || metadata.blocks().saturating_mul(512) < bytes {
        floor.isolation_required.store(true, Ordering::Release);
        return Err(DcqError::HardStop("retention allocation remained sparse"));
    }
    let after = nix::sys::statvfs::fstatvfs(file).map_err(std::io::Error::from)?;
    floor.admit(
        (after.blocks_available() as u64).saturating_mul(fragment),
        0,
    )
}

/// An admitted shared Linux filesystem for preallocating pending publication tails.
#[derive(Clone)]
pub struct LinuxPendingAllocation(Arc<Device>);

impl LinuxPendingAllocation {
    /// Bind both pending files to the signed allocation floor on their shared filesystem.
    pub fn bind(
        data: &File,
        index: &File,
        required: Option<&Arc<AtomicBool>>,
    ) -> Result<Option<Self>> {
        let result = (|| {
            let data_device = reserved_device(data)?;
            let index_device = reserved_device(index)?;
            let data_owner = data_device.filter(|d| d.allocation_floor.is_some());
            let index_owner = index_device.filter(|d| d.allocation_floor.is_some());
            match (data_owner, index_owner) {
                (None, None) if required.is_none() => Ok(None),
                (Some(a), Some(b))
                    if Arc::ptr_eq(&a, &b)
                        && data.metadata()?.dev() == a.allocation_filesystem
                        && index.metadata()?.dev() == a.allocation_filesystem
                        && required.is_none_or(|latch| {
                            Arc::ptr_eq(
                                latch,
                                &a.allocation_floor.as_ref().unwrap().isolation_required,
                            )
                        }) =>
                {
                    Ok(Some(Self(a)))
                }
                _ => Err(DcqError::FailClosed(
                    "pending publication files differ from the signed filesystem",
                )),
            }
        })();
        if result.is_err() {
            if let Some(latch) = required {
                latch.store(true, Ordering::Release);
            }
        }
        result
    }

    /// Suspend governed allocations on this filesystem.
    pub fn isolate(&self) {
        self.0
            .allocation_floor
            .as_ref()
            .unwrap()
            .isolation_required
            .store(true, Ordering::Release);
    }

    /// Return whether the filesystem still admits governed allocations.
    pub fn active(&self) -> bool {
        !self
            .0
            .allocation_floor
            .as_ref()
            .unwrap()
            .isolation_required
            .load(Ordering::Acquire)
    }

    /// Explicit ext4 allocations preserve both the old logical EOF and any certified prefix holes.
    pub fn reserve_tails(&self, spans: &[(&File, u64, u64)]) -> Result<()> {
        reserve_pending_extents(
            self.0.allocation_floor.as_ref().unwrap(),
            &self.0.allocation_lock,
            self.0.allocation_filesystem,
            spans,
        )
    }
}

fn reserve_pending_extents(
    floor: &LinuxAllocationFloor,
    lock: &Mutex<()>,
    filesystem: u64,
    spans: &[(&File, u64, u64)],
) -> Result<()> {
    let result = (|| {
        let _guard = lock.lock().map_err(|_| poisoned())?;
        let Some((first, _, _)) = spans.first() else {
            return Ok(());
        };
        let fs = nix::sys::statvfs::fstatvfs(*first).map_err(std::io::Error::from)?;
        let block = fs.fragment_size() as u64;
        if block == 0 {
            return Err(DcqError::HardStop(
                "pending publication filesystem has no allocation unit",
            ));
        }
        let available = (fs.blocks_available() as u64).saturating_mul(block);
        let mut charge = 0u64;
        for &(file, start, end) in spans {
            let metadata = file.metadata()?;
            if !metadata.is_file()
                || metadata.nlink() != 1
                || start < metadata.len()
                || start >= end
                || end > i64::MAX as u64
                || metadata.dev() != filesystem
            {
                return Err(DcqError::FailClosed(
                    "pending publication extent is outside the admitted filesystem",
                ));
            }
            let blocks = end.div_ceil(block) - start / block;
            charge = blocks
                .checked_mul(block)
                .and_then(|n| charge.checked_add(n))
                .ok_or(DcqError::FailClosed(
                    "pending publication allocation overflow",
                ))?;
        }
        floor.admit(available, charge)?;
        for &(file, start, end) in spans {
            nix::fcntl::fallocate(
                file.as_raw_fd(),
                nix::fcntl::FallocateFlags::FALLOC_FL_KEEP_SIZE,
                start as i64,
                (end - start) as i64,
            )
            .map_err(|error| {
                crate::error::storage_allocation_error(
                    std::io::Error::from(error),
                    "pending publication space exhausted",
                )
            })?;
        }
        let after = nix::sys::statvfs::fstatvfs(*first).map_err(std::io::Error::from)?;
        floor.admit((after.blocks_available() as u64).saturating_mul(block), 0)
    })();
    result.inspect_err(|error| floor.close_on_error(error))
}

fn reserved_device(file: &File) -> Result<Option<Arc<Device>>> {
    let Some(registry) = DEVICES.get() else {
        return Ok(None);
    };
    let owners: Vec<_> = registry
        .lock()
        .map_err(|_| poisoned())?
        .iter()
        .filter_map(Weak::upgrade)
        .collect();
    if owners.is_empty() {
        return Ok(None);
    }
    let device = file.metadata()?.dev();
    let number = format!(
        "{}:{}",
        nix::sys::stat::major(device),
        nix::sys::stat::minor(device)
    );
    if !Path::new("/sys/dev/block").join(number).try_exists()? {
        return Ok(None);
    }
    let queue = LinuxStorageQueue::for_device(device)?;
    Ok(owners.into_iter().find(|d| d.queue == queue))
}

struct Partition {
    retiring: AtomicBool,
    drained: AtomicBool,
    root: PathBuf,
    writer_lock: Arc<crate::PartitionWriterLock>,
    filesystem: u64,
    inode: u64,
    key: Arc<PartitionKey>,
    device: Arc<Device>,
    state: Mutex<PartitionFences>,
    writes: Arc<super::write_deadline::WriteClock>,
    delay: Duration,
    mount: crate::storage::StorageMount,
    segments: Mutex<SegmentDescriptors>,
}

#[derive(Default)]
struct PartitionFences {
    sampling: Option<BarrierSamples>,
    scratch_trace: Option<Vec<LinuxBarrierCommitObservation>>,
    issuing: bool,
    failed: bool,
    stopped_before_writeback: Option<WriteWindow>,
}

#[derive(Default)]
struct SegmentDescriptors {
    prepared: std::collections::BTreeMap<i32, SelectedFile>,
    open: std::collections::BTreeMap<i32, crate::storage::StorageSegment>,
    selected: Option<SelectedFile>,
}
impl SegmentDescriptors {
    fn current(&self) -> Option<&crate::storage::StorageSegment> {
        let id = self.selected?;
        self.open
            .values()
            .find(|s| (s.inode, s.file_id, s.generation) == (id.inode, id.file_id, id.generation))
    }
}

/// Bind the appender's current segment to its independently open syscall descriptor.
pub struct LinuxAppenderSegment {
    partition: Arc<Partition>,
    file: SelectedFile,
    descriptor: File,
    active: bool,
}
impl LinuxAppenderSegment {
    #[cold]
    pub(crate) fn stopped_before_writeback(
        &self,
        mapping: &super::write_deadline::MappedWriteClock,
    ) -> Option<(u64, u64)> {
        let part = &self.partition;
        let device = &part.device;
        if !self.active
            || part.key.dcq_kind != crate::DcqKind::Raw
            || !device.worker.running()
            || !device.deadlines.running()
            || device
                .allocation_floor
                .as_ref()?
                .isolation_required
                .load(Ordering::Acquire)
        {
            return None;
        }
        device
            .calibration
            .as_ref()?
            .require_write_runway(part.delay)
            .ok()?;
        let state = part.state.try_lock().ok()?;
        let stopped = state.stopped_before_writeback?;
        if !state.failed
            || state.issuing
            || stopped.file != self.file
            || !mapping.matches_stopped_prefix(&part.writes, stopped)
        {
            return None;
        }
        // Activation verifies our prepared descriptor before publishing
        // the selected WriteClock. Only Drop of this appender removes that
        // descriptor. The failed clock cannot rotate to another file. A
        // barrier worker closing its separate descriptor must not contend
        // with this proof.
        if part.segments.is_poisoned()
            || registry().is_poisoned()
            || device.deadlines.clocks.is_poisoned()
            || device.participants_rebound.load(Ordering::Acquire)
        {
            return None;
        }
        let members = device.participants.get()?;
        let mut own = false;
        let now = Instant::now();
        for weak in members {
            let peer = weak.upgrade()?;
            if !Arc::ptr_eq(&peer.device, device) {
                return None;
            }
            if Arc::ptr_eq(&peer, part) {
                own = true;
            } else {
                let fences = peer.state.try_lock().ok()?;
                if fences.failed
                    || fences.stopped_before_writeback.is_some()
                    || !peer.writes.healthy_at(now)
                {
                    return None;
                }
            }
        }
        (own && !device.participants_rebound.load(Ordering::Acquire)
            && !registry().is_poisoned()
            && !device.deadlines.clocks.is_poisoned()
            && !part.segments.is_poisoned()
            && device.worker.running()
            && device.deadlines.running())
        .then_some((stopped.first, stopped.last))
    }

    /// Prepare this selection without publishing it to observers.
    pub fn prepare(path: &Path, header: &SegmentHeader) -> Result<Option<Self>> {
        if !registered_path(path)? {
            return Ok(None);
        }
        let file = File::open(path)?;
        let partition = binding(path, &file, true)?.ok_or(DcqError::HardStop(
            "partition registration retired during appender open",
        ))?;
        let key = SelectedFile {
            inode: file.metadata()?.ino(),
            file_id: header.file_id,
            generation: header.segment_gen,
        };
        fs2::FileExt::try_lock_shared(&file)?;
        if segment_identity(&file)? != key {
            return Err(DcqError::HardStop(
                "segment changed before appender preparation",
            ));
        }
        partition
            .segments
            .lock()
            .map_err(|_| poisoned())?
            .prepared
            .insert(file.as_raw_fd(), key);
        let prepared = Self {
            partition,
            descriptor: file,
            file: key,
            active: false,
        };
        fs2::FileExt::unlock(&prepared.descriptor)?;
        Ok(Some(prepared))
    }

    /// Publish the appender selected at initial open or after rotation.
    pub fn activate(&mut self) -> Result<()> {
        self.select(true).map(|_| ())
    }
    /// Try the prepared selection on the append lane without waiting for a cold observer.
    pub fn try_activate(&mut self) -> Result<bool> {
        self.select(false)
    }
    fn select(&mut self, wait: bool) -> Result<bool> {
        if self.active {
            return Ok(true);
        }
        let mut segments = if wait {
            self.partition.segments.lock().map_err(|_| poisoned())?
        } else {
            match self.partition.segments.try_lock() {
                Ok(segments) => segments,
                Err(std::sync::TryLockError::WouldBlock) => return Ok(false),
                Err(std::sync::TryLockError::Poisoned(_)) => return Err(poisoned()),
            }
        };
        if segments.prepared.get(&self.descriptor.as_raw_fd()) != Some(&self.file) {
            return Err(DcqError::HardStop("prepared segment descriptor retired"));
        }
        if segments.selected == Some(self.file) {
            return Err(DcqError::FailClosed(
                "segment already has a selected appender",
            ));
        }
        self.partition.writes.select(self.file)?;
        segments.selected = Some(self.file);
        self.active = true;
        Ok(true)
    }
}
impl Drop for LinuxAppenderSegment {
    fn drop(&mut self) {
        if let Ok(mut segments) = self.partition.segments.lock() {
            segments.prepared.remove(&self.descriptor.as_raw_fd());
            if self.active && segments.selected == Some(self.file) {
                self.partition.writes.deselect(self.file);
                segments.selected = None;
            }
        }
    }
}
/// Retain this registration until all writers for the partition have joined.
#[derive(Clone)]
pub struct LinuxPartitionBarrier(Arc<Partition>);

static REGISTRATIONS: OnceLock<Mutex<Vec<Weak<Partition>>>> = OnceLock::new();

fn registry() -> &'static Mutex<Vec<Weak<Partition>>> {
    REGISTRATIONS.get_or_init(|| Mutex::new(Vec::new()))
}

fn poisoned() -> DcqError {
    DcqError::FailClosed("storage queue registration lock poisoned")
}

/// Physical timestamps on this process's monotonic clock for a disposable diagnostic partition.
#[derive(Clone, Debug)]
pub struct LinuxBarrierCommitObservation {
    /// First and last group sent in this contiguous physical fence.
    pub groups: (u64, u64),
    /// Physical clock origin, possibly inherited from an earlier group.
    pub write_origin: Instant,
    /// Producer's first measured fill of the first group, when available.
    pub first_fill: Option<Instant>,
    /// Last pre-call check, return and syscall success, independent of credit.
    pub sync_call: Option<(Instant, Instant, bool)>,
    /// Earliest enforced cutoff of the producer and device owner.
    pub deadline: Instant,
    /// Sample taken immediately after successful admission to the physical queue.
    pub observed_enqueued: Option<Instant>,
    /// Authorization to return interval, only for an accepted receipt.
    pub fence: Option<(Instant, Instant)>,
    /// Original failure from the physical worker, if present.
    pub error: Option<String>,
}

impl LinuxPartitionBarrier {
    /// Pin the actual startup cohort before admitting fresh capture. A
    /// duplicate binding or registration change disables local isolation.
    pub fn observe_startup_participants(held: &[Self]) {
        for (index, entry) in held.iter().enumerate() {
            let device = &entry.0.device;
            if held[..index]
                .iter()
                .any(|p| Arc::ptr_eq(&p.0.device, device))
            {
                continue;
            }
            if !Self::pin_participants(held, device) {
                device.participants_rebound.store(true, Ordering::Release);
            }
        }
    }

    fn pin_participants(held: &[Self], device: &Arc<Device>) -> bool {
        // Use registration lock order. Both lists can shed only dead
        // weak references. Registration invalidates this proof before
        // publishing any additional clock or partition.
        let Ok(all) = registry().lock() else {
            return false;
        };
        let Ok(clocks) = device.deadlines.clocks.lock() else {
            return false;
        };
        let mut members = Vec::new();
        for peer in held.iter().filter(|p| Arc::ptr_eq(&p.0.device, device)) {
            let weak = Arc::downgrade(&peer.0);
            if members.iter().any(|other| Weak::ptr_eq(other, &weak))
                || !all.iter().any(|entry| Weak::ptr_eq(entry, &weak))
                || !clocks
                    .iter()
                    .any(|entry| std::ptr::eq(entry.as_ptr(), Arc::as_ptr(&peer.0.writes)))
            {
                return false;
            }
            members.push(weak);
        }
        let registered = all
            .iter()
            .filter_map(Weak::upgrade)
            .filter(|part| Arc::ptr_eq(&part.device, device))
            .count();
        !members.is_empty()
            && members.len() == registered
            && members.len() == clocks.len()
            && device.participants.set(members).is_ok()
    }

    /// Return the native page size accepted by the on-disk block padding field.
    pub fn block_page_bytes() -> Result<u32> {
        let bytes = crate::runtime::storage_page_size_bytes()?;
        if !bytes.is_power_of_two()
            || bytes > 4096
            || !(SEGMENT_HEADER_BYTES as u64).is_multiple_of(bytes)
        {
            return Err(DcqError::FailClosed(
                "device page size exceeds DCQ block padding",
            ));
        }
        Ok(bytes as u32)
    }

    /// Opt in before first use to a fixed-size diagnostic trace for disposable work.
    pub fn enable_scratch_commit_trace(&self, maximum: usize) -> Result<()> {
        let mut state = self.0.state.lock().map_err(|_| poisoned())?;
        if !(1..=256).contains(&maximum) || state.issuing || state.scratch_trace.is_some() {
            return Err(DcqError::FailClosed(
                "invalid scratch commit trace admission",
            ));
        }
        self.0.writes.enable_first_fill_trace()?;
        state.scratch_trace = Some(Vec::with_capacity(maximum));
        Ok(())
    }

    /// Consume the physical trace after stopping the diagnostic appender.
    pub fn take_scratch_commit_trace(&self) -> Result<Vec<LinuxBarrierCommitObservation>> {
        let mut state = self.0.state.lock().map_err(|_| poisoned())?;
        if state.issuing {
            return Err(DcqError::FailClosed(
                "scratch physical commit is still active",
            ));
        }
        state.scratch_trace.take().ok_or(DcqError::FailClosed(
            "scratch commit trace was not admitted",
        ))
    }

    /// Reserve one partition on its actual backing block queue.
    pub fn register(
        dir: &Path,
        profile: &crate::StorageProfile,
        reserved: &[LinuxBarrierDevice],
        delay: Duration,
        writer_lock: Arc<crate::PartitionWriterLock>,
    ) -> Result<Self> {
        if delay.is_zero() {
            return Err(DcqError::FailClosed("partition durability delay is zero"));
        }
        let root = fs::canonicalize(dir)?;
        let directory = File::open(&root)?;
        let attrs = directory.metadata()?;
        if !attrs.is_dir() {
            return Err(DcqError::FailClosed("partition root is not a directory"));
        }
        writer_lock.verify_partition(&root)?;
        let key = Arc::new(partition_key_from_partition_dir(&root)?);
        let queue = LinuxStorageQueue::for_device(attrs.dev())?;
        let mount = crate::cert::shared_root::observe(&root, profile)?;
        if mount.filesystem_device != attrs.dev() || mount.disk_device != queue.device {
            return Err(DcqError::HardStop(
                "physical storage changed during registration",
            ));
        }
        let device = reserved
            .iter()
            .find(|d| d.0.queue == queue)
            .ok_or(DcqError::HardStop(
                "startup did not reserve this physical queue",
            ))?
            .0
            .clone();
        Self::register_partition(root, attrs, key, mount, device, delay, writer_lock)
    }

    fn register_partition(
        root: PathBuf,
        attrs: fs::Metadata,
        key: Arc<PartitionKey>,
        mount: crate::storage::StorageMount,
        device: Arc<Device>,
        delay: Duration,
        writer_lock: Arc<crate::PartitionWriterLock>,
    ) -> Result<Self> {
        if let Some(value) = &device.calibration {
            value.require_write_runway(Duration::ZERO)?;
            if !value.matches_partition(&mount, &key.identity.node_id)
                || delay != Duration::from_micros(value.applied.timing.durability_max_delay_us)
            {
                return Err(DcqError::FailClosed(
                    "partition registration differs from loaded device exercise",
                ));
            }
        }
        let mut entries = registry().lock().map_err(|_| poisoned())?;
        entries.retain(|w| w.strong_count() != 0);
        if entries.iter().filter_map(Weak::upgrade).any(|entry| {
            (entry.filesystem, entry.inode) == (attrs.dev(), attrs.ino()) || entry.key == key
        }) {
            return Err(DcqError::FailClosed(
                "duplicate live storage partition registration",
            ));
        }
        let measured_limits = device.calibration.as_ref().map(|v| {
            (
                v.validity_end(),
                Duration::from_micros(v.applied.timing.commit_max_delay_us),
            )
        });
        let part = Arc::new(Partition {
            retiring: AtomicBool::new(false),
            drained: AtomicBool::new(false),
            root,
            writer_lock,
            filesystem: attrs.dev(),
            inode: attrs.ino(),
            key,
            device,
            state: Mutex::new(PartitionFences {
                sampling: measured_limits.map(|_| BarrierSamples::new()),
                ..PartitionFences::default()
            }),
            writes: Arc::new(super::write_deadline::WriteClock::with_measured_limits(
                delay,
                measured_limits,
            )),
            delay,
            mount,
            segments: Mutex::new(SegmentDescriptors::default()),
        });
        if part.device.participants.get().is_some() {
            part.device
                .participants_rebound
                .store(true, Ordering::Release);
        }
        part.device
            .worker
            .bind_progress(&part.writes.device_progress, &part.device.deadlines.clocks)?;
        part.device.deadlines.watch(&part.writes)?;
        entries.push(Arc::downgrade(&part));
        Ok(Self(part))
    }

    /// Pin the admitted partition while its background preparer or sealer owns files.
    pub fn retain_partition(path: &Path) -> Result<Option<Self>> {
        if !registered_path(path)? {
            return Ok(None);
        }
        let dir = File::open(path)?;
        Ok(binding(path, &dir, true)?.map(Self))
    }

    /// Fence the recovered generation files under the partition writer lock before accepting a new group.
    pub fn fence_recovered_prefix(
        &self,
        inventory: &[crate::SegmentInventoryEntry],
        next_group: u64,
    ) -> Result<()> {
        let part = &self.0;
        if let Some(selected) = &part.device.calibration {
            selected.require_write_runway(Duration::ZERO)?;
        }
        part.writes.recover_prefix(next_group, || {
            part.writer_lock.verify_partition(&part.root)?;
            if inventory.is_empty() && next_group != 1 {
                return Err(DcqError::HardStop(
                    "empty recovery inventory has a commit prefix",
                ));
            }
            for entry in inventory {
                sync_recovered_segment(entry, &part.key, (part.filesystem, part.inode), |file| {
                    part.device.worker.metadata(file, false)
                })?;
            }
            let directory = File::open(&part.root)?;
            let meta = directory.metadata()?;
            if (meta.dev(), meta.ino()) != (part.filesystem, part.inode) {
                return Err(DcqError::HardStop("recovery partition changed"));
            }
            part.device.worker.metadata(&directory, true)?;
            part.writer_lock.verify_partition(&part.root)
        })
    }

    /// Close new bindings under the registry lock. A concurrent observer or
    /// writer can still own its original reference. Report pending while it
    /// settles so the caller can poll peers against their original cuts.
    pub fn poll_writer_retirement(&self) -> Result<std::task::Poll<()>> {
        use std::sync::TryLockError;
        use std::task::Poll;
        let p = &self.0;
        if !p.retiring.load(Ordering::Acquire) {
            let entries = match registry().try_lock() {
                Ok(value) => value,
                Err(TryLockError::WouldBlock) => return Ok(Poll::Pending),
                Err(TryLockError::Poisoned(_)) => return Err(poisoned()),
            };
            if !entries
                .iter()
                .any(|w| std::ptr::eq(w.as_ptr(), Arc::as_ptr(p)))
            {
                return Err(DcqError::HardStop(
                    "writer registration disappeared during shutdown",
                ));
            }
            p.retiring.store(true, Ordering::Release);
        }
        // New bindings stay closed. A read-only observer may briefly pin
        // the clock after the last writer left. It cannot create new debt.
        if p.drained.load(Ordering::Acquire) {
            return Ok(Poll::Ready(()));
        }
        // A binding that crossed the registry before the cut pins p until
        // teardown. A detached mapped writer can pin its clock separately.
        if Arc::strong_count(p) != 1 || Arc::strong_count(&p.writes) != 1 {
            return Ok(Poll::Pending);
        }
        p.writer_lock.verify_partition(&p.root)?;
        let current = fs::symlink_metadata(&p.root)?;
        let state = match p.state.try_lock() {
            Ok(value) => value,
            Err(TryLockError::WouldBlock) => return Ok(Poll::Pending),
            Err(TryLockError::Poisoned(_)) => return Err(poisoned()),
        };
        let segments = match p.segments.try_lock() {
            Ok(value) => value,
            Err(TryLockError::WouldBlock) => return Ok(Poll::Pending),
            Err(TryLockError::Poisoned(_)) => return Err(poisoned()),
        };
        if !current.is_dir()
            || (current.dev(), current.ino()) != (p.filesystem, p.inode)
            || state.issuing
            || state.failed
            || state.stopped_before_writeback.is_some()
            || !p.device.worker.running()
            || !p.device.deadlines.running()
            || p.writes.busy()
            || p.writes.overdue_or_failed(Instant::now())
            || segments.selected.is_some()
            || !segments.prepared.is_empty()
            || !segments.open.is_empty()
        {
            return Err(DcqError::HardStop(
                "partition still has an active or unproven writer",
            ));
        }
        p.drained.store(true, Ordering::Release);
        Ok(Poll::Ready(()))
    }

    pub(crate) fn owns_writer(&self, lock: &Arc<crate::PartitionWriterLock>) -> bool {
        Arc::ptr_eq(&self.0.writer_lock, lock)
    }

    fn require_drained_writer(&self, lock: &Arc<crate::PartitionWriterLock>) -> Result<()> {
        let part = &self.0;
        if !self.owns_writer(lock)
            || !part.retiring.load(Ordering::Acquire)
            || !part.drained.load(Ordering::Acquire)
            || !part.device.worker.running()
            || !part.device.deadlines.running()
            || part.writes.overdue_or_failed(Instant::now())
        {
            return Err(DcqError::HardStop("unproven activation retirement"));
        }
        lock.verify_partition(&part.root)
    }

    pub(crate) fn retire_activation_directory(
        &self,
        lock: &Arc<crate::PartitionWriterLock>,
        directory: &File,
        update: impl FnOnce() -> Result<()>,
    ) -> Result<()> {
        let part = &self.0;
        let actual = directory.metadata()?;
        self.require_drained_writer(lock)?;
        if !actual.is_dir() || (actual.dev(), actual.ino()) != (part.filesystem, part.inode) {
            return Err(DcqError::HardStop("unproven activation close directory"));
        }
        update()?;
        part.device.worker.metadata(directory, true)
    }

    // The registry rejects every new binding once retirement starts. Only
    // the generation that still owns this exact lock can issue its final
    // activation write. Check registration and debt before touching bytes.
    pub(crate) fn retire_activation(
        &self,
        lock: &Arc<crate::PartitionWriterLock>,
        file: &File,
        write_record: impl FnOnce() -> Result<()>,
    ) -> Result<()> {
        let part = &self.0;
        let name = part.root.join(crate::writer_lock::activation::NAME);
        let named = fs::symlink_metadata(&name)?;
        let actual = file.metadata()?;
        self.require_drained_writer(lock)?;
        if !named.is_file()
            || actual.nlink() != 1
            || (actual.dev(), actual.ino()) != (part.filesystem, named.ino())
            || named.dev() != part.filesystem
        {
            return Err(DcqError::HardStop("unproven activation retirement"));
        }
        write_record()?;
        part.device.worker.metadata(file, true)
    }

    /// Return a non-owning readiness view tied to this registration.
    pub fn observer(&self) -> LinuxPartitionBarrierObserver {
        LinuxPartitionBarrierObserver(Arc::downgrade(&self.0))
    }

    /// Take a bounded interval of (fence, write-to-return) wall times in
    /// microseconds. The count reports any omitted observations. This is
    /// background scheduling input only, never a durability receipt.
    pub fn take_scheduler_samples(&self) -> Result<(Vec<(u64, u64)>, u64)> {
        let mut fresh = BarrierSamples::new();
        {
            let mut state = self.0.state.lock().map_err(|_| poisoned())?;
            let samples = state.sampling.as_mut().ok_or(DcqError::FailClosed(
                "scheduler samples require a calibrated registration",
            ))?;
            std::mem::swap(samples, &mut fresh);
        }
        Ok((fresh.values, fresh.omitted))
    }
}

// Hold one second at the released one-millisecond epoch, with room for
// delayed polls. An overfull window cannot claim a complete distribution.
struct BarrierSamples {
    values: Vec<(u64, u64)>,
    omitted: u64,
}

impl BarrierSamples {
    fn new() -> Self {
        Self {
            values: Vec::with_capacity(2048),
            omitted: 0,
        }
    }

    fn record(&mut self, fence: Duration, elapsed: Duration) {
        if self.values.len() == self.values.capacity() {
            self.omitted = self.omitted.saturating_add(1);
            return;
        }
        let us = |d: Duration| d.as_nanos().div_ceil(1000).min(u128::from(u64::MAX)) as u64;
        self.values.push((us(fence), us(elapsed)));
    }
}

#[test]
fn calibrated_samples_keep_fence_time_separate_and_report_overflow() {
    let mut samples = BarrierSamples::new();
    samples.record(Duration::from_nanos(1001), Duration::from_micros(25_920));
    assert_eq!(samples.values, [(2, 25_920)]);
    let limit = samples.values.capacity();
    for _ in 0..limit {
        samples.record(Duration::ZERO, Duration::ZERO);
    }
    assert_eq!(samples.values.len(), limit);
    assert_eq!(samples.values.capacity(), limit);
    assert_eq!(samples.omitted, 1);
}

/// Cold observer for one expected partition. Observing never prolongs a retired writer.
#[derive(Clone)]
pub struct LinuxPartitionBarrierObserver(Weak<Partition>);

impl LinuxPartitionBarrierObserver {
    /// Read the selected segment and physical barrier state while the partition is registered.
    pub fn snapshot(&self) -> Option<crate::storage::StoragePartition> {
        let p = self.0.upgrade()?;
        if p.retiring.load(Ordering::Acquire) {
            return None;
        }
        let failed = p.state.lock().ok()?.failed
            || p.device
                .calibration
                .as_ref()
                .is_some_and(|v| v.require_write_runway(Duration::ZERO).is_err())
            || !p.device.worker.running()
            || !p.device.deadlines.running()
            || p.writes.overdue_or_failed(Instant::now());
        let segment = p.segments.lock().ok()?.current().cloned();
        let key = &p.key.identity;
        let cfg = p.device.worker.config;
        Some(crate::storage::StoragePartition {
            node: key.node_id.clone(),
            tier: p.key.dcq_kind.as_str().to_owned(),
            subject: key.subject.clone(),
            payload_lineage_id: key.payload_lineage_id.clone(),
            normalization_profile_id: key.normalization_profile_id.clone(),
            directory: p.root.clone(),
            directory_inode: p.inode,
            mount: p.mount.clone(),
            worker_tid: p.device.worker.barrier_tid,
            max_concurrent_fences: 1,
            epoch_us: cfg.window.as_micros().try_into().ok()?,
            epoch_max_bytes: cfg.max_bytes,
            page_bytes: cfg.page_bytes,
            deadline_us: p.delay.as_micros().try_into().ok()?,
            calibration: p.device.calibration.as_ref().map(|c| c.applied.clone()),
            segment,
            failed,
        })
    }
}

pub(super) fn registered_path(path: &Path) -> Result<bool> {
    let Some(registry) = REGISTRATIONS.get() else {
        return Ok(false);
    };
    let entries = registry.lock().map_err(|_| poisoned())?;
    if !entries.iter().any(|entry| entry.strong_count() != 0) {
        return Ok(false);
    }
    let resolved = match fs::canonicalize(path) {
        Ok(p) => p,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => std::path::absolute(path)?,
        Err(e) => return Err(e.into()),
    };
    Ok(entries
        .iter()
        .filter_map(Weak::upgrade)
        .any(|p| resolved.starts_with(&p.root)))
}

fn binding(path: &Path, file: &File, for_commit: bool) -> Result<Option<Arc<Partition>>> {
    if let Some(registry) = REGISTRATIONS.get() {
        let parts: Vec<_> = registry
            .lock()
            .map_err(|_| poisoned())?
            .iter()
            .filter_map(Weak::upgrade)
            .collect();
        if !parts.is_empty() {
            let path = fs::canonicalize(path)?;
            let filesystem = file.metadata()?.dev();
            for part in parts {
                if path.starts_with(&part.root) {
                    if part.retiring.load(Ordering::Acquire) {
                        return Err(DcqError::HardStop("partition writer is retiring"));
                    }
                    let root = fs::metadata(&part.root)?;
                    if root.dev() != part.filesystem
                        || root.ino() != part.inode
                        || filesystem != part.filesystem
                    {
                        return Err(DcqError::HardStop("registered durability root changed"));
                    }
                    return Ok(Some(part));
                }
            }
        }
    }
    if for_commit && reserved_device(file)?.is_some() {
        return Err(DcqError::HardStop(
            "unregistered partition on a coordinated block queue",
        ));
    }
    Ok(None)
}

pub(crate) fn mapped_write_clock(
    path: &Path,
    file: &File,
) -> Result<Option<super::write_deadline::MappedWriteClock>> {
    let Some(part) = binding(path, file, true)? else {
        return Ok(None);
    };
    Ok(Some(super::write_deadline::MappedWriteClock::new(
        part.writes.clone(),
        segment_identity(file)?,
    )?))
}

pub(crate) fn verify_recycle_unselected(path: &Path, file: &File) -> Result<()> {
    if let Some(part) = binding(path, file, false)? {
        let inode = file.metadata()?.ino();
        let segments = part.segments.lock().map_err(|_| poisoned())?;
        if segments.prepared.values().any(|entry| entry.inode == inode) {
            return Err(DcqError::FailClosed(
                "cannot recycle a selected appender segment",
            ));
        }
    }
    Ok(())
}

pub(super) fn metadata_if_registered(file: &File, path: &Path, full: bool) -> Result<bool> {
    let device = match binding(path, file, false)? {
        Some(part) => part.device.clone(),
        None => match reserved_device(file)? {
            Some(owner) => owner,
            None => return Ok(false),
        },
    };
    device.worker.metadata(file, full)?;
    Ok(true)
}
type CommitReceipt = Result<(Instant, CommitIoTiming)>;

pub(super) struct SegmentBinding {
    identity: SelectedFile,
    generation: Arc<super::SegmentGenerationKey>,
    partition: Arc<Partition>,
    file: Arc<File>,
    completion: Sender<CommitReceipt>,
    receipt: Receiver<CommitReceipt>,
}

impl SegmentBinding {
    pub(super) fn open(
        path: &Path,
        file: &File,
        generation: &super::SegmentGenerationKey,
    ) -> Result<Option<Self>> {
        let Some(partition) = binding(path, file, true)? else {
            return Ok(None);
        };
        let mut bytes = [0u8; SEGMENT_HEADER_BYTES];
        file.read_exact_at(&mut bytes, 0)?;
        let header = SegmentHeader::from_bytes(&bytes)?;
        validate_header_partition_path(&header, &partition.key, path)?;
        if header.file_id != generation.file_id || header.segment_gen != generation.segment_gen {
            return Err(DcqError::HardStop(
                "coordinated segment generation changed during open",
            ));
        }
        let (completion, receipt) = bounded(1);
        let descriptor = Arc::new(file.try_clone()?);
        let fd = descriptor.as_raw_fd();
        let item = crate::storage::StorageSegment {
            descriptor: fd,
            inode: descriptor.metadata()?.ino(),
            file_id: header.file_id,
            generation: header.segment_gen,
        };
        let mut segments = partition.segments.lock().map_err(|_| poisoned())?;
        if segments.open.contains_key(&fd) {
            return Err(DcqError::HardStop("duplicate live segment descriptor"));
        }
        segments.open.insert(fd, item);
        drop(segments);
        Ok(Some(Self {
            identity: SelectedFile {
                inode: descriptor.metadata()?.ino(),
                file_id: header.file_id,
                generation: header.segment_gen,
            },
            generation: Arc::new(generation.clone()),
            partition,
            file: descriptor,
            completion,
            receipt,
        }))
    }

    pub(super) fn verify_marker(
        &self,
        input: &super::PreparedBarrierSlotApply<'_>,
    ) -> Result<WriteWindow> {
        let window = input
            .window
            .and_then(|b| b.writes)
            .ok_or(DcqError::HardStop(
                "coordinated marker lacks its accepted writes",
            ))?;
        if window.file != self.identity
            || (window.first, window.last)
                != (input.target_group_start_id, input.target_group_end_id)
        {
            return Err(DcqError::HardStop(
                "coordinated marker differs from segment or commit group range",
            ));
        }
        self.partition
            .writes
            .verify_reserved(window, Instant::now())?;
        Ok(window)
    }

    pub(super) fn commit(
        &self,
        input: &super::PreparedBarrierSlotApply<'_>,
        header_start: u64,
        completed_end: u64,
    ) -> Result<CommitIoTiming> {
        let bounds = input.window.ok_or(DcqError::HardStop(
            "coordinated commit is missing its submission deadline inputs",
        ))?;
        let sequence = input.target_group_start_id;
        let submitted = bounds.submitted;
        let worker_deadline = bounds.deadline;
        let target = input.committed_end_bytes_target;
        let part = &self.partition;
        let config = part.device.worker.config;
        let pages = WritebackPages::new(header_start, completed_end, target, config.page_bytes)?;
        let (deadline, tracing) = {
            let mut state = part.state.lock().map_err(|_| poisoned())?;
            if state.failed || state.issuing {
                state.failed = true;
                return Err(DcqError::HardStop(
                    "conflicting or failed partition durability fence",
                ));
            }
            let partition_deadline = self.verify_marker(input)?.deadline;
            state.issuing = true;
            (
                worker_deadline.map_or(partition_deadline, |d| d.min(partition_deadline)),
                state.scratch_trace.is_some(),
            )
        };
        let job = CommitJob {
            admission: None,
            #[cfg(test)]
            fault: None,
            writes: bounds
                .writes
                .ok_or(DcqError::HardStop("missing device work prefix"))?,
            clock: part.writes.clone(),
            phase: input.phase_state.cloned(),
            last_group: input.target_group_end_id,
            target,
            generation: self.generation.clone(),
            file: self.file.clone(),
            partition: part.key.clone(),
            directory: (part.filesystem, part.inode),
            sequence,
            deadline,
            submitted,
            dispatch: submitted, // QueueWorker stamps the actual send attempt.
            first_sweep: None,
            required: pages.clone(),
            pages,
            completion: self.completion.clone(),
            timing: CommitIoTiming::default(),
            error: None,
        };
        #[cfg(all(feature = "failpoints", debug_assertions))]
        fault_exercise::delay_dispatch(&job);
        let request_window = job.writes;
        let origin = job.writes.origin;
        let first_fill = if tracing {
            part.writes.reserved_first_fill(request_window)
        } else {
            None
        };
        let mut enqueued = None;
        let result = part.device.worker.commit(
            job,
            &part.writes.device_progress,
            &self.receipt,
            tracing.then_some(&mut enqueued),
        );
        let mut state = part.state.lock().map_err(|_| poisoned())?;
        state.issuing = false;
        let sync_call = if tracing {
            result
                .as_ref()
                .ok()
                .map(|(end, timing)| (*end - timing.sync_wall, *end, true))
                .or_else(|| {
                    part.writes
                        .device_failure
                        .get()?
                        .physical_call_for(request_window)
                })
        } else {
            None
        };
        let result = result.and_then(|receipt| {
            if state.failed {
                return Err(DcqError::HardStop(
                    "partition writer overlap during device fence",
                ));
            }
            if part.device.worker.running() {
                Ok(receipt)
            } else {
                Err(DcqError::HardStop("device closed during commit"))
            }
        });
        if let Some(trace) = &mut state.scratch_trace {
            if trace.len() >= trace.capacity() {
                state.failed = true;
                return Err(DcqError::HardStop(
                    "scratch physical commit trace exhausted",
                ));
            }
            trace.push(LinuxBarrierCommitObservation {
                groups: (sequence, input.target_group_end_id),
                write_origin: origin,
                first_fill,
                sync_call,
                deadline,
                observed_enqueued: enqueued,
                fence: result
                    .as_ref()
                    .ok()
                    .map(|(end, timing)| (*end - timing.fence, *end)),
                error: result.as_ref().err().map(ToString::to_string),
            });
        }
        match result {
            Ok((end, timing)) => {
                if let Some(samples) = state.sampling.as_mut() {
                    samples.record(timing.fence, end.saturating_duration_since(origin));
                }
                Ok(timing)
            }
            Err(error) => {
                if !state.failed && part.writes.rejection_for(&error) == Some(request_window) {
                    state.stopped_before_writeback = Some(request_window);
                }
                state.failed = true;
                Err(error)
            }
        }
    }
}

impl Drop for SegmentBinding {
    fn drop(&mut self) {
        if let Ok(mut segments) = self.partition.segments.lock() {
            segments.open.remove(&self.file.as_raw_fd());
        }
    }
}

#[cfg(test)]
mod selection_tests {
    use super::*;

    #[test]
    fn a_retained_backlog_consumes_its_budget_and_preserves_physical_slack() {
        // Two real extents isolate the allocation boundary. No cursor or ACK advances.
        let root = tempfile::tempdir().unwrap();
        if nix::sys::statfs::statfs(root.path())
            .unwrap()
            .filesystem_type()
            != nix::sys::statfs::EXT4_SUPER_MAGIC
        {
            return; // This profile requires ext4 physical extent evidence.
        }
        let paths = [
            root.path().join("pending.bin"),
            root.path().join("pending.idx"),
        ];
        let files = paths.each_ref().map(|path| File::create(path).unwrap());
        let dev = files[0].metadata().unwrap().dev();
        let chunk = 2 << 20;
        let population = Arc::new(LinuxRetentionPopulation {
            capacity_exhausted: AtomicBool::new(false),
            required_bytes: 2 * chunk,
            segment_dirs: Vec::new(),
            pending_files: paths.to_vec(),
        });
        let floor = LinuxAllocationFloor {
            minimum_available_bytes: 16 << 20,
            retention: Some(population.clone()),
            isolation_required: Arc::new(AtomicBool::new(false)),
        };
        let isolated = LinuxAllocationFloor {
            isolation_required: Arc::new(AtomicBool::new(true)),
            ..floor.clone()
        };
        assert!(matches!(
            isolated.admit(u64::MAX, 0),
            Err(DcqError::HardStop(_))
        ));
        assert!(!population.capacity_exhausted.load(Ordering::Acquire));
        let mut available = floor.minimum_available_bytes + 2 * chunk + 4096;
        for (index, file) in files.iter().enumerate() {
            assert_eq!(
                population.remaining_bytes(dev).unwrap(),
                (2 - index as u64) * chunk
            );
            floor.admit_unretained(available, dev, 0).unwrap();
            allocate_above_observed_floor(&floor, file, chunk, None, 4096, available).unwrap();
            available -= chunk;
        }
        assert_eq!(population.remaining_bytes(dev).unwrap(), 0);
        floor.admit_unretained(available, dev, 0).unwrap();
        assert!(floor.admit(available, 4096).is_err());
        assert!(population.capacity_exhausted.load(Ordering::Acquire));
    }

    #[test]
    fn pending_rotation_is_charged_before_allocation_and_closes_shared_admission() {
        let root = tempfile::tempdir().unwrap();
        let file = File::create(root.path().join("successor")).unwrap();
        // A single prospective 512 MiB successor exceeds the whole device slack in this boundary fixture.
        let before = fs2::available_space(root.path()).unwrap();
        let size = 512u64 << 20;
        let floor = LinuxAllocationFloor {
            minimum_available_bytes: before.saturating_sub(size / 2),
            retention: None,
            isolation_required: Arc::new(AtomicBool::new(false)),
        };
        assert!(matches!(
            allocate_above_floor(&floor, &file, size, None),
            Err(DcqError::StorageCapacityExhausted(_))
        ));
        assert_eq!(file.metadata().unwrap().len(), 0);
        assert!(floor.isolation_required.load(Ordering::Acquire));
        assert!(floor.admit(u64::MAX, 1).is_err());
        let exact = LinuxAllocationFloor {
            minimum_available_bytes: 16 << 30,
            retention: None,
            isolation_required: Arc::new(AtomicBool::new(false)),
        };
        assert!(exact.admit((16 << 30) + size + 1, size).is_ok());
        assert!(exact.admit((16 << 30) + size, size).is_err());
    }

    #[test]
    fn preallocation_preserves_the_reclaimed_prefix_and_logical_end() {
        let tmp = tempfile::tempdir().unwrap();
        let file = File::create(tmp.path().join("data")).unwrap();
        let end = 1 << 20;
        let hole_end = 1 << 19;
        nix::fcntl::fallocate(
            file.as_raw_fd(),
            nix::fcntl::FallocateFlags::empty(),
            0,
            end,
        )
        .unwrap();
        nix::fcntl::fallocate(
            file.as_raw_fd(),
            nix::fcntl::FallocateFlags::FALLOC_FL_PUNCH_HOLE
                | nix::fcntl::FallocateFlags::FALLOC_FL_KEEP_SIZE,
            0,
            hole_end,
        )
        .unwrap();
        file.write_all_at(b"tail", end as u64 - 4).unwrap();
        let seek_data =
            || nix::unistd::lseek(file.as_raw_fd(), 0, nix::unistd::Whence::SeekData).unwrap();
        let first_data = seek_data();
        assert!(first_data >= hole_end);
        let before = file.metadata().unwrap();
        let lock = Mutex::new(());
        let floor = LinuxAllocationFloor {
            minimum_available_bytes: 0,
            retention: None,
            isolation_required: Arc::new(AtomicBool::new(false)),
        };
        reserve_pending_extents(
            &floor,
            &lock,
            before.dev(),
            &[(&file, end as u64, (end + 65536) as u64)],
        )
        .unwrap();
        let after = file.metadata().unwrap();
        assert_eq!(after.len(), before.len());
        assert!(after.blocks() >= before.blocks() + 128);
        assert_eq!(seek_data(), first_data);
        assert!(reserve_pending_extents(&floor, &lock, before.dev(), &[(&file, 0, 4096)]).is_err());
        assert!(floor.isolation_required.load(Ordering::Acquire));
    }

    #[test]
    fn an_index_allocation_failure_leaves_both_files_unpublished_and_isolates_the_device() {
        let tmp = tempfile::tempdir().unwrap();
        let data = File::create(tmp.path().join("data")).unwrap();
        let index_path = tmp.path().join("index");
        File::create(&index_path).unwrap();
        let index = File::open(index_path).unwrap();
        let dev = data.metadata().unwrap().dev();
        let floor = LinuxAllocationFloor {
            minimum_available_bytes: 0,
            retention: None,
            isolation_required: Arc::new(AtomicBool::new(false)),
        };
        let lock = Mutex::new(());
        assert!(reserve_pending_extents(
            &floor,
            &lock,
            dev,
            &[(&data, 0, 65536), (&index, 0, 4096)]
        )
        .is_err());
        assert!(data.metadata().unwrap().blocks() > 0);
        assert_eq!(data.metadata().unwrap().len(), 0);
        assert_eq!(index.metadata().unwrap().len(), 0);
        assert!(floor.isolation_required.load(Ordering::Acquire));
        assert!(reserve_pending_extents(&floor, &lock, dev, &[(&data, 0, 65536)]).is_err());
    }

    #[test]
    fn a_readable_marker_requires_a_recovery_fence_on_the_retained_generation() {
        use super::super::write_deadline::MappedWriteClock;
        use crate::{CommitMarker, DcqIdentity, DcqKind, COMMIT_MARKER_SLOT_BYTES};

        let root = tempfile::tempdir().unwrap();
        let key = PartitionKey::new(
            DcqIdentity::new("node-a", "md.TEST.market", "map-v1", "norm-v1").unwrap(),
            DcqKind::Raw,
        );
        let dir = root.path().join("node-a/raw/md.TEST.market/map-v1/norm-v1");
        let record = crate::prepare_new_segment(
            &dir,
            DcqKind::Raw,
            6,
            2,
            7,
            512 * 1024,
            key.identity.clone(),
        )
        .unwrap();
        let entries = crate::scan_partition_segments(&dir).unwrap();
        let file = File::options()
            .read(true)
            .write(true)
            .open(&record.path)
            .unwrap();
        // This boundary test writes one valid marker and leaves its disk fence outstanding.
        let marker = CommitMarker {
            committed_group_id: 41,
            ..CommitMarker::empty()
        };
        let offset = (SEGMENT_HEADER_BYTES + marker.slot_index() * COMMIT_MARKER_SLOT_BYTES) as u64;
        file.write_all_at(&marker.to_bytes().unwrap(), offset)
            .unwrap();
        assert_eq!(
            crate::newest_parseable_commit_marker(&record.path).unwrap(),
            Some(marker)
        );
        let parent = fs::metadata(&dir).unwrap();
        let directory = (parent.dev(), parent.ino());
        let id = segment_identity(&file).unwrap();
        let mapping = || {
            let clock = Arc::new(WriteClock::new(Duration::from_secs(1)));
            clock.select(id).unwrap();
            let map = MappedWriteClock::new(clock.clone(), id).unwrap();
            map.set_capacity(2).unwrap();
            (clock, map)
        };
        let (failed, map) = mapping();
        assert!(failed
            .recover_prefix(42, || sync_recovered_segment(
                &entries[0],
                &key,
                directory,
                |descriptor| {
                    assert_eq!(segment_identity(descriptor)?, id);
                    Err(DcqError::HardStop("injected recovery I/O failure"))
                }
            ))
            .is_err());
        assert!(map.provisional(42).is_err());
        assert!(failed
            .recover_prefix(42, || panic!("failed partition retried"))
            .is_err());

        let mut stale = entries[0].clone();
        stale.segment_gen += 1;
        assert!(sync_recovered_segment(&stale, &key, directory, |_| panic!(
            "fenced a different generation"
        ))
        .is_err());
        let (clock, map) = mapping();
        assert!(map.provisional(42).is_err());
        clock
            .recover_prefix(42, || {
                sync_recovered_segment(&entries[0], &key, directory, |descriptor| {
                    assert_eq!(descriptor.metadata()?.ino(), id.inode);
                    Ok(descriptor.sync_data()?)
                })
            })
            .unwrap();
        assert!(map.provisional(41).is_err());
        assert!(map.provisional(43).is_err());
        assert!(map.provisional(42).is_ok());
    }

    #[test]
    fn only_the_appenders_selected_generation_can_supply_a_descriptor() {
        let mut segments = SegmentDescriptors::default();
        let first = SelectedFile {
            inode: 70,
            file_id: 1,
            generation: 0,
        };
        let second = SelectedFile {
            inode: 71,
            file_id: 2,
            generation: 1,
        };
        for (fd, id) in [(15, first), (8, second)] {
            segments.open.insert(
                fd,
                crate::storage::StorageSegment {
                    descriptor: fd,
                    inode: id.inode,
                    file_id: id.file_id,
                    generation: id.generation,
                },
            );
        }
        assert!(segments.current().is_none());
        segments.selected = Some(first);
        assert_eq!(segments.current().unwrap().descriptor, 15);
        segments.open.remove(&15);
        assert!(segments.current().is_none());
        segments.selected = Some(second);
        assert_eq!(segments.current().unwrap().descriptor, 8);
        segments.open.get_mut(&8).unwrap().generation += 1;
        assert!(segments.current().is_none());
    }
}
