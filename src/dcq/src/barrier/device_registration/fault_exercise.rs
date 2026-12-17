//! Registered scratch writers for the debug failpoint tests only.
//! No enrollment, calibration credit or system device reservation.
use super::*;

const FIRST: &str = "md.TEST.queue_fault";
const SECOND: &str = "md.TEST.queue_peer";

impl LinuxPartitionBarrier {
    /// Hold the same weak-clock upgrade as a metadata urgency scan.
    #[doc(hidden)]
    pub fn fault_observe_retiring_clock(&self) -> impl Send + use<> {
        Arc::clone(&self.0.writes)
    }

    /// Borrow the scratch registration's actual lock for activation tests.
    #[doc(hidden)]
    pub fn fault_writer_lock(&self) -> Arc<crate::PartitionWriterLock> {
        self.0.writer_lock.clone()
    }

    /// Prepare two new test directories with one real worker and deadline
    /// observer. The mount description cannot satisfy service admission.
    #[doc(hidden)]
    pub fn register_raw_queue_fault_test(dirs: [&Path; 2], delay_us: u64) -> Result<[Self; 2]> {
        if !matches!(delay_us, 45_896 | 48_424 | 51_936) {
            return Err(DcqError::FailClosed("unknown registered test deadline"));
        }
        let mut roots = Vec::new();
        for (dir, subject) in dirs.into_iter().zip([FIRST, SECOND]) {
            if dir.try_exists()? {
                return Err(DcqError::FailClosed("fault directory already exists"));
            }
            let writer = Arc::new(crate::PartitionWriterLock::acquire(dir)?);
            let root = fs::canonicalize(dir)?;
            writer.verify_partition(&root)?;
            let key = Arc::new(partition_key_from_partition_dir(&root)?);
            if key.dcq_kind != crate::DcqKind::Raw
                || key.identity.node_id != "node-a"
                || key.identity.subject != subject
                || key.identity.payload_lineage_id != "map-v1"
                || key.identity.normalization_profile_id != "norm-v1"
                || !crate::scan_partition_segments(&root)?.is_empty()
            {
                return Err(DcqError::FailClosed("unexpected fault exercise partition"));
            }
            roots.push((root, key, writer));
        }
        let fs_id = fs::metadata(&roots[0].0)?.dev();
        let mount = crate::storage::StorageMount {
            profile_id: "unqualified-test".into(),
            profile_file_sha256: "test-profile".into(),
            boot_id: String::new(),
            namespace_inode: 0,
            mount_id: 0,
            filesystem: String::new(),
            filesystem_device: fs_id,
            filesystem_uuid: String::new(),
            options: Vec::new(),
            disk_device: 0,
            disk_sequence: 0,
            flush: crate::storage::DiskFlushEvidence::GuestSynchronizeCache {
                receipt_sha256: String::new(),
            },
        };
        let timing = crate::storage::BarrierTiming {
            clean_floor_us: 1,
            epoch_us: 1000,
            commit_max_delay_us: 4000,
            durability_max_delay_us: delay_us,
        };
        let config = DeviceEpochConfig {
            window: Duration::from_micros(timing.epoch_us),
            metadata_start_bound: Duration::from_secs(1),
            max_bytes: 1 << 20,
            page_bytes: u64::from(Self::block_page_bytes()?),
            slots: 2,
        };
        let device = Arc::new(Device {
            participants: OnceLock::new(),
            participants_rebound: AtomicBool::new(false),
            allocation_lock: Mutex::new(()),
            allocation_filesystem: fs_id,
            allocation_floor: Some(LinuxAllocationFloor {
                minimum_available_bytes: 1 << 20,
                retention: None,
                isolation_required: Arc::new(AtomicBool::new(false)),
            }),
            queue: LinuxStorageQueue {
                name: "unqualified-test".into(),
                device: 0,
            },
            _exclusive: File::open(&roots[0].0)?,
            worker: QueueWorker::start(config)?,
            deadlines: DeadlineObserver::start(config.window)?,
            calibration: Some(Arc::new(
                crate::LinuxStorageCalibration::for_queue_fault_test(&mount, timing)?,
            )),
        });
        let mut registrations = Vec::with_capacity(2);
        for (root, key, writer) in roots {
            let attrs = fs::metadata(&root)?;
            if attrs.dev() != fs_id {
                return Err(DcqError::FailClosed("scratch device changed"));
            }
            registrations.push(Self::register_partition(
                root,
                attrs,
                key,
                mount.clone(),
                device.clone(),
                Duration::from_micros(delay_us),
                writer,
            )?);
        }
        Self::observe_startup_participants(&registrations);
        registrations
            .try_into()
            .map_err(|_| DcqError::FailClosed("expected two scratch registrations"))
    }
}

// All registered fault clocks are at most 51,936 us. Bound the hold
// independently and fail the test if it cannot reach the selected cut.
fn withhold_through_deadline(job: &CommitJob) {
    let wake = job.deadline + Duration::from_millis(1);
    let duration = wake.saturating_duration_since(Instant::now());
    assert!(duration <= Duration::from_millis(53));
    std::thread::sleep(duration);
    assert!(Instant::now() > job.deadline);
}

// Inject one dispatch delay at the original deadline. The queue worker
// produces the actual failed completion and no cursor is advanced here.
pub(super) fn delay_dispatch(job: &CommitJob) {
    if job.partition.identity.subject == FIRST
        && job.sequence == 1
        && fail::is_enabled("raw-queue-first-dispatch")
    {
        withhold_through_deadline(job);
    }
}

// A successful receive proves admission. This hold is strictly after
// insertion, even when the worker ran before the sender returned.
pub(in crate::barrier) fn delay_first_sweep(job: &CommitJob) {
    if job.partition.identity.subject == FIRST
        && job.sequence == 1
        && fail::is_enabled("raw-queue-before-first-sweep")
    {
        withhold_through_deadline(job);
    }
}

impl LinuxPartitionBarrierObserver {
    /// Test teardown must see the last writer release its registration.
    /// A failed or poisoned snapshot alone cannot establish that.
    #[doc(hidden)]
    pub fn fault_writer_retired(&self) -> bool {
        self.0.strong_count() == 0
    }
}
