//! Physical storage facts and verified measurement inputs.
use serde::{Deserialize, Serialize};
use std::{collections::BTreeMap, path::PathBuf};
/// Queue and driver facts observed before selecting a flush policy.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ColdDiskFlushCapabilities {
    /// Write cache.
    pub write_cache: String,
    /// Fua.
    pub fua: Option<bool>,
    /// Flush.
    pub flush: Option<bool>,
    /// Scsi device.
    pub scsi_device: Option<[String; 3]>,
    /// Virtio scsi.
    #[serde(default)]
    pub virtio_scsi: bool,
}

impl ColdDiskFlushCapabilities {
    /// Check the exact guest driver, write cache and advertised flush capabilities.
    pub fn supports_guest_flush(&self) -> bool {
        self.write_cache == "write back"
            && self.virtio_scsi
            && self.fua == Some(false)
            && self.flush.is_none()
            && self
                .scsi_device
                .as_ref()
                .is_some_and(|[vendor, model, driver]| {
                    vendor == "QEMU" && model == "QEMU HARDDISK" && driver == "sd"
                })
    }
}

/// Host capabilities and directory identity measured before admission.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ColdStorageFacts {
    /// Observed directory.
    pub observed_directory: PathBuf,
    /// Os id.
    pub os_id: String,
    /// Os version id.
    pub os_version_id: String,
    /// Hardware crc32c.
    pub hardware_crc32c: bool,
    /// Root filesystem device.
    pub root_filesystem_device: u64,
    /// Mount.
    pub mount: StorageMount<ColdDiskFlushCapabilities>,
}

/// Evidence for the durability operation on this disk.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DiskFlushEvidence {
    /// The kernel exposes a flush request.
    KernelFlush,
    /// The kernel supports forced unit access.
    KernelFua,
    /// The device reports write-through caching.
    WriteThrough,
    /// Guest cache synchronization backed by a verified receipt.
    GuestSynchronizeCache {
        /// SHA-256 digest of the accepted flush receipt.
        receipt_sha256: String,
    },
}

/// Mount identity bound to the measured disk generation.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct StorageMount<Flush = DiskFlushEvidence> {
    /// Profile id.
    pub profile_id: String,
    /// Profile file sha256.
    pub profile_file_sha256: String,
    /// Boot id.
    pub boot_id: String,
    /// Namespace inode.
    pub namespace_inode: u64,
    /// Mount id.
    pub mount_id: u64,
    /// Filesystem.
    pub filesystem: String,
    /// Filesystem device.
    pub filesystem_device: u64,
    /// Filesystem uuid.
    pub filesystem_uuid: String,
    /// Options.
    pub options: Vec<String>,
    /// Disk device.
    pub disk_device: u64,
    /// Disk sequence.
    pub disk_sequence: u64,
    /// Flush.
    pub flush: Flush,
}

/// Open descriptor and the segment generation it must still identify.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct StorageSegment {
    /// Descriptor.
    pub descriptor: i32,
    /// Inode.
    pub inode: u64,
    /// File id.
    pub file_id: u64,
    /// Generation.
    pub generation: u16,
}

/// Observed partition ownership, limits and last known failure state.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoragePartition {
    /// Node.
    pub node: String,
    /// Tier.
    pub tier: String,
    /// Subject.
    pub subject: String,
    /// Payload lineage id.
    pub payload_lineage_id: String,
    /// Normalization profile id.
    pub normalization_profile_id: String,
    /// Directory.
    pub directory: PathBuf,
    /// Directory inode.
    pub directory_inode: u64,
    /// Mount.
    pub mount: StorageMount,
    /// Worker tid.
    pub worker_tid: i32,
    /// Max concurrent fences.
    pub max_concurrent_fences: u64,
    /// Epoch us.
    pub epoch_us: u64,
    /// Epoch max bytes.
    pub epoch_max_bytes: u64,
    /// Page bytes.
    pub page_bytes: u64,
    /// Deadline us.
    pub deadline_us: u64,
    /// Calibration.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub calibration: Option<AppliedCalibration>,
    /// Segment.
    pub segment: Option<StorageSegment>,
    /// Failed.
    pub failed: bool,
}
/// Process limits that must match the calibration environment.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MeasurementService {
    /// Cpu affinity.
    pub cpu_affinity: Vec<u32>,
    /// Cgroup limits.
    pub cgroup_limits: [BTreeMap<String, String>; 3],
    /// Ancestor inodes.
    pub ancestor_inodes: [u64; 2],
    /// Open file limits.
    pub open_file_limits: [u64; 2],
}

/// Immutable until the measured queue drains and changes registration.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BarrierTiming {
    /// Clean floor us.
    pub clean_floor_us: u64,
    /// Epoch us.
    pub epoch_us: u64,
    /// Commit max delay us.
    pub commit_max_delay_us: u64,
    /// Durability max delay us.
    pub durability_max_delay_us: u64,
}

/// Timing admitted against a particular configuration and expiry.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AppliedCalibration {
    /// Configuration sha256.
    pub configuration_sha256: String,
    /// Timing.
    pub timing: BarrierTiming,
    /// Valid until unix ns.
    pub valid_until_unix_ns: u64,
}

impl AppliedCalibration {
    /// The next write must have time to start its physical fence before the measurement expires.
    pub fn covers_writes_through(&self, time_ns: u64) -> bool {
        self.last_covered_write_unix_ns()
            .is_some_and(|last| time_ns <= last)
    }

    /// Last start time with enough runway to finish before expiry.
    pub fn last_covered_write_unix_ns(&self) -> Option<u64> {
        let delay_ns = self.timing.durability_max_delay_us.checked_mul(1000)?;
        self.valid_until_unix_ns
            .checked_sub(delay_ns)?
            .checked_sub(1)
    }
}

/// Measured identity, service limits and the checked timing selected for this node.
#[derive(Clone, Debug)]
pub struct DeviceMeasurement {
    /// Boot id.
    pub boot_id: String,
    /// Filesystem uuid.
    pub filesystem_uuid: String,
    /// Filesystem device.
    pub filesystem_device: u64,
    /// Disk device.
    pub disk_device: u64,
    /// Disk sequence.
    pub disk_sequence: u64,
    /// Trusted SHA-256 digest of the exact profile bytes.
    pub profile_sha256: String,
    /// Measured through unix ns.
    pub measured_through_unix_ns: u64,
    /// Service.
    pub service: MeasurementService,
}

impl DeviceMeasurement {
    /// Compare boot, disk generation, filesystem and measured profile.
    pub fn matches_mount<T>(&self, mount: &StorageMount<T>) -> bool {
        self.boot_id == mount.boot_id
            && self.filesystem_uuid == mount.filesystem_uuid
            && self.filesystem_device == mount.filesystem_device
            && self.disk_device == mount.disk_device
            && self.disk_sequence == mount.disk_sequence
            && self.profile_sha256 == mount.profile_file_sha256
    }
}

/// Decode and validate a node measurement for the supplied observation time.
pub type MeasurementReader =
    fn(&[u8], &str, u64) -> Result<(DeviceMeasurement, BarrierTiming, u64), &'static str>;

/// Process policy selected before any storage admission. DCQ still opens and checks the evidence.
pub struct StoragePolicy {
    /// Profile id.
    pub profile_id: &'static str,
    /// Trusted SHA-256 digest of the exact profile bytes.
    pub profile_sha256: &'static str,
    /// Profile path relative to the active release.
    pub profile_relative: &'static str,
    /// Path that selects the running release generation.
    pub active_release: &'static str,
    /// Service.
    pub service: &'static str,
    /// Directory for guest flush receipts.
    pub receipt_dir: &'static str,
    /// Receipt schema.
    pub receipt_schema: &'static str,
    /// Probe id.
    pub probe_id: &'static str,
    /// Calibration file path relative to the selected release.
    pub calibration_relative: &'static str,
    /// Read the expected digest when this process requires calibration.
    pub calibration_digest: fn() -> Option<String>,
    /// Validate the file for the selected node and observation time.
    pub measurement: MeasurementReader,
    /// Minimum retention for both admission checks, in seconds.
    pub retention_floor_seconds: fn() -> u64,
}

static POLICY: std::sync::OnceLock<&'static StoragePolicy> = std::sync::OnceLock::new();

/// Reinstalling the same static policy is harmless. Conflicting owners fail closed.
pub fn install(policy: &'static StoragePolicy) -> crate::error::Result<()> {
    if !std::ptr::eq(*POLICY.get_or_init(|| policy), policy) {
        return Err(crate::error::DcqError::FailClosed(
            "conflicting storage policy",
        ));
    }
    Ok(())
}

pub(crate) fn selected() -> Option<&'static StoragePolicy> {
    POLICY.get().copied()
}
pub(crate) fn policy() -> crate::error::Result<&'static StoragePolicy> {
    selected().ok_or(crate::error::DcqError::FailClosed(
        "missing shared storage policy",
    ))
}
pub(crate) fn retention_floor() -> u64 {
    selected().map_or(48 * 60 * 60, |p| (p.retention_floor_seconds)())
}
