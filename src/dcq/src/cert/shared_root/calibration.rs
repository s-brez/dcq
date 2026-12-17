//! Cold checks for the released edge calibration and the measured service environment.
use super::{bounded, invalid, observe, StorageProfile};
use crate::storage::{policy, AppliedCalibration, DeviceMeasurement, MeasurementService};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::Read;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

/// Device timing and resource limits selected for the running release.
pub struct LinuxStorageCalibration {
    /// Timing and release identity reported by registered partitions.
    pub applied: AppliedCalibration,
    selected: DeviceMeasurement,
    node: String,
    release: PathBuf,
    valid_until: Instant,
}

fn now_ns() -> crate::error::Result<u64> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|d| d.as_nanos().try_into().ok())
        .ok_or_else(|| invalid("invalid calibration observation clock"))
}

/// Read the main process affinity and the effective limits at each measured cgroup level.
pub fn observe_calibration_service(proc: &Path) -> crate::error::Result<MeasurementService> {
    let text = |path: &Path, limit| {
        String::from_utf8(bounded(path, limit)?)
            .map_err(|_| invalid("invalid service resource observation"))
    };
    let group = format!("0::/system.slice/{}", policy()?.service);
    if !text(&proc.join("cgroup"), 8192)?
        .lines()
        .any(|l| l == group)
    {
        return Err(invalid("capture is outside the calibrated service cgroup"));
    }
    let status = text(&proc.join("status"), 65_536)?;
    let cpus = status
        .lines()
        .find_map(|s| s.strip_prefix("Cpus_allowed_list:"))
        .ok_or_else(|| invalid("service CPU affinity missing"))?;
    let mut cpu_affinity: Vec<_> = super::super::parse_cpu_list(cpus.trim())
        .into_iter()
        .collect();
    cpu_affinity.sort_unstable();
    let open_file_limits = text(&proc.join("limits"), 16_384)?
        .lines()
        .find_map(|s| s.strip_prefix("Max open files"))
        .and_then(|s| {
            let mut values = s.split_whitespace();
            Some([values.next()?.parse().ok()?, values.next()?.parse().ok()?])
        })
        .ok_or_else(|| invalid("service open file limits missing"))?;
    let mount = proc.join("root/sys/fs/cgroup");
    let dirs = [
        mount.join("system.slice").join(policy()?.service),
        mount.join("system.slice"),
        mount,
    ];
    let mut cgroup_limits = std::array::from_fn(|_| BTreeMap::new());
    for (limits, dir) in cgroup_limits.iter_mut().zip(&dirs) {
        for name in [
            "cgroup.controllers",
            "cgroup.subtree_control",
            "cpu.max",
            "cpu.weight",
            "cpuset.cpus.effective",
            "cpuset.mems.effective",
            "memory.max",
            "memory.high",
            "memory.swap.max",
            "io.max",
            "io.weight",
            "pids.max",
        ] {
            let path = dir.join(name);
            if path.try_exists()? {
                limits.insert(name.to_owned(), text(&path, 8192)?.trim().to_owned());
            }
        }
    }
    Ok(MeasurementService {
        cpu_affinity,
        cgroup_limits,
        ancestor_inodes: [fs::metadata(&dirs[1])?.ino(), fs::metadata(&dirs[2])?.ino()],
        open_file_limits,
    })
}

fn release_file(release: &Path) -> crate::error::Result<Vec<u8>> {
    let active = fs::canonicalize(policy()?.active_release)?;
    if active != release {
        return Err(invalid("edge calibration release changed"));
    }
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(nix::libc::O_NOFOLLOW | nix::libc::O_NONBLOCK)
        .open(release.join(policy()?.calibration_relative))?;
    let meta = file.metadata()?;
    if !meta.is_file()
        || meta.uid() != 0
        || meta.mode() & 0o222 != 0
        || meta.len() == 0
        || meta.len() > 1 << 20
    {
        return Err(invalid("untrusted released edge calibration"));
    }
    let mut bytes = Vec::new();
    file.take((1 << 20) + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 != meta.len() {
        return Err(invalid("edge calibration file changed"));
    }
    Ok(bytes)
}

impl LinuxStorageCalibration {
    /// Load and validate the current immutable service configuration.
    pub fn load(node: &str) -> crate::error::Result<Self> {
        let expected = (policy()?.calibration_digest)()
            .ok_or_else(|| invalid("missing calibrated edge service selection"))?;
        let exe = fs::read_link("/proc/self/exe")?;
        let release = exe
            .parent()
            .and_then(Path::parent)
            .ok_or_else(|| invalid("missing edge generation"))?
            .to_owned();
        let bytes = release_file(&release)?;
        let configuration_sha256 = format!("{:x}", Sha256::digest(&bytes));
        if expected != configuration_sha256 {
            return Err(invalid(
                "edge calibration differs from its selected service configuration",
            ));
        }
        let instant = Instant::now();
        let now = now_ns()?;
        let (selected, timing, valid_until_unix_ns) =
            (policy()?.measurement)(&bytes, node, now).map_err(invalid)?;
        if selected.profile_sha256 != policy()?.profile_sha256
            || selected.measured_through_unix_ns > now
            || valid_until_unix_ns <= now
            || selected.measured_through_unix_ns == 0
            || timing.clean_floor_us == 0
            || timing.epoch_us < timing.clean_floor_us
            || timing.commit_max_delay_us < timing.clean_floor_us
            || timing.durability_max_delay_us < timing.commit_max_delay_us
            || timing.durability_max_delay_us > 100_000
        {
            return Err(invalid("invalid measured storage timing or identity"));
        }
        if observe_calibration_service(Path::new("/proc/self"))? != selected.service {
            return Err(invalid(
                "edge service environment differs from the device exercise",
            ));
        }
        let valid_until = instant
            .checked_add(Duration::from_nanos(valid_until_unix_ns - now))
            .ok_or_else(|| invalid("calibration lifetime exceeds monotonic clock"))?;
        let value = Self {
            applied: AppliedCalibration {
                configuration_sha256,
                timing,
                valid_until_unix_ns,
            },
            selected,
            node: node.to_owned(),
            release,
            valid_until,
        };
        value.require_write_runway(Duration::from_secs(30))?;
        Ok(value)
    }

    pub(crate) fn validity_end(&self) -> Instant {
        self.valid_until
    }

    pub(crate) fn require_write_runway(&self, reserve: Duration) -> crate::error::Result<()> {
        let now = now_ns()?;
        let required = reserve.max(Duration::from_micros(
            self.applied.timing.durability_max_delay_us,
        ));
        if now < self.selected.measured_through_unix_ns
            || self.applied.valid_until_unix_ns.saturating_sub(now)
                <= required.as_nanos().try_into().unwrap_or(u64::MAX)
            || self.valid_until.saturating_duration_since(Instant::now()) <= required
        {
            return Err(invalid("edge storage calibration renewal is due"));
        }
        Ok(())
    }

    pub(crate) fn matches_partition(
        &self,
        mount: &crate::storage::StorageMount,
        node: &str,
    ) -> bool {
        self.node == node && self.selected.matches_mount(mount)
    }

    pub(crate) fn verify_mount(
        &self,
        root: &Path,
        profile: &StorageProfile,
    ) -> crate::error::Result<()> {
        self.require_write_runway(Duration::ZERO)?;
        let mount = observe(root, profile)?;
        if !self.selected.matches_mount(&mount) {
            return Err(invalid(
                "capture mount differs from the measured storage device",
            ));
        }
        Ok(())
    }

    /// Recheck on the cold lane before the next scheduled check would pass the measurement horizon.
    pub fn recheck(
        &self,
        root: &Path,
        profile: &StorageProfile,
        reserve: Duration,
    ) -> crate::error::Result<()> {
        self.require_write_runway(reserve)?;
        if format!("{:x}", Sha256::digest(release_file(&self.release)?))
            != self.applied.configuration_sha256
            || observe_calibration_service(Path::new("/proc/self"))? != self.selected.service
        {
            return Err(invalid("edge calibration or service resources changed"));
        }
        self.verify_mount(root, profile)
    }
}

// No service can load this fixture. Its identity, timings and unused
// measurements are deliberately ineligible for a calibration receipt.
#[cfg(all(feature = "failpoints", debug_assertions))]
impl LinuxStorageCalibration {
    pub(crate) fn for_queue_fault_test(
        mount: &crate::storage::StorageMount,
        timing: crate::storage::BarrierTiming,
    ) -> crate::error::Result<Self> {
        let now = now_ns()?;
        let lifetime = Duration::from_secs(30);
        let selected = DeviceMeasurement {
            profile_sha256: mount.profile_file_sha256.clone(),
            boot_id: mount.boot_id.clone(),
            filesystem_uuid: mount.filesystem_uuid.clone(),
            filesystem_device: mount.filesystem_device,
            disk_device: mount.disk_device,
            disk_sequence: mount.disk_sequence,
            measured_through_unix_ns: now,
            service: MeasurementService {
                cpu_affinity: Vec::new(),
                cgroup_limits: Default::default(),
                ancestor_inodes: [0; 2],
                open_file_limits: [0; 2],
            },
        };
        Ok(Self {
            applied: AppliedCalibration {
                configuration_sha256: String::new(),
                timing,
                valid_until_unix_ns: now + lifetime.as_nanos() as u64,
            },
            selected,
            node: "node-a".into(),
            release: PathBuf::new(),
            valid_until: Instant::now() + lifetime,
        })
    }
}
