//! Evidence from the running capture service and its matched guest disk.

use super::{parse_linux_mountinfo_text, StorageProfile};
use crate::error::{DcqError, Result};
use crate::storage::{
    policy, ColdDiskFlushCapabilities, ColdStorageFacts, DiskFlushEvidence, StorageMount,
};
use crate::LinuxStorageQueue;
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;
use std::fs::{self, File, OpenOptions};
use std::io::Read;
use std::os::unix::fs::{FileTypeExt, MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

#[path = "shared_root/calibration.rs"]
mod calibration;
pub use calibration::{observe_calibration_service, LinuxStorageCalibration};

fn invalid(reason: &'static str) -> DcqError {
    DcqError::FailClosed(reason)
}

fn bounded(path: &Path, max: usize) -> Result<Vec<u8>> {
    let mut bytes = Vec::new();
    File::open(path)?
        .take((max + 1) as u64)
        .read_to_end(&mut bytes)?;
    if bytes.len() > max {
        return Err(invalid("storage observation exceeds its size bound"));
    }
    Ok(bytes)
}

fn attribute(path: &Path) -> Result<Option<bool>> {
    match fs::read_to_string(path) {
        Ok(s) => match s.trim() {
            "0" => Ok(Some(false)),
            "1" => Ok(Some(true)),
            _ => Err(invalid("malformed storage queue attribute")),
        },
        Err(e) if e.raw_os_error() == Some(nix::libc::ENOENT) => Ok(None),
        Err(e) => Err(e.into()),
    }
}

pub(super) fn kernel_flush(
    cache: &str,
    fua: Option<bool>,
    flush: Option<bool>,
) -> Result<Option<DiskFlushEvidence>> {
    if !matches!(cache, "write back" | "write through") || fua.is_none() && flush.is_none() {
        return Err(invalid("storage queue cache or flush status is unknown"));
    }
    if flush == Some(true) {
        return Ok(Some(DiskFlushEvidence::KernelFlush));
    }
    if fua == Some(true) {
        return Ok(Some(DiskFlushEvidence::KernelFua));
    }
    if cache == "write through" {
        return Ok(Some(DiskFlushEvidence::WriteThrough));
    }
    if fua == Some(false) && flush.is_none() {
        return Ok(None);
    }
    Err(invalid("storage queue cannot flush write-back cache"))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct GuestIdentity {
    boot_id: String,
    filesystem_device: u64,
    filesystem_uuid: String,
    disk_device: u64,
    disk_sequence: u64,
    disk_sysfs: PathBuf,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct GuestFlush {
    schema: String,
    invocation: String,
    profile_sha256: String,
    identity: GuestIdentity,
    result: Completion,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Completion {
    command: String,
    ioctl_return: i32,
    data_bytes: u32,
    status: std::collections::BTreeMap<String, i32>,
}

fn trusted_receipt(service_root: &Path, invocation: &str) -> Result<Vec<u8>> {
    let mut dir = service_root.to_path_buf();
    for relative in ["", "run", policy()?.receipt_dir] {
        let attrs = if relative.is_empty() {
            fs::metadata(&dir)?
        } else {
            dir.push(relative);
            fs::symlink_metadata(&dir)?
        };
        if !attrs.is_dir() || attrs.uid() != 0 || attrs.mode() & 0o022 != 0 {
            return Err(invalid("untrusted guest flush receipt parent"));
        }
    }
    let file = dir.join(format!("{invocation}.json"));
    let input = OpenOptions::new()
        .read(true)
        .custom_flags(nix::libc::O_NOFOLLOW | nix::libc::O_NONBLOCK)
        .open(file)?;
    let meta = input.metadata()?;
    if !meta.is_file() || meta.uid() != 0 || meta.mode() & 0o022 != 0 || meta.len() > 16384 {
        return Err(invalid("untrusted guest flush receipt"));
    }
    let mut bytes = Vec::new();
    input.take(16385).read_to_end(&mut bytes)?;
    if bytes.len() as u64 != meta.len() {
        return Err(invalid("guest flush receipt changed"));
    }
    Ok(bytes)
}

fn validate_receipt(
    bytes: &[u8],
    invocation: &str,
    profile: &str,
    disk: &Path,
    observed: &GuestIdentity,
) -> Result<()> {
    let receipt: GuestFlush =
        serde_json::from_slice(bytes).map_err(|_| invalid("invalid guest flush receipt"))?;
    let id = receipt.identity;
    let result = receipt.result;
    let fields = [
        "status",
        "masked_status",
        "msg_status",
        "sb_len_wr",
        "host_status",
        "driver_status",
        "resid",
        "info",
    ];
    if receipt.schema != policy()?.receipt_schema
        || receipt.invocation != invocation
        || receipt.profile_sha256 != profile
        || id.boot_id != observed.boot_id
        || id.filesystem_device != observed.filesystem_device
        || id.filesystem_uuid != observed.filesystem_uuid
        || id.disk_device != observed.disk_device
        || id.disk_sequence != observed.disk_sequence
        || id.disk_sysfs != observed.disk_sysfs
        || id.disk_sysfs != disk
        || result.command != "35000000000000000000"
        || result.ioctl_return != 0
        || result.data_bytes != 0
        || result.status.len() != fields.len()
        || fields.iter().any(|k| result.status.get(*k) != Some(&0))
    {
        return Err(invalid(
            "guest flush did not verify the selected service and disk",
        ));
    }
    Ok(())
}

fn filesystem_uuid(dev: u64) -> Result<String> {
    let mut id = None;
    for (i, link) in fs::read_dir("/dev/disk/by-uuid")?.enumerate() {
        if i >= 256 {
            return Err(invalid("excess filesystem identifiers"));
        }
        let link = link?;
        let meta = fs::metadata(link.path())?;
        if meta.file_type().is_block_device() && meta.rdev() == dev {
            let s = link
                .file_name()
                .into_string()
                .map_err(|_| invalid("invalid filesystem UUID"))?;
            if s.len() != 36
                || !s.bytes().enumerate().all(|(i, c)| {
                    if matches!(i, 8 | 13 | 18 | 23) {
                        c == b'-'
                    } else {
                        c.is_ascii_hexdigit()
                    }
                })
                || id.is_some()
            {
                return Err(invalid("ambiguous filesystem UUID"));
            }
            id = Some(s.to_ascii_lowercase());
        }
    }
    id.ok_or_else(|| invalid("missing filesystem UUID"))
}

/// Observe the registered partition before the edge starts polling its venue.
pub(crate) fn observe(path: &Path, profile: &StorageProfile) -> Result<StorageMount> {
    if profile.cert_profile_id != policy()?.profile_id
        || profile.cert_version.as_deref() != Some("v23")
    {
        return Err(invalid("unsupported shared-root evidence profile"));
    }
    let packaged = Path::new(policy()?.active_release).join(policy()?.profile_relative);
    let bytes = bounded(&packaged, 1048576)?;
    let list = super::parse_storage_profiles(
        std::str::from_utf8(&bytes).map_err(|_| invalid("invalid storage profile encoding"))?,
    )?;
    if list
        .profiles
        .iter()
        .filter(|p| p.cert_profile_id == profile.cert_profile_id)
        .count()
        != 1
        || !list.profiles.iter().any(|p| p == profile)
    {
        return Err(invalid(
            "selected profile differs from the installed release",
        ));
    }
    let profile_file_sha256 = format!("{:x}", Sha256::digest(&bytes));
    if profile_file_sha256 != policy()?.profile_sha256 {
        return Err(invalid("installed profile digest mismatch"));
    }
    let directory = File::open(path)?;
    let mount_id = directory_mount_id(&directory)?;
    observe_process_mount(
        Path::new("/proc/self"),
        path,
        directory.metadata()?.dev(),
        mount_id,
        &profile_file_sha256,
        std::env::var("INVOCATION_ID").ok().as_deref(),
    )
}

fn directory_mount_id(directory: &File) -> Result<u64> {
    use std::os::fd::AsRawFd;
    let id = bounded(
        &Path::new("/proc/self/fdinfo").join(directory.as_raw_fd().to_string()),
        16384,
    )?;
    std::str::from_utf8(&id)
        .ok()
        .and_then(|fields| {
            fields.lines().find_map(|line| {
                line.strip_prefix("mnt_id:")
                    .and_then(|value| value.trim().parse().ok())
            })
        })
        .ok_or_else(|| invalid("registered partition descriptor has no mount ID"))
}

/// Inspect the host filesystem before the edge service starts.
pub fn observe_cold_storage(path: &Path, profile_sha256: &str) -> Result<ColdStorageFacts> {
    let directory = File::open(path)?;
    let process = Path::new("/proc/self");
    let mount = observe_mount(
        process,
        path,
        directory.metadata()?.dev(),
        directory_mount_id(&directory)?,
        profile_sha256,
        |capabilities, _identity| Ok(capabilities),
    )?;
    let raw = bounded(Path::new("/etc/os-release"), 65536)?;
    let os = std::str::from_utf8(&raw).map_err(|_| invalid("invalid os-release encoding"))?;
    let field = |name: &str| -> Result<String> {
        let mut values = os
            .lines()
            .filter_map(|line| line.split_once('='))
            .filter(|(key, _)| *key == name);
        let (_, value) = values
            .next()
            .ok_or_else(|| invalid("missing os-release field"))?;
        if values.next().is_some() {
            return Err(invalid("duplicate os-release field"));
        }
        Ok(value
            .strip_prefix('"')
            .and_then(|v| v.strip_suffix('"'))
            .unwrap_or(value)
            .to_owned())
    };
    Ok(ColdStorageFacts {
        observed_directory: path.to_path_buf(),
        os_id: field("ID")?,
        os_version_id: field("VERSION_ID")?,
        hardware_crc32c: crate::crc32c_hardware_available(),
        root_filesystem_device: fs::metadata("/")?.dev(),
        mount,
    })
}

/// Read the current mount, queue and flush evidence for an opened directory in a selected process.
pub fn observe_process_mount(
    process: &Path,
    directory: &Path,
    filesystem_device: u64,
    mount_id: u64,
    profile_sha256: &str,
    invocation: Option<&str>,
) -> Result<StorageMount> {
    observe_mount(
        process,
        directory,
        filesystem_device,
        mount_id,
        profile_sha256,
        |caps, identity| {
            if let Some(flush) = kernel_flush(&caps.write_cache, caps.fua, caps.flush)? {
                return Ok(flush);
            }
            let inv = invocation.ok_or_else(|| invalid("missing service invocation"))?;
            if inv.len() != 32
                || !inv.bytes().all(|c| c.is_ascii_hexdigit())
                || !caps.supports_guest_flush()
            {
                return Err(invalid("unsupported guest flush source"));
            }
            let raw = trusted_receipt(&process.join("root"), inv)?;
            validate_receipt(&raw, inv, profile_sha256, &identity.disk_sysfs, identity)?;
            Ok(DiskFlushEvidence::GuestSynchronizeCache {
                receipt_sha256: format!("{:x}", Sha256::digest(&raw)),
            })
        },
    )
}

fn observe_mount<E>(
    process: &Path,
    directory: &Path,
    filesystem_device: u64,
    mount_id: u64,
    profile_sha256: &str,
    evidence: impl FnOnce(ColdDiskFlushCapabilities, &GuestIdentity) -> Result<E>,
) -> Result<StorageMount<E>> {
    let service_root = process.join("root");
    let namespace_inode = fs::metadata(process.join("ns/mnt"))?.ino();
    let bytes = bounded(&process.join("mountinfo"), 4 * 1024 * 1024)?;
    let mounts = parse_linux_mountinfo_text(
        std::str::from_utf8(&bytes).map_err(|_| invalid("invalid service mountinfo encoding"))?,
    )?;
    let mount = mounts
        .iter()
        .find(|mount| mount.id == mount_id && directory.starts_with(&mount.mount_point))
        .ok_or_else(|| invalid("selected process does not expose the descriptor mount"))?;
    let number = format!(
        "{}:{}",
        nix::sys::stat::major(filesystem_device),
        nix::sys::stat::minor(filesystem_device)
    );
    let source_path = Path::new(&mount.source)
        .strip_prefix("/")
        .map_err(|_| invalid("service mount source has no absolute device path"))?;
    let source = fs::metadata(service_root.join(source_path))?;
    if mount.fs_type != "ext4"
        || !source.file_type().is_block_device()
        || source.rdev() != filesystem_device
        || mount.device_pair != number
    {
        return Err(invalid(
            "service partition does not use the selected ext4 device",
        ));
    }
    let partition = fs::canonicalize(Path::new("/sys/dev/block").join(number))?;
    let name = partition
        .file_name()
        .ok_or_else(|| invalid("partition has no sysfs name"))?;
    let effective = bounded(
        &Path::new("/proc/fs/ext4").join(name).join("options"),
        32768,
    )?;
    let mut options: BTreeSet<_> = mount
        .mount_options
        .union(&mount.super_options)
        .cloned()
        .collect();
    let kernel =
        std::str::from_utf8(&effective).map_err(|_| invalid("invalid effective ext4 options"))?;
    options.extend(
        kernel
            .lines()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned),
    );
    if !["rw", "data=ordered", "min_batch_time=0"]
        .iter()
        .all(|s| options.contains(*s))
        || options.iter().any(|s| {
            matches!(s.as_str(), "ro" | "discard" | "nobarrier" | "barrier=0")
                || s.starts_with("data=") && s != "data=ordered"
                || s.starts_with("min_batch_time=") && s != "min_batch_time=0"
        })
    {
        return Err(invalid(
            "service ext4 mount does not satisfy the shared-root profile",
        ));
    }
    let queue = LinuxStorageQueue::for_device(filesystem_device)?;
    if filesystem_device == queue.device {
        return Err(invalid("the shared root must use a disk partition"));
    }
    let disk = fs::canonicalize(queue.sysfs_path())?;
    let disk_sequence = fs::read_to_string(disk.join("diskseq"))?
        .trim()
        .parse::<u64>()
        .map_err(|_| invalid("invalid disk incarnation"))?;
    if disk_sequence == 0 {
        return Err(invalid("missing disk incarnation"));
    }
    let boot_id = fs::read_to_string("/proc/sys/kernel/random/boot_id")?
        .trim()
        .to_owned();
    let filesystem_uuid = filesystem_uuid(filesystem_device)?;
    let identity = GuestIdentity {
        boot_id: boot_id.clone(),
        filesystem_device,
        filesystem_uuid: filesystem_uuid.clone(),
        disk_device: queue.device,
        disk_sequence,
        disk_sysfs: disk.clone(),
    };
    let write_cache = fs::read_to_string(disk.join("queue/write_cache"))?
        .trim()
        .to_owned();
    let fua = attribute(&disk.join("queue/fua"))?;
    let flush = attribute(&disk.join("queue/flush"))?;
    let scsi_device = if kernel_flush(&write_cache, fua, flush)?.is_none() {
        let driver = fs::canonicalize(disk.join("device/driver"))?;
        Some([
            fs::read_to_string(disk.join("device/vendor"))?
                .trim()
                .to_owned(),
            fs::read_to_string(disk.join("device/model"))?
                .trim()
                .to_owned(),
            driver
                .file_name()
                .and_then(|s| s.to_str())
                .ok_or_else(|| invalid("invalid guest disk driver"))?
                .to_owned(),
        ])
    } else {
        None
    };
    let flush = evidence(
        ColdDiskFlushCapabilities {
            virtio_scsi: scsi_device.is_some()
                && disk.ancestors().any(|p| {
                    p.file_name()
                        .and_then(|n| n.to_str())
                        .and_then(|n| n.strip_prefix("virtio"))
                        .is_some_and(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()))
                }),
            write_cache,
            fua,
            flush,
            scsi_device,
        },
        &identity,
    )?;
    Ok(StorageMount {
        profile_id: policy()?.profile_id.to_owned(),
        profile_file_sha256: profile_sha256.to_owned(),
        boot_id,
        namespace_inode,
        mount_id: mount.id,
        filesystem: mount.fs_type.clone(),
        filesystem_device,
        filesystem_uuid,
        options: options.into_iter().collect(),
        disk_device: queue.device,
        disk_sequence,
        flush,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn only_missing_flush_with_explicit_zero_fua_accepts_a_writeback_guest_receipt() {
        assert_eq!(kernel_flush("write back", Some(false), None).unwrap(), None);
        assert_eq!(
            kernel_flush("write back", Some(false), Some(true)).unwrap(),
            Some(DiskFlushEvidence::KernelFlush)
        );
        for (fua, flush) in [
            (None, None),
            (None, Some(false)),
            (Some(false), Some(false)),
        ] {
            assert!(kernel_flush("write back", fua, flush).is_err());
        }
        assert!(kernel_flush("unknown", Some(false), None).is_err());
        let tmp = tempfile::tempdir().unwrap();
        let file = tmp.path().join("flush");
        assert_eq!(attribute(&file).unwrap(), None);
        fs::write(&file, "unavailable").unwrap();
        assert!(attribute(&file).is_err());
        assert!(attribute(tmp.path()).is_err());
    }
}
