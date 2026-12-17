//! Linux block queue identity for durability coordination and storage observations.

use nix::sys::stat::{major, makedev, minor};
use std::fs;
use std::io;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

/// Backing block queue observed from inside the caller's mount namespace.
#[derive(Debug, Clone, Eq, PartialEq)]
pub struct LinuxStorageQueue {
    /// Kernel block device name of the whole disk.
    pub name: String,
    /// Major/minor of the physical queue encoded as a Linux device number.
    pub device: u64,
}

impl LinuxStorageQueue {
    /// Resolve the queue of an existing root in the current mount namespace.
    pub fn for_path(path: &Path) -> io::Result<Self> {
        Self::for_device(fs::metadata(path)?.dev())
    }

    /// Resolve the queue for an already opened file's filesystem device.
    pub fn for_device(device: u64) -> io::Result<Self> {
        Self::resolve(Path::new("/sys"), device)
    }

    fn resolve(sysfs: &Path, device: u64) -> io::Result<Self> {
        let number = format!("{}:{}", major(device), minor(device));
        let link = sysfs.join("dev/block").join(&number);
        let target = fs::read_link(&link)?;
        if fs::read_to_string(link.join("dev"))?.trim() != number {
            return Err(ambiguous());
        }
        let (queue, name_path) = if link.join("partition").try_exists()? {
            (link.join(".."), target.parent().ok_or_else(ambiguous)?)
        } else {
            (link.clone(), target.as_path())
        };
        let name = name_path
            .file_name()
            .and_then(|s| s.to_str())
            .ok_or_else(ambiguous)?;
        let exported = sysfs.join("block").join(name);
        let actual = fs::metadata(&queue)?;
        let known = fs::metadata(&exported)?;
        if (actual.dev(), actual.ino()) != (known.dev(), known.ino())
            || !known.is_dir()
            || !fs::metadata(exported.join("queue"))?.is_dir()
            || fs::read_dir(exported.join("slaves"))?
                .next()
                .transpose()?
                .is_some()
        {
            return Err(ambiguous());
        }
        let identity = fs::read_to_string(exported.join("dev"))?;
        let (maj, min) = identity.trim().split_once(':').ok_or_else(ambiguous)?;
        let maj: u32 = maj.parse().map_err(|_| ambiguous())?;
        let min: u32 = min.parse().map_err(|_| ambiguous())?;
        let queue_device = makedev(maj.into(), min.into());
        if major(queue_device) != u64::from(maj) || minor(queue_device) != u64::from(min) {
            return Err(ambiguous());
        }
        Ok(Self {
            name: name.to_owned(),
            device: queue_device,
        })
    }

    /// Device attributes from the queue that supplied the identity.
    pub fn sysfs_path(&self) -> PathBuf {
        Path::new("/sys/block").join(&self.name)
    }
}

fn ambiguous() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "ambiguous Linux block queue")
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;

    #[test]
    fn partitions_share_the_verified_disk_queue_and_stacked_devices_reject() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path();
        fs::create_dir_all(root.join("dev/block")).unwrap();
        fs::create_dir(root.join("block")).unwrap();
        for (name, minor_number) in [("sda", 0), ("sdb", 16)] {
            let disk = root.join("devices").join(name);
            for dir in ["queue", "slaves"] {
                fs::create_dir_all(disk.join(dir)).unwrap();
            }
            fs::write(disk.join("dev"), format!("8:{minor_number}")).unwrap();
            symlink(&disk, root.join("block").join(name)).unwrap();
            symlink(&disk, root.join(format!("dev/block/8:{minor_number}"))).unwrap();
            for i in 1..=2 {
                let part = disk.join(format!("{name}{i}"));
                fs::create_dir(&part).unwrap();
                let number = format!("8:{}", minor_number + i);
                fs::write(part.join("dev"), &number).unwrap();
                fs::write(part.join("partition"), i.to_string()).unwrap();
                symlink(part, root.join("dev/block").join(number)).unwrap();
            }
        }
        let first = LinuxStorageQueue::resolve(root, makedev(8, 1)).unwrap();
        assert_eq!(
            first,
            LinuxStorageQueue::resolve(root, makedev(8, 0)).unwrap()
        );
        assert_eq!(
            first,
            LinuxStorageQueue::resolve(root, makedev(8, 2)).unwrap()
        );
        assert_ne!(
            first,
            LinuxStorageQueue::resolve(root, makedev(8, 17)).unwrap()
        );
        fs::write(root.join("block/sda/slaves/other"), "").unwrap();
        assert!(LinuxStorageQueue::resolve(root, makedev(8, 1)).is_err());
        fs::write(root.join("devices/sdb/sdb1/dev"), "8:18").unwrap();
        assert!(LinuxStorageQueue::resolve(root, makedev(8, 17)).is_err());
    }
}
