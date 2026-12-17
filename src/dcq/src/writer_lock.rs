//! Partition-level single-writer lock.

use std::fs::{File, OpenOptions};
use std::path::{Path, PathBuf};

use fs2::FileExt;

#[cfg(target_os = "linux")]
pub(crate) mod activation;
#[cfg(target_os = "linux")]
pub(crate) mod raw_stop;

use crate::error::{DcqError, Result};

/// Advisory exclusive lock holder for one partition.
#[derive(Debug)]
pub struct PartitionWriterLock {
    file: File,
    path: PathBuf,
}

impl PartitionWriterLock {
    /// Acquire exclusive advisory lock at `<partition_dir>/.writer.lock`.
    pub fn acquire(partition_dir: &Path) -> Result<Self> {
        std::fs::create_dir_all(partition_dir)?;
        let path = partition_dir.join(".writer.lock");
        let file = OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(false)
            .open(&path)?;
        file.try_lock_exclusive().map_err(|_| {
            DcqError::HardStop("partition writer lock acquisition failed (already held)")
        })?;
        Ok(Self { file, path })
    }

    /// Acquire only an already-created partition lock without creating either
    /// the partition directory or its lock file. Deployment inspection uses
    /// this path so a stale signed path cannot manufacture retained state.
    #[cfg(target_os = "linux")]
    pub fn acquire_existing(partition_dir: &Path) -> Result<Self> {
        use std::os::unix::fs::{MetadataExt as _, OpenOptionsExt as _};

        let parent = std::fs::symlink_metadata(partition_dir)?;
        if !parent.is_dir() || parent.file_type().is_symlink() {
            return Err(DcqError::HardStop(
                "existing partition writer lock parent is unsafe",
            ));
        }
        let path = partition_dir.join(".writer.lock");
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .custom_flags(nix::libc::O_NOFOLLOW | nix::libc::O_NONBLOCK)
            .open(&path)?;
        let observed = std::fs::symlink_metadata(&path)?;
        let held = file.metadata()?;
        if !observed.is_file()
            || observed.file_type().is_symlink()
            || held.nlink() != 1
            || held.dev() != parent.dev()
            || (observed.dev(), observed.ino()) != (held.dev(), held.ino())
        {
            return Err(DcqError::HardStop(
                "existing partition writer lock identity is unsafe",
            ));
        }
        file.try_lock_exclusive().map_err(|_| {
            DcqError::HardStop("partition writer lock acquisition failed (already held)")
        })?;
        let lock = Self { file, path };
        lock.verify_partition(partition_dir)?;
        Ok(lock)
    }

    /// Verify that the directory still names the locked inode.
    #[cfg(target_os = "linux")]
    pub(crate) fn verify_partition(&self, directory: &Path) -> Result<()> {
        use std::os::unix::fs::MetadataExt as _;
        let parent = std::fs::symlink_metadata(directory)?;
        let observed = std::fs::symlink_metadata(directory.join(".writer.lock"))?;
        let held = self.file.metadata()?;
        if !parent.is_dir()
            || parent.file_type().is_symlink()
            || !observed.is_file()
            || observed.file_type().is_symlink()
            || held.nlink() != 1
            || held.dev() != parent.dev()
            || (observed.dev(), observed.ino()) != (held.dev(), held.ino())
        {
            return Err(DcqError::HardStop("partition writer lock identity changed"));
        }
        Ok(())
    }

    /// Lock file path.
    pub fn path(&self) -> &Path {
        &self.path
    }
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;

    #[test]
    fn existing_acquisition_never_creates_or_follows_partition_state() {
        use std::os::unix::fs::symlink;

        let root = tempfile::tempdir().unwrap();
        let missing = root.path().join("missing");
        assert!(PartitionWriterLock::acquire_existing(&missing).is_err());
        assert!(!missing.exists());

        let partition = root.path().join("partition");
        let created = PartitionWriterLock::acquire(&partition).unwrap();
        drop(created);
        assert!(PartitionWriterLock::acquire_existing(&partition).is_ok());

        let alias = root.path().join("alias");
        symlink(&partition, &alias).unwrap();
        assert!(PartitionWriterLock::acquire_existing(&alias).is_err());
    }
}

impl Drop for PartitionWriterLock {
    fn drop(&mut self) {
        let _ = fs2::FileExt::unlock(&self.file);
    }
}
