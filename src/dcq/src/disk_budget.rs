//! Disk-budget and retention headroom helpers.

use std::fs::{File, OpenOptions};
use std::path::{Path, PathBuf};

use crate::error::{DcqError, Result};

/// Inputs for retention headroom computation.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct RetentionHeadroomInput {
    /// Free bytes on storage root.
    pub disk_free_bytes: u64,
    /// Critical free-byte threshold.
    pub disk_budget_critical_free_bytes: u64,
    /// Reserve-file bytes still held.
    pub reserve_file_bytes_if_still_held: u64,
    /// Expected peak ingest bytes/s.
    pub expected_peak_ingest_bytes_per_sec: u64,
    /// Retention target seconds.
    pub retention_target_s: u64,
    /// Retention safety factor.
    pub retention_safety_factor: f64,
}

/// Computed retention headroom.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RetentionHeadroom {
    /// Required bytes for retention target.
    pub retention_required_bytes: u64,
    /// Usable bytes for retention after critical/reserve.
    pub retention_usable_bytes: u64,
    /// Remaining bytes after required retention.
    pub retention_headroom_bytes: u64,
    /// Remaining seconds at expected peak rate.
    pub retention_headroom_seconds: u64,
}

/// Compute retention headroom using the v1 formula.
pub fn compute_retention_headroom(input: RetentionHeadroomInput) -> Result<RetentionHeadroom> {
    if input.retention_safety_factor < 1.0 {
        return Err(DcqError::InvalidFormat(
            "retention_safety_factor",
            "must be >= 1.0",
        ));
    }
    let required = ((input.expected_peak_ingest_bytes_per_sec as f64)
        * (input.retention_target_s as f64)
        * input.retention_safety_factor)
        .ceil() as u64;

    let usable = input
        .disk_free_bytes
        .saturating_sub(input.disk_budget_critical_free_bytes)
        .saturating_sub(input.reserve_file_bytes_if_still_held);
    let headroom_bytes = usable.saturating_sub(required);
    let denom = input.expected_peak_ingest_bytes_per_sec.max(1);
    let headroom_seconds = headroom_bytes / denom;

    Ok(RetentionHeadroom {
        retention_required_bytes: required,
        retention_usable_bytes: usable,
        retention_headroom_bytes: headroom_bytes,
        retention_headroom_seconds: headroom_seconds,
    })
}

/// Disk budget configuration.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DiskBudgetConfig {
    /// Reserve threshold.
    pub disk_budget_reserve_free_bytes: u64,
    /// Critical threshold.
    pub disk_budget_critical_free_bytes: u64,
}

/// Disk budget evaluation status.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DiskBudgetStatus {
    /// Reserve file is currently held.
    pub reserve_held: bool,
    /// Critical free-byte hard stop is required.
    pub hard_stop_required: bool,
}

/// Reserve-file governor.
#[derive(Debug, Clone)]
pub struct ReserveFileGovernor {
    reserve_path: PathBuf,
    reserve_bytes: u64,
    reserve_held: bool,
}

impl ReserveFileGovernor {
    /// Create governor for `<root>/dcq.reserve`.
    pub fn new(root: &Path, reserve_bytes: u64) -> Self {
        Self {
            reserve_path: root.join("dcq.reserve"),
            reserve_bytes,
            reserve_held: false,
        }
    }

    /// Return reserve-file path.
    pub fn reserve_path(&self) -> &Path {
        &self.reserve_path
    }

    /// Return whether reserve file is currently held.
    pub const fn reserve_held(&self) -> bool {
        self.reserve_held
    }

    /// Ensure reserve file exists and is sized.
    pub fn acquire_reserve(&mut self) -> Result<()> {
        if self.reserve_held {
            return Ok(());
        }
        let parent = self
            .reserve_path
            .parent()
            .ok_or(DcqError::FailClosed("reserve file has no parent directory"))?;
        std::fs::create_dir_all(parent)?;
        validate_replaceable_reserve(&self.reserve_path)?;
        let file = OpenOptions::new()
            .create(true)
            .truncate(true)
            .read(true)
            .write(true)
            .open(&self.reserve_path)?;
        if let Err(error) = preallocate_reserve(&file, self.reserve_bytes) {
            drop(file);
            let _ = std::fs::remove_file(&self.reserve_path);
            return Err(error);
        }
        crate::sync_storage_metadata(&file, &self.reserve_path, true)?;
        sync_parent_directory(parent)?;
        self.reserve_held = true;
        Ok(())
    }

    /// Release reserve file.
    pub fn release_reserve(&mut self) -> Result<()> {
        match std::fs::symlink_metadata(&self.reserve_path) {
            Ok(metadata) => {
                if !is_safe_reserve_file(&metadata) {
                    return Err(DcqError::FailClosed(
                        "reserve path is not a safe regular file",
                    ));
                }
                std::fs::remove_file(&self.reserve_path)?;
                if let Some(parent) = self.reserve_path.parent() {
                    sync_parent_directory(parent)?;
                }
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(error.into()),
        }
        self.reserve_held = false;
        Ok(())
    }

    /// Evaluate reserve/critical thresholds.
    pub fn evaluate(
        &mut self,
        free_bytes: u64,
        config: DiskBudgetConfig,
    ) -> Result<DiskBudgetStatus> {
        let recreate_threshold = config
            .disk_budget_reserve_free_bytes
            .saturating_add(config.disk_budget_critical_free_bytes);
        if free_bytes < config.disk_budget_reserve_free_bytes {
            self.release_reserve()?;
        } else if !self.reserve_held && free_bytes > recreate_threshold {
            self.acquire_reserve()?;
        } else if !self.reserve_held {
            // A restarted governor has no in-memory claim over a prior file.
            // Release it in the hysteresis band; recreation remains gated on
            // the full reserve-plus-critical threshold.
            self.release_reserve()?;
        }

        Ok(DiskBudgetStatus {
            reserve_held: self.reserve_held,
            hard_stop_required: free_bytes <= config.disk_budget_critical_free_bytes,
        })
    }
}

fn validate_replaceable_reserve(path: &Path) -> Result<()> {
    match std::fs::symlink_metadata(path) {
        Ok(metadata) if is_safe_reserve_file(&metadata) => Ok(()),
        Ok(_) => Err(DcqError::FailClosed(
            "reserve path is not a safe regular file",
        )),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error.into()),
    }
}

fn is_safe_reserve_file(metadata: &std::fs::Metadata) -> bool {
    if !metadata.is_file() || metadata.file_type().is_symlink() {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;

        if metadata.nlink() != 1 {
            return false;
        }
    }
    true
}

fn preallocate_reserve(file: &File, reserve_bytes: u64) -> Result<()> {
    #[cfg(target_os = "linux")]
    {
        crate::barrier::allocate_with_retention_floor(file, reserve_bytes, None, false, || {
            preallocate_reserve_on_disk(file, reserve_bytes)
        })
    }
    #[cfg(not(target_os = "linux"))]
    {
        preallocate_reserve_on_disk(file, reserve_bytes)
    }
}

fn preallocate_reserve_on_disk(file: &File, reserve_bytes: u64) -> Result<()> {
    if reserve_bytes == 0 {
        return Err(DcqError::InvalidFormat(
            "disk_budget_reserve_free_bytes",
            "must be greater than zero",
        ));
    }

    #[cfg(windows)]
    {
        crate::windows_fs::preallocate_file(file, reserve_bytes)
    }

    #[cfg(unix)]
    {
        use std::os::fd::AsRawFd;
        use std::os::unix::fs::MetadataExt;

        let length = i64::try_from(reserve_bytes).map_err(|_| {
            DcqError::InvalidFormat("disk_budget_reserve_free_bytes", "must fit i64")
        })?;
        nix::fcntl::fallocate(
            file.as_raw_fd(),
            nix::fcntl::FallocateFlags::empty(),
            0,
            length,
        )
        .map_err(|error| {
            crate::error::storage_allocation_error(
                std::io::Error::from_raw_os_error(error as i32),
                "reserve file physical allocation failed",
            )
        })?;
        let metadata = file.metadata()?;
        if metadata.len() != reserve_bytes || metadata.blocks().saturating_mul(512) < reserve_bytes
        {
            return Err(DcqError::HardStop(
                "reserve file is not fully physically allocated",
            ));
        }
        Ok(())
    }

    #[cfg(not(any(unix, windows)))]
    {
        let _ = file;
        Err(DcqError::HardStop(
            "reserve file preallocation is unsupported on this platform",
        ))
    }
}

fn sync_parent_directory(path: &Path) -> Result<()> {
    #[cfg(unix)]
    {
        crate::sync_storage_metadata(&File::open(path)?, path, true)?;
        Ok(())
    }

    #[cfg(windows)]
    {
        crate::windows_fs::sync_directory(path)
    }

    #[cfg(not(any(unix, windows)))]
    {
        let _ = path;
        Err(DcqError::HardStop(
            "reserve directory synchronization is unsupported on this platform",
        ))
    }
}
