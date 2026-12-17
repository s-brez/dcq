#![cfg(windows)]
#![allow(unsafe_code)]

//! Windows directory-handle durability and identity helpers.

use std::fs::{File, OpenOptions};
use std::mem::size_of;
use std::os::windows::fs::OpenOptionsExt;
use std::os::windows::io::AsRawHandle;
use std::path::Path;

use windows_sys::Win32::Foundation::HANDLE;
use windows_sys::Win32::Storage::FileSystem::{
    FileAllocationInfo, FlushFileBuffers, GetFileInformationByHandle, GetFinalPathNameByHandleW,
    SetEndOfFile, SetFileInformationByHandle, SetFilePointerEx, BY_HANDLE_FILE_INFORMATION,
    FILE_ALLOCATION_INFO, FILE_ATTRIBUTE_REPARSE_POINT, FILE_BEGIN, FILE_FLAG_BACKUP_SEMANTICS,
    VOLUME_NAME_DOS,
};
use windows_sys::Win32::System::Memory::{
    CreateFileMappingW, FlushViewOfFile, MapViewOfFile, UnmapViewOfFile, FILE_MAP_WRITE,
    PAGE_READWRITE,
};

use crate::error::{DcqError, Result};

const MAX_FINAL_PATH_UTF16: usize = 32 * 1024;

/// Exclude cold segment mutations without locking bytes read by inventory scans.
pub(crate) fn lock_segment_mutation(file: &File, wait: bool) -> Result<bool> {
    use windows_sys::Win32::Foundation::ERROR_LOCK_VIOLATION;
    use windows_sys::Win32::Storage::FileSystem::{
        LockFileEx, LOCKFILE_EXCLUSIVE_LOCK, LOCKFILE_FAIL_IMMEDIATELY,
    };
    use windows_sys::Win32::System::IO::{OVERLAPPED, OVERLAPPED_0, OVERLAPPED_0_0};

    // Windows byte locks also exclude ordinary reads through other handles.
    // This byte lies beyond every supported segment (capacity must fit i64).
    // LockFileEx permits ranges beyond EOF and does not extend the file.
    let mut overlapped = OVERLAPPED {
        Internal: 0,
        InternalHigh: 0,
        Anonymous: OVERLAPPED_0 {
            Anonymous: OVERLAPPED_0_0 {
                Offset: u32::MAX,
                OffsetHigh: i32::MAX as u32,
            },
        },
        hEvent: std::ptr::null_mut(),
    };
    let flags = LOCKFILE_EXCLUSIVE_LOCK | if wait { 0 } else { LOCKFILE_FAIL_IMMEDIATELY };
    // SAFETY: The file is a live synchronous handle. The initialized OVERLAPPED
    // remains valid until this synchronous call returns. Closing the file releases
    // the lock on every return and unwind path (UI-008).
    let locked = unsafe {
        LockFileEx(
            file.as_raw_handle() as HANDLE,
            flags,
            0,
            1,
            0,
            &mut overlapped,
        )
    };
    if locked != 0 {
        return Ok(true);
    }
    let error = std::io::Error::last_os_error();
    if !wait && error.raw_os_error() == Some(ERROR_LOCK_VIOLATION as i32) {
        return Ok(false);
    }
    Err(error.into())
}

/// Handle-derived identity for one directory.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct DirectoryIdentity {
    /// Canonical final path (`GetFinalPathNameByHandleW`) normalized to lower-case.
    pub final_path_lower: String,
    /// Backing volume serial number.
    pub volume_serial: u32,
    /// Stable file index tuple packed as `high<<32 | low`.
    pub file_index: u64,
}

/// Flush a directory handle for namespace durability.
pub(crate) fn sync_directory(path: &Path) -> Result<()> {
    // FlushFileBuffers requires GENERIC_WRITE on its handle.
    let dir = open_directory(path, true)?;
    dir.sync_all()
        .map_err(|_| DcqError::FailClosed("windows directory FlushFileBuffers failed"))
}

/// Preallocate one segment file with Windows parity ordering:
/// FileAllocationInfo, then SetFilePointerEx(FILE_BEGIN), then SetEndOfFile.
pub(crate) fn preallocate_file(file: &File, capacity_bytes: u64) -> Result<()> {
    if capacity_bytes == 0 {
        return Err(DcqError::InvalidFormat(
            "capacity_bytes",
            "must be greater than zero",
        ));
    }
    let capacity_i64 = i64::try_from(capacity_bytes)
        .map_err(|_| DcqError::InvalidFormat("capacity_bytes", "must fit i64"))?;

    let handle = file.as_raw_handle() as HANDLE;
    let allocation = FILE_ALLOCATION_INFO {
        AllocationSize: capacity_i64,
    };
    // SAFETY: `handle` comes from a live file, and `allocation` points to a
    // correctly sized FILE_ALLOCATION_INFO payload.
    let alloc_ok = unsafe {
        SetFileInformationByHandle(
            handle,
            FileAllocationInfo,
            (&allocation as *const FILE_ALLOCATION_INFO).cast(),
            size_of::<FILE_ALLOCATION_INFO>() as u32,
        )
    };
    if alloc_ok == 0 {
        return Err(crate::error::storage_allocation_error(
            std::io::Error::last_os_error(),
            "segment FileAllocationInfo allocation failed",
        ));
    }

    let mut new_pointer = 0i64;
    // SAFETY: `handle` is valid and output pointer references initialized storage.
    let seek_ok = unsafe { SetFilePointerEx(handle, capacity_i64, &mut new_pointer, FILE_BEGIN) };
    if seek_ok == 0 || new_pointer != capacity_i64 {
        return Err(crate::error::storage_allocation_error(
            std::io::Error::last_os_error(),
            "segment file length positioning failed",
        ));
    }

    // SAFETY: `handle` is valid and current file pointer is set to desired EOF.
    let eof_ok = unsafe { SetEndOfFile(handle) };
    if eof_ok == 0 {
        return Err(crate::error::storage_allocation_error(
            std::io::Error::last_os_error(),
            "segment file length allocation failed",
        ));
    }
    Ok(())
}

/// Execute the Windows durability fence for one committed range.
///
/// This follows the required order:
/// `FlushViewOfFile` (mapped bytes) then `FlushFileBuffers` (file handle).
pub(crate) fn durability_fence_flush_view_and_file(
    file: &File,
    committed_end_bytes: u64,
) -> Result<()> {
    if committed_end_bytes == 0 {
        return Err(DcqError::HardStop(
            "windows durability fence requires committed_end_bytes > 0",
        ));
    }
    let view_len = usize::try_from(committed_end_bytes).map_err(|_| {
        DcqError::HardStop("windows durability fence committed_end_bytes exceeds usize")
    })?;
    if view_len == 0 {
        return Err(DcqError::HardStop(
            "windows durability fence requires non-zero mapped length",
        ));
    }

    let handle = file.as_raw_handle() as HANDLE;
    // SAFETY: `handle` is a valid open file handle and we request an unnamed
    // read/write section object over the entire file.
    let mapping = unsafe {
        CreateFileMappingW(
            handle,
            std::ptr::null_mut(),
            PAGE_READWRITE,
            0,
            0,
            std::ptr::null(),
        )
    };
    if (mapping as isize) == 0 {
        return Err(DcqError::HardStop(
            "CreateFileMappingW failed for durability fence",
        ));
    }

    // SAFETY: `mapping` is a valid mapping handle and `view_len` is bounded by
    // the committed range that must be flushed.
    let view = unsafe { MapViewOfFile(mapping, FILE_MAP_WRITE, 0, 0, view_len) };
    if view.Value.is_null() {
        // SAFETY: `mapping` is an owned handle created above.
        let _ = unsafe { windows_sys::Win32::Foundation::CloseHandle(mapping) };
        return Err(DcqError::HardStop(
            "MapViewOfFile failed for durability fence",
        ));
    }

    // SAFETY: `view` points to a valid mapped range and `view_len` is its
    // flush length.
    let flush_view_ok = unsafe { FlushViewOfFile(view.Value, view_len) };
    // SAFETY: `view` and `mapping` are owned resources from successful calls.
    let _ = unsafe { UnmapViewOfFile(view) };
    // SAFETY: `mapping` is an owned handle created above.
    let _ = unsafe { windows_sys::Win32::Foundation::CloseHandle(mapping) };
    if flush_view_ok == 0 {
        return Err(DcqError::HardStop(
            "FlushViewOfFile failed for durability fence",
        ));
    }

    // SAFETY: `handle` is a valid open file handle.
    let flush_file_ok = unsafe { FlushFileBuffers(handle) };
    if flush_file_ok == 0 {
        return Err(DcqError::HardStop(
            "FlushFileBuffers failed for durability fence",
        ));
    }
    Ok(())
}

/// Read canonical final-path and identity tuple for one directory.
pub(crate) fn read_directory_identity(path: &Path) -> Result<DirectoryIdentity> {
    let dir = open_directory(path, false)?;
    let handle = dir.as_raw_handle() as HANDLE;

    let mut info = std::mem::MaybeUninit::<BY_HANDLE_FILE_INFORMATION>::zeroed();
    // SAFETY: `handle` originates from a live `File`, and `info` points to a
    // properly sized writable buffer for the Win32 call.
    let ok = unsafe { GetFileInformationByHandle(handle, info.as_mut_ptr()) };
    if ok == 0 {
        return Err(DcqError::FailClosed(
            "GetFileInformationByHandle failed for directory identity",
        ));
    }
    // SAFETY: `GetFileInformationByHandle` succeeded and initialized `info`.
    let info = unsafe { info.assume_init() };
    if (info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
        return Err(DcqError::FailClosed(
            "directory reparse-point ambiguity is not allowed",
        ));
    }

    let final_path_lower = query_final_path_lower(handle)?;
    let file_index = ((info.nFileIndexHigh as u64) << 32) | info.nFileIndexLow as u64;
    Ok(DirectoryIdentity {
        final_path_lower,
        volume_serial: info.dwVolumeSerialNumber,
        file_index,
    })
}

fn open_directory(path: &Path, write: bool) -> Result<File> {
    OpenOptions::new()
        .read(true)
        .write(write)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS)
        .open(path)
        .map_err(|_| DcqError::FailClosed("failed to open windows directory handle"))
}

fn query_final_path_lower(handle: HANDLE) -> Result<String> {
    let mut cap = 512usize;
    loop {
        let mut buf = vec![0u16; cap];
        // SAFETY: `handle` is a valid open directory handle and `buf` is a
        // writable UTF-16 buffer of length `cap`.
        let written = unsafe {
            GetFinalPathNameByHandleW(handle, buf.as_mut_ptr(), cap as u32, VOLUME_NAME_DOS)
        };
        if written == 0 {
            return Err(DcqError::FailClosed(
                "GetFinalPathNameByHandleW failed for directory identity",
            ));
        }
        let written = written as usize;
        if written < cap {
            let final_path = String::from_utf16(&buf[..written])
                .map_err(|_| DcqError::FailClosed("windows final path is not valid UTF-16"))?;
            if final_path.is_empty() {
                return Err(DcqError::FailClosed("windows final path cannot be empty"));
            }
            return Ok(final_path.to_ascii_lowercase());
        }
        let next = written.saturating_add(1);
        if next > MAX_FINAL_PATH_UTF16 {
            return Err(DcqError::FailClosed(
                "windows final path exceeds supported maximum",
            ));
        }
        cap = next;
    }
}

#[test]
fn directory_flush_preserves_identity_after_creation() {
    let root = tempfile::tempdir().unwrap();
    let before = read_directory_identity(root.path()).unwrap();
    let child = root.path().join("marker");
    File::create(&child).unwrap().sync_all().unwrap();
    sync_directory(root.path()).unwrap();
    let after = read_directory_identity(root.path()).unwrap();
    assert_eq!(before, after);
    assert!(sync_directory(&root.path().join("absent")).is_err());
}
