//! CommitMarker slot mapping/pinning helpers.

use std::fs::{File, OpenOptions};
#[cfg(not(any(unix, windows)))]
use std::io::Write;
use std::io::{Read, Seek, SeekFrom};
use std::path::Path;

#[cfg(unix)]
use std::num::NonZeroUsize;
#[cfg(windows)]
use std::os::windows::io::AsRawHandle;

use crate::constants::{COMMIT_MARKER_SLOT_BYTES, SEGMENT_HEADER_BYTES};
use crate::error::{DcqError, Result};
use crate::layout::CommitMarker;

/// Read-only view of both commit marker slots.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommitMarkerReadOnlyView {
    /// Slot 0 marker.
    pub slot0: CommitMarker,
    /// Slot 1 marker.
    pub slot1: CommitMarker,
    /// Slot 0 parsed without structural/CRC errors.
    pub slot0_parse_ok: bool,
    /// Slot 1 parsed without structural/CRC errors.
    pub slot1_parse_ok: bool,
}

/// Check the exact unused slot images without applying recovery fallback rules.
pub fn has_initial_commit_markers(path: &Path) -> Result<bool> {
    let mut file = File::open(path)?;
    file.seek(SeekFrom::Start(SEGMENT_HEADER_BYTES as u64))?;
    initial_marker_slots(file)
}

pub(crate) fn initial_marker_slots(mut reader: impl Read) -> Result<bool> {
    let mut slot = [0u8; COMMIT_MARKER_SLOT_BYTES];
    reader.read_exact(&mut slot)?;
    if slot != CommitMarker::initial_slot_bytes()? {
        return Ok(false);
    }
    reader.read_exact(&mut slot)?;
    Ok(slot == [0; COMMIT_MARKER_SLOT_BYTES])
}

/// Read and parse both CommitMarker slots from a segment file.
pub fn read_commit_marker_slots(path: &Path) -> Result<CommitMarkerReadOnlyView> {
    let mut file = File::open(path)?;
    file.seek(SeekFrom::Start(SEGMENT_HEADER_BYTES as u64))?;
    let mut slot0_bytes = [0u8; COMMIT_MARKER_SLOT_BYTES];
    file.read_exact(&mut slot0_bytes)?;
    let mut slot1_bytes = [0u8; COMMIT_MARKER_SLOT_BYTES];
    file.read_exact(&mut slot1_bytes)?;
    let (slot0, slot0_parse_ok) = parse_marker_slot_allow_zero(&slot0_bytes);
    let (slot1, slot1_parse_ok) = parse_marker_slot_allow_zero(&slot1_bytes);
    Ok(CommitMarkerReadOnlyView {
        slot0,
        slot1,
        slot0_parse_ok,
        slot1_parse_ok,
    })
}

/// Verify read-only access semantics for marker readers.
pub fn verify_marker_read_only_enforced(path: &Path) -> Result<()> {
    verify_marker_read_only_enforced_platform(path)
}

/// Owns the locked marker mapping until this segment owner retires.
#[derive(Debug)]
#[must_use = "keep the marker pages locked until the last barrier completes"]
pub struct CommitMarkerPin {
    #[cfg(unix)]
    _mapping: Option<UnixPinnedMarkerPages>,
    #[cfg(windows)]
    _mapping: Option<WindowsPinnedMarkerPages>,
}

impl CommitMarkerPin {
    pub(crate) fn lock(file: &File) -> Result<Self> {
        #[cfg(not(any(unix, windows)))]
        {
            let _ = file;
            Err(DcqError::FailClosed(
                "certified commit marker pinning unsupported on this platform",
            ))
        }
        #[cfg(any(unix, windows))]
        {
            if file.metadata()?.len() < (SEGMENT_HEADER_BYTES + COMMIT_MARKER_SLOT_BYTES * 2) as u64
            {
                return Err(DcqError::FailClosed(
                    "segment does not cover both marker slots",
                ));
            }
            Ok(Self {
                #[cfg(unix)]
                _mapping: Some(UnixPinnedMarkerPages::lock_segment(file.try_clone()?)?),
                #[cfg(windows)]
                _mapping: Some(WindowsPinnedMarkerPages::lock_segment(file.try_clone()?)?),
            })
        }
    }
}

/// Lock both marker slots for the lifetime of the returned guard.
pub fn pin_commit_marker_pages(certified: bool, segment_path: &Path) -> Result<CommitMarkerPin> {
    if certified {
        return CommitMarkerPin::lock(&File::open(segment_path)?);
    }
    Ok(CommitMarkerPin {
        #[cfg(any(unix, windows))]
        _mapping: None,
    })
}

/// Validate marker dirty-page startup self-test result.
pub fn validate_marker_pages_dirtied(marker_pages_dirtied: u64) -> Result<()> {
    if marker_pages_dirtied != 1 {
        return Err(DcqError::FailClosed(
            "marker dirty-page self-test failed (expected exactly one page)",
        ));
    }
    Ok(())
}

/// Run startup self-test for CommitMarker page-dirty behavior in certified runs.
///
/// Certified startup must verify that a CommitMarker update dirties exactly one
/// active slot page. Linux uses `mincore` residency counters for this gate.
pub fn validate_marker_dirty_startup_self_test(certified: bool) -> Result<()> {
    if !certified {
        return Ok(());
    }
    validate_marker_dirty_startup_self_test_platform()
}

fn parse_marker_slot_allow_zero(slot: &[u8; COMMIT_MARKER_SLOT_BYTES]) -> (CommitMarker, bool) {
    if slot.iter().all(|byte| *byte == 0) {
        return (CommitMarker::empty(), true);
    }
    match CommitMarker::from_bytes(slot) {
        Ok(marker) => (marker, true),
        Err(_) => (CommitMarker::empty(), false),
    }
}

#[cfg(target_os = "linux")]
#[allow(unsafe_code)]
fn marker_mincore_resident_pages(
    mapping: *mut core::ffi::c_void,
    len: usize,
    page_size: usize,
) -> Result<Vec<bool>> {
    let page_count = len.div_ceil(page_size);
    let mut vec = vec![0u8; page_count];
    // SAFETY: `mapping` points to a live mapping of `len` bytes and `vec`
    // provides one byte per page as required by `mincore(2)`.
    let rc = unsafe { nix::libc::mincore(mapping, len, vec.as_mut_ptr()) };
    if rc != 0 {
        return Err(DcqError::FailClosed(
            "mincore failed during CommitMarker startup dirty-page self-test",
        ));
    }
    Ok(vec.into_iter().map(|entry| (entry & 1) != 0).collect())
}

#[cfg(target_os = "linux")]
#[allow(unsafe_code)]
fn validate_marker_dirty_startup_self_test_platform() -> Result<()> {
    // SAFETY: `sysconf(_SC_PAGESIZE)` has no pointer arguments and is side-effect free.
    let page_size_raw = unsafe { nix::libc::sysconf(nix::libc::_SC_PAGESIZE) };
    let Ok(page_size) = usize::try_from(page_size_raw) else {
        return Err(DcqError::FailClosed(
            "system page size unavailable for CommitMarker startup dirty-page self-test",
        ));
    };
    if page_size != COMMIT_MARKER_SLOT_BYTES {
        return Err(DcqError::FailClosed(
            "CommitMarker startup dirty-page self-test requires page_size == COMMIT_MARKER_SLOT_BYTES",
        ));
    }

    let len = COMMIT_MARKER_SLOT_BYTES * 2;
    // SAFETY: anonymous private writable mapping request with validated non-zero
    // length. Return value is checked against MAP_FAILED before use.
    let mapping = unsafe {
        nix::libc::mmap(
            std::ptr::null_mut(),
            len,
            nix::libc::PROT_READ | nix::libc::PROT_WRITE,
            nix::libc::MAP_PRIVATE | nix::libc::MAP_ANONYMOUS,
            -1,
            0,
        )
    };
    if mapping == nix::libc::MAP_FAILED {
        return Err(DcqError::FailClosed(
            "mmap failed for CommitMarker startup dirty-page self-test",
        ));
    }

    let result = (|| -> Result<()> {
        // SAFETY: mapping is a live anonymous mapping of `len` bytes.
        let madvise_rc = unsafe { nix::libc::madvise(mapping, len, nix::libc::MADV_DONTNEED) };
        if madvise_rc != 0 {
            return Err(DcqError::FailClosed(
                "madvise(DONTNEED) failed for CommitMarker startup dirty-page self-test",
            ));
        }
        let before = marker_mincore_resident_pages(mapping, len, page_size)?;
        if before.iter().any(|resident| *resident) {
            return Err(DcqError::FailClosed(
                "CommitMarker startup dirty-page self-test expected cold mincore baseline",
            ));
        }

        let marker_bytes = CommitMarker::empty().to_bytes()?;
        // SAFETY: mapping points to writable memory for the full first slot and
        // `marker_bytes` has exactly `COMMIT_MARKER_SLOT_BYTES` bytes.
        unsafe {
            std::ptr::copy_nonoverlapping(
                marker_bytes.as_ptr(),
                mapping as *mut u8,
                COMMIT_MARKER_SLOT_BYTES,
            );
        }

        let after = marker_mincore_resident_pages(mapping, len, page_size)?;
        let marker_pages_dirtied = before
            .iter()
            .zip(after.iter())
            .filter(|(before_resident, after_resident)| !**before_resident && **after_resident)
            .count() as u64;
        validate_marker_pages_dirtied(marker_pages_dirtied)?;
        if !after.first().copied().unwrap_or(false) {
            return Err(DcqError::FailClosed(
                "CommitMarker startup dirty-page self-test expected active page residency",
            ));
        }
        Ok(())
    })();

    // SAFETY: `mapping` is the address returned by mmap for `len` bytes.
    let _ = unsafe { nix::libc::munmap(mapping, len) };
    result
}

#[cfg(windows)]
#[allow(unsafe_code)]
fn validate_marker_dirty_startup_self_test_platform() -> Result<()> {
    use windows_sys::Win32::System::Memory::{
        VirtualAlloc, VirtualFree, MEM_COMMIT, MEM_RELEASE, MEM_RESERVE, PAGE_READWRITE,
    };
    use windows_sys::Win32::System::ProcessStatus::{
        QueryWorkingSetEx, PSAPI_WORKING_SET_EX_BLOCK, PSAPI_WORKING_SET_EX_INFORMATION,
    };
    use windows_sys::Win32::System::Threading::GetCurrentProcess;

    #[inline]
    fn working_set_valid(attributes: PSAPI_WORKING_SET_EX_BLOCK) -> bool {
        // SAFETY: Flags is the integer representation of this initialized union.
        // Every bit pattern is valid, and bit zero is the Windows Valid flag.
        (unsafe { attributes.Flags } & 1) != 0
    }

    let page_size = COMMIT_MARKER_SLOT_BYTES;
    let len = page_size * 2;
    // SAFETY: allocates a process-local writable region for startup self-test.
    // Pointer is checked for null before use.
    let base = unsafe {
        VirtualAlloc(
            std::ptr::null_mut(),
            len,
            MEM_RESERVE | MEM_COMMIT,
            PAGE_READWRITE,
        )
    };
    if base.is_null() {
        return Err(DcqError::FailClosed(
            "VirtualAlloc failed for CommitMarker startup dirty-page self-test",
        ));
    }

    let result = (|| -> Result<()> {
        // SAFETY: `base` points to a `len`-byte allocation, so adding one page
        // is in-bounds for the second page start.
        let page1 = unsafe { (base as *mut u8).add(page_size) } as *mut core::ffi::c_void;
        let mut before = [
            PSAPI_WORKING_SET_EX_INFORMATION {
                VirtualAddress: base,
                VirtualAttributes: PSAPI_WORKING_SET_EX_BLOCK { Flags: 0 },
            },
            PSAPI_WORKING_SET_EX_INFORMATION {
                VirtualAddress: page1,
                VirtualAttributes: PSAPI_WORKING_SET_EX_BLOCK { Flags: 0 },
            },
        ];
        // SAFETY: querying working-set metadata for valid addresses in the
        // current process.
        let before_ok = unsafe {
            QueryWorkingSetEx(
                GetCurrentProcess(),
                before.as_mut_ptr() as *mut core::ffi::c_void,
                u32::try_from(std::mem::size_of_val(&before)).map_err(|_| {
                    DcqError::FailClosed("working-set query buffer exceeds the Windows size bound")
                })?,
            )
        };
        if before_ok == 0 {
            return Err(DcqError::FailClosed(
                "QueryWorkingSetEx failed before CommitMarker startup dirty-page self-test write",
            ));
        }
        let before_valid = [
            working_set_valid(before[0].VirtualAttributes),
            working_set_valid(before[1].VirtualAttributes),
        ];

        let marker_bytes = CommitMarker::empty().to_bytes()?;
        // SAFETY: `base` points to writable memory for one full slot page.
        unsafe {
            std::ptr::copy_nonoverlapping(marker_bytes.as_ptr(), base as *mut u8, page_size);
        }

        let mut after = [
            PSAPI_WORKING_SET_EX_INFORMATION {
                VirtualAddress: base,
                VirtualAttributes: PSAPI_WORKING_SET_EX_BLOCK { Flags: 0 },
            },
            PSAPI_WORKING_SET_EX_INFORMATION {
                VirtualAddress: page1,
                VirtualAttributes: PSAPI_WORKING_SET_EX_BLOCK { Flags: 0 },
            },
        ];
        // SAFETY: querying working-set metadata for the same valid addresses.
        let after_ok = unsafe {
            QueryWorkingSetEx(
                GetCurrentProcess(),
                after.as_mut_ptr() as *mut core::ffi::c_void,
                u32::try_from(std::mem::size_of_val(&after)).map_err(|_| {
                    DcqError::FailClosed("working-set query buffer exceeds the Windows size bound")
                })?,
            )
        };
        if after_ok == 0 {
            return Err(DcqError::FailClosed(
                "QueryWorkingSetEx failed after CommitMarker startup dirty-page self-test write",
            ));
        }
        let after_valid = [
            working_set_valid(after[0].VirtualAttributes),
            working_set_valid(after[1].VirtualAttributes),
        ];

        let marker_pages_dirtied = before_valid
            .iter()
            .zip(after_valid.iter())
            .filter(|(before_was_valid, after_is_valid)| !**before_was_valid && **after_is_valid)
            .count() as u64;
        validate_marker_pages_dirtied(marker_pages_dirtied)?;
        if !after_valid[0] {
            return Err(DcqError::FailClosed(
                "CommitMarker startup dirty-page self-test expected active page residency",
            ));
        }
        Ok(())
    })();

    // SAFETY: `base` is the pointer returned by VirtualAlloc above.
    let _ = unsafe { VirtualFree(base, 0, MEM_RELEASE) };
    result
}

#[cfg(not(any(target_os = "linux", windows)))]
fn validate_marker_dirty_startup_self_test_platform() -> Result<()> {
    Ok(())
}

#[cfg(unix)]
#[derive(Debug)]
struct UnixPinnedMarkerPages {
    _file: File,
    mapping_addr: usize,
    len: usize,
}

#[cfg(unix)]
#[allow(unsafe_code)]
impl UnixPinnedMarkerPages {
    fn lock_segment(file: File) -> Result<Self> {
        let len = COMMIT_MARKER_SLOT_BYTES.saturating_mul(2);
        let len_nonzero = NonZeroUsize::new(len).ok_or(DcqError::FailClosed(
            "commit marker pin length must be non-zero",
        ))?;
        // SAFETY: `file` is a live descriptor for the segment file, mapping length
        // is non-zero and bounded to the two marker slots, and the offset is the
        // fixed CommitMarker region start in the segment layout.
        let mapping = unsafe {
            nix::sys::mman::mmap(
                None,
                len_nonzero,
                nix::sys::mman::ProtFlags::PROT_READ,
                nix::sys::mman::MapFlags::MAP_SHARED,
                &file,
                SEGMENT_HEADER_BYTES as i64,
            )
        }
        .map_err(|_| DcqError::FailClosed("mmap failed for commit marker page pinning"))?;
        // SAFETY: `mapping` is the successful mmap address for `len` bytes above.
        if unsafe { nix::sys::mman::mlock(mapping, len) }.is_err() {
            // SAFETY: `mapping`/`len` are the exact mapping returned by mmap.
            let _ = unsafe { nix::sys::mman::munmap(mapping, len) };
            return Err(DcqError::FailClosed(
                "mlock failed for active commit marker pages",
            ));
        }

        Ok(Self {
            _file: file,
            mapping_addr: mapping.as_ptr() as usize,
            len,
        })
    }
}

#[cfg(unix)]
#[allow(unsafe_code)]
impl Drop for UnixPinnedMarkerPages {
    fn drop(&mut self) {
        let Some(mapping) = std::ptr::NonNull::new(self.mapping_addr as *mut core::ffi::c_void)
        else {
            return;
        };
        // SAFETY: `mapping` and `len` are the exact values returned by `mmap`.
        let _ = unsafe { nix::sys::mman::munlock(mapping, self.len) };
        // SAFETY: `mapping` and `len` are the exact values returned by `mmap`.
        let _ = unsafe { nix::sys::mman::munmap(mapping, self.len) };
    }
}

#[cfg(windows)]
#[allow(unsafe_code)]
#[derive(Debug)]
struct WindowsPinnedMarkerPages {
    _file: File,
    mapping_handle: usize,
    view_base_addr: usize,
    marker_addr: usize,
    marker_len: usize,
}

#[cfg(windows)]
#[allow(unsafe_code)]
impl WindowsPinnedMarkerPages {
    fn lock_segment(file: File) -> Result<Self> {
        use windows_sys::Win32::Foundation::{CloseHandle, HANDLE};
        use windows_sys::Win32::System::Memory::{
            CreateFileMappingW, MapViewOfFile, UnmapViewOfFile, VirtualLock, FILE_MAP_READ,
            PAGE_READONLY,
        };

        // SAFETY: the segment file owns the live handle. Null security attributes
        // and name with PAGE_READONLY create a non-executable read-only mapping.
        let mapping_handle = unsafe {
            CreateFileMappingW(
                file.as_raw_handle() as HANDLE,
                std::ptr::null_mut(),
                PAGE_READONLY,
                0,
                0,
                std::ptr::null(),
            )
        } as usize;
        if mapping_handle == 0 {
            return Err(DcqError::FailClosed(
                "CreateFileMappingW failed for commit marker page pinning",
            ));
        }

        let view_len = SEGMENT_HEADER_BYTES.saturating_add(COMMIT_MARKER_SLOT_BYTES * 2);
        // SAFETY: `mapping_handle` is a valid mapping handle and `view_len` is
        // bounded to header + marker region.
        let view_base =
            unsafe { MapViewOfFile(mapping_handle as HANDLE, FILE_MAP_READ, 0, 0, view_len) };
        if view_base.Value.is_null() {
            // SAFETY: `mapping_handle` is owned by this function.
            let _ = unsafe { CloseHandle(mapping_handle as HANDLE) };
            return Err(DcqError::FailClosed(
                "MapViewOfFile failed for commit marker page pinning",
            ));
        }

        let marker_len = COMMIT_MARKER_SLOT_BYTES * 2;
        // SAFETY: `view_base` points to a view of length >= header + marker_len;
        // adding SEGMENT_HEADER_BYTES lands at the marker region start.
        let marker_addr = unsafe { (view_base.Value as *mut u8).add(SEGMENT_HEADER_BYTES) }
            as *mut core::ffi::c_void;
        // Pin the active segment marker pages on Windows.
        // SAFETY: `marker_addr` points to a valid mapped marker range of
        // `marker_len` bytes in the current process.
        let lock_ok = unsafe { VirtualLock(marker_addr, marker_len) };
        if lock_ok == 0 {
            // SAFETY: `view_base` is owned and currently mapped.
            let _ = unsafe { UnmapViewOfFile(view_base) };
            // SAFETY: `mapping_handle` is owned by this function.
            let _ = unsafe { CloseHandle(mapping_handle as HANDLE) };
            return Err(DcqError::FailClosed(
                "VirtualLock failed for active commit marker pages",
            ));
        }

        Ok(Self {
            _file: file,
            mapping_handle,
            view_base_addr: view_base.Value as usize,
            marker_addr: marker_addr as usize,
            marker_len,
        })
    }
}

#[cfg(windows)]
#[allow(unsafe_code)]
impl Drop for WindowsPinnedMarkerPages {
    fn drop(&mut self) {
        use windows_sys::Win32::Foundation::{CloseHandle, HANDLE};
        use windows_sys::Win32::System::Memory::{
            UnmapViewOfFile, VirtualUnlock, MEMORY_MAPPED_VIEW_ADDRESS,
        };

        if self.marker_addr != 0 {
            // SAFETY: `marker_addr`/`marker_len` correspond to a successful
            // VirtualLock call in `lock_segment`.
            let _ = unsafe {
                VirtualUnlock(
                    self.marker_addr as *mut core::ffi::c_void,
                    self.marker_len as usize,
                )
            };
        }
        if self.view_base_addr != 0 {
            // SAFETY: `view_base_addr` is the mapped base returned by MapViewOfFile.
            let _ = unsafe {
                UnmapViewOfFile(MEMORY_MAPPED_VIEW_ADDRESS {
                    Value: self.view_base_addr as *mut core::ffi::c_void,
                })
            };
        }
        if self.mapping_handle != 0 {
            // SAFETY: `mapping_handle` is an owned handle from CreateFileMappingW.
            let _ = unsafe { CloseHandle(self.mapping_handle as HANDLE) };
        }
    }
}

#[cfg(unix)]
#[allow(unsafe_code)]
fn verify_marker_read_only_enforced_platform(path: &Path) -> Result<()> {
    let file = OpenOptions::new().read(true).open(path)?;
    let len = COMMIT_MARKER_SLOT_BYTES.saturating_mul(2);
    let len_nonzero = NonZeroUsize::new(len).ok_or(DcqError::FailClosed(
        "commit marker read-only validation length must be non-zero",
    ))?;
    // SAFETY: arguments are validated; we check for syscall errors.
    let mapping = unsafe {
        nix::sys::mman::mmap(
            None,
            len_nonzero,
            nix::sys::mman::ProtFlags::PROT_READ,
            nix::sys::mman::MapFlags::MAP_SHARED,
            &file,
            SEGMENT_HEADER_BYTES as i64,
        )
    }
    .map_err(|_| DcqError::FailClosed("mmap failed for commit marker read-only validation"))?;

    // SAFETY: `mapping`/`len` describe a valid mapping from the successful mmap above.
    let mprotect_result = unsafe {
        nix::sys::mman::mprotect(
            mapping,
            len,
            nix::sys::mman::ProtFlags::PROT_READ | nix::sys::mman::ProtFlags::PROT_WRITE,
        )
    };
    // SAFETY: `mapping`/`len` pair is valid and owned by this function.
    let _ = unsafe { nix::sys::mman::munmap(mapping, len) };

    match mprotect_result {
        Ok(()) => Err(DcqError::FailClosed(
            "commit marker read-only mapping unexpectedly writable",
        )),
        Err(nix::errno::Errno::EACCES | nix::errno::Errno::EPERM) => Ok(()),
        Err(_) => Err(DcqError::FailClosed(
            "commit marker read-only mapping validation failed",
        )),
    }
}

#[cfg(windows)]
#[allow(unsafe_code)]
fn verify_marker_read_only_enforced_platform(path: &Path) -> Result<()> {
    use windows_sys::Win32::Foundation::{CloseHandle, HANDLE};
    use windows_sys::Win32::System::Memory::{
        CreateFileMappingW, MapViewOfFile, UnmapViewOfFile, VirtualProtect, FILE_MAP_READ,
        MEMORY_MAPPED_VIEW_ADDRESS, PAGE_READONLY, PAGE_READWRITE,
    };

    let file = OpenOptions::new().read(true).open(path)?;
    // SAFETY: file handle is valid for creating a read-only mapping.
    let mapping = unsafe {
        CreateFileMappingW(
            file.as_raw_handle() as HANDLE,
            std::ptr::null_mut(),
            PAGE_READONLY,
            0,
            0,
            std::ptr::null(),
        )
    };
    if (mapping as isize) == 0 {
        return Err(DcqError::FailClosed(
            "CreateFileMappingW failed for commit marker read-only validation",
        ));
    }

    let view_len = SEGMENT_HEADER_BYTES.saturating_add(COMMIT_MARKER_SLOT_BYTES * 2);
    // SAFETY: mapping handle is valid and view length is bounded.
    let view = unsafe { MapViewOfFile(mapping, FILE_MAP_READ, 0, 0, view_len) };
    if view.Value.is_null() {
        // SAFETY: mapping is an owned handle from CreateFileMappingW above.
        let _ = unsafe { CloseHandle(mapping) };
        return Err(DcqError::FailClosed(
            "MapViewOfFile failed for commit marker read-only validation",
        ));
    }

    // SAFETY: `view` maps at least header + marker bytes, so this pointer add
    // lands on the marker subregion inside the mapped view.
    let marker_addr = unsafe { (view.Value as *mut u8).add(SEGMENT_HEADER_BYTES) } as *mut _;
    let mut old_protect = 0u32;
    // SAFETY: marker range lies within the mapped view.
    let replay_admitted = unsafe {
        VirtualProtect(
            marker_addr,
            COMMIT_MARKER_SLOT_BYTES * 2,
            PAGE_READWRITE,
            &mut old_protect,
        )
    };
    // SAFETY: `view` and `mapping` are owned resources.
    let _ = unsafe { UnmapViewOfFile(MEMORY_MAPPED_VIEW_ADDRESS { Value: view.Value }) };
    // SAFETY: mapping is an owned handle from CreateFileMappingW above.
    let _ = unsafe { CloseHandle(mapping) };

    if replay_admitted != 0 {
        return Err(DcqError::FailClosed(
            "commit marker read-only mapping unexpectedly writable",
        ));
    }
    Ok(())
}

#[cfg(not(any(unix, windows)))]
fn verify_marker_read_only_enforced_platform(path: &Path) -> Result<()> {
    let mut file = OpenOptions::new().read(true).open(path)?;
    let mut one = [0u8; 1];
    file.seek(SeekFrom::Start(SEGMENT_HEADER_BYTES as u64))?;
    file.read_exact(&mut one)?;
    if file.write_all(&one).is_ok() {
        return Err(DcqError::FailClosed(
            "commit marker read-only handle unexpectedly writable",
        ));
    }
    Ok(())
}
