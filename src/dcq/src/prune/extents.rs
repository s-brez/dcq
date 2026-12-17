//! Physical reuse credit for the caller's exclusively locked, durably pruned generation.

use super::{DcqError, File, Result, SegmentHeader, SegmentState};
use linux_raw_sys::ioctl::{FIEMAP_EXTENT_LAST, FIEMAP_EXTENT_UNWRITTEN, FS_IOC_FIEMAP};
use std::os::fd::AsRawFd;
use std::os::unix::fs::MetadataExt;

// linux/fiemap.h declares a 32-byte header followed by 56-byte extents.
// Page the kernel map in fixed storage. Only extents inside the selected file count.
const EXTENTS: usize = 64;
#[repr(C)]
#[derive(Clone, Copy, Default)]
struct Extent {
    logical: u64,
    physical: u64,
    length: u64,
    reserved: [u64; 2],
    flags: u32,
    padding: [u32; 3],
}
#[repr(C)]
struct FileMap {
    start: u64,
    length: u64,
    flags: u32,
    mapped: u32,
    count: u32,
    reserved: u32,
    extents: [Extent; EXTENTS],
}
const _: () = assert!(std::mem::size_of::<Extent>() == 56);
const _: () = assert!(std::mem::offset_of!(FileMap, extents) == 32);

pub(crate) fn locked_pruned_extent_bytes(file: &File, header: &SegmentHeader) -> Result<u64> {
    let metadata = file.metadata()?;
    if header.segment_state != SegmentState::Pruned
        || metadata.nlink() != 1
        || metadata.len() != header.capacity_bytes
    {
        return Err(DcqError::FailClosed(
            "pruned reuse requires one link and unchanged segment capacity",
        ));
    }
    mapped_data_bytes(file, header.capacity_bytes)
}

impl FileMap {
    fn new() -> Self {
        Self {
            start: 0,
            length: 0,
            flags: 0,
            mapped: 0,
            count: EXTENTS as u32,
            reserved: 0,
            extents: [Extent::default(); EXTENTS],
        }
    }

    fn read_page(&mut self, file: &File, capacity: u64) -> std::io::Result<()> {
        self.mapped = 0;
        self.length = capacity - self.start;
        // SAFETY: The borrowed fd is valid and the initialized C-layout buffer
        // has one slot for every extent requested in its header.
        #[allow(unsafe_code)]
        let rc = unsafe { nix::libc::ioctl(file.as_raw_fd(), FS_IOC_FIEMAP as _, &mut *self) };
        if rc < 0 {
            return Err(std::io::Error::last_os_error());
        }
        Ok(())
    }

    fn page(&self) -> Result<&[Extent]> {
        self.extents
            .get(..self.mapped as usize)
            .ok_or(DcqError::HardStop("invalid filesystem extent count"))
    }
}

/// Observe the private backing of a held capture file on Linux.
///
/// Offsets are logical, half-open intervals. A written extent and a privately
/// allocated unwritten extent both preserve reserved capacity. Gaps stay gaps.
/// The caller holds the tree inactive and verifies file identity before and after.
pub fn inspect_retained_file_backing(
    file: &File,
    maximum_extents: usize,
    deadline: std::time::Instant,
) -> Result<Vec<std::ops::Range<u64>>> {
    let capacity = file.metadata()?.len();
    let mut map = FileMap::new();
    let mut ranges: Vec<std::ops::Range<u64>> = Vec::new();
    let mut remaining = maximum_extents;
    while map.start < capacity {
        if std::time::Instant::now() >= deadline {
            return Err(DcqError::FailClosed(
                "retained file extent inspection expired",
            ));
        }
        let start = map.start;
        map.read_page(file, capacity)?;
        let page = map.page()?;
        if page.is_empty() {
            break;
        }
        remaining = remaining
            .checked_sub(page.len())
            .ok_or(DcqError::FailClosed("retained file extent bound exceeded"))?;
        let next = append_retained_ranges(&mut ranges, page, start, capacity)?;
        if page
            .last()
            .is_some_and(|extent| extent.flags & FIEMAP_EXTENT_LAST != 0)
        {
            break;
        }
        map.start = next;
    }
    Ok(ranges)
}

fn append_retained_ranges(
    ranges: &mut Vec<std::ops::Range<u64>>,
    page: &[Extent],
    mut next: u64,
    capacity: u64,
) -> Result<u64> {
    for (index, extent) in page.iter().enumerate() {
        if extent.logical < next
            || extent.logical >= capacity
            || extent.length == 0
            || (extent.flags & FIEMAP_EXTENT_LAST != 0 && index + 1 != page.len())
            || !extent.private_backing()
        {
            return Err(DcqError::FailClosed("retained file backing is uncertain"));
        }
        next = extent
            .logical
            .checked_add(extent.length)
            .ok_or(DcqError::FailClosed("retained file extent overflow"))?
            .min(capacity);
        match ranges.last_mut() {
            Some(previous) if previous.end == extent.logical => previous.end = next,
            _ => ranges.push(extent.logical..next),
        }
    }
    Ok(next)
}

impl Extent {
    fn private_backing(&self) -> bool {
        self.physical != 0 && self.flags & !(FIEMAP_EXTENT_LAST | FIEMAP_EXTENT_UNWRITTEN) == 0
    }
}

pub(crate) fn mapped_data_bytes(file: &File, capacity: u64) -> Result<u64> {
    if capacity == 0 {
        return Ok(0);
    }
    let mut map = FileMap::new();
    let fragment = nix::sys::statvfs::fstatvfs(file)
        .map_err(std::io::Error::from)?
        .fragment_size() as u64;
    if fragment == 0 {
        return Err(DcqError::HardStop("filesystem lacks an allocation unit"));
    }
    let max_pages = capacity
        .div_ceil(fragment)
        .div_ceil(EXTENTS as u64)
        .saturating_add(1);
    let mut bytes = 0;
    for _ in 0..max_pages {
        let start = map.start;
        match map.read_page(file, capacity) {
            Ok(()) => {}
            Err(error)
                if matches!(
                    error.raw_os_error(),
                    Some(nix::libc::ENOTTY | nix::libc::EOPNOTSUPP)
                ) =>
            {
                return Ok(0)
            }
            Err(error) => return Err(error.into()),
        }
        let extents = map.page()?;
        let Some(last) = extents.last() else { break };
        if extents[0].logical < start {
            return Err(DcqError::HardStop("filesystem extent page regressed"));
        }
        bytes += owned_data_bytes(extents, capacity)?;
        // owned_data_bytes verified the end of each extent before returning.
        let finished = last.flags & FIEMAP_EXTENT_LAST != 0;
        map.start = last.logical + last.length;
        if finished || map.start >= capacity {
            break;
        }
    }
    Ok(bytes)
}

fn owned_data_bytes(extents: &[Extent], capacity: u64) -> Result<u64> {
    let mut end = 0;
    let mut bytes = 0;
    for extent in extents {
        if extent.length == 0 || extent.logical < end || extent.logical >= capacity {
            return Err(DcqError::HardStop("invalid filesystem extent range"));
        }
        end = extent
            .logical
            .checked_add(extent.length)
            .ok_or(DcqError::HardStop("filesystem extent overflows"))?;
        if extent.private_backing() {
            bytes += end.min(capacity) - extent.logical;
        }
    }
    Ok(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use linux_raw_sys::ioctl::{
        FIEMAP_EXTENT_DELALLOC, FIEMAP_EXTENT_SHARED, FIEMAP_EXTENT_UNKNOWN,
    };

    fn extent(logical: u64, length: u64, flags: u32) -> Extent {
        Extent {
            logical,
            length,
            flags,
            physical: 4096 + logical,
            ..Extent::default()
        }
    }

    #[test]
    fn retained_layout_coalesces_backing_and_preserves_holes_across_pages() {
        let mut ranges = Vec::new();
        let next = append_retained_ranges(
            &mut ranges,
            &[
                extent(0, 4096, 0),
                extent(4096, 4096, FIEMAP_EXTENT_UNWRITTEN),
            ],
            0,
            20_000,
        )
        .unwrap();
        assert_eq!(next, 8192);
        assert_eq!(
            append_retained_ranges(
                &mut ranges,
                &[extent(16_384, 4096, FIEMAP_EXTENT_LAST)],
                next,
                20_000
            )
            .unwrap(),
            20_000
        );
        assert_eq!(ranges, vec![0..8192, 16_384..20_000]);
        for flag in [
            FIEMAP_EXTENT_SHARED,
            FIEMAP_EXTENT_UNKNOWN,
            FIEMAP_EXTENT_DELALLOC,
        ] {
            assert!(
                append_retained_ranges(&mut Vec::new(), &[extent(0, 4096, flag)], 0, 8192).is_err()
            );
        }
        assert!(append_retained_ranges(
            &mut Vec::new(),
            &[extent(0, 4096, FIEMAP_EXTENT_LAST), extent(4096, 4096, 0)],
            0,
            8192
        )
        .is_err());
        assert!(
            append_retained_ranges(&mut Vec::new(), &[extent(0, 4096, 0)], 4096, 8192).is_err()
        );
    }

    #[test]
    fn only_observed_private_data_within_the_segment_pays_for_reuse() {
        assert_eq!(owned_data_bytes(&[], 4096).unwrap(), 0);
        assert_eq!(
            owned_data_bytes(
                &[extent(
                    0,
                    8192,
                    FIEMAP_EXTENT_UNWRITTEN | FIEMAP_EXTENT_LAST
                )],
                4096
            )
            .unwrap(),
            4096
        );
        let segments = [
            extent(0, 4096, 0),
            extent(8192, 4096, FIEMAP_EXTENT_SHARED),
            extent(12288, 4096, FIEMAP_EXTENT_UNKNOWN | FIEMAP_EXTENT_DELALLOC),
            extent(16384, 4096, FIEMAP_EXTENT_UNWRITTEN),
        ];
        assert_eq!(owned_data_bytes(&segments, 24576).unwrap(), 8192);
        assert!(owned_data_bytes(&[extent(0, 8192, 0), extent(4096, 4096, 0)], 16384).is_err());
    }
}
