#[cfg(target_os = "linux")]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct PreparedBarrierWritebackTiming {
    writeback_start_ns: u64,
    writeback_wait_after_ns: u64,
}

#[cfg(target_os = "linux")]
impl PreparedBarrierWritebackTiming {
    fn writeback_wait_ns(self) -> u64 {
        self.writeback_start_ns
            .saturating_add(self.writeback_wait_after_ns)
    }
}

#[cfg(target_os = "linux")]
#[allow(unsafe_code)]
fn apply_sync_file_range_phase_timed(
    file: &std::fs::File,
    committed_end_bytes_target: u64,
    include_wait_after: bool,
    writeback_range_start: u64,
    wait_after_context: &PreparedBarrierWritebackWaitAfterContext,
) -> Result<PreparedBarrierWritebackTiming> {
    let (range_start, range_len) =
        barrier_writeback_range(committed_end_bytes_target, writeback_range_start)?;

    let write_started = RuntimeTimingStart::capture();
    if include_wait_after {
        for range in wait_after_context
            .wait_ranges
            .iter()
            .take(wait_after_context.wait_range_count)
        {
            apply_sync_file_range_one(
                file,
                range.start_bytes,
                range.len_bytes,
                nix::libc::SYNC_FILE_RANGE_WRITE,
                "sync_file_range writeback phase failed",
            )?;
        }
    } else {
        apply_sync_file_range_one(
            file,
            range_start,
            u64::from(range_len),
            nix::libc::SYNC_FILE_RANGE_WRITE,
            "sync_file_range writeback phase failed",
        )?;
    }
    let writeback_start_ns = elapsed_ns(write_started);

    let mut writeback_wait_after_ns = 0u64;
    if include_wait_after {
        for range in wait_after_context
            .wait_ranges
            .iter()
            .take(wait_after_context.wait_range_count)
        {
            let wait_started = RuntimeTimingStart::capture();
            apply_sync_file_range_one(
                file,
                range.start_bytes,
                range.len_bytes,
                nix::libc::SYNC_FILE_RANGE_WAIT_AFTER,
                "sync_file_range wait phase failed",
            )?;
            writeback_wait_after_ns =
                writeback_wait_after_ns.saturating_add(elapsed_ns(wait_started));
        }
    }

    Ok(PreparedBarrierWritebackTiming {
        writeback_start_ns,
        writeback_wait_after_ns,
    })
}

#[cfg(target_os = "linux")]
#[allow(unsafe_code)]
fn apply_sync_file_range_one(
    file: &std::fs::File,
    offset: u64,
    len: u64,
    flags: nix::libc::c_uint,
    hard_stop_reason: &'static str,
) -> Result<()> {
    if len == 0 {
        return Ok(());
    }
    let offset_i64 = i64::try_from(offset)
        .map_err(|_| DcqError::HardStop("sync_file_range offset exceeds i64"))?;
    let len_i64 =
        i64::try_from(len).map_err(|_| DcqError::HardStop("sync_file_range length exceeds i64"))?;
    let rc = call_sync_file_range(file, offset_i64, len_i64, flags);
    if rc != 0 {
        let err = std::io::Error::last_os_error();
        if !sync_file_range_unsupported_error(&err) {
            return Err(DcqError::HardStop(hard_stop_reason));
        }
    }
    Ok(())
}

#[cfg(target_os = "linux")]
pub(crate) fn runtime_proactive_writeback_sealed_range_write(
    file: &std::fs::File,
    start_bytes: u64,
    end_bytes: u64,
) -> Result<()> {
    if start_bytes < DATA_START as u64 || end_bytes < start_bytes {
        return Err(DcqError::HardStop(
            "proactive writeback sealed range outside initialized data bounds",
        ));
    }
    let len = end_bytes.saturating_sub(start_bytes);
    if len == 0 {
        return Ok(());
    }
    apply_sync_file_range_one(
        file,
        start_bytes,
        len,
        nix::libc::SYNC_FILE_RANGE_WRITE,
        "proactive sync_file_range writeback phase failed",
    )
}

#[cfg(target_os = "linux")]
pub(crate) fn runtime_proactive_writeback_sealed_range_wait_after(
    file: &std::fs::File,
    start_bytes: u64,
    end_bytes: u64,
) -> Result<()> {
    if start_bytes < DATA_START as u64 || end_bytes < start_bytes {
        return Err(DcqError::HardStop(
            "proactive writeback sealed range outside initialized data bounds",
        ));
    }
    let len = end_bytes.saturating_sub(start_bytes);
    if len == 0 {
        return Ok(());
    }
    apply_sync_file_range_one(
        file,
        start_bytes,
        len,
        nix::libc::SYNC_FILE_RANGE_WAIT_AFTER,
        "proactive sync_file_range wait phase failed",
    )
}

#[cfg(target_os = "linux")]
#[allow(unsafe_code)]
fn call_sync_file_range(
    file: &std::fs::File,
    offset: i64,
    len: i64,
    flags: nix::libc::c_uint,
) -> nix::libc::c_int {
    // SAFETY: `file` is an open descriptor for the segment file and remains
    // live for the duration of this syscall; `offset`/`len` are bounded by
    // `barrier_writeback_range` + checked integer conversions in
    // `apply_sync_file_range_phase`; `flags` are Linux
    // `SYNC_FILE_RANGE_*` constants. The syscall does not retain pointers.
    unsafe { nix::libc::sync_file_range(file.as_raw_fd(), offset, len, flags) }
}

#[cfg(target_os = "linux")]
fn sync_file_range_unsupported_error(err: &std::io::Error) -> bool {
    matches!(
        err.raw_os_error(),
        Some(nix::libc::EINVAL | nix::libc::ENOSYS | nix::libc::EOPNOTSUPP)
    )
}

#[cfg(target_os = "linux")]
struct IoUringBarrierState {
    ring: io_uring::IoUring,
    fixed_file_path: PathBuf,
    _locked_ring_memory: IoUringLockedMappings,
}

#[cfg(target_os = "linux")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct IoUringBarrierCompletion {
    saw_write: bool,
    saw_fsync: bool,
}

#[cfg(target_os = "linux")]
impl IoUringBarrierState {
    fn new(segment_path: &Path) -> Result<Self> {
        use io_uring::{opcode, IoUring, Probe};
        let storage_key = io_uring_storage_key(segment_path)?;

        let build_with_optional = || {
            let mut builder = IoUring::builder();
            builder
                .setup_sqpoll(IO_URING_SQPOLL_IDLE_MS)
                .setup_sqpoll_cpu(IO_URING_SQPOLL_CPU)
                .setup_single_issuer()
                .setup_coop_taskrun()
                .setup_defer_taskrun();
            builder.build(IO_URING_BARRIER_QUEUE_DEPTH)
        };
        let build_required_only = || {
            let mut builder = IoUring::builder();
            builder
                .setup_sqpoll(IO_URING_SQPOLL_IDLE_MS)
                .setup_sqpoll_cpu(IO_URING_SQPOLL_CPU)
                .setup_single_issuer()
                .setup_coop_taskrun();
            builder.build(IO_URING_BARRIER_QUEUE_DEPTH)
        };

        let ring = match build_with_optional() {
            Ok(ring) => ring,
            Err(err) => {
                if err.raw_os_error() == Some(nix::libc::EINVAL) {
                    build_required_only().map_err(|_| {
                        DcqError::FailClosed("io_uring setup failed for barrier backend")
                    })?
                } else {
                    return Err(DcqError::FailClosed(
                        "io_uring setup failed for barrier backend",
                    ));
                }
            }
        };
        if !ring.params().is_setup_sqpoll() || !ring.params().is_setup_single_issuer() {
            return Err(DcqError::FailClosed(
                "io_uring required setup flags not enabled",
            ));
        }
        let effective_params = io_uring_raw_params(ring.params());
        if (effective_params.flags & IO_URING_REQUIRED_SETUP_FLAGS) != IO_URING_REQUIRED_SETUP_FLAGS
        {
            return Err(DcqError::FailClosed(
                "io_uring required setup flags not enabled",
            ));
        }
        // Certified io_uring profiles require SQ/CQ ring-memory locking.
        let locked_ring_memory = IoUringLockedMappings::lock(ring.as_raw_fd(), &effective_params)?;

        let mut probe = Probe::new();
        ring.submitter()
            .register_probe(&mut probe)
            .map_err(|_| DcqError::FailClosed("io_uring opcode probe failed"))?;
        if !probe.is_supported(opcode::SyncFileRange::CODE)
            || !probe.is_supported(opcode::Fsync::CODE)
        {
            return Err(DcqError::FailClosed(
                "io_uring required opcodes unavailable",
            ));
        }

        let active_segment = OpenOptions::new()
            .read(true)
            .write(true)
            .open(segment_path)
            .map_err(|_| durability_hard_stop("io_uring barrier failed to open active segment"))?;
        ring.submitter()
            .register_files(&[active_segment.as_raw_fd()])
            .map_err(|_| DcqError::FailClosed("io_uring fixed-file registration failed"))?;
        let updated = ring
            .submitter()
            .register_files_update(IO_URING_FIXED_FILE_SLOT, &[active_segment.as_raw_fd()])
            .map_err(|_| DcqError::FailClosed("io_uring fixed-file update failed"))?;
        if updated != 1 {
            return Err(DcqError::FailClosed(
                "io_uring fixed-file update did not update one slot",
            ));
        }
        record_io_uring_setup_flags_observation(&storage_key, effective_params.flags)?;

        Ok(Self {
            ring,
            fixed_file_path: canonical_segment_path(segment_path),
            _locked_ring_memory: locked_ring_memory,
        })
    }

    fn ensure_active_segment(&mut self, segment_path: &Path) -> Result<()> {
        let canonical = canonical_segment_path(segment_path);
        if canonical == self.fixed_file_path {
            return Ok(());
        }
        let active_segment = OpenOptions::new()
            .read(true)
            .write(true)
            .open(segment_path)
            .map_err(|_| durability_hard_stop("io_uring barrier failed to open active segment"))?;
        let updated = self
            .ring
            .submitter()
            .register_files_update(IO_URING_FIXED_FILE_SLOT, &[active_segment.as_raw_fd()])
            .map_err(|_| DcqError::FailClosed("io_uring fixed-file update failed"))?;
        if updated != 1 {
            return Err(DcqError::FailClosed(
                "io_uring fixed-file update did not update one slot",
            ));
        }
        self.fixed_file_path = canonical;
        Ok(())
    }

    #[allow(unsafe_code)]
    fn submit_barrier(
        &mut self,
        committed_end_bytes_target: u64,
        include_wait_after: bool,
        writeback_range_start: u64,
    ) -> Result<IoUringBarrierCompletion> {
        use io_uring::{opcode, squeue, types};

        let (range_start, range_len) =
            barrier_writeback_range(committed_end_bytes_target, writeback_range_start)?;
        let write_entry =
            opcode::SyncFileRange::new(types::Fixed(IO_URING_FIXED_FILE_SLOT), range_len)
                .offset(range_start)
                .flags(nix::libc::SYNC_FILE_RANGE_WRITE)
                .build()
                .flags(squeue::Flags::IO_LINK)
                .user_data(IO_URING_UDATA_SFR_WRITE);
        let fsync_entry = opcode::Fsync::new(types::Fixed(IO_URING_FIXED_FILE_SLOT))
            .flags(types::FsyncFlags::DATASYNC)
            .build()
            .flags(squeue::Flags::IO_DRAIN)
            .user_data(IO_URING_UDATA_FSYNC);
        let wait_entry =
            opcode::SyncFileRange::new(types::Fixed(IO_URING_FIXED_FILE_SLOT), range_len)
                .offset(range_start)
                .flags(nix::libc::SYNC_FILE_RANGE_WAIT_AFTER)
                .build()
                .flags(squeue::Flags::IO_LINK)
                .user_data(IO_URING_UDATA_SFR_WAIT);
        let expected_cqes = if include_wait_after { 3 } else { 2 };

        {
            let mut sq = self.ring.submission();
            // SAFETY: SQEs are fully initialized and copied into SQ before they
            // go out of scope.
            unsafe {
                sq.push(&write_entry).map_err(|_| {
                    DcqError::HardStop("io_uring submission queue full during writeback phase")
                })?;
                if include_wait_after {
                    sq.push(&wait_entry).map_err(|_| {
                        DcqError::HardStop("io_uring submission queue full during wait phase")
                    })?;
                }
                sq.push(&fsync_entry).map_err(|_| {
                    DcqError::HardStop("io_uring submission queue full during fsync phase")
                })?;
            }
        }

        let submitted = self
            .ring
            .submit()
            .map_err(|_| DcqError::HardStop("io_uring submit failed for barrier backend"))?;
        if submitted == 0 {
            return Err(DcqError::HardStop("io_uring barrier submitted no SQEs"));
        }

        let mut seen = 0usize;
        let mut saw_fsync = false;
        let mut saw_write = false;
        let deadline = Instant::now() + IO_URING_CQE_POLL_TIMEOUT;
        while seen < expected_cqes {
            let mut progressed = false;
            {
                let mut completions = self.ring.completion();
                while seen < expected_cqes {
                    let Some(cqe) = completions.next() else {
                        break;
                    };
                    progressed = true;
                    if cqe.result() < 0 {
                        return Err(DcqError::HardStop("io_uring barrier CQE reported failure"));
                    }
                    if cqe.user_data() == IO_URING_UDATA_SFR_WRITE {
                        saw_write = true;
                    }
                    if cqe.user_data() == IO_URING_UDATA_FSYNC {
                        saw_fsync = true;
                    }
                    seen += 1;
                }
            }
            if seen == expected_cqes {
                break;
            }
            if !progressed {
                if Instant::now() >= deadline {
                    return Err(DcqError::HardStop(
                        "io_uring barrier completion timeout waiting for CQEs",
                    ));
                }
                std::hint::spin_loop();
            }
        }
        Ok(IoUringBarrierCompletion {
            saw_write,
            saw_fsync,
        })
    }
}

#[cfg(target_os = "linux")]
fn io_uring_storage_key(segment_path: &Path) -> Result<PathBuf> {
    let parent = segment_path.parent().ok_or(DcqError::FailClosed(
        "segment path has no parent for io_uring storage key",
    ))?;
    Ok(std::fs::canonicalize(parent).unwrap_or_else(|_| parent.to_path_buf()))
}

#[cfg(target_os = "linux")]
fn canonical_segment_path(segment_path: &Path) -> PathBuf {
    std::fs::canonicalize(segment_path).unwrap_or_else(|_| segment_path.to_path_buf())
}

#[cfg(not(target_os = "linux"))]
fn apply_io_uring_barrier(
    _segment_path: &Path,
    _committed_end_bytes_target: u64,
    _include_wait_after: bool,
    _writeback_range_start: u64,
    _flush_sequence: &mut BarrierFlushSequence,
) -> Result<()> {
    Err(DcqError::FailClosed(
        "io_uring barrier backend unsupported on this platform",
    ))
}

fn writeback_completed_end_registry() -> &'static Mutex<HashMap<SegmentGenerationKey, u64>> {
    WRITEBACK_COMPLETED_END_REGISTRY.get_or_init(|| Mutex::new(HashMap::new()))
}

fn segment_header_dirty_registry() -> &'static Mutex<HashSet<SegmentGenerationKey>> {
    SEGMENT_HEADER_DIRTY_REGISTRY.get_or_init(|| Mutex::new(HashSet::new()))
}

/// Mark SegmentHeader pages as dirtied for the current segment generation.
///
/// The next successful barrier must include SegmentHeader pages in writeback
/// range coverage for this segment generation.
pub fn mark_segment_header_writeback_dirty(segment_path: &Path) -> Result<()> {
    let (key, _capacity_bytes) =
        segment_generation_key(segment_path).map_err(map_writeback_key_error)?;
    let mut guard = segment_header_dirty_registry()
        .lock()
        .map_err(|_| DcqError::FailClosed("segment header dirty registry mutex poisoned"))?;
    guard.insert(key);
    Ok(())
}

fn segment_header_writeback_required(segment_key: &SegmentGenerationKey) -> Result<bool> {
    let guard = segment_header_dirty_registry()
        .lock()
        .map_err(|_| DcqError::FailClosed("segment header dirty registry mutex poisoned"))?;
    Ok(guard.contains(segment_key))
}

fn clear_segment_header_writeback_dirty(segment_key: &SegmentGenerationKey) -> Result<()> {
    let mut guard = segment_header_dirty_registry()
        .lock()
        .map_err(|_| DcqError::FailClosed("segment header dirty registry mutex poisoned"))?;
    guard.remove(segment_key);
    Ok(())
}

fn resolve_barrier_writeback_range_start_for_key(
    segment_key: &SegmentGenerationKey,
) -> Result<u64> {
    if segment_header_writeback_required(segment_key)? {
        Ok(0)
    } else {
        Ok(SEGMENT_HEADER_BYTES as u64)
    }
}

/// Resolve the proactive writeback range start offset for a segment generation.
///
/// Returns `0` when SegmentHeader pages were dirtied since the last successful
/// barrier; otherwise returns `SEGMENT_HEADER_BYTES`.
pub fn resolve_barrier_writeback_range_start(segment_path: &Path) -> Result<u64> {
    let (segment_key, _capacity_bytes) =
        segment_generation_key(segment_path).map_err(map_writeback_key_error)?;
    resolve_barrier_writeback_range_start_for_key(&segment_key)
}

fn observed_writeback_completed_end(key: &SegmentGenerationKey) -> Result<u64> {
    let guard = writeback_completed_end_registry()
        .lock()
        .map_err(|_| DcqError::FailClosed("writeback registry mutex poisoned"))?;
    guard.get(key).copied().ok_or(DcqError::HardStop(
        "writeback_completed_end observation missing before durability fence",
    ))
}

fn observed_writeback_completed_end_or_initial(key: &SegmentGenerationKey) -> Result<u64> {
    let guard = writeback_completed_end_registry()
        .lock()
        .map_err(|_| DcqError::FailClosed("writeback registry mutex poisoned"))?;
    Ok(guard.get(key).copied().unwrap_or(DATA_START as u64))
}

fn lock_and_validate_marker_pages(file: &File, path: &Path) -> Result<CommitMarkerPin> {
    let pin = CommitMarkerPin::lock(file).map_err(map_barrier_key_error)?;
    verify_marker_read_only_enforced(path).map_err(map_barrier_key_error)?;
    Ok(pin)
}

#[cfg(target_os = "linux")]
#[allow(unsafe_code)]
fn io_uring_raw_params(params: &io_uring::Parameters) -> linux_raw_sys::io_uring::io_uring_params {
    debug_assert_eq!(
        size_of::<io_uring::Parameters>(),
        size_of::<linux_raw_sys::io_uring::io_uring_params>()
    );
    // SAFETY: `io_uring::Parameters` is a transparent wrapper around the
    // kernel `io_uring_params` layout. We only transmute a cloned value.
    unsafe {
        std::mem::transmute::<io_uring::Parameters, linux_raw_sys::io_uring::io_uring_params>(
            params.clone(),
        )
    }
}

#[cfg(target_os = "linux")]
#[derive(Debug)]
struct IoUringLockedMappings {
    _sq_ring: LockedMapping,
    _cq_ring: Option<LockedMapping>,
    _sqes: LockedMapping,
}

#[cfg(target_os = "linux")]
impl IoUringLockedMappings {
    fn lock(ring_fd: RawFd, params: &linux_raw_sys::io_uring::io_uring_params) -> Result<Self> {
        let sq_len = params.sq_off.array as usize + params.sq_entries as usize * size_of::<u32>();
        let cq_len = params.cq_off.cqes as usize
            + params.cq_entries as usize * size_of::<linux_raw_sys::io_uring::io_uring_cqe>();
        let sqe_len =
            params.sq_entries as usize * size_of::<linux_raw_sys::io_uring::io_uring_sqe>();
        let single_mmap = (params.features & linux_raw_sys::io_uring::IORING_FEAT_SINGLE_MMAP) != 0;

        if single_mmap {
            let shared_len = sq_len.max(cq_len);
            let sq_ring = LockedMapping::map_and_lock(
                ring_fd,
                linux_raw_sys::io_uring::IORING_OFF_SQ_RING as u64,
                shared_len,
            )?;
            let sqes = LockedMapping::map_and_lock(
                ring_fd,
                linux_raw_sys::io_uring::IORING_OFF_SQES as u64,
                sqe_len,
            )?;
            return Ok(Self {
                _sq_ring: sq_ring,
                _cq_ring: None,
                _sqes: sqes,
            });
        }

        let sq_ring = LockedMapping::map_and_lock(
            ring_fd,
            linux_raw_sys::io_uring::IORING_OFF_SQ_RING as u64,
            sq_len,
        )?;
        let cq_ring = LockedMapping::map_and_lock(
            ring_fd,
            linux_raw_sys::io_uring::IORING_OFF_CQ_RING as u64,
            cq_len,
        )?;
        let sqes = LockedMapping::map_and_lock(
            ring_fd,
            linux_raw_sys::io_uring::IORING_OFF_SQES as u64,
            sqe_len,
        )?;
        Ok(Self {
            _sq_ring: sq_ring,
            _cq_ring: Some(cq_ring),
            _sqes: sqes,
        })
    }
}

#[cfg(target_os = "linux")]
#[derive(Debug)]
struct LockedMapping {
    addr: usize,
    len: usize,
}

#[cfg(target_os = "linux")]
impl LockedMapping {
    #[allow(unsafe_code)]
    fn map_and_lock(ring_fd: RawFd, offset: u64, len: usize) -> Result<Self> {
        if len == 0 {
            return Err(DcqError::FailClosed(
                "io_uring ring mapping length must be > 0",
            ));
        }
        let offset_i64 = i64::try_from(offset)
            .map_err(|_| DcqError::FailClosed("io_uring ring mapping offset overflow"))?;
        // SAFETY: `mmap` arguments are validated and we check for MAP_FAILED.
        let mapped = unsafe {
            nix::libc::mmap(
                std::ptr::null_mut(),
                len,
                nix::libc::PROT_READ | nix::libc::PROT_WRITE,
                nix::libc::MAP_SHARED,
                ring_fd,
                offset_i64,
            )
        };
        if mapped == nix::libc::MAP_FAILED {
            return Err(DcqError::FailClosed(
                "io_uring ring mmap failed for memory lock",
            ));
        }
        // SAFETY: `mapped` is a successful mmap pointer and `len` matches the
        // mapped region length.
        let mlock_rc = unsafe { nix::libc::mlock(mapped, len) };
        if mlock_rc != 0 {
            // SAFETY: `mapped` and `len` match the mapping returned by mmap.
            let _ = unsafe { nix::libc::munmap(mapped, len) };
            return Err(DcqError::FailClosed("io_uring ring memory lock failed"));
        }

        Ok(Self {
            addr: mapped as usize,
            len,
        })
    }
}

#[cfg(target_os = "linux")]
impl Drop for LockedMapping {
    #[allow(unsafe_code)]
    fn drop(&mut self) {
        if self.addr == 0 || self.len == 0 {
            return;
        }
        let ptr = self.addr as *mut core::ffi::c_void;
        // SAFETY: `ptr`/`len` pair is the one returned by `mmap` in map_and_lock.
        let _ = unsafe { nix::libc::munlock(ptr, self.len) };
        // SAFETY: `ptr`/`len` pair is the one returned by `mmap` in map_and_lock.
        let _ = unsafe { nix::libc::munmap(ptr, self.len) };
    }
}
