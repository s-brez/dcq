impl RecoveryScanIoBackend {
    /// Parse backend label from configuration.
    pub fn from_config_label(label: &str) -> Result<Self> {
        match label {
            "mmap_prefault" => Ok(Self::MmapPrefault),
            "pread" => Ok(Self::Pread),
            "pread_dontcache" => Ok(Self::PreadDontcache),
            _ => Err(DcqError::FailClosed("scan_io_backend is unsupported")),
        }
    }

    /// Validate platform/backend compatibility.
    pub fn validate_platform(self) -> Result<()> {
        let _ = self;
        Ok(())
    }
}

fn resolve_scan_backend(requested: RecoveryScanIoBackend) -> ResolvedScanBackend {
    #[cfg(target_os = "linux")]
    {
        ResolvedScanBackend {
            requested,
            effective: requested,
            fallback_reason: None,
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        let effective = match requested {
            RecoveryScanIoBackend::MmapPrefault => RecoveryScanIoBackend::MmapPrefault,
            RecoveryScanIoBackend::Pread | RecoveryScanIoBackend::PreadDontcache => {
                RecoveryScanIoBackend::MmapPrefault
            }
        };
        let fallback_reason = if effective != requested {
            Some("backend_unsupported_platform_fallback")
        } else {
            None
        };
        ResolvedScanBackend {
            requested,
            effective,
            fallback_reason,
        }
    }
}

impl RecoveryScanReader {
    fn open(
        segment_path: &Path,
        scan_io_backend: RecoveryScanIoBackend,
        deadline: Option<RecoveryScanLimit>,
    ) -> std::io::Result<Self> {
        let file = File::open(segment_path)?;
        let hint_file = File::open(segment_path).ok();
        let mut mmap_setup_failed = false;
        let mmap = if scan_io_backend == RecoveryScanIoBackend::MmapPrefault {
            match map_read_only_prefault(&file) {
                Ok(mmap) => Some(mmap),
                Err(_) => {
                    mmap_setup_failed = true;
                    None
                }
            }
        } else {
            None
        };

        Ok(Self {
            file,
            deadline,
            hint_file,
            scan_io_backend,
            mmap,
            mmap_setup_failed,
            positioned_fallback_used: false,
        })
    }

    fn check_deadline(&self) -> Result<()> {
        check_scan_limit(self.deadline.as_ref())
    }

    fn hint_file(&self) -> Option<&File> {
        self.hint_file.as_ref()
    }

    fn mmap_setup_failed(&self) -> bool {
        self.mmap_setup_failed
    }

    fn positioned_fallback_used(&self) -> bool {
        self.positioned_fallback_used
    }

    fn switch_backend(&mut self, scan_io_backend: RecoveryScanIoBackend) {
        if self.scan_io_backend == scan_io_backend {
            return;
        }
        self.scan_io_backend = scan_io_backend;
        if scan_io_backend == RecoveryScanIoBackend::MmapPrefault && self.mmap.is_none() {
            match map_read_only_prefault(&self.file) {
                Ok(mmap) => {
                    self.mmap = Some(mmap);
                    self.mmap_setup_failed = false;
                }
                Err(_) => {
                    self.mmap_setup_failed = true;
                }
            }
        }
    }

    fn read_exact_at(&mut self, offset: u64, out: &mut [u8]) -> std::io::Result<()> {
        if out.is_empty() {
            return Ok(());
        }
        if self.scan_io_backend == RecoveryScanIoBackend::MmapPrefault {
            if let Some(bytes) = self.mapped_range(offset, out.len()) {
                out.copy_from_slice(bytes);
                return Ok(());
            }
            self.positioned_fallback_used = true;
        }
        read_exact_at_platform(&self.file, offset, out)
    }

    fn read_range_at<'a>(
        &'a mut self,
        offset: u64,
        len: usize,
        scratch: &'a mut Vec<u8>,
    ) -> std::io::Result<&'a [u8]> {
        if len == 0 {
            scratch.clear();
            return Ok(scratch.as_slice());
        }
        if self.scan_io_backend == RecoveryScanIoBackend::MmapPrefault {
            if let Some((start, end)) = self.mapped_range_bounds(offset, len) {
                let mmap = self.mmap.as_ref().expect("mapped range requires mmap");
                return Ok(&mmap[start..end]);
            }
            self.positioned_fallback_used = true;
        }
        if scratch.len() != len {
            scratch.resize(len, 0);
        }
        read_exact_at_platform(&self.file, offset, scratch.as_mut_slice())?;
        Ok(scratch.as_slice())
    }

    fn mapped_range(&self, offset: u64, len: usize) -> Option<&[u8]> {
        let (start, end) = self.mapped_range_bounds(offset, len)?;
        self.mmap.as_ref()?.get(start..end)
    }

    fn mapped_range_bounds(&self, offset: u64, len: usize) -> Option<(usize, usize)> {
        let mmap = self.mmap.as_ref()?;
        let start = usize::try_from(offset).ok()?;
        let end = start.checked_add(len)?;
        (end <= mmap.len()).then_some((start, end))
    }
}

#[allow(unsafe_code)]
fn map_read_only_prefault(file: &File) -> std::io::Result<Mmap> {
    // SAFETY: recovery opens a dedicated read-only scan fd, maps it read-only,
    // and borrows only range-checked slices while RecoveryScanReader owns the
    // mapping for the duration of the segment scan. Recovery intentionally maps
    // lazily: full-file MAP_POPULATE can dominate restart latency on large
    // segment files before bounded committed-range scans begin.
    unsafe { MmapOptions::new().map(file) }
}

/// Resolved startup scan pipeline configuration.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ResolvedStartupScanPipeline {
    /// Pipeline mode enabled when true.
    pub enabled: bool,
    /// Effective page-aligned window size.
    pub window_bytes: u64,
    /// Effective bounded pipeline depth.
    pub pipeline_depth: u32,
    /// Runtime page size used for page-aligned hints.
    pub page_size: u64,
}

impl Default for RecoveryScanConfig {
    fn default() -> Self {
        Self {
            max_uncommitted_bytes_resolved: DEFAULT_MAX_UNCOMMITTED_BYTES_RESOLVED,
            block_bytes_total_max: DEFAULT_BLOCK_BYTES_TOTAL_MAX,
            page_size: DEFAULT_PAGE_SIZE,
            replay_recovery_scan_bytes_max: DEFAULT_REPLAY_RECOVERY_SCAN_BYTES_MAX,
            replay_index_checkpoint_required: DEFAULT_REPLAY_INDEX_CHECKPOINT_REQUIRED,
            scan_io_backend: RecoveryScanIoBackend::MmapPrefault,
            startup_scan_window_bytes: DEFAULT_STARTUP_SCAN_WINDOW_BYTES,
            startup_scan_pipeline_depth: DEFAULT_STARTUP_SCAN_PIPELINE_DEPTH,
        }
    }
}

impl RecoveryScanConfig {
    fn validate(self) -> Result<Self> {
        if self.block_bytes_total_max == 0
            || self.page_size == 0
            || self.replay_recovery_scan_bytes_max == 0
            || self.startup_scan_pipeline_depth == 0
        {
            return Err(DcqError::InvalidFormat(
                "recovery_scan_config",
                "block/page/replay bounds must be > 0 and pipeline depth must be >= 1",
            ));
        }
        self.scan_io_backend.validate_platform()?;
        Ok(self)
    }

    fn tail_scan_bytes_max(self) -> u64 {
        self.max_uncommitted_bytes_resolved
            .saturating_add(self.block_bytes_total_max.saturating_mul(2))
            .saturating_add(self.page_size)
    }
}

/// Resolve startup scan pipeline knobs with clamping and page-alignment rules.
pub fn resolve_startup_scan_pipeline(
    config: RecoveryScanConfig,
) -> Result<ResolvedStartupScanPipeline> {
    let config = config.validate()?;
    if config.startup_scan_window_bytes == 0 {
        return Ok(ResolvedStartupScanPipeline {
            enabled: false,
            window_bytes: 0,
            pipeline_depth: 1,
            page_size: config.page_size,
        });
    }

    let window_bound = config
        .tail_scan_bytes_max()
        .min(config.replay_recovery_scan_bytes_max);
    let mut window = config.startup_scan_window_bytes.min(window_bound);
    window = align_up(window as usize, config.page_size as usize) as u64;
    if window > window_bound {
        window = window_bound - (window_bound % config.page_size);
    }
    if window == 0 {
        return Err(DcqError::HardStop(
            "startup_scan_window_bytes collapsed to zero after bounded page alignment",
        ));
    }

    Ok(ResolvedStartupScanPipeline {
        enabled: true,
        window_bytes: window,
        pipeline_depth: config.startup_scan_pipeline_depth,
        page_size: config.page_size,
    })
}
