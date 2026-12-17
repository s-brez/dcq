use super::*;

/// Committed-only tailer.
#[derive(Debug)]
pub struct TailerCommitted {
    path: PathBuf,
    read_view: Option<TailerReadView>,
    fallback_block: Vec<u8>,
    fallback_block_offset: Option<u64>,
    fallback_block_len: usize,
    force_positioned_read: bool,
    block_bytes_total_max: usize,
    offset: u64,
}

#[derive(Debug)]
struct TailerReadView {
    file: File,
    mmap: Option<Mmap>,
}

impl TailerCommitted {
    /// Create a tailer starting at DATA_START.
    pub fn new(path: &Path) -> Self {
        Self {
            path: path.to_path_buf(),
            read_view: None,
            fallback_block: Vec::new(),
            fallback_block_offset: None,
            fallback_block_len: 0,
            force_positioned_read: false,
            block_bytes_total_max: COMMITTED_TAILER_BLOCK_BYTES_TOTAL_MAX_DEFAULT,
            offset: DATA_START as u64,
        }
    }

    /// Create a tailer with an explicit committed block-size bound.
    pub fn new_with_block_bytes_total_max(path: &Path, block_bytes_total_max: usize) -> Self {
        Self {
            path: path.to_path_buf(),
            read_view: None,
            fallback_block: Vec::new(),
            fallback_block_offset: None,
            fallback_block_len: 0,
            force_positioned_read: false,
            block_bytes_total_max,
            offset: DATA_START as u64,
        }
    }

    /// Next verified block boundary for resuming this committed page.
    pub fn next_block_offset(&self) -> u64 {
        self.offset
    }

    /// Resume a bounded cold read at a block boundary retained by the previous page.
    pub fn resume_committed_page(
        path: &Path,
        offset: u64,
        block_bytes_total_max: usize,
    ) -> Result<Self> {
        if offset < DATA_START as u64 || block_bytes_total_max == 0 {
            return Err(DcqError::HardStop(
                "invalid committed page offset or block limit",
            ));
        }
        let mut reader = Self::new_with_block_bytes_total_max(path, block_bytes_total_max);
        reader.offset = offset;
        reader.force_positioned_read = true;
        Ok(reader)
    }

    /// Create a tailer that uses positioned reads instead of read-only mmap.
    #[doc(hidden)]
    pub fn new_positioned_read_for_test(path: &Path) -> Self {
        Self {
            path: path.to_path_buf(),
            read_view: None,
            fallback_block: Vec::new(),
            fallback_block_offset: None,
            fallback_block_len: 0,
            force_positioned_read: true,
            block_bytes_total_max: COMMITTED_TAILER_BLOCK_BYTES_TOTAL_MAX_DEFAULT,
            offset: DATA_START as u64,
        }
    }

    /// Read next committed block bytes.
    ///
    /// Returns a borrowed slice over the committed block read from the committed
    /// segment file into an internal buffer so read faults are surfaced through
    /// DCQ error handling.
    pub fn next_committed_block(&mut self, committed_end_bytes: u64) -> Result<Option<&[u8]>> {
        crate::failpoints::maybe_fail("CP-020")?;
        if self.offset >= committed_end_bytes {
            return Ok(None);
        }

        self.ensure_io_state()?;

        let offset = self.offset;
        let header = self.read_block_header(offset)?;
        let block_total = header.block_bytes_total as usize;
        if block_total < BLOCK_HEADER_BYTES + BLOCK_FOOTER_BYTES {
            return Err(DcqError::HardStop(
                "committed-only tailer observed invalid block size",
            ));
        }
        if block_total > self.block_bytes_total_max {
            return Err(DcqError::HardStop(
                "committed-only tailer observed block above configured max",
            ));
        }

        let block_end = offset.saturating_add(header.block_bytes_total as u64);
        if block_end > committed_end_bytes {
            return Err(DcqError::HardStop(
                "committed-only tailer observed block past committed boundary",
            ));
        }

        self.validate_block_slice_once(offset, block_total, &header)?;
        self.offset = block_end;
        let block_bytes = self.block_slice(offset, block_total)?;
        Ok(Some(block_bytes))
    }

    fn validate_block_slice_once(
        &mut self,
        offset: u64,
        block_total: usize,
        header: &BlockHeader,
    ) -> Result<()> {
        let block_bytes = self.block_slice(offset, block_total)?;
        validate_committed_block_bytes(header, block_bytes)
    }

    fn ensure_io_state(&mut self) -> Result<()> {
        if self.read_view.is_none() {
            self.read_view = Some(TailerReadView::open(
                &self.path,
                self.force_positioned_read,
            )?);
        }
        Ok(())
    }

    fn read_block_header(&mut self, offset: u64) -> Result<BlockHeader> {
        let header_bytes = self.block_slice(offset, BLOCK_HEADER_BYTES)?;
        let mut raw = [0u8; BLOCK_HEADER_BYTES];
        raw.copy_from_slice(header_bytes);
        BlockHeader::from_bytes(&raw).map_err(|_| DcqError::HardStop("CORRUPT_COMMITTED"))
    }

    fn block_slice(&mut self, offset: u64, len: usize) -> Result<&[u8]> {
        if len > self.block_bytes_total_max {
            return Err(DcqError::HardStop(
                "committed-only tailer read exceeds configured block max",
            ));
        }
        if let Some((start, end)) = self.mapped_range(offset, len) {
            let mmap = self
                .read_view
                .as_ref()
                .and_then(|view| view.mmap.as_ref())
                .ok_or(DcqError::HardStop(
                    "committed-only tailer mmap range resolved without active mmap",
                ))?;
            return Ok(&mmap[start..end]);
        }

        if self.fallback_block_offset == Some(offset) && self.fallback_block_len >= len {
            return Ok(&self.fallback_block[..len]);
        }
        if self.fallback_block_offset == Some(offset)
            && self.fallback_block_len > 0
            && self.fallback_block_len < len
        {
            let already_read = self.fallback_block_len;
            self.fallback_block.resize(len, 0);
            let read_view = self
                .read_view
                .as_ref()
                .ok_or(DcqError::HardStop("committed-only tailer file not open"))?;
            read_exact_at(
                &read_view.file,
                &mut self.fallback_block[already_read..len],
                offset.saturating_add(already_read as u64),
            )?;
            self.fallback_block_len = len;
            return Ok(&self.fallback_block[..len]);
        }
        if self.fallback_block.len() < len {
            self.fallback_block.resize(len, 0);
        }
        let read_view = self
            .read_view
            .as_ref()
            .ok_or(DcqError::HardStop("committed-only tailer file not open"))?;
        read_exact_at(&read_view.file, &mut self.fallback_block[..len], offset)?;
        self.fallback_block_offset = Some(offset);
        self.fallback_block_len = len;
        Ok(&self.fallback_block[..len])
    }

    fn mapped_range(&self, offset: u64, len: usize) -> Option<(usize, usize)> {
        let mmap = self.read_view.as_ref()?.mmap.as_ref()?;
        let start = usize::try_from(offset).ok()?;
        let end = start.checked_add(len)?;
        if end <= mmap.len() {
            Some((start, end))
        } else {
            None
        }
    }
}

impl TailerReadView {
    fn open(path: &Path, force_positioned_read: bool) -> Result<Self> {
        let file = File::open(path)?;
        let mmap = if force_positioned_read {
            None
        } else {
            map_read_only(&file).ok()
        };
        Ok(Self { file, mmap })
    }
}

#[allow(unsafe_code)]
fn map_read_only(file: &File) -> std::io::Result<Mmap> {
    // SAFETY: the file is opened for read-only tailing, the returned mapping is
    // read-only, and all slices handed to callers are range-checked against the
    // mapping length while the mapping is owned by TailerReadView.
    unsafe { MmapOptions::new().map(file) }
}

fn validate_committed_block_bytes(header: &BlockHeader, block_bytes: &[u8]) -> Result<()> {
    if block_bytes.len() < BLOCK_HEADER_BYTES + BLOCK_FOOTER_BYTES {
        return Err(DcqError::HardStop(
            "committed-only tailer observed truncated block",
        ));
    }

    let footer_offset = block_bytes.len() - BLOCK_FOOTER_BYTES;
    let footer_bytes: [u8; BLOCK_FOOTER_BYTES] = block_bytes[footer_offset..]
        .try_into()
        .expect("footer slice");
    let footer = BlockFooter::from_bytes(&footer_bytes)
        .map_err(|_| DcqError::HardStop("CORRUPT_COMMITTED"))?;
    if footer.block_bytes_total_copy != header.block_bytes_total
        || footer.record_count_copy != header.record_count
    {
        return Err(DcqError::HardStop(
            "committed-only tailer observed header/footer mismatch",
        ));
    }

    let records_offset = BLOCK_HEADER_BYTES;
    let records_end = records_offset
        .checked_add(header.records_bytes as usize)
        .ok_or(DcqError::HardStop(
            "committed-only tailer records range overflow",
        ))?;
    if records_end > footer_offset {
        return Err(DcqError::HardStop(
            "committed-only tailer observed invalid record-region bounds",
        ));
    }
    let records = &block_bytes[records_offset..records_end];
    if crate::crc32c::crc32c_of(records) != footer.block_crc32c {
        return Err(DcqError::HardStop(
            "committed-only tailer observed record-region CRC mismatch",
        ));
    }
    if header.tail_pad_bytes as usize > records.len() {
        return Err(DcqError::HardStop(
            "committed-only tailer observed tail_pad_bytes outside record region",
        ));
    }
    if header.tail_pad_bytes > 0 {
        let tail_start = records.len() - header.tail_pad_bytes as usize;
        if records[tail_start..].iter().any(|byte| *byte != 0) {
            return Err(DcqError::HardStop(
                "committed-only tailer observed non-zero tail_pad_bytes",
            ));
        }
    }

    Ok(())
}
