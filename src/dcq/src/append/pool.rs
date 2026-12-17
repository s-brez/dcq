use super::*;

/// Fixed-size append buffer pool.
#[derive(Debug, Clone)]
pub struct AppendBufferPool {
    buffers: Arc<Mutex<VecDeque<Vec<u8>>>>,
    hard_stop_on_exhaustion: bool,
}

impl AppendBufferPool {
    /// Create a fixed-size buffer pool.
    pub fn new(
        pool_size: usize,
        buffer_capacity: usize,
        hard_stop_on_exhaustion: bool,
    ) -> Result<Self> {
        if pool_size == 0 || buffer_capacity == 0 {
            return Err(DcqError::InvalidFormat(
                "pool_size/buffer_capacity",
                "must be greater than zero",
            ));
        }
        let mut buffers = VecDeque::with_capacity(pool_size);
        for _ in 0..pool_size {
            buffers.push_back(vec![0u8; buffer_capacity]);
        }
        Ok(Self {
            buffers: Arc::new(Mutex::new(buffers)),
            hard_stop_on_exhaustion,
        })
    }

    /// Acquire one buffer lease from the cold path.
    ///
    /// This pool uses a mutex and is not suitable for writer hot-path use.
    pub fn acquire_cold_path(&self) -> Result<AppendBufferLease> {
        let mut guard = self
            .buffers
            .lock()
            .map_err(|_| DcqError::FailClosed("append buffer pool mutex poisoned"))?;
        let Some(buffer) = guard.pop_front() else {
            if self.hard_stop_on_exhaustion {
                return Err(DcqError::HardStop("append buffer pool exhausted"));
            }
            return Err(DcqError::ResourceExhausted("append buffer pool exhausted"));
        };
        Ok(AppendBufferLease {
            pool: self.buffers.clone(),
            buffer: Some(buffer),
        })
    }

    /// Acquire one buffer lease from a writer hot path.
    ///
    /// This method is fail-closed post-warmup because this pool uses a mutex.
    pub fn acquire_for_writer_hot_path(
        &self,
        certified: bool,
        warmup_complete: bool,
    ) -> Result<AppendBufferLease> {
        enforce_hot_path_policy(
            certified,
            warmup_complete,
            false,
            &[],
            HotPathObservationCounts {
                observed_lock_count: 1,
                ..HotPathObservationCounts::default()
            },
        )?;
        self.acquire_cold_path()
    }

    /// Acquire one buffer lease.
    ///
    /// Equivalent to `acquire_cold_path`.
    pub fn acquire(&self) -> Result<AppendBufferLease> {
        self.acquire_cold_path()
    }

    /// Number of currently available buffers.
    pub fn available(&self) -> Result<usize> {
        let guard = self
            .buffers
            .lock()
            .map_err(|_| DcqError::FailClosed("append buffer pool mutex poisoned"))?;
        Ok(guard.len())
    }
}

/// RAII lease for one append buffer.
#[derive(Debug)]
pub struct AppendBufferLease {
    pool: Arc<Mutex<VecDeque<Vec<u8>>>>,
    buffer: Option<Vec<u8>>,
}

impl AppendBufferLease {
    /// Mutable access to leased bytes.
    pub fn as_mut_slice(&mut self) -> &mut [u8] {
        self.buffer
            .as_mut()
            .expect("lease buffer present")
            .as_mut_slice()
    }
}

impl Drop for AppendBufferLease {
    fn drop(&mut self) {
        if let Some(mut buffer) = self.buffer.take() {
            buffer.fill(0);
            if let Ok(mut guard) = self.pool.lock() {
                guard.push_back(buffer);
            }
        }
    }
}

/// Single-threaded fixed-size append buffer pool for hot-path use.
#[derive(Debug, Clone)]
pub struct AppendBufferPoolLocal {
    buffers: Vec<Vec<u8>>,
    hard_stop_on_exhaustion: bool,
}

impl AppendBufferPoolLocal {
    /// Create a local fixed-size buffer pool.
    pub fn new(
        pool_size: usize,
        buffer_capacity: usize,
        hard_stop_on_exhaustion: bool,
    ) -> Result<Self> {
        if pool_size == 0 || buffer_capacity == 0 {
            return Err(DcqError::InvalidFormat(
                "pool_size/buffer_capacity",
                "must be greater than zero",
            ));
        }
        let mut buffers = Vec::with_capacity(pool_size);
        for _ in 0..pool_size {
            buffers.push(vec![0u8; buffer_capacity]);
        }
        Ok(Self {
            buffers,
            hard_stop_on_exhaustion,
        })
    }

    /// Acquire one local buffer lease.
    pub fn acquire(&mut self) -> Result<AppendBufferLeaseLocal<'_>> {
        let Some(buffer) = self.buffers.pop() else {
            if self.hard_stop_on_exhaustion {
                return Err(DcqError::HardStop("append buffer pool exhausted"));
            }
            return Err(DcqError::ResourceExhausted("append buffer pool exhausted"));
        };
        Ok(AppendBufferLeaseLocal {
            pool: self,
            buffer: Some(buffer),
        })
    }

    /// Number of currently available local buffers.
    pub fn available(&self) -> usize {
        self.buffers.len()
    }
}

/// RAII lease for one local append buffer.
#[derive(Debug)]
pub struct AppendBufferLeaseLocal<'a> {
    pool: &'a mut AppendBufferPoolLocal,
    buffer: Option<Vec<u8>>,
}

impl AppendBufferLeaseLocal<'_> {
    /// Mutable access to leased bytes.
    pub fn as_mut_slice(&mut self) -> &mut [u8] {
        self.buffer
            .as_mut()
            .expect("lease buffer present")
            .as_mut_slice()
    }
}

impl Drop for AppendBufferLeaseLocal<'_> {
    fn drop(&mut self) {
        if let Some(mut buffer) = self.buffer.take() {
            buffer.fill(0);
            self.pool.buffers.push(buffer);
        }
    }
}
