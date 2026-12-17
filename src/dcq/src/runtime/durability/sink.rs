use super::*;

impl RuntimeRawCaptureSink {
    /// Create a sink with preallocated staging sized to `max_raw_record_bytes`.
    pub fn new(max_raw_record_bytes: u32) -> Result<Self> {
        if max_raw_record_bytes == 0 {
            return Err(DcqError::FailClosed(
                "runtime raw ingress sink requires max_raw_record_bytes > 0",
            ));
        }
        Ok(Self {
            max_raw_record_bytes: max_raw_record_bytes as usize,
            staged_payload: vec![0u8; max_raw_record_bytes as usize],
            staged_len: 0,
            staged_present: false,
            no_bp_observation: NoBpHotPathRuntimeObservation::default(),
            bp_observation: BpHotPathRuntimeObservation::default(),
        })
    }

    /// Stage one payload for a subsequent durability commit.
    pub fn stage_raw_payload(&mut self, payload: &[u8]) -> Result<()> {
        if self.staged_present {
            return Self::reject_uncommitted_staged_overwrite();
        }
        self.no_bp_observation
            .observe_preallocated_append(payload.len(), self.max_raw_record_bytes);
        self.bp_observation
            .observe_preallocated_append(payload.len(), self.max_raw_record_bytes);
        if payload.len() > self.max_raw_record_bytes {
            return Err(DcqError::HardStop(
                "raw ingress payload exceeds configured max_raw_record_bytes",
            ));
        }
        self.staged_payload[..payload.len()].copy_from_slice(payload);
        self.staged_len = payload.len();
        self.staged_present = true;
        Ok(())
    }

    /// Return the preallocated FastQueue read target for direct no-bp staging.
    pub(crate) fn no_bp_staging_buffer_mut(&mut self) -> Result<&mut [u8]> {
        if self.staged_present {
            return Err(DcqError::HardStop(RAW_CAPTURE_STAGED_PAYLOAD_HARD_STOP));
        }
        Ok(self.staged_payload.as_mut_slice())
    }

    /// Mark the first `len` bytes in the staging buffer as the staged payload.
    pub(crate) fn commit_no_bp_staged_len(&mut self, len: usize) -> Result<()> {
        if self.staged_present {
            return Self::reject_uncommitted_staged_overwrite();
        }
        self.no_bp_observation
            .observe_preallocated_append(len, self.max_raw_record_bytes);
        if len > self.max_raw_record_bytes {
            return Err(DcqError::HardStop(
                "raw ingress payload exceeds configured max_raw_record_bytes",
            ));
        }
        self.staged_len = len;
        self.staged_present = true;
        Ok(())
    }

    /// Return true when a staged payload is available.
    pub fn has_staged_payload(&self) -> bool {
        self.staged_present
    }

    pub(crate) fn staged_payload(&self) -> Option<&[u8]> {
        if self.staged_present {
            Some(&self.staged_payload[..self.staged_len])
        } else {
            None
        }
    }

    pub(crate) fn clear_staged_payload(&mut self) {
        self.staged_len = 0;
        self.staged_present = false;
    }

    #[cold]
    #[inline(never)]
    pub(crate) fn reject_uncommitted_staged_overwrite() -> Result<()> {
        Err(DcqError::HardStop(RAW_CAPTURE_STAGED_PAYLOAD_HARD_STOP))
    }
}

impl RawCaptureSink for RuntimeRawCaptureSink {
    fn append_raw(&mut self, payload: &[u8]) -> Result<()> {
        self.stage_raw_payload(payload)
    }

    fn raw_capture_staging_available(&self) -> bool {
        !self.staged_present
    }

    fn no_bp_hot_path_contract(&self) -> NoBpHotPathSinkContract {
        NoBpHotPathSinkContract::strict()
    }

    fn no_bp_hot_path_runtime_observation(&self) -> Option<NoBpHotPathRuntimeObservation> {
        Some(self.no_bp_observation)
    }

    fn append_raw_no_bp_hot_path(&mut self, payload: &[u8]) -> Result<()> {
        self.stage_raw_payload(payload)
    }

    fn no_bp_direct_read_buffer_mut(&mut self) -> Option<&mut [u8]> {
        self.no_bp_staging_buffer_mut().ok()
    }

    fn commit_no_bp_direct_read_len(&mut self, len: usize) -> Result<()> {
        self.commit_no_bp_staged_len(len)
    }

    fn bp_hot_path_contract(&self) -> BpHotPathSinkContract {
        BpHotPathSinkContract::strict()
    }

    fn bp_hot_path_runtime_observation(&self) -> Option<BpHotPathRuntimeObservation> {
        Some(self.bp_observation)
    }

    fn append_raw_bp_hot_path(&mut self, payload: &[u8]) -> Result<()> {
        self.stage_raw_payload(payload)
    }
}

impl crate::ingest::NoBpDirectReadSink for RuntimeRawCaptureSink {
    fn no_bp_direct_read_buffer_mut_required(&mut self) -> &mut [u8] {
        self.no_bp_staging_buffer_mut().expect(
            "validated runtime raw ingress sink must not hold an uncommitted staged payload",
        )
    }
}
