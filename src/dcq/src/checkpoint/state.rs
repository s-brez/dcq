use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};
use std::sync::atomic::{fence, AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, OnceLock, RwLock};

use super::*;

/// Lock-free tailer checkpoint publication handle.
#[derive(Debug, Clone)]
pub struct TailerCheckpointStateHandle {
    tailer_id: u32,
    state: Arc<TailerCheckpointState>,
}

impl TailerCheckpointStateHandle {
    /// Return the pinned tailer id for this state handle.
    pub const fn tailer_id(&self) -> u32 {
        self.tailer_id
    }

    /// Publish one committed checkpoint state update.
    ///
    /// Updates are monotonic by `(epoch, seq)` and published via a seqlock-like
    /// copy protocol so barrier-lane snapshot reads never block writer/tailer
    /// update threads.
    pub fn publish(
        &self,
        epoch: u64,
        seq: u64,
        end_bytes_at_emit: u64,
        payload: &[u8],
    ) -> Result<()> {
        self.state.publish(epoch, seq, end_bytes_at_emit, payload)
    }
}

#[derive(Debug)]
pub(super) struct TailerCheckpointState {
    version: AtomicU64,
    published: AtomicBool,
    epoch: AtomicU64,
    seq: AtomicU64,
    end_bytes_at_emit: AtomicU64,
    payload_len: AtomicU32,
    payload_words: [AtomicU64; CHECKPOINT_PAYLOAD_WORDS],
}

impl TailerCheckpointState {
    pub(super) fn new() -> Self {
        Self {
            version: AtomicU64::new(0),
            published: AtomicBool::new(false),
            epoch: AtomicU64::new(0),
            seq: AtomicU64::new(0),
            end_bytes_at_emit: AtomicU64::new(0),
            payload_len: AtomicU32::new(0),
            payload_words: std::array::from_fn(|_| AtomicU64::new(0)),
        }
    }

    pub(super) fn publish(
        &self,
        epoch: u64,
        seq: u64,
        end_bytes_at_emit: u64,
        payload: &[u8],
    ) -> Result<()> {
        if payload.len() > CHECKPOINT_ENTRY_PAYLOAD_MAX {
            return Err(DcqError::InvalidFormat(
                "checkpoint_payload_len",
                "payload exceeds entry payload cap",
            ));
        }

        if self.published.load(Ordering::Acquire) {
            let (current_epoch, current_seq) = self.snapshot_position().ok_or(
                DcqError::HardStop("checkpoint state published flag/state mismatch"),
            )?;
            if (epoch, seq) < (current_epoch, current_seq) {
                return Err(DcqError::HardStop(
                    "checkpoint state update regressed epoch/seq monotonicity",
                ));
            }
        }

        let start_version = self.begin_publish_cas();
        self.store_published_fields(epoch, seq, end_bytes_at_emit, payload);
        self.finish_publish(start_version);
        Ok(())
    }

    #[cfg(test)]
    #[inline]
    pub(super) fn publish_single_writer_monotonic(
        &self,
        epoch: u64,
        seq: u64,
        end_bytes_at_emit: u64,
        payload: &[u8],
    ) -> Result<()> {
        if payload.len() > CHECKPOINT_ENTRY_PAYLOAD_MAX {
            return Err(DcqError::InvalidFormat(
                "checkpoint_payload_len",
                "payload exceeds entry payload cap",
            ));
        }

        #[cfg(debug_assertions)]
        if self.published.load(Ordering::Acquire) {
            let (current_epoch, current_seq) = self.snapshot_position().ok_or(
                DcqError::HardStop("checkpoint state published flag/state mismatch"),
            )?;
            debug_assert!(
                (epoch, seq) >= (current_epoch, current_seq),
                "single-writer checkpoint publication regressed epoch/seq"
            );
        }

        let start_version = self.begin_publish_single_writer();
        self.store_published_fields(epoch, seq, end_bytes_at_emit, payload);
        self.finish_publish(start_version);
        Ok(())
    }

    #[inline]
    fn begin_publish_cas(&self) -> u64 {
        loop {
            let current = self.version.load(Ordering::Acquire);
            if (current & 1) != 0 {
                std::hint::spin_loop();
                continue;
            }
            if self
                .version
                .compare_exchange(current, current + 1, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
            {
                return current;
            }
            std::hint::spin_loop();
        }
    }

    #[cfg(test)]
    #[inline]
    fn begin_publish_single_writer(&self) -> u64 {
        loop {
            let current = self.version.load(Ordering::Acquire);
            if (current & 1) != 0 {
                std::hint::spin_loop();
                continue;
            }
            let previous = self.version.swap(current + 1, Ordering::AcqRel);
            debug_assert_eq!(previous, current);
            return current;
        }
    }

    #[inline]
    fn store_published_fields(&self, epoch: u64, seq: u64, end_bytes_at_emit: u64, payload: &[u8]) {
        let mut chunks = payload.chunks_exact(CHECKPOINT_PAYLOAD_WORD_BYTES);
        for (index, word) in chunks.by_ref().enumerate() {
            self.payload_words[index].store(
                u64::from_le_bytes(word.try_into().expect("payload word")),
                Ordering::Relaxed,
            );
        }
        let remainder = chunks.remainder();
        if !remainder.is_empty() {
            let mut word = [0u8; CHECKPOINT_PAYLOAD_WORD_BYTES];
            word[..remainder.len()].copy_from_slice(remainder);
            self.payload_words[payload_word_count(payload.len()) - 1]
                .store(u64::from_le_bytes(word), Ordering::Relaxed);
        }
        self.payload_len
            .store(payload.len() as u32, Ordering::Relaxed);
        self.end_bytes_at_emit
            .store(end_bytes_at_emit, Ordering::Relaxed);
        self.seq.store(seq, Ordering::Relaxed);
        self.epoch.store(epoch, Ordering::Relaxed);
    }

    #[inline]
    fn finish_publish(&self, start_version: u64) {
        fence(Ordering::Release);
        self.version.store(start_version + 2, Ordering::Release);
        self.published.store(true, Ordering::Release);
    }

    fn snapshot_position(&self) -> Option<(u64, u64)> {
        if !self.published.load(Ordering::Acquire) {
            return None;
        }

        loop {
            let before = self.version.load(Ordering::Acquire);
            if (before & 1) != 0 {
                std::hint::spin_loop();
                continue;
            }
            let epoch = self.epoch.load(Ordering::Relaxed);
            let seq = self.seq.load(Ordering::Relaxed);
            fence(Ordering::Acquire);
            let after = self.version.load(Ordering::Acquire);
            if before == after {
                return Some((epoch, seq));
            }
            std::hint::spin_loop();
        }
    }

    pub(super) fn snapshot(&self) -> Option<(u64, u64, u64, Vec<u8>)> {
        if !self.published.load(Ordering::Acquire) {
            return None;
        }

        loop {
            let before = self.version.load(Ordering::Acquire);
            if (before & 1) != 0 {
                std::hint::spin_loop();
                continue;
            }
            let epoch = self.epoch.load(Ordering::Relaxed);
            let seq = self.seq.load(Ordering::Relaxed);
            let end_bytes_at_emit = self.end_bytes_at_emit.load(Ordering::Relaxed);
            let payload_len = self.payload_len.load(Ordering::Relaxed) as usize;
            if payload_len > CHECKPOINT_ENTRY_PAYLOAD_MAX {
                return None;
            }
            let mut payload_fixed = [0u8; CHECKPOINT_ENTRY_PAYLOAD_MAX];
            for (index, word) in self
                .payload_words
                .iter()
                .take(payload_word_count(payload_len))
                .enumerate()
            {
                let start = index * CHECKPOINT_PAYLOAD_WORD_BYTES;
                payload_fixed[start..start + CHECKPOINT_PAYLOAD_WORD_BYTES]
                    .copy_from_slice(&word.load(Ordering::Relaxed).to_le_bytes());
            }
            fence(Ordering::Acquire);
            let after = self.version.load(Ordering::Acquire);
            if before == after {
                return Some((
                    epoch,
                    seq,
                    end_bytes_at_emit,
                    payload_fixed[..payload_len].to_vec(),
                ));
            }
            std::hint::spin_loop();
        }
    }

    fn snapshot_into(
        &self,
        payload_out: &mut [u8; CHECKPOINT_ENTRY_PAYLOAD_MAX],
    ) -> Option<(u64, u64, u64, usize)> {
        if !self.published.load(Ordering::Acquire) {
            return None;
        }

        loop {
            let before = self.version.load(Ordering::Acquire);
            if (before & 1) != 0 {
                std::hint::spin_loop();
                continue;
            }
            let epoch = self.epoch.load(Ordering::Relaxed);
            let seq = self.seq.load(Ordering::Relaxed);
            let end_bytes_at_emit = self.end_bytes_at_emit.load(Ordering::Relaxed);
            let payload_len = self.payload_len.load(Ordering::Relaxed) as usize;
            if payload_len > CHECKPOINT_ENTRY_PAYLOAD_MAX {
                return None;
            }
            for (index, word) in self
                .payload_words
                .iter()
                .take(payload_word_count(payload_len))
                .enumerate()
            {
                let start = index * CHECKPOINT_PAYLOAD_WORD_BYTES;
                payload_out[start..start + CHECKPOINT_PAYLOAD_WORD_BYTES]
                    .copy_from_slice(&word.load(Ordering::Relaxed).to_le_bytes());
            }
            fence(Ordering::Acquire);
            let after = self.version.load(Ordering::Acquire);
            if before == after {
                return Some((epoch, seq, end_bytes_at_emit, payload_len));
            }
            std::hint::spin_loop();
        }
    }
}

#[inline]
fn payload_word_count(payload_len: usize) -> usize {
    payload_len.div_ceil(CHECKPOINT_PAYLOAD_WORD_BYTES)
}

type SegmentCheckpointStates = BTreeMap<u32, Arc<TailerCheckpointState>>;
static SEGMENT_CHECKPOINT_STATES: OnceLock<RwLock<HashMap<PathBuf, Arc<SegmentCheckpointStates>>>> =
    OnceLock::new();

pub(super) fn segment_checkpoint_states(
) -> &'static RwLock<HashMap<PathBuf, Arc<SegmentCheckpointStates>>> {
    SEGMENT_CHECKPOINT_STATES.get_or_init(|| RwLock::new(HashMap::new()))
}

fn canonical_path_for_registry(path: &Path) -> PathBuf {
    std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf())
}

pub(super) fn load_segment_checkpoint_states(
    segment_path: &Path,
) -> Result<Option<Arc<SegmentCheckpointStates>>> {
    let key = canonical_path_for_registry(segment_path);
    for attempt in 0..CHECKPOINT_REGISTRY_TRY_LOCK_SPINS {
        match segment_checkpoint_states().try_read() {
            Ok(guard) => return Ok(guard.get(&key).cloned()),
            Err(std::sync::TryLockError::WouldBlock) => {
                if attempt < 64 {
                    std::hint::spin_loop();
                } else {
                    std::thread::yield_now();
                }
            }
            Err(std::sync::TryLockError::Poisoned(_)) => {
                return Err(DcqError::FailClosed(
                    "checkpoint state registry mutex poisoned",
                ));
            }
        }
    }
    load_segment_checkpoint_states_blocking(&key)
}

#[cold]
fn load_segment_checkpoint_states_blocking(
    key: &Path,
) -> Result<Option<Arc<SegmentCheckpointStates>>> {
    let guard = segment_checkpoint_states()
        .read()
        .map_err(|_| DcqError::FailClosed("checkpoint state registry mutex poisoned"))?;
    Ok(guard.get(key).cloned())
}

/// Register one tailer checkpoint state for one segment.
pub fn register_tailer_checkpoint_state(
    segment_path: &Path,
    tailer_id: u32,
) -> Result<TailerCheckpointStateHandle> {
    register_tailer_checkpoint_state_with_allowed_tailer_ids(
        segment_path,
        tailer_id,
        &SUPPORTED_TAILER_IDS_V1,
    )
}

/// Register one tailer checkpoint state constrained to one allowed-id set.
pub fn register_tailer_checkpoint_state_with_allowed_tailer_ids(
    segment_path: &Path,
    tailer_id: u32,
    allowed_tailer_ids: &[u32],
) -> Result<TailerCheckpointStateHandle> {
    if tailer_id == 0 {
        return Err(DcqError::FailClosed(
            "checkpoint snapshot contains unsupported tailer_id",
        ));
    }
    let allowed = dedup_tailer_ids(allowed_tailer_ids);
    if !allowed.contains(&tailer_id) {
        return Err(DcqError::FailClosed(
            "checkpoint snapshot contains unsupported tailer_id",
        ));
    }
    let key = canonical_path_for_registry(segment_path);
    let mut guard = segment_checkpoint_states()
        .write()
        .map_err(|_| DcqError::FailClosed("checkpoint state registry mutex poisoned"))?;
    let states = Arc::make_mut(
        guard
            .entry(key)
            .or_insert_with(|| Arc::new(BTreeMap::new())),
    );
    if !states.contains_key(&tailer_id) && states.len() >= DCS_MAX_CHECKPOINT_ENTRY_COUNT {
        return Err(DcqError::FailClosed(
            "checkpoint_entry_count too small for required committed tailers",
        ));
    }
    let state = states
        .entry(tailer_id)
        .or_insert_with(|| Arc::new(TailerCheckpointState::new()))
        .clone();
    Ok(TailerCheckpointStateHandle { tailer_id, state })
}

/// Build barrier-lane checkpoint snapshot entries for one segment.
///
/// Returns `Ok(None)` when no runtime tailer checkpoint states were registered
/// for the segment.
pub fn snapshot_tailer_checkpoint_entries(
    segment_path: &Path,
    committed_end_bytes: u64,
) -> Result<Option<Vec<CheckpointEntry>>> {
    snapshot_tailer_checkpoint_entries_with_required_tailer_ids(
        segment_path,
        committed_end_bytes,
        &REQUIRED_TAILER_IDS_V1,
    )
}

/// Build barrier-lane checkpoint snapshot entries with profile-required tailers.
pub fn snapshot_tailer_checkpoint_entries_with_required_tailer_ids(
    segment_path: &Path,
    committed_end_bytes: u64,
    profile_required_tailer_ids: &[u32],
) -> Result<Option<Vec<CheckpointEntry>>> {
    let required_tailer_ids = resolve_required_checkpoint_tailer_ids(profile_required_tailer_ids)?;
    let allowed_tailer_ids = resolve_allowed_checkpoint_tailer_ids(profile_required_tailer_ids)?;
    let states = load_segment_checkpoint_states(segment_path)?;
    let Some(states) = states else {
        return Ok(None);
    };

    let mut entries = Vec::with_capacity(states.len());
    for (tailer_id, state) in states.iter() {
        let Some((epoch, seq, end_bytes_at_emit, payload)) = state.snapshot() else {
            continue;
        };
        if !allowed_tailer_ids.contains(tailer_id) {
            return Err(DcqError::HardStop(
                "checkpoint snapshot contains unsupported tailer_id",
            ));
        }
        if end_bytes_at_emit > committed_end_bytes {
            return Err(DcqError::HardStop(
                "required checkpoint end_bytes_at_emit exceeds committed_end_bytes",
            ));
        }
        entries.push(CheckpointEntry {
            tailer_id: *tailer_id,
            flags: 0,
            epoch,
            seq,
            end_bytes_at_emit,
            payload,
        });
    }

    validate_required_tailer_ids(&entries, &required_tailer_ids)?;
    validate_required_payload_schemas(&entries)?;

    if entries.len() > DCS_MAX_CHECKPOINT_ENTRY_COUNT {
        return Err(DcqError::FailClosed(
            "checkpoint_entry_count too small for required committed tailers",
        ));
    }
    Ok(Some(entries))
}

pub(crate) fn encode_checkpoint_entry_slot(
    tailer_id: u32,
    epoch: u64,
    seq: u64,
    end_bytes_at_emit: u64,
    payload: &[u8],
    slot: &mut [u8],
) -> Result<()> {
    if payload.len() > CHECKPOINT_ENTRY_PAYLOAD_MAX {
        return Err(DcqError::InvalidFormat(
            "checkpoint_payload_len",
            "payload exceeds entry payload cap",
        ));
    }
    if slot.len() != DCS_COMMIT_MARKER_ENTRY_BYTES as usize {
        return Err(DcqError::InvalidFormat(
            "checkpoint_entry_bytes",
            "slot buffer must be exactly 320 bytes for DCS",
        ));
    }
    slot.fill(0);
    slot[0..4].copy_from_slice(&tailer_id.to_le_bytes());
    slot[8..16].copy_from_slice(&epoch.to_le_bytes());
    slot[16..24].copy_from_slice(&seq.to_le_bytes());
    slot[24..32].copy_from_slice(&end_bytes_at_emit.to_le_bytes());
    slot[32..34].copy_from_slice(&(payload.len() as u16).to_le_bytes());
    slot[40..40 + payload.len()].copy_from_slice(payload);
    crate::failpoints::maybe_fail("CP-010")?;
    slot[36..40].copy_from_slice(&crc32c_of(payload).to_le_bytes());
    Ok(())
}

/// Build pre-encoded barrier-lane checkpoint snapshot bytes with profile-required tailers.
///
/// Returns `Ok(None)` when no runtime checkpoint states were registered for the segment.
pub fn snapshot_tailer_checkpoint_snapshot_bytes_with_required_tailer_ids(
    segment_path: &Path,
    committed_end_bytes: u64,
    profile_required_tailer_ids: &[u32],
    snapshot_out: &mut [u8; DCS_MAX_CHECKPOINT_SNAPSHOT_BYTES],
) -> Result<Option<CheckpointSnapshotEncoding>> {
    let required_tailer_ids = resolve_required_checkpoint_tailer_ids(profile_required_tailer_ids)?;
    let allowed_tailer_ids = resolve_allowed_checkpoint_tailer_ids(profile_required_tailer_ids)?;
    let states = load_segment_checkpoint_states(segment_path)?;
    let Some(states) = states else {
        return Ok(None);
    };

    let mut publisher_valid = false;
    let mut raw_terminal_valid = false;
    let mut seen_tailer_ids = [0u32; DCS_MAX_CHECKPOINT_ENTRY_COUNT];
    let mut seen_tailer_count = 0usize;
    let mut entry_count = 0usize;

    for (tailer_id, state) in states.iter() {
        if !allowed_tailer_ids.contains(tailer_id) {
            return Err(DcqError::HardStop(
                "checkpoint snapshot contains unsupported tailer_id",
            ));
        }
        let mut payload = [0u8; CHECKPOINT_ENTRY_PAYLOAD_MAX];
        let Some((epoch, seq, end_bytes_at_emit, payload_len)) = state.snapshot_into(&mut payload)
        else {
            continue;
        };
        if end_bytes_at_emit > committed_end_bytes {
            return Err(DcqError::HardStop(
                "required checkpoint end_bytes_at_emit exceeds committed_end_bytes",
            ));
        }
        if entry_count >= DCS_MAX_CHECKPOINT_ENTRY_COUNT {
            return Err(DcqError::FailClosed(
                "checkpoint_entry_count too small for required committed tailers",
            ));
        }

        let payload = &payload[..payload_len];
        if *tailer_id == TAILER_ID_PUBLISHER {
            publisher_valid = decode_publisher_checkpoint_payload(payload).is_some();
        } else if *tailer_id == TAILER_ID_RAW_TERMINAL {
            raw_terminal_valid = decode_raw_terminal_checkpoint_payload(payload).is_some();
        }

        let offset = entry_count * DCS_COMMIT_MARKER_ENTRY_BYTES as usize;
        encode_checkpoint_entry_slot(
            *tailer_id,
            epoch,
            seq,
            end_bytes_at_emit,
            payload,
            &mut snapshot_out[offset..offset + DCS_COMMIT_MARKER_ENTRY_BYTES as usize],
        )?;

        seen_tailer_ids[seen_tailer_count] = *tailer_id;
        seen_tailer_count = seen_tailer_count.saturating_add(1);
        entry_count = entry_count.saturating_add(1);
    }

    if required_tailer_ids
        .iter()
        .any(|required| !seen_tailer_ids[..seen_tailer_count].contains(required))
    {
        return Err(DcqError::HardStop(
            "checkpoint snapshot missing required committed tailers",
        ));
    }
    if required_tailer_ids.contains(&TAILER_ID_PUBLISHER) && !publisher_valid {
        return Err(DcqError::HardStop(
            "publisher checkpoint payload schema invalid",
        ));
    }
    if required_tailer_ids.contains(&TAILER_ID_RAW_TERMINAL) && !raw_terminal_valid {
        return Err(DcqError::HardStop(
            "raw_terminal checkpoint payload schema invalid",
        ));
    }

    let encoding = CheckpointSnapshotEncoding {
        checkpoint_entry_bytes: DCS_COMMIT_MARKER_ENTRY_BYTES,
        checkpoint_entry_count: entry_count as u32,
        checkpoint_snapshot_len: entry_count * DCS_COMMIT_MARKER_ENTRY_BYTES as usize,
    };
    Ok(Some(encoding))
}
