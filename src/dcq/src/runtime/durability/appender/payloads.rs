use super::super::*;

impl RuntimeDurabilityAppender {
    pub(super) fn build_commit_marker_checkpoint_snapshot(
        committed_group_id: u64,
        committed_end_bytes: u64,
        committed_replay_seq_next: u64,
        raw_disposition_seq_next: u64,
    ) -> Result<[u8; PREPARED_BARRIER_CHECKPOINT_SNAPSHOT_BYTES]> {
        let entry_bytes = DCS_COMMIT_MARKER_ENTRY_BYTES as usize;
        let mut checkpoint_snapshot = [0u8; PREPARED_BARRIER_CHECKPOINT_SNAPSHOT_BYTES];
        let publisher_payload = encode_publisher_checkpoint_payload(0, committed_replay_seq_next);
        write_runtime_checkpoint_entry(
            &mut checkpoint_snapshot,
            0,
            TAILER_ID_PUBLISHER,
            0,
            committed_group_id,
            committed_end_bytes,
            &publisher_payload,
        )?;
        let raw_payload = encode_raw_terminal_checkpoint_payload(raw_disposition_seq_next);
        write_runtime_checkpoint_entry(
            &mut checkpoint_snapshot,
            entry_bytes,
            TAILER_ID_RAW_TERMINAL,
            0,
            committed_group_id,
            committed_end_bytes,
            &raw_payload,
        )?;
        #[cfg(debug_assertions)]
        {
            let decoded_entries = decode_checkpoint_snapshot(&checkpoint_snapshot)?;
            if decoded_entries.len() != 2 {
                return Err(DcqError::HardStop(
                    "runtime durability lane failed to round-trip checkpoint snapshot",
                ));
            }
            if decoded_entries
                .iter()
                .find(|entry| entry.tailer_id == TAILER_ID_PUBLISHER)
                .and_then(|entry| decode_publisher_checkpoint_payload(&entry.payload))
                .is_none()
            {
                return Err(DcqError::HardStop(
                    "runtime durability lane built invalid publisher checkpoint payload",
                ));
            }
            if decoded_entries
                .iter()
                .find(|entry| entry.tailer_id == TAILER_ID_RAW_TERMINAL)
                .and_then(|entry| decode_raw_terminal_checkpoint_payload(&entry.payload))
                .is_none()
            {
                return Err(DcqError::HardStop(
                    "runtime durability lane built invalid raw-terminal checkpoint payload",
                ));
            }
        }
        Ok(checkpoint_snapshot)
    }

    pub(super) fn encode_replay_admit_payload(
        candidate_seq_start: u64,
        record_count: u32,
        replay_seq_start: u64,
    ) -> [u8; 32] {
        let mut payload = [0u8; 32];
        payload[0..8].copy_from_slice(&candidate_seq_start.to_le_bytes());
        payload[8..12].copy_from_slice(&record_count.to_le_bytes());
        payload[16..24].copy_from_slice(&replay_seq_start.to_le_bytes());
        payload
    }

    pub(super) fn encode_drop_payload(candidate_seq_start: u64, record_count: u32) -> [u8; 32] {
        let mut payload = [0u8; 32];
        payload[0..8].copy_from_slice(&candidate_seq_start.to_le_bytes());
        payload[8..12].copy_from_slice(&record_count.to_le_bytes());
        payload[12..16].copy_from_slice(&1u32.to_le_bytes());
        payload
    }

    pub(super) fn encode_replay_index_checkpoint_payload(
        candidate_disposition_seq_next: u64,
        replay_seq: u64,
        group_id_at_emit: u64,
        end_bytes_at_emit: u64,
    ) -> [u8; 32] {
        let mut payload = [0u8; 32];
        payload[0..8].copy_from_slice(&candidate_disposition_seq_next.to_le_bytes());
        payload[8..16].copy_from_slice(&replay_seq.to_le_bytes());
        payload[16..24].copy_from_slice(&group_id_at_emit.to_le_bytes());
        payload[24..32].copy_from_slice(&end_bytes_at_emit.to_le_bytes());
        payload
    }
}

#[inline(always)]
fn write_runtime_checkpoint_entry(
    checkpoint_snapshot: &mut [u8; PREPARED_BARRIER_CHECKPOINT_SNAPSHOT_BYTES],
    offset: usize,
    tailer_id: u32,
    epoch: u64,
    seq: u64,
    end_bytes_at_emit: u64,
    payload: &[u8],
) -> Result<()> {
    debug_assert!(payload.len() <= 256);
    debug_assert!(offset + DCS_COMMIT_MARKER_ENTRY_BYTES as usize <= checkpoint_snapshot.len());
    let entry_bytes = DCS_COMMIT_MARKER_ENTRY_BYTES as usize;
    let slot = &mut checkpoint_snapshot[offset..offset + entry_bytes];
    slot[0..4].copy_from_slice(&tailer_id.to_le_bytes());
    slot[8..16].copy_from_slice(&epoch.to_le_bytes());
    slot[16..24].copy_from_slice(&seq.to_le_bytes());
    slot[24..32].copy_from_slice(&end_bytes_at_emit.to_le_bytes());
    slot[32..34].copy_from_slice(&(payload.len() as u16).to_le_bytes());
    slot[40..40 + payload.len()].copy_from_slice(payload);
    crate::failpoints::maybe_fail("CP-010")?;
    slot[36..40].copy_from_slice(&crate::crc32c::crc32c_of(payload).to_le_bytes());
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn runtime_commit_marker_snapshot_encodes_intent_tailers_expected() {
        let committed_group_id = 42;
        let committed_end_bytes = DATA_START as u64 + 4096;
        let committed_replay_seq_next = 1234;
        let raw_disposition_seq_next = 5678;
        let snapshot = RuntimeDurabilityAppender::build_commit_marker_checkpoint_snapshot(
            committed_group_id,
            committed_end_bytes,
            committed_replay_seq_next,
            raw_disposition_seq_next,
        )
        .expect("checkpoint snapshot");

        let entries = crate::checkpoint::decode_checkpoint_snapshot(&snapshot).expect("decode");
        assert_eq!(entries.len(), 2);
        let publisher = entries
            .iter()
            .find(|entry| entry.tailer_id == TAILER_ID_PUBLISHER)
            .expect("publisher entry");
        assert_eq!(publisher.epoch, 0);
        assert_eq!(publisher.seq, committed_group_id);
        assert_eq!(publisher.end_bytes_at_emit, committed_end_bytes);
        let publisher_payload =
            crate::checkpoint::decode_publisher_checkpoint_payload(&publisher.payload)
                .expect("publisher payload");
        assert_eq!(publisher_payload.downstream_epoch, 0);
        assert_eq!(
            publisher_payload.accepted_replay_seq_next,
            committed_replay_seq_next
        );

        let raw_terminal = entries
            .iter()
            .find(|entry| entry.tailer_id == TAILER_ID_RAW_TERMINAL)
            .expect("raw terminal entry");
        assert_eq!(raw_terminal.epoch, 0);
        assert_eq!(raw_terminal.seq, committed_group_id);
        assert_eq!(raw_terminal.end_bytes_at_emit, committed_end_bytes);
        assert_eq!(
            crate::checkpoint::decode_raw_terminal_checkpoint_payload(&raw_terminal.payload),
            Some(raw_disposition_seq_next)
        );
    }
}
