use anyhow::{ensure, Context, Result};
use dcq::{
    alias_normalization_profile_id, alias_payload_lineage_id, parse_dcs_record_region,
    prepare_new_segment, recover_partition, recover_segment_with_config, select_crc_kernel_family,
    AppendLimits, BarrierBackend, BlockHeader, DcqIdentity, DcqKind, PreparedSegment, RecordKind,
    RecoveryScanConfig, RuntimeDurabilityAppender, RuntimeDurabilityState,
    RuntimeMappedSegmentPretouchConfig, SealRuntimePolicy, TailerCommitted, BLOCK_HEADER_BYTES,
};
use std::path::Path;

const SEGMENT_BYTES: u64 = 20 << 20;
const QUEUE_CAPACITY: usize = 512;

fn prepare(root: &Path, file_id: u64) -> Result<(PreparedSegment, RuntimeDurabilityAppender)> {
    let identity = DcqIdentity::new(
        "node-1",
        "md.EXAMPLE.orders",
        alias_payload_lineage_id(b"feed-v1"),
        alias_normalization_profile_id(b"orders-v1"),
    )?;
    let partition = root
        .join(&identity.node_id)
        .join(DcqKind::Raw.as_str())
        .join(&identity.subject)
        .join(&identity.payload_lineage_id)
        .join(&identity.normalization_profile_id);
    let segment = prepare_new_segment(
        &partition,
        DcqKind::Raw,
        file_id,
        0,
        file_id,
        SEGMENT_BYTES,
        identity,
    )?;
    let limits = AppendLimits {
        max_record_bytes: 56,
        max_raw_record_bytes: 56,
        records_bytes_max: 8192,
        block_bytes_total_max: 16384,
        require_single_pass_crc32c: true,
        page_size: 0,
    };
    // Bound the memory of each idle writer while preserving the default syscall policy.
    let writer = RuntimeDurabilityAppender::new_with_pretouch_config_runtime_policy_and_barrier_queue_capacity(
        &segment.path,
        limits,
        BarrierBackend::Syscall,
        RuntimeDurabilityState::default(),
        RuntimeMappedSegmentPretouchConfig::from_append_limits(limits)?,
        SealRuntimePolicy::cold_path().with_selected_crc_kernel_family(select_crc_kernel_family(false)?),
        QUEUE_CAPACITY,
    )?;
    Ok((segment, writer))
}

fn verify(partition: &Path, expected: &[RuntimeDurabilityState]) -> Result<()> {
    let files = recover_partition(partition, Default::default())?;
    ensure!(
        files.len() == expected.len(),
        "wrong recovered segment count"
    );
    let mut index = 0;
    let mut group = 0;
    for (file, state) in files.iter().zip(expected) {
        let result = &file.result;
        let end = state.raw_disposition_seq_next;
        ensure!(
            result.raw_record_range == Some(index..end)
                && result.committed_group_id + 1 == state.next_group_id
                && result.committed_end_bytes == state.committed_end_bytes,
            "recovery differs from ordered progress at record {index}"
        );
        let mut tailer = TailerCommitted::new(&file.segment_path);
        while index < end {
            let block = tailer
                .next_committed_block(result.committed_end_bytes)?
                .context("missing committed raw block")?;
            let header = BlockHeader::from_bytes(&block[..BLOCK_HEADER_BYTES].try_into()?)?;
            group += 1;
            ensure!(
                header.group_id == group
                    && header.record_seq_start == index
                    && header.record_kind == RecordKind::RawCapture,
                "unexpected raw block at record {index}"
            );
            let region = parse_dcs_record_region(
                &block[BLOCK_HEADER_BYTES..BLOCK_HEADER_BYTES + header.records_bytes as usize],
                header.record_kind,
                header.tail_pad_bytes,
            )?;
            ensure!(
                region.framed_record_count == header.record_count,
                "wrong block count"
            );
            for payload in region.payloads {
                ensure!(
                    payload.len() == 56
                        && payload[..8] == index.to_le_bytes()
                        && payload[8..].iter().all(|&byte| byte == 0x5a),
                    "payload mismatch at record {index}"
                );
                index += 1;
            }
        }
        ensure!(
            index == end
                && group == result.committed_group_id
                && tailer.next_block_offset() == result.committed_end_bytes
                && tailer
                    .next_committed_block(result.committed_end_bytes)?
                    .is_none(),
            "raw tail differs from the committed boundary"
        );
    }
    Ok(())
}

// Two records isolate the difference between the ordered prefix and an unsubmitted tail.
#[test]
fn recovery_rejects_a_prefix_that_includes_a_staged_record() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let (segment, mut writer) = prepare(dir.path(), 1)?;
    let mut payload = [0x5a; 56];
    payload[..8].copy_from_slice(&0u64.to_le_bytes());
    writer.commit_raw_payload(&payload)?;
    let mut state = writer.state();
    payload[..8].copy_from_slice(&1u64.to_le_bytes());
    writer.stage_raw_payload_into_open_block(&payload)?;
    drop(writer);
    let partition = segment.path.parent().context("missing partition")?;
    verify(partition, &[state])?;
    state.raw_disposition_seq_next += 1;
    assert!(verify(partition, &[state]).is_err());
    Ok(())
}

// A single boundary record isolates maximum-size admission from paced traffic.
#[test]
fn exceptional_payload_limit_and_recovery_expected() -> Result<()> {
    const MAX: usize = 1 << 20;
    let dir = tempfile::tempdir()?;
    let id = DcqIdentity::new(
        "node-a",
        "md.EXAMPLE.depth",
        alias_payload_lineage_id(&[1; 32]),
        alias_normalization_profile_id(&[2; 32]),
    )?;
    let segment = prepare_new_segment(dir.path(), DcqKind::Raw, 1, 0, 1, 8 * MAX as u64, id)?;
    let limits = AppendLimits {
        max_record_bytes: MAX as u32,
        max_raw_record_bytes: MAX as u32,
        records_bytes_max: MAX as u32 + 4096,
        block_bytes_total_max: 2 * MAX as u32,
        require_single_pass_crc32c: true,
        page_size: 0,
    };
    let mut writer = RuntimeDurabilityAppender::new(
        &segment.path,
        limits,
        BarrierBackend::Syscall,
        RuntimeDurabilityState::default(),
    )?;
    let payload = vec![0x5a; MAX + 1];
    let committed = writer.commit_raw_payload(&payload[..MAX])?;
    assert!(matches!(
        writer.submit_raw_payload_async(&payload),
        Err(dcq::DcqError::HardStop(
            "record payload exceeds configured max"
        ))
    ));
    assert_eq!(writer.open_raw_block_record_count(), 0);
    assert_eq!(
        writer.state().committed_end_bytes,
        committed.committed_end_bytes
    );
    assert_eq!(writer.in_flight_commit_count(), 0);
    drop(writer);
    let recovered = recover_segment_with_config(
        &segment.path,
        RecoveryScanConfig {
            block_bytes_total_max: limits.block_bytes_total_max.into(),
            replay_index_checkpoint_required: false,
            ..Default::default()
        },
    )?;
    assert_eq!(recovered.committed_group_id, 1);
    assert_eq!(recovered.committed_end_bytes, committed.committed_end_bytes);
    let mut tailer = TailerCommitted::new_with_block_bytes_total_max(
        &segment.path,
        limits.block_bytes_total_max as usize,
    );
    let block = tailer
        .next_committed_block(recovered.committed_end_bytes)?
        .expect("one committed block");
    let header = BlockHeader::from_bytes(&block[..BLOCK_HEADER_BYTES].try_into()?)?;
    let records = parse_dcs_record_region(
        &block[BLOCK_HEADER_BYTES..BLOCK_HEADER_BYTES + header.records_bytes as usize],
        header.record_kind,
        header.tail_pad_bytes,
    )?;
    assert_eq!(records.payloads, vec![&payload[..MAX]]);
    assert!(tailer
        .next_committed_block(recovered.committed_end_bytes)?
        .is_none());
    Ok(())
}
