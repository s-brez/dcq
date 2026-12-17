#![deny(unsafe_code)]
#![deny(rustdoc::broken_intra_doc_links)]
#![warn(missing_docs)]

//! DCQ harness helper CLI.
//!
//! Ingest, inspect, recover and replay synthetic records.

use std::fs::File;
use std::io::{BufWriter, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use clap::{Parser, Subcommand};
use dcq::{
    alias_normalization_profile_id, alias_payload_lineage_id, apply_barrier, crc32c_of,
    encode_checkpoint_snapshot, encode_publisher_checkpoint_payload,
    encode_raw_terminal_checkpoint_payload, prepare_new_segment, read_commit_marker_slots,
    read_segment_header, record_writeback_completed_end, recover_segment,
    recover_segment_with_config, seal_homogeneous_block, AppendLimits, AppendRecord,
    BarrierBackend, BarrierOperation, BlockFooter, BlockHeader, CheckpointEntry, CommitMarker,
    CommitProgress, DcqIdentity, DcqKind, RecordKind, RecoveryScanConfig, TailerCommitted,
    BLOCK_FOOTER_BYTES, BLOCK_HEADER_BYTES, DATA_START, TAILER_ID_PUBLISHER,
    TAILER_ID_RAW_TERMINAL, TAILER_ID_REPLAY_INDEX_HINT,
};
use serde::Serialize;

#[derive(Debug, Parser)]
#[command(name = "dcq-harness", version, about = "DCQ harness helper")]
struct Cli {
    #[command(subcommand)]
    cmd: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Create one committed segment block and persist it.
    Ingest {
        /// Partition directory path.
        #[arg(long)]
        partition_dir: PathBuf,
        /// Node id.
        #[arg(long, default_value = "edge-harness")]
        node_id: String,
        /// Subject.
        #[arg(long, default_value = "md.EXAMPLE.market")]
        subject: String,
        /// Payload lineage seed.
        #[arg(long, default_value = "map-v1")]
        payload_lineage_id: String,
        /// Normalization profile seed.
        #[arg(long, default_value = "norm-v1")]
        normalization_profile_id: String,
        /// DCQ kind (`raw`, `base`, `quarantine`).
        #[arg(long, default_value = "base")]
        dcq_kind: String,
        /// Segment file_id.
        #[arg(long, default_value_t = 1)]
        file_id: u64,
        /// Segment generation.
        #[arg(long, default_value_t = 0)]
        segment_gen: u16,
        /// Commit group id.
        #[arg(long, default_value_t = 1)]
        group_id: u64,
        /// Block record sequence start.
        #[arg(long, default_value_t = 1)]
        record_seq_start: u64,
        /// Record kind (`normalized_dbn`, `raw_capture`, `quar_raw`, `quar_dbn`).
        #[arg(long, default_value = "normalized_dbn")]
        record_kind: String,
        /// Record payload (UTF-8 bytes).
        #[arg(long)]
        payload: String,
        /// Optional JSON output file. If omitted, JSON is printed to stdout.
        #[arg(long)]
        output: Option<PathBuf>,
    },
    /// Recover committed boundary for a segment file.
    Recover {
        /// Segment path.
        #[arg(long)]
        segment_path: PathBuf,
        /// Optional JSON output file. If omitted, JSON is printed to stdout.
        #[arg(long)]
        output: Option<PathBuf>,
    },
    /// Inspect segment header, CommitMarker slots, and referenced footer.
    Inspect {
        /// Segment path.
        #[arg(long)]
        segment_path: PathBuf,
        /// Optional JSON output file. If omitted, JSON is printed to stdout.
        #[arg(long)]
        output: Option<PathBuf>,
    },
    /// Replay one committed block from a segment file.
    Replay {
        /// Segment path.
        #[arg(long)]
        segment_path: PathBuf,
        /// Committed end bytes.
        #[arg(long)]
        committed_end_bytes: u64,
        /// Optional JSON output file. If omitted, JSON is printed to stdout.
        #[arg(long)]
        output: Option<PathBuf>,
    },
}

#[derive(Debug, Serialize)]
struct IngestSummary {
    segment_path: String,
    committed_end_bytes: u64,
    block_bytes_total: u32,
    record_count: u32,
    record_kind: String,
}

#[derive(Debug, Serialize)]
struct RecoverSummary {
    committed_group_id: u64,
    committed_end_bytes: u64,
    corruption: Option<String>,
}

#[derive(Debug, Serialize)]
struct InspectSummary {
    segment_path: String,
    header: SegmentHeaderSummary,
    slot0: MarkerSlotSummary,
    slot1: MarkerSlotSummary,
}

#[derive(Debug, Serialize)]
struct SegmentHeaderSummary {
    dcq_kind: String,
    segment_state: String,
    file_id: u64,
    segment_gen: u16,
    segment_id: u64,
    capacity_bytes: u64,
    committed_end_bytes: u64,
    node_id: String,
    subject: String,
    payload_lineage_id: String,
    normalization_profile_id: String,
}

#[derive(Debug, Serialize)]
struct MarkerSlotSummary {
    parse_ok: bool,
    parse_error: Option<String>,
    committed_group_id: Option<u64>,
    committed_end_bytes: Option<u64>,
    committed_candidate_seq: Option<u64>,
    committed_replay_seq_next: Option<u64>,
    last_unit_crc32c: Option<u32>,
    checkpoint_entry_count: Option<u32>,
    referenced_footer: Option<ReferencedFooterSummary>,
}

#[derive(Debug, Serialize)]
struct ReferencedFooterSummary {
    footer_offset: u64,
    block_start: Option<u64>,
    block_bytes_total_copy: Option<u32>,
    record_count_copy: Option<u32>,
    block_crc32c: Option<u32>,
    footer_error: Option<String>,
}

#[derive(Debug, Serialize)]
struct ReplaySummary {
    block_bytes_total: u32,
    record_count: u32,
    group_id: u64,
    record_seq_start: u64,
    consumed_bytes: usize,
}

#[derive(Debug)]
struct IngestSpec<'a> {
    partition_dir: &'a Path,
    node_id: &'a str,
    subject: &'a str,
    payload_lineage_id_seed: &'a str,
    normalization_profile_id_seed: &'a str,
    dcq_kind: &'a str,
    file_id: u64,
    segment_gen: u16,
    group_id: u64,
    record_seq_start: u64,
    record_kind: &'a str,
    payload: Vec<u8>,
}

fn harness_append_limits() -> AppendLimits {
    AppendLimits {
        max_record_bytes: 1024 * 1024,
        max_raw_record_bytes: 1024 * 1024,
        records_bytes_max: 2 * 1024 * 1024,
        block_bytes_total_max: 3 * 1024 * 1024,
        require_single_pass_crc32c: true,
        page_size: 0,
    }
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    match cli.cmd {
        Command::Ingest {
            partition_dir,
            node_id,
            subject,
            payload_lineage_id,
            normalization_profile_id,
            dcq_kind,
            file_id,
            segment_gen,
            group_id,
            record_seq_start,
            record_kind,
            payload,
            output,
        } => {
            let summary = ingest_once(IngestSpec {
                partition_dir: &partition_dir,
                node_id: &node_id,
                subject: &subject,
                payload_lineage_id_seed: &payload_lineage_id,
                normalization_profile_id_seed: &normalization_profile_id,
                dcq_kind: &dcq_kind,
                file_id,
                segment_gen,
                group_id,
                record_seq_start,
                record_kind: &record_kind,
                payload: payload.into_bytes(),
            })?;
            emit_json(&summary, output.as_ref())
        }
        Command::Recover {
            segment_path,
            output,
        } => {
            let summary = recover_once(&segment_path)?;
            emit_json(&summary, output.as_ref())
        }
        Command::Inspect {
            segment_path,
            output,
        } => {
            let summary = inspect_once(&segment_path)?;
            emit_json(&summary, output.as_ref())
        }
        Command::Replay {
            segment_path,
            committed_end_bytes,
            output,
        } => {
            let summary = replay_once(&segment_path, committed_end_bytes)?;
            emit_json(&summary, output.as_ref())
        }
    }
}

fn ingest_once(spec: IngestSpec<'_>) -> Result<IngestSummary> {
    std::fs::create_dir_all(spec.partition_dir)
        .with_context(|| format!("failed to create {}", spec.partition_dir.display()))?;
    let identity = DcqIdentity::new(
        spec.node_id,
        spec.subject,
        alias_payload_lineage_id(spec.payload_lineage_id_seed.as_bytes()),
        alias_normalization_profile_id(spec.normalization_profile_id_seed.as_bytes()),
    )
    .context("build dcq identity")?;
    let kind = parse_dcq_kind(spec.dcq_kind)?;
    let prepared = prepare_new_segment(
        spec.partition_dir,
        kind,
        spec.file_id,
        spec.segment_gen,
        1,
        4 * 1024 * 1024,
        identity,
    )
    .context("prepare segment")?;

    let block_kind = parse_record_kind(spec.record_kind)?;
    let sealed = seal_homogeneous_block(
        spec.group_id,
        spec.record_seq_start,
        &[AppendRecord {
            kind: block_kind,
            payload: spec.payload,
            metadata: Some(Default::default()),
        }],
        harness_append_limits(),
    )
    .context("seal block")?;

    let mut file = File::options()
        .read(true)
        .write(true)
        .open(&prepared.path)
        .with_context(|| format!("open {}", prepared.path.display()))?;
    file.seek(SeekFrom::Start(DATA_START as u64))
        .context("seek data start")?;
    file.write_all(&sealed.bytes).context("write block bytes")?;

    let record_seq_end = spec.record_seq_start + sealed.header.record_count as u64;
    let committed_candidate_seq = if block_kind == RecordKind::RawCapture {
        0
    } else {
        record_seq_end
    };
    let raw_disposition_seq_next = if block_kind == RecordKind::RawCapture {
        record_seq_end
    } else {
        0
    };
    let mut committed_end = DATA_START as u64 + sealed.bytes.len() as u64;
    let mut checkpoint_entries = vec![
        CheckpointEntry {
            tailer_id: TAILER_ID_PUBLISHER,
            flags: 0,
            epoch: 1,
            seq: spec.group_id,
            end_bytes_at_emit: committed_end,
            payload: encode_publisher_checkpoint_payload(1, committed_candidate_seq).to_vec(),
        },
        CheckpointEntry {
            tailer_id: TAILER_ID_RAW_TERMINAL,
            flags: 0,
            epoch: 1,
            seq: spec.group_id,
            end_bytes_at_emit: committed_end,
            payload: encode_raw_terminal_checkpoint_payload(raw_disposition_seq_next).to_vec(),
        },
    ];
    let mut last_unit_crc32c = sealed.footer.block_crc32c;
    if kind == DcqKind::Candidate {
        let payload_for_end = |end_bytes_at_emit: u64| {
            let mut payload = vec![0u8; 32];
            payload[0..8].copy_from_slice(&committed_candidate_seq.to_le_bytes());
            payload[8..16].copy_from_slice(&0u64.to_le_bytes());
            payload[16..24].copy_from_slice(&spec.group_id.to_le_bytes());
            payload[24..32].copy_from_slice(&end_bytes_at_emit.to_le_bytes());
            payload
        };
        let provisional = seal_homogeneous_block(
            spec.group_id,
            0,
            &[AppendRecord {
                kind: RecordKind::ReplayIndexCheckpoint,
                payload: payload_for_end(0),
                metadata: Some(Default::default()),
            }],
            harness_append_limits(),
        )
        .context("seal replay index checkpoint block")?;
        let final_end = committed_end + provisional.bytes.len() as u64;
        let final_payload = payload_for_end(final_end);
        let final_checkpoint = seal_homogeneous_block(
            spec.group_id,
            0,
            &[AppendRecord {
                kind: RecordKind::ReplayIndexCheckpoint,
                payload: final_payload.clone(),
                metadata: Some(Default::default()),
            }],
            harness_append_limits(),
        )
        .context("seal replay index checkpoint block with final end")?;
        file.write_all(&final_checkpoint.bytes)
            .context("write replay index checkpoint block")?;
        committed_end = final_end;
        last_unit_crc32c = final_checkpoint.footer.block_crc32c;

        let mut replay_index_hint = vec![0u8; 40];
        replay_index_hint[0..8].copy_from_slice(&committed_end.to_le_bytes());
        replay_index_hint[8..16].copy_from_slice(&committed_candidate_seq.to_le_bytes());
        replay_index_hint[16..24].copy_from_slice(&0u64.to_le_bytes());
        replay_index_hint[24..32].copy_from_slice(&spec.group_id.to_le_bytes());
        replay_index_hint[32..36].copy_from_slice(&crc32c_of(&final_payload).to_le_bytes());
        checkpoint_entries.push(CheckpointEntry {
            tailer_id: TAILER_ID_REPLAY_INDEX_HINT,
            flags: 0,
            epoch: 1,
            seq: spec.group_id,
            end_bytes_at_emit: committed_end,
            payload: replay_index_hint,
        });
    }
    file.sync_data().context("sync block data")?;
    for entry in &mut checkpoint_entries {
        entry.end_bytes_at_emit = committed_end;
    }
    record_writeback_completed_end(&prepared.path, committed_end)
        .context("record writeback completed-end cursor")?;
    let checkpoint_snapshot =
        encode_checkpoint_snapshot(&checkpoint_entries).context("encode checkpoint snapshot")?;
    let mut marker = CommitMarker::empty();
    marker.committed_group_id = spec.group_id;
    marker.committed_end_bytes = committed_end;
    marker.committed_candidate_seq = committed_candidate_seq;
    marker.committed_replay_seq_next = 0;
    marker.last_unit_crc32c = last_unit_crc32c;
    marker.checkpoint_entry_count = checkpoint_entries.len() as u32;
    marker.checkpoint_snapshot = checkpoint_snapshot;
    let operation = BarrierOperation::new(marker, BarrierBackend::Syscall);
    let progress = CommitProgress::new(0, DATA_START as u64);
    apply_barrier(&prepared.path, &operation, &progress).context("apply barrier")?;

    Ok(IngestSummary {
        segment_path: prepared.path.display().to_string(),
        committed_end_bytes: committed_end,
        block_bytes_total: sealed.header.block_bytes_total,
        record_count: sealed.header.record_count,
        record_kind: format!("{block_kind:?}"),
    })
}

fn recover_once(segment_path: &Path) -> Result<RecoverSummary> {
    let header = read_segment_header(segment_path).context("read segment header")?;
    let result = if header.dcq_kind == DcqKind::Raw {
        recover_segment_with_config(
            segment_path,
            RecoveryScanConfig {
                replay_index_checkpoint_required: false,
                ..RecoveryScanConfig::default()
            },
        )
    } else {
        recover_segment(segment_path)
    }
    .context("recover segment")?;
    Ok(RecoverSummary {
        committed_group_id: result.committed_group_id,
        committed_end_bytes: result.committed_end_bytes,
        corruption: result.corruption.map(|value| format!("{value:?}")),
    })
}

fn inspect_once(segment_path: &Path) -> Result<InspectSummary> {
    let header = read_segment_header(segment_path).context("read segment header")?;
    let slots = read_commit_marker_slots(segment_path).context("read commit marker slots")?;
    Ok(InspectSummary {
        segment_path: segment_path.display().to_string(),
        header: SegmentHeaderSummary {
            dcq_kind: format!("{:?}", header.dcq_kind),
            segment_state: format!("{:?}", header.segment_state),
            file_id: header.file_id,
            segment_gen: header.segment_gen,
            segment_id: header.segment_id,
            capacity_bytes: header.capacity_bytes,
            committed_end_bytes: header.committed_end_bytes,
            node_id: header.identity.node_id.clone(),
            subject: header.identity.subject.clone(),
            payload_lineage_id: header.identity.payload_lineage_id.clone(),
            normalization_profile_id: header.identity.normalization_profile_id.clone(),
        },
        slot0: inspect_marker_slot(segment_path, slots.slot0_parse_ok, slots.slot0)?,
        slot1: inspect_marker_slot(segment_path, slots.slot1_parse_ok, slots.slot1)?,
    })
}

fn inspect_marker_slot(
    segment_path: &Path,
    parse_ok: bool,
    marker: CommitMarker,
) -> Result<MarkerSlotSummary> {
    if !parse_ok {
        return Ok(MarkerSlotSummary {
            parse_ok,
            parse_error: Some("commit marker slot did not parse".to_string()),
            committed_group_id: None,
            committed_end_bytes: None,
            committed_candidate_seq: None,
            committed_replay_seq_next: None,
            last_unit_crc32c: None,
            checkpoint_entry_count: None,
            referenced_footer: None,
        });
    }
    let referenced_footer = inspect_referenced_footer(segment_path, &marker)?;
    Ok(MarkerSlotSummary {
        parse_ok,
        parse_error: None,
        committed_group_id: Some(marker.committed_group_id),
        committed_end_bytes: Some(marker.committed_end_bytes),
        committed_candidate_seq: Some(marker.committed_candidate_seq),
        committed_replay_seq_next: Some(marker.committed_replay_seq_next),
        last_unit_crc32c: Some(marker.last_unit_crc32c),
        checkpoint_entry_count: Some(marker.checkpoint_entry_count),
        referenced_footer,
    })
}

fn inspect_referenced_footer(
    segment_path: &Path,
    marker: &CommitMarker,
) -> Result<Option<ReferencedFooterSummary>> {
    if marker.committed_end_bytes <= DATA_START as u64 {
        return Ok(None);
    }
    let footer_offset = marker
        .committed_end_bytes
        .saturating_sub(BLOCK_FOOTER_BYTES as u64);
    let mut file =
        File::open(segment_path).with_context(|| format!("open {}", segment_path.display()))?;
    file.seek(SeekFrom::Start(footer_offset))
        .context("seek referenced block footer")?;
    let mut footer_bytes = [0u8; BLOCK_FOOTER_BYTES];
    file.read_exact(&mut footer_bytes)
        .context("read referenced block footer")?;
    let footer = match BlockFooter::from_bytes(&footer_bytes) {
        Ok(footer) => footer,
        Err(error) => {
            return Ok(Some(ReferencedFooterSummary {
                footer_offset,
                block_start: None,
                block_bytes_total_copy: None,
                record_count_copy: None,
                block_crc32c: None,
                footer_error: Some(error.to_string()),
            }));
        }
    };
    let block_start = marker
        .committed_end_bytes
        .checked_sub(u64::from(footer.block_bytes_total_copy));
    Ok(Some(ReferencedFooterSummary {
        footer_offset,
        block_start,
        block_bytes_total_copy: Some(footer.block_bytes_total_copy),
        record_count_copy: Some(footer.record_count_copy),
        block_crc32c: Some(footer.block_crc32c),
        footer_error: None,
    }))
}

fn replay_once(segment_path: &Path, committed_end_bytes: u64) -> Result<ReplaySummary> {
    let mut tailer = TailerCommitted::new(segment_path);
    let block = tailer
        .next_committed_block(committed_end_bytes)
        .context("tailer read")?
        .context("no committed block available")?;
    if block.len() < BLOCK_HEADER_BYTES {
        anyhow::bail!("block shorter than header");
    }
    let header_bytes: [u8; BLOCK_HEADER_BYTES] = block[..BLOCK_HEADER_BYTES]
        .try_into()
        .expect("block header slice length");
    let header = BlockHeader::from_bytes(&header_bytes).context("parse block header")?;
    Ok(ReplaySummary {
        block_bytes_total: header.block_bytes_total,
        record_count: header.record_count,
        group_id: header.group_id,
        record_seq_start: header.record_seq_start,
        consumed_bytes: block.len(),
    })
}

fn emit_json<T: Serialize>(value: &T, output: Option<&PathBuf>) -> Result<()> {
    match output {
        Some(path) => {
            let mut writer = create_buffered_file(path)?;
            serde_json::to_writer_pretty(&mut writer, value).context("encode json")?;
            writer.write_all(b"\n").context("write newline")?;
            writer.flush().context("flush output")?;
        }
        None => {
            let stdout = std::io::stdout();
            let mut lock = stdout.lock();
            serde_json::to_writer_pretty(&mut lock, value).context("encode json")?;
            lock.write_all(b"\n").context("write newline")?;
            lock.flush().context("flush stdout")?;
        }
    }
    Ok(())
}

fn create_buffered_file(path: &Path) -> Result<BufWriter<File>> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)
            .with_context(|| format!("failed to create {}", parent.display()))?;
    }
    let file = File::create(path).with_context(|| format!("create {}", path.display()))?;
    Ok(BufWriter::new(file))
}

fn parse_dcq_kind(value: &str) -> Result<DcqKind> {
    match value {
        "raw" => Ok(DcqKind::Raw),
        "base" => Ok(DcqKind::Candidate),
        "quarantine" => Ok(DcqKind::Quarantine),
        _ => anyhow::bail!("unsupported --dcq_kind: {value}"),
    }
}

fn parse_record_kind(value: &str) -> Result<RecordKind> {
    match value {
        "normalized_dbn" => Ok(RecordKind::NormalizedDbn),
        "raw_capture" => Ok(RecordKind::RawCapture),
        "quar_raw" => Ok(RecordKind::QuarRaw),
        "quar_dbn" => Ok(RecordKind::QuarDbn),
        _ => anyhow::bail!("unsupported --record_kind: {value}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn unique_tmp_dir() -> PathBuf {
        let base = std::env::temp_dir();
        let pid = std::process::id();
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("time")
            .as_nanos();
        base.join(format!("dcq-harness-{pid}-{nanos}"))
    }

    fn test_dbn_record() -> Vec<u8> {
        let len = 48usize;
        let mut out = vec![0u8; len];
        out[0] = (len / 4) as u8;
        out[1] = 0x00;
        out[2..4].copy_from_slice(&1u16.to_le_bytes());
        out[4..8].copy_from_slice(&42u32.to_le_bytes());
        out[8..16].copy_from_slice(&1_700_000_000_000_000_000u64.to_le_bytes());
        out
    }

    #[test]
    fn ingest_recover_replay_roundtrip_expected() {
        let workdir = unique_tmp_dir();
        std::fs::create_dir_all(&workdir).expect("mkdir");

        let ingest = ingest_once(IngestSpec {
            partition_dir: &workdir,
            node_id: "edge-harness",
            subject: "md.EXAMPLE.market",
            payload_lineage_id_seed: "map-v1",
            normalization_profile_id_seed: "norm-v1",
            dcq_kind: "base",
            file_id: 1,
            segment_gen: 0,
            group_id: 1,
            record_seq_start: 1,
            record_kind: "normalized_dbn",
            payload: test_dbn_record(),
        })
        .expect("ingest");
        assert!(ingest.committed_end_bytes > DATA_START as u64);

        let segment_path = PathBuf::from(&ingest.segment_path);
        let recovered = recover_once(&segment_path).expect("recover");
        assert_eq!(recovered.committed_group_id, 1);
        assert_eq!(recovered.committed_end_bytes, ingest.committed_end_bytes);
        assert_ne!(recovered.corruption.as_deref(), Some("CorruptCommitted"));

        let replay = replay_once(&segment_path, ingest.committed_end_bytes).expect("replay");
        assert_eq!(replay.group_id, 1);
        assert_eq!(replay.record_seq_start, 1);
        assert_eq!(replay.block_bytes_total, ingest.block_bytes_total);
        assert!(replay.consumed_bytes >= BLOCK_HEADER_BYTES);

        let _ = std::fs::remove_dir_all(workdir);
    }

    #[test]
    fn raw_ingest_recover_replay_roundtrip_expected() {
        let workdir = unique_tmp_dir();
        std::fs::create_dir_all(&workdir).expect("mkdir");

        let ingest = ingest_once(IngestSpec {
            partition_dir: &workdir,
            node_id: "edge-harness",
            subject: "md.EXAMPLE.market",
            payload_lineage_id_seed: "map-v1",
            normalization_profile_id_seed: "norm-v1",
            dcq_kind: "raw",
            file_id: 1,
            segment_gen: 0,
            group_id: 1,
            record_seq_start: 0,
            record_kind: "raw_capture",
            payload: b"payload".to_vec(),
        })
        .expect("ingest");
        assert!(ingest.committed_end_bytes > DATA_START as u64);

        let segment_path = PathBuf::from(&ingest.segment_path);
        let recovered = recover_once(&segment_path).expect("recover");
        assert_eq!(recovered.committed_group_id, 1);
        assert_eq!(recovered.committed_end_bytes, ingest.committed_end_bytes);
        assert_ne!(recovered.corruption.as_deref(), Some("CorruptCommitted"));

        let replay = replay_once(&segment_path, ingest.committed_end_bytes).expect("replay");
        assert_eq!(replay.group_id, 1);
        assert_eq!(replay.record_seq_start, 0);
        assert_eq!(replay.block_bytes_total, ingest.block_bytes_total);
        assert!(replay.consumed_bytes >= BLOCK_HEADER_BYTES);

        let _ = std::fs::remove_dir_all(workdir);
    }
}
