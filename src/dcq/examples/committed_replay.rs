//! Read raw bytes for recovery up to each committed boundary. Publication requires separate admission.
mod support;

use anyhow::Context;
use dcq::{parse_dcs_record_region, BlockHeader, RecordKind, TailerCommitted, BLOCK_HEADER_BYTES};

fn main() -> anyhow::Result<()> {
    let dir = tempfile::tempdir()?;
    let (segment, mut writer) = support::create_raw(dir.path(), 1, Default::default())?;
    let first = writer.commit_raw_payload(b"open")?;
    writer.commit_raw_payload(b"close")?;
    drop(writer);

    let recovered = dcq::recover_segment(&segment.path)?;
    let mut reader = TailerCommitted::new(&segment.path);
    for (limit, expected) in [
        (first.committed_end_bytes, b"open".as_slice()),
        (recovered.committed_end_bytes, b"close".as_slice()),
    ] {
        let block = reader
            .next_committed_block(limit)?
            .context("missing committed block")?;
        let header = BlockHeader::from_bytes(block[..BLOCK_HEADER_BYTES].try_into()?)?;
        assert_eq!(header.record_kind, RecordKind::RawCapture);
        let records = parse_dcs_record_region(
            &block[BLOCK_HEADER_BYTES..BLOCK_HEADER_BYTES + header.records_bytes as usize],
            header.record_kind,
            header.tail_pad_bytes,
        )?;
        assert_eq!(records.payloads, vec![expected]);
        println!("Recovered {}", std::str::from_utf8(records.payloads[0])?);
        // A later block stays invisible until we supply the newer boundary.
        assert!(reader.next_committed_block(limit)?.is_none());
        assert_eq!(reader.next_block_offset(), limit);
    }
    Ok(())
}
