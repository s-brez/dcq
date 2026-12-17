//! Seal one raw segment and carry its sequence into a fresh file.
mod support;

use anyhow::Context;
use dcq::{
    publish_sealed_segment, read_segment_header, recover_partition, PublishSealedSegmentInput,
    RuntimeDurabilityState, SegmentState, DCQ_U64_UNDEF,
};

fn main() -> anyhow::Result<()> {
    let dir = tempfile::tempdir()?;
    let (first, mut writer) = support::create_raw(dir.path(), 1, Default::default())?;
    writer.commit_raw_payload(b"before rotation")?;
    let state = writer.state();
    assert_eq!(writer.in_flight_commit_count(), 0);
    drop(writer);

    let sealed = publish_sealed_segment(PublishSealedSegmentInput {
        path: &first.path,
        current_header: &read_segment_header(&first.path)?,
        committed_end_bytes: state.committed_end_bytes,
        record_count: 1,
        data_record_count: 0, // Raw records carry no normalized candidates.
        candidate_seq_max: DCQ_U64_UNDEF,
        has_in_flight_commits: false,
    })?;
    assert_eq!(sealed.sealed_header.segment_state, SegmentState::Sealed);

    // Only the byte offsets restart in a new raw file.
    let next = RuntimeDurabilityState {
        next_group_id: state.next_group_id,
        raw_disposition_seq_next: state.raw_disposition_seq_next,
        ..Default::default()
    };
    let (_, mut writer) = support::create_raw(dir.path(), 2, next)?;
    let second = writer.commit_raw_payload(b"after rotation")?;
    drop(writer);

    let partition = first.path.parent().context("missing partition")?;
    let recovered = recover_partition(partition, Default::default())?;
    assert_eq!(recovered.len(), 2);
    assert_eq!(recovered[0].result.raw_record_range, Some(0..1));
    assert_eq!(recovered[1].result.raw_record_range, Some(1..2));
    assert_eq!(
        recovered[1].result.committed_group_id,
        second.committed_group_id
    );
    println!("Recovered two consecutive records across two files");
    Ok(())
}
