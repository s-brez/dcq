//! Submit a record and compare its ordered completion with recovery after close.
mod support;

fn main() -> anyhow::Result<()> {
    let dir = tempfile::tempdir()?;
    let (segment, mut writer) = support::create_raw(dir.path(), 1, Default::default())?;
    let pending = writer.submit_raw_payload_async(b"first update")?;

    // A submission reserves bytes. Wait for the ordered barrier completion.
    let committed = writer.wait_for_commit_group(pending.group_id)?;
    drop(writer);

    let recovered = dcq::recover_segment(&segment.path)?;
    assert_eq!(recovered.committed_group_id, committed.committed_group_id);
    assert_eq!(recovered.committed_end_bytes, committed.committed_end_bytes);
    assert_eq!(recovered.raw_record_range, Some(0..1));
    println!(
        "Recovered one record through byte {}",
        recovered.committed_end_bytes
    );
    Ok(())
}
