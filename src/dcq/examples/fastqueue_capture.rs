//! Copy one FastQueue message into a preallocated sink, then commit it.
mod support;

use dcq::{NoBpFastQueueAdapter, RuntimeRawCaptureSink};
use fastqueue::{FastQueue, FastQueueConfig};

fn main() -> anyhow::Result<()> {
    let dir = tempfile::tempdir()?;
    let (segment, mut writer) = support::create_raw(dir.path(), 1, Default::default())?;
    let queue = FastQueue::create(
        FastQueueConfig::new(64 * 1024).with_max_payload_bytes(support::MAX_PAYLOAD),
    )?;
    let mut consumer = NoBpFastQueueAdapter::new_direct_read_required(
        &queue,
        "capture",
        support::MAX_PAYLOAD as usize,
    )?;
    let mut sink = RuntimeRawCaptureSink::new(support::MAX_PAYLOAD)?;
    consumer.validate_direct_read_sink(&mut sink)?;

    // Attach before publishing. A new consumer starts at the current tail.
    let mut producer = queue.producer()?;
    producer.write(b"order update")?;
    assert!(consumer.poll_once_direct_required(&mut sink)?);
    assert_eq!(consumer.consumer_cursor_snapshot(), producer.local_cursor());

    // The cursor advanced, but the staged message is still volatile.
    assert!(sink.has_staged_payload());
    assert_eq!(writer.state().committed_end_bytes, dcq::DATA_START as u64);
    let committed = writer.commit_staged_raw(&mut sink)?;
    assert!(!sink.has_staged_payload());
    drop(writer);
    let recovered = dcq::recover_segment(&segment.path)?;
    assert_eq!(recovered.committed_end_bytes, committed.committed_end_bytes);
    assert_eq!(recovered.raw_record_range, Some(0..1));
    println!(
        "Captured one FastQueue message in group {}",
        committed.committed_group_id
    );
    Ok(())
}
