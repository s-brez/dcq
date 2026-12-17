# Ownership at the capture boundary

Each copy token and each pending stage has one owner. Payloads borrow their input.

```rust
fn finish(adapter: &mut dcq::NoBpFastQueueAdapter, token: fastqueue::PayloadCopyCommit,
          writer: &mut dcq::RuntimeDurabilityAppender, pending: dcq::RuntimeRawPayloadPendingStage)
          -> dcq::Result<()> {
    writer.finish_raw_payload_pending_stage(pending)?;
    adapter.commit_payload_copy_prevalidated(token);
    Ok(())
}
```

A discarded stage cannot advance the writer.

```compile_fail,E0382
fn reuse(writer: &mut dcq::RuntimeDurabilityAppender, pending: dcq::RuntimeRawPayloadPendingStage) {
    pending.discard();
    writer.finish_raw_payload_pending_stage(pending).unwrap();
}
```

A second commit cannot advance the same consumer twice.

```compile_fail,E0382
fn twice(adapter: &mut dcq::NoBpFastQueueAdapter, token: fastqueue::PayloadCopyCommit) {
    adapter.commit_payload_copy_prevalidated(token);
    adapter.commit_payload_copy_prevalidated(token);
}
```

A callback cannot keep its writer.

```compile_fail,E0521
fn escape(appender: &mut dcq::RuntimeDurabilityAppender) {
    let mut saved = None;
    let _result = appender.stage_raw_payload_into_open_block_with_crc(1, |writer| {
        saved = Some(writer);
        Ok::<(), ()>(())
    });
    drop(saved);
}
```

A borrowed frame cannot outlive the input buffer.

```compile_fail,E0515
fn dangling() -> &'static [u8] {
    let bytes = dcq::build_record_bytes(b"input").unwrap();
    let records = dcq::parse_dcs_record_region(&bytes, dcq::RecordKind::RawCapture, 0).unwrap();
    records.payloads[0]
}
```
