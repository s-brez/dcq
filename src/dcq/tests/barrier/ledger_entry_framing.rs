use super::*;

#[test]
fn ledger_entry_framing_roundtrip_expected() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let ledger_path = tmp.path().join("ledger.log");
    append_ledger_entry(&ledger_path, b"entry-1").expect("append1");
    append_ledger_entry(&ledger_path, b"entry-2").expect("append2");
    let entries = read_ledger_entries(&ledger_path).expect("read");
    assert_eq!(entries, vec![b"entry-1".to_vec(), b"entry-2".to_vec()]);
}

#[test]
fn concurrent_ledger_appends_preserve_every_exact_frame_expected() {
    const WRITERS: usize = 16;
    const ENTRIES_PER_WRITER: usize = 8;
    const PAYLOAD_BYTES: usize = 8 * 1024;

    let tmp = tempfile::tempdir().expect("tempdir");
    let ledger_path = tmp.path().join("concurrent-ledger.log");
    let start = std::sync::Arc::new(std::sync::Barrier::new(WRITERS));
    let mut writers = Vec::with_capacity(WRITERS);
    for writer_id in 0..WRITERS {
        let ledger_path = ledger_path.clone();
        let start = start.clone();
        writers.push(std::thread::spawn(move || {
            start.wait();
            for entry_id in 0..ENTRIES_PER_WRITER {
                let mut payload = vec![
                    u8::try_from(writer_id).expect("writer id fits u8"),
                    u8::try_from(entry_id).expect("entry id fits u8"),
                ];
                payload.resize(
                    PAYLOAD_BYTES,
                    u8::try_from(writer_id ^ entry_id).expect("fixture byte fits u8"),
                );
                append_ledger_entry(&ledger_path, &payload).expect("concurrent ledger append");
            }
        }));
    }
    for writer in writers {
        writer.join().expect("join concurrent ledger writer");
    }

    let entries = read_ledger_entries(&ledger_path).expect("read concurrent ledger");
    assert_eq!(
        entries.len(),
        WRITERS * ENTRIES_PER_WRITER,
        "every completed append must remain one independently decodable frame"
    );
    let identities = entries
        .iter()
        .map(|payload| {
            assert_eq!(payload.len(), PAYLOAD_BYTES);
            (payload[0], payload[1])
        })
        .collect::<std::collections::BTreeSet<_>>();
    assert_eq!(identities.len(), WRITERS * ENTRIES_PER_WRITER);
}
