use std::fs::OpenOptions;
use std::io::{Seek, SeekFrom, Write};

use dcq::{append_acceptance_cursor_log_entry, read_acceptance_cursor_log, AcceptanceCursorUpdate};

fn sample(seq: u64) -> AcceptanceCursorUpdate {
    AcceptanceCursorUpdate {
        node_id: "node-a".to_string(),
        subject: "md.EXAMPLE.market".to_string(),
        payload_lineage_id: "mv2-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_string(),
        normalization_profile_id: "nv2-bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb".to_string(),
        aggregator_lane_assignment_epoch: 1,
        aggregator_lane_assignment_token_id: "aggregator-lane-assignment-token".to_string(),
        downstream_epoch: 1,
        accepted_replay_seq_next: seq,
        updated_ns: 1_700_000_000,
        signature_ed25519: String::new(),
    }
}

#[test]
fn log_framing_crc() {
    let temp = tempfile::tempdir().expect("tempdir");
    let log_path = temp.path().join(".dcq_state/acceptance_cursor.log");
    append_acceptance_cursor_log_entry(&log_path, &sample(10)).expect("append1");
    append_acceptance_cursor_log_entry(&log_path, &sample(11)).expect("append2");

    let all = read_acceptance_cursor_log(&log_path).expect("read all");
    assert_eq!(all.len(), 2);

    // Corrupt trailing CRC byte and verify reader returns the valid prefix only.
    let mut file = OpenOptions::new()
        .read(true)
        .write(true)
        .open(&log_path)
        .expect("open");
    let len = file.metadata().expect("meta").len();
    file.seek(SeekFrom::Start(len - 1)).expect("seek");
    file.write_all(&[0xFF]).expect("corrupt");
    file.sync_data().expect("sync");

    let prefix = read_acceptance_cursor_log(&log_path).expect("read prefix");
    assert_eq!(prefix.len(), 1);
    assert_eq!(prefix[0].accepted_replay_seq_next, 10);
}
