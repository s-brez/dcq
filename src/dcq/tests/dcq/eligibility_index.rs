use dcq::{
    append_replay_candidate_index_entry, rebuild_replay_candidate_index, ReplayCandidateIndexEntry,
};

#[test]
fn replay_candidate_index_durable() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let path = tmp.path().join("replay_candidate_index.v1.log");
    let first = ReplayCandidateIndexEntry {
        entry_version: 1,
        file_id: 10,
        segment_gen: 0,
        segment_id: 10,
        candidate_seq_start: 0,
        candidate_seq_end: 100,
        replay_seq_end: 100,
        sealed_end_bytes: 16_384,
        created_ns: 1_000,
        finalized_ns: 2_000,
        flags: 1,
    };
    let second = ReplayCandidateIndexEntry {
        entry_version: 1,
        file_id: 11,
        segment_gen: 0,
        segment_id: 11,
        candidate_seq_start: 100,
        candidate_seq_end: 200,
        replay_seq_end: 200,
        sealed_end_bytes: 32_768,
        created_ns: 3_000,
        finalized_ns: 4_000,
        flags: 1,
    };

    append_replay_candidate_index_entry(&path, first).expect("append first");
    append_replay_candidate_index_entry(&path, second).expect("append second");
    let rebuilt = rebuild_replay_candidate_index(&path).expect("rebuild");
    assert_eq!(rebuilt.get(&10), Some(&first));
    assert_eq!(rebuilt.get(&11), Some(&second));

    {
        use std::io::Write;
        let mut file = std::fs::OpenOptions::new()
            .append(true)
            .open(&path)
            .expect("open");
        file.write_all(&[0xde, 0xad, 0xbe, 0xef, 0x01])
            .expect("write trailing corruption");
        file.sync_data().expect("sync");
    }

    let before = std::fs::metadata(&path).expect("meta before").len();
    let rebuilt_after =
        rebuild_replay_candidate_index(&path).expect("rebuild after tail corruption");
    let after = std::fs::metadata(&path).expect("meta after").len();
    assert!(after < before, "invalid tail must be truncated");
    assert_eq!(rebuilt_after.get(&10), Some(&first));
    assert_eq!(rebuilt_after.get(&11), Some(&second));
}
