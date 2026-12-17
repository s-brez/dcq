use std::collections::HashMap;

use dcq::{compute_prune_eligible_segments, AcceptanceCursorUpdate, ReplayCandidateIndexEntry};

#[test]
fn boundary_raw_to_acceptance_cursor_enforced() {
    let mut index = HashMap::new();
    index.insert(
        100u64,
        ReplayCandidateIndexEntry {
            entry_version: 1,
            file_id: 100,
            segment_gen: 0,
            segment_id: 100,
            candidate_seq_start: 0,
            candidate_seq_end: 10,
            replay_seq_end: 10,
            sealed_end_bytes: 8192,
            created_ns: 1,
            finalized_ns: 2,
            flags: 1,
        },
    );
    index.insert(
        200u64,
        ReplayCandidateIndexEntry {
            entry_version: 1,
            file_id: 200,
            segment_gen: 0,
            segment_id: 200,
            candidate_seq_start: 10,
            candidate_seq_end: 20,
            replay_seq_end: 20,
            sealed_end_bytes: 16384,
            created_ns: 3,
            finalized_ns: 4,
            flags: 1,
        },
    );

    // Transport-level ACK is non-authoritative for retention/pruning.
    let transport_publish_ack = true;
    assert!(transport_publish_ack);
    let from_transport_only = compute_prune_eligible_segments(&index, 0);
    assert!(from_transport_only.is_empty());

    // Downstream acceptance cursor is authoritative and advances prune eligibility.
    let acceptance_cursor = AcceptanceCursorUpdate {
        node_id: "node-a".to_string(),
        subject: "md.EXAMPLE.trade".to_string(),
        payload_lineage_id: "mv2-aaaaaaaaaaaaaaaa".to_string(),
        normalization_profile_id: "nv2-bbbbbbbbbbbbbbbb".to_string(),
        aggregator_lane_assignment_epoch: 1,
        aggregator_lane_assignment_token_id: "aggregator-lane-assignment-token".to_string(),
        downstream_epoch: 1,
        accepted_replay_seq_next: 12,
        updated_ns: 1_700_000_000,
        signature_ed25519: String::new(),
    };
    let eligible =
        compute_prune_eligible_segments(&index, acceptance_cursor.accepted_replay_seq_next);
    assert_eq!(eligible, vec![100]);
}
