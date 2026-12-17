use dcq::{derive_replay_start, AcceptanceCursorIdentityTuple};

#[test]
fn ack_not_durable() {
    let transport_ack_received = true;
    assert!(transport_ack_received);

    let replay = derive_replay_start(
        None,
        AcceptanceCursorIdentityTuple {
            node_id: "node-a",
            subject: "md.EXAMPLE.market",
            payload_lineage_id: "mv2-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            normalization_profile_id: "nv2-bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
        },
        7,
        1000,
        2000,
    )
    .expect("derive");

    // Transport ACK alone must not advance replay checkpoint.
    assert_eq!(replay.replay_start_record_seq, 1000);
    assert!(replay.clear_resend_state);
}
