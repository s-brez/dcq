use dcq::{
    alias_normalization_profile_id, alias_payload_lineage_id, validate_recycled_header_transition,
    validate_segment_state_transition_durable, DcqIdentity, DcqKind, SegmentHeader,
    SegmentHeaderInput, SegmentState, DATA_START,
};

fn sample_identity() -> DcqIdentity {
    DcqIdentity::new(
        "node-1",
        "md.EXAMPLE.market",
        alias_payload_lineage_id(b"map-v1"),
        alias_normalization_profile_id(b"norm-v1"),
    )
    .expect("identity")
}

#[test]
fn state_enum_values_exact() {
    assert_eq!(SegmentState::Free as u16, 0);
    assert_eq!(SegmentState::Prepared as u16, 1);
    assert_eq!(SegmentState::Active as u16, 2);
    assert_eq!(SegmentState::Sealed as u16, 3);
    assert_eq!(SegmentState::Pruned as u16, 4);
    assert_eq!(SegmentState::InvalidatedGap as u16, 5);
    assert_eq!(SegmentState::CorruptChecksum as u16, 6);
    assert_eq!(SegmentState::Sealing as u16, 7);
}

#[test]
fn state_transitions_durable() {
    let identity = sample_identity();
    let previous = SegmentHeader::new(SegmentHeaderInput {
        dcq_kind: DcqKind::Candidate,
        file_id: 42,
        segment_gen: 7,
        segment_state: SegmentState::Free,
        created_ns: 10,
        capacity_bytes: 2 * 1024 * 1024,
        committed_end_bytes: DATA_START as u64,
        identity: identity.clone(),
    })
    .expect("previous");
    let updated = SegmentHeader::new(SegmentHeaderInput {
        dcq_kind: DcqKind::Candidate,
        file_id: 42,
        segment_gen: 8,
        segment_state: SegmentState::Prepared,
        created_ns: 11,
        capacity_bytes: 2 * 1024 * 1024,
        committed_end_bytes: DATA_START as u64,
        identity,
    })
    .expect("updated");
    validate_recycled_header_transition(&previous, &updated).expect("valid transition");

    let invalid = SegmentHeader::new(SegmentHeaderInput {
        dcq_kind: DcqKind::Candidate,
        file_id: 42,
        segment_gen: 8,
        segment_state: SegmentState::Prepared,
        created_ns: 12,
        capacity_bytes: 2 * 1024 * 1024,
        committed_end_bytes: (DATA_START + 8) as u64,
        identity: sample_identity(),
    });
    assert!(invalid.is_err());
}

#[test]
fn transitions_durable_enforced() {
    validate_segment_state_transition_durable(SegmentState::Prepared, true, true, false)
        .expect("prepared transition");
    validate_segment_state_transition_durable(SegmentState::Sealing, true, true, false)
        .expect("sealing transition");
    validate_segment_state_transition_durable(SegmentState::Sealed, true, true, true)
        .expect("sealed transition");
    assert!(
        validate_segment_state_transition_durable(SegmentState::Pruned, true, false, false)
            .is_err()
    );
    assert!(
        validate_segment_state_transition_durable(SegmentState::Sealed, true, true, false).is_err()
    );
}
