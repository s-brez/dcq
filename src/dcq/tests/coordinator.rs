use dcq::{
    validate_metadata_barrier_grant_path, validate_single_process_storage_key_conflict,
    BarrierCoordinator, BarrierKind, BarrierRequest,
};

#[test]
fn barrier_coordinator_data_priority_expected() {
    let mut coordinator = BarrierCoordinator::new();
    coordinator.submit(BarrierRequest::new(BarrierKind::Metadata, "meta"));
    coordinator.submit(BarrierRequest::new(BarrierKind::Data, "data"));

    let first = coordinator.pop_next().expect("first");
    assert_eq!(first.kind, BarrierKind::Data);
    coordinator.complete(first.kind);
    let second = coordinator.pop_next().expect("second");
    assert_eq!(second.kind, BarrierKind::Metadata);
}

#[test]
fn storage_key_conflict_fail_closed_expected() {
    let err = validate_single_process_storage_key_conflict(true).expect_err("must fail");
    assert!(err.to_string().contains("fail-closed"));
    validate_single_process_storage_key_conflict(false).expect("ok");
}

#[test]
fn barrier_coordinator_edf_tiebreak_and_deadline_expected() {
    let mut coordinator = BarrierCoordinator::with_max_in_flight(1).expect("coordinator");
    coordinator.submit(BarrierRequest {
        kind: BarrierKind::Data,
        path: "p2".into(),
        deadline_ns: 2_000,
        request_seq: 2,
        partition_order_key: 2,
    });
    coordinator.submit(BarrierRequest {
        kind: BarrierKind::Data,
        path: "p1".into(),
        deadline_ns: 1_000,
        request_seq: 3,
        partition_order_key: 9,
    });
    coordinator.submit(BarrierRequest {
        kind: BarrierKind::Data,
        path: "p0".into(),
        deadline_ns: 1_000,
        request_seq: 1,
        partition_order_key: 10,
    });
    let first = coordinator.pop_next_at(500).expect("pop").expect("request");
    assert_eq!(first.path, std::path::PathBuf::from("p0"));
    coordinator.complete(first.kind);

    let second = coordinator.pop_next_at(500).expect("pop").expect("request");
    assert_eq!(second.path, std::path::PathBuf::from("p1"));
    coordinator.complete(second.kind);

    let third = coordinator.pop_next_at(500).expect("pop").expect("request");
    assert_eq!(third.path, std::path::PathBuf::from("p2"));
    coordinator.complete(third.kind);

    coordinator.submit(BarrierRequest {
        kind: BarrierKind::Data,
        path: "late".into(),
        deadline_ns: 100,
        request_seq: 99,
        partition_order_key: 1,
    });
    let err = coordinator
        .pop_next_at(200)
        .expect_err("deadline must hard-stop");
    assert!(matches!(err, dcq::DcqError::HardStop(_)));
}

#[test]
fn barrier_coordinator_blocks_metadata_while_data_in_flight_expected() {
    let mut coordinator = BarrierCoordinator::new();
    coordinator.submit(BarrierRequest::new(BarrierKind::Data, "data"));
    coordinator.submit(BarrierRequest::new(BarrierKind::Metadata, "meta"));
    let data = coordinator.pop_next().expect("data request");
    assert_eq!(data.kind, BarrierKind::Data);
    assert_eq!(coordinator.in_flight(), (1, 0));
    assert!(
        coordinator.pop_next().is_none(),
        "metadata must remain blocked"
    );
    coordinator.complete(data.kind);
    let metadata = coordinator.pop_next().expect("metadata request");
    assert_eq!(metadata.kind, BarrierKind::Metadata);
}

#[test]
fn barrier_lane_data_grant_counts_one_in_flight_expected() {
    let mut coordinator = BarrierCoordinator::with_max_in_flight(1).expect("coordinator");
    coordinator.submit(BarrierRequest::new(BarrierKind::Data, "data"));

    let data = coordinator
        .pop_next_data_lane_at(1)
        .expect("barrier lane pop")
        .expect("data request");

    assert_eq!(data.kind, BarrierKind::Data);
    assert_eq!(coordinator.in_flight(), (1, 0));
    assert!(
        coordinator
            .pop_next_data_lane_at(1)
            .expect("barrier lane empty")
            .is_none(),
        "single in-flight data barrier must exhaust max_in_flight=1"
    );

    coordinator.complete(data.kind);
    assert_eq!(coordinator.in_flight(), (0, 0));
}

#[test]
fn barrier_coordinator_heap_path_ordering_expected() {
    let mut coordinator = BarrierCoordinator::new();
    for index in (0..96u64).rev() {
        coordinator.submit(BarrierRequest {
            kind: BarrierKind::Data,
            path: format!("p{index}").into(),
            deadline_ns: 1_000 + (index % 3),
            request_seq: index,
            partition_order_key: 10_000 - index,
        });
    }

    let first = coordinator.pop_next_at(500).expect("pop").expect("request");
    coordinator.complete(first.kind);
    let second = coordinator.pop_next_at(500).expect("pop").expect("request");
    coordinator.complete(second.kind);
    let third = coordinator.pop_next_at(500).expect("pop").expect("request");
    coordinator.complete(third.kind);

    assert_eq!(first.path, std::path::PathBuf::from("p0"));
    assert_eq!(second.path, std::path::PathBuf::from("p3"));
    assert_eq!(third.path, std::path::PathBuf::from("p6"));
}

#[test]
fn barrier_lane_metadata_rejected_expected() {
    let mut coordinator = BarrierCoordinator::new();
    coordinator.submit(BarrierRequest::new(BarrierKind::Metadata, "meta"));

    let err = coordinator
        .pop_next_data_lane_at(1)
        .expect_err("metadata requests must not execute on barrier lane");
    assert!(matches!(err, dcq::DcqError::HardStop(_)));

    let metadata = coordinator
        .pop_next_metadata_lane_at(1)
        .expect("metadata lane pop")
        .expect("metadata request");
    assert_eq!(metadata.kind, BarrierKind::Metadata);
}

#[test]
fn metadata_grant_path_validation_expected() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let path_ok = tmp.path().join("meta-ok");
    let path_other = tmp.path().join("meta-other");
    std::fs::create_dir_all(&path_ok).expect("mkdir ok");
    std::fs::create_dir_all(&path_other).expect("mkdir other");

    let mut coordinator = BarrierCoordinator::new();
    coordinator.submit(BarrierRequest::new(BarrierKind::Metadata, &path_ok));
    let grant = coordinator
        .pop_next_metadata_grant_at(1)
        .expect("grant pop")
        .expect("metadata grant");

    validate_metadata_barrier_grant_path(&grant, &path_ok).expect("grant path must match");
    let err = validate_metadata_barrier_grant_path(&grant, &path_other)
        .expect_err("mismatched path must fail");
    assert!(matches!(err, dcq::DcqError::FailClosed(_)));
}
