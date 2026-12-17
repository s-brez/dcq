use dcq::{BarrierCoordinator, BarrierKind, BarrierRequest, DcqError};

#[test]
fn aux_fsync_forbidden() {
    let mut coordinator = BarrierCoordinator::new();
    coordinator.submit(BarrierRequest::new(BarrierKind::Metadata, "meta"));

    let err = coordinator
        .pop_next_data_lane_at(1)
        .expect_err("barrier lane must reject metadata requests");
    assert!(matches!(err, DcqError::HardStop(_)));
}

#[test]
fn commit_waits_for_active_metadata_and_precedes_queued_metadata() {
    for data_lane in [false, true] {
        let mut coordinator = BarrierCoordinator::new();
        let first = BarrierRequest::new(BarrierKind::Metadata, "manifest");
        let second = BarrierRequest::new(BarrierKind::Metadata, "prepared-segment");
        let commit = BarrierRequest::new(BarrierKind::Data, "raw-partition");
        coordinator.submit(first.clone());
        assert_eq!(coordinator.pop_next_at(1).unwrap(), Some(first));
        coordinator.submit(second.clone());
        coordinator.submit(commit.clone());
        let next_commit = |coordinator: &mut BarrierCoordinator, now_ns| {
            if data_lane {
                coordinator.pop_next_data_lane_at(now_ns)
            } else {
                coordinator.pop_next_at(now_ns)
            }
        };
        assert_eq!(next_commit(&mut coordinator, 2).unwrap(), None);
        assert_eq!(coordinator.depths(), (1, 1));
        assert_eq!(coordinator.in_flight(), (0, 1));
        coordinator.complete(BarrierKind::Metadata);
        assert_eq!(next_commit(&mut coordinator, 3).unwrap(), Some(commit));
        assert_eq!(coordinator.pop_next_metadata_lane_at(4).unwrap(), None);
        coordinator.complete(BarrierKind::Data);
        assert_eq!(
            coordinator.pop_next_metadata_lane_at(5).unwrap(),
            Some(second)
        );
    }
}
