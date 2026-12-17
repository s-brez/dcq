use super::super::*;

/// Runtime barrier-coordinator gate input bundle.
pub struct RuntimeBarrierCoordinatorInput<'a> {
    /// Whether barrier coordination is enabled for this storage key.
    pub barrier_coordinator_enabled: bool,
    /// Effective append mode for coordinator policy checks.
    pub append_mode: &'a str,
    /// In-flight COMMIT barrier bound.
    pub barrier_coordinator_max_in_flight: u64,
    /// Optional lower bound for in-flight COMMIT barriers.
    pub barrier_coordinator_max_in_flight_min: Option<u64>,
    /// Optional upper bound for in-flight COMMIT barriers.
    pub barrier_coordinator_max_in_flight_max: Option<u64>,
    /// Monotonic timestamp used for deadline-miss-at-start checks.
    pub now_ns: u64,
    /// Pending COMMIT requests for this scheduling tick.
    pub data_requests: &'a [BarrierRequest],
    /// Pending METADATA requests for this scheduling tick.
    pub metadata_requests: &'a [BarrierRequest],
}

/// Runtime barrier-coordinator gate decision.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuntimeBarrierCoordinatorDecision {
    /// Next COMMIT request eligible for barrier/data lane execution.
    pub scheduled_data: Option<BarrierRequest>,
    /// Next METADATA request eligible for metadata lane execution.
    pub scheduled_metadata: Option<BarrierRequest>,
    /// Queue depths after scheduling `(data, metadata)`.
    pub queue_depths: (usize, usize),
    /// In-flight depths after scheduling `(data, metadata)`.
    pub in_flight_depths: (usize, usize),
}

/// Execute one runtime barrier-coordinator scheduling gate.
pub fn run_runtime_barrier_coordinator_gate(
    input: RuntimeBarrierCoordinatorInput<'_>,
) -> Result<RuntimeBarrierCoordinatorDecision> {
    validate_barrier_coord_constraints(
        input.barrier_coordinator_enabled,
        input.append_mode,
        input.barrier_coordinator_max_in_flight,
        input.barrier_coordinator_max_in_flight_min,
        input.barrier_coordinator_max_in_flight_max,
    )?;

    if !input.barrier_coordinator_enabled {
        return Ok(RuntimeBarrierCoordinatorDecision {
            scheduled_data: None,
            scheduled_metadata: None,
            queue_depths: (0, 0),
            in_flight_depths: (0, 0),
        });
    }

    let max_in_flight = usize::try_from(input.barrier_coordinator_max_in_flight).map_err(|_| {
        DcqError::InvalidFormat(
            "barrier_coordinator_max_in_flight",
            "must fit usize on target",
        )
    })?;
    let mut coordinator = BarrierCoordinator::with_max_in_flight(max_in_flight)?;

    for request in input.data_requests {
        if request.kind != BarrierKind::Data {
            return Err(DcqError::FailClosed(
                "runtime barrier coordinator data lane received non-DATA request",
            ));
        }
        coordinator.submit(request.clone());
    }
    for request in input.metadata_requests {
        if request.kind != BarrierKind::Metadata {
            return Err(DcqError::FailClosed(
                "runtime barrier coordinator metadata lane received non-METADATA request",
            ));
        }
        coordinator.submit(request.clone());
    }

    let scheduled_data = if input.data_requests.is_empty() {
        None
    } else {
        coordinator.pop_next_data_lane_at(input.now_ns)?
    };
    let scheduled_metadata = if scheduled_data.is_none() && input.data_requests.is_empty() {
        coordinator.pop_next_metadata_lane_at(input.now_ns)?
    } else {
        None
    };

    Ok(RuntimeBarrierCoordinatorDecision {
        scheduled_data,
        scheduled_metadata,
        queue_depths: coordinator.depths(),
        in_flight_depths: coordinator.in_flight(),
    })
}
