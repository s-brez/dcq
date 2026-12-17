use dcq::{
    validate_prune_disk_budget_policy, validate_staged_ingest_governor, DiskBudgetConfig,
    IngestLaneMode, ReserveFileGovernor, StagedIngestGovernorInput,
};

#[test]
fn hard_stop_on_insufficient_free() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let mut governor = ReserveFileGovernor::new(tmp.path(), 1024);
    governor.acquire_reserve().expect("reserve");
    let status = governor
        .evaluate(
            200,
            DiskBudgetConfig {
                disk_budget_reserve_free_bytes: 500,
                disk_budget_critical_free_bytes: 300,
            },
        )
        .expect("evaluate");
    assert!(status.hard_stop_required);
    assert!(validate_prune_disk_budget_policy(status.hard_stop_required, true).is_err());
}

#[test]
fn governor_hard_stop() {
    let err = validate_staged_ingest_governor(StagedIngestGovernorInput {
        mode: IngestLaneMode::Bp,
        queue_contract_satisfied: true,
        disk_budget_hard_stop_required: true,
    })
    .expect_err("critical disk budget must hard-stop staged ingest");
    assert!(err.to_string().contains("hard-stop"));
}
