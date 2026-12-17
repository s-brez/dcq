use super::*;
use crate::{ReplayAdmissionMetadata, ReplayAdmitRange};
use std::time::Duration;

static RUNTIME_DIAGNOSTIC_OVERRIDE_TEST_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

struct RuntimeDiagnosticOverrideReset;

impl Drop for RuntimeDiagnosticOverrideReset {
    fn drop(&mut self) {
        set_runtime_barrier_max_coalesce_override_for_diagnostics(None);
        set_runtime_commit_intent_max_residence_override_for_diagnostics(None);
        set_runtime_barrier_deadline_budget_override_for_diagnostics(None);
        set_runtime_commit_intent_batching_override_for_diagnostics(None);
    }
}

fn test_append_limits() -> AppendLimits {
    AppendLimits {
        max_record_bytes: 1024,
        max_raw_record_bytes: 1024,
        records_bytes_max: 8192,
        block_bytes_total_max: 65536,
        require_single_pass_crc32c: true,
        page_size: 0,
    }
}

fn test_identity() -> crate::identity::DcqIdentity {
    crate::identity::DcqIdentity::new("node-a", "md.TEST.market", "map-v1", "norm-v1")
        .expect("identity")
}

fn test_dbn_record(rtype: u8, publisher_id: u16, instrument_id: u32, ts_event_ns: u64) -> Vec<u8> {
    let len = match rtype {
        0x00 => 48,
        0x01 => 80,
        _ => panic!("test DBN rtype has no fixed-size helper"),
    };
    let mut out = vec![0u8; len];
    out[0] = (len / 4) as u8;
    out[1] = rtype;
    out[2..4].copy_from_slice(&publisher_id.to_le_bytes());
    out[4..8].copy_from_slice(&instrument_id.to_le_bytes());
    out[8..16].copy_from_slice(&ts_event_ns.to_le_bytes());
    out
}

fn replay_admission_metadata_test_limits(metadata_record_capacity: usize) -> AppendLimits {
    let stride = crate::constants::align_up(
        crate::constants::DCS_RECORD_HEADER_BYTES + 32,
        crate::constants::RECORD_ALIGN_BYTES,
    );
    let records_bytes_max = stride
        .checked_mul(metadata_record_capacity)
        .expect("metadata test records bytes");
    AppendLimits {
        max_record_bytes: 1024,
        max_raw_record_bytes: 1024,
        records_bytes_max: records_bytes_max as u32,
        block_bytes_total_max: (BLOCK_HEADER_BYTES + records_bytes_max + BLOCK_FOOTER_BYTES) as u32,
        require_single_pass_crc32c: true,
        page_size: 0,
    }
}

fn candidate_appender_for_replay_admission_test(
    limits: AppendLimits,
    committed_candidate_seq: u64,
) -> (tempfile::TempDir, RuntimeDurabilityAppender, PathBuf) {
    let tmp = tempfile::tempdir().expect("tempdir");
    let identity = test_identity();
    let partition_dir = tmp
        .path()
        .join(identity.node_id.as_str())
        .join(DcqKind::Candidate.as_str())
        .join(identity.subject.as_str())
        .join(identity.payload_lineage_id.as_str())
        .join(identity.normalization_profile_id.as_str());
    let prepared = crate::prepare::prepare_new_segment(
        &partition_dir,
        DcqKind::Candidate,
        1,
        0,
        1,
        512 * 1024,
        identity,
    )
    .expect("prepare candidate segment");
    let state = RuntimeDurabilityState {
        committed_candidate_seq,
        ..RuntimeDurabilityState::default()
    };
    let segment_path = prepared.path.clone();
    let appender =
        RuntimeDurabilityAppender::new(&prepared.path, limits, BarrierBackend::Syscall, state)
            .expect("durability appender");
    (tmp, appender, segment_path)
}

fn replay_admit_metadata(count: usize) -> Vec<ReplayAdmissionMetadata> {
    (0..count)
        .map(|index| {
            ReplayAdmissionMetadata::Admit(ReplayAdmitRange {
                candidate_seq_begin: index as u64,
                candidate_seq_end: index as u64 + 1,
            })
        })
        .collect()
}

#[test]
fn runtime_barrier_deadline_budget_default_is_raw_commit_intent_only_expected() {
    assert_eq!(
        runtime_barrier_deadline_budget_default_ns(true, DcqKind::Raw),
        RUNTIME_RAW_BARRIER_DEADLINE_BUDGET_NS,
        "production raw capture with commit-intent batching should bound raw barrier residence"
    );
    assert_eq!(
        runtime_barrier_deadline_budget_default_ns(false, DcqKind::Raw),
        0,
        "legacy immediate raw commit callers keep the explicit zero-budget default"
    );
    assert_eq!(
        runtime_barrier_deadline_budget_default_ns(true, DcqKind::Candidate),
        0,
        "candidate/replay DCQs must not inherit the raw capture deadline"
    );
}

#[test]
fn runtime_raw_barrier_effective_config_reports_batched_enqueue_deadline_expected() {
    let (pre_enqueue_ns, enqueue_ns) =
        runtime_barrier_effective_deadline_budgets(true, DcqKind::Raw, None);

    assert_eq!(pre_enqueue_ns, RUNTIME_BARRIER_DEADLINE_BUDGET_NS);
    assert_eq!(enqueue_ns, RUNTIME_RAW_BARRIER_DEADLINE_BUDGET_NS);
}

#[test]
fn runtime_raw_barrier_effective_config_reports_immediate_zero_deadlines_expected() {
    let (pre_enqueue_ns, enqueue_ns) =
        runtime_barrier_effective_deadline_budgets(false, DcqKind::Raw, None);

    assert_eq!(pre_enqueue_ns, RUNTIME_BARRIER_DEADLINE_BUDGET_NS);
    assert_eq!(enqueue_ns, RUNTIME_BARRIER_DEADLINE_BUDGET_NS);
}

#[test]
fn runtime_raw_barrier_effective_config_reports_override_on_both_deadlines_expected() {
    let (pre_enqueue_ns, enqueue_ns) =
        runtime_barrier_effective_deadline_budgets(false, DcqKind::Raw, Some(123_456));

    assert_eq!(pre_enqueue_ns, 123_456);
    assert_eq!(enqueue_ns, 123_456);
}

#[test]
fn runtime_commit_intent_batching_diagnostic_override_controls_effective_config_expected() {
    let _guard = RUNTIME_DIAGNOSTIC_OVERRIDE_TEST_LOCK
        .lock()
        .expect("diagnostic override test lock");
    let _reset = RuntimeDiagnosticOverrideReset;
    let raw_default =
        runtime_raw_barrier_effective_config_for_diagnostics().expect("raw effective config");
    assert!(
        !raw_default.commit_intent_batching,
        "raw runtime durability should default to immediate commit-intent issue until diagnostics explicitly enable batching"
    );
    assert!(
        !runtime_commit_intent_batching().expect("generic legacy commit-intent batching config"),
        "generic non-raw runtime durability keeps the legacy immediate default"
    );

    set_runtime_commit_intent_batching_override_for_diagnostics(Some(true));
    let batched =
        runtime_raw_barrier_effective_config_for_diagnostics().expect("batched effective config");
    assert!(batched.commit_intent_batching);
    assert!(!batched.single_flight_conveyor);

    set_runtime_commit_intent_batching_override_for_diagnostics(Some(false));
    let immediate =
        runtime_raw_barrier_effective_config_for_diagnostics().expect("immediate effective config");
    assert!(!immediate.commit_intent_batching);
}

#[test]
fn runtime_raw_barrier_numeric_diagnostic_overrides_control_effective_config_expected() {
    let _guard = RUNTIME_DIAGNOSTIC_OVERRIDE_TEST_LOCK
        .lock()
        .expect("diagnostic override test lock");
    let _reset = RuntimeDiagnosticOverrideReset;
    set_runtime_commit_intent_batching_override_for_diagnostics(Some(true));
    set_runtime_barrier_deadline_budget_override_for_diagnostics(Some(500_000_000));
    set_runtime_commit_intent_max_residence_override_for_diagnostics(Some(16_000_000));
    set_runtime_barrier_max_coalesce_override_for_diagnostics(Some(64));

    let config = runtime_raw_barrier_effective_config_for_diagnostics().expect("effective config");
    assert!(config.commit_intent_batching);
    assert_eq!(config.barrier_max_coalesce, 64);
    assert_eq!(config.barrier_pre_enqueue_deadline_budget_ns, 500_000_000);
    assert_eq!(config.barrier_enqueue_deadline_budget_ns, 500_000_000);
    assert_eq!(config.commit_intent_max_residence_ns, 16_000_000);
}

#[test]
fn runtime_explicit_zero_overrides_are_distinct_from_absence() {
    // A zero coalescing limit must reject startup. Isolate that override from
    // the other tests that open appenders in this process.
    const CHILD: &str = "DCQ_TEST_ZERO_OVERRIDES";
    if std::env::var_os(CHILD).is_none() {
        let status = std::process::Command::new(std::env::current_exe().unwrap())
            .env(CHILD, "1")
            .stdout(std::process::Stdio::null())
            .args(["--exact", std::thread::current().name().unwrap()])
            .status()
            .unwrap();
        assert_eq!(status.code(), Some(74));
        return;
    }
    set_runtime_barrier_deadline_budget_override_for_diagnostics(Some(0));
    set_runtime_commit_intent_max_residence_override_for_diagnostics(Some(0));
    assert_eq!(
        runtime_barrier_deadline_budget_override_ns().unwrap(),
        Some(0)
    );
    assert_eq!(runtime_commit_intent_max_residence_ns().unwrap(), 0);
    set_runtime_barrier_max_coalesce_override_for_diagnostics(Some(0));
    assert!(runtime_barrier_max_coalesce().is_err());
    std::process::exit(74);
}

#[test]
fn runtime_appender_commit_intent_batching_default_is_raw_kind_scoped_expected() {
    let _guard = RUNTIME_DIAGNOSTIC_OVERRIDE_TEST_LOCK
        .lock()
        .expect("diagnostic override test lock");
    let _reset = RuntimeDiagnosticOverrideReset;
    let tmp = tempfile::tempdir().expect("tempdir");
    let identity = test_identity();
    let raw_partition_dir = tmp
        .path()
        .join(identity.node_id.as_str())
        .join(DcqKind::Raw.as_str())
        .join(identity.subject.as_str())
        .join(identity.payload_lineage_id.as_str())
        .join(identity.normalization_profile_id.as_str());
    let candidate_partition_dir = tmp
        .path()
        .join(identity.node_id.as_str())
        .join(DcqKind::Candidate.as_str())
        .join(identity.subject.as_str())
        .join(identity.payload_lineage_id.as_str())
        .join(identity.normalization_profile_id.as_str());
    let raw_prepared = crate::prepare::prepare_new_segment(
        &raw_partition_dir,
        DcqKind::Raw,
        1,
        0,
        1,
        2 * 1024 * 1024,
        identity.clone(),
    )
    .expect("prepare raw segment");
    let candidate_prepared = crate::prepare::prepare_new_segment(
        &candidate_partition_dir,
        DcqKind::Candidate,
        1,
        0,
        1,
        2 * 1024 * 1024,
        identity,
    )
    .expect("prepare candidate segment");

    let configured = std::env::var(config::RUNTIME_BARRIER_READY_BACKLOG_MAX_GROUPS_ENV)
        .map(|setting| setting.parse::<usize>().expect("numeric backlog"))
        .unwrap_or(0);
    let coalesce = config::runtime_barrier_max_coalesce().expect("positive coalescing limit");
    let raw = RuntimeDurabilityAppender::new(
        &raw_prepared.path,
        test_append_limits(),
        BarrierBackend::Syscall,
        RuntimeDurabilityState::default(),
    )
    .expect("raw durability appender");
    let next_coalesce = if coalesce == 9 { 7 } else { 9 };
    set_runtime_barrier_max_coalesce_override_for_diagnostics(Some(next_coalesce));
    let active = raw.runtime_barrier_config_for_diagnostics();
    assert_eq!(active.barrier_max_coalesce, coalesce);
    assert_eq!(active.barrier_ready_backlog_max_groups, configured);
    assert_eq!(
        active.barrier_ready_backlog_limit(),
        configured.max(coalesce)
    );
    assert_eq!(
        runtime_raw_barrier_effective_config_for_diagnostics()
            .unwrap()
            .barrier_max_coalesce,
        next_coalesce
    );
    let candidate = RuntimeDurabilityAppender::new(
        &candidate_prepared.path,
        test_append_limits(),
        BarrierBackend::Syscall,
        RuntimeDurabilityState::default(),
    )
    .expect("candidate durability appender");

    assert!(
        !raw.commit_intent_batching,
        "raw appenders default to immediate commit-intent issue until diagnostics explicitly enable batching"
    );
    assert!(
        !candidate.commit_intent_batching,
        "candidate appenders keep legacy immediate commit-intent behavior by default"
    );
}

mod runtime_async_durability;
mod runtime_barrier_recv;
mod runtime_mapped_segment;
mod runtime_pretouch_default;
mod runtime_raw_incremental;
mod runtime_raw_pending;
mod runtime_raw_stage;
mod runtime_replay_admission;
mod soundness;

fn test_async_cursors(
    staged_seq: u64,
    durable_seq: u64,
    proven_seq: u64,
    acked_seq: u64,
) -> RuntimeAsyncDurabilityCursors {
    RuntimeAsyncDurabilityCursors {
        staged_seq,
        durable_seq,
        proven_seq,
        acked_seq,
    }
}

fn test_async_durability_decision(
    policy: RuntimeAsyncDurabilityPolicy,
    cursors: RuntimeAsyncDurabilityCursors,
    fq_overwrite_headroom_records: Option<u64>,
) -> RuntimeAsyncDurabilityDecision {
    evaluate_runtime_async_durability(RuntimeAsyncDurabilityInput {
        cursors,
        volatile_residence: RuntimeAsyncDurabilityVolatileResidence::default(),
        fq_overwrite_headroom_records,
        policy,
    })
    .expect("async durability decision")
}

const fn test_async_policy() -> RuntimeAsyncDurabilityPolicy {
    RuntimeAsyncDurabilityPolicy {
        degraded_backlog_records: 10,
        critical_backlog_records: 20,
        unsafe_backlog_records: 30,
        min_fq_overwrite_headroom_records: 2,
        critical_volatile_residence_bytes: 64,
        unsafe_volatile_residence_bytes: 128,
        critical_volatile_residence_age_ns: 10_000,
        unsafe_volatile_residence_age_ns: 20_000,
    }
}
fn prepared_operation_for_test(group_id: u64) -> PreparedBarrierOperation {
    PreparedBarrierOperation::new(
        group_id,
        DATA_START as u64 + group_id,
        0,
        0,
        0,
        [0; PREPARED_BARRIER_CHECKPOINT_SNAPSHOT_BYTES],
        BarrierBackend::Syscall,
    )
}

fn submitted_commit_for_test(group_id: u64) -> RuntimeSubmittedCommit {
    RuntimeSubmittedCommit {
        #[cfg(target_os = "linux")]
        writes: None,
        group_id,
        committed_end_bytes: DATA_START as u64 + group_id,
        committed_candidate_seq: 0,
        candidate_disposition_seq_next: 0,
        committed_replay_seq_next: 0,
        raw_disposition_seq_next: group_id,
        timing: RuntimeDurabilitySubmitTiming::default(),
    }
}

fn barrier_request_for_test(group_id: u64) -> RuntimeBarrierRequest {
    RuntimeBarrierRequest {
        operation: prepared_operation_for_test(group_id),
        submitted: submitted_commit_for_test(group_id),
        submitted_at: RuntimeTimingStart::capture(),
        residence_started_at: RuntimeTimingStart::capture_always(),
        deadline_started_at: RuntimeTimingStart::capture(),
        deadline_budget_ns: 0,
    }
}

fn barrier_request_with_deadline_for_test(
    group_id: u64,
    deadline_budget_ns: u64,
) -> RuntimeBarrierRequest {
    RuntimeBarrierRequest {
        operation: prepared_operation_for_test(group_id),
        submitted: submitted_commit_for_test(group_id),
        submitted_at: RuntimeTimingStart::capture(),
        residence_started_at: RuntimeTimingStart::capture_always(),
        deadline_started_at: RuntimeTimingStart::capture_always(),
        deadline_budget_ns,
    }
}

fn barrier_request_with_elapsed_deadline_for_test(
    group_id: u64,
    deadline_budget_ns: u64,
    elapsed: Duration,
) -> RuntimeBarrierRequest {
    RuntimeBarrierRequest {
        operation: prepared_operation_for_test(group_id),
        submitted: submitted_commit_for_test(group_id),
        submitted_at: RuntimeTimingStart::capture_offset_ago(elapsed),
        residence_started_at: RuntimeTimingStart::capture_offset_ago(elapsed),
        deadline_started_at: RuntimeTimingStart::capture_offset_ago(elapsed),
        deadline_budget_ns,
    }
}

struct TestNormalizedDbnBatch<'a> {
    payloads: &'a [&'a [u8]],
}

struct TestRawCaptureBatch<'a> {
    payloads: &'a [&'a [u8]],
}

impl RawCapturePayloadBatch for TestRawCaptureBatch<'_> {
    fn raw_capture_payload_count(&self) -> usize {
        self.payloads.len()
    }

    fn raw_capture_payload(&self, index: usize) -> &[u8] {
        self.payloads[index]
    }
}

impl NormalizedDbnPayloadBatch for TestNormalizedDbnBatch<'_> {
    fn normalized_dbn_payload_count(&self) -> usize {
        self.payloads.len()
    }

    fn normalized_dbn_payload(&self, index: usize) -> &[u8] {
        self.payloads[index]
    }
}

#[path = "tests/commit_intent.rs"]
mod commit_intent;
#[path = "tests/raw_scheduler.rs"]
mod raw_scheduler;
