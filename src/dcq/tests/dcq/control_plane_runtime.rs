use std::collections::HashMap;
use std::path::Path;

use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use base64::Engine;
use dcq::{
    encode_acceptance_cursor_subject, read_acceptance_cursor_log, read_ledger_entries,
    redundancy_status_payload, run_runtime_acceptance_cursor_gate, run_runtime_replay_control_gate,
    run_runtime_startup, sign_acceptance_cursor_update, AcceptanceCursorAuthConfig,
    AcceptanceCursorAuthDecision, AcceptanceCursorIdentityTuple, AcceptanceCursorUpdate, DcqError,
    IngestLaneMode, IngestQueueKind, IoPathPolicyInput, RecoveryScanConfig, RedundancyMember,
    RedundancyStatusEvidence, RuntimeAcceptanceCursorInput, RuntimeContiguousPrefixProofInput,
    RuntimeCpuIsolationEnforcement, RuntimeOwnershipFenceInput, RuntimeReplayControlInput,
    RuntimeRetentionPartitionInput, RuntimeStartupInput, RuntimeStartupRecoveryInput,
    RuntimeStartupValidationInput, RuntimeTransportLineage, RuntimeTransportStartupInput,
    SchedulerMaintenanceRequests, SchedulerSignals, SchedulerThresholds,
    StartupControlPlaneBindingInput, StorageProfile, TransportCapabilities,
    TransportCapabilityManifest,
};
use ed25519_dalek::{Signer, SigningKey};
use serde_json::{Map, Value};

const REDUNDANCY_SIGNER_KEY_ID: &str = "cp-key-1";
const ACCEPTANCE_CURSOR_SIGNING_SEED_ED25519: &str = "BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc=";
const ACCEPTANCE_CURSOR_SIGNER_PUBLIC_KEY_ED25519: &str =
    "6kpsY+KcUgq+9VB7Ey7F+ZVHdq6+vnuSQh7qaRRG0iw=";

fn redundancy_signing_key() -> SigningKey {
    SigningKey::from_bytes(&[9u8; 32])
}

fn redundancy_signer_allowlist() -> HashMap<String, String> {
    let signing_key = redundancy_signing_key();
    let mut out = HashMap::new();
    out.insert(
        REDUNDANCY_SIGNER_KEY_ID.to_string(),
        BASE64_STANDARD.encode(signing_key.verifying_key().to_bytes()),
    );
    out
}

#[derive(Debug, Clone, Copy)]
struct RedundancySignatureInput<'a> {
    venue: &'a str,
    surface: Option<&'a str>,
    observed_at_ns: u64,
    lease_expires_ns: u64,
    now_ns: u64,
    epoch: u64,
    redundancy_min_edges: u32,
}

fn redundancy_status_signature(
    allowlist: &HashMap<String, String>,
    members: &[RedundancyMember],
    input: RedundancySignatureInput<'_>,
) -> String {
    let signing_key = redundancy_signing_key();
    let payload = redundancy_status_payload(
        RedundancyStatusEvidence {
            venue: input.venue,
            surface: input.surface,
            expected_venue: input.venue,
            expected_surface: input.surface,
            observed_at_ns: input.observed_at_ns,
            lease_expires_ns: input.lease_expires_ns,
            now_ns: input.now_ns,
            signer_key_id: REDUNDANCY_SIGNER_KEY_ID,
            signature_ed25519: "",
            signer_allowlist: allowlist,
        },
        input.epoch,
        input.redundancy_min_edges,
        members,
    )
    .expect("redundancy status payload");
    BASE64_STANDARD.encode(signing_key.sign(&payload).to_bytes())
}

fn capabilities(profile_id: &str) -> TransportCapabilities {
    let required_capabilities = vec![
        "at_least_once_redelivery".to_string(),
        "auth_principal_binding".to_string(),
        "pre_visibility_reject".to_string(),
        "publish_headers".to_string(),
        "stream_full_backpressure".to_string(),
    ];
    let optional_capabilities = vec!["transport_ack_only".to_string()];
    let manifest = TransportCapabilityManifest {
        transport_profile_id: profile_id.to_string(),
        transport_profile_version: 1,
        transport_capability_epoch: 2,
        transport_required_capabilities: required_capabilities.clone(),
        transport_optional_capabilities: optional_capabilities.clone(),
    };
    let digest =
        dcq::transport_capability_manifest_digest_sha256(&manifest).expect("manifest digest");
    TransportCapabilities {
        transport_profile_id: profile_id.to_string(),
        transport_profile_version: 1,
        transport_capability_epoch: 2,
        transport_capability_digest: digest,
        required_capabilities,
        optional_capabilities,
        supported_capabilities: vec![
            "at_least_once_redelivery".to_string(),
            "auth_principal_binding".to_string(),
            "pre_visibility_reject".to_string(),
            "publish_headers".to_string(),
            "stream_full_backpressure".to_string(),
            "transport_ack_only".to_string(),
        ],
    }
}

fn transport_manifest(capabilities: &TransportCapabilities) -> TransportCapabilityManifest {
    TransportCapabilityManifest {
        transport_profile_id: capabilities.transport_profile_id.clone(),
        transport_profile_version: capabilities.transport_profile_version,
        transport_capability_epoch: capabilities.transport_capability_epoch,
        transport_required_capabilities: capabilities.required_capabilities.clone(),
        transport_optional_capabilities: capabilities.optional_capabilities.clone(),
    }
}

fn sample_update() -> AcceptanceCursorUpdate {
    let mut update = AcceptanceCursorUpdate {
        node_id: "node-a".to_string(),
        subject: "md.EXAMPLE.market".to_string(),
        payload_lineage_id: "mv2-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_string(),
        normalization_profile_id: "nv2-bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb".to_string(),
        aggregator_lane_assignment_epoch: 7,
        aggregator_lane_assignment_token_id: "aggregator-lane-assignment-token".to_string(),
        downstream_epoch: 2,
        accepted_replay_seq_next: 100,
        updated_ns: 1,
        signature_ed25519: String::new(),
    };
    sign_acceptance_cursor_update(&mut update, ACCEPTANCE_CURSOR_SIGNING_SEED_ED25519)
        .expect("sign acceptance cursor");
    update
}

fn sample_auth_config() -> AcceptanceCursorAuthConfig {
    AcceptanceCursorAuthConfig {
        signer_public_key_ed25519: ACCEPTANCE_CURSOR_SIGNER_PUBLIC_KEY_ED25519.to_string(),
        tls_required: true,
        expected_account_pubkey: "acct-pub".to_string(),
        expected_issuer: "issuer-a".to_string(),
        acceptance_cursor_acl_enforced: true,
    }
}

fn sample_expected_identity() -> AcceptanceCursorIdentityTuple<'static> {
    AcceptanceCursorIdentityTuple {
        node_id: "node-a",
        subject: "md.EXAMPLE.market",
        payload_lineage_id: "mv2-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        normalization_profile_id: "nv2-bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
    }
}

fn sample_acceptance_cursor_subject(update: &AcceptanceCursorUpdate) -> String {
    encode_acceptance_cursor_subject(
        &update.node_id,
        &update.subject,
        &update.payload_lineage_id,
        &update.normalization_profile_id,
    )
}

fn sample_contiguous_prefix_proof(
    update: &AcceptanceCursorUpdate,
) -> RuntimeContiguousPrefixProofInput<'_> {
    RuntimeContiguousPrefixProofInput {
        node_id: update.node_id.as_str(),
        subject: update.subject.as_str(),
        payload_lineage_id: update.payload_lineage_id.as_str(),
        normalization_profile_id: update.normalization_profile_id.as_str(),
        downstream_epoch: update.downstream_epoch,
        contiguous_accepted_replay_seq_next: update.accepted_replay_seq_next,
    }
}

fn accepted_owner_fence() -> RuntimeOwnershipFenceInput<'static> {
    RuntimeOwnershipFenceInput {
        active_owner_id: "owner-a",
        active_owner_epoch: 2,
        candidate_owner_id: "owner-a",
        candidate_owner_epoch: 2,
    }
}

fn run_sample_runtime_acceptance_cursor_gate(
    auth_config: &AcceptanceCursorAuthConfig,
    update: &AcceptanceCursorUpdate,
    ledger_path: &Path,
    acceptance_cursor_log_path: Option<&Path>,
    previous_update: Option<&AcceptanceCursorUpdate>,
    contiguous_prefix_proof: Option<RuntimeContiguousPrefixProofInput<'_>>,
    ownership_fence: Option<RuntimeOwnershipFenceInput<'_>>,
) -> Result<dcq::RuntimeAcceptanceCursorDecision, DcqError> {
    let subject = sample_acceptance_cursor_subject(update);
    run_runtime_acceptance_cursor_gate(RuntimeAcceptanceCursorInput {
        auth_config,
        acceptance_cursor_subject: &subject,
        candidate_update: update,
        expected_identity: sample_expected_identity(),
        ledger_path,
        acceptance_cursor_log_path,
        previous_update,
        retained_replay_floor_seq: 0,
        replay_extent_seq: 1000,
        local_epoch: 2,
        contiguous_prefix_proof,
        ownership_fence,
    })
}

fn sample_lineage() -> RuntimeTransportLineage<'static> {
    RuntimeTransportLineage {
        node_id: "node-a",
        subject: "md.EXAMPLE.market",
        payload_lineage_id: "mv2-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        normalization_profile_id: "nv2-bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
    }
}

fn current_test_thread_id() -> u64 {
    std::process::id() as u64
}

const STARTUP_DURABILITY_CONSUMER_THREAD_TIDS: &[u64] = &[1];

fn startup_validation<'a>(partition_keys: &'a [String]) -> RuntimeStartupValidationInput<'a> {
    const RETENTION_PARTITIONS: &[RuntimeRetentionPartitionInput] =
        &[RuntimeRetentionPartitionInput {
            expected_peak_ingest_bytes_per_sec: 100,
            retention_target_s: Some(172_800),
            retention_safety_factor: Some(1.0),
        }];
    RuntimeStartupValidationInput {
        transport_capability_retry_window_s: 30,
        io_path_policy: IoPathPolicyInput {
            append_mode: Some("mmap_shared_async"),
            explicit_operator_override: false,
            direct_io_requested: false,
            file_flag_no_buffering_requested: false,
            tailer_read_only_mmap: true,
            tailer_pread_fallback: true,
            runtime_backend_switching: false,
            certified: false,
        },
        ingest_lane_mode: IngestLaneMode::NoBp,
        ingest_queue_kind: IngestQueueKind::FastQueue,
        barrier_coordinator_enabled: false,
        barrier_coordinator_max_in_flight: 1,
        barrier_coordinator_max_in_flight_min: None,
        barrier_coordinator_max_in_flight_max: None,
        fastqueue_capacity_bytes: Some(1 << 20),
        fastqueue_queue_bytes_header: Some(1 << 20),
        fastqueue_max_payload_bytes: Some(1 << 10),
        fastqueue_block_alignment_bytes: Some(8),
        fastqueue_write_block_bytes: Some(0),
        fastqueue_record_stride_bytes: Some(1 << 11),
        fastqueue_adapter_scratch_bytes: Some(1 << 10),
        fastqueue_sink_capacity_bytes: Some(1 << 10),
        fastqueue_expected_peak_ingest_bytes_per_sec: Some(100),
        fastqueue_consumer_stall_budget_us: Some(1_000),
        tier_root_raw: None,
        tier_root_candidate: None,
        tier_root_quarantine: None,
        tier_root_raw_candidate_must_differ: false,
        tier_root_quarantine_may_differ: false,
        segment_manifest_enabled: false,
        segment_manifest_path: None,
        segment_manifest_partition_dir: None,
        tuning_partition_dir: None,
        tuning_report_path: None,
        tuning_lock_path: None,
        tuning_surface_schema_path: None,
        partition_keys,
        queue_contract_satisfied: true,
        disk_budget_hard_stop_required: false,
        retention_feasibility_check_enabled: true,
        retention_usable_bytes: 20_000_000,
        retention_partitions: RETENTION_PARTITIONS,
        eligibility_table_loaded_from_static_json: true,
        eligibility_dynamic_updates_enabled: false,
        eligibility_runtime_version_pinning_enabled: false,
        append_on_async_runtime_worker: false,
        barrier_on_dedicated_thread: true,
        checksum_on_dedicated_thread: true,
        durability_io_on_async_runtime: false,
        append_seccomp_filter_installed_verified: true,
        append_windows_syscall_guard_verified: true,
        append_seccomp_filter_auto_install_attempt: false,
        append_seccomp_filter_install_verifier: None,
        append_thread_tid: Some(current_test_thread_id()),
        barrier_thread_tid: Some(1),
        durability_consumer_thread_tids: STARTUP_DURABILITY_CONSUMER_THREAD_TIDS,
        writer_liveness_timeout: None,
        runtime_drift_recheck_seconds: 30,
        append_hot_path_observed_syscalls: &[],
        append_hot_path_observed_alloc_count: 0,
        append_hot_path_observed_lock_count: 0,
        append_hot_path_observed_formatting_count: 0,
        append_hot_path_observed_atomic_rmw_count: 0,
        require_single_pass_crc32c: true,
        append_selected_crc_kernel_family: Some(dcq::CrcKernelFamily::K1),
        streaming_store_cutoff_bytes: 0,
        raw_streaming_store_cutoff_bytes: 0,
        append_streaming_store_runtime_verified: true,
        crc32c_startup_benchmark_iterations: 256,
        normalize_into_segment: true,
        dbn_surface_validation: &[],
        bare_metal_cpu_isolation_enforcement: RuntimeCpuIsolationEnforcement::none(),
    }
}

fn startup_recovery() -> RuntimeStartupRecoveryInput<'static> {
    RuntimeStartupRecoveryInput {
        partition_dirs: &[],
        scan_config: RecoveryScanConfig::default(),
    }
}

fn assert_transport_startup_incident_ledger_entry(
    ledger_path: &Path,
    expected_reason: &str,
    detail_prefix: &str,
    expected_response_class: &str,
    expected_closed_authority: &str,
    expected_continuity_action: &str,
    expected_claim_impact: &str,
) {
    let entries = read_ledger_entries(ledger_path).expect("ledger read");
    assert_eq!(entries.len(), 1);
    let record: Value = serde_json::from_slice(&entries[0]).expect("incident-ledger json payload");
    assert_eq!(
        record.get("reason").and_then(Value::as_str),
        Some(expected_reason)
    );
    let detail = record
        .get("detail")
        .and_then(Value::as_str)
        .expect("incident-ledger detail");
    assert!(detail.starts_with(detail_prefix));
    assert_eq!(
        record
            .get("incident_response_class")
            .and_then(Value::as_str),
        Some(expected_response_class)
    );
    assert_eq!(
        record.get("response_class").and_then(Value::as_str),
        Some(expected_response_class)
    );
    assert_eq!(
        record.get("closed_authority").and_then(Value::as_str),
        Some(expected_closed_authority)
    );
    assert_eq!(
        record.get("continuity_action").and_then(Value::as_str),
        Some(expected_continuity_action)
    );
    assert_eq!(
        record.get("claim_impact").and_then(Value::as_str),
        Some(expected_claim_impact)
    );
    assert_eq!(
        record.get("human_resume_required").and_then(Value::as_bool),
        Some(false)
    );
    assert_eq!(
        record
            .get("resume_evidence_required")
            .and_then(Value::as_array)
            .map(Vec::len),
        Some(0)
    );
}

#[cfg(target_os = "linux")]
fn run_certified_linux_startup_with_validation(
    startup_validation: RuntimeStartupValidationInput<'_>,
) -> Result<(), DcqError> {
    let tmp = tempfile::tempdir().expect("tempdir");
    let cert_paths = [tmp.path()];
    let members = vec![
        RedundancyMember {
            node_id: "node-a".to_string(),
            fault_domain_id: "az1".to_string(),
            live: true,
        },
        RedundancyMember {
            node_id: "node-b".to_string(),
            fault_domain_id: "az2".to_string(),
            live: true,
        },
    ];
    let edge = capabilities("custom.v1");
    let agg = capabilities("custom.v1");
    let manifest = transport_manifest(&edge);
    let redundancy_allowlist = redundancy_signer_allowlist();
    let redundancy_signature = redundancy_status_signature(
        &redundancy_allowlist,
        &members,
        RedundancySignatureInput {
            venue: "EXAMPLE",
            surface: Some("market"),
            observed_at_ns: 100,
            lease_expires_ns: 200,
            now_ns: 150,
            epoch: 3,
            redundancy_min_edges: 2,
        },
    );
    run_runtime_startup(RuntimeStartupInput {
        startup_validation,
        startup_recovery: startup_recovery(),
        control_plane: StartupControlPlaneBindingInput {
            local_node_id: "node-a",
            redundancy_min_edges: 2,
            redundancy_members: &members,
            redundancy_status_epoch: 3,
            redundancy_status_authenticated: true,
            redundancy_status_authorized: true,
            redundancy_status_evidence: RedundancyStatusEvidence {
                venue: "EXAMPLE",
                surface: Some("market"),
                expected_venue: "EXAMPLE",
                expected_surface: Some("market"),
                observed_at_ns: 100,
                lease_expires_ns: 200,
                now_ns: 150,
                signer_key_id: REDUNDANCY_SIGNER_KEY_ID,
                signature_ed25519: &redundancy_signature,
                signer_allowlist: &redundancy_allowlist,
            },
            configured_transport_profile_id: "custom.v1",
            adapter_transport_profile_id: "custom.v1",
            edge_capabilities: &edge,
            aggregator_capabilities: &agg,
        },
        transport: RuntimeTransportStartupInput {
            transport_capability_manifest: &manifest,
            authenticated_publisher_node_id: "node-a",
            jetstream: None,
        },
        certified_requested: true,
        cert_paths: &cert_paths,
        cert_profile: None,
        cert_profile_id: None,
        cert_profiles_dir: None,
        observed_probe_ids: None,
        cert_all_gates_passed: false,
        cert_dcq_enabled_partitions: 1,
        cert_os_is_windows: false,
        cert_is_wsl2: false,
        cert_durable_ack_attestation_valid: true,
        cert_dual_dc_archival_ready: true,
        cert_replay_index_ready: true,
        cert_windows_crash_coverage_ready: true,
        cert_shared_vcpu_profile: false,
        cert_claim_scope_override: None,
        scheduler_thresholds: SchedulerThresholds {
            cpu_pressure_some_avg10_threshold: 0.5,
            cpu_pressure_full_avg10_threshold: 0.2,
            io_pressure_some_avg10_threshold: 0.5,
            io_pressure_full_avg10_threshold: 0.2,
            cpu_throttle_ratio_full_threshold: 0.1,
            steal_ratio_threshold: 0.1,
            dirty_headroom_min_bytes: 0,
            p99_commit_latency_us_max: Some(5_000),
            lag_high_records: Some(10_000),
        },
        scheduler_signals: SchedulerSignals {
            cpu_pressure_some_avg10: Some(0.0),
            cpu_pressure_full_avg10: Some(0.0),
            io_pressure_some_avg10: Some(0.0),
            io_pressure_full_avg10: Some(0.0),
            cpu_throttle_ratio: Some(0.0),
            steal_ratio: Some(0.0),
            dirty_headroom_bytes: 4096,
            barrier_duration_p95_us: None,
            barrier_duration_p99_us: None,
            tailer_lag_records: None,
            scheduler_gap_us: None,
            wake_to_run_p99_us: None,
        },
        maintenance_requests: SchedulerMaintenanceRequests::default(),
    })
    .map(|_| ())
}

fn run_runtime_startup_with_cert_artifact_dir<'a>(
    cert_paths: &'a [&'a Path],
) -> Result<dcq::RuntimeStartupDecision, DcqError> {
    let members = vec![
        RedundancyMember {
            node_id: "node-a".to_string(),
            fault_domain_id: "az1".to_string(),
            live: true,
        },
        RedundancyMember {
            node_id: "node-b".to_string(),
            fault_domain_id: "az2".to_string(),
            live: true,
        },
    ];
    let edge = capabilities("custom.v1");
    let agg = capabilities("custom.v1");
    let manifest = transport_manifest(&edge);
    let redundancy_allowlist = redundancy_signer_allowlist();
    let redundancy_signature = redundancy_status_signature(
        &redundancy_allowlist,
        &members,
        RedundancySignatureInput {
            venue: "EXAMPLE",
            surface: Some("market"),
            observed_at_ns: 100,
            lease_expires_ns: 200,
            now_ns: 150,
            epoch: 3,
            redundancy_min_edges: 2,
        },
    );
    let partition_keys = vec![
        "node-a/candidate/md.EXAMPLE.market/mv2-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/nv2-bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
            .to_string(),
    ];
    run_runtime_startup(RuntimeStartupInput {
        startup_validation: startup_validation(&partition_keys),
        startup_recovery: startup_recovery(),
        control_plane: StartupControlPlaneBindingInput {
            local_node_id: "node-a",
            redundancy_min_edges: 2,
            redundancy_members: &members,
            redundancy_status_epoch: 3,
            redundancy_status_authenticated: true,
            redundancy_status_authorized: true,
            redundancy_status_evidence: RedundancyStatusEvidence {
                venue: "EXAMPLE",
                surface: Some("market"),
                expected_venue: "EXAMPLE",
                expected_surface: Some("market"),
                observed_at_ns: 100,
                lease_expires_ns: 200,
                now_ns: 150,
                signer_key_id: REDUNDANCY_SIGNER_KEY_ID,
                signature_ed25519: &redundancy_signature,
                signer_allowlist: &redundancy_allowlist,
            },
            configured_transport_profile_id: "custom.v1",
            adapter_transport_profile_id: "custom.v1",
            edge_capabilities: &edge,
            aggregator_capabilities: &agg,
        },
        transport: RuntimeTransportStartupInput {
            transport_capability_manifest: &manifest,
            authenticated_publisher_node_id: "node-a",
            jetstream: None,
        },
        certified_requested: false,
        cert_paths,
        cert_profile: None,
        cert_profile_id: None,
        cert_profiles_dir: None,
        observed_probe_ids: None,
        cert_all_gates_passed: false,
        cert_dcq_enabled_partitions: 1,
        cert_os_is_windows: false,
        cert_is_wsl2: false,
        cert_durable_ack_attestation_valid: true,
        cert_dual_dc_archival_ready: true,
        cert_replay_index_ready: true,
        cert_windows_crash_coverage_ready: true,
        cert_shared_vcpu_profile: false,
        cert_claim_scope_override: None,
        scheduler_thresholds: SchedulerThresholds {
            cpu_pressure_some_avg10_threshold: 0.5,
            cpu_pressure_full_avg10_threshold: 0.2,
            io_pressure_some_avg10_threshold: 0.5,
            io_pressure_full_avg10_threshold: 0.2,
            cpu_throttle_ratio_full_threshold: 0.1,
            steal_ratio_threshold: 0.1,
            dirty_headroom_min_bytes: 0,
            p99_commit_latency_us_max: Some(5_000),
            lag_high_records: Some(10_000),
        },
        scheduler_signals: SchedulerSignals {
            cpu_pressure_some_avg10: Some(0.0),
            cpu_pressure_full_avg10: Some(0.0),
            io_pressure_some_avg10: Some(0.0),
            io_pressure_full_avg10: Some(0.0),
            cpu_throttle_ratio: Some(0.0),
            steal_ratio: Some(0.0),
            dirty_headroom_bytes: 4096,
            barrier_duration_p95_us: None,
            barrier_duration_p99_us: None,
            tailer_lag_records: None,
            scheduler_gap_us: None,
            wake_to_run_p99_us: None,
        },
        maintenance_requests: SchedulerMaintenanceRequests::default(),
    })
}

#[cfg(target_os = "linux")]
fn seccomp_install_hook_verified() -> dcq::Result<dcq::AppendSeccompVerification> {
    Ok(dcq::AppendSeccompVerification {
        verified: true,
        thread_id: current_test_thread_id(),
    })
}

#[cfg(target_os = "linux")]
fn seccomp_install_hook_not_verified() -> dcq::Result<dcq::AppendSeccompVerification> {
    Ok(dcq::AppendSeccompVerification {
        verified: false,
        thread_id: current_test_thread_id(),
    })
}

fn background_io_profile(cgroup_path: &str) -> StorageProfile {
    let mut defaults = Map::new();
    defaults.insert("bg_io_cgroup_enabled".to_string(), Value::Bool(true));
    defaults.insert(
        "bg_io_cgroup_path".to_string(),
        Value::String(cgroup_path.to_string()),
    );
    defaults.insert(
        "bg_io_read_max_bytes_per_sec".to_string(),
        Value::from(1111u64),
    );
    defaults.insert(
        "bg_io_write_max_bytes_per_sec".to_string(),
        Value::from(2222u64),
    );
    defaults.insert(
        "bg_read_budget_bytes_per_sec".to_string(),
        Value::from(0u64),
    );
    defaults.insert("bg_syscall_budget_per_sec".to_string(), Value::from(0u64));
    defaults.insert("bg_throttle_factor_some".to_string(), Value::from(1.0f64));
    StorageProfile {
        cert_profile_id: "integration-bg-io".to_string(),
        cert_version: Some("vtest".to_string()),
        target_cpu: Some("x86-64-v3".to_string()),
        host_class: Some("shared_vcpu".to_string()),
        defaults,
        write_profiles_allowed: vec!["mmap_shared_async".to_string()],
        raw: Map::new(),
    }
}

#[path = "control_plane_runtime/acceptance_cursor.rs"]
mod acceptance_cursor;
#[path = "control_plane_runtime/startup_attestation.rs"]
mod startup_attestation;
#[path = "control_plane_runtime/startup_core.rs"]
mod startup_core;
#[path = "control_plane_runtime/transport_policy.rs"]
mod transport_policy;
