use super::*;

pub(crate) fn started_replay_admitted_lifecycle_controller(
    tmp: &tempfile::TempDir,
) -> RuntimeLifecycleController {
    started_replay_admitted_lifecycle_controller_with_recovery(tmp, startup_recovery())
}

pub(crate) fn started_replay_admitted_lifecycle_controller_with_recovery(
    tmp: &tempfile::TempDir,
    recovery: RuntimeStartupRecoveryInput<'_>,
) -> RuntimeLifecycleController {
    let mut controller = RuntimeLifecycleController::new(0);
    start_with_recovery(&mut controller, tmp, recovery, &partition_keys()).expect("startup");
    controller
        .record_raw_commit(
            &sample_identity(),
            SourceKind::RawCapture,
            true,
            &tmp.path().join("ledger.log"),
        )
        .expect("raw commit");
    let eligibility_table = runtime_eligibility_table();
    controller
        .record_normalization_attempt(default_normalization_input(&eligibility_table))
        .expect("normalize committed");
    let mut coalescer = runtime_replay_admission_coalescer();
    controller
        .record_replay_admission_commit(&mut coalescer, admit_terminal_range(0), 10, false)
        .expect("admit committed");
    controller
}

pub(crate) fn start_with_recovery(
    controller: &mut RuntimeLifecycleController,
    tmp: &tempfile::TempDir,
    recovery: RuntimeStartupRecoveryInput<'_>,
    keys: &[String],
) -> dcq::Result<dcq::RuntimeStartupDecision> {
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
    controller.startup(RuntimeStartupInput {
        startup_validation: startup_validation(keys),
        startup_recovery: recovery,
        control_plane: StartupControlPlaneBindingInput {
            local_node_id: "node-a",
            redundancy_min_edges: 2,
            redundancy_members: &members,
            redundancy_status_epoch: 3,
            redundancy_status_authenticated: true,
            redundancy_status_authorized: true,
            redundancy_status_evidence: signed_redundancy_status_evidence(&members, 3),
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
        cert_paths: &cert_paths,
        cert_profile: None,
        cert_profile_id: None,
        cert_profiles_dir: None,
        observed_probe_ids: None,
        cert_all_gates_passed: false,
        cert_dcq_enabled_partitions: keys.len(),
        cert_os_is_windows: false,
        cert_is_wsl2: false,
        cert_durable_ack_attestation_valid: true,
        cert_dual_dc_archival_ready: true,
        cert_replay_index_ready: true,
        cert_windows_crash_coverage_ready: true,
        cert_shared_vcpu_profile: false,
        cert_claim_scope_override: None,
        scheduler_thresholds: shared_thresholds(),
        scheduler_signals: normal_signals(),
        maintenance_requests: SchedulerMaintenanceRequests::default(),
    })
}

pub(crate) fn pause_transport_epoch_processing(
    controller: &mut RuntimeLifecycleController,
    tmp: &tempfile::TempDir,
) {
    let cert_paths = [tmp.path()];
    let decision = controller
        .drift_tick(RuntimeDriftTickInput {
            certified_requested: false,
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
            scheduler_thresholds: shared_thresholds(),
            scheduler_signals: normal_signals(),
            maintenance_requests: SchedulerMaintenanceRequests::default(),
            append_hot_path_observed_syscalls: &[],
            append_hot_path_observed_alloc_count: 0,
            append_hot_path_observed_lock_count: 0,
            append_hot_path_observed_formatting_count: 0,
            append_hot_path_observed_atomic_rmw_count: 0,
            runtime_drift_recheck_seconds: 30,
            last_drift_check_seconds: 0,
            now_seconds: 1,
            redundancy_status: None,
            transport_epoch: Some(RuntimeTransportEpochInput {
                negotiated_epoch: 3,
                observed_epoch: 4,
                retry_window_s: 30,
                elapsed_retry_s: 0,
                negotiation_converged: false,
                ledger_path: &tmp.path().join("ledger.log"),
                lineage: sample_lineage(),
            }),
            prune_gate: None,
        })
        .expect("drift tick with transport epoch pause");
    assert_eq!(
        decision.transport_epoch_action,
        Some(dcq::TransportEpochAction::PauseRetry {
            target_epoch: 4,
            remaining_retry_window_s: 30,
        })
    );
}

pub(crate) fn partition_keys() -> Vec<String> {
    vec![
        "node-a/candidate/md.EXAMPLE.market/mv2-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/nv2-bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
            .to_string(),
    ]
}

pub(crate) const STARTUP_RETENTION_PARTITIONS: &[RuntimeRetentionPartitionInput] =
    &[RuntimeRetentionPartitionInput {
        expected_peak_ingest_bytes_per_sec: 100,
        retention_target_s: Some(172_800),
        retention_safety_factor: Some(1.0),
    }];
pub(crate) const STARTUP_RAW_SURFACE_VALIDATION: &[RuntimeDbnSurfaceValidationInput<'static>] =
    &[RuntimeDbnSurfaceValidationInput {
        surface_id: "market",
        source_kind: "raw_capture",
        enabled: true,
        micro_kernel_available: true,
        bounded_no_allocation_emission: true,
        kernel_pack_bound: true,
        kernel_identity_bound: true,
        rtype_kernel_coverage_complete: true,
        hot_field_coverage_complete: true,
        tuning_lock_bound: true,
    }];
pub(crate) const STARTUP_DBN_SURFACE_VALIDATION: &[RuntimeDbnSurfaceValidationInput<'static>] =
    &[RuntimeDbnSurfaceValidationInput {
        surface_id: "market",
        source_kind: "upstream_dbn",
        enabled: true,
        micro_kernel_available: true,
        bounded_no_allocation_emission: true,
        kernel_pack_bound: true,
        kernel_identity_bound: true,
        rtype_kernel_coverage_complete: true,
        hot_field_coverage_complete: true,
        tuning_lock_bound: true,
    }];
pub(crate) const STARTUP_DURABILITY_CONSUMER_THREAD_TIDS: &[u64] = &[1];

pub(crate) fn current_test_thread_id() -> u64 {
    #[cfg(target_os = "linux")]
    {
        nix::unistd::gettid().as_raw() as u64
    }
    #[cfg(not(target_os = "linux"))]
    {
        std::process::id() as u64
    }
}

#[cfg(target_os = "linux")]
pub(crate) fn default_seccomp_install_hook_verified() -> dcq::Result<dcq::AppendSeccompVerification>
{
    Ok(dcq::AppendSeccompVerification {
        verified: true,
        thread_id: current_test_thread_id(),
    })
}

pub(crate) fn startup_validation<'a>(
    partition_keys: &'a [String],
) -> RuntimeStartupValidationInput<'a> {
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
        retention_partitions: STARTUP_RETENTION_PARTITIONS,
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
        append_seccomp_filter_install_verifier: {
            #[cfg(target_os = "linux")]
            {
                Some(default_seccomp_install_hook_verified)
            }
            #[cfg(not(target_os = "linux"))]
            {
                None
            }
        },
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
        dbn_surface_validation: STARTUP_RAW_SURFACE_VALIDATION,
        bare_metal_cpu_isolation_enforcement: RuntimeCpuIsolationEnforcement::none(),
    }
}

pub(crate) fn startup_recovery() -> RuntimeStartupRecoveryInput<'static> {
    RuntimeStartupRecoveryInput {
        partition_dirs: &[],
        scan_config: RecoveryScanConfig::default(),
    }
}

pub(crate) fn runtime_eligibility_table() -> EligibilityTable {
    EligibilityTable::from_static_json(&json!({
        "table_version": "runtime-test-v1",
        "rules": [{
            "surface": "market",
            "rtype": 1u16,
            "header_sufficient": true,
            "ts_event_required": true,
            "payload_parsing_allowed": false
        }]
    }))
    .expect("valid runtime eligibility table")
}

pub(crate) fn default_normalization_input<'a>(
    eligibility_table: &'a EligibilityTable,
) -> RuntimeNormalizationInput<'a> {
    RuntimeNormalizationInput {
        eligibility_table,
        surface: "market",
        rtype: 1,
        ts_event: 1,
        payload_parsing_invoked: false,
        on_hot_path: true,
    }
}

pub(crate) fn runtime_replay_admission_coalescer() -> ReplayAdmissionCoalescer {
    ReplayAdmissionCoalescer::new(ReplayAdmissionCoalescerConfig {
        replay_admission_max_delay_us: 10,
        replay_admission_max_pending_records: 1,
        replay_admission_max_pending_bytes: 1,
        replay_admission_min_range_records: 1,
        replay_admission_blocks_per_sec_max: 16,
    })
    .expect("valid replay_admission coalescer config")
}

pub(crate) fn admit_terminal_range(decided_at_us: u64) -> TerminalRange {
    TerminalRange {
        disposition: TerminalDisposition::Admit,
        candidate_seq_begin: 0,
        candidate_seq_end: 1,
        pending_bytes: 1,
        decided_at_us,
    }
}

pub(crate) fn runtime_append_limits() -> AppendLimits {
    AppendLimits {
        max_record_bytes: 1024,
        max_raw_record_bytes: 1024,
        records_bytes_max: 8192,
        block_bytes_total_max: 65536,
        require_single_pass_crc32c: true,
        page_size: 0,
    }
}
