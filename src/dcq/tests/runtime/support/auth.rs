#[path = "../../support/publisher_hint.rs"]
mod publisher_hint;

use super::*;

pub(crate) const REDUNDANCY_SIGNER_KEY_ID: &str = "cp-key-1";
pub(crate) const ACCEPTANCE_CURSOR_SIGNING_SEED_ED25519: &str =
    "BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc=";
pub(crate) const ACCEPTANCE_CURSOR_SIGNER_PUBLIC_KEY_ED25519: &str =
    "6kpsY+KcUgq+9VB7Ey7F+ZVHdq6+vnuSQh7qaRRG0iw=";
pub(crate) static REDUNDANCY_SIGNER_ALLOWLIST: LazyLock<HashMap<String, String>> =
    LazyLock::new(|| {
        let signing_key = SigningKey::from_bytes(&[9u8; 32]);
        let mut out = HashMap::new();
        out.insert(
            REDUNDANCY_SIGNER_KEY_ID.to_string(),
            BASE64_STANDARD.encode(signing_key.verifying_key().to_bytes()),
        );
        out
    });

pub(crate) fn signed_redundancy_status_evidence(
    members: &[RedundancyMember],
    epoch: u64,
) -> RedundancyStatusEvidence<'static> {
    let signing_key = SigningKey::from_bytes(&[9u8; 32]);
    let mut evidence = RedundancyStatusEvidence {
        venue: "EXAMPLE",
        surface: Some("market"),
        expected_venue: "EXAMPLE",
        expected_surface: Some("market"),
        observed_at_ns: 100,
        lease_expires_ns: 200,
        now_ns: 150,
        signer_key_id: REDUNDANCY_SIGNER_KEY_ID,
        signature_ed25519: "",
        signer_allowlist: &REDUNDANCY_SIGNER_ALLOWLIST,
    };
    let payload = redundancy_status_payload(evidence, epoch, 2, members).expect("payload");
    let signature = BASE64_STANDARD.encode(signing_key.sign(&payload).to_bytes());
    let leaked_signature: &'static str = Box::leak(signature.into_boxed_str());
    evidence.signature_ed25519 = leaked_signature;
    evidence
}

pub(crate) fn capabilities(profile_id: &str) -> TransportCapabilities {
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

pub(crate) fn transport_manifest(
    capabilities: &TransportCapabilities,
) -> TransportCapabilityManifest {
    TransportCapabilityManifest {
        transport_profile_id: capabilities.transport_profile_id.clone(),
        transport_profile_version: capabilities.transport_profile_version,
        transport_capability_epoch: capabilities.transport_capability_epoch,
        transport_required_capabilities: capabilities.required_capabilities.clone(),
        transport_optional_capabilities: capabilities.optional_capabilities.clone(),
    }
}

pub(crate) fn shared_thresholds() -> SchedulerThresholds {
    SchedulerThresholds {
        cpu_pressure_some_avg10_threshold: 0.5,
        cpu_pressure_full_avg10_threshold: 0.2,
        io_pressure_some_avg10_threshold: 0.5,
        io_pressure_full_avg10_threshold: 0.2,
        cpu_throttle_ratio_full_threshold: 0.1,
        steal_ratio_threshold: 0.1,
        dirty_headroom_min_bytes: 0,
        p99_commit_latency_us_max: Some(5_000),
        lag_high_records: Some(10_000),
    }
}

pub(crate) fn normal_signals() -> SchedulerSignals {
    SchedulerSignals {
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
    }
}

pub(crate) fn publisher_runtime_ledger_path() -> &'static Path {
    Path::new("/tmp/dcq-runtime-publisher-ledger.log")
}

pub(crate) fn publisher_tailer_io_ok() -> RuntimePublisherTailerIoInput<'static> {
    RuntimePublisherTailerIoInput {
        hint_fd_provenance: observed_publisher_hint_fd_provenance(true, true),
        enforce_idle_ioprio: true,
        ioprio_set_attempted: true,
        requested_ioprio_class: PublisherIoPriorityClass::Idle,
        readahead_errno: None,
        noreuse_errno: None,
        ioprio_set_errno: None,
        committed_read_fault: None,
        side_effects_emitted_after_fault: false,
        replay_cache_eviction: None,
        ledger_path: publisher_runtime_ledger_path(),
        lineage: sample_lineage(),
    }
}

pub(crate) fn observed_publisher_hint_fd_provenance(
    dedicated_fd: bool,
    hint_read_only: bool,
) -> dcq::PublisherHintFdProvenance {
    let tmp = tempfile::tempdir().expect("tempdir");
    let path = tmp.path().join("publisher-hint-fd.bin");
    fs::write(&path, b"dcq").expect("seed file");
    let data_fd = OpenOptions::new()
        .read(true)
        .write(true)
        .open(&path)
        .expect("data fd");
    if dedicated_fd {
        let hint_fd = if hint_read_only {
            OpenOptions::new()
                .read(true)
                .open(&path)
                .expect("hint read-only fd")
        } else {
            OpenOptions::new()
                .read(true)
                .write(true)
                .open(&path)
                .expect("hint read-write fd")
        };
        publisher_hint::observe(&hint_fd, &data_fd).expect("observe dedicated hint fd")
    } else {
        publisher_hint::observe(&data_fd, &data_fd).expect("observe shared hint fd")
    }
}

pub(crate) fn required_probe_ids_for_test() -> Vec<String> {
    [
        "barrier_microbench",
        "metadata_prep_probe",
        "copy_crc_throughput",
        "scheduler_gap",
        "waitpkg_effectiveness",
        "wake_to_run",
        "futex_wait_wake_l_sys",
        "l_fsync_latency_distribution",
        "b_disk_seq_throughput",
    ]
    .into_iter()
    .map(str::to_string)
    .collect()
}

pub(crate) fn sample_update(seq: u64) -> AcceptanceCursorUpdate {
    let mut update = AcceptanceCursorUpdate {
        node_id: "node-a".to_string(),
        subject: "md.EXAMPLE.market".to_string(),
        payload_lineage_id: "mv2-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_string(),
        normalization_profile_id: "nv2-bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb".to_string(),
        aggregator_lane_assignment_epoch: 7,
        aggregator_lane_assignment_token_id: "aggregator-lane-assignment-token".to_string(),
        downstream_epoch: 1,
        accepted_replay_seq_next: seq,
        updated_ns: 1,
        signature_ed25519: String::new(),
    };
    sign_acceptance_cursor_update(&mut update, ACCEPTANCE_CURSOR_SIGNING_SEED_ED25519)
        .expect("sign acceptance cursor");
    update
}

pub(crate) fn acceptance_cursor_auth_config() -> AcceptanceCursorAuthConfig {
    AcceptanceCursorAuthConfig {
        signer_public_key_ed25519: ACCEPTANCE_CURSOR_SIGNER_PUBLIC_KEY_ED25519.to_string(),
        tls_required: true,
        expected_account_pubkey: "acct-pub".to_string(),
        expected_issuer: "issuer-a".to_string(),
        acceptance_cursor_acl_enforced: true,
    }
}

pub(crate) fn sample_lineage() -> RuntimeTransportLineage<'static> {
    RuntimeTransportLineage {
        node_id: "node-a",
        subject: "md.EXAMPLE.market",
        payload_lineage_id: "mv2-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        normalization_profile_id: "nv2-bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
    }
}

pub(crate) fn sample_publish_binding(
    config: JetstreamPublishConfig,
    payload_lineage_id: &'static str,
    normalization_profile_id: &'static str,
) -> dcq::PublishHeaderBinding {
    resolve_publish_header_binding(
        config,
        "node-a",
        "md.EXAMPLE.market",
        payload_lineage_id,
        normalization_profile_id,
    )
    .expect("startup-resolved publish binding")
}

pub(crate) fn sample_msg_id(msg_id_hex: &'static str) -> MsgIdHexHeaderValue {
    MsgIdHexHeaderValue::from_hex_str(msg_id_hex).expect("valid payload identity hash")
}

pub(crate) fn contiguous_prefix_proof(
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

pub(crate) fn default_ownership_fence() -> RuntimeOwnershipFenceInput<'static> {
    RuntimeOwnershipFenceInput {
        active_owner_id: "owner-a",
        active_owner_epoch: 1,
        candidate_owner_id: "owner-a",
        candidate_owner_epoch: 1,
    }
}

pub(crate) fn sample_identity() -> DcqIdentity {
    DcqIdentity::new(
        "node-a",
        "md.EXAMPLE.market",
        alias_payload_lineage_id(b"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"),
        alias_normalization_profile_id(b"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"),
    )
    .expect("identity")
}
