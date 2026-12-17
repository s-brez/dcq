use super::*;

/// Transport capability binding negotiated for one profile.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TransportCapabilities {
    /// Transport profile id.
    pub transport_profile_id: String,
    /// Profile version.
    pub transport_profile_version: u64,
    /// Capability epoch.
    pub transport_capability_epoch: u64,
    /// Capability digest.
    pub transport_capability_digest: String,
    /// Required capabilities from the control-plane manifest.
    pub required_capabilities: Vec<String>,
    /// Optional capabilities from the control-plane manifest.
    pub optional_capabilities: Vec<String>,
    /// Capabilities supported by the local transport adapter.
    pub supported_capabilities: Vec<String>,
}

/// Transport capability manifest canonical fields.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TransportCapabilityManifest {
    /// Transport profile id.
    pub transport_profile_id: String,
    /// Profile version.
    pub transport_profile_version: u64,
    /// Capability epoch.
    pub transport_capability_epoch: u64,
    /// Required capabilities.
    pub transport_required_capabilities: Vec<String>,
    /// Optional capabilities.
    pub transport_optional_capabilities: Vec<String>,
}

/// Startup-fixed dispatch binding for one partition transport profile.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TransportDispatchBinding {
    transport_profile_id: String,
}

impl TransportDispatchBinding {
    /// Bound profile id.
    pub fn transport_profile_id(&self) -> &str {
        &self.transport_profile_id
    }
}

/// Runtime action when handling transport capability epoch changes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TransportEpochAction {
    /// Keep processing publish/ACK lanes at the current negotiated epoch.
    Continue {
        /// Currently active negotiated capability epoch.
        active_epoch: u64,
    },
    /// Pause publish/ACK and retry negotiation within the remaining window.
    PauseRetry {
        /// New epoch observed from control-plane/peer.
        target_epoch: u64,
        /// Remaining retry window budget in seconds.
        remaining_retry_window_s: u64,
    },
    /// Negotiation converged; resume publish/ACK at this epoch.
    ResumeAtEpoch {
        /// Negotiated capability epoch after convergence.
        active_epoch: u64,
    },
}

/// Publisher tailer hint application outcome.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PublisherHintOutcome {
    /// Hint applied successfully.
    Applied,
    /// Hint is unsupported on this platform/kernel and publisher must continue.
    DegradedUnsupported,
    /// Hint failed for another reason; publisher still continues with degraded hints.
    DegradedError,
}

/// Publisher tailer IO-priority application outcome.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PublisherIoPriorityOutcome {
    /// `ioprio_set` succeeded.
    Applied,
    /// `ioprio_set` failed and publisher continues with existing priority.
    DegradedBestEffort,
}

/// Publisher replay-read IO-priority class requested for `ioprio_set`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PublisherIoPriorityClass {
    /// `IOPRIO_CLASS_IDLE`.
    Idle,
    /// `IOPRIO_CLASS_BE`.
    BestEffort,
}

/// Source mode used to prove publisher scan-hint FD provenance.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PublisherHintFdProvenanceMode {
    /// Provenance was measured directly from runtime FDs.
    RuntimeObserved,
    /// Provenance was supplied by an equivalent runtime attestation path.
    RuntimeAttestedEquivalent,
}

/// Publisher scan-hint FD provenance used by runtime IO policy gates.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PublisherHintFdProvenance {
    pub(super) dedicated_fd: bool,
    pub(super) read_only_fd: bool,
    pub(super) mode: PublisherHintFdProvenanceMode,
}

impl PublisherHintFdProvenance {
    /// Provenance mode.
    pub fn mode(self) -> PublisherHintFdProvenanceMode {
        self.mode
    }

    pub(super) fn dedicated_fd(self) -> bool {
        self.dedicated_fd
    }

    pub(super) fn read_only_fd(self) -> bool {
        self.read_only_fd
    }

    #[cfg(not(unix))]
    /// Build a non-Unix equivalent attestation result for runtime policy gates.
    ///
    /// This exists for platforms where direct fd-flag observation is not
    /// available through the current runtime adapter surface.
    pub const fn runtime_attested_equivalent(dedicated_read_only_fd: bool) -> Self {
        Self {
            dedicated_fd: dedicated_read_only_fd,
            read_only_fd: dedicated_read_only_fd,
            mode: PublisherHintFdProvenanceMode::RuntimeAttestedEquivalent,
        }
    }
}

/// Committed-range read-fault class observed by publisher tailer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PublisherCommittedReadFault {
    /// `SIGBUS` while reading committed bytes.
    Sigbus,
    /// `EIO` while reading committed bytes.
    Eio,
    /// Windows in-page fault while reading committed bytes.
    WindowsInPageError,
}

/// JetStream publish contract controls for `transport_profile_id=jetstream.v1`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct JetstreamPublishConfig {
    /// Per-node stream mode.
    pub per_node_stream: bool,
    /// Dedup enabled.
    pub dedup_enabled: bool,
    /// Duplicate window seconds.
    pub duplicate_window_s: u64,
    /// Stream discard policy must be `DiscardNew`.
    pub discard_new: bool,
}

/// Signed control-plane attestation for `jetstream.v1` stream configuration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JetstreamStreamConfigAttestation {
    /// JetStream stream name.
    pub stream_name: String,
    /// Version of stream config snapshot used for this attestation.
    pub stream_config_version: u64,
    /// Canonical subject set covered by this attestation.
    pub subjects: Vec<String>,
    /// Stream retention policy.
    pub retention_policy: String,
    /// Stream discard policy.
    pub discard_policy: String,
    /// Stream duplicate window in seconds.
    pub duplicate_window_s: u64,
    /// Whether dedup is enabled.
    pub dedup_enabled: bool,
    /// Storage mode string from control-plane attestation.
    pub storage: String,
    /// Replica count from control-plane attestation.
    pub replicas: u32,
    /// Maximum accepted message size in bytes.
    pub max_message_size_bytes: i32,
    /// Stream byte-retention limit.
    pub max_bytes: i64,
    /// Stream age-retention limit in seconds.
    pub max_age_s: u64,
    /// Observation timestamp (ns) for this attestation snapshot.
    pub observed_at_ns: u64,
    /// Signer key id expected in local allowlist.
    pub signer_key_id: String,
    /// Ed25519 signature over normalized payload bytes (base64).
    pub signature_ed25519: String,
}

/// Cold-path input used to validate a market-data transport startup binding.
#[derive(Debug, Clone, Copy)]
pub struct MarketDataTransportBindingInput<'a> {
    /// Configured transport profile id expected by the caller.
    pub configured_transport_profile_id: &'a str,
    /// Local node id expected to own the binding.
    pub local_node_id: &'a str,
    /// Authenticated publisher node id observed on the channel.
    pub authenticated_publisher_node_id: &'a str,
    /// Canonical transport capability manifest for the active transport profile.
    pub transport_capability_manifest: &'a TransportCapabilityManifest,
    /// Edge endpoint capabilities.
    pub edge_capabilities: &'a TransportCapabilities,
    /// Aggregator endpoint capabilities.
    pub aggregator_capabilities: &'a TransportCapabilities,
    /// Active JetStream publish contract.
    pub publish_config: JetstreamPublishConfig,
    /// Signed JetStream stream-config attestation.
    pub stream_config_attestation: &'a JetstreamStreamConfigAttestation,
    /// Allowlisted attestation signer public keys keyed by signer id.
    pub stream_attestation_signer_allowlist: &'a HashMap<String, String>,
    /// Active stream retention policy.
    pub stream_retention_policy: &'a str,
    /// Active stream max message size.
    pub stream_max_message_size_bytes: i32,
    /// Active stream max bytes.
    pub stream_max_bytes: i64,
    /// Active stream max age in seconds.
    pub stream_max_age_s: u64,
}

/// DCQ publish headers used for committed replay/publish.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PublishHeaders {
    /// `X-Node-Id`.
    pub x_node_id: Arc<str>,
    /// `X-Subject`.
    pub x_subject: Arc<str>,
    /// `X-Payload-Lineage-Id`.
    pub x_payload_lineage_id: Arc<str>,
    /// `X-Normalization-Profile-Id`.
    pub x_normalization_profile_id: Arc<str>,
    /// `X-Record-Seq`.
    pub x_record_seq: RecordSeqHeaderValue,
    /// `X-Msg-Id`.
    pub x_msg_id: MsgIdHexHeaderValue,
    /// `Nats-Msg-Id` when enabled by config.
    pub nats_msg_id: Option<MsgIdHexHeaderValue>,
}

/// Startup-resolved publish header binding for one partition lineage.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PublishHeaderBinding {
    pub(super) include_nats_msg_id: bool,
    pub(super) x_node_id: Arc<str>,
    pub(super) x_subject: Arc<str>,
    pub(super) x_payload_lineage_id: Arc<str>,
    pub(super) x_normalization_profile_id: Arc<str>,
}

impl PublishHeaderBinding {
    /// Normalization profile identity bound at startup.
    pub fn normalization_profile_id(&self) -> &str {
        self.x_normalization_profile_id.as_ref()
    }
}

/// Validate publisher node-id binding at authenticated admission.
pub fn validate_node_id_binding(expected_node_id: &str, received_node_id: &str) -> Result<()> {
    validate_node_id(expected_node_id)?;
    validate_node_id(received_node_id)?;
    if expected_node_id != received_node_id {
        return Err(DcqError::HardStop(
            "X-Node-Id mismatch against authenticated publisher identity",
        ));
    }
    Ok(())
}

/// Build normalized payload bytes for `jetstream.v1` stream-config attestation
/// signature verification.
pub fn jetstream_stream_config_attestation_payload(
    transport_profile_id: &str,
    transport_profile_version: u64,
    attestation: &JetstreamStreamConfigAttestation,
) -> Result<Vec<u8>> {
    validate_jetstream_profile_identity(transport_profile_id, transport_profile_version)?;
    if attestation.stream_name.is_empty() || !attestation.stream_name.is_ascii() {
        return Err(DcqError::InvalidFormat(
            "jetstream_stream_attestation.stream_name",
            "must be non-empty ASCII",
        ));
    }
    if attestation.stream_config_version == 0 {
        return Err(DcqError::InvalidFormat(
            "jetstream_stream_attestation.stream_config_version",
            "must be > 0",
        ));
    }
    if attestation.subjects.is_empty() {
        return Err(DcqError::InvalidFormat(
            "jetstream_stream_attestation.subjects",
            "must contain at least one subject",
        ));
    }
    for subject in &attestation.subjects {
        if subject.trim().is_empty() || !subject.is_ascii() {
            return Err(DcqError::InvalidFormat(
                "jetstream_stream_attestation.subjects",
                "entries must be non-empty ASCII",
            ));
        }
    }
    if attestation.retention_policy.is_empty() || !attestation.retention_policy.is_ascii() {
        return Err(DcqError::InvalidFormat(
            "jetstream_stream_attestation.retention_policy",
            "must be non-empty ASCII",
        ));
    }
    if attestation.storage.is_empty() || !attestation.storage.is_ascii() {
        return Err(DcqError::InvalidFormat(
            "jetstream_stream_attestation.storage",
            "must be non-empty ASCII",
        ));
    }
    if attestation.replicas == 0 {
        return Err(DcqError::InvalidFormat(
            "jetstream_stream_attestation.replicas",
            "must be > 0",
        ));
    }
    if attestation.max_message_size_bytes <= 0 {
        return Err(DcqError::InvalidFormat(
            "jetstream_stream_attestation.max_message_size_bytes",
            "must be > 0",
        ));
    }
    if attestation.observed_at_ns == 0 {
        return Err(DcqError::InvalidFormat(
            "jetstream_stream_attestation.observed_at_ns",
            "must be > 0",
        ));
    }
    if attestation.signer_key_id.is_empty() || !attestation.signer_key_id.is_ascii() {
        return Err(DcqError::InvalidFormat(
            "jetstream_stream_attestation.signer_key_id",
            "must be non-empty ASCII",
        ));
    }

    let mut canonical: BTreeMap<String, Value> = BTreeMap::new();
    canonical.insert(
        "dedup_enabled".to_string(),
        Value::Bool(attestation.dedup_enabled),
    );
    canonical.insert(
        "discard_policy".to_string(),
        Value::String(attestation.discard_policy.clone()),
    );
    canonical.insert("max_age_s".to_string(), Value::from(attestation.max_age_s));
    canonical.insert("max_bytes".to_string(), Value::from(attestation.max_bytes));
    canonical.insert(
        "max_message_size_bytes".to_string(),
        Value::from(attestation.max_message_size_bytes),
    );
    canonical.insert(
        "duplicate_window_s".to_string(),
        Value::from(attestation.duplicate_window_s),
    );
    canonical.insert(
        "observed_at_ns".to_string(),
        Value::from(attestation.observed_at_ns),
    );
    canonical.insert("replicas".to_string(), Value::from(attestation.replicas));
    canonical.insert(
        "retention_policy".to_string(),
        Value::String(attestation.retention_policy.clone()),
    );
    canonical.insert(
        "signer_key_id".to_string(),
        Value::String(attestation.signer_key_id.clone()),
    );
    canonical.insert(
        "storage".to_string(),
        Value::String(attestation.storage.clone()),
    );
    canonical.insert(
        "stream_config_version".to_string(),
        Value::from(attestation.stream_config_version),
    );
    canonical.insert(
        "stream_name".to_string(),
        Value::String(attestation.stream_name.clone()),
    );
    let mut subjects = attestation.subjects.clone();
    subjects.sort_unstable();
    canonical.insert(
        "subjects".to_string(),
        Value::Array(subjects.into_iter().map(Value::String).collect()),
    );
    canonical.insert(
        "transport_profile_id".to_string(),
        Value::String(transport_profile_id.to_string()),
    );
    canonical.insert(
        "transport_profile_version".to_string(),
        Value::from(transport_profile_version),
    );
    serde_json::to_vec(&canonical)
        .map_err(|_| DcqError::FailClosed("failed to serialize jetstream stream attestation"))
}

/// Validate `jetstream.v1` explicit/versioned stream config attestation.
#[allow(clippy::too_many_arguments)]
pub fn validate_jetstream_stream_config_attestation(
    transport_profile_id: &str,
    transport_profile_version: u64,
    publish_config: JetstreamPublishConfig,
    attestation: &JetstreamStreamConfigAttestation,
    signer_allowlist: &HashMap<String, String>,
    expected_subjects: &[String],
    expected_retention_policy: &str,
    expected_max_message_size_bytes: i32,
    expected_max_bytes: i64,
    expected_max_age_s: u64,
) -> Result<()> {
    validate_jetstream_publish_config(publish_config)?;

    let mut attested_subjects = attestation.subjects.clone();
    attested_subjects.sort_unstable();
    let mut expected_subjects_sorted = expected_subjects.to_vec();
    expected_subjects_sorted.sort_unstable();
    if attested_subjects != expected_subjects_sorted {
        return Err(DcqError::FailClosed(
            "jetstream stream attestation subjects do not match the active stream config",
        ));
    }
    if attestation.retention_policy != expected_retention_policy
        || attestation.max_message_size_bytes != expected_max_message_size_bytes
        || attestation.max_bytes != expected_max_bytes
        || attestation.max_age_s != expected_max_age_s
    {
        return Err(DcqError::FailClosed(
            "jetstream stream attestation does not match the active stream config",
        ));
    }
    if attestation.discard_policy != "DiscardNew" {
        return Err(DcqError::FailClosed(
            "jetstream stream attestation discard policy must be DiscardNew",
        ));
    }
    if attestation.duplicate_window_s != publish_config.duplicate_window_s
        || attestation.dedup_enabled != publish_config.dedup_enabled
    {
        return Err(DcqError::FailClosed(
            "jetstream stream attestation does not match active publish config",
        ));
    }

    let payload = jetstream_stream_config_attestation_payload(
        transport_profile_id,
        transport_profile_version,
        attestation,
    )?;
    let signer_key_b64 =
        signer_allowlist
            .get(&attestation.signer_key_id)
            .ok_or(DcqError::FailClosed(
                "jetstream stream attestation signer_key_id not in allowlist",
            ))?;
    let signer_key = decode_base64_exact::<32>(
        signer_key_b64,
        "jetstream_stream_attestation.public_key_b64",
    )?;
    let signature = decode_base64_exact::<64>(
        &attestation.signature_ed25519,
        "jetstream_stream_attestation.signature_ed25519",
    )?;

    let verifying_key = VerifyingKey::from_bytes(&signer_key).map_err(|_| {
        DcqError::FailClosed("jetstream stream attestation public key decode failed")
    })?;
    let signature = Signature::from_bytes(&signature);
    verifying_key.verify(&payload, &signature).map_err(|_| {
        DcqError::FailClosed("jetstream stream attestation signature verification failed")
    })?;
    Ok(())
}

/// Validate that transport profile dispatch is bound once at startup.
///
/// The configured profile id and the selected adapter id must match exactly.
pub fn validate_transport_dispatch_binding(
    configured_transport_profile_id: &str,
    adapter_transport_profile_id: &str,
) -> Result<TransportDispatchBinding> {
    if configured_transport_profile_id.is_empty()
        || !configured_transport_profile_id.is_ascii()
        || adapter_transport_profile_id.is_empty()
        || !adapter_transport_profile_id.is_ascii()
    {
        return Err(DcqError::FailClosed(
            "transport profile id must be non-empty ASCII for dispatch binding",
        ));
    }
    if configured_transport_profile_id != adapter_transport_profile_id {
        return Err(DcqError::HardStop(
            "startup dispatch binding mismatch for transport_profile_id",
        ));
    }
    Ok(TransportDispatchBinding {
        transport_profile_id: configured_transport_profile_id.to_string(),
    })
}

/// Validate `jetstream.v1` publish contract controls.
pub fn validate_jetstream_publish_config(config: JetstreamPublishConfig) -> Result<()> {
    if !config.discard_new {
        return Err(DcqError::FailClosed(
            "jetstream.v1 requires stream discard policy DiscardNew",
        ));
    }
    if config.duplicate_window_s == 0 {
        return Err(DcqError::FailClosed(
            "jetstream.v1 DuplicateWindow must be > 0",
        ));
    }
    if config.duplicate_window_s > 120 {
        return Err(DcqError::FailClosed(
            "jetstream.v1 DuplicateWindow must be <= 120s",
        ));
    }
    if !config.per_node_stream && config.dedup_enabled {
        return Err(DcqError::FailClosed(
            "jetstream.v1 dedup must be disabled for multi-edge streams",
        ));
    }
    Ok(())
}
