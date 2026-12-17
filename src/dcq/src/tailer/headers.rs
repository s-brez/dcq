use super::*;

/// Build mandatory `X-*` headers and optional `Nats-Msg-Id`.
pub fn build_publish_headers(
    config: JetstreamPublishConfig,
    node_id: &str,
    subject: &str,
    payload_lineage_id: &str,
    normalization_profile_id: &str,
    record_seq: u64,
    msg_id_hex: &str,
) -> Result<PublishHeaders> {
    let binding = resolve_publish_header_binding(
        config,
        node_id,
        subject,
        payload_lineage_id,
        normalization_profile_id,
    )?;
    validate_msg_id_hex(msg_id_hex)?;
    Ok(build_publish_headers_from_binding(
        &binding, record_seq, msg_id_hex,
    ))
}

/// Resolve one startup-validated publish-header binding for repeated send/replay use.
pub fn resolve_publish_header_binding(
    config: JetstreamPublishConfig,
    node_id: &str,
    subject: &str,
    payload_lineage_id: &str,
    normalization_profile_id: &str,
) -> Result<PublishHeaderBinding> {
    validate_jetstream_publish_config(config)?;
    validate_node_id(node_id)?;
    validate_subject(subject)?;
    validate_lineage_profile_identifier(payload_lineage_id, "payload_lineage_id")?;
    validate_lineage_profile_identifier(normalization_profile_id, "normalization_profile_id")?;
    Ok(PublishHeaderBinding {
        include_nats_msg_id: config.per_node_stream && config.dedup_enabled,
        x_node_id: Arc::<str>::from(node_id),
        x_subject: Arc::<str>::from(subject),
        x_payload_lineage_id: Arc::<str>::from(payload_lineage_id),
        x_normalization_profile_id: Arc::<str>::from(normalization_profile_id),
    })
}

/// Build publish headers from a startup-resolved binding.
///
/// Hot-path note: this constructor intentionally avoids repeating transport
/// config or identity parsing/validation on every send/replay attempt.
pub fn build_publish_headers_from_binding(
    binding: &PublishHeaderBinding,
    record_seq: u64,
    msg_id_hex: &str,
) -> PublishHeaders {
    build_publish_headers_from_binding_prevalidated(
        binding,
        record_seq,
        MsgIdHexHeaderValue::from_hex_str_unchecked(msg_id_hex),
    )
}

/// Build publish headers from startup-resolved binding and prevalidated msg-id.
///
/// Hot-path note: callers can pre-parse payload identity hash once and pass this
/// typed value on each send/replay attempt without re-validating hex encoding.
pub fn build_publish_headers_from_binding_prevalidated(
    binding: &PublishHeaderBinding,
    record_seq: u64,
    msg_id_header: MsgIdHexHeaderValue,
) -> PublishHeaders {
    let x_record_seq = encode_record_seq_header(record_seq);
    let nats_msg_id = if binding.include_nats_msg_id {
        Some(msg_id_header)
    } else {
        None
    };
    PublishHeaders {
        x_node_id: Arc::clone(&binding.x_node_id),
        x_subject: Arc::clone(&binding.x_subject),
        x_payload_lineage_id: Arc::clone(&binding.x_payload_lineage_id),
        x_normalization_profile_id: Arc::clone(&binding.x_normalization_profile_id),
        x_record_seq,
        x_msg_id: msg_id_header,
        nats_msg_id,
    }
}

/// Compute canonical SHA-256 digest for a transport capability manifest.
pub fn transport_capability_manifest_digest_sha256(
    manifest: &TransportCapabilityManifest,
) -> Result<String> {
    if manifest.transport_profile_id.is_empty() || !manifest.transport_profile_id.is_ascii() {
        return Err(DcqError::InvalidFormat(
            "transport_profile_id",
            "must be non-empty ASCII",
        ));
    }
    if manifest.transport_profile_version == 0 {
        return Err(DcqError::InvalidFormat(
            "transport_profile_version",
            "must be > 0",
        ));
    }
    if manifest.transport_capability_epoch == 0 {
        return Err(DcqError::InvalidFormat(
            "transport_capability_epoch",
            "must be > 0",
        ));
    }
    validate_capability_list_sorted_unique(&manifest.transport_required_capabilities)?;
    validate_capability_list_sorted_unique(&manifest.transport_optional_capabilities)?;

    let canonical = canonical_manifest_json(manifest);
    let bytes = serde_json::to_vec(&canonical).map_err(|_| {
        DcqError::FailClosed(
            "failed to serialize deterministically ordered transport capability manifest",
        )
    })?;
    Ok(format!("{:x}", Sha256::digest(bytes)))
}

/// Validate that an observed digest matches the canonical manifest digest.
pub fn validate_transport_capability_manifest_digest(
    manifest: &TransportCapabilityManifest,
    expected_digest: &str,
) -> Result<()> {
    if !is_lower_hex_sha256(expected_digest) {
        return Err(DcqError::InvalidFormat(
            "transport_capability_digest",
            "must be exactly 64 lowercase hex characters",
        ));
    }
    let computed = transport_capability_manifest_digest_sha256(manifest)?;
    if computed != expected_digest {
        return Err(DcqError::HardStop(
            "transport capability digest mismatch against canonical manifest",
        ));
    }
    Ok(())
}

/// Validate startup edge<->aggregator capability handshake.
pub fn validate_transport_handshake(
    edge: &TransportCapabilities,
    aggregator: &TransportCapabilities,
) -> Result<()> {
    validate_capability_list_sorted_unique(&edge.required_capabilities)?;
    validate_capability_list_sorted_unique(&edge.optional_capabilities)?;
    validate_capability_list_sorted_unique(&aggregator.required_capabilities)?;
    validate_capability_list_sorted_unique(&aggregator.optional_capabilities)?;
    if edge.transport_profile_id != aggregator.transport_profile_id
        || edge.transport_profile_version != aggregator.transport_profile_version
        || edge.transport_capability_epoch != aggregator.transport_capability_epoch
        || edge.transport_capability_digest != aggregator.transport_capability_digest
        || edge.required_capabilities != aggregator.required_capabilities
        || edge.optional_capabilities != aggregator.optional_capabilities
    {
        return Err(DcqError::HardStop(
            "transport profile handshake mismatch at startup",
        ));
    }

    let edge_supported: HashSet<&str> = edge
        .supported_capabilities
        .iter()
        .map(std::string::String::as_str)
        .collect();
    let aggregator_supported: HashSet<&str> = aggregator
        .supported_capabilities
        .iter()
        .map(std::string::String::as_str)
        .collect();
    let known_caps: HashSet<&str> = edge
        .required_capabilities
        .iter()
        .chain(edge.optional_capabilities.iter())
        .map(std::string::String::as_str)
        .collect();

    for capability in &edge.required_capabilities {
        let capability = capability.as_str();
        if !edge_supported.contains(capability) {
            return Err(DcqError::HardStop(
                "edge adapter missing required transport capability",
            ));
        }
        if !aggregator_supported.contains(capability) {
            return Err(DcqError::HardStop(
                "aggregator adapter missing required transport capability",
            ));
        }
    }

    for capability in &edge_supported {
        if !known_caps.contains(capability) {
            return Err(DcqError::HardStop(
                "edge adapter exposed unknown transport capability id",
            ));
        }
    }
    for capability in &aggregator_supported {
        if !known_caps.contains(capability) {
            return Err(DcqError::HardStop(
                "aggregator adapter exposed unknown transport capability id",
            ));
        }
    }

    Ok(())
}

/// Validate that one endpoint capability declaration matches the canonical
/// transport capability manifest.
pub fn validate_transport_manifest_matches_capabilities(
    manifest: &TransportCapabilityManifest,
    capabilities: &TransportCapabilities,
    mismatch_reason: &'static str,
) -> Result<()> {
    if manifest.transport_profile_id != capabilities.transport_profile_id
        || manifest.transport_profile_version != capabilities.transport_profile_version
        || manifest.transport_capability_epoch != capabilities.transport_capability_epoch
        || manifest.transport_required_capabilities != capabilities.required_capabilities
        || manifest.transport_optional_capabilities != capabilities.optional_capabilities
    {
        return Err(DcqError::HardStop(mismatch_reason));
    }
    Ok(())
}

/// Validate the market-data transport startup binding between configured
/// runtime state, the startup transport manifest, and the authenticated
/// transport peer.
pub fn validate_market_data_transport_binding(
    input: MarketDataTransportBindingInput<'_>,
) -> Result<()> {
    let dispatch_binding = validate_transport_dispatch_binding(
        input.configured_transport_profile_id,
        input
            .transport_capability_manifest
            .transport_profile_id
            .as_str(),
    )?;
    validate_transport_capability_manifest_digest(
        input.transport_capability_manifest,
        &input.edge_capabilities.transport_capability_digest,
    )?;
    if input.edge_capabilities.transport_capability_digest
        != input.aggregator_capabilities.transport_capability_digest
    {
        return Err(DcqError::HardStop(
            "edge/aggregator transport capability digests diverged at runtime startup",
        ));
    }
    validate_transport_manifest_matches_capabilities(
        input.transport_capability_manifest,
        input.edge_capabilities,
        "transport capability manifest mismatch against edge capabilities",
    )?;
    validate_transport_manifest_matches_capabilities(
        input.transport_capability_manifest,
        input.aggregator_capabilities,
        "transport capability manifest mismatch against aggregator capabilities",
    )?;
    validate_transport_handshake(input.edge_capabilities, input.aggregator_capabilities)?;
    validate_node_id_binding(input.local_node_id, input.authenticated_publisher_node_id)?;
    if dispatch_binding.transport_profile_id() == "jetstream.v1" {
        validate_jetstream_stream_config_attestation(
            dispatch_binding.transport_profile_id(),
            input.edge_capabilities.transport_profile_version,
            input.publish_config,
            input.stream_config_attestation,
            input.stream_attestation_signer_allowlist,
            &input.stream_config_attestation.subjects,
            input.stream_retention_policy,
            input.stream_max_message_size_bytes,
            input.stream_max_bytes,
            input.stream_max_age_s,
        )?;
    }
    Ok(())
}

/// Handle runtime capability epoch bump retry exhaustion.
pub fn handle_transport_epoch_bump(
    current_epoch: u64,
    observed_epoch: u64,
    retry_window_exhausted: bool,
) -> Result<u64> {
    if observed_epoch <= current_epoch {
        return Ok(current_epoch);
    }
    if retry_window_exhausted {
        return Err(DcqError::HardStop(
            "transport capability epoch bump did not converge before retry window expiry",
        ));
    }
    Ok(observed_epoch)
}

/// Evaluate bounded transport capability epoch renegotiation.
///
/// When a higher epoch is observed and negotiation has not converged, publish
/// and ACK lanes must pause and retry until `retry_window_s` expires.
pub fn evaluate_transport_epoch_renegotiation(
    negotiated_epoch: u64,
    observed_epoch: u64,
    retry_window_s: u64,
    elapsed_retry_s: u64,
    negotiation_converged: bool,
) -> Result<TransportEpochAction> {
    if retry_window_s == 0 {
        return Err(DcqError::FailClosed(
            "transport_capability_retry_window_s must be > 0",
        ));
    }
    if observed_epoch <= negotiated_epoch {
        return Ok(TransportEpochAction::Continue {
            active_epoch: negotiated_epoch,
        });
    }
    if negotiation_converged {
        let epoch = handle_transport_epoch_bump(negotiated_epoch, observed_epoch, false)?;
        return Ok(TransportEpochAction::ResumeAtEpoch {
            active_epoch: epoch,
        });
    }
    if elapsed_retry_s < retry_window_s {
        return Ok(TransportEpochAction::PauseRetry {
            target_epoch: observed_epoch,
            remaining_retry_window_s: retry_window_s - elapsed_retry_s,
        });
    }
    let _ = handle_transport_epoch_bump(negotiated_epoch, observed_epoch, true)?;
    Err(DcqError::HardStop(
        "transport capability epoch bump did not converge before retry window expiry",
    ))
}

/// Validate that scan-side hints are issued via a dedicated read-only FD.
pub fn validate_publisher_hint_fd_provenance(provenance: PublisherHintFdProvenance) -> Result<()> {
    #[cfg(unix)]
    if provenance.mode() != PublisherHintFdProvenanceMode::RuntimeObserved {
        return Err(DcqError::FailClosed(
            "publisher tailer scan hints require runtime-observed fd provenance",
        ));
    }

    #[cfg(not(unix))]
    if provenance.mode() != PublisherHintFdProvenanceMode::RuntimeAttestedEquivalent {
        return Err(DcqError::FailClosed(
            "publisher tailer scan hints require runtime-attested fd provenance on this platform",
        ));
    }

    if !provenance.dedicated_fd() {
        return Err(DcqError::FailClosed(
            "publisher tailer scan hints require a dedicated fd",
        ));
    }
    if !provenance.read_only_fd() {
        return Err(DcqError::FailClosed(
            "publisher tailer scan hints require a read-only fd",
        ));
    }
    Ok(())
}

/// Observe publisher scan-hint FD provenance from runtime file descriptors.
pub fn observe_publisher_hint_fd_provenance(
    hint_fd: &File,
    data_fd: &File,
) -> Result<PublisherHintFdProvenance> {
    #[cfg(unix)]
    {
        let hint_raw_fd = hint_fd.as_raw_fd();
        let data_raw_fd = data_fd.as_raw_fd();
        let dedicated_fd = hint_raw_fd != data_raw_fd;
        let flags = fcntl(hint_raw_fd, FcntlArg::F_GETFL)
            .map_err(|_| DcqError::FailClosed("publisher hint fd flags observation failed"))?;
        let read_only_fd = (flags & nix::libc::O_ACCMODE) == nix::libc::O_RDONLY;
        Ok(PublisherHintFdProvenance {
            dedicated_fd,
            read_only_fd,
            mode: PublisherHintFdProvenanceMode::RuntimeObserved,
        })
    }

    #[cfg(not(unix))]
    {
        let _ = (hint_fd, data_fd);
        Err(DcqError::FailClosed(
            "publisher hint fd provenance observation is unsupported on this platform",
        ))
    }
}

/// Return true when an errno indicates optional hint unsupported degradation.
pub fn publisher_hint_errno_is_unsupported(errno: i32) -> bool {
    #[cfg(unix)]
    {
        errno == nix::libc::EINVAL || errno == nix::libc::ENOSYS
    }
    #[cfg(not(unix))]
    {
        let _ = errno;
        false
    }
}

/// Classify one scan-side hint syscall result.
pub fn classify_publisher_hint_errno(errno: Option<i32>) -> PublisherHintOutcome {
    match errno {
        None => PublisherHintOutcome::Applied,
        Some(value) if publisher_hint_errno_is_unsupported(value) => {
            PublisherHintOutcome::DegradedUnsupported
        }
        Some(_) => PublisherHintOutcome::DegradedError,
    }
}

/// Classify one publisher `ioprio_set` syscall result.
pub fn classify_publisher_ioprio_errno(errno: Option<i32>) -> PublisherIoPriorityOutcome {
    if errno.is_some() {
        PublisherIoPriorityOutcome::DegradedBestEffort
    } else {
        PublisherIoPriorityOutcome::Applied
    }
}

/// Validate publisher replay-read IO-priority runtime policy.
pub fn validate_publisher_ioprio_runtime_policy(
    enforce_idle_ioprio: bool,
    ioprio_set_attempted: bool,
    requested_ioprio_class: PublisherIoPriorityClass,
) -> Result<()> {
    if !enforce_idle_ioprio {
        return Ok(());
    }
    if !ioprio_set_attempted {
        return Err(DcqError::FailClosed(
            "publisher replay reads must attempt ioprio_set under low-interference policy",
        ));
    }
    if requested_ioprio_class != PublisherIoPriorityClass::Idle {
        return Err(DcqError::FailClosed(
            "publisher replay reads must request IOPRIO_CLASS_IDLE",
        ));
    }
    Ok(())
}

/// Validate committed-range read-fault handling for publisher tailer reads.
pub fn validate_publisher_committed_read_fault(
    fault: PublisherCommittedReadFault,
    read_offset: u64,
    committed_end_bytes: u64,
) -> Result<()> {
    if read_offset <= committed_end_bytes
        && matches!(
            fault,
            PublisherCommittedReadFault::Sigbus
                | PublisherCommittedReadFault::Eio
                | PublisherCommittedReadFault::WindowsInPageError
        )
    {
        return Err(DcqError::HardStop(
            "publisher committed-byte read fault treated as CORRUPT_COMMITTED",
        ));
    }
    Ok(())
}
