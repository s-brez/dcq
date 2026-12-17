//! Tier-specific append and ingest-lane contract helpers.

use std::collections::{BTreeMap, HashMap, HashSet};

use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use base64::Engine;
use ed25519_dalek::{Signature, Verifier, VerifyingKey};
use serde_json::Value;

use crate::constants::DIAG_HEADER_BYTES;
use crate::error::{DcqError, Result};
use crate::identity::{DcqIdentity, DcqKind};
use crate::layout::RecordKind;

/// Ingest lane mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IngestLaneMode {
    /// Fast preview lane without cooperative backpressure.
    NoBp,
    /// Bounded cooperative queue lane with backpressure.
    Bp,
}

/// Ingest queue adapter kind.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IngestQueueKind {
    /// FastQueue raw-capture adapter.
    FastQueue,
    /// Bounded cooperative adapter.
    CooperativeBounded,
}

/// Source kind for ingress semantics.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SourceKind {
    /// Raw capture bytes available.
    RawCapture,
    /// Edge-normalized DBN bytes produced by trusted local normalization.
    EdgeNormalized,
    /// Upstream already-normalized DBN bytes.
    UpstreamDbn,
}

/// Stream class for replay_admission/alignment policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StreamAlignmentMode {
    /// Stream requires downstream alignment decisions.
    AlignmentRequired,
    /// Stream does not require alignment and may admit to replay immediately.
    NonAlignment,
}

/// Redundancy status member snapshot.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RedundancyMember {
    /// Node identifier.
    pub node_id: String,
    /// Fault-domain identifier.
    pub fault_domain_id: String,
    /// Whether this member is currently live.
    pub live: bool,
}

/// Signed control-plane attestation evidence for redundancy runtime/startup gates.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RedundancyStatusEvidence<'a> {
    /// Venue scope encoded by control-plane attestation.
    pub venue: &'a str,
    /// Optional surface scope encoded by control-plane attestation.
    pub surface: Option<&'a str>,
    /// Expected venue scope for this runtime partition.
    pub expected_venue: &'a str,
    /// Expected optional surface scope for this runtime partition.
    pub expected_surface: Option<&'a str>,
    /// Monotonic observation timestamp for this attestation snapshot.
    pub observed_at_ns: u64,
    /// Lease expiry timestamp for this attestation snapshot.
    pub lease_expires_ns: u64,
    /// Current monotonic timestamp for freshness validation.
    pub now_ns: u64,
    /// Signer key identifier expected in allowlist.
    pub signer_key_id: &'a str,
    /// Ed25519 signature over canonical attestation payload (base64).
    pub signature_ed25519: &'a str,
    /// Static signer allowlist keyed by `signer_key_id`.
    pub signer_allowlist: &'a HashMap<String, String>,
}

/// Segment invalidation cause classification.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InvalidationCause {
    /// Capture paused/stopped due to capacity guard.
    CapacityExceeded,
    /// Upstream gap/capture discontinuity.
    UpstreamGap,
    /// Committed-byte checksum/corruption detection.
    ChecksumCorruption,
}

/// Latched partition profile identity used to enforce version pinning.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LatchedPartitionProfile {
    /// Latched payload lineage from partition identity.
    pub payload_lineage_id: String,
    /// Latched normalization profile from partition identity.
    pub normalization_profile_id: String,
    /// Latched source kind resolved for the partition.
    pub source_kind: SourceKind,
}

/// Capture version/source identity at partition admission time.
pub fn latch_partition_profile(
    identity: &DcqIdentity,
    source_kind: SourceKind,
) -> LatchedPartitionProfile {
    LatchedPartitionProfile {
        payload_lineage_id: identity.payload_lineage_id.clone(),
        normalization_profile_id: identity.normalization_profile_id.clone(),
        source_kind,
    }
}

/// Determine whether a partition roll is required for a candidate version pair.
pub fn partition_roll_required_for_version_change(
    latched: &LatchedPartitionProfile,
    next_payload_lineage_id: &str,
    next_normalization_profile_id: &str,
) -> bool {
    latched.payload_lineage_id != next_payload_lineage_id
        || latched.normalization_profile_id != next_normalization_profile_id
}

/// Enforce that runtime processing uses the partition's latched profile identity.
pub fn validate_latched_partition_profile(
    latched: &LatchedPartitionProfile,
    identity: &DcqIdentity,
    source_kind: SourceKind,
) -> Result<()> {
    if latched.payload_lineage_id != identity.payload_lineage_id
        || latched.normalization_profile_id != identity.normalization_profile_id
    {
        return Err(DcqError::FailClosed(
            "payload_lineage_id/normalization_profile_id changed without partition roll",
        ));
    }
    if latched.source_kind != source_kind {
        return Err(DcqError::FailClosed(
            "source_kind changed without partition roll",
        ));
    }
    Ok(())
}

/// Fail closed when the partition's latched versions cannot resolve to a profile.
pub fn validate_latched_profile_resolution(profile_resolved: bool) -> Result<()> {
    if !profile_resolved {
        return Err(DcqError::FailClosed(
            "latched payload_lineage_id/normalization_profile_id could not resolve to normalization profile",
        ));
    }
    Ok(())
}

/// Quarantine diagnostic stage.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum QuarantineDiagStage {
    /// Ingress stage.
    Ingest = 1,
    /// Normalize stage.
    Normalize = 2,
    /// Eligibility stage.
    Eligibility = 3,
    /// Publish stage.
    Publish = 4,
}

/// Quarantine diagnostic code.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u16)]
pub enum QuarantineDiagCode {
    /// Input frame malformed.
    FrameMalformed = 1,
    /// Normalization failed.
    NormalizeFailed = 2,
    /// Eligibility rejected.
    EligibilityRejected = 3,
    /// Payload size exceeded configured max.
    PayloadTooLarge = 4,
}

/// Fixed quarantine diagnostics payload.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct QuarantineDiag {
    /// Diagnostic code.
    pub diag_code: QuarantineDiagCode,
    /// Diagnostic stage.
    pub diag_stage: QuarantineDiagStage,
    /// Original raw/frame payload length.
    pub frame_or_raw_len_bytes: u32,
    /// Diagnostic bytes length.
    pub diag_len_bytes: u32,
}

/// Quarantine pending-capacity snapshot.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct QuarantineCapacity {
    /// Pending quarantine records.
    pub pending_records: u64,
    /// Pending quarantine bytes.
    pub pending_bytes: u64,
    /// Configured max pending quarantine records.
    pub max_pending_records: u64,
    /// Configured max pending quarantine bytes.
    pub max_pending_bytes: u64,
}

/// Validate tier-specific record-kind constraints.
pub fn validate_tier_record_kind(dcq_kind: DcqKind, record_kind: RecordKind) -> Result<()> {
    let valid = match dcq_kind {
        DcqKind::Raw => matches!(record_kind, RecordKind::RawCapture),
        DcqKind::Candidate => matches!(
            record_kind,
            RecordKind::NormalizedDbn
                | RecordKind::ReplayAdmitRange
                | RecordKind::ReplayExcludeRange
                | RecordKind::ReplayIndexCheckpoint
        ),
        DcqKind::Quarantine => matches!(record_kind, RecordKind::QuarRaw | RecordKind::QuarDbn),
    };
    if !valid {
        return Err(DcqError::HardStop(
            "record kind is invalid for selected DCQ tier",
        ));
    }
    Ok(())
}

/// Validate ingest lane + adapter mapping.
pub fn validate_ingest_adapter_contract(
    mode: IngestLaneMode,
    queue_kind: IngestQueueKind,
) -> Result<()> {
    match mode {
        IngestLaneMode::NoBp if queue_kind != IngestQueueKind::FastQueue => Err(
            DcqError::FailClosed("no_bp lane must use fastqueue adapter"),
        ),
        IngestLaneMode::Bp if queue_kind != IngestQueueKind::CooperativeBounded => Err(
            DcqError::FailClosed("bp lane must use cooperative bounded adapter"),
        ),
        _ => Ok(()),
    }
}

/// Validate one queue instance per partition.
pub fn validate_single_queue_per_partition(partition_keys: &[String]) -> Result<()> {
    let mut seen = HashSet::new();
    for key in partition_keys {
        if !seen.insert(key) {
            return Err(DcqError::FailClosed(
                "multiple ingest queues bound to one partition",
            ));
        }
    }
    Ok(())
}

/// Validate source-kind constraints.
pub fn validate_source_kind_constraints(
    source_kind: SourceKind,
    max_record_bytes: u32,
    max_raw_record_bytes: u32,
) -> Result<()> {
    if source_kind == SourceKind::UpstreamDbn && max_raw_record_bytes < max_record_bytes {
        return Err(DcqError::FailClosed(
            "source_kind=upstream_dbn requires max_raw_record_bytes >= max_record_bytes",
        ));
    }
    Ok(())
}

/// Enforce raw-before-normalize ordering.
pub fn validate_raw_before_normalize(
    raw_committed: bool,
    normalization_attempted: bool,
) -> Result<()> {
    if normalization_attempted && !raw_committed {
        return Err(DcqError::FailClosed(
            "raw capture must be durably committed before normalization",
        ));
    }
    Ok(())
}

/// Validate raw-tier append invariants.
pub fn validate_raw_tier_append_record(
    record_kind: RecordKind,
    payload_identity_hash: &[u8],
) -> Result<()> {
    if record_kind != RecordKind::RawCapture {
        return Err(DcqError::HardStop(
            "raw tier must store RAW_CAPTURE records only",
        ));
    }
    if payload_identity_hash.iter().any(|byte| *byte != 0) {
        return Err(DcqError::HardStop(
            "RAW_CAPTURE records must carry all-zero payload_identity_hash",
        ));
    }
    Ok(())
}

/// Validate raw-tier visibility policy.
pub fn validate_raw_tier_committed_only_visibility(committed_only: bool) -> Result<()> {
    if !committed_only {
        return Err(DcqError::FailClosed(
            "raw tier visibility must be committed_only",
        ));
    }
    Ok(())
}

/// Raw tier is recovery-only and must not be used as a replay source.
pub fn validate_raw_tier_recovery_only(is_replay_source: bool) -> Result<()> {
    if is_replay_source {
        return Err(DcqError::HardStop(
            "raw tier is recovery-only and cannot be used as a replay source",
        ));
    }
    Ok(())
}

/// Validate that candidate/transport replay payloads never carry raw capture bytes.
pub fn validate_raw_excluded_from_replay_payload(record_kind: RecordKind) -> Result<()> {
    if record_kind == RecordKind::RawCapture {
        return Err(DcqError::FailClosed(
            "RAW_CAPTURE bytes must not appear in replay payload flow",
        ));
    }
    Ok(())
}

/// Validate replay admission/exclusion append ordering relative to candidate NORMALIZED_DBN commit.
pub fn validate_replay_admission_append_order(
    normalized_data_committed: bool,
    replay_admission_metadata_emitted: bool,
) -> Result<()> {
    if replay_admission_metadata_emitted && !normalized_data_committed {
        return Err(DcqError::FailClosed(
            "replay admission/exclusion metadata cannot be emitted before candidate NORMALIZED_DBN commit",
        ));
    }
    Ok(())
}

/// Validate publish gating from committed replay_admission progress.
pub fn validate_publish_requires_replay_admission(
    publish_attempted: bool,
    replay_admission_committed: bool,
) -> Result<()> {
    if publish_attempted && !replay_admission_committed {
        return Err(DcqError::HardStop(
            "publish eligibility begins only after committed REPLAY_ADMIT_RANGE progress",
        ));
    }
    Ok(())
}

/// Validate that replay_admission metadata is emitted in metadata-only blocks.
pub fn validate_replay_admission_metadata_record_kind(record_kind: RecordKind) -> Result<()> {
    if !matches!(
        record_kind,
        RecordKind::ReplayAdmitRange | RecordKind::ReplayExcludeRange
    ) {
        return Err(DcqError::FailClosed(
            "replay_admission metadata blocks must contain only REPLAY_ADMIT_RANGE or REPLAY_EXCLUDE_RANGE records",
        ));
    }
    Ok(())
}

/// Determine whether raw-terminal progress can advance from candidate terminal records.
pub fn validate_raw_terminal_progress(
    mode: StreamAlignmentMode,
    replay_admission_committed: bool,
    exclude_committed: bool,
) -> Result<()> {
    match mode {
        StreamAlignmentMode::AlignmentRequired => {
            if !(replay_admission_committed || exclude_committed) {
                return Err(DcqError::HardStop(
                    "alignment-required stream missing terminal REPLAY_ADMIT/REPLAY_EXCLUDE record",
                ));
            }
        }
        StreamAlignmentMode::NonAlignment => {
            if !replay_admission_committed {
                return Err(DcqError::HardStop(
                    "non-alignment stream requires committed REPLAY_ADMIT_RANGE terminal progress",
                ));
            }
            if exclude_committed {
                return Err(DcqError::FailClosed(
                    "non-alignment stream must not terminalize via REPLAY_EXCLUDE_RANGE",
                ));
            }
        }
    }
    Ok(())
}

/// Determine whether segment invalidation is allowed for a stop cause.
pub fn stop_cause_invalidates_segment(cause: InvalidationCause) -> bool {
    matches!(
        cause,
        InvalidationCause::UpstreamGap | InvalidationCause::ChecksumCorruption
    )
}

/// Capacity stops must not invalidate segments.
pub fn validate_stop_cause_invalidation(
    cause: InvalidationCause,
    invalidation_requested: bool,
) -> Result<()> {
    if invalidation_requested && !stop_cause_invalidates_segment(cause) {
        return Err(DcqError::FailClosed(
            "capacity-induced hard stop must not invalidate segment state",
        ));
    }
    Ok(())
}

/// Validate redundancy status minimum live distinct-fault-domain coverage.
pub fn validate_redundancy_status(
    local_node_id: &str,
    redundancy_min_edges: u32,
    members: &[RedundancyMember],
) -> Result<()> {
    if redundancy_min_edges < 2 {
        return Err(DcqError::FailClosed(
            "redundancy_min_edges must be >= 2 for DCQ capture",
        ));
    }
    let local_present = members.iter().any(|member| member.node_id == local_node_id);
    if !local_present {
        return Err(DcqError::FailClosed(
            "local node_id missing from redundancy status",
        ));
    }

    let live_domains: HashSet<&str> = members
        .iter()
        .filter(|member| member.live)
        .map(|member| member.fault_domain_id.as_str())
        .collect();
    if (live_domains.len() as u32) < redundancy_min_edges {
        return Err(DcqError::HardStop(
            "live distinct fault-domain count below redundancy_min_edges",
        ));
    }
    Ok(())
}

/// Canonical payload bytes used for redundancy status signature validation.
pub fn redundancy_status_payload(
    evidence: RedundancyStatusEvidence<'_>,
    redundancy_status_epoch: u64,
    redundancy_min_edges: u32,
    members: &[RedundancyMember],
) -> Result<Vec<u8>> {
    if redundancy_status_epoch == 0 {
        return Err(DcqError::InvalidFormat(
            "redundancy_status.epoch",
            "must be > 0",
        ));
    }
    if evidence.venue.is_empty() || !evidence.venue.is_ascii() {
        return Err(DcqError::InvalidFormat(
            "redundancy_status.venue",
            "must be non-empty ASCII",
        ));
    }
    if let Some(surface) = evidence.surface {
        if surface.is_empty() || !surface.is_ascii() {
            return Err(DcqError::InvalidFormat(
                "redundancy_status.surface",
                "must be non-empty ASCII when present",
            ));
        }
    }
    let mut canonical: BTreeMap<String, Value> = BTreeMap::new();
    canonical.insert(
        "redundancy_status_epoch".to_string(),
        Value::from(redundancy_status_epoch),
    );
    canonical.insert(
        "lease_expires_ns".to_string(),
        Value::from(evidence.lease_expires_ns),
    );
    let mut canonical_members = members.to_vec();
    canonical_members.sort_by(|lhs, rhs| {
        lhs.node_id
            .cmp(&rhs.node_id)
            .then(lhs.fault_domain_id.cmp(&rhs.fault_domain_id))
            .then(lhs.live.cmp(&rhs.live))
    });
    let member_values = canonical_members
        .into_iter()
        .map(|member| {
            let mut value = BTreeMap::new();
            value.insert(
                "fault_domain_id".to_string(),
                Value::String(member.fault_domain_id),
            );
            value.insert("live".to_string(), Value::Bool(member.live));
            value.insert("node_id".to_string(), Value::String(member.node_id));
            Value::Object(value.into_iter().collect())
        })
        .collect::<Vec<_>>();
    canonical.insert("members".to_string(), Value::Array(member_values));
    canonical.insert(
        "observed_at_ns".to_string(),
        Value::from(evidence.observed_at_ns),
    );
    canonical.insert(
        "redundancy_min_edges".to_string(),
        Value::from(redundancy_min_edges),
    );
    canonical.insert(
        "surface".to_string(),
        evidence
            .surface
            .map(|surface| Value::String(surface.to_string()))
            .unwrap_or(Value::Null),
    );
    canonical.insert(
        "venue".to_string(),
        Value::String(evidence.venue.to_string()),
    );
    serde_json::to_vec(&canonical).map_err(|_| {
        DcqError::FailClosed("failed to serialize canonical redundancy status payload")
    })
}

/// Validate scope/freshness/signature evidence for a redundancy status.
pub fn validate_redundancy_status_evidence(
    evidence: RedundancyStatusEvidence<'_>,
    redundancy_status_epoch: u64,
    redundancy_min_edges: u32,
    members: &[RedundancyMember],
) -> Result<()> {
    if evidence.venue != evidence.expected_venue {
        return Err(DcqError::FailClosed(
            "redundancy status venue scope mismatch",
        ));
    }
    if evidence.surface != evidence.expected_surface {
        return Err(DcqError::FailClosed(
            "redundancy status surface scope mismatch",
        ));
    }
    if evidence.observed_at_ns == 0 || evidence.lease_expires_ns == 0 || evidence.now_ns == 0 {
        return Err(DcqError::FailClosed(
            "redundancy status timestamps must be > 0",
        ));
    }
    if evidence.observed_at_ns > evidence.now_ns {
        return Err(DcqError::FailClosed(
            "redundancy status observed_at_ns cannot be in the future",
        ));
    }
    if evidence.lease_expires_ns <= evidence.observed_at_ns {
        return Err(DcqError::FailClosed(
            "redundancy status lease_expires_ns must be after observed_at_ns",
        ));
    }
    if evidence.now_ns > evidence.lease_expires_ns {
        return Err(DcqError::HardStop("redundancy status lease expired"));
    }
    if evidence.signer_key_id.is_empty() || !evidence.signer_key_id.is_ascii() {
        return Err(DcqError::InvalidFormat(
            "redundancy_status.signer_key_id",
            "must be non-empty ASCII",
        ));
    }
    let payload = redundancy_status_payload(
        evidence,
        redundancy_status_epoch,
        redundancy_min_edges,
        members,
    )?;
    let signer_key_b64 = evidence
        .signer_allowlist
        .get(evidence.signer_key_id)
        .ok_or(DcqError::FailClosed(
            "redundancy status signer_key_id not in allowlist",
        ))?;
    let signer_key = decode_base64_exact::<32>(signer_key_b64, "redundancy_status.public_key_b64")?;
    let signature = decode_base64_exact::<64>(
        evidence.signature_ed25519,
        "redundancy_status.signature_ed25519",
    )?;
    let verifying_key = VerifyingKey::from_bytes(&signer_key)
        .map_err(|_| DcqError::FailClosed("redundancy status public key decode failed"))?;
    let signature = Signature::from_bytes(&signature);
    verifying_key
        .verify(&payload, &signature)
        .map_err(|_| DcqError::FailClosed("redundancy status signature verification failed"))?;
    Ok(())
}

/// Validate one detached Ed25519 signature against an allowlisted signer key.
pub fn validate_allowlisted_ed25519_signature(
    payload: &[u8],
    signer_key_id: &str,
    signature_ed25519: &str,
    signer_allowlist: &HashMap<String, String>,
) -> Result<()> {
    if signer_key_id.is_empty() || !signer_key_id.is_ascii() {
        return Err(DcqError::InvalidFormat(
            "signer_key_id",
            "must be non-empty ASCII",
        ));
    }
    let signer_key_b64 = signer_allowlist
        .get(signer_key_id)
        .ok_or(DcqError::FailClosed("signer_key_id not in allowlist"))?;
    let signer_key = decode_base64_exact::<32>(signer_key_b64, "public_key_b64")?;
    let signature = decode_base64_exact::<64>(signature_ed25519, "signature_ed25519")?;
    let verifying_key = VerifyingKey::from_bytes(&signer_key)
        .map_err(|_| DcqError::FailClosed("public key decode failed"))?;
    let signature = Signature::from_bytes(&signature);
    verifying_key
        .verify(payload, &signature)
        .map_err(|_| DcqError::FailClosed("signature verification failed"))?;
    Ok(())
}

fn decode_base64_exact<const N: usize>(value: &str, field: &'static str) -> Result<[u8; N]> {
    let decoded = BASE64_STANDARD
        .decode(value.as_bytes())
        .map_err(|_| DcqError::InvalidFormat(field, "must be base64-encoded"))?;
    if decoded.len() != N {
        return Err(DcqError::InvalidFormat(
            field,
            "unexpected decoded byte length",
        ));
    }
    let mut out = [0u8; N];
    out.copy_from_slice(&decoded);
    Ok(out)
}

/// Validate quarantine diagnostics length bounds.
pub fn validate_quarantine_diag(
    diag: QuarantineDiag,
    record_kind: RecordKind,
    diag_len_max: u32,
    max_record_bytes: u32,
    max_raw_record_bytes: u32,
) -> Result<()> {
    if diag.diag_len_bytes < DIAG_HEADER_BYTES as u32 || diag.diag_len_bytes > diag_len_max {
        return Err(DcqError::HardStop(
            "quarantine diagnostic length outside mandatory bounds",
        ));
    }
    match record_kind {
        RecordKind::QuarRaw if diag.frame_or_raw_len_bytes > max_raw_record_bytes => {
            return Err(DcqError::HardStop(
                "quarantine raw frame length exceeds max_raw_record_bytes",
            ));
        }
        RecordKind::QuarDbn if diag.frame_or_raw_len_bytes > max_record_bytes => {
            return Err(DcqError::HardStop(
                "quarantine DBN frame length exceeds max_record_bytes",
            ));
        }
        RecordKind::QuarRaw | RecordKind::QuarDbn => {}
        _ => {
            return Err(DcqError::FailClosed(
                "validate_quarantine_diag requires quarantine record kind",
            ));
        }
    }
    Ok(())
}

/// Enforce quarantine-capacity hard-stop policy.
pub fn validate_quarantine_capacity(capacity: QuarantineCapacity) -> Result<()> {
    if capacity.max_pending_records == 0 || capacity.max_pending_bytes == 0 {
        return Err(DcqError::FailClosed(
            "quarantine capacity bounds must be > 0",
        ));
    }
    if capacity.pending_records > capacity.max_pending_records
        || capacity.pending_bytes > capacity.max_pending_bytes
    {
        return Err(DcqError::HardStop(
            "quarantine capacity exhausted for pending records/bytes",
        ));
    }
    Ok(())
}

/// Validate safe-simplification invariants.
pub fn validate_safe_simplifications(
    payload_identity_hash_persisted_on_disk: bool,
    per_record_crc_enabled: bool,
    quarantine_record_without_source_group_id: bool,
) -> Result<()> {
    if payload_identity_hash_persisted_on_disk {
        return Err(DcqError::FailClosed(
            "payload_identity_hash persistence on disk is forbidden",
        ));
    }
    if per_record_crc_enabled {
        return Err(DcqError::FailClosed(
            "per-record CRC validation is forbidden by safe simplifications",
        ));
    }
    if quarantine_record_without_source_group_id {
        return Err(DcqError::FailClosed(
            "quarantine records must carry source_group_id diagnostics",
        ));
    }
    Ok(())
}
