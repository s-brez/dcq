//! Downstream acceptance cursor encoding, auth checks, and durable log framing.

use std::collections::HashMap;
use std::fs::{File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use base64::Engine;
use data_encoding::BASE32HEX_NOPAD;
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use fs2::FileExt;
use serde::{Deserialize, Serialize};

use crate::barrier::{
    append_incident_ledger_entry_with_scope, IncidentLedgerAppendInput, IncidentLedgerReason,
    IncidentRecoveryState,
};
use crate::crc32c::crc32c_of;
use crate::error::{DcqError, Result};

/// Durable acceptance cursor payload schema.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AcceptanceCursorUpdate {
    /// Node id.
    pub node_id: String,
    /// Subject.
    pub subject: String,
    /// Payload lineage ID.
    pub payload_lineage_id: String,
    /// Normalization profile ID.
    pub normalization_profile_id: String,
    /// Active aggregator lane assignment epoch for this accepted cursor.
    pub aggregator_lane_assignment_epoch: u64,
    /// Active aggregator lane assignment token for this accepted cursor.
    pub aggregator_lane_assignment_token_id: String,
    /// Downstream epoch.
    pub downstream_epoch: u64,
    /// Accepted replay sequence next.
    pub accepted_replay_seq_next: u64,
    /// Update timestamp ns.
    pub updated_ns: u64,
    /// Detached Ed25519 signature over the deterministic acceptance cursor payload.
    pub signature_ed25519: String,
}

pub(crate) fn acceptance_cursor_affected_scope(candidate: &AcceptanceCursorUpdate) -> String {
    format!(
        "dcq_partition:{}:{}:{}:{}",
        candidate.node_id,
        candidate.subject,
        candidate.payload_lineage_id,
        candidate.normalization_profile_id
    )
}

/// Runtime acceptance cursor auth config.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AcceptanceCursorAuthConfig {
    /// Expected Ed25519 public key in base64.
    pub signer_public_key_ed25519: String,
    /// TLS required.
    pub tls_required: bool,
    /// Expected NATS account pubkey.
    pub expected_account_pubkey: String,
    /// Expected issuer.
    pub expected_issuer: String,
    /// Explicit ACL attestation gate.
    pub acceptance_cursor_acl_enforced: bool,
}

/// Authorization decision for one downstream acceptance cursor update.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AcceptanceCursorAuthDecision {
    /// Update is authorized for this partition tuple.
    Accept,
    /// Update must be ignored and logged in durable incident-ledger.
    IgnoreUnauthorized {
        /// Stable reason code suffix.
        reason: &'static str,
        /// Whether caller must emit a durable incident-ledger entry.
        emit_gap_ledger: bool,
    },
}

fn ignore_unauthorized(reason: &'static str) -> AcceptanceCursorAuthDecision {
    AcceptanceCursorAuthDecision::IgnoreUnauthorized {
        reason,
        emit_gap_ledger: true,
    }
}

/// Expected partition identity tuple for downstream acceptance cursor authorization.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AcceptanceCursorIdentityTuple<'a> {
    /// Expected node id.
    pub node_id: &'a str,
    /// Expected subject.
    pub subject: &'a str,
    /// Expected payload lineage identifier.
    pub payload_lineage_id: &'a str,
    /// Expected normalization profile identifier.
    pub normalization_profile_id: &'a str,
}

fn subject_parts_match_expected(
    subject: &AcceptanceCursorSubjectParts,
    expected: AcceptanceCursorIdentityTuple<'_>,
) -> bool {
    subject.node_id == expected.node_id
        && subject.subject == expected.subject
        && subject.payload_lineage_id == expected.payload_lineage_id
        && subject.normalization_profile_id == expected.normalization_profile_id
}

fn update_matches_expected(
    update: &AcceptanceCursorUpdate,
    expected: AcceptanceCursorIdentityTuple<'_>,
) -> bool {
    update.node_id == expected.node_id
        && update.subject == expected.subject
        && update.payload_lineage_id == expected.payload_lineage_id
        && update.normalization_profile_id == expected.normalization_profile_id
}

/// Decoded acceptance cursor subject tuple for `dcq.ac.v1`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AcceptanceCursorSubjectParts {
    /// Node id (plain text segment).
    pub node_id: String,
    /// Subject decoded from base32hex lower-case, no padding.
    pub subject: String,
    /// Payload lineage ID decoded from base32hex lower-case, no padding.
    pub payload_lineage_id: String,
    /// Normalization profile ID decoded from base32hex lower-case, no padding.
    pub normalization_profile_id: String,
}

/// Advisory lock holder for node-level acceptance cursor state updates.
#[derive(Debug)]
pub struct AcceptanceCursorLogLock {
    file: File,
    path: PathBuf,
}

impl AcceptanceCursorLogLock {
    fn open(state_dir: &Path) -> Result<(File, PathBuf)> {
        if !state_dir.as_os_str().is_empty() {
            std::fs::create_dir_all(state_dir)?;
        }
        let path = state_dir.join("acceptance_cursor.lock");
        let file = OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(false)
            .open(&path)?;
        Ok((file, path))
    }

    /// Acquire exclusive advisory lock at `<dcq_state_dir>/acceptance_cursor.lock`.
    pub fn acquire(state_dir: &Path) -> Result<Self> {
        let (file, path) = Self::open(state_dir)?;
        file.try_lock_exclusive().map_err(|_| {
            DcqError::HardStop("acceptance cursor log lock acquisition failed (already held)")
        })?;
        Ok(Self { file, path })
    }

    fn acquire_wait(state_dir: &Path) -> Result<Self> {
        let (file, path) = Self::open(state_dir)?;
        file.lock_exclusive()?;
        Ok(Self { file, path })
    }

    /// Lock file path.
    pub fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for AcceptanceCursorLogLock {
    fn drop(&mut self) {
        let _ = fs2::FileExt::unlock(&self.file);
    }
}

/// Validate authenticated acceptance cursor channel config.
fn validate_acceptance_cursor_auth_config_fields(
    config: &AcceptanceCursorAuthConfig,
) -> Result<()> {
    if !config.tls_required {
        return Err(DcqError::FailClosed(
            "acceptance cursor channel requires TLS in all modes",
        ));
    }
    if config.expected_account_pubkey.is_empty() || config.expected_issuer.is_empty() {
        return Err(DcqError::FailClosed(
            "acceptance cursor auth config must include expected account and issuer",
        ));
    }
    if !config.acceptance_cursor_acl_enforced {
        return Err(DcqError::FailClosed(
            "acceptance_cursor_acl_enforced must be true for DCQ-enabled partitions",
        ));
    }
    Ok(())
}

/// Validate authenticated acceptance cursor channel config, including verifier-key shape.
pub fn validate_acceptance_cursor_auth_config(config: &AcceptanceCursorAuthConfig) -> Result<()> {
    validate_acceptance_cursor_auth_config_fields(config)?;
    let _ = verifying_key_from_config(config)?;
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

/// Deterministic bytes covered by the acceptance cursor signature.
pub fn acceptance_cursor_signature_payload(update: &AcceptanceCursorUpdate) -> Vec<u8> {
    format!(
        "{}\x1f{}\x1f{}\x1f{}\x1f{}\x1f{}\x1f{}\x1f{}\x1f{}",
        update.node_id,
        update.subject,
        update.payload_lineage_id,
        update.normalization_profile_id,
        update.aggregator_lane_assignment_epoch,
        update.aggregator_lane_assignment_token_id,
        update.downstream_epoch,
        update.accepted_replay_seq_next,
        update.updated_ns
    )
    .into_bytes()
}

fn signing_key_from_seed_ed25519(signer_seed_ed25519: &str) -> Result<SigningKey> {
    let signer_seed =
        decode_base64_exact::<32>(signer_seed_ed25519, "acceptance_cursor.signer_seed_ed25519")?;
    Ok(SigningKey::from_bytes(&signer_seed))
}

fn verifying_key_from_config(config: &AcceptanceCursorAuthConfig) -> Result<VerifyingKey> {
    VerifyingKey::from_bytes(&decode_base64_exact::<32>(
        &config.signer_public_key_ed25519,
        "acceptance_cursor_auth.signer_public_key_ed25519",
    )?)
    .map_err(|_| DcqError::FailClosed("acceptance_cursor public key decode failed"))
}

/// Sign an acceptance cursor update in place using a base64-encoded 32-byte Ed25519 seed.
pub fn sign_acceptance_cursor_update(
    update: &mut AcceptanceCursorUpdate,
    signer_seed_ed25519: &str,
) -> Result<()> {
    let signing_key = signing_key_from_seed_ed25519(signer_seed_ed25519)?;
    let payload = acceptance_cursor_signature_payload(update);
    let signature = signing_key.sign(&payload);
    update.signature_ed25519 = BASE64_STANDARD.encode(signature.to_bytes());
    Ok(())
}

/// Derive the base64-encoded Ed25519 public key for an acceptance cursor signing seed.
pub fn derive_acceptance_cursor_signer_public_key_ed25519(
    signer_seed_ed25519: &str,
) -> Result<String> {
    let signing_key = signing_key_from_seed_ed25519(signer_seed_ed25519)?;
    Ok(BASE64_STANDARD.encode(signing_key.verifying_key().to_bytes()))
}

fn verify_acceptance_cursor_update_signature(
    verifying_key: &VerifyingKey,
    candidate: &AcceptanceCursorUpdate,
) -> Result<()> {
    let signature = Signature::from_bytes(&decode_base64_exact::<64>(
        &candidate.signature_ed25519,
        "acceptance_cursor.signature_ed25519",
    )?);
    verifying_key
        .verify(&acceptance_cursor_signature_payload(candidate), &signature)
        .map_err(|_| DcqError::FailClosed("acceptance cursor signature verification failed"))
}

/// Evaluate downstream acceptance cursor update authorization.
///
/// Unauthorized updates are ignored (not hard-stopped) and require durable
/// incident-ledger recording by caller.
pub fn evaluate_acceptance_cursor_update_authorization(
    config: &AcceptanceCursorAuthConfig,
    acceptance_cursor_subject: &str,
    candidate: &AcceptanceCursorUpdate,
    expected: AcceptanceCursorIdentityTuple<'_>,
) -> Result<AcceptanceCursorAuthDecision> {
    validate_acceptance_cursor_auth_config_fields(config)?;
    let verifying_key = verifying_key_from_config(config)?;
    let parsed_subject = match decode_acceptance_cursor_subject(acceptance_cursor_subject) {
        Ok(parts) => parts,
        Err(_) => return Ok(ignore_unauthorized("SUBJECT_FORMAT_INVALID")),
    };
    if !subject_parts_match_expected(&parsed_subject, expected) {
        return Ok(ignore_unauthorized("SUBJECT_TUPLE_MISMATCH"));
    }
    if !update_matches_expected(candidate, expected) {
        return Ok(ignore_unauthorized("PAYLOAD_TUPLE_MISMATCH"));
    }
    if candidate.aggregator_lane_assignment_epoch == 0
        || candidate.aggregator_lane_assignment_token_id.is_empty()
    {
        return Ok(ignore_unauthorized("PAYLOAD_FENCE_INVALID"));
    }
    if verify_acceptance_cursor_update_signature(&verifying_key, candidate).is_err() {
        return Ok(ignore_unauthorized("SIGNATURE_INVALID"));
    }
    Ok(AcceptanceCursorAuthDecision::Accept)
}

/// Evaluate acceptance cursor authorization and emit durable incident-ledger payloads
/// for unauthorized updates.
pub fn evaluate_acceptance_cursor_update_authorization_with_ledger(
    config: &AcceptanceCursorAuthConfig,
    acceptance_cursor_subject: &str,
    candidate: &AcceptanceCursorUpdate,
    expected: AcceptanceCursorIdentityTuple<'_>,
    ledger_path: &Path,
) -> Result<AcceptanceCursorAuthDecision> {
    let decision = evaluate_acceptance_cursor_update_authorization(
        config,
        acceptance_cursor_subject,
        candidate,
        expected,
    )?;
    if let AcceptanceCursorAuthDecision::IgnoreUnauthorized {
        reason,
        emit_gap_ledger: true,
    } = decision
    {
        let detail = format!(
            "ACCEPTANCE_CURSOR_AUTH_REJECTED:{reason}; downstream_epoch={}; record_seq={}",
            candidate.downstream_epoch, candidate.accepted_replay_seq_next
        );
        let affected_scope = acceptance_cursor_affected_scope(candidate);
        append_incident_ledger_entry_with_scope(
            ledger_path,
            IncidentLedgerAppendInput {
                node_id: candidate.node_id.as_str(),
                subject: candidate.subject.as_str(),
                payload_lineage_id: candidate.payload_lineage_id.as_str(),
                normalization_profile_id: candidate.normalization_profile_id.as_str(),
                segment_id: None,
                reason: IncidentLedgerReason::DownstreamAcceptanceCursorAuthorizationRejected,
                detail: &detail,
                expected_seq: None,
                observed_seq: Some(candidate.accepted_replay_seq_next),
                recovery_state: IncidentRecoveryState::Ignored,
                invalid_segment: false,
                related_ledger_id: None,
            },
            Some(affected_scope.as_str()),
        )?;
    }
    Ok(decision)
}

/// Encode v1 acceptance cursor subject:
/// `dcq.ac.v1.<node_id>.<subject_b32>.<map_b32>.<norm_b32>`.
pub fn encode_acceptance_cursor_subject(
    node_id: &str,
    subject: &str,
    payload_lineage_id: &str,
    normalization_profile_id: &str,
) -> String {
    format!(
        "dcq.ac.v1.{}.{}.{}.{}",
        node_id,
        BASE32HEX_NOPAD
            .encode(subject.as_bytes())
            .to_ascii_lowercase(),
        BASE32HEX_NOPAD
            .encode(payload_lineage_id.as_bytes())
            .to_ascii_lowercase(),
        BASE32HEX_NOPAD
            .encode(normalization_profile_id.as_bytes())
            .to_ascii_lowercase()
    )
}

/// Decode and validate a v1 acceptance cursor subject.
pub fn decode_acceptance_cursor_subject(subject: &str) -> Result<AcceptanceCursorSubjectParts> {
    let parts: Vec<&str> = subject.split('.').collect();
    if parts.len() != 7 || parts[0] != "dcq" || parts[1] != "ac" || parts[2] != "v1" {
        return Err(DcqError::InvalidFormat(
            "acceptance_cursor_subject",
            "must match dcq.ac.v1.<node_id>.<subject_b32>.<map_b32>.<norm_b32>",
        ));
    }
    let node_id = parts[3];
    if node_id.is_empty() {
        return Err(DcqError::InvalidFormat(
            "acceptance_cursor_subject.node_id",
            "must be non-empty",
        ));
    }
    Ok(AcceptanceCursorSubjectParts {
        node_id: node_id.to_string(),
        subject: decode_b32_lower(parts[4], "acceptance_cursor_subject.subject_b32")?,
        payload_lineage_id: decode_b32_lower(parts[5], "acceptance_cursor_subject.map_b32")?,
        normalization_profile_id: decode_b32_lower(parts[6], "acceptance_cursor_subject.norm_b32")?,
    })
}

/// Validate that an acceptance cursor subject encodes the expected tuple exactly.
pub fn validate_acceptance_cursor_subject_match(
    acceptance_cursor_subject: &str,
    node_id: &str,
    subject: &str,
    payload_lineage_id: &str,
    normalization_profile_id: &str,
) -> Result<()> {
    let parsed = decode_acceptance_cursor_subject(acceptance_cursor_subject)?;
    if parsed.node_id != node_id
        || parsed.subject != subject
        || parsed.payload_lineage_id != payload_lineage_id
        || parsed.normalization_profile_id != normalization_profile_id
    {
        return Err(DcqError::HardStop(
            "acceptance_cursor subject tuple mismatch against expected partition identity",
        ));
    }
    Ok(())
}

/// Validate monotonic acceptance cursor update against floor/extent constraints.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AcceptanceCursorUpdateDecision {
    /// Candidate update is accepted and advances or adopts epoch state.
    Advance,
    /// Candidate update is idempotent for the current lineage state.
    Noop,
    /// Candidate update is stale and must be ignored.
    IgnoreStale {
        /// Stable reason code suffix.
        reason: &'static str,
        /// Whether caller must emit a durable incident-ledger entry.
        emit_gap_ledger: bool,
    },
    /// Candidate update is invalid for current lineage and must be ignored.
    IgnoreInvalid {
        /// Stable reason code suffix.
        reason: &'static str,
        /// Whether caller must emit a durable incident-ledger entry.
        emit_gap_ledger: bool,
    },
}

/// Replay-start derivation from downstream acceptance cursor lineage state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReplayStartDecision {
    /// Effective replay start sequence.
    pub replay_start_record_seq: u64,
    /// Effective lineage epoch after optional adoption.
    pub effective_downstream_epoch: u64,
    /// Whether caller must clear resend state.
    pub clear_resend_state: bool,
    /// Stale-reason code when replay starts from replay floor.
    pub stale_reason: Option<&'static str>,
}

/// Bounded replay/backoff schedule decision.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReplayBackoffDecision {
    /// Required interval for this unchanged-acceptance-cursor resend attempt.
    pub required_interval_ns: u64,
    /// Remaining wait before resend is permitted.
    pub wait_remaining_ns: u64,
    /// Whether resend attempt is permitted now.
    pub attempt_allowed: bool,
}

/// Startup acceptance-cursor-log compaction outcome.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AcceptanceCursorCompactionOutcome {
    /// Compaction disabled by runtime config.
    SkippedByConfig,
    /// Certified mode keeps append-only acceptance cursor log.
    SkippedCertifiedAppendOnly,
    /// Log absent, nothing to compact.
    SkippedLogMissing,
    /// Startup compaction succeeded.
    Compacted {
        /// Number of retained last-update tuples written.
        retained_entries: usize,
        /// Number of dropped superseded entries.
        dropped_entries: usize,
    },
    /// Non-certified fallback: continue append-only and report degraded state.
    DegradedAppendOnly {
        /// Stable degraded reason code.
        reason: &'static str,
    },
}

/// Validate monotonic acceptance cursor update against floor/extent constraints.
pub fn validate_acceptance_cursor_update(
    previous: Option<&AcceptanceCursorUpdate>,
    candidate: &AcceptanceCursorUpdate,
    retained_replay_floor_seq: u64,
    replay_extent_seq: u64,
) -> Result<AcceptanceCursorUpdateDecision> {
    if candidate.accepted_replay_seq_next < retained_replay_floor_seq {
        return Err(DcqError::HardStop(
            "acceptance_cursor below replay floor requires explicit rebootstrap",
        ));
    }
    if candidate.accepted_replay_seq_next > replay_extent_seq {
        return Err(DcqError::HardStop(
            "acceptance_cursor beyond replay extent requires explicit rebootstrap",
        ));
    }
    if let Some(previous) = previous {
        if previous.node_id != candidate.node_id
            || previous.subject != candidate.subject
            || previous.payload_lineage_id != candidate.payload_lineage_id
            || previous.normalization_profile_id != candidate.normalization_profile_id
        {
            return Ok(AcceptanceCursorUpdateDecision::IgnoreStale {
                reason: "IDENTITY_MISMATCH",
                emit_gap_ledger: true,
            });
        }
        if candidate.downstream_epoch < previous.downstream_epoch {
            return Ok(AcceptanceCursorUpdateDecision::IgnoreStale {
                reason: "EPOCH_REGRESSION",
                emit_gap_ledger: true,
            });
        }
        if candidate.downstream_epoch == previous.downstream_epoch
            && candidate.accepted_replay_seq_next < previous.accepted_replay_seq_next
        {
            return Ok(AcceptanceCursorUpdateDecision::IgnoreInvalid {
                reason: "RECORD_SEQ_REGRESSION",
                emit_gap_ledger: true,
            });
        }
        if candidate.downstream_epoch == previous.downstream_epoch
            && candidate.accepted_replay_seq_next == previous.accepted_replay_seq_next
        {
            return Ok(AcceptanceCursorUpdateDecision::Noop);
        }
    }
    Ok(AcceptanceCursorUpdateDecision::Advance)
}

/// Derive replay start from the latest downstream acceptance cursor state.
///
/// Stale/unknown updates deterministically fall back to `retained_replay_floor_seq` and
/// require resend-state reset.
pub fn derive_replay_start(
    acceptance_cursor: Option<&AcceptanceCursorUpdate>,
    expected: AcceptanceCursorIdentityTuple<'_>,
    local_epoch: u64,
    retained_replay_floor_seq: u64,
    replay_extent_seq: u64,
) -> Result<ReplayStartDecision> {
    let stale = |reason| ReplayStartDecision {
        replay_start_record_seq: retained_replay_floor_seq,
        effective_downstream_epoch: local_epoch,
        clear_resend_state: true,
        stale_reason: Some(reason),
    };
    let candidate = match acceptance_cursor {
        Some(update) => update,
        None => return Ok(stale("ACCEPTANCE_CURSOR_MISSING")),
    };
    if candidate.node_id != expected.node_id
        || candidate.subject != expected.subject
        || candidate.payload_lineage_id != expected.payload_lineage_id
        || candidate.normalization_profile_id != expected.normalization_profile_id
    {
        return Ok(stale("IDENTITY_MISMATCH"));
    }
    if candidate.downstream_epoch < local_epoch {
        return Ok(stale("EPOCH_REGRESSION"));
    }
    if candidate.accepted_replay_seq_next < retained_replay_floor_seq {
        return Err(DcqError::HardStop(
            "acceptance_cursor below replay floor requires explicit rebootstrap",
        ));
    }
    if candidate.accepted_replay_seq_next > replay_extent_seq {
        return Err(DcqError::HardStop(
            "acceptance_cursor beyond replay extent requires explicit rebootstrap",
        ));
    }
    if candidate.downstream_epoch > local_epoch {
        return Ok(ReplayStartDecision {
            replay_start_record_seq: candidate.accepted_replay_seq_next,
            effective_downstream_epoch: candidate.downstream_epoch,
            clear_resend_state: true,
            stale_reason: None,
        });
    }
    Ok(ReplayStartDecision {
        replay_start_record_seq: candidate.accepted_replay_seq_next,
        effective_downstream_epoch: local_epoch,
        clear_resend_state: false,
        stale_reason: None,
    })
}

/// Compute deterministic exponential replay-backoff interval.
pub fn replay_backoff_interval_ns(
    replay_min_interval_s: u64,
    replay_max_interval_s: u64,
    unchanged_attempts: u32,
    stream_identity_hash: &[u8],
) -> Result<u64> {
    let min_ns =
        replay_min_interval_s
            .checked_mul(1_000_000_000)
            .ok_or(DcqError::InvalidFormat(
                "replay_min_interval",
                "must fit ns range",
            ))?;
    let max_ns =
        replay_max_interval_s
            .checked_mul(1_000_000_000)
            .ok_or(DcqError::InvalidFormat(
                "replay_max_interval",
                "must fit ns range",
            ))?;
    if min_ns == 0 || max_ns == 0 || min_ns > max_ns {
        return Err(DcqError::InvalidFormat(
            "replay_min/max_interval",
            "must be >0 and min<=max",
        ));
    }
    if stream_identity_hash.is_empty() {
        return Err(DcqError::InvalidFormat(
            "stream_identity_hash",
            "must be non-empty",
        ));
    }

    let shift = unchanged_attempts.min(63);
    let exp = 1u128 << shift;
    let mut interval_ns = ((min_ns as u128).saturating_mul(exp)).min(max_ns as u128) as u64;
    let spread_ns = interval_ns.saturating_sub(min_ns);
    if spread_ns > 0 {
        let mut seed = [0u8; 8];
        for (idx, byte) in stream_identity_hash.iter().take(8).enumerate() {
            seed[idx] = *byte;
        }
        let phase = u64::from_le_bytes(seed) % (spread_ns.saturating_add(1));
        interval_ns = interval_ns.saturating_add(phase).min(max_ns);
    }
    Ok(interval_ns)
}

/// Evaluate whether a resend attempt is allowed under bounded backoff.
pub fn evaluate_replay_backoff(
    replay_min_interval_s: u64,
    replay_max_interval_s: u64,
    unchanged_attempts: u32,
    stream_identity_hash: &[u8],
    last_attempt_ns: u64,
    now_ns: u64,
) -> Result<ReplayBackoffDecision> {
    let required_interval_ns = replay_backoff_interval_ns(
        replay_min_interval_s,
        replay_max_interval_s,
        unchanged_attempts,
        stream_identity_hash,
    )?;
    let elapsed_ns = now_ns.saturating_sub(last_attempt_ns);
    if elapsed_ns >= required_interval_ns {
        return Ok(ReplayBackoffDecision {
            required_interval_ns,
            wait_remaining_ns: 0,
            attempt_allowed: true,
        });
    }
    Ok(ReplayBackoffDecision {
        required_interval_ns,
        wait_remaining_ns: required_interval_ns - elapsed_ns,
        attempt_allowed: false,
    })
}

/// Evaluate whether replay token budgets are exhausted for the current window.
///
/// The effective cap is `min(replay_max_records_per_sec, replay_read_budget_bytes_per_sec)`
/// when `replay_read_budget_bytes_per_sec > 0`.
pub fn replay_budget_exhausted(
    replay_max_records_per_sec: u64,
    replay_read_budget_bytes_per_sec: u64,
    emitted_records_in_window: u64,
    emitted_bytes_in_window: u64,
) -> Result<bool> {
    if replay_max_records_per_sec == 0 {
        return Err(DcqError::InvalidFormat(
            "replay_max_records_per_sec",
            "must be > 0",
        ));
    }
    let record_cap_hit = emitted_records_in_window >= replay_max_records_per_sec;
    let byte_cap_hit = replay_read_budget_bytes_per_sec > 0
        && emitted_bytes_in_window >= replay_read_budget_bytes_per_sec;
    Ok(record_cap_hit || byte_cap_hit)
}

/// Append one acceptance cursor log entry (`u32 len + payload_json + u32 crc`).
pub fn append_acceptance_cursor_log_entry(
    log_path: &Path,
    update: &AcceptanceCursorUpdate,
) -> Result<()> {
    let state_dir = log_path.parent().unwrap_or_else(|| Path::new("."));
    if !state_dir.as_os_str().is_empty() {
        std::fs::create_dir_all(state_dir)?;
    }
    let _lock = AcceptanceCursorLogLock::acquire_wait(state_dir)?;
    let payload = encode_acceptance_cursor_payload(update)?;
    let mut file = OpenOptions::new()
        .create(true)
        .append(true)
        .open(log_path)?;
    write_acceptance_cursor_entry_frame(&mut file, &payload)?;
    crate::sync_storage_metadata(&file, log_path, false)?;
    Ok(())
}

/// Read valid prefix updates from acceptance cursor log.
pub fn read_acceptance_cursor_log(log_path: &Path) -> Result<Vec<AcceptanceCursorUpdate>> {
    let mut file = OpenOptions::new().read(true).open(log_path)?;
    let mut all = Vec::new();
    file.read_to_end(&mut all)?;

    let mut updates = Vec::new();
    let mut cursor = 0usize;
    while cursor + 4 <= all.len() {
        let len = u32::from_le_bytes(all[cursor..cursor + 4].try_into().expect("u32")) as usize;
        cursor += 4;
        if cursor + len + 4 > all.len() {
            break;
        }
        let payload = &all[cursor..cursor + len];
        cursor += len;
        let expected_crc = u32::from_le_bytes(all[cursor..cursor + 4].try_into().expect("u32"));
        cursor += 4;
        if crc32c_of(payload) != expected_crc {
            break;
        }
        let update: AcceptanceCursorUpdate = serde_json::from_slice(payload)
            .map_err(|_| DcqError::InvalidBinary("acceptance_cursor json decode"))?;
        updates.push(update);
    }
    Ok(updates)
}

/// Compact the node-level acceptance cursor log at startup by retaining only the
/// latest accepted entry for each `(node_id, subject, payload_lineage_id, normalization_profile_id)`
/// tuple.
pub fn compact_acceptance_cursor_log_startup(
    state_dir: &Path,
    certified_run: bool,
    compaction_enabled: bool,
) -> Result<AcceptanceCursorCompactionOutcome> {
    if !compaction_enabled {
        return Ok(if certified_run {
            AcceptanceCursorCompactionOutcome::SkippedCertifiedAppendOnly
        } else {
            AcceptanceCursorCompactionOutcome::SkippedByConfig
        });
    }
    if certified_run {
        return Err(DcqError::FailClosed(
            "acceptance cursor log compaction must remain disabled in certified runs",
        ));
    }

    std::fs::create_dir_all(state_dir)?;
    let _lock = AcceptanceCursorLogLock::acquire_wait(state_dir)?;
    let log_path = state_dir.join("acceptance_cursor.log");
    if !log_path.exists() {
        return Ok(AcceptanceCursorCompactionOutcome::SkippedLogMissing);
    }

    match compact_acceptance_cursor_log_startup_inner(state_dir, &log_path) {
        Ok((retained_entries, dropped_entries)) => {
            Ok(AcceptanceCursorCompactionOutcome::Compacted {
                retained_entries,
                dropped_entries,
            })
        }
        Err(err) => {
            let reason = match err {
                DcqError::InvalidBinary(_) | DcqError::CrcMismatch { .. } => "LOG_CORRUPT",
                DcqError::Io(_) => "IO_FAILURE",
                _ => "COMPACTION_FAILED",
            };
            Ok(AcceptanceCursorCompactionOutcome::DegradedAppendOnly { reason })
        }
    }
}

fn decode_b32_lower(value: &str, field: &'static str) -> Result<String> {
    if value.is_empty() {
        return Err(DcqError::InvalidFormat(field, "must be non-empty"));
    }
    if !value
        .bytes()
        .all(|byte| byte.is_ascii_digit() || (b'a'..=b'v').contains(&byte))
    {
        return Err(DcqError::InvalidFormat(
            field,
            "must be base32hex lower-case without padding",
        ));
    }
    let upper = value.to_ascii_uppercase();
    let decoded = BASE32HEX_NOPAD
        .decode(upper.as_bytes())
        .map_err(|_| DcqError::InvalidFormat(field, "invalid base32hex payload"))?;
    String::from_utf8(decoded).map_err(|_| DcqError::InvalidFormat(field, "decoded UTF-8 invalid"))
}

fn compact_acceptance_cursor_log_startup_inner(
    state_dir: &Path,
    log_path: &Path,
) -> Result<(usize, usize)> {
    let updates = read_acceptance_cursor_log(log_path)?;
    let mut latest_by_tuple: HashMap<
        (String, String, String, String),
        (usize, AcceptanceCursorUpdate),
    > = HashMap::new();
    for (index, update) in updates.iter().cloned().enumerate() {
        latest_by_tuple.insert(
            (
                update.node_id.clone(),
                update.subject.clone(),
                update.payload_lineage_id.clone(),
                update.normalization_profile_id.clone(),
            ),
            (index, update),
        );
    }
    let mut retained: Vec<(usize, AcceptanceCursorUpdate)> =
        latest_by_tuple.into_values().collect();
    retained.sort_by_key(|entry| entry.0);
    let retained_entries = retained.len();
    let dropped_entries = updates.len().saturating_sub(retained_entries);

    let tmp_path = state_dir.join("acceptance_cursor.log.compact.tmp");
    let mut tmp_file = OpenOptions::new()
        .create(true)
        .truncate(true)
        .write(true)
        .open(&tmp_path)?;
    for (_, update) in retained {
        let payload = encode_acceptance_cursor_payload(&update)?;
        write_acceptance_cursor_entry_frame(&mut tmp_file, &payload)?;
    }
    crate::sync_storage_metadata(&tmp_file, &tmp_path, false)?;
    drop(tmp_file);

    std::fs::rename(&tmp_path, log_path)?;
    sync_directory(state_dir)?;
    Ok((retained_entries, dropped_entries))
}

fn encode_acceptance_cursor_payload(update: &AcceptanceCursorUpdate) -> Result<Vec<u8>> {
    let payload = serde_json::to_vec(update)
        .map_err(|_| DcqError::InvalidBinary("acceptance_cursor json encode"))?;
    if payload.len() > u32::MAX as usize {
        return Err(DcqError::InvalidFormat(
            "acceptance_cursor_payload_len",
            "must fit u32",
        ));
    }
    Ok(payload)
}

fn write_acceptance_cursor_entry_frame(file: &mut File, payload: &[u8]) -> Result<()> {
    let len = payload.len() as u32;
    let crc = crc32c_of(payload);
    file.write_all(&len.to_le_bytes())?;
    file.write_all(payload)?;
    file.write_all(&crc.to_le_bytes())?;
    Ok(())
}

#[cfg(windows)]
fn sync_directory(path: &Path) -> Result<()> {
    crate::windows_fs::sync_directory(path)
}

#[cfg(not(windows))]
fn sync_directory(path: &Path) -> Result<()> {
    let dir = OpenOptions::new().read(true).open(path)?;
    crate::sync_storage_metadata(&dir, path, true)?;
    Ok(())
}
