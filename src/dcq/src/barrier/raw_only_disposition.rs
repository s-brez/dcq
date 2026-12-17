//! Bind a completed raw-only disposition to its original incident and candidate checkpoint.
use std::fmt;

use crate::{IncidentLedgerReason, IncidentLedgerRecord, IncidentRecoveryState, DCQ_U64_UNDEF};

const DETAIL_PREFIX: &str = "retained_raw_only_quarantine sha256=";
/// Prefix for the operation-bound intent persisted before either recovery writer opens.
pub const RAW_ONLY_QUARANTINE_PLAN_PREFIX: &str = "retained_raw_only_quarantine_planned sha256=";
/// A link to the held recovery custody record while either retained lane is incomplete.
pub const HELD_RAW_DISPOSITION_PENDING_FILE: &str = "held-raw-disposition.pending";
const ORIGINAL_PREFIX: &str = "terminal_pre_revocation_raw_only";

/// Audit digest for the immutable retained quarantine opened by the recovery owner.
pub struct RawOnlyDispositionDetail<'a>(&'a str);

impl<'a> RawOnlyDispositionDetail<'a> {
    /// Return a disposition detail only for a well-formed quarantine digest.
    pub fn new(digest: &'a str) -> Option<Self> {
        (digest.len() == 64
            && digest
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte)))
        .then_some(Self(digest))
    }
}

impl fmt::Display for RawOnlyDispositionDetail<'_> {
    fn fmt(&self, writer: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(writer, "{DETAIL_PREFIX}{}", self.0)
    }
}

/// Match the old terminal incident to the completed recovery in the same lineage.
///
/// The caller supplies the raw-terminal frontier from the ordinary candidate reader.
/// A resolution journal entry cannot stand in for that durable frontier.
pub fn raw_only_disposition_resolves(
    original: &IncidentLedgerRecord,
    resolution: &IncidentLedgerRecord,
    durable_raw_terminal: u64,
) -> bool {
    let Some((begin, end)) = resolution.expected_seq.zip(resolution.observed_seq) else {
        return false;
    };
    original.reason == IncidentLedgerReason::ValidationFailure
        && original.recovery_state == IncidentRecoveryState::OperatorRequired
        && original.related_ledger_id.is_none()
        && !original.invalid_segment
        && original.detail.split_ascii_whitespace().next() == Some(ORIGINAL_PREFIX)
        && original.observed_seq == Some(begin)
        && original
            .expected_seq
            .is_some_and(|original_terminal| original_terminal <= begin)
        && resolution.reason == IncidentLedgerReason::ValidationFailure
        && resolution.recovery_state == IncidentRecoveryState::Recovered
        && resolution.related_ledger_id == Some(original.ledger_id)
        && resolution.ledger_id > original.ledger_id
        && resolution.node_id == original.node_id
        && resolution.subject == original.subject
        && resolution.payload_lineage_id == original.payload_lineage_id
        && resolution.normalization_profile_id == original.normalization_profile_id
        && !resolution.invalid_segment
        && resolution.segment_id != DCQ_U64_UNDEF
        && begin < end
        && end <= durable_raw_terminal
        && resolution
            .detail
            .strip_prefix(DETAIL_PREFIX)
            .and_then(RawOnlyDispositionDetail::new)
            .is_some()
}

/// Return the sealed source interval from an outstanding quarantine intent.
pub fn raw_only_planned_range(record: &IncidentLedgerRecord) -> Option<(u64, u64)> {
    let (begin, end) = record.expected_seq.zip(record.observed_seq)?;
    record
        .detail
        .strip_prefix(RAW_ONLY_QUARANTINE_PLAN_PREFIX)
        .and_then(RawOnlyDispositionDetail::new)?;
    (record.reason == IncidentLedgerReason::ValidationFailure
        && record.recovery_state == IncidentRecoveryState::OperatorRequired
        && !record.invalid_segment
        && record.related_ledger_id.is_none()
        && record.segment_id == DCQ_U64_UNDEF
        && begin < end)
        .then_some((begin, end))
}
