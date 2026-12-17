use super::*;

pub(in crate::runtime::gates) fn resolve_startup_incident_ledger_path(
    partition_dir: &Path,
    cert_paths: &[&Path],
) -> std::path::PathBuf {
    let run_dir = cert_paths.first().copied().unwrap_or(partition_dir);
    run_dir.join("ledger.log")
}

pub(in crate::runtime::gates) fn append_startup_transport_incidents(
    cert_paths: &[&Path],
    partition_keys: &[String],
    fallback_node_id: &str,
    transport_error: &DcqError,
) -> Result<()> {
    let detail = match transport_error {
        DcqError::FailClosed(reason) => {
            format!("startup_transport_degrade_closed_continue:{reason}")
        }
        DcqError::HardStop(reason) => format!("startup_transport_degrade_closed_continue:{reason}"),
        _ => "startup_transport_error".to_string(),
    };
    let run_dir = cert_paths.first().copied().unwrap_or(Path::new("."));
    let ledger_path = run_dir.join("ledger.log");

    if partition_keys.is_empty() {
        append_startup_transport_incident_entry(
            ledger_path.as_path(),
            fallback_node_id,
            "md.UNKNOWN.unknown",
            "mv2-00000000000000000000000000000000",
            "nv2-00000000000000000000000000000000",
            &detail,
        )?;
        return Ok(());
    }

    for partition_key in partition_keys {
        let parts: Vec<&str> = partition_key.split('/').collect();
        let node_id = parts.first().copied().unwrap_or(fallback_node_id);
        let subject = parts.get(2).copied().unwrap_or("md.UNKNOWN.unknown");
        let payload_lineage_id = parts
            .get(3)
            .copied()
            .unwrap_or("mv2-00000000000000000000000000000000");
        let normalization_profile_id = parts
            .get(4)
            .copied()
            .unwrap_or("nv2-00000000000000000000000000000000");
        append_startup_transport_incident_entry(
            ledger_path.as_path(),
            node_id,
            subject,
            payload_lineage_id,
            normalization_profile_id,
            &detail,
        )?;
    }
    Ok(())
}

pub(in crate::runtime::gates) fn append_startup_transport_incident_entry(
    ledger_path: &Path,
    node_id: &str,
    subject: &str,
    payload_lineage_id: &str,
    normalization_profile_id: &str,
    detail: &str,
) -> Result<()> {
    append_incident_ledger_entry(
        ledger_path,
        IncidentLedgerAppendInput {
            node_id,
            subject,
            payload_lineage_id,
            normalization_profile_id,
            segment_id: None,
            reason: IncidentLedgerReason::TransportCapabilityStartupMismatch,
            detail,
            expected_seq: None,
            observed_seq: None,
            recovery_state: IncidentRecoveryState::OperatorRequired,
            invalid_segment: false,
            related_ledger_id: None,
        },
    )?;
    Ok(())
}

#[cold]
#[inline(never)]
fn startup_recovery_incident_reason(recovery_error: &DcqError) -> (IncidentLedgerReason, bool) {
    let DcqError::HardStop(reason) = recovery_error else {
        return (IncidentLedgerReason::ValidationFailure, false);
    };
    let reason_lower = reason.to_ascii_lowercase();
    if reason_lower.contains("committed-byte read fault")
        || (reason_lower.contains("committed") && reason_lower.contains("read fault"))
    {
        return (IncidentLedgerReason::CommittedReadFault, false);
    }
    if reason_lower.contains("corrupt_committed")
        || reason_lower.contains("committed corruption")
        || reason_lower.contains("commitmarker")
        || reason_lower.contains("sealed segment tail")
        || (reason_lower.contains("committed") && reason_lower.contains("crc"))
    {
        return (IncidentLedgerReason::CommittedRegionCorruption, true);
    }
    (IncidentLedgerReason::ValidationFailure, false)
}

pub(in crate::runtime::gates) fn append_startup_recovery_incident(
    ledger_path: &Path,
    partition_dir: &Path,
    fallback_partition_key: Option<&str>,
    recovery_error: &DcqError,
) -> Result<()> {
    let parsed_key = partition_key_from_partition_dir(partition_dir).ok();
    let fallback_parts: Vec<&str> = fallback_partition_key
        .map(|value| value.split('/').collect())
        .unwrap_or_default();
    let node_id = parsed_key
        .as_ref()
        .map(|key| key.identity.node_id.as_str())
        .or_else(|| fallback_parts.first().copied())
        .unwrap_or("edge-unknown");
    let subject = parsed_key
        .as_ref()
        .map(|key| key.identity.subject.as_str())
        .or_else(|| fallback_parts.get(2).copied())
        .unwrap_or("md.UNKNOWN.unknown");
    let payload_lineage_id = parsed_key
        .as_ref()
        .map(|key| key.identity.payload_lineage_id.as_str())
        .or_else(|| fallback_parts.get(3).copied())
        .unwrap_or("mv2-00000000000000000000000000000000");
    let normalization_profile_id = parsed_key
        .as_ref()
        .map(|key| key.identity.normalization_profile_id.as_str())
        .or_else(|| fallback_parts.get(4).copied())
        .unwrap_or("nv2-00000000000000000000000000000000");
    let detail = match recovery_error {
        DcqError::FailClosed(reason) => {
            format!("startup_recovery_isolate_scope_hard_stop:{reason}")
        }
        DcqError::HardStop(reason) => format!("startup_recovery_hard_stop:{reason}"),
        _ => "startup_recovery_error".to_string(),
    };
    let (reason, invalid_segment) = startup_recovery_incident_reason(recovery_error);

    append_incident_ledger_entry(
        ledger_path,
        IncidentLedgerAppendInput {
            node_id,
            subject,
            payload_lineage_id,
            normalization_profile_id,
            segment_id: None,
            reason,
            detail: &detail,
            expected_seq: None,
            observed_seq: None,
            recovery_state: IncidentRecoveryState::OperatorRequired,
            invalid_segment,
            related_ledger_id: None,
        },
    )?;
    Ok(())
}

pub(in crate::runtime::gates) fn append_startup_writer_lock_incident(
    ledger_path: &Path,
    partition_dir: &Path,
    fallback_partition_key: Option<&str>,
    lock_error: &DcqError,
) -> Result<()> {
    let parsed_key = partition_key_from_partition_dir(partition_dir).ok();
    let fallback_parts: Vec<&str> = fallback_partition_key
        .map(|value| value.split('/').collect())
        .unwrap_or_default();
    let node_id = parsed_key
        .as_ref()
        .map(|key| key.identity.node_id.as_str())
        .or_else(|| fallback_parts.first().copied())
        .unwrap_or("edge-unknown");
    let subject = parsed_key
        .as_ref()
        .map(|key| key.identity.subject.as_str())
        .or_else(|| fallback_parts.get(2).copied())
        .unwrap_or("md.UNKNOWN.unknown");
    let payload_lineage_id = parsed_key
        .as_ref()
        .map(|key| key.identity.payload_lineage_id.as_str())
        .or_else(|| fallback_parts.get(3).copied())
        .unwrap_or("mv2-00000000000000000000000000000000");
    let normalization_profile_id = parsed_key
        .as_ref()
        .map(|key| key.identity.normalization_profile_id.as_str())
        .or_else(|| fallback_parts.get(4).copied())
        .unwrap_or("nv2-00000000000000000000000000000000");
    let detail = format!("startup_writer_lock_conflict:{lock_error}");

    append_incident_ledger_entry(
        ledger_path,
        IncidentLedgerAppendInput {
            node_id,
            subject,
            payload_lineage_id,
            normalization_profile_id,
            segment_id: None,
            reason: IncidentLedgerReason::WriterLockConflict,
            detail: &detail,
            expected_seq: None,
            observed_seq: None,
            recovery_state: IncidentRecoveryState::OperatorRequired,
            invalid_segment: false,
            related_ledger_id: None,
        },
    )?;
    Ok(())
}

pub(in crate::runtime::gates) fn append_startup_recovery_audit_incident(
    ledger_path: &Path,
    partition_dir: &Path,
    fallback_partition_key: Option<&str>,
    hint_conflicts_total: u64,
    degraded_hints_total: u64,
) -> Result<()> {
    let parsed_key = partition_key_from_partition_dir(partition_dir).ok();
    let fallback_parts: Vec<&str> = fallback_partition_key
        .map(|value| value.split('/').collect())
        .unwrap_or_default();
    let node_id = parsed_key
        .as_ref()
        .map(|key| key.identity.node_id.as_str())
        .or_else(|| fallback_parts.first().copied())
        .unwrap_or("edge-unknown");
    let subject = parsed_key
        .as_ref()
        .map(|key| key.identity.subject.as_str())
        .or_else(|| fallback_parts.get(2).copied())
        .unwrap_or("md.UNKNOWN.unknown");
    let payload_lineage_id = parsed_key
        .as_ref()
        .map(|key| key.identity.payload_lineage_id.as_str())
        .or_else(|| fallback_parts.get(3).copied())
        .unwrap_or("mv2-00000000000000000000000000000000");
    let normalization_profile_id = parsed_key
        .as_ref()
        .map(|key| key.identity.normalization_profile_id.as_str())
        .or_else(|| fallback_parts.get(4).copied())
        .unwrap_or("nv2-00000000000000000000000000000000");
    let detail = format!(
        "startup_recovery_audit:hint_conflicts_total={hint_conflicts_total};degraded_hints_total={degraded_hints_total}"
    );

    append_incident_ledger_entry(
        ledger_path,
        IncidentLedgerAppendInput {
            node_id,
            subject,
            payload_lineage_id,
            normalization_profile_id,
            segment_id: None,
            reason: IncidentLedgerReason::RecoveryHintAudit,
            detail: &detail,
            expected_seq: None,
            observed_seq: None,
            recovery_state: IncidentRecoveryState::OperatorRequired,
            invalid_segment: false,
            related_ledger_id: None,
        },
    )?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn startup_recovery_incident_reason_classifies_committed_faults_expected() {
        assert_eq!(
            startup_recovery_incident_reason(&DcqError::HardStop(
                "committed-byte read fault treated as CORRUPT_COMMITTED",
            )),
            (IncidentLedgerReason::CommittedReadFault, false)
        );
        assert_eq!(
            startup_recovery_incident_reason(&DcqError::HardStop(
                "sealed segment tail failure treated as committed corruption",
            )),
            (IncidentLedgerReason::CommittedRegionCorruption, true)
        );
        assert_eq!(
            startup_recovery_incident_reason(&DcqError::HardStop("runtime scrub backlog timeout")),
            (IncidentLedgerReason::ValidationFailure, false)
        );
    }
}
