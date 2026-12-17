use super::*;

/// Validate lane mode, queue kind, and one-queue-per-partition mapping.
pub fn validate_ingest_binding(
    mode: IngestLaneMode,
    queue_kind: IngestQueueKind,
    partition_keys: &[String],
) -> Result<()> {
    if mode == IngestLaneMode::NoBp {
        validate_fastqueue_dependency_contract()?;
    }
    validate_ingest_adapter_contract(mode, queue_kind)?;
    validate_single_queue_per_partition(partition_keys)?;
    Ok(())
}

/// Validate the linked FastQueue dependency contract required by DCQ `no_bp`.
///
/// DCQ `ingest_lane_mode=no_bp` assumes FastQueue overwrite-permitted semantics
/// so producer writes remain safe under overwrite races (per fastqueue-rs spec).
pub fn validate_fastqueue_dependency_contract() -> Result<()> {
    validate_fastqueue_dependency_backend(copy_backend_kind())
}

pub(crate) fn validate_fastqueue_dependency_backend(copy_backend: CopyBackendKind) -> Result<()> {
    if copy_backend != CopyBackendKind::OverwritePermitted {
        return Err(DcqError::FailClosed(
            "dcq no_bp ingest requires fastqueue overwrite_permitted backend",
        ));
    }
    Ok(())
}

/// Validate ingest binding and acquire per-partition single-writer locks.
pub fn validate_ingest_binding_with_partition_locks(
    mode: IngestLaneMode,
    queue_kind: IngestQueueKind,
    partition_keys: &[String],
    partition_dirs: &[&Path],
) -> Result<Vec<PartitionWriterLock>> {
    validate_ingest_binding(mode, queue_kind, partition_keys)?;
    if partition_dirs.len() != partition_keys.len() {
        return Err(DcqError::InvalidFormat(
            "partition_dirs",
            "must have one directory per partition key",
        ));
    }
    let mut guards = Vec::with_capacity(partition_dirs.len());
    for partition_dir in partition_dirs {
        guards.push(PartitionWriterLock::acquire(partition_dir)?);
    }
    Ok(guards)
}
