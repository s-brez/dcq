use super::*;

/// Maximum quarantine diagnostic bytes per record.
pub const QUAR_DIAG_MAX_BYTES: u32 = 512;

/// Build one valid quarantine payload with the mandatory diagnostic header.
pub fn encode_quarantine_payload(
    record_kind: RecordKind,
    frame_or_raw: &[u8],
    diag_code: QuarantineDiagCode,
    diag_stage: QuarantineDiagStage,
    source_group_id: u64,
) -> Result<Vec<u8>> {
    validate_tier_record_kind(DcqKind::Quarantine, record_kind)?;
    let frame_or_raw_len_bytes = u32::try_from(frame_or_raw.len())
        .map_err(|_| DcqError::HardStop("quarantine frame length exceeds u32"))?;
    let diag_len_bytes = DIAG_HEADER_BYTES as u32;
    validate_quarantine_diag(
        QuarantineDiag {
            diag_code,
            diag_stage,
            frame_or_raw_len_bytes,
            diag_len_bytes,
        },
        record_kind,
        QUAR_DIAG_MAX_BYTES,
        u32::MAX,
        u32::MAX,
    )?;

    let mut diag_header = [0u8; DIAG_HEADER_BYTES];
    diag_header[0..4].copy_from_slice(&QUAR_DIAG_MAGIC.to_le_bytes());
    diag_header[4..6].copy_from_slice(&QUAR_DIAG_VERSION.to_le_bytes());
    diag_header[6..8].copy_from_slice(&QUAR_DIAG_HEADER_LEN.to_le_bytes());
    diag_header[8..12].copy_from_slice(&(diag_code as u32).to_le_bytes());
    diag_header[12..16].copy_from_slice(&(diag_stage as u32).to_le_bytes());
    diag_header[16..24].copy_from_slice(&source_group_id.to_le_bytes());
    diag_header[24..32].copy_from_slice(&0u64.to_le_bytes());

    let mut payload = Vec::with_capacity(
        QUAR_PREFIX_BYTES
            .saturating_add(frame_or_raw.len())
            .saturating_add(DIAG_HEADER_BYTES),
    );
    payload.extend_from_slice(&frame_or_raw_len_bytes.to_le_bytes());
    payload.extend_from_slice(&diag_len_bytes.to_le_bytes());
    payload.extend_from_slice(frame_or_raw);
    payload.extend_from_slice(&diag_header);
    Ok(payload)
}

pub(super) fn validate_quarantine_record_payload_parts(
    record_kind: RecordKind,
    payload: &[u8],
    _group_id: u64,
    limits: AppendLimits,
) -> Result<()> {
    if !matches!(record_kind, RecordKind::QuarRaw | RecordKind::QuarDbn) {
        return Ok(());
    }
    if payload.len() < QUAR_PREFIX_BYTES {
        return Err(DcqError::HardStop(
            "quarantine payload shorter than framing prefix",
        ));
    }
    let frame_or_raw_len_bytes = u32::from_le_bytes(
        payload[0..4]
            .try_into()
            .expect("quarantine frame len prefix"),
    );
    let diag_len_bytes = u32::from_le_bytes(
        payload[4..8]
            .try_into()
            .expect("quarantine diag len prefix"),
    );
    let expected_record_len = (QUAR_PREFIX_BYTES as u64)
        .saturating_add(frame_or_raw_len_bytes as u64)
        .saturating_add(diag_len_bytes as u64);
    if expected_record_len != payload.len() as u64 {
        return Err(DcqError::HardStop(
            "quarantine payload length does not match framing prefix",
        ));
    }
    let diag_start = QUAR_PREFIX_BYTES + frame_or_raw_len_bytes as usize;
    let diag_end = diag_start + diag_len_bytes as usize;
    let diag_bytes = &payload[diag_start..diag_end];
    validate_quarantine_diag_header(diag_bytes)?;
    validate_quarantine_diag(
        QuarantineDiag {
            diag_code: QuarantineDiagCode::FrameMalformed,
            diag_stage: QuarantineDiagStage::Ingest,
            frame_or_raw_len_bytes,
            diag_len_bytes,
        },
        record_kind,
        QUAR_DIAG_MAX_BYTES,
        limits.max_record_bytes,
        limits.max_raw_record_bytes,
    )
}

fn validate_quarantine_diag_header(diag_bytes: &[u8]) -> Result<()> {
    if diag_bytes.len() < DIAG_HEADER_BYTES {
        return Err(DcqError::HardStop(
            "quarantine diagnostics missing mandatory header",
        ));
    }
    let diag_magic = u32::from_le_bytes(
        diag_bytes[0..4]
            .try_into()
            .expect("quarantine diagnostics header magic"),
    );
    if diag_magic != QUAR_DIAG_MAGIC {
        return Err(DcqError::HardStop(
            "quarantine diagnostics header magic invalid",
        ));
    }
    let diag_version = u16::from_le_bytes(
        diag_bytes[4..6]
            .try_into()
            .expect("quarantine diagnostics header version"),
    );
    if diag_version != QUAR_DIAG_VERSION {
        return Err(DcqError::HardStop(
            "quarantine diagnostics header version invalid",
        ));
    }
    let diag_header_len = u16::from_le_bytes(
        diag_bytes[6..8]
            .try_into()
            .expect("quarantine diagnostics header len"),
    );
    if diag_header_len != QUAR_DIAG_HEADER_LEN {
        return Err(DcqError::HardStop(
            "quarantine diagnostics header length invalid",
        ));
    }
    let aux1 = u64::from_le_bytes(
        diag_bytes[24..32]
            .try_into()
            .expect("quarantine diagnostics header aux1"),
    );
    if aux1 != 0 {
        return Err(DcqError::HardStop(
            "quarantine diagnostics aux1 must be zero",
        ));
    }
    Ok(())
}
