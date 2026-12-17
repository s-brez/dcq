//! Retained incident evidence which binds a stopped market raw writer.

use crate::barrier::{read_incident_ledger_frame, IncidentLedgerReason, IncidentRecoveryState};
use crate::{DcqError, Result};
use sha2::{Digest, Sha256};
use std::fs::{File, OpenOptions};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::Path;

/// Exact incident detail written when a market raw writer stops before serving.
pub const MARKET_RAW_QUEUE_STOP: &str = "raw_queue_start_deadline_writer_stopped";

/// Retained lineage which must match both members of a market raw stop pair.
#[derive(Clone, Copy, Debug)]
pub struct MarketRawStopLineage<'a> {
    /// Capture node identifier.
    pub node_id: &'a str,
    /// Market-data subject.
    pub subject: &'a str,
    /// Payload lineage identifier.
    pub payload_lineage_id: &'a str,
    /// Normalization profile identifier.
    pub normalization_profile_id: &'a str,
}

/// Build the route-ledger reference for the exact stored raw incident payload.
pub fn market_raw_stop_reference(payload: &[u8]) -> String {
    let digest = Sha256::digest(payload);
    const LOWER_HEX: &[u8; 16] = b"0123456789abcdef";
    let encoded: String = digest
        .iter()
        .flat_map(|byte| {
            [
                char::from(LOWER_HEX[usize::from(*byte >> 4)]),
                char::from(LOWER_HEX[usize::from(*byte & 0x0f)]),
            ]
        })
        .collect();
    format!("{MARKET_RAW_QUEUE_STOP}:{encoded}")
}

struct MarketRawStopPrefix {
    detail: String,
    reference: String,
    prefix_digest: [u8; 32],
}

fn verify_regular_path_ancestors(path: &Path) -> Result<bool> {
    let parent = path.parent().ok_or(DcqError::HardStop(
        "market raw incident ledger has no parent",
    ))?;
    let mut all_present = true;
    for ancestor in parent.ancestors() {
        let metadata = match std::fs::symlink_metadata(ancestor) {
            Ok(metadata) => metadata,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                all_present = false;
                continue;
            }
            Err(error) => return Err(error.into()),
        };
        if !metadata.is_dir() || metadata.file_type().is_symlink() {
            return Err(DcqError::HardStop(
                "market raw incident ledger has a redirected parent",
            ));
        }
    }
    Ok(all_present)
}

fn open_incident_ledger(path: &Path) -> Result<Option<(File, u64)>> {
    if !verify_regular_path_ancestors(path)? {
        return Ok(None);
    }
    let mut options = OpenOptions::new();
    options
        .read(true)
        .custom_flags(nix::libc::O_NOFOLLOW | nix::libc::O_NONBLOCK);
    let file = match options.open(path) {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error.into()),
    };
    let metadata = file.metadata()?;
    if !metadata.is_file() || metadata.nlink() != 1 {
        return Err(DcqError::HardStop(
            "market raw incident ledger is not an unaliased regular file",
        ));
    }
    Ok(Some((file, metadata.len())))
}

fn latest_market_raw_stop(
    limit: Option<(std::time::Instant, u64)>,
    path: &Path,
    lineage: MarketRawStopLineage<'_>,
) -> Result<Option<MarketRawStopPrefix>> {
    use std::io::Seek as _;

    let Some((mut reader, extent)) = open_incident_ledger(path)? else {
        return Ok(None);
    };
    if limit.is_some_and(|(_, max)| extent > max) {
        return Err(DcqError::HardStop(
            "raw stop ledger exceeds inspection extent",
        ));
    }
    let mut frame = Vec::new();
    let mut prefix_hash = Sha256::new();
    let mut offset = 0_u64;
    let mut ordinal = 0_u64;
    let mut latest = None;
    while offset < extent {
        if limit.is_some_and(|(until, _)| std::time::Instant::now() >= until) {
            return Err(DcqError::HardStop("raw stop inspection expired"));
        }
        let row = read_incident_ledger_frame(&mut reader, extent - offset, ordinal, &mut frame)?;
        let frame_bytes = u64::try_from(frame.len())
            .map_err(|_| DcqError::HardStop("market raw incident frame length overflow"))?;
        if frame_bytes == 0 || frame_bytes > extent - offset {
            return Err(DcqError::HardStop(
                "market raw incident frame exceeded retained extent",
            ));
        }
        offset += frame_bytes;
        ordinal = ordinal
            .checked_add(1)
            .ok_or(DcqError::HardStop("market raw incident ordinal overflow"))?;
        prefix_hash.update(&frame);
        if row.detail.starts_with(MARKET_RAW_QUEUE_STOP) {
            if row.reason != IncidentLedgerReason::ValidationFailure
                || row.recovery_state != IncidentRecoveryState::OperatorRequired
                || row.node_id != lineage.node_id
                || row.subject != lineage.subject
                || row.payload_lineage_id != lineage.payload_lineage_id
                || row.normalization_profile_id != lineage.normalization_profile_id
            {
                return Err(DcqError::HardStop(
                    "market raw queue stop differs from retained partition lineage",
                ));
            }
            let payload = frame
                .get(4..frame.len().saturating_sub(4))
                .ok_or(DcqError::HardStop(
                    "market raw incident frame lacks payload",
                ))?;
            latest = Some(MarketRawStopPrefix {
                detail: row.detail,
                reference: market_raw_stop_reference(payload),
                prefix_digest: prefix_hash.clone().finalize().into(),
            });
        }
    }
    if offset != extent || reader.metadata()?.len() != extent {
        return Err(DcqError::HardStop(
            "market raw incident ledger changed during prefix inspection",
        ));
    }
    // Keep the descriptor position check explicit: the bounded reader must have
    // consumed exactly the extent whose bytes contributed to the digest.
    if reader.stream_position()? != extent {
        return Err(DcqError::HardStop(
            "market raw incident reader did not consume its retained extent",
        ));
    }
    Ok(latest)
}

/// Read and bind the latest exact raw-partition and route-ledger stop prefixes.
///
/// Missing evidence on both paths means that no prior stop exists. A stop on
/// only one path, a lineage mismatch, or a route reference which does not bind
/// the selected raw payload fails closed.
pub fn retained_market_raw_stop_pair(
    raw_partition: &Path,
    route_incident_ledger: &Path,
    lineage: MarketRawStopLineage<'_>,
) -> Result<Option<[u8; 32]>> {
    read_stop_pair(raw_partition, route_incident_ledger, lineage, None)
}

/// Apply the caller's finite extent and elapsed time bounds to both ledgers.
pub fn retained_market_raw_stop_pair_until(
    raw_partition: &Path,
    route_incident_ledger: &Path,
    lineage: MarketRawStopLineage<'_>,
    until: std::time::Instant,
    maximum_bytes: u64,
) -> Result<Option<[u8; 32]>> {
    let result = read_stop_pair(
        raw_partition,
        route_incident_ledger,
        lineage,
        Some((until, maximum_bytes)),
    )?;
    if std::time::Instant::now() >= until {
        return Err(DcqError::HardStop("raw stop inspection expired"));
    }
    Ok(result)
}

fn read_stop_pair(
    raw_partition: &Path,
    route_incident_ledger: &Path,
    lineage: MarketRawStopLineage<'_>,
    limit: Option<(std::time::Instant, u64)>,
) -> Result<Option<[u8; 32]>> {
    let raw = latest_market_raw_stop(limit, &raw_partition.join("ledger.log"), lineage)?;
    let route = latest_market_raw_stop(limit, route_incident_ledger, lineage)?;
    let (raw, route) = match (raw, route) {
        (None, None) => return Ok(None),
        (Some(raw), Some(route)) => (raw, route),
        _ => {
            return Err(DcqError::HardStop(
                "market raw writer stop is incomplete across retained roots",
            ));
        }
    };
    if raw.detail != MARKET_RAW_QUEUE_STOP || route.detail != raw.reference {
        return Err(DcqError::HardStop(
            "market route incident differs from selected raw stop",
        ));
    }
    Ok(Some(
        Sha256::new()
            .chain_update(raw.prefix_digest)
            .chain_update(route.prefix_digest)
            .finalize()
            .into(),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{append_incident_ledger_entry, read_ledger_entries, IncidentLedgerAppendInput};

    const LINEAGE: MarketRawStopLineage<'static> = MarketRawStopLineage {
        node_id: "edge-test",
        subject: "md.EXAMPLE.market",
        payload_lineage_id: "payload-test-v1",
        normalization_profile_id: "norm-test-v1",
    };

    fn append(path: &Path, detail: &str) {
        append_incident_ledger_entry(
            path,
            IncidentLedgerAppendInput {
                node_id: LINEAGE.node_id,
                subject: LINEAGE.subject,
                payload_lineage_id: LINEAGE.payload_lineage_id,
                normalization_profile_id: LINEAGE.normalization_profile_id,
                segment_id: None,
                reason: IncidentLedgerReason::ValidationFailure,
                detail,
                expected_seq: None,
                observed_seq: None,
                recovery_state: IncidentRecoveryState::OperatorRequired,
                invalid_segment: false,
                related_ledger_id: None,
            },
        )
        .unwrap();
    }

    fn append_pair(raw_partition: &Path, route_ledger: &Path) {
        let raw_ledger = raw_partition.join("ledger.log");
        append(&raw_ledger, MARKET_RAW_QUEUE_STOP);
        let payload = read_ledger_entries(&raw_ledger).unwrap().pop().unwrap();
        append(route_ledger, &market_raw_stop_reference(&payload));
    }

    #[test]
    fn retained_pair_binds_exact_prefixes_and_changes_after_an_append() {
        let root = tempfile::tempdir().unwrap();
        let raw_partition = root.path().join("raw");
        std::fs::create_dir(&raw_partition).unwrap();
        let route_ledger = root.path().join("route.log");
        assert_eq!(
            retained_market_raw_stop_pair(&raw_partition, &route_ledger, LINEAGE).unwrap(),
            None
        );
        append_pair(&raw_partition, &route_ledger);
        let now = std::time::Instant::now();
        assert!(retained_market_raw_stop_pair_until(
            &raw_partition,
            &route_ledger,
            LINEAGE,
            now,
            1 << 20
        )
        .is_err());
        assert!(retained_market_raw_stop_pair_until(
            &raw_partition,
            &route_ledger,
            LINEAGE,
            now + std::time::Duration::from_secs(2),
            1
        )
        .is_err());
        let first = retained_market_raw_stop_pair(&raw_partition, &route_ledger, LINEAGE)
            .unwrap()
            .unwrap();
        append_pair(&raw_partition, &route_ledger);
        let second = retained_market_raw_stop_pair(&raw_partition, &route_ledger, LINEAGE)
            .unwrap()
            .unwrap();
        assert_ne!(first, second);
    }

    #[test]
    fn retained_pair_treats_missing_unredirected_parents_as_no_stop() {
        let root = tempfile::tempdir().unwrap();
        let raw_partition = root.path().join("missing/raw");
        let route_ledger = root.path().join("missing/route/incident-ledger.log");
        assert_eq!(
            retained_market_raw_stop_pair(&raw_partition, &route_ledger, LINEAGE).unwrap(),
            None
        );

        use std::os::unix::fs::symlink;
        let redirected = root.path().join("redirected");
        symlink(root.path(), &redirected).unwrap();
        assert!(retained_market_raw_stop_pair(
            &redirected.join("absent-raw"),
            &redirected.join("absent-route/incident-ledger.log"),
            LINEAGE,
        )
        .is_err());
    }

    #[test]
    fn retained_pair_rejects_incomplete_or_unbound_evidence() {
        let root = tempfile::tempdir().unwrap();
        let raw_partition = root.path().join("raw");
        std::fs::create_dir(&raw_partition).unwrap();
        let route_ledger = root.path().join("route.log");
        append(&raw_partition.join("ledger.log"), MARKET_RAW_QUEUE_STOP);
        assert!(retained_market_raw_stop_pair(&raw_partition, &route_ledger, LINEAGE).is_err());
        append(
            &route_ledger,
            "raw_queue_start_deadline_writer_stopped:wrong",
        );
        assert!(retained_market_raw_stop_pair(&raw_partition, &route_ledger, LINEAGE).is_err());
    }

    #[test]
    fn retained_pair_rejects_aliased_ledgers() {
        use std::os::unix::fs::symlink;

        let root = tempfile::tempdir().unwrap();
        let raw_partition = root.path().join("raw");
        std::fs::create_dir(&raw_partition).unwrap();
        let route_ledger = root.path().join("route.log");
        append_pair(&raw_partition, &route_ledger);
        std::fs::hard_link(&route_ledger, root.path().join("route-alias.log")).unwrap();
        assert!(retained_market_raw_stop_pair(&raw_partition, &route_ledger, LINEAGE).is_err());

        let redirected_parent = root.path().join("redirected");
        symlink(root.path(), &redirected_parent).unwrap();
        assert!(retained_market_raw_stop_pair(
            &redirected_parent.join("raw"),
            &redirected_parent.join("route.log"),
            LINEAGE,
        )
        .is_err());
    }
}
