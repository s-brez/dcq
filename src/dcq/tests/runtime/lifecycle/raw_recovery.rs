use super::*;
use dcq::{
    mark_validated_sealed_segment_pruned, publish_sealed_segment, read_segment_header,
    recover_segment, recovered_runtime_durability_state, PublishSealedSegmentInput,
    RawCapturePayloadBatch, ReplayAdmissionMetadata, ReplayAdmitRange,
};

// Tiny prefixes isolate the exact sequence on each side of a crash or roll.
fn segment(
    root: &Path,
    kind: DcqKind,
    file: u64,
    generation: u16,
    created: u64,
) -> dcq::Result<PathBuf> {
    let identity = sample_identity();
    let dir = root
        .join(&identity.node_id)
        .join(kind.as_str())
        .join(&identity.subject)
        .join(&identity.payload_lineage_id)
        .join(&identity.normalization_profile_id);
    Ok(prepare_new_segment(&dir, kind, file, generation, created, 2 << 20, identity)?.path)
}

fn writer(path: &Path, state: RuntimeDurabilityState) -> dcq::Result<RuntimeDurabilityAppender> {
    RuntimeDurabilityAppender::new(
        path,
        runtime_append_limits(),
        BarrierBackend::Syscall,
        state,
    )
}

#[test]
fn raw_batch_extent_is_observed_once_through_commit_and_successor() -> dcq::Result<()> {
    struct Batch(std::cell::Cell<Option<usize>>);
    impl RawCapturePayloadBatch for Batch {
        fn raw_capture_payload_count(&self) -> usize {
            self.0.take().expect("count must be read only once")
        }
        fn raw_capture_payload(&self, index: usize) -> &[u8] {
            [b"a", b"b", b"c"][index]
        }
    }

    for count in [1, 3] {
        let tmp = tempfile::tempdir()?;
        let path = segment(tmp.path(), DcqKind::Raw, 1, 0, 1)?;
        let mut raw = writer(&path, Default::default())?;
        let batch = Batch(Some(count).into());
        let first = raw.submit_raw_payload_batch_async(&batch)?;
        let end = count as u64;
        assert_eq!(u64::from(first.block_proof.record_count), end);
        let ack = raw.wait_for_commit_group(first.group_id)?;
        assert_eq!(ack.raw_disposition_seq_next, end);
        assert_eq!(recover_segment(&path)?.raw_record_range, Some(0..end));
        let before = raw.state();
        assert!(raw
            .submit_raw_payload_batch_async(&Batch(Some(0).into()))
            .is_err());
        #[cfg(target_pointer_width = "64")]
        assert!(matches!(
            raw.submit_raw_payload_batch_async(&Batch(Some(usize::MAX).into())),
            Err(DcqError::HardStop("block record_count exceeds u32"))
        ));
        assert_eq!(raw.state(), before);
        let next = raw.submit_raw_payload_async(b"next")?;
        assert_eq!(next.block_proof.record_seq_start, end);
        raw.wait_for_commit_group(next.group_id)?;
        drop(raw);
        let recovered = recover_segment(&path)?;
        assert_eq!(recovered.raw_record_range, Some(0..end + 1));
        let mut tailer = dcq::TailerCommitted::new(&path);
        for expected in [
            &[b"a".as_slice(), b"b", b"c"][..count],
            &[b"next".as_slice()][..],
        ] {
            let block = tailer
                .next_committed_block(recovered.committed_end_bytes)?
                .unwrap();
            let (header, records) = block.split_at(dcq::BLOCK_HEADER_BYTES);
            let header = dcq::BlockHeader::from_bytes(header.try_into().unwrap())?;
            let region = dcq::parse_dcs_record_region(
                &records[..header.records_bytes as usize],
                header.record_kind,
                header.tail_pad_bytes,
            )?;
            assert_eq!(region.payloads, expected);
        }
        assert!(tailer
            .next_committed_block(recovered.committed_end_bytes)?
            .is_none());
    }
    Ok(())
}

#[test]
fn raw_recovery_checks_recycled_generations_in_creation_order() -> dcq::Result<()> {
    for (next, created, valid) in [
        (11, 2, true),
        (10, 2, false),
        (12, 2, false),
        (11, 1, false),
    ] {
        let tmp = tempfile::tempdir()?;
        let older = segment(tmp.path(), DcqKind::Raw, 2, 0, 1)?;
        let newer = segment(tmp.path(), DcqKind::Raw, 1, 1, created)?;
        for (path, start, group) in [(&older, 10, 4), (&newer, next, 5)] {
            writer(
                path,
                RuntimeDurabilityState {
                    raw_disposition_seq_next: start,
                    next_group_id: group,
                    ..Default::default()
                },
            )?
            .commit_raw_payload(b"record")?;
        }
        let result = recover_partition(older.parent().unwrap(), Default::default());
        if valid {
            let segments = result?;
            assert_eq!(segments[0].segment_path, newer);
            assert_eq!(segments[1].segment_path, older);
        } else {
            assert!(matches!(
                result,
                Err(DcqError::HardStop(
                    "raw recovery requires unambiguous contiguous generations"
                ))
            ));
        }
    }
    Ok(())
}

#[test]
fn raw_roll_uses_scanned_end_and_prune_requires_matching_retained_evidence() -> dcq::Result<()> {
    use std::io::{Seek, SeekFrom, Write};

    for checkpoint in [0, 5, 6, 7] {
        let tmp = tempfile::tempdir()?;
        let path = segment(tmp.path(), DcqKind::Raw, 1, 0, 1)?;
        writer(
            &path,
            RuntimeDurabilityState {
                raw_disposition_seq_next: 5,
                ..Default::default()
            },
        )?
        .commit_raw_payload(b"first")?;
        let mut marker = dcq::newest_parseable_commit_marker(&path)?.unwrap();
        let mut entries = decode_checkpoint_snapshot(&marker.checkpoint_snapshot)?;
        entries
            .iter_mut()
            .find(|entry| entry.tailer_id == TAILER_ID_RAW_TERMINAL)
            .unwrap()
            .payload = encode_raw_terminal_checkpoint_payload(checkpoint).to_vec();
        marker.checkpoint_snapshot = encode_checkpoint_snapshot(&entries)?;
        let mut file = OpenOptions::new().write(true).open(&path)?;
        let offset =
            dcq::SEGMENT_HEADER_BYTES + dcq::COMMIT_MARKER_SLOT_BYTES * marker.slot_index();
        file.seek(SeekFrom::Start(offset as u64))?;
        file.write_all(&marker.to_bytes()?)?;
        file.sync_all()?;
        drop(file);
        publish_sealed_segment(PublishSealedSegmentInput {
            path: &path,
            current_header: &read_segment_header(&path)?,
            committed_end_bytes: marker.committed_end_bytes,
            record_count: 1,
            data_record_count: 0,
            candidate_seq_max: DCQ_U64_UNDEF,
            has_in_flight_commits: false,
        })?;
        let recovered = recover_segment(&path)?;
        assert_eq!(recovered.raw_record_range, Some(5..6));
        assert_eq!(
            recovered.audit_trace.hint_reject_reason.is_some(),
            checkpoint > 6
        );
        // Only an exact proof can skip this segment. Otherwise use its live bytes.
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        let entry = dcq::scan_raw_recovery_segments_until(path.parent().unwrap(), deadline)?
            .pop()
            .unwrap();
        let mut replay = dcq::RawReplayInspection::new(entry, Default::default(), 6);
        match replay.step(deadline.into())? {
            dcq::RawReplayStep::BeforeGap => assert_eq!(checkpoint, 6),
            dcq::RawReplayStep::Inspected(segment) => {
                assert_ne!(checkpoint, 6);
                assert_eq!(segment.result.raw_record_range, Some(5..6));
            }
            dcq::RawReplayStep::Pending => panic!("one block fits in a single step"),
        }
        let next = segment(tmp.path(), DcqKind::Raw, 2, 0, 2)?;
        writer(&next, recovered_runtime_durability_state(&recovered)?)?
            .commit_raw_payload(b"next")?;
        assert_eq!(recover_segment(&next)?.raw_record_range, Some(6..7));
        let sealed = fs::read(&path)?;
        if checkpoint == 6 {
            mark_validated_sealed_segment_pruned(&path)?;
            mark_validated_sealed_segment_pruned(&path)?;
            let terminal =
                dcq::inspect_pruned_raw_terminal(&path, &read_segment_header(&path)?)?.unwrap();
            assert_eq!(terminal.raw_seq_next, 6);
            assert_eq!(
                recover_partition(path.parent().unwrap(), Default::default())?.len(),
                1
            );
        } else {
            assert!(matches!(
                mark_validated_sealed_segment_pruned(&path),
                Err(DcqError::FailClosed(_))
            ));
            assert_eq!(fs::read(&path)?, sealed);
        }
    }
    Ok(())
}

fn recovery_keys(tmp: &tempfile::TempDir, dirs: &[&Path]) -> Vec<String> {
    dirs.iter()
        .map(|dir| {
            dir.strip_prefix(tmp.path())
                .unwrap()
                .iter()
                .map(|part| part.to_str().unwrap())
                .collect::<Vec<_>>()
                .join("/")
        })
        .collect()
}

fn restart(
    controller: &mut RuntimeLifecycleController,
    tmp: &tempfile::TempDir,
    dirs: &[&Path],
) -> dcq::Result<dcq::RuntimeStartupDecision> {
    start_with_recovery(
        controller,
        tmp,
        RuntimeStartupRecoveryInput {
            partition_dirs: dirs,
            scan_config: Default::default(),
        },
        &recovery_keys(tmp, dirs),
    )
}

fn admit(
    writer: &mut RuntimeDurabilityAppender,
    start: u64,
    end: u64,
    disposed: u64,
) -> dcq::Result<()> {
    let pending = writer.submit_next_replay_admission_metadata_async(
        &ReplayAdmissionMetadata::Admit(ReplayAdmitRange {
            candidate_seq_begin: start,
            candidate_seq_end: end,
        }),
        disposed,
    )?;
    writer.wait_for_commit_group(pending.group_id)?;
    Ok(())
}

#[test]
fn raw_restart_checks_pending_candidates_even_without_live_raw_records() -> dcq::Result<()> {
    let tmp = tempfile::tempdir()?;
    let raw = segment(tmp.path(), DcqKind::Raw, 1, 0, 1)?;
    let candidate = segment(tmp.path(), DcqKind::Candidate, 1, 0, 1)?;
    let dirs = [raw.parent().unwrap(), candidate.parent().unwrap()];
    let start = |paths: &[&Path]| restart(&mut RuntimeLifecycleController::default(), &tmp, paths);
    start(&dirs[..1])?;
    start(&dirs)?;
    writer(&candidate, Default::default())?
        .commit_normalized_dbn_payload(&valid_normalized_dbn_payload(0))?;
    start(&dirs[1..])?;
    assert!(matches!(
        start(&dirs),
        Err(DcqError::FailClosed(
            "unconsumed candidate tail at raw restart"
        ))
    ));
    Ok(())
}

#[test]
fn raw_restart_requires_matching_durable_dispositions_before_ingress() -> dcq::Result<()> {
    let tmp = tempfile::tempdir()?;
    let raw = segment(tmp.path(), DcqKind::Raw, 1, 0, 1)?;
    let candidate = segment(tmp.path(), DcqKind::Candidate, 1, 0, 1)?;
    let dirs = [raw.parent().unwrap(), candidate.parent().unwrap()];
    let mut capture = writer(&raw, Default::default())?;
    let mut base = writer(&candidate, Default::default())?;
    for id in 0..3 {
        let payload = valid_normalized_dbn_payload(id);
        capture.commit_raw_payload(&payload)?;
        base.commit_normalized_dbn_payload(&payload)?;
    }
    admit(&mut base, 0, 2, 2)?;
    let mut ctl = RuntimeLifecycleController::default();
    let unchanged = fs::read(&candidate)?;
    assert!(matches!(
        start_with_recovery(
            &mut ctl,
            &tmp,
            RuntimeStartupRecoveryInput {
                partition_dirs: &dirs,
                scan_config: Default::default(),
            },
            &[],
        ),
        Err(DcqError::FailClosed(
            "startup_recovery partition_dirs must map 1:1 with partition_keys"
        ))
    ));
    assert!(matches!(
        restart(&mut ctl, &tmp, &dirs[..1]),
        Err(DcqError::FailClosed(
            "committed raw records require a matching candidate partition at startup"
        ))
    ));
    assert!(matches!(
        restart(&mut ctl, &tmp, &dirs),
        Err(DcqError::FailClosed(
            "raw disposition gap requires recovery before ingress"
        ))
    ));
    let mut sink = RuntimeRawCaptureSink::new(1024)?;
    sink.stage_raw_payload(b"next")?;
    let keys = recovery_keys(&tmp, &dirs);
    for paths in [&[][..], &[dirs[1], dirs[0]][..]] {
        assert!(matches!(
            start_with_recovery(
                &mut ctl,
                &tmp,
                RuntimeStartupRecoveryInput {
                    partition_dirs: paths,
                    scan_config: Default::default(),
                },
                &keys,
            ),
            Err(DcqError::FailClosed(
                "raw partition key requires its matching recovery directory"
            ))
        ));
    }
    let commit = |controller: &mut RuntimeLifecycleController,
                  sink: &mut RuntimeRawCaptureSink,
                  raw: &mut RuntimeDurabilityAppender| {
        controller.record_raw_commit_with_durability(
            sink,
            raw,
            &sample_identity(),
            SourceKind::RawCapture,
            true,
            &tmp.path().join("ledger.log"),
        )
    };
    assert!(matches!(
        commit(&mut ctl, &mut sink, &mut capture),
        Err(DcqError::FailClosed(_))
    ));
    assert!(sink.has_staged_payload());
    assert_eq!(recover_segment(&raw)?.raw_record_range, Some(0..3));
    assert_eq!(fs::read(&candidate)?, unchanged);
    for entry in read_ledger_entries(&tmp.path().join("ledger.log"))? {
        assert_eq!(
            decode_incident_ledger_entry(&entry)?.reason,
            IncidentLedgerReason::RecoveryHintAudit
        );
    }
    let can_prune = || -> dcq::Result<bool> {
        let state = dcq::inspect_candidate_partition_replay_chain(dirs[1], Default::default())?
            .terminal_state;
        Ok(
            dcq::evaluate_tier_prune_eligibility(dcq::TierPruneEligibilityInput {
                dcq_kind: DcqKind::Raw,
                segment_terminal_seq: recover_segment(&raw)?.raw_record_range.unwrap().end,
                raw_disposition_seq_next: Some(state.raw_disposition_seq_next),
                downstream_record_seq: None,
                replay_index_updated: false,
                quarantine_prune_attempted: false,
            })?
            .eligible,
        )
    };
    assert!(!can_prune()?);

    // Close only the pending tail, then retry with the tiers reversed.
    admit(&mut base, 2, 3, 3)?;
    assert!(can_prune()?);
    let closed = fs::read(&candidate)?;
    restart(&mut ctl, &tmp, &[dirs[1], dirs[0]])?;
    assert_eq!(fs::read(&candidate)?, closed);
    commit(&mut ctl, &mut sink, &mut capture)?;
    assert_eq!(recover_segment(&raw)?.raw_record_range, Some(0..4));
    Ok(())
}

#[test]
fn raw_restart_checks_disposition_independently_of_candidate_count() -> dcq::Result<()> {
    for (done, disposed) in [(1, 1), (2, 1), (2, 2)] {
        let tmp = tempfile::tempdir()?;
        let raw = segment(tmp.path(), DcqKind::Raw, 1, 0, 1)?;
        let candidate = segment(tmp.path(), DcqKind::Candidate, 1, 0, 1)?;
        writer(&raw, Default::default())?.commit_raw_payload(b"two frames")?;
        let mut base = writer(&candidate, Default::default())?;
        for id in 0..2 {
            base.commit_normalized_dbn_payload(&valid_normalized_dbn_payload(id))?;
        }
        admit(&mut base, 0, done, disposed)?;
        drop(base);
        let result = restart(
            &mut RuntimeLifecycleController::default(),
            &tmp,
            &[candidate.parent().unwrap(), raw.parent().unwrap()],
        );
        if disposed > 1 {
            assert!(matches!(
                result,
                Err(DcqError::HardStop(
                    "raw disposition exceeds committed capture"
                ))
            ));
            let entries = read_ledger_entries(&tmp.path().join("ledger.log"))?;
            let incident = decode_incident_ledger_entry(entries.last().expect("startup incident"))?;
            assert_eq!(incident.reason, IncidentLedgerReason::ValidationFailure);
            assert!(incident
                .detail
                .contains("raw disposition exceeds committed capture"));
        } else if done < 2 {
            assert!(matches!(
                result,
                Err(DcqError::FailClosed(
                    "unconsumed candidate tail at raw restart"
                ))
            ));
        } else {
            result?;
        }
    }
    Ok(())
}
