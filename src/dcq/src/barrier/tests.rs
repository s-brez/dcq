#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(target_os = "linux")]
    use std::path::Path;
    use std::sync::atomic::Ordering;

    #[cfg(unix)]
    #[test]
    fn close_barrier_segment_fd_invalid_fd_hard_stop_expected() {
        let err = close_barrier_segment_fd(-1).expect_err("invalid fd must hard-stop");
        assert!(matches!(
            err,
            DcqError::HardStop(BARRIER_HARD_STOP_SEGMENT_CLOSE)
        ));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn io_uring_setup_flags_observation_marks_optional_downgrade_expected() {
        let observation = build_io_uring_setup_flags_observation(
            Path::new("/tmp/dcq_observe"),
            IO_URING_REQUIRED_SETUP_FLAGS,
        );
        assert_eq!(
            observation.optional_flags_requested_mask,
            IO_URING_OPTIONAL_SETUP_FLAGS
        );
        assert_eq!(observation.optional_flags_enabled_mask, 0);
        assert_eq!(
            observation.optional_flags_missing_mask,
            IO_URING_OPTIONAL_SETUP_FLAGS
        );
        assert!(observation.optional_downgraded);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn io_uring_setup_flags_observation_registry_snapshot_sorted_expected() {
        clear_io_uring_setup_flags_observations_for_tests();
        insert_io_uring_setup_flags_observation_for_tests(
            Path::new("/tmp/dcq_observe_b"),
            IO_URING_REQUIRED_SETUP_FLAGS,
        )
        .expect("insert b");
        insert_io_uring_setup_flags_observation_for_tests(
            Path::new("/tmp/dcq_observe_a"),
            IO_URING_REQUIRED_SETUP_FLAGS | IO_URING_OPTIONAL_SETUP_FLAGS,
        )
        .expect("insert a");

        let snapshot = snapshot_io_uring_setup_flags_observations();
        assert_eq!(snapshot.len(), 2);
        assert!(snapshot[0].storage_key.ends_with("/tmp/dcq_observe_a"));
        assert!(snapshot[1].storage_key.ends_with("/tmp/dcq_observe_b"));
        assert!(!snapshot[0].optional_downgraded);
        assert!(snapshot[1].optional_downgraded);
        clear_io_uring_setup_flags_observations_for_tests();
    }

    #[test]
    fn compile_time_certified_backend_lock_matches_feature_profile_expected() {
        let lock = compile_time_certified_backend_lock();
        #[cfg(feature = "cert_profile_bare_metal")]
        assert_eq!(lock, Some(BarrierBackend::IoUring));
        #[cfg(any(feature = "cert_profile_shared_vcpu", feature = "cert_profile_windows"))]
        assert_eq!(lock, Some(BarrierBackend::Syscall));
        #[cfg(not(any(
            feature = "cert_profile_bare_metal",
            feature = "cert_profile_shared_vcpu",
            feature = "cert_profile_windows"
        )))]
        assert_eq!(lock, None);
    }

    #[test]
    fn commit_progress_try_snapshot_returns_none_during_publication_expected() {
        let progress = CommitProgress::new(7, 11);
        progress.version.store(1, Ordering::Release);

        assert_eq!(progress.try_snapshot_acquire(), None);
    }

    #[test]
    fn commit_progress_try_snapshot_returns_coherent_pair_expected() {
        let progress = CommitProgress::new(7, 11);
        progress.publish_release(9, 13);

        assert_eq!(progress.try_snapshot_acquire(), Some((9, 13)));
    }

    #[test]
    fn prepared_barrier_phase_snapshot_is_diagnostic_only_expected() {
        let disabled = PreparedBarrierPhaseState::new(false);
        let disabled_snapshot = disabled.snapshot();
        assert!(!disabled_snapshot.enabled);
        assert!(!disabled_snapshot.active);
        assert!(disabled_snapshot.stable);

        let enabled = PreparedBarrierPhaseState::new(true);
        enabled.enter(PREPARED_BARRIER_PHASE_DURABILITY_FENCE, 3, 5, 4096);
        let active = enabled.snapshot();
        assert!(active.enabled);
        assert!(active.active);
        assert!(active.stable);
        assert_eq!(active.phase_code, PREPARED_BARRIER_PHASE_DURABILITY_FENCE);
        assert_eq!(
            prepared_barrier_phase_label(active.phase_code),
            "durability_fence"
        );
        assert_eq!(active.target_group_start_id, 3);
        assert_eq!(active.target_group_end_id, 5);
        assert_eq!(active.committed_end_bytes_target, 4096);

        enabled.idle();
        let idle = enabled.snapshot();
        assert!(idle.enabled);
        assert!(!idle.active);
        assert_eq!(idle.phase_code, PREPARED_BARRIER_PHASE_IDLE);
        assert_eq!(idle.phase_age_ns, 0);
    }

    #[test]
    fn runtime_barrier_wait_after_mode_default_uses_incremental_expected() {
        assert_eq!(
            BarrierWaitAfterMode::from_env_value(None),
            BarrierWaitAfterMode::Incremental
        );
        assert_eq!(
            BarrierWaitAfterMode::from_env_value(Some("baseline")),
            BarrierWaitAfterMode::Baseline
        );
        assert_eq!(
            BarrierWaitAfterMode::from_env_value(Some("preconditioned_single_flight")),
            BarrierWaitAfterMode::PreconditionedSingleFlight
        );
        assert_eq!(
            BarrierWaitAfterMode::from_env_value(Some("not-a-mode")),
            BarrierWaitAfterMode::Baseline
        );
    }

    #[cfg(target_os = "linux")]
    fn wait_after_test_key(label: &str, segment_gen: u16) -> SegmentGenerationKey {
        SegmentGenerationKey {
            canonical_path: std::path::PathBuf::from(format!(
                "/tmp/dcq-wait-after-{label}-{}",
                std::process::id()
            )),
            file_id: 0xDC00_0000,
            segment_gen,
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn incremental_wait_after_first_barrier_covers_marker_and_sealed_delta_expected() {
        let key = wait_after_test_key("first", 1);
        let committed_end = DATA_START as u64 + 4096;

        let context = prepared_barrier_writeback_wait_after_context(
            &key,
            committed_end,
            SEGMENT_HEADER_BYTES as u64,
            true,
            BarrierWaitAfterMode::Incremental,
            committed_end,
        )
        .expect("incremental wait-after context");

        assert_eq!(context.invoked, 1);
        assert_eq!(context.mode_code, BarrierWaitAfterMode::Incremental.code());
        assert_eq!(context.writeback_cursor_bytes, DATA_START as u64);
        assert_eq!(context.repeated_wait_after_bytes, 0);
        assert_eq!(
            context.commit_marker_wait_start_bytes,
            SEGMENT_HEADER_BYTES as u64
        );
        assert_eq!(context.commit_marker_wait_end_bytes, DATA_START as u64);
        assert_eq!(context.sealed_data_wait_start_bytes, DATA_START as u64);
        assert_eq!(context.sealed_data_wait_end_bytes, committed_end);
        assert_eq!(context.wait_range_count, 2);
        assert_eq!(
            context.wait_ranges[0],
            PreparedBarrierWritebackRange {
                start_bytes: SEGMENT_HEADER_BYTES as u64,
                len_bytes: DATA_START as u64 - SEGMENT_HEADER_BYTES as u64,
            }
        );
        assert_eq!(
            context.wait_ranges[1],
            PreparedBarrierWritebackRange {
                start_bytes: DATA_START as u64,
                len_bytes: committed_end - DATA_START as u64,
            }
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn incremental_wait_after_segment_generation_scope_resets_cursor_expected() {
        let previous_key = wait_after_test_key("generation", 1);
        let next_key = wait_after_test_key("generation", 2);
        let previous_end = DATA_START as u64 + 8192;
        record_barrier_lane_writeback_completed_end(&previous_key, previous_end)
            .expect("record previous generation completed-end");

        let next_end = DATA_START as u64 + 1024;
        let context = prepared_barrier_writeback_wait_after_context(
            &next_key,
            next_end,
            SEGMENT_HEADER_BYTES as u64,
            true,
            BarrierWaitAfterMode::Incremental,
            next_end,
        )
        .expect("next-generation incremental wait-after context");

        assert_eq!(
            context.writeback_cursor_bytes, DATA_START as u64,
            "a new segment generation must not inherit a prior generation cursor"
        );
        assert_eq!(context.sealed_data_wait_start_bytes, DATA_START as u64);
        assert_eq!(context.sealed_data_wait_end_bytes, next_end);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn incremental_wait_after_dirty_header_covers_header_and_marker_expected() {
        let key = wait_after_test_key("header", 1);
        let committed_end = DATA_START as u64 + 2048;

        let context = prepared_barrier_writeback_wait_after_context(
            &key,
            committed_end,
            0,
            true,
            BarrierWaitAfterMode::Incremental,
            committed_end,
        )
        .expect("dirty-header incremental wait-after context");

        assert_eq!(context.segment_header_wait_start_bytes, 0);
        assert_eq!(
            context.segment_header_wait_end_bytes,
            SEGMENT_HEADER_BYTES as u64
        );
        assert_eq!(
            context.segment_header_wait_len_bytes,
            SEGMENT_HEADER_BYTES as u64
        );
        assert_eq!(
            context.commit_marker_wait_start_bytes,
            SEGMENT_HEADER_BYTES as u64
        );
        assert_eq!(context.commit_marker_wait_end_bytes, DATA_START as u64);
        assert_eq!(context.wait_range_count, 2);
        assert_eq!(
            context.wait_ranges[0],
            PreparedBarrierWritebackRange {
                start_bytes: 0,
                len_bytes: DATA_START as u64,
            }
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn zero_lag_wait_after_requires_completed_cursor_cover_target_expected() {
        let key = wait_after_test_key("zero_lag_miss", 1);
        let committed_end = DATA_START as u64 + 4096;

        let error = prepared_barrier_writeback_wait_after_context(
            &key,
            committed_end,
            SEGMENT_HEADER_BYTES as u64,
            true,
            BarrierWaitAfterMode::ZeroLagSkip,
            DATA_START as u64,
        )
        .expect_err("zero-lag skip requires completed writeback cursor coverage");

        assert!(matches!(
            error,
            DcqError::HardStop("zero-lag writeback completed-end precondition not satisfied")
        ));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn zero_lag_request_falls_back_to_incremental_when_completed_cursor_lags_expected() {
        let committed_end = DATA_START as u64 + 4096;

        assert_eq!(
            effective_barrier_wait_after_mode(
                BarrierWaitAfterMode::ZeroLagSkip,
                DATA_START as u64,
                committed_end,
            ),
            BarrierWaitAfterMode::Incremental
        );
        assert_eq!(
            effective_barrier_wait_after_mode(
                BarrierWaitAfterMode::ZeroLagSkip,
                committed_end,
                committed_end,
            ),
            BarrierWaitAfterMode::ZeroLagSkip
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn zero_lag_wait_after_skip_records_no_sealed_data_when_cursor_covers_target_expected() {
        let key = wait_after_test_key("zero_lag_hit", 1);
        let committed_end = DATA_START as u64 + 4096;

        let context = prepared_barrier_writeback_wait_after_context(
            &key,
            committed_end,
            SEGMENT_HEADER_BYTES as u64,
            true,
            BarrierWaitAfterMode::ZeroLagSkip,
            committed_end,
        )
        .expect("zero-lag wait-after context");

        assert_eq!(context.mode_code, BarrierWaitAfterMode::ZeroLagSkip.code());
        assert_eq!(
            context.reason_code & BARRIER_WRITEBACK_WAIT_AFTER_REASON_ZERO_LAG_SKIP,
            BARRIER_WRITEBACK_WAIT_AFTER_REASON_ZERO_LAG_SKIP
        );
        assert_eq!(context.target_minus_completed_before_wait_bytes, 0);
        assert_eq!(context.sealed_data_wait_len_bytes, 0);
        assert_eq!(
            context.commit_marker_wait_start_bytes,
            SEGMENT_HEADER_BYTES as u64
        );
        assert_eq!(context.commit_marker_wait_end_bytes, DATA_START as u64);
        assert!(
            context.commit_marker_wait_len_bytes > 0,
            "ZeroLagSkip may skip sealed-data wait-after only; CommitMarker bytes must remain covered before the durability fence"
        );
        assert_eq!(
            context.writeback_completed_end_before_wait_bytes,
            committed_end
        );
        assert_eq!(
            context.writeback_completed_end_after_wait_bytes,
            committed_end
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn conveyor_wait_after_modes_keep_commit_marker_covered_before_fence_expected() {
        let committed_end = DATA_START as u64 + 4096;
        let modes = [
            BarrierWaitAfterMode::Conveyor,
            BarrierWaitAfterMode::ConveyorFailClosed,
            BarrierWaitAfterMode::FenceIsolatedConveyor,
            BarrierWaitAfterMode::PreconditionedSingleFlight,
        ];

        for (index, mode) in modes.iter().copied().enumerate() {
            let key = wait_after_test_key("conveyor_marker", index as u16 + 1);
            let completed_end_before_wait = match mode {
                BarrierWaitAfterMode::Conveyor | BarrierWaitAfterMode::FenceIsolatedConveyor => {
                    DATA_START as u64
                }
                BarrierWaitAfterMode::ConveyorFailClosed
                | BarrierWaitAfterMode::PreconditionedSingleFlight => committed_end,
                BarrierWaitAfterMode::Baseline
                | BarrierWaitAfterMode::Incremental
                | BarrierWaitAfterMode::ZeroLagSkip => unreachable!("mode set above"),
            };
            let context = prepared_barrier_writeback_wait_after_context(
                &key,
                committed_end,
                SEGMENT_HEADER_BYTES as u64,
                true,
                mode,
                completed_end_before_wait,
            )
            .expect("conveyor wait-after context");

            assert_eq!(context.mode_code, mode.code());
            assert_eq!(
                context.reason_code & BARRIER_WRITEBACK_WAIT_AFTER_REASON_CONVEYOR,
                BARRIER_WRITEBACK_WAIT_AFTER_REASON_CONVEYOR
            );
            assert_eq!(
                context.commit_marker_wait_start_bytes,
                SEGMENT_HEADER_BYTES as u64
            );
            assert_eq!(context.commit_marker_wait_end_bytes, DATA_START as u64);
            assert!(
                context.commit_marker_wait_len_bytes > 0,
                "conveyor mode {mode:?} must still cover CommitMarker bytes before the durability fence"
            );
        }
    }

    #[cfg(target_os = "linux")]
    fn prepared_barrier_test_segment(label: &str, generation: u16) -> (tempfile::TempDir, PathBuf) {
        let tmp = tempfile::tempdir().expect("tempdir");
        let identity = crate::identity::DcqIdentity::new(
            "node-a",
            format!("md.TEST.{label}").as_str(),
            "map-v1",
            "norm-v1",
        )
        .expect("identity");
        let partition_dir = tmp
            .path()
            .join(identity.node_id.as_str())
            .join(crate::DcqKind::Raw.as_str())
            .join(identity.subject.as_str())
            .join(identity.payload_lineage_id.as_str())
            .join(identity.normalization_profile_id.as_str());
        let prepared = crate::prepare::prepare_new_segment(
            &partition_dir,
            crate::DcqKind::Raw,
            1,
            generation,
            1,
            512 * 1024,
            identity,
        )
        .expect("prepare raw segment");
        (tmp, prepared.path)
    }

    #[cfg(target_os = "linux")]
    struct PreparedRawBarrierSegment {
        _tmp: tempfile::TempDir,
        path: PathBuf,
        committed_end: u64,
        block_crc32c: u32,
    }

    #[cfg(target_os = "linux")]
    struct TestRawBatch<'a> {
        payloads: &'a [&'a [u8]],
    }

    #[cfg(target_os = "linux")]
    impl crate::RawCapturePayloadBatch for TestRawBatch<'_> {
        fn raw_capture_payload_count(&self) -> usize {
            self.payloads.len()
        }

        fn raw_capture_payload(&self, index: usize) -> &[u8] {
            self.payloads[index]
        }
    }

    #[cfg(target_os = "linux")]
    fn recovery_config_without_replay_checkpoint() -> crate::RecoveryScanConfig {
        crate::RecoveryScanConfig {
            replay_index_checkpoint_required: false,
            ..crate::RecoveryScanConfig::default()
        }
    }

    #[cfg(target_os = "linux")]
    fn valid_prepared_barrier_checkpoint_snapshot(
        committed_end: u64,
    ) -> [u8; PREPARED_BARRIER_CHECKPOINT_SNAPSHOT_BYTES] {
        let publisher_payload = crate::encode_publisher_checkpoint_payload(1, 0);
        let raw_terminal_payload = crate::encode_raw_terminal_checkpoint_payload(2);
        let snapshot = crate::encode_checkpoint_snapshot(&[
            crate::CheckpointEntry {
                tailer_id: crate::TAILER_ID_PUBLISHER,
                flags: 0,
                epoch: 1,
                seq: 1,
                end_bytes_at_emit: committed_end,
                payload: publisher_payload.to_vec(),
            },
            crate::CheckpointEntry {
                tailer_id: crate::TAILER_ID_RAW_TERMINAL,
                flags: 0,
                epoch: 1,
                seq: 1,
                end_bytes_at_emit: committed_end,
                payload: raw_terminal_payload.to_vec(),
            },
        ])
        .expect("encode valid checkpoint snapshot");
        assert_eq!(snapshot.len(), PREPARED_BARRIER_CHECKPOINT_SNAPSHOT_BYTES);
        let mut out = [0u8; PREPARED_BARRIER_CHECKPOINT_SNAPSHOT_BYTES];
        out.copy_from_slice(&snapshot);
        out
    }

    #[cfg(target_os = "linux")]
    fn prepared_barrier_test_segment_with_valid_raw_block(
        label: &str,
    ) -> PreparedRawBarrierSegment {
        let (_tmp, path) = prepared_barrier_test_segment(label, 0);
        let (committed_end, block_crc32c) = write_test_group(&path, 1, DATA_START as u64);
        PreparedRawBarrierSegment {
            _tmp,
            path,
            committed_end,
            block_crc32c,
        }
    }

    #[cfg(target_os = "linux")]
    fn write_test_group(path: &Path, group: u64, offset: u64) -> (u64, u32) {
        let first = [0x11u8; 48];
        let second = [0x22u8; 64];
        let payloads: [&[u8]; 2] = [&first, &second];
        let batch = TestRawBatch {
            payloads: &payloads,
        };
        let limits = crate::AppendLimits {
            max_record_bytes: 1024,
            max_raw_record_bytes: 1024,
            records_bytes_max: 8192,
            block_bytes_total_max: 8192,
            require_single_pass_crc32c: false,
            page_size: 4096,
        };
        let mut segment_window = vec![0u8; limits.block_bytes_total_max as usize];
        let (header, footer) = crate::append::seal_raw_capture_payload_batch_into_segment(
            group,
            2 * group - 1,
            &batch,
            limits,
            &mut segment_window,
            crate::SealRuntimePolicy::no_bp_hot_path(crate::DcqKind::Raw),
        )
        .expect("seal valid raw block");
        let block_len = header.block_bytes_total as usize;
        let mut file = OpenOptions::new()
            .write(true)
            .open(path)
            .expect("open raw segment for block write");
        file.seek(SeekFrom::Start(offset))
            .expect("seek raw block start");
        file.write_all(&segment_window[..block_len])
            .expect("write valid raw block");
        file.sync_all().expect("sync valid raw block");

        (offset + block_len as u64, footer.block_crc32c)
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn marker_lock_failure_rejects_second_owner() {
        const CHILD: &str = "DCQ_TEST_REJECT_MARKER_LOCK";
        if std::env::var_os(CHILD).is_none() {
            // Only the child may lower its locked-memory allowance.
            let status = std::process::Command::new(std::env::current_exe().unwrap())
                .env(CHILD, "1")
                .stdout(std::process::Stdio::null())
                .args(["--exact", std::thread::current().name().unwrap()])
                .status()
                .unwrap();
            assert_eq!(status.code(), Some(73));
            return;
        }
        use nix::sys::resource::{setrlimit, Resource};
        let (_tmp, path) = prepared_barrier_test_segment("lock_failure", 0);
        let first = PreparedBarrierSegmentFile::open(&path).unwrap();
        setrlimit(Resource::RLIMIT_MEMLOCK, 0, 0).unwrap();
        assert!(matches!(
            PreparedBarrierSegmentFile::open(&path),
            Err(DcqError::FailClosed(
                "mlock failed for active commit marker pages"
            ))
        ));
        drop(first);
        drop(_tmp);
        std::process::exit(73);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn overlapping_marker_owners_keep_their_locked_mappings() {
        // VmFlags reports the kernel's lock on this mapping even if another
        // mapping of the same file keeps both pages resident.
        fn locked(path: &Path) -> Vec<String> {
            let mut addresses = Vec::new();
            let mut mapping = None;
            for line in std::fs::read_to_string("/proc/self/smaps").unwrap().lines() {
                if line.ends_with(path.to_str().unwrap()) {
                    mapping = Some(line.split_whitespace().next().unwrap().to_owned());
                }
                if line.starts_with("VmFlags:") {
                    if let Some(range) = mapping.take() {
                        if line.split_whitespace().any(|flag| flag == "lo") {
                            addresses.push(range);
                        }
                    }
                }
            }
            addresses
        }
        fn use_group(
            file: &mut PreparedBarrierSegmentFile,
            progress: &CommitProgress,
            group: u64,
            end: u64,
            crc: u32,
        ) {
            // Two small groups exercise successive marker slots on the same mapping.
            let operation = PreparedBarrierOperation::new(
                group,
                end,
                0,
                0,
                crc,
                valid_prepared_barrier_checkpoint_snapshot(end),
                BarrierBackend::Syscall,
            );
            file.apply_with_marker_checkpoint_snapshot_timed(&operation, progress)
                .unwrap();
            assert_eq!(progress.snapshot_acquire(), (group, end));
        }
        let a = prepared_barrier_test_segment_with_valid_raw_block("pin_a");
        let b = prepared_barrier_test_segment_with_valid_raw_block("pin_b");
        let mut first = PreparedBarrierSegmentFile::open(&a.path).unwrap();
        let progress = CommitProgress::new(0, DATA_START as u64);
        use_group(&mut first, &progress, 1, a.committed_end, a.block_crc32c);
        let original = locked(&a.path);
        assert_eq!(original.len(), 1);
        let second = std::thread::scope(|scope| {
            scope
                .spawn(|| {
                    let mut file = PreparedBarrierSegmentFile::open(&b.path).unwrap();
                    let progress = CommitProgress::new(0, DATA_START as u64);
                    use_group(&mut file, &progress, 1, b.committed_end, b.block_crc32c);
                    file
                })
                .join()
                .unwrap()
        });
        assert_eq!(locked(&b.path).len(), 1);
        assert_eq!(locked(&a.path), original);
        let (end, crc) = write_test_group(&a.path, 2, a.committed_end);
        use_group(&mut first, &progress, 2, end, crc);
        assert_eq!(locked(&a.path), original);
        let other_owner = PreparedBarrierSegmentFile::open(&a.path).unwrap();
        assert_eq!(locked(&a.path).len(), 2);
        drop(second);
        assert!(locked(&b.path).is_empty());
        drop(other_owner);
        assert_eq!(locked(&a.path), original);
        let retired = a.path.with_extension("retired");
        std::fs::rename(&a.path, &retired).unwrap();
        let (_next, next_path) = prepared_barrier_test_segment("pin_a", 1);
        std::fs::copy(next_path, &a.path).unwrap();
        let replacement = PreparedBarrierSegmentFile::open(&a.path).unwrap();
        assert_eq!(first.segment_key.segment_gen, 0);
        assert_eq!(replacement.segment_key.segment_gen, 1);
        assert_eq!(locked(&retired), original);
        assert_eq!(locked(&a.path).len(), 1);
        drop(first);
        assert!(locked(&retired).is_empty());
        assert_eq!(locked(&a.path).len(), 1);
        drop(replacement);
        assert!(locked(&a.path).is_empty());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn prepared_barrier_success_publishes_progress_after_fence_expected() {
        let prepared = prepared_barrier_test_segment_with_valid_raw_block("barrier_success");
        let operation = PreparedBarrierOperation::new(
            1,
            prepared.committed_end,
            0,
            0,
            prepared.block_crc32c,
            valid_prepared_barrier_checkpoint_snapshot(prepared.committed_end),
            BarrierBackend::Syscall,
        );
        let progress = CommitProgress::new(0, DATA_START as u64);
        let mut segment_file =
            PreparedBarrierSegmentFile::open(&prepared.path).expect("open barrier segment");

        let timing = segment_file
            .apply_with_marker_checkpoint_snapshot_timed(&operation, &progress)
            .expect("successful prepared barrier");

        assert_eq!(progress.snapshot_acquire(), (1, prepared.committed_end));
        assert_eq!(timing.target_group_start_id, 1);
        assert_eq!(timing.target_group_end_id, 1);
        assert_eq!(timing.writeback_lag_bytes_at_issue, 0);
        assert_eq!(
            timing.writeback_commit_marker_wait_len_bytes,
            DATA_START as u64 - SEGMENT_HEADER_BYTES as u64
        );
        let recovered = crate::recover_segment_with_config(
            &prepared.path,
            recovery_config_without_replay_checkpoint(),
        )
        .expect("recover prepared barrier success");
        assert_eq!(
            recovered.durable_committed_end_bytes,
            prepared.committed_end
        );
        assert_eq!(recovered.committed_end_bytes, prepared.committed_end);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn prepared_barrier_conveyor_fail_closed_precondition_covers_commit_marker_expected() {
        let prepared = prepared_barrier_test_segment_with_valid_raw_block("barrier_conveyor");
        let operation = PreparedBarrierOperation::new(
            1,
            prepared.committed_end,
            0,
            0,
            prepared.block_crc32c,
            valid_prepared_barrier_checkpoint_snapshot(prepared.committed_end),
            BarrierBackend::Syscall,
        );
        let marker_bytes_without_crc = prepared_marker_slot_without_crc(&operation);
        let progress = CommitProgress::new(0, DATA_START as u64);
        let mut file = open_barrier_segment_file(&prepared.path).expect("open barrier segment");
        let (segment_key, _) = segment_generation_key(&prepared.path).expect("segment key");
        record_writeback_completed_end(&prepared.path, prepared.committed_end)
            .expect("prevalidate writeback completed-end");

        let timing = apply_prepared_barrier_slot_with_file_timed(
            &mut file,
            PreparedBarrierSlotApply {
                device: None,
                window: None,
                segment_path: &prepared.path,
                segment_key: &segment_key,
                backend: BarrierBackend::Syscall,
                committed_group_id: operation.committed_group_id,
                target_group_start_id: operation.committed_group_id,
                target_group_end_id: operation.committed_group_id,
                committed_end_bytes_target: operation.committed_end_bytes,
                writeback_coverage: BarrierWritebackCoverage::ConveyorFailClosed,
                marker_bytes: &marker_bytes_without_crc,
                progress: &progress,
                phase_state: None,
            },
        )
        .expect("prevalidated conveyor barrier");

        assert_eq!(
            progress.snapshot_acquire(),
            (operation.committed_group_id, prepared.committed_end)
        );
        assert_eq!(timing.writeback_lag_bytes_at_issue, 0);
        assert!(
            timing.writeback_wait_after_mode_code
                == BarrierWaitAfterMode::ConveyorFailClosed.code()
                || timing.writeback_wait_after_mode_code
                    == BarrierWaitAfterMode::PreconditionedSingleFlight.code(),
            "conveyor fail-closed coverage may run through either fail-closed wait mode"
        );
        assert_eq!(
            timing.writeback_wait_after_reason_code & BARRIER_WRITEBACK_WAIT_AFTER_REASON_CONVEYOR,
            BARRIER_WRITEBACK_WAIT_AFTER_REASON_CONVEYOR
        );
        assert!(
            timing.writeback_commit_marker_wait_len_bytes > 0,
            "conveyor fail-closed may prevalidate sealed-data writeback, but CommitMarker bytes still need pre-fence coverage"
        );
        let recovered = crate::recover_segment_with_config(
            &prepared.path,
            recovery_config_without_replay_checkpoint(),
        )
        .expect("recover prevalidated conveyor barrier");
        assert_eq!(recovered.committed_end_bytes, prepared.committed_end);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn prepared_barrier_precondition_failure_does_not_publish_progress_expected() {
        let prepared =
            prepared_barrier_test_segment_with_valid_raw_block("barrier_precondition_fail");
        let operation = PreparedBarrierOperation::new(
            1,
            prepared.committed_end,
            0,
            0,
            prepared.block_crc32c,
            valid_prepared_barrier_checkpoint_snapshot(prepared.committed_end),
            BarrierBackend::Syscall,
        );
        let progress = CommitProgress::new(0, DATA_START as u64);
        let marker_bytes_without_crc = prepared_marker_slot_without_crc(&operation);
        let mut file = open_barrier_segment_file(&prepared.path).expect("open barrier segment");
        let (segment_key, _) = segment_generation_key(&prepared.path).expect("segment key");

        let err = apply_prepared_barrier_slot_with_file_timed(
            &mut file,
            PreparedBarrierSlotApply {
                device: None,
                window: None,
                segment_path: &prepared.path,
                segment_key: &segment_key,
                backend: BarrierBackend::Syscall,
                committed_group_id: operation.committed_group_id,
                target_group_start_id: operation.committed_group_id,
                target_group_end_id: operation.committed_group_id,
                committed_end_bytes_target: operation.committed_end_bytes,
                writeback_coverage: BarrierWritebackCoverage::ConveyorFailClosed,
                marker_bytes: &marker_bytes_without_crc,
                progress: &progress,
                phase_state: None,
            },
        )
        .expect_err("missing writeback completed-end must fail closed before progress publish");

        assert!(matches!(
            err,
            DcqError::HardStop(
                "writeback_completed_end below committed_end_bytes_target before CommitMarker publication"
            )
        ));
        assert_eq!(progress.snapshot_acquire(), (0, DATA_START as u64));
        let recovered = crate::recover_segment_with_config(
            &prepared.path,
            recovery_config_without_replay_checkpoint(),
        )
        .expect("recover after failed prepared barrier");
        assert_eq!(
            recovered.durable_committed_end_bytes, DATA_START as u64,
            "a failed conveyor precondition must not leave a recovery-authoritative CommitMarker"
        );
    }

    #[test]
    fn prepared_marker_slot_uses_intent_carried_checkpoint_snapshot_expected() {
        let mut checkpoint_snapshot = [0u8; PREPARED_BARRIER_CHECKPOINT_SNAPSHOT_BYTES];
        checkpoint_snapshot[0] = 0xA5;
        checkpoint_snapshot[DCS_COMMIT_MARKER_ENTRY_BYTES as usize] = 0x5A;
        let operation = PreparedBarrierOperation::new(
            7,
            DATA_START as u64 + 4096,
            11,
            13,
            17,
            checkpoint_snapshot,
            BarrierBackend::Syscall,
        );

        let mut marker_bytes = prepared_marker_slot_without_crc(&operation);
        let marker_crc = CommitMarker::marker_crc32c(&marker_bytes).expect("marker crc");
        marker_bytes[COMMIT_MARKER_CRC32C_OFFSET..COMMIT_MARKER_CRC32C_OFFSET + 4]
            .copy_from_slice(&marker_crc.to_le_bytes());
        let marker = CommitMarker::from_bytes(&marker_bytes).expect("marker decode");

        assert_eq!(marker.committed_group_id, operation.committed_group_id);
        assert_eq!(marker.committed_end_bytes, operation.committed_end_bytes);
        assert_eq!(
            marker.committed_candidate_seq,
            operation.committed_candidate_seq
        );
        assert_eq!(
            marker.committed_replay_seq_next,
            operation.committed_replay_seq_next
        );
        assert_eq!(marker.last_unit_crc32c, operation.last_unit_crc32c);
        assert_eq!(marker.checkpoint_entry_count, 2);
        assert_eq!(marker.checkpoint_snapshot, operation.checkpoint_snapshot);
    }

    #[test]
    fn incident_ledger_append_emits_strict_failure_response_taxonomy_expected() {
        let ledger_dir = std::env::temp_dir().join(format!(
            "dcq-incident-taxonomy-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos()
        ));
        std::fs::create_dir_all(&ledger_dir).expect("create ledger dir");
        let ledger_path = ledger_dir.join("incident-ledger.log");

        let hard_stop = append_incident_ledger_entry(
            &ledger_path,
            incident_input(
                IncidentLedgerReason::FsyncFail,
                IncidentRecoveryState::OperatorRequired,
                false,
                None,
            ),
        )
        .expect("append hard stop incident");
        assert_eq!(
            hard_stop.incident_response_class,
            FailureResponseClass::IsolateScopeHardStop
        );
        assert_eq!(
            hard_stop.response_class,
            FailureResponseClass::IsolateScopeHardStop
        );
        assert_eq!(hard_stop.closed_authority, ClosedAuthority::PartitionWriter);
        assert_eq!(hard_stop.continuity_action, ContinuityAction::IsolateScope);
        assert_eq!(hard_stop.claim_impact, ClaimImpact::ScopeIsolated);
        assert!(!hard_stop.human_resume_required);
        assert!(hard_stop.resume_evidence_required.is_empty());

        let archive_recovery = append_incident_ledger_entry(
            &ledger_path,
            incident_input(
                IncidentLedgerReason::ArchiveProofRecoveryValidationFailure,
                IncidentRecoveryState::OperatorRequired,
                false,
                None,
            ),
        )
        .expect("append archive/proof recovery incident");
        assert_eq!(
            archive_recovery.response_class,
            FailureResponseClass::IsolateScopeHardStop
        );
        assert_eq!(
            archive_recovery.closed_authority,
            ClosedAuthority::DownstreamAcceptanceCursor
        );
        assert_eq!(
            archive_recovery.reason_class,
            "archive_proof_recovery_validation_failure"
        );

        let archive_integrity = append_incident_ledger_entry(
            &ledger_path,
            incident_input(
                IncidentLedgerReason::ArchiveObjectIntegrityFailure,
                IncidentRecoveryState::OperatorRequired,
                false,
                None,
            ),
        )
        .expect("append archive object integrity incident");
        assert_eq!(
            archive_integrity.response_class,
            FailureResponseClass::PauseProgressContinue
        );
        assert_eq!(
            archive_integrity.closed_authority,
            ClosedAuthority::ArchiveProof
        );
        assert_eq!(
            archive_integrity.continuity_action,
            ContinuityAction::PauseProgress
        );
        assert_eq!(
            archive_integrity.claim_impact,
            ClaimImpact::ProofPublicationPaused
        );
        assert_eq!(
            archive_integrity.reason_class,
            "archive_object_integrity_failure"
        );

        let rebuilding = append_incident_ledger_entry(
            &ledger_path,
            incident_input(
                IncidentLedgerReason::UpstreamGap,
                IncidentRecoveryState::AutoResync,
                true,
                None,
            ),
        )
        .expect("append auto-resync incident");
        assert_eq!(
            rebuilding.incident_response_class,
            FailureResponseClass::DegradeClosedContinue
        );
        assert_eq!(
            rebuilding.response_class,
            FailureResponseClass::DegradeClosedContinue
        );
        assert_eq!(
            rebuilding.closed_authority,
            ClosedAuthority::MarketDataSurfaceProof
        );
        assert_eq!(
            rebuilding.continuity_action,
            ContinuityAction::ContinueRetryRecovery
        );
        assert_eq!(rebuilding.claim_impact, ClaimImpact::ProofRebuilding);

        let recovered = append_incident_ledger_entry(
            &ledger_path,
            incident_input(
                IncidentLedgerReason::UpstreamGap,
                IncidentRecoveryState::Recovered,
                true,
                Some(rebuilding.ledger_id),
            ),
        )
        .expect("append recovered incident");
        assert_eq!(
            recovered.incident_response_class,
            FailureResponseClass::EventOnlyRecover
        );
        assert_eq!(
            recovered.response_class,
            FailureResponseClass::EventOnlyRecover
        );
        assert_eq!(recovered.closed_authority, ClosedAuthority::NoAuthority);
        assert_eq!(
            recovered.continuity_action,
            ContinuityAction::ContinueRetryRecovery
        );
        assert_eq!(recovered.claim_impact, ClaimImpact::None);
        assert_eq!(recovered.related_ledger_id, Some(rebuilding.ledger_id));

        let ignored = append_incident_ledger_entry(
            &ledger_path,
            incident_input(
                IncidentLedgerReason::DownstreamAcceptanceCursorAuthorizationRejected,
                IncidentRecoveryState::Ignored,
                false,
                None,
            ),
        )
        .expect("append ignored cursor incident");
        assert_eq!(
            ignored.incident_response_class,
            FailureResponseClass::EventOnlyRecover
        );
        assert_eq!(
            ignored.response_class,
            FailureResponseClass::EventOnlyRecover
        );
        assert_eq!(ignored.closed_authority, ClosedAuthority::NoAuthority);
        assert_eq!(
            ignored.continuity_action,
            ContinuityAction::ContinueRetryRecovery
        );
        assert_eq!(ignored.claim_impact, ClaimImpact::None);

        let ignored_validation = append_incident_ledger_entry(
            &ledger_path,
            incident_input(
                IncidentLedgerReason::ValidationFailure,
                IncidentRecoveryState::Ignored,
                false,
                None,
            ),
        )
        .expect("append ignored isolated validation incident");
        assert_eq!(
            ignored_validation.incident_response_class,
            FailureResponseClass::EventOnlyRecover
        );
        assert_eq!(
            ignored_validation.response_class,
            FailureResponseClass::EventOnlyRecover
        );
        assert_eq!(
            ignored_validation.closed_authority,
            ClosedAuthority::NoAuthority
        );
        assert_eq!(
            ignored_validation.continuity_action,
            ContinuityAction::ContinueRetryRecovery
        );
        assert_eq!(ignored_validation.claim_impact, ClaimImpact::None);

        let _ = std::fs::remove_dir_all(ledger_dir);
    }

    #[test]
    fn incident_ledger_append_covers_claim_local_retention_and_requalification_reasons_expected() {
        let ledger_dir = std::env::temp_dir().join(format!(
            "dcq-incident-expanded-taxonomy-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos()
        ));
        std::fs::create_dir_all(&ledger_dir).expect("create ledger dir");
        let ledger_path = ledger_dir.join("incident-ledger.log");

        let guarantee_revoked = append_incident_ledger_entry(
            &ledger_path,
            incident_input(
                IncidentLedgerReason::GuaranteeClaimRevoked,
                IncidentRecoveryState::OperatorRequired,
                false,
                None,
            ),
        )
        .expect("append guarantee revocation incident");
        assert_eq!(
            guarantee_revoked.response_class,
            FailureResponseClass::DegradeClosedContinue
        );
        assert_eq!(
            guarantee_revoked.closed_authority,
            ClosedAuthority::GuaranteeClaim
        );
        assert_eq!(
            guarantee_revoked.continuity_action,
            ContinuityAction::ContinueRetryRecovery
        );
        assert_eq!(
            guarantee_revoked.claim_impact,
            ClaimImpact::GuaranteeRevoked
        );
        assert!(!guarantee_revoked.human_resume_required);
        assert!(guarantee_revoked.resume_evidence_required.is_empty());

        let salvage_entered = append_incident_ledger_entry(
            &ledger_path,
            incident_input(
                IncidentLedgerReason::SalvageModeEntered,
                IncidentRecoveryState::OperatorRequired,
                false,
                None,
            ),
        )
        .expect("append salvage mode entered incident");
        assert_eq!(
            salvage_entered.response_class,
            FailureResponseClass::DegradeClosedContinue
        );
        assert_eq!(
            salvage_entered.continuity_action,
            ContinuityAction::ContinueCaptureNonGuaranteed
        );
        assert_eq!(
            salvage_entered.claim_impact,
            ClaimImpact::CaptureModeNonGuaranteed
        );

        let local_replay_unavailable = append_incident_ledger_entry(
            &ledger_path,
            incident_input(
                IncidentLedgerReason::LocalRetentionReplayUnavailable,
                IncidentRecoveryState::OperatorRequired,
                false,
                None,
            ),
        )
        .expect("append local-retention replay unavailable incident");
        assert_eq!(
            local_replay_unavailable.response_class,
            FailureResponseClass::PauseProgressContinue
        );
        assert_eq!(
            local_replay_unavailable.closed_authority,
            ClosedAuthority::ReplayFloor
        );
        assert_eq!(
            local_replay_unavailable.continuity_action,
            ContinuityAction::PauseProgress
        );
        assert_eq!(
            local_replay_unavailable.claim_impact,
            ClaimImpact::ReplayFloorPaused
        );

        let requalification_passed = append_incident_ledger_entry(
            &ledger_path,
            incident_input(
                IncidentLedgerReason::RequalificationPassed,
                IncidentRecoveryState::OperatorRequired,
                false,
                None,
            ),
        )
        .expect("append requalification passed incident");
        assert_eq!(
            requalification_passed.response_class,
            FailureResponseClass::DegradeClosedContinue
        );
        assert_eq!(
            requalification_passed.closed_authority,
            ClosedAuthority::GuaranteeClaim
        );
        assert_eq!(
            requalification_passed.claim_impact,
            ClaimImpact::GuaranteeRequalified
        );
        assert!(!requalification_passed.human_resume_required);
        assert!(requalification_passed.resume_evidence_required.is_empty());

        let writer_lock = append_incident_ledger_entry(
            &ledger_path,
            incident_input(
                IncidentLedgerReason::WriterLockConflict,
                IncidentRecoveryState::OperatorRequired,
                false,
                None,
            ),
        )
        .expect("append writer-lock incident");
        assert_eq!(
            writer_lock.response_class,
            FailureResponseClass::IsolateScopeHardStop
        );
        assert_eq!(
            writer_lock.closed_authority,
            ClosedAuthority::PartitionWriter
        );

        let committed_read_fault = append_incident_ledger_entry(
            &ledger_path,
            incident_input(
                IncidentLedgerReason::CommittedReadFault,
                IncidentRecoveryState::OperatorRequired,
                false,
                None,
            ),
        )
        .expect("append committed-read fault incident");
        assert_eq!(
            committed_read_fault.closed_authority,
            ClosedAuthority::ReplayAdmission
        );

        let committed_corruption = append_incident_ledger_entry(
            &ledger_path,
            incident_input(
                IncidentLedgerReason::CommittedRegionCorruption,
                IncidentRecoveryState::OperatorRequired,
                true,
                None,
            ),
        )
        .expect("append committed-region corruption incident");
        assert_eq!(
            committed_corruption.closed_authority,
            ClosedAuthority::ReplayAdmission
        );
        assert!(committed_corruption.invalid_segment);

        let replay_admission_validation = append_incident_ledger_entry(
            &ledger_path,
            incident_input(
                IncidentLedgerReason::ReplayAdmissionValidationFailure,
                IncidentRecoveryState::OperatorRequired,
                false,
                None,
            ),
        )
        .expect("append replay-admission validation incident");
        assert_eq!(
            replay_admission_validation.response_class,
            FailureResponseClass::IsolateScopeHardStop
        );
        assert_eq!(
            replay_admission_validation.reason_class,
            "replay_admission_validation_failure"
        );
        assert_eq!(
            replay_admission_validation.closed_authority,
            ClosedAuthority::ReplayAdmission
        );
        assert_eq!(
            replay_admission_validation.continuity_action,
            ContinuityAction::IsolateScope
        );
        assert_eq!(
            replay_admission_validation.claim_impact,
            ClaimImpact::ScopeIsolated
        );
        assert!(!replay_admission_validation.invalid_segment);
        assert!(!replay_admission_validation.human_resume_required);
        assert!(replay_admission_validation
            .resume_evidence_required
            .is_empty());

        let replay_admission_capacity = append_incident_ledger_entry(
            &ledger_path,
            incident_input(
                IncidentLedgerReason::ReplayAdmissionCapacityExhausted,
                IncidentRecoveryState::OperatorRequired,
                false,
                None,
            ),
        )
        .expect("append replay-admission capacity incident");
        assert_eq!(
            replay_admission_capacity.response_class,
            FailureResponseClass::IsolateScopeHardStop
        );
        assert_eq!(
            replay_admission_capacity.reason_class,
            "replay_admission_capacity_exhausted"
        );
        assert_eq!(
            replay_admission_capacity.closed_authority,
            ClosedAuthority::ReplayAdmission
        );
        assert_eq!(
            replay_admission_capacity.continuity_action,
            ContinuityAction::IsolateScope
        );
        assert_eq!(
            replay_admission_capacity.claim_impact,
            ClaimImpact::ScopeIsolated
        );
        assert!(!replay_admission_capacity.invalid_segment);
        assert!(!replay_admission_capacity.human_resume_required);
        assert!(replay_admission_capacity
            .resume_evidence_required
            .is_empty());

        let retention_floor = append_incident_ledger_entry(
            &ledger_path,
            incident_input(
                IncidentLedgerReason::RetentionFloorBreach,
                IncidentRecoveryState::OperatorRequired,
                false,
                None,
            ),
        )
        .expect("append retention-floor breach incident");
        assert_eq!(
            retention_floor.closed_authority,
            ClosedAuthority::ReplayFloor
        );

        let unsafe_reclamation = append_incident_ledger_entry(
            &ledger_path,
            incident_input(
                IncidentLedgerReason::UnsafeReclamation,
                IncidentRecoveryState::OperatorRequired,
                false,
                None,
            ),
        )
        .expect("append unsafe-reclamation incident");
        assert_eq!(
            unsafe_reclamation.closed_authority,
            ClosedAuthority::RetentionReclamation
        );

        let recovery_hint_audit = append_incident_ledger_entry(
            &ledger_path,
            incident_input(
                IncidentLedgerReason::RecoveryHintAudit,
                IncidentRecoveryState::OperatorRequired,
                false,
                None,
            ),
        )
        .expect("append recovery-hint audit incident");
        assert_eq!(
            recovery_hint_audit.response_class,
            FailureResponseClass::EventOnlyRecover
        );
        assert_eq!(
            recovery_hint_audit.closed_authority,
            ClosedAuthority::NoAuthority
        );

        let capture_admission_pause = append_incident_ledger_entry(
            &ledger_path,
            incident_input(
                IncidentLedgerReason::RuntimeGateCaptureAdmissionPaused,
                IncidentRecoveryState::OperatorRequired,
                false,
                None,
            ),
        )
        .expect("append runtime-gate capture-admission pause incident");
        assert_eq!(
            capture_admission_pause.response_class,
            FailureResponseClass::PauseProgressContinue
        );
        assert_eq!(
            capture_admission_pause.closed_authority,
            ClosedAuthority::CaptureAdmission
        );
        assert_eq!(
            capture_admission_pause.claim_impact,
            ClaimImpact::CaptureAdmissionPaused
        );

        let transport_pause = append_incident_ledger_entry(
            &ledger_path,
            incident_input(
                IncidentLedgerReason::TransportCapabilityRetryPaused,
                IncidentRecoveryState::OperatorRequired,
                false,
                None,
            ),
        )
        .expect("append transport capability pause incident");
        assert_eq!(
            transport_pause.response_class,
            FailureResponseClass::PauseProgressContinue
        );
        assert_eq!(
            transport_pause.closed_authority,
            ClosedAuthority::TransportAck
        );
        assert_eq!(transport_pause.claim_impact, ClaimImpact::AckPaused);

        let _ = std::fs::remove_dir_all(ledger_dir);
    }

    #[test]
    fn inspect_incident_prefix_retains_an_incomplete_frame() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("incident-ledger.log");
        let row = append_incident_ledger_entry(
            &path,
            incident_input(
                IncidentLedgerReason::ValidationFailure,
                IncidentRecoveryState::OperatorRequired,
                false,
                None,
            ),
        )
        .unwrap();
        let complete = std::fs::read(&path).unwrap();
        assert_eq!(inspect_incident_ledger(&complete).unwrap(), vec![row]);
        let mut partial = complete.clone();
        partial.extend_from_slice(&[1, 2, 3]);
        std::fs::write(&path, &partial).unwrap();
        assert!(inspect_incident_ledger(&std::fs::read(&path).unwrap()).is_err());
        assert_eq!(std::fs::read(&path).unwrap(), partial);
        assert_eq!(read_ledger_entries(&path).unwrap().len(), 1);
        assert_eq!(std::fs::read(&path).unwrap(), complete);
        let payload = b"incident";
        let mut frame = (payload.len() as u32).to_le_bytes().to_vec();
        frame.extend_from_slice(payload);
        frame.extend_from_slice(&crc32c_of(payload).to_le_bytes());
        for end in 1..frame.len() {
            let mut bytes = frame.clone();
            bytes.extend_from_slice(&frame[..end]);
            let mut frames = Vec::new();
            assert_eq!(
                inspect_incident_frames(&bytes, |v| frames.push(v)),
                frame.len()
            );
            assert_eq!(frames, vec![&payload[..]]);
            assert_eq!(&bytes[frame.len()..], &frame[..end]);
        }
        let mut corrupt = frame.clone();
        *corrupt.last_mut().unwrap() ^= 1;
        assert_eq!(
            inspect_incident_frames(&corrupt, |_| panic!("corrupt frame")),
            0
        );
        assert!(inspect_incident_ledger(&corrupt).is_err());
        assert!(inspect_incident_ledger(&frame).is_err());
    }

    #[test]
    fn incident_ledger_recovered_entries_require_machine_verifiable_related_incident_expected() {
        let ledger_dir = std::env::temp_dir().join(format!(
            "dcq-incident-recovered-evidence-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos()
        ));
        std::fs::create_dir_all(&ledger_dir).expect("create ledger dir");
        let ledger_path = ledger_dir.join("incident-ledger.log");

        let rebuilding = append_incident_ledger_entry(
            &ledger_path,
            incident_input(
                IncidentLedgerReason::UpstreamGap,
                IncidentRecoveryState::AutoResync,
                true,
                None,
            ),
        )
        .expect("append source incident");

        let error = append_incident_ledger_entry(
            &ledger_path,
            incident_input(
                IncidentLedgerReason::UpstreamGap,
                IncidentRecoveryState::Recovered,
                true,
                Some(rebuilding.ledger_id.saturating_add(100)),
            ),
        )
        .expect_err("recovered entries must reference an existing prior incident");
        assert!(matches!(
            error,
            DcqError::InvalidFormat("related_ledger_id", _)
        ));

        let mut wrong_scope = incident_input(
            IncidentLedgerReason::UpstreamGap,
            IncidentRecoveryState::Recovered,
            true,
            Some(rebuilding.ledger_id),
        );
        wrong_scope.subject = "md.EXAMPLE.other";
        let error = append_incident_ledger_entry(&ledger_path, wrong_scope)
            .expect_err("recovered entries must match the related incident scope");
        assert!(matches!(
            error,
            DcqError::InvalidFormat("related_ledger_id", _)
        ));

        let _ = std::fs::remove_dir_all(ledger_dir);
    }

    #[test]
    fn incident_ledger_append_persists_optional_drill_id_expected() {
        let ledger_dir = std::env::temp_dir().join(format!(
            "dcq-incident-drill-id-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos()
        ));
        std::fs::create_dir_all(&ledger_dir).expect("create ledger dir");
        let ledger_path = ledger_dir.join("incident-ledger.log");

        let record = append_incident_ledger_entry_with_scope_and_drill(
            &ledger_path,
            incident_input(
                IncidentLedgerReason::RecoveryHintAudit,
                IncidentRecoveryState::OperatorRequired,
                false,
                None,
            ),
            Some("dcq_partition:node-a:md.EXAMPLE.market:mv2-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa:nv2-bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"),
            Some("alpha_recovery_drill"),
        )
        .expect("append drill-scoped incident");
        assert_eq!(record.drill_id.as_deref(), Some("alpha_recovery_drill"));

        let entries = read_ledger_entries(&ledger_path).expect("read incident ledger");
        assert_eq!(entries.len(), 1);
        let decoded = decode_incident_ledger_entry(&entries[0]).expect("decode drill incident");
        assert_eq!(decoded.drill_id.as_deref(), Some("alpha_recovery_drill"));

        let error = append_incident_ledger_entry_with_scope_and_drill(
            &ledger_path,
            incident_input(
                IncidentLedgerReason::RecoveryHintAudit,
                IncidentRecoveryState::OperatorRequired,
                false,
                None,
            ),
            None,
            Some(" "),
        )
        .expect_err("empty drill id must be rejected before append");
        assert!(matches!(error, DcqError::Empty("drill_id")));
        assert_eq!(
            read_ledger_entries(&ledger_path)
                .expect("read incident ledger after rejected append")
                .len(),
            1
        );

        let _ = std::fs::remove_dir_all(ledger_dir);
    }

    #[test]
    fn incident_ledger_decode_rejects_failure_response_contradictions_expected() {
        let mut record = incident_record_with_taxonomy(
            FailureResponseClass::IsolateScopeHardStop,
            ClosedAuthority::NoAuthority,
            ContinuityAction::IsolateScope,
            ClaimImpact::ScopeIsolated,
            false,
            Vec::new(),
        );
        let error = decode_incident_ledger_entry(
            &serde_json::to_vec(&record).expect("encode invalid incident record"),
        )
        .expect_err("hard-stop incidents must close an authority");
        assert!(matches!(
            error,
            DcqError::InvalidFormat("closed_authority", _)
        ));

        record = incident_record_with_taxonomy(
            FailureResponseClass::EventOnlyRecover,
            ClosedAuthority::NoAuthority,
            ContinuityAction::PauseProgress,
            ClaimImpact::None,
            false,
            Vec::new(),
        );
        let error = decode_incident_ledger_entry(
            &serde_json::to_vec(&record).expect("encode invalid incident record"),
        )
        .expect_err("event-only incidents must continue retry/recovery");
        assert!(matches!(
            error,
            DcqError::InvalidFormat("continuity_action", _)
        ));

        record = incident_record_with_taxonomy(
            FailureResponseClass::TradingHumanResume,
            ClosedAuthority::NewRisk,
            ContinuityAction::BlockNewRiskUntilResume,
            ClaimImpact::NewRiskBlocked,
            true,
            vec!["resume_token".to_owned()],
        );
        let error = decode_incident_ledger_entry(
            &serde_json::to_vec(&record).expect("encode invalid incident record"),
        )
        .expect_err("DCQ incident ledger must not carry trading_human_resume directly");
        assert!(matches!(
            error,
            DcqError::InvalidFormat("response_class", _)
        ));

        let mut record = incident_record_with_taxonomy(
            FailureResponseClass::IsolateScopeHardStop,
            ClosedAuthority::CaptureAdmission,
            ContinuityAction::IsolateScope,
            ClaimImpact::ScopeIsolated,
            false,
            Vec::new(),
        );
        record.incident_response_class = FailureResponseClass::EventOnlyRecover;
        let error = decode_incident_ledger_entry(
            &serde_json::to_vec(&record).expect("encode mismatched incident response class"),
        )
        .expect_err("incident_response_class must match response_class");
        assert!(matches!(
            error,
            DcqError::InvalidFormat("incident_response_class", _)
        ));

        let mut payload = serde_json::to_value(incident_record_with_taxonomy(
            FailureResponseClass::EventOnlyRecover,
            ClosedAuthority::NoAuthority,
            ContinuityAction::ContinueRetryRecovery,
            ClaimImpact::None,
            false,
            Vec::new(),
        ))
        .expect("encode typed incident record");
        payload["closed_authority"] = serde_json::Value::String("no_authorty".to_owned());
        let error = decode_incident_ledger_entry(
            &serde_json::to_vec(&payload).expect("encode misspelled incident record"),
        )
        .expect_err("incident records must reject misspelled taxonomy enum values");
        assert!(matches!(
            error,
            DcqError::InvalidFormat("incident_ledger_payload", _)
        ));

        let mut record = incident_record_with_taxonomy(
            FailureResponseClass::EventOnlyRecover,
            ClosedAuthority::NoAuthority,
            ContinuityAction::ContinueRetryRecovery,
            ClaimImpact::None,
            false,
            Vec::new(),
        );
        record.drill_id = Some(" ".to_owned());
        let error = decode_incident_ledger_entry(
            &serde_json::to_vec(&record).expect("encode empty-drill incident record"),
        )
        .expect_err("incident records must reject empty drill identifiers");
        assert!(matches!(error, DcqError::Empty("drill_id")));
    }

    #[test]
    fn admission_retry_requires_original_scope_and_complete_frames() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("incident.log");
        let mut pause = incident_input(
            IncidentLedgerReason::RuntimeGateCaptureAdmissionPaused,
            IncidentRecoveryState::OperatorRequired,
            false,
            None,
        );
        pause.detail = "retention_headroom_exhausted";
        let mut recovery = IncidentLedgerAppendInput {
            detail: "retention_headroom_restored",
            recovery_state: IncidentRecoveryState::Recovered,
            related_ledger_id: Some(0),
            ..pause
        };
        let confirm = |input| {
            ensure_capture_admission_transition(
                &path,
                input,
                pause.detail,
                "retention_headroom_restored",
            )
        };
        let read = || {
            outstanding_capture_pause(
                &path,
                &pause,
                &[pause.detail],
                "retention_headroom_restored",
            )
        };
        assert_eq!(read().unwrap(), None);
        assert!(confirm(recovery).is_err());
        assert_eq!(confirm(pause).unwrap(), 0);
        assert_eq!(confirm(pause).unwrap(), 0);
        assert_eq!(read().unwrap(), Some((0, pause.detail)));
        assert!(confirm(IncidentLedgerAppendInput {
            node_id: "node-b",
            ..recovery
        })
        .is_err());
        assert!(confirm(IncidentLedgerAppendInput {
            related_ledger_id: Some(1),
            ..recovery
        })
        .is_err());
        assert!(ensure_capture_admission_transition(
            &path,
            recovery,
            "independent_pause",
            "retention_headroom_restored"
        )
        .is_err());
        assert_eq!(confirm(recovery).unwrap(), 1);
        assert_eq!(confirm(recovery).unwrap(), 1);
        assert!(confirm(IncidentLedgerAppendInput {
            detail: "other_recovery",
            ..recovery
        })
        .is_err());
        assert_eq!(read().unwrap(), None);
        assert_eq!(confirm(pause).unwrap(), 2);
        assert!(confirm(recovery).is_err());
        recovery.related_ledger_id = Some(2);
        let mut bytes = std::fs::read(&path).unwrap();
        bytes.extend_from_slice(&[2, 0, 0]);
        std::fs::write(&path, &bytes).unwrap();
        assert!(confirm(recovery).is_err());
        assert!(read().is_err());
        assert_eq!(std::fs::read(&path).unwrap(), bytes);

        // A subsequent legitimate pause must not conceal the wrong recovery.
        let mixed = dir.path().join("mixed");
        append_incident_ledger_entry(&mixed, pause).unwrap();
        append_incident_ledger_entry(
            &mixed,
            IncidentLedgerAppendInput {
                detail: "other_recovery",
                related_ledger_id: Some(0),
                ..recovery
            },
        )
        .unwrap();
        append_incident_ledger_entry(&mixed, pause).unwrap();
        assert!(outstanding_capture_pause(
            &mixed,
            &pause,
            &[pause.detail],
            "retention_headroom_restored"
        )
        .is_err());

        for (file, scope, drill) in [
            ("scope", Some("device:other"), None),
            ("drill", None, Some("exercise-a")),
        ] {
            let alternate = dir.path().join(file);
            append_incident_ledger_entry_with_scope_and_drill(&alternate, pause, scope, drill)
                .unwrap();
            recovery.related_ledger_id = Some(0);
            assert!(ensure_capture_admission_transition(
                &alternate,
                recovery,
                pause.detail,
                "retention_headroom_restored"
            )
            .is_err());
            assert_eq!(read_ledger_entries(&alternate).unwrap().len(), 1);
        }
    }

    fn incident_input(
        reason: IncidentLedgerReason,
        recovery_state: IncidentRecoveryState,
        invalid_segment: bool,
        related_ledger_id: Option<u64>,
    ) -> IncidentLedgerAppendInput<'static> {
        IncidentLedgerAppendInput {
            node_id: "node-a",
            subject: "md.EXAMPLE.market",
            payload_lineage_id: "mv2-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            normalization_profile_id: "nv2-bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
            segment_id: None,
            reason,
            detail: "taxonomy validation",
            expected_seq: None,
            observed_seq: None,
            recovery_state,
            invalid_segment,
            related_ledger_id,
        }
    }

    fn incident_record_with_taxonomy(
        response_class: FailureResponseClass,
        closed_authority: ClosedAuthority,
        continuity_action: ContinuityAction,
        claim_impact: ClaimImpact,
        human_resume_required: bool,
        resume_evidence_required: Vec<String>,
    ) -> IncidentLedgerRecord {
        IncidentLedgerRecord {
            ledger_id: 0,
            ts_recorded_ns: 1,
            node_id: "node-a".to_owned(),
            subject: "md.EXAMPLE.market".to_owned(),
            payload_lineage_id: "mv2-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_owned(),
            normalization_profile_id: "nv2-bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb".to_owned(),
            segment_id: DCQ_U64_UNDEF,
            reason: IncidentLedgerReason::ValidationFailure,
            detail: "taxonomy validation".to_owned(),
            incident_response_class: response_class,
            response_class,
            affected_scope: "md.EXAMPLE.market".to_owned(),
            reason_class: "validation_failure".to_owned(),
            closed_authority,
            continuity_action,
            claim_impact,
            human_resume_required,
            resume_evidence_required,
            drill_id: None,
            expected_seq: None,
            observed_seq: None,
            recovery_state: IncidentRecoveryState::OperatorRequired,
            invalid_segment: false,
            related_ledger_id: None,
        }
    }

    #[test]
    fn concurrent_incident_ledger_appends_preserve_monotonic_ids_expected() {
        let ledger_dir = std::env::temp_dir().join(format!(
            "dcq-incident-ledger-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos()
        ));
        std::fs::create_dir_all(&ledger_dir).expect("create ledger dir");
        let ledger_path = ledger_dir.join("incident-ledger.log");

        std::thread::scope(|scope| {
            for worker in 0..8u64 {
                let ledger_path = ledger_path.clone();
                scope.spawn(move || {
                    for attempt in 0..8u64 {
                        let detail = format!("worker={worker} attempt={attempt}");
                        append_incident_ledger_entry(
                            &ledger_path,
                            IncidentLedgerAppendInput {
                                node_id: "node-a",
                                subject: "md.EXAMPLE.market",
                                payload_lineage_id: "map-v1",
                                normalization_profile_id: "norm-v1",
                                segment_id: None,
                                reason: IncidentLedgerReason::ValidationFailure,
                                detail: detail.as_str(),
                                expected_seq: None,
                                observed_seq: None,
                                recovery_state: IncidentRecoveryState::OperatorRequired,
                                invalid_segment: false,
                                related_ledger_id: None,
                            },
                        )
                        .expect("append concurrent incident");
                    }
                });
            }
        });

        let entries = read_ledger_entries(&ledger_path).expect("read incident ledger");
        assert_eq!(entries.len(), 64);
        for (expected_id, payload) in entries.iter().enumerate() {
            let record = decode_incident_ledger_entry(payload).expect("decode incident");
            assert_eq!(record.ledger_id, expected_id as u64);
        }

        let _ = std::fs::remove_dir_all(ledger_dir);
    }
}
