#![cfg(feature = "failpoints")]
//! Process interruption with the OS page cache intact. Machine power loss
//! needs a separate storage experiment.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use dcq::{
    alias_normalization_profile_id, alias_payload_lineage_id, append_manifest_entry,
    format_segment_file_name, format_segment_staging_file_name, prepare_new_segment,
    publish_sealed_segment, read_manifest_entries, recover_segment_with_config,
    scan_partition_segments, validate_power_loss_crash_points, AppendLimits, BarrierBackend,
    DcqIdentity, DcqKind, ManifestEntry, PublishSealedSegmentInput, RecoveryScanConfig,
    RuntimeDurabilityAppender, RuntimeDurabilityState, SegmentState, TailerCommitted,
    DCQ_U64_UNDEF, POWER_LOSS_CRASH_POINTS_V1,
};

// Two distinct groups isolate the last valid marker from the interrupted one.
const FIRST: &[u8] = b"first raw group";
const NEXT: &[u8] = b"other raw group";
const BYPASSED: i32 = 71;

fn partition(root: &Path) -> (PathBuf, DcqIdentity) {
    let id = DcqIdentity::new(
        "node-1",
        "md.EXAMPLE.market",
        alias_payload_lineage_id(b"map-v1"),
        alias_normalization_profile_id(b"norm-v1"),
    )
    .unwrap();
    let dir = root
        .join(id.node_id.as_str())
        .join(DcqKind::Raw.as_str())
        .join(id.subject.as_str())
        .join(id.payload_lineage_id.as_str())
        .join(id.normalization_profile_id.as_str());
    (dir, id)
}

fn empty_segment(root: &Path) -> (dcq::PreparedSegment, RuntimeDurabilityAppender) {
    let (dir, id) = partition(root);
    let segment = prepare_new_segment(&dir, DcqKind::Raw, 1, 0, 1, 2 << 20, id).unwrap();
    let limits = AppendLimits {
        max_record_bytes: 1024,
        max_raw_record_bytes: 1024,
        records_bytes_max: 8192,
        block_bytes_total_max: 65536,
        require_single_pass_crc32c: true,
        page_size: 0,
    };
    let appender = RuntimeDurabilityAppender::new(
        &segment.path,
        limits,
        BarrierBackend::Syscall,
        RuntimeDurabilityState::default(),
    )
    .unwrap();
    (segment, appender)
}

fn setup(root: &Path) -> (dcq::PreparedSegment, RuntimeDurabilityAppender, u64) {
    let (segment, mut appender) = empty_segment(root);
    let first = appender.commit_raw_payload(FIRST).unwrap();
    assert_eq!(first.committed_group_id, 1);
    (segment, appender, first.committed_end_bytes)
}

fn entry(end: u64) -> ManifestEntry {
    ManifestEntry {
        file_id: 1,
        segment_gen: 0,
        segment_id: 1 << 16,
        created_ns: 1,
        closed_end_bytes: end,
    }
}

fn site(point: &str) -> &'static str {
    match point {
        "CP-008" | "CP-009" => "append/seal/raw.rs",
        "CP-010" => "runtime/durability/appender/payloads.rs",
        "CP-011" | "CP-001" | "CP-002" | "CP-003" => "barrier/apply_prepared_barrier.rs",
        "CP-004" => "barrier/durability_fence.rs",
        "CP-006" => "prepare.rs",
        "CP-013" => "manifest.rs",
        "CP-014" | "CP-015" | "CP-016" | "CP-017" | "CP-018" => "lifecycle.rs",
        _ => panic!("unmapped crash point {point}"),
    }
}

#[test]
#[ignore = "only the parent may start this subprocess"]
fn process_crash_child() {
    let root = PathBuf::from(std::env::var_os("DCQ_CRASH_DIR").unwrap());
    let point = std::env::var("DCQ_CRASH_PHASE").unwrap();
    let first_write = std::env::var_os("DCQ_INTERRUPT_FIRST_WRITE").is_some();
    let (segment, mut appender, first_end) = if first_write {
        let (segment, appender) = empty_segment(&root);
        (segment, appender, dcq::DATA_START as u64)
    } else {
        setup(&root)
    };
    let (dir, id) = partition(&root);
    let expected = point.clone();
    let ack = root.join("ack");
    fail::on_hit(move |actual, location| {
        // Several owners use the same numerical identifier.
        if actual != expected
            || !Path::new(location.file()).ends_with(Path::new("src/dcq/src").join(site(&expected)))
        {
            return;
        }
        let deadline = Instant::now() + Duration::from_secs(20);
        let temp = ack.with_extension("partial");
        let row = (std::process::id(), actual, location.file(), location.line());
        fs::write(&temp, serde_json::to_vec(&row).unwrap()).unwrap();
        fs::rename(temp, &ack).unwrap();
        while let Some(remaining) = deadline.checked_duration_since(Instant::now()) {
            std::thread::park_timeout(remaining);
        }
        std::process::exit(72);
    });
    if first_write {
        appender.commit_raw_payload(FIRST).unwrap();
    } else if std::env::var_os("DCQ_BYPASS_SEAL").is_some() {
        // CP-014 in marker publication must not count as CP-014 in sealing.
        appender.commit_raw_payload(NEXT).unwrap();
    } else {
        match site(&point) {
            "prepare.rs" => {
                prepare_new_segment(&dir, DcqKind::Raw, 2, 0, 2, 2 << 20, id).unwrap();
            }
            "manifest.rs" => {
                append_manifest_entry(&dir.join("segments.manifest"), entry(first_end)).unwrap();
            }
            "lifecycle.rs" => {
                drop(appender);
                publish_sealed_segment(PublishSealedSegmentInput {
                    path: &segment.path,
                    current_header: &segment.header,
                    committed_end_bytes: first_end,
                    record_count: 1,
                    data_record_count: 1,
                    candidate_seq_max: DCQ_U64_UNDEF,
                    has_in_flight_commits: false,
                })
                .unwrap();
            }
            _ => {
                appender.commit_raw_payload(NEXT).unwrap();
            }
        }
    }
    std::process::exit(BYPASSED);
}

#[derive(Clone, Copy)]
enum Operation {
    AfterFirstCommit,
    FirstWrite,
    BypassSeal,
}

fn interrupt(root: &Path, point: &str, operation: Operation) -> Result<String, i32> {
    let mut command = Command::new(std::env::current_exe().unwrap());
    command
        .args(["--ignored", "--exact", "process_crash_child", "--nocapture"])
        .env("DCQ_CRASH_DIR", root)
        .env("DCQ_CRASH_PHASE", point)
        .env_remove("DCQ_BYPASS_SEAL")
        .env_remove("DCQ_INTERRUPT_FIRST_WRITE")
        .stdout(Stdio::null());
    match operation {
        Operation::FirstWrite => {
            command.env("DCQ_INTERRUPT_FIRST_WRITE", "1");
        }
        Operation::BypassSeal => {
            command.env("DCQ_BYPASS_SEAL", "1");
        }
        Operation::AfterFirstCommit => {}
    }
    let mut child = command.spawn().unwrap();
    let ack = root.join("ack");
    let deadline = Instant::now() + Duration::from_secs(10);
    let result = loop {
        if let Some(status) = child.try_wait().unwrap() {
            return Err(status.code().unwrap_or(-1));
        }
        if ack.exists() {
            break fs::read(ack);
        }
        if Instant::now() >= deadline {
            break Err(std::io::ErrorKind::TimedOut.into());
        }
        std::thread::sleep(Duration::from_millis(5));
    };
    let killed = child.kill();
    let status = child.wait().unwrap();
    killed.unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::process::ExitStatusExt;
        assert_eq!(status.signal(), Some(9));
    }
    #[cfg(windows)]
    assert_eq!(status.code(), Some(1));
    let (pid, observed, file, line): (u32, String, String, u32) =
        serde_json::from_slice(&result.unwrap()).unwrap();
    assert_eq!(pid, child.id());
    assert_eq!(observed, point);
    assert!(Path::new(&file).ends_with(Path::new("src/dcq/src").join(site(point))) && line > 0);
    if matches!(operation, Operation::FirstWrite) {
        println!("first-write phase={observed} site={file}:{line} pid={pid}");
    } else {
        println!("process-crash phase={observed} site={file}:{line} pid={pid}");
    }
    Ok(observed)
}

#[test]
fn unrelated_marker_hook_cannot_acknowledge_seal() {
    let temp = tempfile::tempdir().unwrap();
    assert_eq!(
        interrupt(temp.path(), "CP-014", Operation::BypassSeal),
        Err(BYPASSED)
    );
    assert!(!temp.path().join("ack").exists());
}

#[test]
fn process_crash_recovers_exact_marker_prefix() {
    let reference = tempfile::tempdir().unwrap();
    let (original, mut writer, first_end) = setup(reference.path());
    let second_end = writer.commit_raw_payload(NEXT).unwrap().committed_end_bytes;
    drop(writer);
    let mut expected = TailerCommitted::new(&original.path);
    let blocks = [first_end, second_end].map(|end| {
        expected
            .next_committed_block(end)
            .unwrap()
            .unwrap()
            .to_vec()
    });
    // The first group has no committed predecessor. Distinguish an interrupted
    // slot from an unused slot, then check what survives in the OS page cache.
    for (phase, committed) in [("CP-011", false), ("CP-003", true)] {
        let temp = tempfile::tempdir().unwrap();
        interrupt(temp.path(), phase, Operation::FirstWrite).unwrap();
        let (dir, _) = partition(temp.path());
        let path = dir.join(format_segment_file_name(1).unwrap());
        assert_eq!(
            dcq::read_segment_header(&path).unwrap().segment_state,
            SegmentState::Active
        );
        let slots = dcq::read_commit_marker_slots(&path).unwrap();
        assert!(slots.slot0_parse_ok);
        assert_eq!(slots.slot0, dcq::CommitMarker::empty());
        assert_eq!(slots.slot1_parse_ok, committed);
        assert!(!dcq::has_initial_commit_markers(&path).unwrap());
        let scan = dcq::inspect_segment_read_only_with_config(&path, RecoveryScanConfig::default())
            .unwrap();
        let end = if committed {
            first_end
        } else {
            dcq::DATA_START as u64
        };
        assert_eq!(scan.committed_end_bytes, end);
        assert_eq!(scan.durable_committed_end_bytes, end);
        assert_eq!(scan.committed_group_id, u64::from(committed));
        assert_eq!(scan.raw_record_range, committed.then_some(0..1));
        assert_eq!(scan.scan_validated_end, first_end);
        let mut tailer = TailerCommitted::new(&path);
        assert_eq!(
            tailer.next_committed_block(end).unwrap(),
            committed.then_some(blocks[0].as_slice())
        );
        assert!(tailer.next_committed_block(end).unwrap().is_none());
    }
    let mut observed = Vec::new();
    for point in POWER_LOSS_CRASH_POINTS_V1
        .into_iter()
        .chain(["CP-001", "CP-002"])
    {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path();
        let phase = interrupt(root, point, Operation::AfterFirstCommit).unwrap_or_else(|code| {
            panic!("operation exited {code} before {point} at {}", site(point))
        });
        let (dir, _) = partition(root);
        let path = dir.join(format_segment_file_name(1).unwrap());
        let entries = scan_partition_segments(&dir).unwrap();
        assert_eq!(entries.len(), 1, "{phase}");
        assert_eq!(entries[0].path, path);
        match site(&phase) {
            "prepare.rs" => {
                assert!(dir
                    .join(format_segment_staging_file_name(2).unwrap())
                    .is_file());
                assert!(!dir.join(format_segment_file_name(2).unwrap()).exists());
            }
            "manifest.rs" => assert_eq!(
                read_manifest_entries(&dir.join("segments.manifest")).unwrap(),
                [entry(first_end)]
            ),
            "lifecycle.rs" => {
                let sealed = matches!(phase.as_str(), "CP-017" | "CP-018");
                assert_eq!(
                    entries[0].segment_state,
                    if sealed {
                        SegmentState::Sealed
                    } else {
                        SegmentState::Sealing
                    }
                );
                assert_eq!(entries[0].is_validated_sealed(), sealed);
            }
            _ => {}
        }
        // The CRC is visible after CP-002 on a live kernel. Only CP-004
        // observes the successful fence return.
        let groups = if matches!(phase.as_str(), "CP-002" | "CP-003" | "CP-004") {
            2
        } else {
            1
        };
        let end = if groups == 2 { second_end } else { first_end };
        let recovery = recover_segment_with_config(
            &path,
            RecoveryScanConfig {
                replay_index_checkpoint_required: false,
                ..RecoveryScanConfig::default()
            },
        )
        .unwrap_or_else(|err| panic!("recovery at {phase}: {err}"));
        assert_eq!(recovery.committed_group_id, groups, "{phase}");
        assert_eq!(recovery.durable_committed_end_bytes, end, "{phase}");
        assert_eq!(recovery.committed_end_bytes, end, "{phase}");
        assert_eq!(recovery.raw_record_range, Some(0..groups), "{phase}");
        let mut tailer = TailerCommitted::new(&path);
        for block in &blocks[..groups as usize] {
            assert_eq!(
                tailer.next_committed_block(end).unwrap().unwrap(),
                block,
                "{phase}"
            );
        }
        assert!(tailer.next_committed_block(end).unwrap().is_none());
        observed.push(phase);
    }
    validate_power_loss_crash_points(&observed.iter().map(String::as_str).collect::<Vec<_>>())
        .unwrap();
}
