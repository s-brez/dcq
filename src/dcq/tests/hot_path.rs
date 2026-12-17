use std::path::Path;

use dcq::{enforce_hot_path_policy, HotPathObservationCounts};

#[test]
fn no_syscall_alloc_in_writer() {
    enforce_hot_path_policy(false, true, false, &[], HotPathObservationCounts::default())
        .expect("hot path clean");
    assert!(enforce_hot_path_policy(
        false,
        true,
        false,
        &["futex"],
        HotPathObservationCounts::default(),
    )
    .is_err());
    assert!(enforce_hot_path_policy(
        false,
        true,
        false,
        &[],
        HotPathObservationCounts {
            observed_alloc_count: 1,
            ..HotPathObservationCounts::default()
        },
    )
    .is_err());
    assert!(enforce_hot_path_policy(
        false,
        true,
        false,
        &[],
        HotPathObservationCounts {
            observed_lock_count: 1,
            ..HotPathObservationCounts::default()
        },
    )
    .is_err());
    assert!(enforce_hot_path_policy(
        false,
        true,
        false,
        &[],
        HotPathObservationCounts {
            observed_formatting_count: 1,
            ..HotPathObservationCounts::default()
        },
    )
    .is_err());
    assert!(enforce_hot_path_policy(
        false,
        true,
        false,
        &[],
        HotPathObservationCounts {
            observed_atomic_rmw_count: 1,
            ..HotPathObservationCounts::default()
        },
    )
    .is_err());

    enforce_hot_path_policy(true, true, false, &[], HotPathObservationCounts::default())
        .expect("hot path clean");
    assert!(enforce_hot_path_policy(
        true,
        true,
        false,
        &["futex"],
        HotPathObservationCounts::default(),
    )
    .is_err());
    assert!(enforce_hot_path_policy(
        true,
        true,
        false,
        &[],
        HotPathObservationCounts {
            observed_alloc_count: 1,
            ..HotPathObservationCounts::default()
        },
    )
    .is_err());
    assert!(enforce_hot_path_policy(
        true,
        true,
        false,
        &[],
        HotPathObservationCounts {
            observed_lock_count: 1,
            ..HotPathObservationCounts::default()
        },
    )
    .is_err());
    assert!(enforce_hot_path_policy(
        true,
        true,
        false,
        &[],
        HotPathObservationCounts {
            observed_formatting_count: 1,
            ..HotPathObservationCounts::default()
        },
    )
    .is_err());
    assert!(enforce_hot_path_policy(
        true,
        true,
        false,
        &[],
        HotPathObservationCounts {
            observed_atomic_rmw_count: 1,
            ..HotPathObservationCounts::default()
        },
    )
    .is_err());
}

#[test]
fn shared_vcpu_wake_syscalls_only_allowed_expected() {
    enforce_hot_path_policy(
        true,
        true,
        true,
        &["futex", "sched_yield"],
        HotPathObservationCounts::default(),
    )
    .expect("shared-vcpu wake syscalls are permitted");
    assert!(enforce_hot_path_policy(
        true,
        true,
        true,
        &["futex", "clock_gettime"],
        HotPathObservationCounts::default(),
    )
    .is_err());
}

fn cold_metric_reference(source: &str) -> Option<&'static str> {
    let compact: String = source.chars().filter(|ch| !ch.is_whitespace()).collect();
    [
        "runtime_gate_metrics_registry",
        "render_runtime_gate_metrics_prometheus",
        "render_prometheus(",
        "publish_dcq_hot_snapshot_to_registry",
        "publish_dcq_hot_snapshot_to_runtime_gate_registry",
        "ColdMetricsRegistry",
        "DcqMetricsRegistry",
        "record_event_in",
        "record_event_out",
        "stats_submit",
        "record_ack",
        "record_redelivery",
        "set_consumer_lag",
        "force_snapshot_now",
        "publish_latest_to_registry(",
        "DcqColdMetricPublisher",
        "dcq_hot_metric_snapshot_publisher(",
    ]
    .into_iter()
    .find(|term| compact.contains(term))
}

fn check_metric_references(path: &Path) -> usize {
    assert!(!path.is_symlink(), "unexpected link {}", path.display());
    if path.is_dir() {
        return path
            .read_dir()
            .unwrap()
            .map(|entry| check_metric_references(&entry.unwrap().path()))
            .sum();
    }
    if path.extension().is_none_or(|ext| ext != "rs") {
        return 0;
    }
    let source = std::fs::read_to_string(path).unwrap();
    assert!(!source.trim().is_empty(), "empty source {}", path.display());
    if let Some(term) = cold_metric_reference(&source) {
        panic!("{} references {term} on the hot path", path.display());
    }
    1
}

#[test]
fn queue_hot_paths_exclude_cold_metrics() {
    assert_eq!(
        cold_metric_reference("publisher.publish_latest_to_registry \n (&registry)"),
        Some("publish_latest_to_registry(")
    );
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    for module in [
        "append.rs",
        "append",
        "barrier.rs",
        "barrier",
        "ingest.rs",
        "ingest",
        "replay_admission.rs",
        "replay_admission",
        "runtime/durability.rs",
        "runtime/durability",
        "writeback.rs",
        "acceptance_cursor.rs",
        "tailer.rs",
        "tailer",
    ] {
        assert!(
            check_metric_references(&root.join(module)) > 0,
            "no Rust sources under {module}"
        );
    }
}
