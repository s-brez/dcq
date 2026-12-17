use super::{ColdMetricsRegistry, MetricType};

#[test]
fn metrics_registry_updates_existing_families_expected() {
    let registry = ColdMetricsRegistry::new();

    registry.inc_counter("counter", 2).unwrap();
    registry.inc_counter("counter", 3).unwrap();
    assert_eq!(registry.counter_value("counter").unwrap(), 5);

    registry.set_gauge("gauge", 7).unwrap();
    registry.set_gauge("gauge", 11).unwrap();
    assert_eq!(registry.gauge_value("gauge").unwrap(), 11);

    registry.record_histogram("histogram", 9).unwrap();
    registry.record_histogram("histogram", 13).unwrap();
    assert_eq!(registry.histogram_count("histogram").unwrap(), 2);
}

#[test]
fn metrics_registry_preseeded_families_update_expected() {
    let registry = ColdMetricsRegistry::new();

    registry
        .preseed_family(
            "dcq_replay_admission_forced_small_total",
            MetricType::Counter,
        )
        .unwrap();
    registry
        .inc_counter("dcq_replay_admission_forced_small_total", 1)
        .unwrap();

    assert_eq!(
        registry
            .counter_value("dcq_replay_admission_forced_small_total")
            .unwrap(),
        1
    );
}

#[test]
fn metrics_registry_render_prometheus_describes_rendered_families_expected() {
    let registry = ColdMetricsRegistry::new();

    registry
        .set_counter(
            "dcq_records_total{partition_label_set_id=\"1\",dcq_kind=\"raw\"}",
            4,
        )
        .unwrap();
    registry
        .set_gauge("dcq_partition_state{partition_label_set_id=\"1\"}", 2)
        .unwrap();

    let rendered = registry.render_prometheus().unwrap();

    assert!(rendered.contains("# HELP dcq_records_total DCQ cold-published metric.\n"));
    assert!(rendered.contains("# TYPE dcq_records_total counter\n"));
    assert!(
        rendered.contains("dcq_records_total{partition_label_set_id=\"1\",dcq_kind=\"raw\"} 4\n")
    );
    assert!(rendered.contains("# HELP dcq_partition_state DCQ cold-published metric.\n"));
    assert!(rendered.contains("# TYPE dcq_partition_state gauge\n"));
    assert!(rendered.contains("dcq_partition_state{partition_label_set_id=\"1\"} 2\n"));
}
