//! DCQ cold metrics registry helpers.

use std::collections::{HashMap, HashSet};
use std::fmt::Write as FmtWrite;
use std::fs::OpenOptions;
use std::io::Write;
use std::path::Path;
use std::sync::{LazyLock, Mutex};

use data_encoding::BASE32HEX_NOPAD;
use hdrhistogram::Histogram;
use serde::{Deserialize, Serialize};

use crate::error::{DcqError, Result};
use crate::identity::DcqKind;

/// Metric family type.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MetricType {
    /// Counter family.
    Counter,
    /// Gauge family.
    Gauge,
    /// Histogram family.
    Histogram,
}

/// Cold in-memory metrics registry.
#[derive(Debug, Default)]
pub struct ColdMetricsRegistry {
    counters: Mutex<HashMap<String, u64>>,
    gauges: Mutex<HashMap<String, u64>>,
    histograms: Mutex<HashMap<String, Histogram<u64>>>,
}

impl ColdMetricsRegistry {
    /// Create empty registry.
    pub fn new() -> Self {
        Self::default()
    }

    /// Increment counter by value.
    pub fn inc_counter(&self, name: &str, by: u64) -> Result<()> {
        let mut counters = self
            .counters
            .lock()
            .map_err(|_| DcqError::FailClosed("metrics counter lock poisoned"))?;
        if let Some(value) = counters.get_mut(name) {
            *value = value.saturating_add(by);
        } else {
            counters.insert(name.to_owned(), by);
        }
        Ok(())
    }

    /// Set counter to an absolute value from a cold-published snapshot.
    pub fn set_counter(&self, name: &str, value: u64) -> Result<()> {
        let mut counters = self
            .counters
            .lock()
            .map_err(|_| DcqError::FailClosed("metrics counter lock poisoned"))?;
        if let Some(current) = counters.get_mut(name) {
            *current = value;
        } else {
            counters.insert(name.to_owned(), value);
        }
        Ok(())
    }

    /// Set gauge value.
    pub fn set_gauge(&self, name: &str, value: u64) -> Result<()> {
        let mut gauges = self
            .gauges
            .lock()
            .map_err(|_| DcqError::FailClosed("metrics gauge lock poisoned"))?;
        if let Some(current) = gauges.get_mut(name) {
            *current = value;
        } else {
            gauges.insert(name.to_owned(), value);
        }
        Ok(())
    }

    /// Record one histogram sample.
    pub fn record_histogram(&self, name: &str, value: u64) -> Result<()> {
        let mut histograms = self
            .histograms
            .lock()
            .map_err(|_| DcqError::FailClosed("metrics histogram lock poisoned"))?;
        let histogram = match histograms.get_mut(name) {
            Some(histogram) => histogram,
            None => {
                histograms.insert(
                    name.to_owned(),
                    Histogram::<u64>::new_with_bounds(1, 60_000_000, 3)
                        .expect("valid histogram bounds"),
                );
                histograms
                    .get_mut(name)
                    .expect("histogram key inserted immediately before lookup")
            }
        };
        histogram
            .record(value)
            .map_err(|_| DcqError::FailClosed("histogram record failed"))?;
        Ok(())
    }

    /// Snapshot one counter.
    pub fn counter_value(&self, name: &str) -> Result<u64> {
        let counters = self
            .counters
            .lock()
            .map_err(|_| DcqError::FailClosed("metrics counter lock poisoned"))?;
        Ok(counters.get(name).copied().unwrap_or(0))
    }

    /// Snapshot one gauge.
    pub fn gauge_value(&self, name: &str) -> Result<u64> {
        let gauges = self
            .gauges
            .lock()
            .map_err(|_| DcqError::FailClosed("metrics gauge lock poisoned"))?;
        Ok(gauges.get(name).copied().unwrap_or(0))
    }

    /// Snapshot histogram count.
    pub fn histogram_count(&self, name: &str) -> Result<u64> {
        let histograms = self
            .histograms
            .lock()
            .map_err(|_| DcqError::FailClosed("metrics histogram lock poisoned"))?;
        Ok(histograms.get(name).map(|h| h.len()).unwrap_or(0))
    }

    /// Render cold-published counters and gauges as Prometheus text.
    #[cold]
    #[inline(never)]
    pub fn render_prometheus(&self) -> Result<String> {
        let counters = {
            let counters = self
                .counters
                .lock()
                .map_err(|_| DcqError::FailClosed("metrics counter lock poisoned"))?;
            let mut values = counters
                .iter()
                .filter(|(name, _)| metric_series_is_renderable(name))
                .map(|(name, value)| (name.clone(), *value))
                .collect::<Vec<_>>();
            values.sort_by(|left, right| left.0.cmp(&right.0));
            values
        };
        let gauges = {
            let gauges = self
                .gauges
                .lock()
                .map_err(|_| DcqError::FailClosed("metrics gauge lock poisoned"))?;
            let mut values = gauges
                .iter()
                .filter(|(name, _)| metric_series_is_renderable(name))
                .map(|(name, value)| (name.clone(), *value))
                .collect::<Vec<_>>();
            values.sort_by(|left, right| left.0.cmp(&right.0));
            values
        };
        let mut out = String::new();
        let mut described_families = HashSet::new();
        for (name, value) in counters {
            write_prometheus_sample(&mut out, &mut described_families, "counter", &name, value);
        }
        for (name, value) in gauges {
            write_prometheus_sample(&mut out, &mut described_families, "gauge", &name, value);
        }
        Ok(out)
    }

    fn preseed_family(&self, name: &'static str, metric_type: MetricType) -> Result<()> {
        match metric_type {
            MetricType::Counter => {
                let mut counters = self
                    .counters
                    .lock()
                    .map_err(|_| DcqError::FailClosed("metrics counter lock poisoned"))?;
                counters.entry(name.to_owned()).or_insert(0);
            }
            MetricType::Gauge => {
                let mut gauges = self
                    .gauges
                    .lock()
                    .map_err(|_| DcqError::FailClosed("metrics gauge lock poisoned"))?;
                gauges.entry(name.to_owned()).or_insert(0);
            }
            MetricType::Histogram => {
                let mut histograms = self
                    .histograms
                    .lock()
                    .map_err(|_| DcqError::FailClosed("metrics histogram lock poisoned"))?;
                histograms.entry(name.to_owned()).or_insert_with(|| {
                    Histogram::<u64>::new_with_bounds(1, 60_000_000, 3)
                        .expect("valid histogram bounds")
                });
            }
        }
        Ok(())
    }
}

fn metric_series_is_renderable(name: &str) -> bool {
    !name.contains("...") && !name.contains('|')
}

fn metric_family_name(series: &str) -> &str {
    series.split_once('{').map_or(series, |(family, _)| family)
}

fn write_prometheus_sample(
    out: &mut String,
    described_families: &mut HashSet<String>,
    metric_type: &'static str,
    name: &str,
    value: u64,
) {
    let family = metric_family_name(name);
    if described_families.insert(family.to_owned()) {
        let _ = writeln!(out, "# HELP {family} DCQ cold-published metric.");
        let _ = writeln!(out, "# TYPE {family} {metric_type}");
    }
    let _ = writeln!(out, "{name} {value}");
}

static RUNTIME_GATE_METRICS: LazyLock<ColdMetricsRegistry> =
    LazyLock::new(ColdMetricsRegistry::new);

/// Shared runtime-gate metrics registry for fail-closed gate emissions.
pub fn runtime_gate_metrics_registry() -> &'static ColdMetricsRegistry {
    &RUNTIME_GATE_METRICS
}

/// Render runtime-gate cold metrics for cold snapshot publishers.
#[cold]
#[inline(never)]
pub fn render_runtime_gate_metrics_prometheus() -> Result<String> {
    runtime_gate_metrics_registry().render_prometheus()
}

/// Preseed runtime-gate metric families before any capture hot loop starts.
pub fn initialize_runtime_gate_metrics_registry() -> Result<()> {
    validate_required_metric_family_catalog()?;
    let registry = runtime_gate_metrics_registry();
    for (name, metric_type) in required_cert_metric_families()
        .iter()
        .chain(required_ingest_metric_families().iter())
    {
        registry.preseed_family(name, *metric_type)?;
    }
    Ok(())
}

/// Emit startup-recovery hint counters on runtime gate paths.
pub fn emit_recovery_hint_counters(
    hint_conflicts_total: u64,
    degraded_hints_total: u64,
) -> Result<()> {
    let registry = runtime_gate_metrics_registry();
    if hint_conflicts_total > 0 {
        registry.inc_counter("dcq_recovery_hint_conflicts_total", hint_conflicts_total)?;
    }
    if degraded_hints_total > 0 {
        registry.inc_counter("dcq_recovery_hints_degraded_total", degraded_hints_total)?;
    }
    Ok(())
}

/// Emit publisher-tailer hint degradation counters on runtime gate paths.
pub fn emit_publisher_hint_counters(degraded_hints: bool, ioprio_degraded: bool) -> Result<()> {
    let registry = runtime_gate_metrics_registry();
    if degraded_hints {
        registry.inc_counter("dcq_recovery_hints_degraded_total", 1)?;
    }
    if ioprio_degraded {
        registry.inc_counter("dcq_ioprio_failures_total", 1)?;
    }
    Ok(())
}

/// Emit scrubber IO-priority degradation counters on runtime gate paths.
pub fn emit_scrubber_ioprio_counters(ioprio_degraded: bool) -> Result<()> {
    if !ioprio_degraded {
        return Ok(());
    }
    runtime_gate_metrics_registry().inc_counter("dcq_ioprio_failures_total", 1)
}

/// Compute fixed-cardinality partition label hash:
/// BLAKE3-256 + base32hex lowercase (no padding).
pub fn partition_metric_label_hash(
    node_id: &str,
    dcq_kind: DcqKind,
    subject: &str,
    payload_lineage_id: &str,
    normalization_profile_id: &str,
) -> String {
    let mut hasher = blake3::Hasher::new();
    hasher.update(node_id.as_bytes());
    hasher.update(&[0x1f]);
    hasher.update(dcq_kind.as_str().as_bytes());
    hasher.update(&[0x1f]);
    hasher.update(subject.as_bytes());
    hasher.update(&[0x1f]);
    hasher.update(payload_lineage_id.as_bytes());
    hasher.update(&[0x1f]);
    hasher.update(normalization_profile_id.as_bytes());
    BASE32HEX_NOPAD
        .encode(hasher.finalize().as_bytes())
        .to_ascii_lowercase()
}

/// Compute readiness headroom using stricter of bytes vs seconds.
pub fn readiness_headroom_bytes_equivalent(
    retention_headroom_bytes: u64,
    retention_headroom_seconds: u64,
    expected_peak_ingest_bytes_per_sec: u64,
) -> u64 {
    let seconds_equivalent =
        retention_headroom_seconds.saturating_mul(expected_peak_ingest_bytes_per_sec);
    retention_headroom_bytes.min(seconds_equivalent)
}

/// Required v1 certification metric families.
pub fn required_cert_metric_families() -> &'static [(&'static str, MetricType)] {
    &[
        ("dcq_partition_state", MetricType::Gauge),
        ("dcq_incident_total{reason_class=...}", MetricType::Counter),
        ("dcq_bytes_written_total", MetricType::Counter),
        ("dcq_segments_total", MetricType::Counter),
        ("dcq_records_total", MetricType::Counter),
        ("dcq_commit_latency_us", MetricType::Histogram),
        ("dcq_commit_max_delay_us_resolved", MetricType::Gauge),
        ("dcq_commit_max_records_resolved", MetricType::Gauge),
        ("dcq_sync_failures_total", MetricType::Counter),
        (
            "dcq_close_errors_total{kind=segment|directory|tuning|other}",
            MetricType::Counter,
        ),
        ("dcq_full_events_total", MetricType::Counter),
        ("dcq_corruption_detected_total", MetricType::Counter),
        ("dcq_invalidated_gap_total", MetricType::Counter),
        ("dcq_pruned_segments_total", MetricType::Counter),
        ("dcq_quarantine_bytes", MetricType::Gauge),
        ("dcq_roll_events_total", MetricType::Counter),
        ("dcq_roll_interval_s", MetricType::Gauge),
        ("dcq_roll_wait_timeouts_total", MetricType::Counter),
        ("dcq_roll_starvation_total", MetricType::Counter),
        ("dcq_prepared_segments_available", MetricType::Gauge),
        ("dcq_prepared_segments_target", MetricType::Gauge),
        ("dcq_segment_prepare_latency_us", MetricType::Histogram),
        ("dcq_segment_prepare_p99_us", MetricType::Gauge),
        ("dcq_roll_guard_bytes_effective", MetricType::Gauge),
        ("dcq_paused_seconds_total{reason=...}", MetricType::Counter),
        ("dcq_tailer_lag_records{tailer=...}", MetricType::Gauge),
        ("dcq_writer_hold_us", MetricType::Histogram),
        ("dcq_sizing_violation_events_total", MetricType::Counter),
        ("dcq_uncommitted_bytes", MetricType::Gauge),
        ("dcq_uncommitted_age_us", MetricType::Gauge),
        ("dcq_raw_completion_lag_groups", MetricType::Gauge),
        ("dcq_async_staged_seq", MetricType::Gauge),
        ("dcq_async_durable_seq", MetricType::Gauge),
        ("dcq_async_proven_seq", MetricType::Gauge),
        ("dcq_async_acked_seq", MetricType::Gauge),
        (
            "dcq_async_staged_to_durable_backlog_records",
            MetricType::Gauge,
        ),
        (
            "dcq_async_staged_to_proven_backlog_records",
            MetricType::Gauge,
        ),
        (
            "dcq_async_durable_to_proven_backlog_records",
            MetricType::Gauge,
        ),
        (
            "dcq_async_proven_to_acked_backlog_records",
            MetricType::Gauge,
        ),
        ("dcq_async_health_state_code", MetricType::Gauge),
        ("dcq_async_capture_protection_required", MetricType::Gauge),
        (
            "dcq_async_isolate_scope_hard_stop_required",
            MetricType::Gauge,
        ),
        ("dcq_candidate_seq", MetricType::Gauge),
        ("dcq_replay_seq", MetricType::Gauge),
        ("dcq_replay_admission_blocks_per_sec", MetricType::Gauge),
        ("dcq_replay_admission_pending_records", MetricType::Gauge),
        ("dcq_replay_admission_pending_bytes", MetricType::Gauge),
        (
            "dcq_replay_admission_forced_small_total",
            MetricType::Counter,
        ),
        (
            "dcq_volatile_staged_not_raw_durable_records",
            MetricType::Gauge,
        ),
        (
            "dcq_volatile_staged_not_raw_durable_bytes",
            MetricType::Gauge,
        ),
        (
            "dcq_volatile_staged_not_raw_durable_oldest_age_us",
            MetricType::Gauge,
        ),
        ("dcq_metric_samples_dropped_total", MetricType::Counter),
        ("dcq_control_oscillation_events_total", MetricType::Counter),
        ("dcq_cpu_max_quota_us", MetricType::Gauge),
        ("dcq_cpu_max_period_us", MetricType::Gauge),
        ("dcq_append_sched_run_delay_ns_total", MetricType::Counter),
        ("dcq_append_ctxswitch_invol_total", MetricType::Counter),
        ("dcq_append_ctxswitch_vol_total", MetricType::Counter),
        ("dcq_append_cpu_migrations_total", MetricType::Counter),
        ("dcq_cpu_steal_ratio", MetricType::Gauge),
        ("dcq_cpu_throttle_ratio", MetricType::Gauge),
        ("dcq_background_io_dirty_bytes", MetricType::Gauge),
        ("dcq_background_io_throttle_ratio", MetricType::Gauge),
        ("dcq_pretouch_mode_code", MetricType::Gauge),
        ("dcq_pretouch_adaptive_enabled", MetricType::Gauge),
        ("dcq_pretouch_cpu_budget_pct", MetricType::Gauge),
        ("dcq_pretouch_window_bytes", MetricType::Gauge),
        ("dcq_pretouch_window_max_bytes", MetricType::Gauge),
        ("dcq_pretouch_stride_bytes", MetricType::Gauge),
        ("dcq_pretouch_distance_bytes", MetricType::Gauge),
        ("dcq_pretouch_mapped_bytes", MetricType::Gauge),
        ("dcq_pretouched_end_bytes", MetricType::Gauge),
        ("dcq_pretouch_touched_offsets", MetricType::Gauge),
        ("dcq_pinned_hot_window_bytes_candidate", MetricType::Gauge),
        ("dcq_pinned_hot_window_bytes_raw", MetricType::Gauge),
        ("dcq_writeback_calls_total", MetricType::Counter),
        ("dcq_writeback_bytes_total", MetricType::Counter),
        ("dcq_writeback_failures_total", MetricType::Counter),
        ("dcq_writeback_submitted_end_bytes", MetricType::Gauge),
        ("dcq_writeback_completed_end_bytes", MetricType::Gauge),
        (
            "dcq_writeback_lag_bytes_at_barrier_issue",
            MetricType::Gauge,
        ),
        ("dcq_active_cache_drop_bytes_total", MetricType::Counter),
        ("dcq_cache_drop_syscalls_total", MetricType::Counter),
        ("dcq_raw_cache_drop_bytes_total", MetricType::Counter),
        ("dcq_raw_post_commit_fadvise_total", MetricType::Counter),
        ("dcq_raw_streaming_store_bytes_total", MetricType::Counter),
        ("dcq_barrier_coord_queue_depth", MetricType::Gauge),
        (
            "dcq_barrier_coord_deadline_misses_total",
            MetricType::Counter,
        ),
        (
            "dcq_barrier_coord_completion_over_deadline_total",
            MetricType::Counter,
        ),
        ("dcq_barrier_duration_us", MetricType::Histogram),
        (
            "dcq_io_uring_cross_thread_taskwork_events_total",
            MetricType::Counter,
        ),
        ("dcq_barrier_syscalls_total", MetricType::Counter),
        ("dcq_sqpoll_idle_ratio", MetricType::Gauge),
        ("dcq_writeback_wait_us", MetricType::Histogram),
        ("dcq_flush_wait_us", MetricType::Histogram),
        (
            "dcq_background_agent_role_work_us_total{role=...}",
            MetricType::Counter,
        ),
        (
            "dcq_background_agent_role_iterations_total{role=...}",
            MetricType::Counter,
        ),
        ("dcq_ioprio_failures_total", MetricType::Counter),
        ("dcq_numa_locality_violations_total", MetricType::Counter),
        ("dcq_thp_backing_ratio_active_window", MetricType::Gauge),
        ("dcq_crc32c_kernel_selected{kernel=...}", MetricType::Gauge),
        ("dcq_disk_free_bytes", MetricType::Gauge),
        ("dcq_disk_budget_pause_total", MetricType::Counter),
        ("dcq_disk_budget_hard_stop_total", MetricType::Counter),
        ("dcq_retention_required_bytes", MetricType::Gauge),
        ("dcq_retention_usable_bytes", MetricType::Gauge),
        ("dcq_retention_headroom_seconds", MetricType::Gauge),
        ("dcq_retention_feasible", MetricType::Gauge),
        ("dcq_recovery_time_us", MetricType::Histogram),
        ("dcq_recovery_tail_scan_bytes_total", MetricType::Counter),
        ("dcq_recovery_replay_scan_bytes_total", MetricType::Counter),
        ("dcq_recovery_hint_conflicts_total", MetricType::Counter),
        ("dcq_recovery_hints_degraded_total", MetricType::Counter),
        ("dcq_replay_checkpoint_gap_bytes_max", MetricType::Gauge),
        ("dcq_replay_checkpoint_gap_s_max", MetricType::Gauge),
        ("dcq_scrub_backlog_bytes", MetricType::Gauge),
        ("dcq_scrub_deadline_misses_total", MetricType::Counter),
        ("dcq_scrub_ledger_fsync_total", MetricType::Counter),
        ("dcq_scrub_ledger_corrupt_total", MetricType::Counter),
        ("dcq_segment_manifest_rebuild_total", MetricType::Counter),
        ("dcq_append_minor_faults_per_sec", MetricType::Gauge),
        ("dcq_cpu_signals_unavailable", MetricType::Gauge),
        (
            "dcq_cert_state{cert_state=\"certified|degraded|non_certified\"}",
            MetricType::Gauge,
        ),
        (
            "dcq_cert_state_reasons_total{reason=...}",
            MetricType::Counter,
        ),
        ("dcq_cert_claims_allowed", MetricType::Gauge),
        (
            "dcq_transport_capability_mismatch_total{reason=...}",
            MetricType::Counter,
        ),
        ("dcq_transport_capability_epoch", MetricType::Gauge),
        (
            "dcq_transport_profile_info{transport_profile_id=...,transport_profile_version=...}",
            MetricType::Gauge,
        ),
    ]
}

/// Required v1 ingest-lane metric families.
pub fn required_ingest_metric_families() -> &'static [(&'static str, MetricType)] {
    &[
        (
            "fastqueue_consumer_lag_bytes{consumer=\"dcq\"}",
            MetricType::Gauge,
        ),
        (
            "fastqueue_consumer_overwrite_lag_bytes{consumer=\"dcq\"}",
            MetricType::Gauge,
        ),
        ("fastqueue_ingest_bytes_per_sec", MetricType::Gauge),
        (
            "fastqueue_overwrite_events_total{consumer=\"dcq\"}",
            MetricType::Counter,
        ),
        ("fastqueue_overwritten_bytes_total", MetricType::Counter),
        (
            "dcq_ingest_queue_occupancy_bytes{mode=\"bp\"}",
            MetricType::Gauge,
        ),
        (
            "dcq_ingest_backpressure_active{mode=\"bp\"}",
            MetricType::Gauge,
        ),
        (
            "dcq_ingest_backpressure_block_us_total{mode=\"bp\"}",
            MetricType::Counter,
        ),
        (
            "dcq_ingest_contract_violations_total{mode=\"bp\"}",
            MetricType::Counter,
        ),
    ]
}

fn validate_metric_family_schema(
    scope: &'static str,
    families: &[(&'static str, MetricType)],
) -> Result<()> {
    if families.is_empty() {
        return Err(DcqError::FailClosed(
            "required metric family set must be non-empty",
        ));
    }
    let mut seen = HashSet::new();
    for (name, _) in families {
        if name.trim().is_empty() {
            return Err(DcqError::InvalidFormat(
                "metric_family_name",
                "must be non-empty",
            ));
        }
        if !seen.insert(*name) {
            return Err(DcqError::FailClosed(
                "required metric family list contains duplicate names",
            ));
        }
    }
    if scope == "certified"
        && !families
            .iter()
            .any(|(name, _)| *name == "dcq_commit_latency_us")
    {
        return Err(DcqError::FailClosed(
            "certified metric family list missing dcq_commit_latency_us",
        ));
    }
    Ok(())
}

/// Validate required metric family catalog integrity for runtime fail-closed use.
pub fn validate_required_metric_family_catalog() -> Result<()> {
    validate_metric_family_schema("certified", required_cert_metric_families())?;
    validate_metric_family_schema("ingest", required_ingest_metric_families())?;
    Ok(())
}

/// One v2 ceiling-gap bundle sample emitted by background agent.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CeilingGapSampleV2 {
    /// Sample timestamp (ns).
    pub ts_ns: u64,
    /// Partition label hash (BLAKE3-256 base32hex lowercase).
    pub partition_hash: String,
    /// Commit latency p50 (microseconds).
    pub commit_latency_p50_us: f64,
    /// Commit latency p99 (microseconds).
    pub commit_latency_p99_us: f64,
    /// Commit latency p99.9 (microseconds).
    pub commit_latency_p99_9_us: f64,
    /// Commit latency p99.99 (microseconds).
    pub commit_latency_p99_99_us: f64,
    /// Optional CPU steal ratio for this sample.
    pub dcq_cpu_steal_ratio: Option<f64>,
    /// Optional CPU throttle ratio for this sample.
    pub dcq_cpu_throttle_ratio: Option<f64>,
    /// Optional cache-coherence latency p99 (ns) for this sample.
    pub l_cc_p99_ns: Option<f64>,
    /// Commit-latency ratio diagnostic.
    pub ratio_commit_rc99: f64,
    /// Flush-floor p99 (microseconds).
    pub flush_floor_p99_us: f64,
    /// Writeback lag at barrier issue p99 (bytes).
    pub writeback_lag_bytes_at_barrier_issue_p99: f64,
    /// Post-warmup append minor-fault delta.
    pub append_minor_faults_delta: f64,
    /// Cert state label.
    pub cert_state: String,
    /// Whether CPU/PSI scheduler signals were unavailable for this sample.
    pub dcq_cpu_signals_unavailable: bool,
    /// Whether certification claims are allowed for this sample.
    pub dcq_cert_claims_allowed: bool,
    /// Ceiling-gap class.
    pub ceiling_gap_class: String,
    /// Offered rate bytes/sec.
    pub offered_rate_bytes_per_sec: u64,
    /// Achieved rate bytes/sec.
    pub achieved_rate_bytes_per_sec: u64,
    /// Gap bytes/sec (`offered-achieved`).
    pub gap_bytes_per_sec: u64,
    /// Legacy duplicate of `dcq_cpu_signals_unavailable` retained for
    /// compatibility with older diagnostics.
    /// Whether CPU/PSI scheduler signals were unavailable for this sample.
    pub cpu_signals_unavailable: bool,
    /// Whether this run was scheduler-signal-blind for this sample.
    pub scheduler_signal_blind: bool,
}

/// One VM writeback time-series sample.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VmWritebackSample {
    /// Sample timestamp (ns).
    pub ts_ns: u64,
    /// Dirty bytes currently observed.
    pub dirty_bytes: u64,
    /// Writeback bytes currently observed.
    pub writeback_bytes: u64,
    /// Optional throttle ratio basis points.
    pub throttle_ratio_bps: Option<u32>,
    /// Whether CPU/PSI scheduler signals were unavailable for this sample.
    pub cpu_signals_unavailable: bool,
    /// Whether this run was scheduler-signal-blind for this sample.
    pub scheduler_signal_blind: bool,
}

/// Append one `ceiling_gap_bundle_v2.jsonl` sample and fsync.
pub fn append_ceiling_gap_bundle_v2_jsonl(path: &Path, sample: &CeilingGapSampleV2) -> Result<()> {
    if sample.partition_hash.is_empty() {
        return Err(DcqError::InvalidFormat(
            "partition_hash",
            "must be non-empty",
        ));
    }
    if sample.ceiling_gap_class.is_empty() {
        return Err(DcqError::InvalidFormat(
            "ceiling_gap_class",
            "must be non-empty",
        ));
    }
    if sample.cert_state.is_empty() {
        return Err(DcqError::InvalidFormat("cert_state", "must be non-empty"));
    }
    if sample.ratio_commit_rc99.is_sign_negative() {
        return Err(DcqError::InvalidFormat("ratio_commit_rc99", "must be >= 0"));
    }
    if sample
        .writeback_lag_bytes_at_barrier_issue_p99
        .is_sign_negative()
    {
        return Err(DcqError::InvalidFormat(
            "writeback_lag_bytes_at_barrier_issue_p99",
            "must be >= 0",
        ));
    }
    if sample.append_minor_faults_delta.is_sign_negative() {
        return Err(DcqError::InvalidFormat(
            "append_minor_faults_delta",
            "must be >= 0",
        ));
    }
    if sample.gap_bytes_per_sec
        != sample
            .offered_rate_bytes_per_sec
            .saturating_sub(sample.achieved_rate_bytes_per_sec)
    {
        return Err(DcqError::InvalidFormat(
            "gap_bytes_per_sec",
            "must equal offered-achieved with saturating floor at 0",
        ));
    }
    append_jsonl_record(path, sample)
}

/// Append one `vm_writeback_ts.jsonl` sample and fsync.
pub fn append_vm_writeback_ts_jsonl(path: &Path, sample: &VmWritebackSample) -> Result<()> {
    append_jsonl_record(path, sample)
}

fn append_jsonl_record<T: Serialize>(path: &Path, record: &T) -> Result<()> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let mut file = OpenOptions::new().create(true).append(true).open(path)?;
    let mut line =
        serde_json::to_vec(record).map_err(|_| DcqError::InvalidBinary("metrics json encode"))?;
    line.push(b'\n');
    file.write_all(&line)?;
    file.sync_data()?;
    Ok(())
}

#[cfg(test)]
mod tests;
