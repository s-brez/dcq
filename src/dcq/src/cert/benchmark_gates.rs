fn parse_json_artifact(
    path: &Path,
    artifact_id: &'static str,
    reasons: &mut Vec<NotCertifiedReasonCode>,
) -> Option<Value> {
    let bytes = match fs::read(path) {
        Ok(bytes) => bytes,
        Err(_) => {
            push_reason_once(
                reasons,
                NotCertifiedReasonCode::ArtifactSchema {
                    artifact_id: artifact_id.to_string(),
                },
            );
            return None;
        }
    };
    match serde_json::from_slice::<Value>(&bytes) {
        Ok(value) => Some(value),
        Err(_) => {
            push_reason_once(
                reasons,
                NotCertifiedReasonCode::ArtifactSchema {
                    artifact_id: artifact_id.to_string(),
                },
            );
            None
        }
    }
}

fn perf_cpu_evidence_included(
    perf_diag: &Value,
    perf_diag_bundle_path: &Path,
    reasons: &mut Vec<NotCertifiedReasonCode>,
) -> bool {
    if perf_diag
        .get("perf_diag_available")
        .and_then(Value::as_bool)
        != Some(true)
    {
        push_perf_diag_schema_reason(reasons);
        return false;
    }
    let Some(bundle_sha256) = perf_diag.get("bundle_sha256").and_then(Value::as_str) else {
        push_reason_once(
            reasons,
            NotCertifiedReasonCode::ArtifactSchema {
                artifact_id: "perf_diag".to_string(),
            },
        );
        return false;
    };
    if !is_lower_hex_sha256(bundle_sha256) {
        push_reason_once(
            reasons,
            NotCertifiedReasonCode::ArtifactSchema {
                artifact_id: "perf_diag".to_string(),
            },
        );
        return false;
    }
    let Some(observed_bundle_sha256) = sha256_file_hex(perf_diag_bundle_path) else {
        push_reason_once(
            reasons,
            NotCertifiedReasonCode::ArtifactSchema {
                artifact_id: "perf_diag".to_string(),
            },
        );
        return false;
    };
    if observed_bundle_sha256 != bundle_sha256 {
        push_reason_once(
            reasons,
            NotCertifiedReasonCode::ArtifactSchema {
                artifact_id: "perf_diag".to_string(),
            },
        );
        return false;
    }

    let Some(files) = parse_perf_diag_file_list(perf_diag) else {
        push_reason_once(
            reasons,
            NotCertifiedReasonCode::ArtifactSchema {
                artifact_id: "perf_diag".to_string(),
            },
        );
        return false;
    };
    let cargo_asm_included = perf_diag
        .get("cargo_asm_included")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let cargo_llvm_lines_included = perf_diag
        .get("cargo_llvm_lines_included")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let perf_stat_included = perf_diag
        .get("perf_stat_included")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let perf_c2c_included = perf_diag
        .get("perf_c2c_included")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let perf_topdown_included = perf_diag
        .get("perf_topdown_included")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let function_bindings_present = perf_diag_hot_function_bindings_present(perf_diag, reasons);
    let perf_stat_counters_complete =
        perf_diag_perf_stat_counters_cover_required(perf_diag, reasons);
    let perf_stat_workload_bound =
        perf_diag_perf_stat_workload_command_is_bound(perf_diag, reasons);
    let perf_c2c_workload_bound = perf_diag_perf_c2c_command_is_bound(perf_diag, reasons);
    let perf_topdown_workload_bound = perf_diag_perf_topdown_command_is_bound(perf_diag, reasons);
    let Some(cargo_asm_hot_functions) =
        parse_perf_diag_non_empty_string_array(perf_diag, "cargo_asm_hot_functions")
    else {
        push_perf_diag_schema_reason(reasons);
        return false;
    };
    let Some(cargo_llvm_lines_hot_functions) =
        parse_perf_diag_non_empty_string_array(perf_diag, "cargo_llvm_lines_hot_functions")
    else {
        push_perf_diag_schema_reason(reasons);
        return false;
    };
    let Some(perf_stat_counters) =
        parse_perf_diag_non_empty_string_array(perf_diag, "perf_stat_counters")
    else {
        push_perf_diag_schema_reason(reasons);
        return false;
    };
    cargo_asm_included
        && cargo_llvm_lines_included
        && perf_stat_included
        && perf_c2c_included
        && perf_topdown_included
        && function_bindings_present
        && perf_stat_counters_complete
        && perf_stat_workload_bound
        && perf_c2c_workload_bound
        && perf_topdown_workload_bound
        && perf_diag_lists_cargo_asm_file(&files)
        && perf_diag_lists_cargo_llvm_lines_file(&files)
        && perf_diag_lists_perf_stat_file(&files)
        && perf_diag_lists_perf_c2c_file(&files)
        && perf_diag_lists_perf_topdown_file(&files)
        && perf_diag_bundle_cpu_evidence_files_present(
            perf_diag_bundle_path,
            &files,
            &cargo_asm_hot_functions,
            &cargo_llvm_lines_hot_functions,
            &perf_stat_counters,
            reasons,
        )
}

fn validate_benchmark_protocol_artifacts(
    run_dir: &Path,
    cert_profile: Option<&StorageProfile>,
    reasons: &mut Vec<NotCertifiedReasonCode>,
) {
    let Some(tuning_report) = parse_json_artifact(
        &run_dir.join("tuning_report.json"),
        "tuning_report",
        reasons,
    ) else {
        return;
    };

    validate_histogram_integrity_artifacts(run_dir, reasons);
    validate_offered_achieved_rate_gates(run_dir, reasons);
    validate_writeback_lag_gate(run_dir, &tuning_report, reasons);
    validate_psi_pressure_gate(run_dir, &tuning_report, reasons);
    validate_benchmark_stability_artifacts(run_dir, cert_profile, reasons);
    validate_crc32c_throughput_gate(&tuning_report, cert_profile, reasons);
}

fn benchmark_stability_thresholds(cert_profile: Option<&StorageProfile>) -> (f64, f64) {
    let is_bare_metal = cert_profile
        .and_then(|profile| profile.host_class.as_deref())
        .is_some_and(|host_class| host_class == "bare_metal");
    if is_bare_metal {
        (0.10, 0.10)
    } else {
        (0.25, 0.25)
    }
}

// A run can stop between writing the histograms, stability report and rates.
// Check each tagged artifact independently before discarding its metadata.
fn reject_benchmark_fixture(report: &Value, reasons: &mut Vec<NotCertifiedReasonCode>) {
    if report["performance_claims_enabled"] == false
        || report["evidence_kind"] == "separate_generator_and_barrier_fixture"
    {
        push_reason_once(reasons, NotCertifiedReasonCode::ArtifactMismatch);
    }
}

fn validate_benchmark_stability_artifacts(
    run_dir: &Path,
    cert_profile: Option<&StorageProfile>,
    reasons: &mut Vec<NotCertifiedReasonCode>,
) {
    const MIN_BENCHMARK_WARMUP_SECONDS: u64 = 30;
    const MIN_BENCHMARK_MEASUREMENT_SECONDS: u64 = 120;

    let Some(stability_report) = parse_json_artifact(
        &run_dir.join("benchmark_stability.json"),
        "benchmark_stability",
        reasons,
    ) else {
        return;
    };
    reject_benchmark_fixture(&stability_report, reasons);
    let Some(runs) = stability_report
        .get("benchmark_runs")
        .and_then(Value::as_array)
    else {
        push_artifact_schema_reason(reasons, "benchmark_stability");
        return;
    };
    let Some(measurement_window_seconds) = stability_report
        .get("measurement_window_seconds")
        .and_then(Value::as_u64)
    else {
        push_artifact_schema_reason(reasons, "benchmark_stability");
        return;
    };
    let Some(warmup_seconds) = stability_report
        .get("warmup_seconds")
        .and_then(Value::as_u64)
    else {
        push_artifact_schema_reason(reasons, "benchmark_stability");
        return;
    };
    if measurement_window_seconds < MIN_BENCHMARK_MEASUREMENT_SECONDS
        || warmup_seconds < MIN_BENCHMARK_WARMUP_SECONDS
    {
        push_reason_once(reasons, NotCertifiedReasonCode::BenchStability);
        return;
    }
    let Some(generator_rate_per_sec) = stability_report
        .get("generator_rate_per_sec")
        .and_then(Value::as_u64)
    else {
        push_artifact_schema_reason(reasons, "benchmark_stability");
        return;
    };
    if generator_rate_per_sec == 0 {
        push_artifact_schema_reason(reasons, "benchmark_stability");
        return;
    }
    let Some(_generator_seed) = stability_report
        .get("generator_seed")
        .and_then(Value::as_u64)
    else {
        push_artifact_schema_reason(reasons, "benchmark_stability");
        return;
    };
    let Some(generator_cpu) = stability_report
        .get("generator_cpu")
        .and_then(Value::as_u64)
    else {
        push_artifact_schema_reason(reasons, "benchmark_stability");
        return;
    };
    let Some(generator_cpu_set) = stability_report
        .get("generator_cpu_set")
        .and_then(Value::as_str)
    else {
        push_artifact_schema_reason(reasons, "benchmark_stability");
        return;
    };
    if generator_cpu_set.trim().is_empty()
        || !benchmark_cpu_set_contains(generator_cpu_set, generator_cpu as u32)
    {
        push_reason_once(reasons, NotCertifiedReasonCode::ArtifactMismatch);
        return;
    }
    #[cfg(target_os = "linux")]
    {
        if isolated_cpus_linux().contains(&(generator_cpu as u32)) {
            push_reason_once(reasons, NotCertifiedReasonCode::ArtifactMismatch);
            return;
        }
    }
    if runs.len() != 3 {
        push_reason_once(reasons, NotCertifiedReasonCode::BenchStability);
        return;
    }

    let mut p99_values = Vec::with_capacity(runs.len());
    let mut p99_99_values = Vec::with_capacity(runs.len());
    for run in runs {
        let Some(run_object) = run.as_object() else {
            push_artifact_schema_reason(reasons, "benchmark_stability");
            return;
        };
        let Some(p99_us) = run_object.get("p99_us").and_then(Value::as_f64) else {
            push_artifact_schema_reason(reasons, "benchmark_stability");
            return;
        };
        let Some(p99_99_us) = run_object.get("p99_99_us").and_then(Value::as_f64) else {
            push_artifact_schema_reason(reasons, "benchmark_stability");
            return;
        };
        let Some(measurement_seconds) = run_object
            .get("measurement_seconds")
            .and_then(Value::as_u64)
        else {
            push_artifact_schema_reason(reasons, "benchmark_stability");
            return;
        };
        let Some(generator_duration_seconds) = run_object
            .get("generator_duration_seconds")
            .and_then(Value::as_u64)
        else {
            push_artifact_schema_reason(reasons, "benchmark_stability");
            return;
        };
        if !(p99_us.is_finite() && p99_us > 0.0 && p99_99_us.is_finite() && p99_99_us > 0.0) {
            push_reason_once(reasons, NotCertifiedReasonCode::BenchStability);
            return;
        }
        if measurement_seconds != measurement_window_seconds
            || generator_duration_seconds
                != warmup_seconds.saturating_add(measurement_window_seconds)
        {
            push_reason_once(reasons, NotCertifiedReasonCode::BenchStability);
            return;
        }
        p99_values.push(p99_us);
        p99_99_values.push(p99_99_us);
    }

    let (p99_variation_limit, p99_99_variation_limit) =
        benchmark_stability_thresholds(cert_profile);
    let p99_mean = p99_values.iter().sum::<f64>() / p99_values.len() as f64;
    let p99_99_mean = p99_99_values.iter().sum::<f64>() / p99_99_values.len() as f64;
    let p99_variation = benchmark_relative_range(&p99_values, p99_mean);
    let p99_99_variation = benchmark_relative_range(&p99_99_values, p99_99_mean);
    let p99_99_cov = benchmark_coefficient_of_variation(&p99_99_values, p99_99_mean);
    let observed_variation_limit = p99_variation.max(p99_99_variation);
    if p99_variation > p99_variation_limit
        || p99_99_variation > p99_99_variation_limit
        || p99_99_cov > p99_99_variation_limit
        || !p99_mean.is_finite()
        || !p99_99_mean.is_finite()
        || !observed_variation_limit.is_finite()
        || !p99_99_cov.is_finite()
    {
        push_reason_once(reasons, NotCertifiedReasonCode::BenchStability);
    }
}

fn benchmark_relative_range(values: &[f64], mean: f64) -> f64 {
    if values.is_empty() || !mean.is_finite() || mean <= 0.0 {
        return f64::INFINITY;
    }
    let mut min = f64::INFINITY;
    let mut max = f64::NEG_INFINITY;
    for value in values {
        min = min.min(*value);
        max = max.max(*value);
    }
    if !min.is_finite() || !max.is_finite() {
        return f64::INFINITY;
    }
    (max - min) / mean
}

fn benchmark_coefficient_of_variation(values: &[f64], mean: f64) -> f64 {
    if values.is_empty() || !mean.is_finite() || mean <= 0.0 {
        return f64::INFINITY;
    }
    let variance = values
        .iter()
        .map(|value| {
            let delta = *value - mean;
            delta * delta
        })
        .sum::<f64>()
        / values.len() as f64;
    variance.sqrt() / mean
}

fn benchmark_cpu_set_contains(cpu_set: &str, cpu: u32) -> bool {
    for token in cpu_set
        .split(',')
        .map(str::trim)
        .filter(|token| !token.is_empty())
    {
        if let Some((start_raw, end_raw)) = token.split_once('-') {
            let Ok(start) = start_raw.parse::<u32>() else {
                continue;
            };
            let Ok(end) = end_raw.parse::<u32>() else {
                continue;
            };
            if start > end {
                continue;
            }
            if (start..=end).contains(&cpu) {
                return true;
            }
            continue;
        }
        if token.parse::<u32>().is_ok_and(|value| value == cpu) {
            return true;
        }
    }
    false
}

fn as_non_negative_number(value: Option<&Value>) -> Option<f64> {
    value
        .and_then(|value| {
            value
                .as_f64()
                .or_else(|| value.as_u64().map(|raw| raw as f64))
        })
        .filter(|number| number.is_finite() && *number >= 0.0)
}

fn validate_crc32c_throughput_gate(
    tuning_report: &Value,
    cert_profile: Option<&StorageProfile>,
    reasons: &mut Vec<NotCertifiedReasonCode>,
) {
    let Some(cert_profile) = cert_profile else {
        return;
    };
    let selected_present = tuning_report
        .get("crc_kernel_selected")
        .is_some_and(|selected| {
            selected
                .as_str()
                .is_some_and(|value| !value.trim().is_empty())
                || selected.as_object().is_some()
        });
    if !selected_present {
        push_reason_once(
            reasons,
            NotCertifiedReasonCode::ArtifactSchema {
                artifact_id: "tuning_report_crc_kernel_selected".to_string(),
            },
        );
        return;
    }
    let Some(profile_thresholds) = cert_profile
        .raw
        .get("crc32c_throughput_gbps_min")
        .and_then(Value::as_object)
    else {
        push_reason_once(
            reasons,
            NotCertifiedReasonCode::ArtifactSchema {
                artifact_id: "cert_profile_crc32c_throughput_gbps_min".to_string(),
            },
        );
        return;
    };
    let Some(measured_thresholds) = tuning_report
        .get("crc_kernel_throughput")
        .and_then(Value::as_object)
    else {
        push_reason_once(
            reasons,
            NotCertifiedReasonCode::ArtifactSchema {
                artifact_id: "tuning_report_crc_kernel_throughput".to_string(),
            },
        );
        return;
    };

    let mut below_min = false;
    for size_class in ["tiny", "small", "medium", "large"] {
        let Some(minimum) = as_non_negative_number(profile_thresholds.get(size_class)) else {
            push_reason_once(
                reasons,
                NotCertifiedReasonCode::ArtifactSchema {
                    artifact_id: "cert_profile_crc32c_throughput_gbps_min".to_string(),
                },
            );
            return;
        };
        let Some(measured) = as_non_negative_number(measured_thresholds.get(size_class)) else {
            push_reason_once(
                reasons,
                NotCertifiedReasonCode::ArtifactSchema {
                    artifact_id: "tuning_report_crc_kernel_throughput".to_string(),
                },
            );
            return;
        };
        if measured < minimum {
            below_min = true;
            break;
        }
    }

    if below_min {
        push_reason_once(reasons, NotCertifiedReasonCode::BenchCrc32cThroughput);
    }
}

fn validate_histogram_integrity_artifacts(
    run_dir: &Path,
    reasons: &mut Vec<NotCertifiedReasonCode>,
) {
    let Some(meta) = parse_json_artifact(
        &run_dir.join("histogram_meta.json"),
        "histogram_meta",
        reasons,
    ) else {
        return;
    };
    reject_benchmark_fixture(&meta, reasons);
    let Ok(meta) = serde_json::from_value::<HistogramMetaArtifact>(meta) else {
        push_reason_once(reasons, NotCertifiedReasonCode::BenchHistIntegrity);
        return;
    };
    let expected_interval = meta.expected_interval;
    if !expected_interval.is_finite()
        || expected_interval <= 0.0
        || expected_interval.fract().abs() > f64::EPSILON
        || meta.encoding != "hdr_v2"
        || meta.window_end_ns <= meta.window_start_ns
        || !meta.co_correction_applied
        || meta.histogram_id != "commit_latency_us"
    {
        push_reason_once(reasons, NotCertifiedReasonCode::BenchHistIntegrity);
        return;
    }
    let expected_interval = expected_interval as u64;

    let Some(raw_histogram) =
        read_histogram_artifact(&run_dir.join("histogram_raw.hdr"), "histogram_raw", reasons)
    else {
        return;
    };
    let Some(co_histogram) =
        read_histogram_artifact(&run_dir.join("histogram_co.hdr"), "histogram_co", reasons)
    else {
        return;
    };
    let Some(jitter_histogram) = read_histogram_artifact(
        &run_dir.join("generator_jitter_histogram.hdr"),
        "generator_jitter_histogram",
        reasons,
    ) else {
        return;
    };

    if raw_histogram.clone_correct(expected_interval) != co_histogram {
        push_reason_once(reasons, NotCertifiedReasonCode::BenchHistIntegrity);
    }
    if jitter_histogram.is_empty() {
        push_reason_once(reasons, NotCertifiedReasonCode::BenchHistIntegrity);
    }
}

fn read_histogram_artifact(
    path: &Path,
    artifact_id: &'static str,
    reasons: &mut Vec<NotCertifiedReasonCode>,
) -> Option<Histogram<u64>> {
    let bytes = match fs::read(path) {
        Ok(bytes) => bytes,
        Err(_) => {
            push_reason_once(
                reasons,
                NotCertifiedReasonCode::ArtifactMissing {
                    artifact_id: artifact_id.to_string(),
                },
            );
            return None;
        }
    };

    let mut deserializer = Deserializer::new();
    match deserializer.deserialize(&mut Cursor::new(bytes)) {
        Ok(histogram) => Some(histogram),
        Err(_) => {
            push_reason_once(reasons, NotCertifiedReasonCode::BenchHistIntegrity);
            None
        }
    }
}

fn validate_offered_achieved_rate_gates(run_dir: &Path, reasons: &mut Vec<NotCertifiedReasonCode>) {
    let offered = read_rate_series(
        &run_dir.join("offered_rate_ts.json"),
        "offered_rate_ts",
        reasons,
    );
    let achieved = read_rate_series(
        &run_dir.join("achieved_rate_ts.json"),
        "achieved_rate_ts",
        reasons,
    );
    let (Some(offered), Some(achieved)) = (offered, achieved) else {
        return;
    };
    if offered.is_empty() || offered.len() != achieved.len() {
        push_reason_once(reasons, NotCertifiedReasonCode::ArtifactMismatch);
        return;
    }
    let sample_count = offered.len();
    let Some(generator_rate_per_sec) = benchmark_stability_generator_rate_per_sec(run_dir) else {
        return;
    };
    let target = generator_rate_per_sec as f64;

    let backpressure_failures = (0..sample_count)
        .filter(|idx| achieved[*idx] < offered[*idx] * 0.99)
        .count();
    if (backpressure_failures as f64) / (sample_count as f64) > 0.05 {
        push_reason_once(reasons, NotCertifiedReasonCode::BenchBackpressure);
    }
    if target > 0.0 {
        let stable_seconds = offered
            .iter()
            .filter(|value| (**value - target).abs() <= target * 0.01)
            .count();
        if (stable_seconds as f64) / (sample_count as f64) < 0.95 {
            push_reason_once(reasons, NotCertifiedReasonCode::GeneratorUnderdrive);
        }
    }
}

fn benchmark_stability_generator_rate_per_sec(run_dir: &Path) -> Option<u64> {
    let bytes = fs::read(run_dir.join("benchmark_stability.json")).ok()?;
    let stability_report: Value = serde_json::from_slice(&bytes).ok()?;
    stability_report
        .get("generator_rate_per_sec")
        .and_then(Value::as_u64)
}

fn validate_writeback_lag_gate(
    run_dir: &Path,
    tuning_report: &Value,
    reasons: &mut Vec<NotCertifiedReasonCode>,
) {
    let proactive_writeback_enabled = tuning_report
        .get("proactive_writeback_enabled")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    if !proactive_writeback_enabled {
        return;
    }

    let lines = read_jsonl_artifact(
        &run_dir.join("ceiling_gap_bundle_v2.jsonl"),
        "ceiling_gap_bundle_v2",
        reasons,
    );
    let Some(lines) = lines else {
        return;
    };
    let lag_violation = lines.iter().any(|line| {
        line.get("writeback_lag_bytes_at_barrier_issue_p99")
            .and_then(Value::as_f64)
            .map(|value| value > 0.0)
            .unwrap_or(false)
    });
    if lag_violation {
        push_reason_once(reasons, NotCertifiedReasonCode::WritebackLag);
    }
}

fn validate_psi_pressure_gate(
    run_dir: &Path,
    tuning_report: &Value,
    reasons: &mut Vec<NotCertifiedReasonCode>,
) {
    let cpu_threshold = tuning_report
        .get("cpu_pressure_full_avg10_threshold")
        .and_then(Value::as_f64);
    let io_threshold = tuning_report
        .get("io_pressure_full_avg10_threshold")
        .and_then(Value::as_f64);
    let (Some(cpu_threshold), Some(io_threshold)) = (cpu_threshold, io_threshold) else {
        return;
    };
    let lines = read_jsonl_artifact(
        &run_dir.join("ceiling_gap_bundle_v2.jsonl"),
        "ceiling_gap_bundle_v2",
        reasons,
    );
    let Some(lines) = lines else {
        return;
    };
    if lines.is_empty() {
        return;
    }

    let mut samples_with_psi = 0usize;
    let mut pressure_violations = 0usize;
    for line in lines {
        let cpu = line.get("cpu_pressure_full_avg10").and_then(Value::as_f64);
        let io = line.get("io_pressure_full_avg10").and_then(Value::as_f64);
        if let (Some(cpu), Some(io)) = (cpu, io) {
            samples_with_psi += 1;
            if cpu > cpu_threshold || io > io_threshold {
                pressure_violations += 1;
            }
        }
    }
    if samples_with_psi > 0 && (pressure_violations as f64) / (samples_with_psi as f64) > 0.05 {
        push_reason_once(reasons, NotCertifiedReasonCode::PsiPressure);
    }
}

fn read_rate_series(
    path: &Path,
    artifact_id: &'static str,
    reasons: &mut Vec<NotCertifiedReasonCode>,
) -> Option<Vec<f64>> {
    let value = parse_json_artifact(path, artifact_id, reasons)?;
    let Some(array) = value.as_array() else {
        push_reason_once(
            reasons,
            NotCertifiedReasonCode::ArtifactSchema {
                artifact_id: artifact_id.to_string(),
            },
        );
        return None;
    };
    let mut out = Vec::with_capacity(array.len());
    let mut last_ts_ns = None;
    for entry in array {
        let Some(entry_object) = entry.as_object() else {
            push_reason_once(
                reasons,
                NotCertifiedReasonCode::ArtifactSchema {
                    artifact_id: artifact_id.to_string(),
                },
            );
            return None;
        };
        let Some(ts_ns) = entry_object.get("ts_ns").and_then(Value::as_u64) else {
            push_reason_once(
                reasons,
                NotCertifiedReasonCode::ArtifactSchema {
                    artifact_id: artifact_id.to_string(),
                },
            );
            return None;
        };
        let Some(rate_per_sec) = entry_object.get("rate_per_sec").and_then(Value::as_f64) else {
            push_reason_once(
                reasons,
                NotCertifiedReasonCode::ArtifactSchema {
                    artifact_id: artifact_id.to_string(),
                },
            );
            return None;
        };
        if !rate_per_sec.is_finite() || rate_per_sec < 0.0 {
            push_reason_once(
                reasons,
                NotCertifiedReasonCode::ArtifactSchema {
                    artifact_id: artifact_id.to_string(),
                },
            );
            return None;
        }
        if last_ts_ns.is_some_and(|last_ts_ns| ts_ns <= last_ts_ns) {
            push_reason_once(reasons, NotCertifiedReasonCode::ArtifactMismatch);
            return None;
        }
        last_ts_ns = Some(ts_ns);
        out.push(rate_per_sec);
    }
    Some(out)
}

fn read_jsonl_artifact(
    path: &Path,
    artifact_id: &'static str,
    reasons: &mut Vec<NotCertifiedReasonCode>,
) -> Option<Vec<Value>> {
    let bytes = match fs::read(path) {
        Ok(bytes) => bytes,
        Err(_) => {
            push_reason_once(
                reasons,
                NotCertifiedReasonCode::ArtifactSchema {
                    artifact_id: artifact_id.to_string(),
                },
            );
            return None;
        }
    };
    let content = match String::from_utf8(bytes) {
        Ok(content) => content,
        Err(_) => {
            push_reason_once(
                reasons,
                NotCertifiedReasonCode::ArtifactSchema {
                    artifact_id: artifact_id.to_string(),
                },
            );
            return None;
        }
    };
    let mut out = Vec::new();
    for line in content.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        match serde_json::from_str::<Value>(trimmed) {
            Ok(value) => out.push(value),
            Err(_) => {
                push_reason_once(
                    reasons,
                    NotCertifiedReasonCode::ArtifactSchema {
                        artifact_id: artifact_id.to_string(),
                    },
                );
                return None;
            }
        }
    }
    Some(out)
}
