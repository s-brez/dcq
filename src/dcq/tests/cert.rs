use std::collections::HashMap;
use std::fs;
use std::io::Cursor;
use std::path::Path;

use dcq::{
    canonical_json_sha256, cert_profile_digest_sha256, compiled_cert_profile_class,
    evaluate_cert_state, evaluate_irq_isolation_probe_reasons, load_storage_profiles_file,
    load_storage_profiles_files_from_dir, profiles_file_digest_sha256,
    required_cert_artifact_filenames, required_probe_ids, resolve_cert_claim_scope,
    runtime_drift_recheck_due, select_storage_profile, select_storage_profile_across_files,
    transport_capability_manifest_digest_sha256, validate_boot_params_required, validate_build_tag,
    validate_cert_environment_paths, validate_cert_environment_paths_with_profile,
    validate_cert_environment_paths_with_profile_and_probes,
    validate_cert_profiles_source_of_truth_dir, validate_certified_build_specialization,
    validate_certified_profile_runtime_policies, validate_os_noise_profile_requirements,
    validate_required_cert_artifacts, validate_required_cert_artifacts_with_profile,
    validate_required_probes_exact, validate_runtime_drift_recheck_seconds,
    validate_shared_vcpu_cgroup_requirements, validate_userspace_env_forbidden_snapshot,
    CertClaimScope, CertEvaluationInput, CompiledCertProfileClass, NotCertifiedReasonCode,
    StorageProfile, TransportCapabilityManifest,
};
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};

#[allow(dead_code)]
#[path = "support/cert_support.rs"]
mod cert_support;

const PERF_DIAG_EVIDENCE_FILES: [&str; 5] = [
    "cargo_asm.txt",
    "cargo_llvm_lines.txt",
    "perf_stat.txt",
    "perf_c2c.txt",
    "perf_topdown.txt",
];
const PERF_DIAG_HOT_FUNCTIONS: [&str; 2] = [
    "dcq::append::append_record_hot_path",
    "dcq::barrier::apply_barrier",
];
const PERF_STAT_REQUIRED_COUNTERS: [&str; 5] = [
    "cycles",
    "instructions",
    "branches",
    "branch-misses",
    "context-switches",
];
const PERF_STAT_WORKLOAD_COMMAND: &str =
    "perf stat -e cycles,instructions,branches,branch-misses,context-switches -- cargo test -p dcq --test coordinator barrier_coordinator_heap_path_ordering_expected -- --exact";
const SHA256_HEX_STUB: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

fn default_perf_diag_bundle_entry_bytes(file_name: &str) -> &'static [u8] {
    match file_name {
        "cargo_asm.txt" => b"dcq::append::append_record_hot_path:\n mov rax, rbx\n\ndcq::barrier::apply_barrier:\n lock xadd [rcx], rdx\n",
        "cargo_llvm_lines.txt" => {
            b"dcq::append::append_record_hot_path 120\n\
dcq::barrier::apply_barrier 96\n\
total 216\n"
        }
        "perf_stat.txt" => {
            b"Performance counter stats for 'cargo test -p dcq --test coordinator barrier_coordinator_heap_path_ordering_expected -- --exact':\n\
  1000 cycles\n\
  800 instructions\n\
  120 branches\n\
  3 branch-misses\n\
  2 context-switches\n"
        }
        "perf_c2c.txt" => {
            b"=== perf c2c report ===\n\
dcq::append::append_record_hot_path 0x1a cache line hit\n\
dcq::barrier::apply_barrier 0x2b cache line hit\n"
        }
        "perf_topdown.txt" => {
            b"=== perf topdown ===\n\
TopdownL1\n\
frontend_bound 12.5%\n\
backend_bound 22.5%\n\
retiring 55.0%\n\
bad_speculation 10.0%\n"
        }
        _ => b"evidence",
    }
}

fn histogram_meta_artifact() -> Value {
    json!({
        "expected_interval": 10_000.0,
        "encoding": "hdr_v2",
        "window_start_ns": 1,
        "window_end_ns": 120_000_000_001_u64,
        "co_correction_applied": true,
        "histogram_id": "commit_latency_us"
    })
}

fn minimal_profile_entry(cert_profile_id: &str, target_cpu: &str) -> Value {
    json!({
        "cert_profile_id": cert_profile_id,
        "target_cpu": target_cpu,
        "host_class": "shared_vcpu",
        "os": {
            "family": "linux",
            "version": "ubuntu-22.04"
        },
        "filesystem": {
            "type": "ext4",
            "features_required": ["fast_commit"],
            "mount_options_required": ["noatime"],
            "mount_options_forbidden": ["discard"]
        },
        "storage": {
            "class": "ssd"
        },
        "cpu": {
            "requires_crc32c": true
        },
        "crc32c_throughput_gbps_min": {
            "tiny": 1,
            "small": 1,
            "medium": 1,
            "large": 1
        },
        "barrier_thresholds": {
            "sync_p99_us_max": 1000,
            "commit_cycle_p99_us_max": 1000
        },
        "performance_gates": {
            "p99_commit_latency_us_max": 1000
        },
        "storage_layout": {
            "requires_distinct_filesystems": false,
            "tier_groups": [
                {
                    "filesystem_role": "FS_ALL",
                    "tiers": ["raw", "candidate", "quarantine"]
                }
            ]
        },
        "write_profiles_allowed": ["mmap_shared_async"],
        "mmap_shared_async": {
            "pretouch_policy": "required",
            "pretouch_modes_allowed": ["populate"]
        },
        "defaults": {}
    })
}

fn preflight_transport_manifest() -> TransportCapabilityManifest {
    TransportCapabilityManifest {
        transport_profile_id: "jetstream.v1".to_string(),
        transport_profile_version: 1,
        transport_capability_epoch: 1,
        transport_required_capabilities: vec![
            "ack_all_consumer_policy".to_string(),
            "at_least_once_redelivery".to_string(),
            "auth_principal_binding".to_string(),
            "durable_consumer_resume".to_string(),
            "market_data_transport_batch_envelope".to_string(),
            "pre_visibility_reject".to_string(),
            "publish_headers".to_string(),
            "stream_full_backpressure".to_string(),
            "transport_ack_only".to_string(),
        ],
        transport_optional_capabilities: vec![
            "ordered_consumer_delivery".to_string(),
            "per_node_dedup_msg_id".to_string(),
        ],
    }
}

fn gate_pack_version_artifact(cert_profile_id: &str, cert_version: Value) -> Value {
    let gate_definitions = json!({
        "commit_latency_p99_us_max": 10_000,
        "commit_latency_p99_99_us_max": 20_000,
        "generator_underdrive_ratio_max": 0.01
    });
    let gate_pack_material = json!({
        "cert_profile_id": cert_profile_id,
        "cert_version": cert_version,
        "gate_definitions": gate_definitions,
        "probe_list": required_probe_ids(),
        "probe_contract_version": "v1",
        "probe_set_id": "default-v1"
    });
    let gate_pack_digest = canonical_json_sha256(&gate_pack_material).expect("gate pack digest");
    let gate_definitions_digest = canonical_json_sha256(
        gate_pack_material
            .get("gate_definitions")
            .expect("gate_definitions"),
    )
    .expect("gate definitions digest");
    let probe_list_digest =
        canonical_json_sha256(gate_pack_material.get("probe_list").expect("probe_list"))
            .expect("probe list digest");
    json!({
        "gate_pack_digest_sha256": gate_pack_digest,
        "cert_profile_id": cert_profile_id,
        "cert_version": gate_pack_material
            .get("cert_version")
            .cloned()
            .expect("cert_version"),
        "probe_contract_version": "v1",
        "probe_set_id": "default-v1",
        "gate_definitions_digest_sha256": gate_definitions_digest,
        "probe_list_digest_sha256": probe_list_digest
    })
}

fn preflight_transport_negotiation_tuple(manifest: &TransportCapabilityManifest) -> Value {
    json!({
        "transport_profile_id": manifest.transport_profile_id.as_str(),
        "transport_profile_version": manifest.transport_profile_version,
        "transport_capability_epoch": manifest.transport_capability_epoch,
        "transport_capability_digest": transport_capability_manifest_digest_sha256(manifest)
            .expect("manifest digest")
    })
}

fn preflight_checklist_stub() -> Value {
    let transport_manifest = preflight_transport_manifest();
    preflight_checklist_stub_with_manifest(&transport_manifest)
}

fn ceiling_gap_bundle_entry_artifact() -> Value {
    json!({
        "ts_ns": 1_u64,
        "commit_latency_p50_us": 100.0,
        "commit_latency_p99_us": 150.0,
        "commit_latency_p99_9_us": 180.0,
        "commit_latency_p99_99_us": 220.0,
        "dcq_cpu_steal_ratio": null,
        "dcq_cpu_throttle_ratio": null,
        "l_cc_p99_ns": null,
        "ratio_commit_rc99": 1.0,
        "flush_floor_p99_us": 300.0,
        "writeback_lag_bytes_at_barrier_issue_p99": 0.0,
        "append_minor_faults_delta": 0.0,
        "cert_state": "non_certified",
        "dcq_cpu_signals_unavailable": false,
        "dcq_cert_claims_allowed": false,
        "ceiling_gap_class": "unknown"
    })
}

fn ceiling_gap_summary_artifact() -> Value {
    let bundle_snapshot = ceiling_gap_bundle_entry_artifact();
    json!({
        "class_fractions": {
            "scheduler_bound": 0.0,
            "cacheline_bound": 0.0,
            "disk_bound": 0.0,
            "pagefault_bound": 0.0,
            "io_uring_misconfig": 0.0,
            "unknown": 1.0
        },
        "worst_seconds": [
            {
                "ts_ns": 1_u64,
                "commit_latency_p99_99_us": 220.0,
                "ceiling_gap_class": "unknown",
                "bundle_snapshot": bundle_snapshot
            }
        ],
        "total_seconds": 1_u64
    })
}

fn vm_writeback_artifact() -> Value {
    json!({
        "ts_ns": 1_u64,
        "vmstat_dirty": 0_u64,
        "vmstat_writeback": 0_u64,
        "meminfo_dirty_kb": 0_u64,
        "meminfo_writeback_kb": 0_u64,
        "dirty_ratio": 0.0,
        "dirty_background_ratio": 0.0
    })
}

fn preflight_checklist_stub_with_manifest(manifest: &TransportCapabilityManifest) -> Value {
    json!({
        "mount_options": {"status":"pass", "details": {}},
        "sysctl_required": {"status":"not_applicable", "details": {}},
        "nvme_power_policy_required": {"status":"not_applicable", "details": {}},
        "cpu_latency_policy_required": {"status":"not_applicable", "details": {}},
        "io_uring_effective_flags": {"status":"not_applicable", "details": {}},
        "rtla": {
            "timerlat_available": false,
            "osnoise_available": false,
            "timerlat_version": null,
            "osnoise_version": null
        },
        "transport_negotiation": preflight_transport_negotiation_tuple(manifest),
        "observed_at_ns": 1_u64
    })
}

fn required_probe_results_artifact() -> Value {
    json!({
        "probe_contract_version": "v1",
        "probe_set_id": "default-v1",
        "probes": required_probe_ids()
            .iter()
            .enumerate()
            .map(|(idx, probe_id)| {
                json!({
                    "probe_id": probe_id,
                    "inputs": {"sample_count": idx + 1},
                    "status": "pass",
                    "observed_value": {"score": idx + 1},
                    "expected_value": {"score": idx + 1},
                    "not_certified_code": null
                })
            })
            .collect::<Vec<_>>(),
        "observed_at_ns": 1_u64
    })
}

fn default_required_artifact_json_stub(file_name: &str) -> Value {
    match file_name {
        "tuning_report.json" => json!({
            "performance_claims_enabled": false
        }),
        "dcq_env_signature.json" => json!({
            "libc_family": "glibc",
            "libc_version": "2.35",
            "nvme_power_policy_effective": null,
            "block_write_cache_mode": null,
            "nvme_core_default_ps_max_latency_us": null,
            "userspace_env_forbidden": {},
            "signal_availability": {
                "psi_cpu": true,
                "psi_io": true,
                "cgroup_v2": true,
                "cpu_max": true,
                "cpu_stat": true
            },
            "block_flush_fua_supported": true
        }),
        "ceiling_gap_summary.json" => ceiling_gap_summary_artifact(),
        "dcq_probe_results.json" => required_probe_results_artifact(),
        "cert_state.json" => json!({
            "cert_state": "non_certified",
            "reasons": ["NOT_CERTIFIED_PREFLIGHT"],
            "observed_at_ns": 1_u64
        }),
        "cert_claim_scope.json" => json!({
            "cert_claim_scope": "performance",
            "observed_at_ns": 1_u64
        }),
        "gate_pack_version.json" => {
            gate_pack_version_artifact("linux-ubuntu-22.04-baremetal-nvme-64gb-v21", json!("v21"))
        }
        "profiles_file_digest.json" => json!({
            "digest_sha256": SHA256_HEX_STUB,
            "profiles_file_path": null,
            "observed_at_ns": 1_u64
        }),
        "cert_profile_digest.json" => json!({
            "cert_profile_id": "linux-ubuntu-22.04-baremetal-nvme-64gb-v21",
            "digest_sha256": SHA256_HEX_STUB,
            "probes_required": null,
            "observed_at_ns": 1_u64
        }),
        "benchmark_stability.json" => cert_support::benchmark_stability_artifact(),
        _ => json!({}),
    }
}

fn write_perf_diag_artifacts(
    run_dir: &Path,
    cargo_asm_included: bool,
    cargo_llvm_lines_included: bool,
    perf_stat_included: bool,
    files: &[&str],
    declared_bundle_sha256: Option<&str>,
) {
    let bundle_entries: Vec<(&str, &[u8])> = files
        .iter()
        .map(|file_name| (*file_name, default_perf_diag_bundle_entry_bytes(file_name)))
        .collect();
    write_perf_diag_artifacts_with_bundle_entries(
        run_dir,
        cargo_asm_included,
        cargo_llvm_lines_included,
        perf_stat_included,
        files,
        &bundle_entries,
        declared_bundle_sha256,
    );
}

fn write_perf_diag_artifacts_with_bundle_entries(
    run_dir: &Path,
    cargo_asm_included: bool,
    cargo_llvm_lines_included: bool,
    perf_stat_included: bool,
    files: &[&str],
    bundle_entries: &[(&str, &[u8])],
    declared_bundle_sha256: Option<&str>,
) {
    let observed_bundle_sha256 = write_perf_diag_bundle(run_dir, bundle_entries);
    let bundle_sha256 = declared_bundle_sha256
        .map(ToOwned::to_owned)
        .unwrap_or(observed_bundle_sha256);
    fs::write(
        run_dir.join("perf_diag.json"),
        serde_json::to_vec(&json!({
            "bundle_sha256": bundle_sha256,
            "files": files,
            "perf_diag_available": true,
            "cargo_asm_included": cargo_asm_included,
            "cargo_llvm_lines_included": cargo_llvm_lines_included,
            "perf_stat_included": perf_stat_included,
            "perf_c2c_included": cargo_asm_included && cargo_llvm_lines_included && perf_stat_included,
            "perf_topdown_included": cargo_asm_included && cargo_llvm_lines_included && perf_stat_included,
            "cargo_asm_hot_functions": PERF_DIAG_HOT_FUNCTIONS,
            "cargo_llvm_lines_hot_functions": PERF_DIAG_HOT_FUNCTIONS,
            "perf_stat_counters": PERF_STAT_REQUIRED_COUNTERS,
            "perf_stat_workload_command": PERF_STAT_WORKLOAD_COMMAND,
            "perf_c2c_command": "perf c2c record -- cargo test -p dcq --test coordinator barrier_coordinator_heap_path_ordering_expected -- --exact",
            "perf_topdown_command": "perf stat -M TopdownL1 -e cycles,instructions,branches,branch-misses,context-switches -- cargo test -p dcq --test coordinator barrier_coordinator_heap_path_ordering_expected -- --exact"
        }))
        .expect("encode perf_diag"),
    )
    .expect("write perf_diag");
}

fn write_perf_diag_bundle(run_dir: &Path, bundle_entries: &[(&str, &[u8])]) -> String {
    const TAR_BLOCK_BYTES: usize = 512;
    fn write_tar_size_octal(field: &mut [u8], value: usize) {
        let mut octal = format!("{value:o}").into_bytes();
        if octal.len() + 1 > field.len() {
            panic!("tar size field overflow");
        }
        while octal.len() + 1 < field.len() {
            octal.insert(0, b'0');
        }
        field.fill(0);
        let len = octal.len();
        field[..len].copy_from_slice(&octal);
    }

    let mut tar_bytes = Vec::new();
    for (entry_path, entry_bytes) in bundle_entries {
        let path_bytes = entry_path.as_bytes();
        assert!(path_bytes.len() <= 100, "test tar entry path too long");
        let mut header = [0u8; TAR_BLOCK_BYTES];
        header[..path_bytes.len()].copy_from_slice(path_bytes);
        write_tar_size_octal(&mut header[124..136], entry_bytes.len());
        header[156] = b'0'; // regular file
        tar_bytes.extend_from_slice(&header);
        tar_bytes.extend_from_slice(entry_bytes);
        let pad = (TAR_BLOCK_BYTES - (entry_bytes.len() % TAR_BLOCK_BYTES)) % TAR_BLOCK_BYTES;
        if pad > 0 {
            tar_bytes.resize(tar_bytes.len() + pad, 0);
        }
    }
    // End-of-archive sentinel blocks.
    tar_bytes.resize(tar_bytes.len() + TAR_BLOCK_BYTES * 2, 0);

    let bundle_payload =
        zstd::stream::encode_all(Cursor::new(tar_bytes), 1).expect("encode zstd tar payload");
    let bundle_path = run_dir.join("perf_diag_bundle.tar.zst");
    fs::write(&bundle_path, &bundle_payload).expect("write zstd tar payload");
    let bundle_bytes = fs::read(&bundle_path).expect("read perf_diag bundle");
    format!("{:x}", Sha256::digest(bundle_bytes))
}

fn write_minimal_benchmark_protocol_artifacts(run_dir: &Path) {
    cert_support::write_certification_histogram_artifacts(run_dir, 1);
    fs::write(
        run_dir.join("benchmark_stability.json"),
        serde_json::to_vec(&cert_support::benchmark_stability_artifact())
            .expect("encode benchmark stability"),
    )
    .expect("write benchmark stability");
}

fn write_minimal_perf_claim_series(run_dir: &Path) {
    fs::write(
        run_dir.join("offered_rate_ts.json"),
        serde_json::to_vec(&json!([
            {"ts_ns":1, "rate_per_sec":100.0},
            {"ts_ns":2, "rate_per_sec":100.0}
        ]))
        .expect("encode offered"),
    )
    .expect("write offered");
    fs::write(
        run_dir.join("achieved_rate_ts.json"),
        serde_json::to_vec(&json!([
            {"ts_ns":1, "rate_per_sec":100.0},
            {"ts_ns":2, "rate_per_sec":100.0}
        ]))
        .expect("encode achieved"),
    )
    .expect("write achieved");
    write_minimal_benchmark_protocol_artifacts(run_dir);
    fs::write(
        run_dir.join("ceiling_gap_summary.json"),
        serde_json::to_vec(&ceiling_gap_summary_artifact()).expect("encode ceiling summary"),
    )
    .expect("write ceiling summary");
    fs::write(
        run_dir.join("ceiling_gap_bundle_v2.jsonl"),
        serde_json::to_vec(&ceiling_gap_bundle_entry_artifact()).expect("encode ceiling"),
    )
    .expect("write ceiling");
    fs::write(
        run_dir.join("vm_writeback_ts.jsonl"),
        serde_json::to_vec(&vm_writeback_artifact()).expect("encode vm writeback"),
    )
    .expect("write vm writeback");
}

fn profile_with_crc32c_mins(minimum_gbps: f64) -> StorageProfile {
    let raw = json!({
        "crc32c_throughput_gbps_min": {
            "tiny": minimum_gbps,
            "small": minimum_gbps,
            "medium": minimum_gbps,
            "large": minimum_gbps
        }
    });
    let Value::Object(raw) = raw else {
        unreachable!("profile raw payload must be an object");
    };
    StorageProfile {
        cert_profile_id: "crc-profile".to_string(),
        cert_version: Some("v1".to_string()),
        target_cpu: Some("x86-64-v3".to_string()),
        host_class: Some("shared_vcpu".to_string()),
        defaults: Map::new(),
        write_profiles_allowed: vec!["mmap_shared_async".to_string()],
        raw,
    }
}

fn write_profile_validation_artifacts(run_dir: &Path, crc_throughput_gbps: f64) {
    for file_name in required_cert_artifact_filenames(Some("io_uring")) {
        let path = run_dir.join(file_name);
        if file_name.ends_with(".json") || file_name.ends_with(".jsonl") {
            let payload = if file_name == "tuning_report.json" {
                json!({
                    "performance_claims_enabled": true,
                    "crc_kernel_selected": {
                        "tiny": "k0",
                        "small": "k1",
                        "medium": "k2",
                        "large": "k3"
                    },
                    "crc_kernel_throughput": {
                        "tiny": crc_throughput_gbps,
                        "small": crc_throughput_gbps,
                        "medium": crc_throughput_gbps,
                        "large": crc_throughput_gbps
                    }
                })
            } else if file_name == "ceiling_gap_summary.json" {
                ceiling_gap_summary_artifact()
            } else if file_name == "ceiling_gap_bundle_v2.jsonl" {
                ceiling_gap_bundle_entry_artifact()
            } else if file_name == "vm_writeback_ts.jsonl" {
                vm_writeback_artifact()
            } else if file_name == "histogram_meta.json" {
                histogram_meta_artifact()
            } else if file_name == "dcq_preflight_checklist.json" {
                preflight_checklist_stub()
            } else if file_name.ends_with(".jsonl") {
                json!({"ts_ns": 1, "rate_per_sec": 100.0})
            } else {
                default_required_artifact_json_stub(file_name)
            };
            std::fs::write(path, serde_json::to_vec(&payload).expect("encode json"))
                .expect("write json artifact stub");
        } else {
            std::fs::write(path, b"test").expect("write binary artifact stub");
        }
    }
    std::fs::write(
        run_dir.join("offered_rate_ts.json"),
        serde_json::to_vec(&json!([
            {"ts_ns":1, "rate_per_sec":100.0},
            {"ts_ns":2, "rate_per_sec":100.0},
            {"ts_ns":3, "rate_per_sec":100.0},
            {"ts_ns":4, "rate_per_sec":100.0},
            {"ts_ns":5, "rate_per_sec":100.0},
            {"ts_ns":6, "rate_per_sec":100.0}
        ]))
        .expect("encode offered"),
    )
    .expect("write offered");
    std::fs::write(
        run_dir.join("achieved_rate_ts.json"),
        serde_json::to_vec(&json!([
            {"ts_ns":1, "rate_per_sec":100.0},
            {"ts_ns":2, "rate_per_sec":100.0},
            {"ts_ns":3, "rate_per_sec":100.0},
            {"ts_ns":4, "rate_per_sec":100.0},
            {"ts_ns":5, "rate_per_sec":100.0},
            {"ts_ns":6, "rate_per_sec":100.0}
        ]))
        .expect("encode achieved"),
    )
    .expect("write achieved");
    cert_support::write_certification_histogram_artifacts(run_dir, 1);
    write_perf_diag_artifacts(run_dir, true, true, true, &PERF_DIAG_EVIDENCE_FILES, None);
}

fn write_content_verified_digest_artifacts(run_dir: &Path, profile: &StorageProfile) {
    let cert_version = profile
        .cert_version
        .clone()
        .unwrap_or_else(|| "v1".to_string());
    let target_cpu = profile
        .target_cpu
        .as_deref()
        .filter(|value| !value.trim().is_empty())
        .unwrap_or("x86-64-v3");
    let profiles_file_path = run_dir.join(format!("dcq_storage_profiles.{cert_version}.json"));
    let payload = json!({
        "cert_version": cert_version,
        "profiles": [
            minimal_profile_entry(&profile.cert_profile_id, target_cpu)
        ]
    });
    std::fs::write(
        &profiles_file_path,
        serde_json::to_vec_pretty(&payload).expect("encode profiles payload"),
    )
    .expect("write profiles payload");
    let profiles_digest =
        profiles_file_digest_sha256(&profiles_file_path).expect("compute profiles digest");
    let profile_digest = cert_profile_digest_sha256(profile).expect("compute profile digest");
    std::fs::write(
        run_dir.join("profiles_file_digest.json"),
        serde_json::to_vec(&json!({
            "digest_sha256": profiles_digest,
            "profiles_file_path": profiles_file_path.display().to_string(),
            "observed_at_ns": 1_u64
        }))
        .expect("encode profiles digest artifact"),
    )
    .expect("write profiles digest artifact");
    std::fs::write(
        run_dir.join("cert_profile_digest.json"),
        serde_json::to_vec(&json!({
            "cert_profile_id": profile.cert_profile_id,
            "digest_sha256": profile_digest,
            "probes_required": null,
            "observed_at_ns": 1_u64
        }))
        .expect("encode cert profile digest artifact"),
    )
    .expect("write cert profile digest artifact");
}

#[path = "cert/bench_artifacts.rs"]
mod bench_artifacts;
#[path = "cert/perf_claims.rs"]
mod perf_claims;
#[path = "cert/probe_runtime_policy.rs"]
mod probe_runtime_policy;
#[path = "cert/profile_selection.rs"]
mod profile_selection;
#[path = "cert/required_artifacts_core.rs"]
mod required_artifacts_core;
