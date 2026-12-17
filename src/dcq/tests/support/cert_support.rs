use std::collections::BTreeMap;
use std::fs::OpenOptions;
use std::io::{Cursor, Write};
use std::path::{Path, PathBuf};

use dcq::{
    canonical_json_sha256, cert_profile_digest_sha256, load_storage_profiles_file,
    profiles_file_digest_sha256, required_probe_ids, transport_capability_manifest_digest_sha256,
    CertClaimScope, CertEvaluation, CertState, StorageProfile, TransportCapabilityManifest,
};
use hdrhistogram::{
    serialization::{Serializer, V2Serializer},
    Histogram,
};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use uuid::Uuid;

const DEFAULT_PROFILE_FILE: &str = "../../docs/specifications/dcq_storage_profiles.v21.json";
const PROBE_CONTRACT_VERSION: &str = "v1";
const PROBE_SET_ID: &str = "default-v1";
pub(crate) const CERTIFICATION_GENERATOR_SEED: u64 = u64::from_be_bytes(*b"dcq-seed");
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
const PERF_STAT_WORKLOAD_COMMAND: &str = "perf stat -e cycles,instructions,branches,branch-misses,context-switches -- cargo test -p dcq --test coordinator barrier_coordinator_heap_path_ordering_expected -- --exact";
const PERF_C2C_WORKLOAD_COMMAND: &str = "perf c2c record -- cargo test -p dcq --test coordinator barrier_coordinator_heap_path_ordering_expected -- --exact";
const PERF_TOPDOWN_WORKLOAD_COMMAND: &str = "perf stat -M TopdownL1 -e cycles,instructions,branches,branch-misses,context-switches -- cargo test -p dcq --test coordinator barrier_coordinator_heap_path_ordering_expected -- --exact";

pub(crate) fn certification_generator_cpu_id() -> u32 {
    #[cfg(target_os = "linux")]
    {
        let allowed = allowed_cpus_linux();
        if allowed.is_empty() {
            return 0;
        }
        let isolated = isolated_cpus_linux();
        let mut allowed = allowed.into_iter().collect::<Vec<_>>();
        allowed.sort_unstable();
        if let Some(cpu) = allowed.iter().copied().find(|cpu| !isolated.contains(cpu)) {
            return cpu;
        }
        allowed[0]
    }
    #[cfg(not(target_os = "linux"))]
    {
        0
    }
}

pub(crate) fn certification_generator_cpu_set() -> String {
    certification_generator_cpu_id().to_string()
}

pub(crate) fn run_id_v1() -> String {
    let now = chrono::Utc::now();
    let ts = now.format("%Y%m%dT%H%M%SZ").to_string();
    let suffix = Uuid::new_v4().simple().to_string();
    let suffix = &suffix[..8];
    format!("{ts}-{suffix}")
}

pub(crate) fn validate_run_id_v1_format(run_id: &str) {
    assert_eq!(run_id.len(), 25, "run id must be YYYYMMDDTHHMMSSZ-xxxxxxxx");
    assert_eq!(&run_id[16..17], "-", "run id separator must be a hyphen");
    let prefix = &run_id[..16];
    let suffix = &run_id[17..];
    assert!(
        prefix.chars().enumerate().all(|(idx, ch)| match idx {
            8 => ch == 'T',
            15 => ch == 'Z',
            _ => ch.is_ascii_digit(),
        }),
        "run id prefix must be UTC timestamp"
    );
    assert!(
        chrono::NaiveDateTime::parse_from_str(&prefix[..15], "%Y%m%dT%H%M%S").is_ok(),
        "run id prefix must parse as a UTC timestamp"
    );
    assert_eq!(suffix.len(), 8, "run id suffix must be 8 hex characters");
    assert!(
        suffix
            .chars()
            .all(|ch| ch.is_ascii_hexdigit() && !ch.is_ascii_uppercase()),
        "run id suffix must be lower-case hex"
    );
}

pub(crate) fn create_run_dir(base: &Path, run_id: &str) -> PathBuf {
    validate_run_id_v1_format(run_id);
    let run_dir = base.join("cert").join(run_id);
    std::fs::create_dir_all(&run_dir).expect("create run dir");
    run_dir
}

pub(crate) fn write_artifact(path: &Path, bytes: &[u8]) {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).expect("create artifact parent");
    }
    let mut file = OpenOptions::new()
        .create(true)
        .truncate(true)
        .write(true)
        .open(path)
        .expect("open artifact");
    file.write_all(bytes).expect("write artifact");
    file.sync_all().expect("sync artifact");
}

pub(crate) fn write_json_artifact(path: &Path, value: serde_json::Value) {
    write_artifact(
        path,
        serde_json::to_vec_pretty(&value)
            .expect("encode artifact json")
            .as_slice(),
    );
}

pub(crate) fn sha256_hex(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}

fn transport_manifest_fixture() -> TransportCapabilityManifest {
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

pub(crate) fn sha256_file(path: &Path) -> String {
    let bytes = std::fs::read(path).expect("read file");
    sha256_hex(&bytes)
}

fn write_jsonl_artifact(path: &Path, lines: &[Value]) {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).expect("create artifact parent");
    }
    let mut file = OpenOptions::new()
        .create(true)
        .truncate(true)
        .write(true)
        .open(path)
        .expect("open artifact");
    for line in lines {
        let encoded = serde_json::to_vec(line).expect("encode jsonl line");
        file.write_all(&encoded).expect("write jsonl line");
        file.write_all(b"\n").expect("write jsonl newline");
    }
    file.sync_all().expect("sync jsonl artifact");
}

fn utc_now_ns() -> u64 {
    chrono::Utc::now()
        .timestamp_nanos_opt()
        .and_then(|value| u64::try_from(value).ok())
        .unwrap_or_default()
}

fn cert_state_name(cert_state: CertState) -> &'static str {
    match cert_state {
        CertState::Certified => "certified",
        CertState::NonCertified => "non_certified",
        CertState::Degraded => "degraded",
    }
}

fn cert_claim_scope_name(cert_claim_scope: CertClaimScope) -> &'static str {
    match cert_claim_scope {
        CertClaimScope::Performance => "performance",
        CertClaimScope::CorrectnessOnly => "correctness_only",
        CertClaimScope::AlphaBurninCorrectnessOnly => "alpha_burnin_correctness_only",
    }
}

fn histogram_to_bytes(histogram: &Histogram<u64>) -> Vec<u8> {
    let mut serializer = V2Serializer::new();
    let mut bytes = Vec::new();
    serializer
        .serialize(histogram, &mut bytes)
        .expect("serialize histogram");
    bytes
}

fn certification_raw_histogram() -> Histogram<u64> {
    let mut histogram = Histogram::<u64>::new_with_bounds(1, 60_000, 3)
        .expect("create raw certification histogram");
    for value in [25_000_u64, 40_000_u64] {
        histogram.record(value).expect("record raw latency");
    }
    histogram
}

fn certification_co_histogram() -> Histogram<u64> {
    certification_raw_histogram().clone_correct(10_000)
}

fn certification_generator_jitter_histogram() -> Histogram<u64> {
    let mut histogram =
        Histogram::<u64>::new_with_bounds(1, 1_000, 3).expect("create generator jitter histogram");
    for value in [7_u64, 11_u64, 19_u64] {
        histogram.record(value).expect("record generator jitter");
    }
    histogram
}

pub(crate) fn benchmark_stability_artifact() -> Value {
    json!({
        "warmup_seconds": 30_u64,
        "measurement_window_seconds": 120_u64,
        "generator_rate_per_sec": 100_u64,
        "generator_seed": CERTIFICATION_GENERATOR_SEED,
        "generator_cpu_set": certification_generator_cpu_set(),
        "generator_cpu": certification_generator_cpu_id(),
        "benchmark_runs": [
            {
                "run_id": "run-1",
                "p99_us": 150.0,
                "p99_99_us": 220.0,
                "measurement_seconds": 120_u64,
                "generator_duration_seconds": 150_u64,
                "generator_seed": CERTIFICATION_GENERATOR_SEED,
                "generator_cpu_set": certification_generator_cpu_set(),
                "generator_cpu": certification_generator_cpu_id()
            },
            {
                "run_id": "run-2",
                "p99_us": 151.0,
                "p99_99_us": 221.0,
                "measurement_seconds": 120_u64,
                "generator_duration_seconds": 150_u64,
                "generator_seed": CERTIFICATION_GENERATOR_SEED,
                "generator_cpu_set": certification_generator_cpu_set(),
                "generator_cpu": certification_generator_cpu_id()
            },
            {
                "run_id": "run-3",
                "p99_us": 149.0,
                "p99_99_us": 219.0,
                "measurement_seconds": 120_u64,
                "generator_duration_seconds": 150_u64,
                "generator_seed": CERTIFICATION_GENERATOR_SEED,
                "generator_cpu_set": certification_generator_cpu_set(),
                "generator_cpu": certification_generator_cpu_id()
            }
        ],
        "host_class": "shared_vcpu",
        "p99_variation_ratio": 0.013333333333333334_f64,
        "p99_99_variation_ratio": 0.00909090909090909_f64,
        "p99_99_cov": 0.0037113480951260274_f64
    })
}

#[path = "cert_support/artifacts.rs"]
mod artifacts;
#[path = "cert_support/perf.rs"]
mod perf;

#[cfg(target_os = "linux")]
use perf::{allowed_cpus_linux, isolated_cpus_linux};

#[allow(unused_imports)]
pub(crate) use artifacts::{
    emit_minimal_cert_artifacts, histogram_meta_artifact, write_certification_histogram_artifacts,
};
#[allow(unused_imports)]
pub(crate) use perf::{assert_perf_diag_artifacts_content, write_perf_diag_artifacts};
