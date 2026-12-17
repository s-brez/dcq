//! Tuning plan/report/lock helpers and canonical digests.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};

use crate::error::{DcqError, Result};

/// Tuning plan payload.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TuningPlan {
    /// Plan id.
    pub plan_id: String,
    /// Candidate knobs and values.
    pub candidates: BTreeMap<String, Vec<Value>>,
}

/// Tuning lock payload.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TuningLock {
    /// Selected plan id.
    pub plan_id: String,
    /// Selected plan digest.
    pub tuning_plan_digest: String,
    /// Locked values.
    pub locked_values: BTreeMap<String, Value>,
}

/// Tuning report payload subset.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TuningReport {
    /// Build tag for certified/profile validation.
    pub dcq_build_tag: String,
    /// Build invocation string.
    pub build_invocation: String,
    /// Resolved roll guard bytes.
    pub roll_guard_bytes_effective: u64,
    /// Resolved segment prepare p99.
    pub segment_prepare_p99_us: u64,
    /// Probe set id.
    pub probe_set_id: String,
    /// Probe contract version.
    pub probe_contract_version: String,
    /// Additional fields.
    pub extra: Map<String, Value>,
}

const REQUIRED_PROBES: &[&str] = &[
    "barrier_microbench",
    "metadata_prep_probe",
    "copy_crc_throughput",
    "scheduler_gap",
    "waitpkg_effectiveness",
    "wake_to_run",
    "futex_wait_wake_l_sys",
    "l_fsync_latency_distribution",
    "b_disk_seq_throughput",
];

/// Return the mandatory certified probe ids.
pub fn required_probe_ids() -> &'static [&'static str] {
    REQUIRED_PROBES
}

/// Compute canonical JSON SHA-256 digest.
pub fn canonical_json_sha256(value: &Value) -> Result<String> {
    let canonical = canonicalize_json(value);
    let bytes =
        serde_json::to_vec(&canonical).map_err(|_| DcqError::InvalidBinary("json encode"))?;
    let mut hasher = Sha256::new();
    hasher.update(&bytes);
    Ok(format!("{:x}", hasher.finalize()))
}

/// Compute tuning plan digest.
pub fn compute_tuning_plan_digest(plan: &TuningPlan) -> Result<String> {
    let value =
        serde_json::to_value(plan).map_err(|_| DcqError::InvalidBinary("tuning plan encode"))?;
    canonical_json_sha256(&value)
}

/// Validate tuning lock against plan digest and override matching.
pub fn validate_tuning_lock(
    lock: &TuningLock,
    expected_plan_digest: &str,
    overrides_match: bool,
) -> Result<()> {
    if lock.tuning_plan_digest != expected_plan_digest {
        return Err(DcqError::FailClosed(
            "tuning lock digest mismatch with tuning plan digest",
        ));
    }
    if !overrides_match {
        return Err(DcqError::FailClosed(
            "tuning lock values mismatch requested overrides",
        ));
    }
    Ok(())
}

/// Clamp durability max delay to resolved bounds.
pub fn clamp_durability_max_delay_us(observed_us: u64, min_us: u64, max_us: u64) -> Result<u64> {
    if min_us == 0 || max_us == 0 || min_us > max_us {
        return Err(DcqError::InvalidFormat(
            "durability_max_delay_us_[min|max]",
            "must satisfy 0 < min <= max",
        ));
    }
    Ok(observed_us.clamp(min_us, max_us))
}

/// Validate mandatory probe-set fields.
pub fn validate_required_probe_set(observed_probe_names: &[String]) -> Result<()> {
    for required in REQUIRED_PROBES {
        if !observed_probe_names.iter().any(|name| name == required) {
            return Err(DcqError::FailClosed(
                "required tuning probe missing for certified mode",
            ));
        }
    }
    Ok(())
}

/// Deterministic tie-break ordering.
pub fn compare_candidates(
    a: (u64, u64, u64, Value, String),
    b: (u64, u64, u64, Value, String),
) -> std::cmp::Ordering {
    // minimize p99.99, then p99, then mean, then lowest value, then lexicographic id
    a.0.cmp(&b.0)
        .then(a.1.cmp(&b.1))
        .then(a.2.cmp(&b.2))
        .then(value_order_key(&a.3).cmp(&value_order_key(&b.3)))
        .then(a.4.cmp(&b.4))
}

fn value_order_key(value: &Value) -> String {
    value.to_string()
}

fn canonicalize_json(value: &Value) -> Value {
    match value {
        Value::Object(map) => {
            let mut sorted = BTreeMap::new();
            for (key, val) in map {
                sorted.insert(key.clone(), canonicalize_json(val));
            }
            Value::Object(sorted.into_iter().collect::<Map<String, Value>>())
        }
        Value::Array(arr) => Value::Array(arr.iter().map(canonicalize_json).collect()),
        _ => value.clone(),
    }
}
