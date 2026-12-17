//! Certified profile loading, environment gates, and cert-state evaluation.

use std::collections::{HashMap, HashSet};
use std::env;
use std::fs;
use std::io::Cursor;
#[cfg(target_os = "linux")]
use std::io::Write;
#[cfg(target_os = "linux")]
use std::os::fd::AsRawFd;
use std::path::{Path, PathBuf};
#[cfg(target_os = "linux")]
use std::process::Command;
#[cfg(target_os = "linux")]
use std::sync::{Mutex, OnceLock};

use hdrhistogram::{serialization::Deserializer, Histogram};
#[cfg(target_os = "linux")]
use nix::sys::prctl;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};

use crate::config::{
    validate_background_agent_constraints, validate_debug_features_allowed,
    validate_disk_budget_reserve_file_policy, validate_pinned_hot_window_policy,
    validate_ratio_gates_configuration, validate_raw_streaming_store_cutoff_policy,
    validate_replay_index_checkpoint_bounds, validate_scheduler_ratio_threshold_defaults,
    validate_seal_controller_mode, validate_soft_affinity_controls,
    validate_startup_scan_pipeline_policy, validate_streaming_store_cutoff_policy,
    validate_write_profiles_allowed,
};
use crate::coordinator::validate_barrier_coord_constraints;
use crate::error::{DcqError, Result};
use crate::metrics::validate_required_metric_family_catalog;
use crate::reason::NotCertifiedReasonCode;
use crate::tailer::{transport_capability_manifest_digest_sha256, TransportCapabilityManifest};
use crate::tuning::{canonical_json_sha256, required_probe_ids as mandatory_probe_ids};
use crate::writeback::{validate_hugepage_policy, HugepagePolicy, HugepagePolicyInput};

#[cfg(test)]
#[allow(dead_code)]
#[path = "../tests/support/cert_support.rs"]
mod cert_support;

/// Parsed storage profiles file.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct StorageProfilesFile {
    /// Certification version.
    pub cert_version: String,
    /// Profiles array.
    pub profiles: Vec<StorageProfile>,
}

/// One storage profile subset.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct StorageProfile {
    /// Profile id.
    pub cert_profile_id: String,
    /// Source profile-list `cert_version` (for example `v21`).
    ///
    /// This field is populated by `load_storage_profiles_file` from the
    /// top-level profiles file and is skipped from serde payloads/hashes.
    #[serde(skip)]
    pub cert_version: Option<String>,
    /// Optional target cpu.
    #[serde(default)]
    pub target_cpu: Option<String>,
    /// Optional host class.
    #[serde(default)]
    pub host_class: Option<String>,
    /// Defaults map.
    #[serde(default)]
    pub defaults: Map<String, Value>,
    /// Allowed write profiles.
    #[serde(default)]
    pub write_profiles_allowed: Vec<String>,
    /// Full raw profile for stable digest generation.
    #[serde(flatten)]
    pub raw: Map<String, Value>,
}

/// Certificate state.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CertState {
    /// All gates passed.
    Certified,
    /// Certified gates not met.
    NonCertified,
    /// Runtime-degraded state (non-fatal mode).
    Degraded,
}

/// Certification claim scope.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CertClaimScope {
    /// Performance claims scope.
    Performance,
    /// Correctness-only claims scope.
    CorrectnessOnly,
    /// Alpha burn-in correctness-only scope for reduced deployment profiles.
    AlphaBurninCorrectnessOnly,
}

/// Compile-time certified artifact profile class.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CompiledCertProfileClass {
    /// Generic artifact with no compile-time host-class lock.
    Generic,
    /// Linux bare-metal certified artifact.
    BareMetal,
    /// Linux shared-vCPU certified artifact.
    SharedVcpu,
    /// Windows certified artifact.
    Windows,
}

/// Return the compile-time certified artifact profile class.
pub const fn compiled_cert_profile_class() -> CompiledCertProfileClass {
    #[cfg(feature = "cert_profile_bare_metal")]
    {
        return CompiledCertProfileClass::BareMetal;
    }
    #[cfg(feature = "cert_profile_shared_vcpu")]
    {
        return CompiledCertProfileClass::SharedVcpu;
    }
    #[cfg(feature = "cert_profile_windows")]
    {
        return CompiledCertProfileClass::Windows;
    }
    #[allow(unreachable_code)]
    CompiledCertProfileClass::Generic
}

/// Validate that the selected cert profile matches the compile-time artifact lock.
pub fn validate_certified_compiled_profile_class(profile: &StorageProfile) -> Result<()> {
    match compiled_cert_profile_class() {
        CompiledCertProfileClass::Generic => Err(DcqError::FailClosed(
            "certified runs require a compile-time certified profile artifact lock; generic artifacts are not certification-eligible",
        )),
        CompiledCertProfileClass::BareMetal => {
            if profile.host_class.as_deref() != Some("bare_metal") {
                return Err(DcqError::FailClosed(
                    "compiled certified artifact lock requires host_class=bare_metal profile",
                ));
            }
            if !profile_os_is_linux(profile) {
                return Err(DcqError::FailClosed(
                    "compiled certified artifact lock requires Linux profile for bare-metal artifact",
                ));
            }
            Ok(())
        }
        CompiledCertProfileClass::SharedVcpu => {
            if profile.host_class.as_deref() != Some("shared_vcpu") {
                return Err(DcqError::FailClosed(
                    "compiled certified artifact lock requires host_class=shared_vcpu profile",
                ));
            }
            if !profile_os_is_linux(profile) {
                return Err(DcqError::FailClosed(
                    "compiled certified artifact lock requires Linux profile for shared-vcpu artifact",
                ));
            }
            Ok(())
        }
        CompiledCertProfileClass::Windows => {
            if !profile_os_is_windows(profile) {
                return Err(DcqError::FailClosed(
                    "compiled certified artifact lock requires Windows profile",
                ));
            }
            Ok(())
        }
    }
}

include!("cert/profile_schema.rs");
include!("cert/artifact_schema.rs");
include!("cert/perf_diag.rs");
include!("cert/benchmark_gates.rs");
include!("cert/profile_requirements.rs");
include!("cert/evaluation.rs");
include!("cert/linux_environment.rs");
#[cfg(target_os = "linux")]
#[path = "cert/shared_root.rs"]
pub(crate) mod shared_root;
include!("cert/linux_probes.rs");
include!("cert/json_and_tests.rs");
