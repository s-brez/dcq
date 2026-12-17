//! Configuration/profile validation helpers.

use std::collections::{HashMap, HashSet};
use std::path::Path;

use serde_json::{Map, Value};

use crate::error::{DcqError, Result};
use crate::identity::DcqKind;
use crate::tier::SourceKind;
use crate::writeback::{validate_pretouch_runtime_gate, PretouchPolicy};

const REQUIRED_PROFILE_DEFAULT_KEYS: &[&str] = &[
    "append_thread_rt_priority",
    "barrier_thread_rt_priority",
    "background_io_dirty_bytes_threshold",
    "background_io_throttle_ratio_threshold",
    "cpu_pressure_some_avg10_threshold",
    "cpu_pressure_full_avg10_threshold",
    "io_pressure_some_avg10_threshold",
    "io_pressure_full_avg10_threshold",
    "cpu_throttle_ratio_full_threshold",
    "steal_ratio_threshold",
    "dirty_headroom_min_bytes",
    "bg_io_cgroup_enabled",
    "bg_io_cgroup_path",
    "bg_io_read_max_bytes_per_sec",
    "bg_io_write_max_bytes_per_sec",
    "bg_read_budget_bytes_per_sec",
    "bg_syscall_budget_per_sec",
    "bg_throttle_factor_some",
    "cache_drop_batch_bytes",
    "cache_drop_min_interval_ms",
    "disk_budget_check_interval_s",
    "durability_batching_adaptive_enabled",
    "durability_max_delay_us_min",
    "durability_max_delay_us_max",
    "replay_index_checkpoint_required",
    "replay_index_checkpoint_interval_bytes",
    "replay_index_checkpoint_interval_s",
    "replay_recovery_scan_bytes_max",
    "barrier_epoch_max_bytes",
    "barrier_epoch_us_max",
    "sqpoll_keepalive_us",
    "sqpoll_cpu_budget_ratio_max",
    "scrub_ledger_enabled",
    "scrub_ledger_fsync_interval_s",
    "scrub_ledger_fsync_segments",
    "tuning_max_runtime_s",
    "streaming_store_cutoff_candidates_bytes",
    "raw_streaming_store_cutoff_candidates_bytes",
    "replay_admission_max_delay_us",
    "replay_admission_max_pending_records",
    "replay_admission_max_pending_bytes",
    "replay_admission_min_range_records",
    "replay_admission_blocks_per_sec_max",
    "prepared_segments_dynamic_enabled",
    "prepared_segments_max",
];

const JETSTREAM_V1_REQUIRED_CAPABILITIES: &[&str] = &[
    "ack_all_consumer_policy",
    "at_least_once_redelivery",
    "auth_principal_binding",
    "durable_consumer_resume",
    "market_data_transport_batch_envelope",
    "pre_visibility_reject",
    "publish_headers",
    "stream_full_backpressure",
    "transport_ack_only",
];
const JETSTREAM_V1_OPTIONAL_CAPABILITIES: &[&str] = &[];
const TRANSPORT_REQUIRED_CAPABILITY_FLOOR: &[&str] = &[
    "at_least_once_redelivery",
    "auth_principal_binding",
    "pre_visibility_reject",
    "publish_headers",
    "stream_full_backpressure",
];

/// Canonical mandatory capability floor for all transport profiles.
pub fn transport_required_capability_floor() -> &'static [&'static str] {
    TRANSPORT_REQUIRED_CAPABILITY_FLOOR
}

/// Canonical mandatory capability set for `transport_profile_id=jetstream.v1`.
pub fn jetstream_v1_required_capabilities() -> &'static [&'static str] {
    JETSTREAM_V1_REQUIRED_CAPABILITIES
}

/// Canonical selected optional capability set for `transport_profile_id=jetstream.v1`.
pub fn jetstream_v1_optional_capabilities() -> &'static [&'static str] {
    JETSTREAM_V1_OPTIONAL_CAPABILITIES
}

const LEGACY_FASTQUEUE_FORBIDDEN_KEYS: &[&str] = &[
    "legacy_ring_bytes",
    "legacy_ring_slots",
    "tailer_prefault_bytes",
    "tailer_prefault_pages",
    "tailer_prefault_enabled",
];

const SEAL_CONTROLLER_MODE_SEAL_BY_FLAG: &str = "seal_by_flag";
const SEAL_CONTROLLER_MODE_LEGACY_PERIODIC_TIME_CHECK: &str = "legacy_periodic_time_check";
const BACKGROUND_AGENT_MODE_DEDICATED_THREADS: &str = "dedicated_threads";
const BACKGROUND_AGENT_MODE_AGENT_RUNNER: &str = "agent_runner";
use crate::storage::retention_floor as active_retention_target_min_seconds;
const SCHEDULER_RATIO_THRESHOLD_KEYS: &[&str] = &[
    "cpu_pressure_some_avg10_threshold",
    "cpu_pressure_full_avg10_threshold",
    "io_pressure_some_avg10_threshold",
    "io_pressure_full_avg10_threshold",
    "cpu_throttle_ratio_full_threshold",
    "steal_ratio_threshold",
    "background_io_throttle_ratio_threshold",
];

mod io_bounds;
mod profiles;
mod storage_retention;
mod transport;
mod writeback_fastqueue;

pub use io_bounds::*;
pub use profiles::*;
pub use storage_retention::*;
pub use transport::*;
pub use writeback_fastqueue::*;
