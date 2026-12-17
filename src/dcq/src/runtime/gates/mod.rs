//! Runtime gate implementations split by concern for startup, drift,
//! progression, certification, barrier, and tuning checks.

mod artifacts;
mod barrier;
mod certification;
mod drift;
mod progression;
mod startup;
mod tuning;

#[cfg(test)]
use super::*;

mod prelude {
    pub(super) use super::artifacts::*;
    pub(super) use super::barrier::*;
    pub(super) use super::certification::*;
    pub(super) use super::drift::*;
    pub(super) use super::progression::*;
    pub(super) use super::startup::*;
    pub(super) use super::tuning::*;
}

pub use self::artifacts::validate_certified_environment_reasons;
#[cfg(test)]
pub(super) use self::artifacts::{
    append_shared_vcpu_interference_reason, resolve_runtime_cert_state_label,
    SharedVcpuInterferenceInput,
};
pub use self::barrier::*;
pub use self::certification::validate_runtime_bare_metal_cpu_isolation_enforcement;
#[cfg(test)]
pub(super) use self::certification::{
    record_runtime_cert_gate_failure, validate_runtime_startup_replay_index_checkpoint_policy,
};
#[cfg(test)]
pub(super) use self::drift::{oscillation_control_trigger, throttled_control_trigger};
pub use self::drift::{
    run_runtime_drift_tick, RuntimeControlLoopOutput, RuntimeDriftTickDecision,
    RuntimeDriftTickInput,
};
pub(super) use self::drift::{
    run_runtime_drift_tick_with_background_state, runtime_control_loop_output_to_json_value,
    scheduler_decision_trace_to_json_value, update_scheduler_transition_fields,
};
pub use self::progression::*;
#[cfg(all(test, target_os = "linux"))]
pub(super) use self::startup::append_thread_seccomp_allowlist_syscalls;
pub(super) use self::startup::run_runtime_startup_with_partition_writer_locks;
#[cfg(target_os = "linux")]
pub(super) use self::startup::runtime_current_thread_id;
pub use self::startup::*;
pub(super) use self::tuning::{
    resolve_background_io_cgroup_audit_state, RuntimeBackgroundIoCgroupAuditState,
};

#[cfg(test)]
#[path = "../gates_tests.rs"]
mod tests;
