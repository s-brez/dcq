use super::super::*;
use super::prelude::*;

mod control_loop;
mod helpers;
mod runner;
mod trace;
mod types;

#[cfg(test)]
pub(crate) use control_loop::{oscillation_control_trigger, throttled_control_trigger};
pub(in crate::runtime::gates) use control_loop::{
    resolve_runtime_control_loop_output, resolve_runtime_drift_recheck_due, StorageTimingInput,
};
pub(in crate::runtime::gates) use helpers::{
    append_runtime_cert_artifact_reasons, append_runtime_minor_fault_budget_reasons,
    append_runtime_tuning_lock_reasons, clamp_u64_with_bounds, cpu_signals_unavailable,
    default_u64_from_profile, require_certified_profile,
    resolve_append_wake_syscalls_required_by_wait_profile,
};
pub use runner::run_runtime_drift_tick;
pub(crate) use runner::run_runtime_drift_tick_with_background_state;
pub(in crate::runtime::gates) use trace::{
    build_scheduler_decision_trace_event, emit_runtime_control_loop_trace_to_tuning_report,
};
pub(crate) use trace::{
    runtime_control_loop_output_to_json_value, scheduler_decision_trace_to_json_value,
    update_scheduler_transition_fields,
};
pub use types::*;
