//! Crash-injection failpoint hooks used by crash/power-loss harnesses.

#[cfg(feature = "failpoints")]
use crate::error::DcqError;
use crate::error::Result;

/// Trigger one named failpoint when the `failpoints` feature is enabled.
#[cfg_attr(feature = "failpoints", track_caller)]
pub(crate) fn maybe_fail(name: &'static str) -> Result<()> {
    #[cfg(feature = "failpoints")]
    {
        fail::observe(name);
        fail::fail_point!(name, |_| {
            Err(DcqError::HardStop("failpoint-injected crash point"))
        });
    }
    #[cfg(not(feature = "failpoints"))]
    let _ = name;
    Ok(())
}

/// Return whether DCQ failpoint hooks are compiled into this binary.
pub const fn failpoint_hooks_compiled_for_diagnostics() -> bool {
    cfg!(feature = "failpoints")
}

/// Mandatory persistence-point crash points for v1 power-loss harness.
pub const POWER_LOSS_CRASH_POINTS_V1: [&str; 13] = [
    "CP-008", // record write
    "CP-009", // record write
    "CP-003", // barrier fence
    "CP-004", // barrier fence
    "CP-006", // staged segment sync before publication
    "CP-013", // manifest rotation
    "CP-010", // checkpoint slot update
    "CP-011", // checkpoint slot update
    "CP-014", // seal publication after SEALING header write, before footer
    "CP-015", // seal publication after footer write, before footer sync
    "CP-016", // seal publication after footer sync, before SEALED header
    "CP-017", // seal publication after SEALED header write, before header sync
    "CP-018", // seal publication after SEALED header sync, before validation return
];

/// Validate that power-loss harness configuration covers all mandatory points.
pub fn validate_power_loss_crash_points(points: &[&str]) -> Result<()> {
    for required in POWER_LOSS_CRASH_POINTS_V1 {
        if !points.contains(&required) {
            return Err(crate::error::DcqError::FailClosed(
                "power-loss harness missing mandatory persistence crash point",
            ));
        }
    }
    Ok(())
}
