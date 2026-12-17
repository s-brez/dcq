//! DCQ error types.

use thiserror::Error;

/// Result alias for DCQ operations.
pub type Result<T> = std::result::Result<T, DcqError>;

/// Capacity checks that precede acceptance of a barrier request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BarrierPressure {
    /// The producer has no space for another pending request.
    Pending,
    /// The producer cannot retain another submission timestamp.
    Timing,
    /// The outstanding request count has reached its limit.
    InFlight,
}

impl BarrierPressure {
    /// Existing diagnostic labels for storage incident reports.
    pub const fn detail(self) -> &'static str {
        match self {
            Self::Pending => "RAW_BARRIER_PENDING_REQUEST_RING_STARVED: runtime pending barrier request queue would grow",
            Self::Timing => "RAW_BARRIER_IN_FLIGHT_TIMING_RING_STARVED: runtime barrier in-flight timing queue would grow",
            Self::InFlight => "RAW_BARRIER_READY_RING_STARVED: runtime barrier submission ring full",
        }
    }
}

/// DCQ error.
#[derive(Debug, Error)]
pub enum DcqError {
    /// A live read-only scan yielded to its original sender shutdown.
    #[error("raw replay inspection interrupted by sender shutdown")]
    RawReplayCut,
    /// IO failure.
    #[error(transparent)]
    Io(#[from] std::io::Error),
    /// A required value was empty.
    #[error("empty value: {0}")]
    Empty(&'static str),
    /// A value exceeded configured bounds.
    #[error("value too long for {field}: {len} > {max}")]
    TooLong {
        /// Field name.
        field: &'static str,
        /// Observed length.
        len: usize,
        /// Max allowed length.
        max: usize,
    },
    /// The input was not ASCII as required by spec.
    #[error("non-ascii value for {0}")]
    NonAscii(&'static str),
    /// The input failed required format rules.
    #[error("invalid format for {0}: {1}")]
    InvalidFormat(&'static str, &'static str),
    /// Reserved device names are forbidden for path components.
    #[error("reserved device name is not allowed: {0}")]
    ReservedDeviceName(String),
    /// A required fixed value differed.
    #[error("invalid {field}: expected {expected:#x}, got {actual:#x}")]
    InvalidFixed {
        /// Field name.
        field: &'static str,
        /// Expected value.
        expected: u64,
        /// Actual value.
        actual: u64,
    },
    /// CRC validation failed.
    #[error("crc mismatch for {field}: expected {expected:#x}, got {actual:#x}")]
    CrcMismatch {
        /// Field name.
        field: &'static str,
        /// Expected CRC.
        expected: u32,
        /// Actual CRC.
        actual: u32,
    },
    /// Reserved/padding bytes were non-zero.
    #[error("non-zero padding detected in {field}")]
    NonZeroPadding {
        /// Field name.
        field: &'static str,
    },
    /// Binary input is malformed.
    #[error("invalid binary format: {0}")]
    InvalidBinary(&'static str),
    /// Segment/file id invariants failed.
    #[error("segment id invariant violation: {0}")]
    SegmentIdInvariant(&'static str),
    /// UTF-8 decoding failed.
    #[error("utf8 decoding failed for {0}")]
    Utf8(&'static str),
    /// Header/path identity mismatch.
    #[error("header/path mismatch for {field}: expected `{expected}`, got `{actual}`")]
    HeaderPathMismatch {
        /// Field name.
        field: &'static str,
        /// Expected value.
        expected: String,
        /// Actual value.
        actual: String,
    },
    /// Fail-closed error for an invariant or required gate.
    #[error("fail-closed: {0}")]
    FailClosed(&'static str),
    /// Hard-stop condition for partition/node safety.
    #[error("hard-stop: {0}")]
    HardStop(&'static str),
    /// Hard stop before the worker initiated writeback on this queue entry.
    /// Only the originating appender can match this completion receipt.
    #[cfg(target_os = "linux")]
    #[error("hard-stop: device barrier missed its start deadline")]
    DeviceQueueStartDeadline {
        /// Process-local identity. Compare by allocation, never by value.
        receipt: std::sync::Arc<()>,
    },
    /// Unsupported behavior in the active mode/profile.
    #[error("unsupported operation in {mode}: {detail}")]
    UnsupportedMode {
        /// Mode/profile.
        mode: &'static str,
        /// Additional detail.
        detail: &'static str,
    },
    /// State-machine transition was invalid.
    #[error("invalid state transition: {0}")]
    InvalidState(&'static str),
    /// The producer has not handed the request to a worker.
    #[error("resource exhausted: {}", .0.detail())]
    BarrierPressure(BarrierPressure),
    /// Resource was exhausted.
    #[error("resource exhausted: {0}")]
    ResourceExhausted(&'static str),
    /// Persistent storage could not satisfy an allocation because it was full
    /// or the active quota was exhausted.
    #[error("storage capacity exhausted: {0}")]
    StorageCapacityExhausted(&'static str),
}

pub(crate) fn storage_allocation_error(error: std::io::Error, detail: &'static str) -> DcqError {
    if matches!(
        error.kind(),
        std::io::ErrorKind::StorageFull | std::io::ErrorKind::QuotaExceeded
    ) {
        DcqError::StorageCapacityExhausted(detail)
    } else {
        DcqError::Io(error)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(unix)]
    #[test]
    fn storage_allocation_errors_separate_capacity_from_io() {
        for raw_os_error in [
            nix::errno::Errno::ENOSPC as i32,
            nix::errno::Errno::EDQUOT as i32,
        ] {
            assert!(matches!(
                storage_allocation_error(
                    std::io::Error::from_raw_os_error(raw_os_error),
                    "test allocation"
                ),
                DcqError::StorageCapacityExhausted("test allocation")
            ));
        }
        assert!(matches!(
            storage_allocation_error(
                std::io::Error::from_raw_os_error(nix::errno::Errno::EIO as i32),
                "test allocation"
            ),
            DcqError::Io(_)
        ));
    }
}
