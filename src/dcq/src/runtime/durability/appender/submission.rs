use super::super::*;
use super::writeback::{RuntimeWritebackRequest, RuntimeWritebackRunwaySnapshot};
use crate::append::{
    seal_homogeneous_fixed32_payload_batch_into,
    seal_trusted_normalized_dbn_payload_batch_into_segment_strict_upstream_dbn,
    seal_trusted_normalized_dbn_payload_batch_into_segment_strict_upstream_dbn_preplanned,
    TrustedNormalizedDbnPayloadBatch, TrustedNormalizedDbnSegmentSealPlan,
};

mod commit_intent;
mod normalized;
mod normalized_plan;
mod predict;
mod raw_capture;
mod record_batches;
mod sealed;

use self::normalized_plan::*;

impl RuntimeDurabilityAppender {
    #[inline]
    fn ensure_no_open_raw_block(&self) -> Result<()> {
        if self.open_raw_block.is_some() {
            return Err(DcqError::FailClosed(
                "cannot submit another block while an incremental raw append unit is open",
            ));
        }
        Ok(())
    }
}
