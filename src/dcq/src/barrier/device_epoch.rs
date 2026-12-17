//! Page accounting for one Linux block queue's writeback epochs.

use crate::constants::{DATA_START, SEGMENT_HEADER_BYTES};
use crate::error::{DcqError, Result};
use crate::identity::PartitionKey;
use std::cmp::Ordering;
use std::ops::Range;

pub(super) fn partition_order(left: &PartitionKey, right: &PartitionKey) -> Ordering {
    fn fields(key: &PartitionKey) -> (&str, &str, &str, &str, &str) {
        let id = &key.identity;
        (
            &id.node_id,
            key.dcq_kind.as_str(),
            &id.subject,
            &id.payload_lineage_id,
            &id.normalization_profile_id,
        )
    }
    fields(left).cmp(&fields(right))
}

/// Page intervals still to submit for this segment generation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct WritebackPages {
    critical: Range<u64>,
    sealed: Range<u64>,
}

impl WritebackPages {
    pub(super) fn new(
        header_start: u64,
        writeback_completed_end: u64,
        target: u64,
        page_bytes: u64,
    ) -> Result<Self> {
        let data_start = DATA_START as u64;
        if !page_bytes.is_power_of_two()
            || !data_start.is_multiple_of(page_bytes)
            || !header_start.is_multiple_of(page_bytes)
            || (header_start != 0 && header_start != SEGMENT_HEADER_BYTES as u64)
            || writeback_completed_end < data_start
            || !target.is_multiple_of(page_bytes)
            || target < data_start
        {
            return Err(DcqError::HardStop("invalid coordinated writeback range"));
        }
        // A prior wait may have covered more than this target. Newly written
        // markers and dirty header pages still require a write and wait.
        let covered = writeback_completed_end.min(target);
        let end = target;
        let start = if covered == target {
            end
        } else {
            covered - covered % page_bytes
        };
        Ok(Self {
            critical: header_start..data_start,
            sealed: start..end,
        })
    }

    pub(super) fn required_ranges(&self) -> [&Range<u64>; 2] {
        [&self.critical, &self.sealed]
    }

    pub(super) fn complete(&self) -> bool {
        self.critical.is_empty() && self.sealed.is_empty()
    }
}

/// Each call starts with the full configured, page-aligned byte allowance.
/// The caller sorts registered partitions once per epoch. A successful write
/// advances only the submitted prefix. A rejected range consumes no bytes. The worker waits for that prefix on
/// its original file descriptor before a durability fence can start.
pub(super) fn submit_writeback_epoch<T>(
    intents: &mut [T],
    max_bytes: u64,
    page_bytes: u64,
    mut pages: impl FnMut(&mut T) -> &mut WritebackPages,
    mut submit: impl FnMut(&mut T, Range<u64>) -> Result<bool>,
) -> Result<u64> {
    if !page_bytes.is_power_of_two() || max_bytes == 0 || !max_bytes.is_multiple_of(page_bytes) {
        return Err(DcqError::FailClosed("invalid device epoch page budget"));
    }
    let mut remaining = max_bytes;
    for critical in [true, false] {
        for intent in &mut *intents {
            let pending = pages(intent);
            let interval = if critical {
                &pending.critical
            } else {
                &pending.sealed
            };
            let bytes = (interval.end - interval.start).min(remaining);
            if bytes == 0 {
                continue;
            }
            let offset = interval.start;
            let end = offset + bytes;
            if !submit(intent, offset..end)? {
                continue;
            }
            let pending = pages(intent);
            if critical {
                pending.critical.start = end;
            } else {
                pending.sealed.start = end;
            }
            remaining -= bytes;
            if remaining == 0 {
                return Ok(max_bytes);
            }
        }
    }
    Ok(max_bytes - remaining)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shared_epoch_writes_all_markers_before_data_with_one_page_budget_across_tiers() {
        let page = 4096;
        let data = DATA_START as u64;
        let mut work = [
            (
                'a',
                WritebackPages::new(0, data, data + 3 * page, page).unwrap(),
            ),
            (
                'b',
                WritebackPages::new(page, data + page + 1, data + 3 * page, page).unwrap(),
            ),
        ];
        let mut writes = Vec::new();
        let cap = 4 * page;
        let mut per_epoch = Vec::new();
        while work.iter().any(|(_, pages)| !pages.complete()) {
            let bytes = submit_writeback_epoch(
                &mut work,
                cap,
                page,
                |w| &mut w.1,
                |w, range| {
                    writes.push((w.0, range));
                    Ok(true)
                },
            )
            .unwrap();
            assert!(bytes > 0 && bytes <= cap);
            per_epoch.push(bytes);
        }
        assert_eq!(
            writes,
            vec![
                ('a', 0..data),
                ('b', page..2 * page),
                ('b', 2 * page..data),
                ('a', data..data + 3 * page),
                ('b', data + page..data + 3 * page)
            ]
        );
        assert_eq!(per_epoch, vec![4 * page, 4 * page, 2 * page]);
    }

    #[test]
    fn failed_epoch_retains_the_first_unsubmitted_page_and_rejects_overflow() {
        let page = 4096;
        let data = DATA_START as u64;
        let mut work = [WritebackPages::new(page, data, data + page, page).unwrap()];
        let before = work.clone();
        let result = submit_writeback_epoch(
            &mut work,
            page,
            page,
            |w| w,
            |_, _| Err(DcqError::HardStop("injected writeback failure")),
        );
        assert!(result.is_err());
        assert_eq!(work, before);
        assert!(WritebackPages::new(0, data, u64::MAX, page).is_err());
        assert!(WritebackPages::new(1, data, data, page).is_err());
        assert!(WritebackPages::new(0, data, data + 1, page).is_err());

        let mut work = [(false, before[0].clone()), (true, before[0].clone())];
        let bytes =
            submit_writeback_epoch(&mut work, page, page, |w| &mut w.1, |w, _| Ok(w.0)).unwrap();
        assert_eq!(bytes, page);
        assert_eq!(work[0].1, before[0]);
        assert_eq!(work[1].1.critical.start, before[0].critical.start + page);
    }
}
