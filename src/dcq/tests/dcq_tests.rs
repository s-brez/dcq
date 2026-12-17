// Integration tests for durable queue contracts.
#[path = "dcq/acceptance_cursor.rs"]
mod acceptance_cursor;
#[path = "dcq/acceptance_cursor_auth.rs"]
mod acceptance_cursor_auth;
#[path = "dcq/acceptance_cursor_log.rs"]
mod acceptance_cursor_log;
#[path = "dcq/acceptance_cursor_persistence.rs"]
mod acceptance_cursor_persistence;
#[path = "dcq/acceptance_cursor_subject.rs"]
mod acceptance_cursor_subject;
#[path = "dcq/alignment.rs"]
mod alignment;
#[path = "dcq/alignment_required.rs"]
mod alignment_required;
#[path = "dcq/awsp.rs"]
mod awsp;
#[path = "dcq/barrier_fail.rs"]
mod barrier_fail;
#[path = "dcq/barrier_metadata.rs"]
mod barrier_metadata;
#[path = "dcq/barrier_windows.rs"]
mod barrier_windows;
#[path = "dcq/boundary.rs"]
mod boundary;
#[path = "dcq/bp_ingest.rs"]
mod bp_ingest;
#[path = "dcq/cache_evict.rs"]
mod cache_evict;
#[path = "dcq/capacity.rs"]
mod capacity;
#[path = "dcq/checkpoint_persistence.rs"]
mod checkpoint_persistence;
#[path = "dcq/committed_only.rs"]
mod committed_only;
#[path = "dcq/config.rs"]
mod config;
#[path = "dcq/control_plane_runtime.rs"]
mod control_plane_runtime;
#[path = "dcq/corruption.rs"]
mod corruption;
#[path = "dcq/crash_points.rs"]
mod crash_points;
#[path = "dcq/dir_fsync.rs"]
mod dir_fsync;
#[path = "dcq/disk_budget.rs"]
mod disk_budget;
#[path = "dcq/durability_boundary.rs"]
mod durability_boundary;
#[path = "dcq/eligibility.rs"]
mod eligibility;
#[path = "dcq/eligibility_index.rs"]
mod eligibility_index;
#[path = "dcq/fastqueue_config.rs"]
mod fastqueue_config;
#[path = "dcq/fastqueue_ingest.rs"]
mod fastqueue_ingest;
#[path = "dcq/fastqueue_loss.rs"]
mod fastqueue_loss;
#[path = "dcq/fastqueue_mode.rs"]
mod fastqueue_mode;
#[path = "dcq/fault_budget.rs"]
mod fault_budget;
#[path = "dcq/header_only.rs"]
mod header_only;
#[path = "dcq/hot_path.rs"]
mod hot_path;
#[path = "dcq/identity.rs"]
mod identity;
#[path = "dcq/io_policy.rs"]
mod io_policy;
#[path = "dcq/jetstream_auth.rs"]
mod jetstream_auth;
#[path = "dcq/jetstream_contract.rs"]
mod jetstream_contract;
#[path = "dcq/jetstream_hazards.rs"]
mod jetstream_hazards;
#[path = "dcq/ledger.rs"]
mod ledger;
#[path = "dcq/manifest.rs"]
mod manifest;
#[path = "dcq/manifest_runtime.rs"]
mod manifest_runtime;
#[path = "dcq/mmap_faults.rs"]
mod mmap_faults;
#[path = "dcq/mmap_shared_async.rs"]
mod mmap_shared_async;
#[path = "dcq/non_alignment.rs"]
mod non_alignment;
#[path = "dcq/page_aligned.rs"]
mod page_aligned;
#[path = "dcq/path_layout.rs"]
mod path_layout;
#[path = "dcq/path_validation.rs"]
mod path_validation;
#[path = "dcq/pretouch.rs"]
mod pretouch;
#[path = "dcq/prune_eligibility.rs"]
mod prune_eligibility;
#[path = "dcq/prune_rules.rs"]
mod prune_rules;
#[path = "dcq/pruner.rs"]
mod pruner;
#[path = "dcq/pruning.rs"]
mod pruning;
#[path = "dcq/publication_cache.rs"]
mod publication_cache;
#[path = "dcq/publisher_replay.rs"]
mod publisher_replay;
#[path = "dcq/publisher_runtime.rs"]
mod publisher_runtime;
#[path = "dcq/quarantine.rs"]
mod quarantine;
#[path = "dcq/raw_before_normalize.rs"]
mod raw_before_normalize;
#[path = "dcq/raw_tier.rs"]
mod raw_tier;
#[path = "dcq/recovery_commit.rs"]
mod recovery_commit;
#[path = "dcq/recovery_cross_check.rs"]
mod recovery_cross_check;
#[path = "dcq/recovery_faults.rs"]
mod recovery_faults;
#[path = "dcq/recovery_hints.rs"]
mod recovery_hints;
#[path = "dcq/recovery_io.rs"]
mod recovery_io;
#[path = "dcq/recovery_marker.rs"]
mod recovery_marker;
#[path = "dcq/recovery_scan.rs"]
mod recovery_scan;
#[path = "dcq/redundancy_gate.rs"]
mod redundancy_gate;
#[path = "dcq/replay.rs"]
mod replay;
#[path = "dcq/replay_admission.rs"]
mod replay_admission;
#[path = "dcq/replay_admission_gate.rs"]
mod replay_admission_gate;
#[path = "dcq/retention.rs"]
mod retention;
#[path = "dcq/roll_guard.rs"]
mod roll_guard;
#[path = "dcq/scrubber.rs"]
mod scrubber;
#[path = "dcq/sealed_end.rs"]
mod sealed_end;
#[path = "dcq/segment_footer.rs"]
mod segment_footer;
#[path = "dcq/segment_name.rs"]
mod segment_name;
#[path = "dcq/segment_pool.rs"]
mod segment_pool;
#[path = "dcq/segment_prepare.rs"]
mod segment_prepare;
#[path = "dcq/segment_roll_time.rs"]
mod segment_roll_time;
#[path = "dcq/segment_state.rs"]
mod segment_state;
#[path = "dcq/seq_semantics.rs"]
mod seq_semantics;
#[path = "dcq/simplifications.rs"]
mod simplifications;
#[path = "dcq/tailer_validation.rs"]
mod tailer_validation;
#[path = "dcq/threading.rs"]
mod threading;
#[path = "dcq/tokio_isolation.rs"]
mod tokio_isolation;
#[path = "dcq/transport_profile.rs"]
mod transport_profile;
#[path = "dcq/version_pin.rs"]
mod version_pin;
#[path = "dcq/windows_pinning.rs"]
mod windows_pinning;
#[path = "dcq/writeback.rs"]
mod writeback;
#[path = "dcq/writer_lock.rs"]
mod writer_lock;
