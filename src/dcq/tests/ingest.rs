#[path = "ingest/capture.rs"]
mod capture;

use std::collections::HashMap;
use std::time::Duration;

use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use base64::Engine;
use dcq::{
    bp_bounded_channel, redundancy_status_payload, validate_ingest_binding,
    validate_ingest_binding_with_partition_locks, validate_startup_control_plane_binding,
    BpBoundedAdapter, BpHotPathRuntimeObservation, BpHotPathSinkContract, DcqError, IngestLaneMode,
    IngestQueueKind, NoBpDirectReadSink, NoBpFastQueueAdapter, NoBpHotPathRuntimeObservation,
    NoBpHotPathSinkContract, RawCaptureSink, RedundancyMember, RedundancyStatusEvidence,
    StartupControlPlaneBindingInput, TransportCapabilities,
};
use ed25519_dalek::{Signer, SigningKey};
use fastqueue::{FastQueue, FastQueueConfig};

const REDUNDANCY_SIGNER_KEY_ID: &str = "cp-key-1";

fn signed_redundancy_status_evidence(
    members: &[RedundancyMember],
    epoch: u64,
) -> (HashMap<String, String>, String) {
    let signing_key = SigningKey::from_bytes(&[9u8; 32]);
    let mut allowlist = HashMap::new();
    allowlist.insert(
        REDUNDANCY_SIGNER_KEY_ID.to_string(),
        BASE64_STANDARD.encode(signing_key.verifying_key().to_bytes()),
    );
    let evidence = RedundancyStatusEvidence {
        venue: "EXAMPLE",
        surface: Some("market"),
        expected_venue: "EXAMPLE",
        expected_surface: Some("market"),
        observed_at_ns: 100,
        lease_expires_ns: 200,
        now_ns: 150,
        signer_key_id: REDUNDANCY_SIGNER_KEY_ID,
        signature_ed25519: "",
        signer_allowlist: &allowlist,
    };
    let payload = redundancy_status_payload(evidence, epoch, 2, members).expect("payload");
    let signature = BASE64_STANDARD.encode(signing_key.sign(&payload).to_bytes());
    (allowlist, signature)
}

struct Sink {
    payload: Vec<u8>,
    seen_record: bool,
    alloc_events_total: u64,
    blocking_events_total: u64,
    syscall_events_total: u64,
}

impl Default for Sink {
    fn default() -> Self {
        Self {
            payload: Vec::with_capacity(512),
            seen_record: false,
            alloc_events_total: 0,
            blocking_events_total: 0,
            syscall_events_total: 0,
        }
    }
}

impl Sink {
    fn payload(&self) -> &[u8] {
        &self.payload
    }

    fn has_record(&self) -> bool {
        self.seen_record
    }
}

impl RawCaptureSink for Sink {
    fn append_raw(&mut self, payload: &[u8]) -> dcq::Result<()> {
        self.append_raw_bp_hot_path(payload)
    }

    fn bp_hot_path_contract(&self) -> BpHotPathSinkContract {
        BpHotPathSinkContract::strict()
    }

    fn bp_hot_path_runtime_observation(&self) -> Option<BpHotPathRuntimeObservation> {
        Some(BpHotPathRuntimeObservation {
            alloc_events_total: self.alloc_events_total,
            blocking_events_total: self.blocking_events_total,
            syscall_events_total: self.syscall_events_total,
        })
    }

    fn append_raw_bp_hot_path(&mut self, payload: &[u8]) -> dcq::Result<()> {
        if payload.len() > self.payload.capacity() {
            return Err(DcqError::HardStop(
                "test bp sink capacity exceeded on append handoff",
            ));
        }
        self.payload.clear();
        self.payload.extend_from_slice(payload);
        self.seen_record = true;
        Ok(())
    }
}

struct NoBpSink {
    payload: Vec<u8>,
    records_seen: u64,
    alloc_events_total: u64,
    blocking_events_total: u64,
    syscall_events_total: u64,
}

impl NoBpSink {
    fn with_capacity(capacity: usize) -> Self {
        Self {
            payload: Vec::with_capacity(capacity),
            records_seen: 0,
            alloc_events_total: 0,
            blocking_events_total: 0,
            syscall_events_total: 0,
        }
    }
}

struct DirectNoBpSink {
    payload: Vec<u8>,
    len: usize,
    records_seen: u64,
    alloc_events_total: u64,
    blocking_events_total: u64,
    syscall_events_total: u64,
}

impl DirectNoBpSink {
    fn with_capacity(capacity: usize) -> Self {
        Self {
            payload: vec![0u8; capacity],
            len: 0,
            records_seen: 0,
            alloc_events_total: 0,
            blocking_events_total: 0,
            syscall_events_total: 0,
        }
    }

    fn payload(&self) -> &[u8] {
        &self.payload[..self.len]
    }
}

impl RawCaptureSink for NoBpSink {
    fn append_raw(&mut self, payload: &[u8]) -> dcq::Result<()> {
        self.append_raw_no_bp_hot_path(payload)
    }

    fn no_bp_hot_path_contract(&self) -> NoBpHotPathSinkContract {
        NoBpHotPathSinkContract::strict()
    }

    fn no_bp_hot_path_runtime_observation(&self) -> Option<NoBpHotPathRuntimeObservation> {
        Some(NoBpHotPathRuntimeObservation {
            alloc_events_total: self.alloc_events_total,
            blocking_events_total: self.blocking_events_total,
            syscall_events_total: self.syscall_events_total,
        })
    }

    fn append_raw_no_bp_hot_path(&mut self, payload: &[u8]) -> dcq::Result<()> {
        if payload.len() > self.payload.capacity() {
            return Err(DcqError::HardStop(
                "test no-bp sink capacity exceeded on hot-path append",
            ));
        }
        self.payload.clear();
        self.payload.extend_from_slice(payload);
        self.records_seen = self.records_seen.saturating_add(1);
        Ok(())
    }
}

impl RawCaptureSink for DirectNoBpSink {
    fn append_raw(&mut self, payload: &[u8]) -> dcq::Result<()> {
        self.append_raw_no_bp_hot_path(payload)
    }

    fn no_bp_hot_path_contract(&self) -> NoBpHotPathSinkContract {
        NoBpHotPathSinkContract::strict()
    }

    fn no_bp_hot_path_runtime_observation(&self) -> Option<NoBpHotPathRuntimeObservation> {
        Some(NoBpHotPathRuntimeObservation {
            alloc_events_total: self.alloc_events_total,
            blocking_events_total: self.blocking_events_total,
            syscall_events_total: self.syscall_events_total,
        })
    }

    fn append_raw_no_bp_hot_path(&mut self, payload: &[u8]) -> dcq::Result<()> {
        if payload.len() > self.payload.len() {
            return Err(DcqError::HardStop(
                "test direct no-bp sink capacity exceeded on hot-path append",
            ));
        }
        self.payload[..payload.len()].copy_from_slice(payload);
        self.len = payload.len();
        self.records_seen = self.records_seen.saturating_add(1);
        Ok(())
    }

    fn no_bp_direct_read_buffer_mut(&mut self) -> Option<&mut [u8]> {
        Some(self.payload.as_mut_slice())
    }

    fn commit_no_bp_direct_read_len(&mut self, len: usize) -> dcq::Result<()> {
        if len > self.payload.len() {
            return Err(DcqError::HardStop(
                "test direct no-bp sink capacity exceeded on direct read commit",
            ));
        }
        self.len = len;
        self.records_seen = self.records_seen.saturating_add(1);
        Ok(())
    }
}

impl NoBpDirectReadSink for DirectNoBpSink {
    fn no_bp_direct_read_buffer_mut_required(&mut self) -> &mut [u8] {
        self.payload.as_mut_slice()
    }
}

#[test]
fn no_bp_fastqueue_adapter_polls_and_appends_expected() {
    validate_ingest_binding(
        IngestLaneMode::NoBp,
        IngestQueueKind::FastQueue,
        &[String::from("p0")],
    )
    .expect("binding");

    let queue = FastQueue::create(
        FastQueueConfig::new(8 * 1024)
            .with_block_alignment(8)
            .with_write_block_bytes(0)
            .with_max_payload_bytes(512),
    )
    .expect("queue create");
    let mut adapter = NoBpFastQueueAdapter::new(&queue, "dcq-ingest", 512).expect("adapter");

    let mut producer = queue.producer().expect("producer");
    producer.write(b"raw-capture").expect("write");

    let mut sink = NoBpSink::with_capacity(512);
    let mut appended = false;
    for _ in 0..128 {
        if adapter.poll_once(&mut sink).expect("poll") {
            appended = true;
            break;
        }
        std::thread::yield_now();
    }

    assert!(appended);
    assert_eq!(sink.payload, b"raw-capture".to_vec());
    let metrics = adapter.metrics_snapshot();
    assert!(metrics.fastqueue_ingest_bytes_total >= b"raw-capture".len() as u64);
    assert_eq!(metrics.fastqueue_overwrite_events_total, 0);
}

#[test]
fn no_bp_fastqueue_adapter_direct_read_required_accepts_direct_sink_expected() {
    let queue = FastQueue::create(
        FastQueueConfig::new(8 * 1024)
            .with_block_alignment(8)
            .with_write_block_bytes(0)
            .with_max_payload_bytes(512),
    )
    .expect("queue create");
    let mut adapter =
        NoBpFastQueueAdapter::new_direct_read_required(&queue, "dcq-ingest-direct", 512)
            .expect("adapter");

    let mut producer = queue.producer().expect("producer");
    producer.write(b"raw-capture-direct").expect("write");

    let mut sink = DirectNoBpSink::with_capacity(512);
    adapter
        .validate_direct_read_sink(&mut sink)
        .expect("direct sink validation");
    let mut appended = false;
    for _ in 0..128 {
        if adapter
            .poll_once_direct_required(&mut sink)
            .expect("direct poll")
        {
            appended = true;
            break;
        }
        std::thread::yield_now();
    }

    assert!(appended);
    assert_eq!(sink.payload(), b"raw-capture-direct");
    assert_eq!(sink.records_seen, 1);
    assert_eq!(
        adapter
            .metrics_snapshot_hot_path()
            .dcq_ingest_contract_violations_total,
        0
    );
}

#[test]
fn no_bp_fastqueue_adapter_direct_read_validation_rejects_fallback_sink_expected() {
    let queue = FastQueue::create(
        FastQueueConfig::new(8 * 1024)
            .with_block_alignment(8)
            .with_write_block_bytes(0)
            .with_max_payload_bytes(512),
    )
    .expect("queue create");
    let mut adapter =
        NoBpFastQueueAdapter::new_direct_read_required(&queue, "dcq-ingest-direct-validate", 512)
            .expect("adapter");

    let mut sink = NoBpSink::with_capacity(512);
    let err = adapter
        .validate_direct_read_sink(&mut sink)
        .expect_err("required direct read validation must reject fallback sink");
    assert!(matches!(err, DcqError::HardStop(_)));
    assert_eq!(
        adapter
            .metrics_snapshot_hot_path()
            .dcq_ingest_contract_violations_total,
        1
    );
}

#[test]
fn no_bp_fastqueue_adapter_direct_read_required_rejects_fallback_sink_expected() {
    let queue = FastQueue::create(
        FastQueueConfig::new(8 * 1024)
            .with_block_alignment(8)
            .with_write_block_bytes(0)
            .with_max_payload_bytes(512),
    )
    .expect("queue create");
    let mut adapter =
        NoBpFastQueueAdapter::new_direct_read_required(&queue, "dcq-ingest-direct-required", 512)
            .expect("adapter");

    let mut producer = queue.producer().expect("producer");
    producer.write(b"raw-capture").expect("write");

    let mut sink = NoBpSink::with_capacity(512);
    let err = adapter
        .poll_once(&mut sink)
        .expect_err("required direct read must reject fallback sink");
    assert!(matches!(err, DcqError::HardStop(_)));
    assert_eq!(
        adapter
            .metrics_snapshot_hot_path()
            .dcq_ingest_contract_violations_total,
        1
    );
}

#[test]
fn no_bp_fastqueue_adapter_zero_length_record_appended_expected() {
    let queue = FastQueue::create(
        FastQueueConfig::new(8 * 1024)
            .with_block_alignment(8)
            .with_write_block_bytes(0)
            .with_max_payload_bytes(512),
    )
    .expect("queue create");
    let mut adapter = NoBpFastQueueAdapter::new(&queue, "dcq-ingest-zero", 512).expect("adapter");

    let mut producer = queue.producer().expect("producer");
    producer.write(&[]).expect("write zero-length");

    let mut sink = NoBpSink::with_capacity(512);
    let mut appended = false;
    for _ in 0..128 {
        if adapter.poll_once(&mut sink).expect("poll") {
            appended = true;
            break;
        }
        std::thread::yield_now();
    }

    assert!(appended);
    assert!(sink.payload.is_empty());
}

#[test]
fn bp_adapter_timeout_and_receive_expected() {
    validate_ingest_binding(
        IngestLaneMode::Bp,
        IngestQueueKind::CooperativeBounded,
        &[String::from("p0")],
    )
    .expect("binding");

    let (tx, rx) = bp_bounded_channel(1, 128, 1).expect("bounded channel");
    let adapter = BpBoundedAdapter::new(rx).expect("adapter");
    let mut sink = Sink::default();

    let empty = adapter
        .recv_once(Duration::from_millis(1), &mut sink)
        .expect("recv timeout");
    assert!(!empty);

    tx.send(b"bp-raw".to_vec()).expect("send");
    let appended = adapter
        .recv_once(Duration::from_millis(100), &mut sink)
        .expect("recv");
    assert!(appended);
    assert!(sink.has_record());
    assert_eq!(sink.payload(), b"bp-raw");
    let metrics = adapter.metrics_snapshot().expect("metrics");
    assert!(metrics.dcq_ingest_backpressure_block_us_total > 0);
    assert_eq!(metrics.dcq_ingest_contract_violations_total, 0);
    assert!(metrics.dcq_ingest_bytes_total >= b"bp-raw".len() as u64);
}

#[test]
fn bp_adapter_payload_too_large_hard_stop_expected() {
    let (_tx, rx) = bp_bounded_channel(1, 4, 1).expect("bounded channel");
    let adapter = BpBoundedAdapter::new(rx).expect("adapter");
    let mut sink = Sink::default();

    let (tx2, _rx2) = bp_bounded_channel(1, 4, 1).expect("bounded channel");
    let err = tx2
        .send(b"123456".to_vec())
        .expect_err("oversize enqueue should hard-stop");
    assert!(matches!(err, DcqError::HardStop(_)));

    let empty = adapter
        .recv_once(Duration::from_millis(1), &mut sink)
        .expect("empty");
    assert!(!empty);

    drop(adapter);
}

#[test]
fn bp_sender_backpressure_max_block_breach_hard_stop_expected() {
    let (tx, _rx) = bp_bounded_channel(1, 64, 1).expect("bounded channel");
    tx.send(b"first".to_vec()).expect("first send");
    let err = tx
        .send(b"second".to_vec())
        .expect_err("second send should breach backpressure_max_block_s");
    assert!(matches!(err, DcqError::HardStop(_)));
}

#[test]
fn bp_sender_requires_finite_positive_backpressure_budget_expected() {
    let err = bp_bounded_channel(1, 64, 0).expect_err("zero max block budget must fail closed");
    assert!(matches!(err, DcqError::FailClosed(_)));
}

#[test]
fn no_bp_adapter_overwrite_metrics_increment_expected() {
    let queue = FastQueue::create(
        FastQueueConfig::new(1024)
            .with_block_alignment(8)
            .with_write_block_bytes(0)
            .with_max_payload_bytes(256),
    )
    .expect("queue create");
    let mut adapter =
        NoBpFastQueueAdapter::new(&queue, "dcq-ingest-overwrite", 256).expect("adapter");
    let mut producer = queue.producer().expect("producer");

    for _ in 0..8 {
        producer.write(&[0xAB; 240]).expect("write");
    }

    let mut sink = NoBpSink::with_capacity(256);
    let err = adapter
        .poll_once(&mut sink)
        .expect_err("overwrite must hard-stop");
    assert!(matches!(err, DcqError::HardStop(_)));
    let metrics = adapter.metrics_snapshot();
    assert!(metrics.fastqueue_overwrite_events_total >= 1);
}

#[test]
fn no_bp_adapter_rejects_scratch_smaller_than_queue_payload_bound_expected() {
    let queue = FastQueue::create(
        FastQueueConfig::new(8 * 1024)
            .with_block_alignment(8)
            .with_write_block_bytes(0)
            .with_max_payload_bytes(512),
    )
    .expect("queue create");

    let err = match NoBpFastQueueAdapter::new(&queue, "dcq-ingest-small-scratch", 8) {
        Ok(_) => panic!("small scratch must be rejected at attach"),
        Err(error) => error,
    };
    assert!(matches!(err, DcqError::FailClosed(_)));
}

#[test]
fn binding_rejects_duplicate_partition_queue_expected() {
    let err = validate_ingest_binding(
        IngestLaneMode::NoBp,
        IngestQueueKind::FastQueue,
        &[String::from("p0"), String::from("p0")],
    )
    .expect_err("duplicate key should fail");
    assert!(matches!(err, DcqError::FailClosed(_)));
}

#[test]
fn binding_with_partition_locks_enforces_single_writer_expected() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let p0 = tmp.path().join("p0");
    let p1 = tmp.path().join("p1");
    let keys = [String::from("p0"), String::from("p1")];
    let guards = validate_ingest_binding_with_partition_locks(
        IngestLaneMode::NoBp,
        IngestQueueKind::FastQueue,
        &keys,
        &[p0.as_path(), p1.as_path()],
    )
    .expect("binding + lock");
    assert_eq!(guards.len(), 2);

    let err = validate_ingest_binding_with_partition_locks(
        IngestLaneMode::NoBp,
        IngestQueueKind::FastQueue,
        &keys,
        &[p0.as_path(), p1.as_path()],
    )
    .expect_err("locks already held");
    assert!(matches!(err, DcqError::HardStop(_)));
}

fn capabilities(profile_id: &str) -> TransportCapabilities {
    TransportCapabilities {
        transport_profile_id: profile_id.to_string(),
        transport_profile_version: 1,
        transport_capability_epoch: 2,
        transport_capability_digest:
            "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef".to_string(),
        required_capabilities: vec![
            "at_least_once_redelivery".to_string(),
            "auth_principal_binding".to_string(),
            "pre_visibility_reject".to_string(),
            "publish_headers".to_string(),
            "stream_full_backpressure".to_string(),
        ],
        optional_capabilities: vec!["transport_ack_only".to_string()],
        supported_capabilities: vec![
            "at_least_once_redelivery".to_string(),
            "auth_principal_binding".to_string(),
            "pre_visibility_reject".to_string(),
            "publish_headers".to_string(),
            "stream_full_backpressure".to_string(),
            "transport_ack_only".to_string(),
        ],
    }
}

#[test]
fn startup_control_plane_binding_validates_redundancy_and_transport_expected() {
    let members = vec![
        RedundancyMember {
            node_id: "node-a".to_string(),
            fault_domain_id: "az1".to_string(),
            live: true,
        },
        RedundancyMember {
            node_id: "node-b".to_string(),
            fault_domain_id: "az2".to_string(),
            live: true,
        },
    ];
    let edge = capabilities("jetstream.v1");
    let agg = capabilities("jetstream.v1");
    let (redundancy_allowlist, redundancy_signature) =
        signed_redundancy_status_evidence(&members, 3);

    let binding = validate_startup_control_plane_binding(StartupControlPlaneBindingInput {
        local_node_id: "node-a",
        redundancy_min_edges: 2,
        redundancy_members: &members,
        redundancy_status_epoch: 3,
        redundancy_status_authenticated: true,
        redundancy_status_authorized: true,
        redundancy_status_evidence: RedundancyStatusEvidence {
            venue: "EXAMPLE",
            surface: Some("market"),
            expected_venue: "EXAMPLE",
            expected_surface: Some("market"),
            observed_at_ns: 100,
            lease_expires_ns: 200,
            now_ns: 150,
            signer_key_id: REDUNDANCY_SIGNER_KEY_ID,
            signature_ed25519: &redundancy_signature,
            signer_allowlist: &redundancy_allowlist,
        },
        configured_transport_profile_id: "jetstream.v1",
        adapter_transport_profile_id: "jetstream.v1",
        edge_capabilities: &edge,
        aggregator_capabilities: &agg,
    })
    .expect("startup control-plane binding");

    assert_eq!(binding.transport_profile_id(), "jetstream.v1");
}

#[test]
fn startup_control_plane_binding_profile_mismatch_fail_closed_expected() {
    let members = vec![
        RedundancyMember {
            node_id: "node-a".to_string(),
            fault_domain_id: "az1".to_string(),
            live: true,
        },
        RedundancyMember {
            node_id: "node-b".to_string(),
            fault_domain_id: "az2".to_string(),
            live: true,
        },
    ];
    let edge = capabilities("custom.v1");
    let agg = capabilities("custom.v1");
    let (redundancy_allowlist, redundancy_signature) =
        signed_redundancy_status_evidence(&members, 3);

    let err = validate_startup_control_plane_binding(StartupControlPlaneBindingInput {
        local_node_id: "node-a",
        redundancy_min_edges: 2,
        redundancy_members: &members,
        redundancy_status_epoch: 3,
        redundancy_status_authenticated: true,
        redundancy_status_authorized: true,
        redundancy_status_evidence: RedundancyStatusEvidence {
            venue: "EXAMPLE",
            surface: Some("market"),
            expected_venue: "EXAMPLE",
            expected_surface: Some("market"),
            observed_at_ns: 100,
            lease_expires_ns: 200,
            now_ns: 150,
            signer_key_id: REDUNDANCY_SIGNER_KEY_ID,
            signature_ed25519: &redundancy_signature,
            signer_allowlist: &redundancy_allowlist,
        },
        configured_transport_profile_id: "jetstream.v1",
        adapter_transport_profile_id: "jetstream.v1",
        edge_capabilities: &edge,
        aggregator_capabilities: &agg,
    })
    .expect_err("profile mismatch should fail closed");
    assert!(matches!(err, DcqError::FailClosed(_)));
}

#[test]
fn startup_control_plane_binding_attestation_authz_fail_closed_expected() {
    let members = vec![
        RedundancyMember {
            node_id: "node-a".to_string(),
            fault_domain_id: "az1".to_string(),
            live: true,
        },
        RedundancyMember {
            node_id: "node-b".to_string(),
            fault_domain_id: "az2".to_string(),
            live: true,
        },
    ];
    let edge = capabilities("jetstream.v1");
    let agg = capabilities("jetstream.v1");
    let (redundancy_allowlist, redundancy_signature) =
        signed_redundancy_status_evidence(&members, 3);

    let unauthenticated = validate_startup_control_plane_binding(StartupControlPlaneBindingInput {
        local_node_id: "node-a",
        redundancy_min_edges: 2,
        redundancy_members: &members,
        redundancy_status_epoch: 3,
        redundancy_status_authenticated: false,
        redundancy_status_authorized: true,
        redundancy_status_evidence: RedundancyStatusEvidence {
            venue: "EXAMPLE",
            surface: Some("market"),
            expected_venue: "EXAMPLE",
            expected_surface: Some("market"),
            observed_at_ns: 100,
            lease_expires_ns: 200,
            now_ns: 150,
            signer_key_id: REDUNDANCY_SIGNER_KEY_ID,
            signature_ed25519: &redundancy_signature,
            signer_allowlist: &redundancy_allowlist,
        },
        configured_transport_profile_id: "jetstream.v1",
        adapter_transport_profile_id: "jetstream.v1",
        edge_capabilities: &edge,
        aggregator_capabilities: &agg,
    })
    .expect_err("unauthenticated redundancy status must fail closed");
    assert!(matches!(unauthenticated, DcqError::FailClosed(_)));

    let unauthorized = validate_startup_control_plane_binding(StartupControlPlaneBindingInput {
        local_node_id: "node-a",
        redundancy_min_edges: 2,
        redundancy_members: &members,
        redundancy_status_epoch: 3,
        redundancy_status_authenticated: true,
        redundancy_status_authorized: false,
        redundancy_status_evidence: RedundancyStatusEvidence {
            venue: "EXAMPLE",
            surface: Some("market"),
            expected_venue: "EXAMPLE",
            expected_surface: Some("market"),
            observed_at_ns: 100,
            lease_expires_ns: 200,
            now_ns: 150,
            signer_key_id: REDUNDANCY_SIGNER_KEY_ID,
            signature_ed25519: &redundancy_signature,
            signer_allowlist: &redundancy_allowlist,
        },
        configured_transport_profile_id: "jetstream.v1",
        adapter_transport_profile_id: "jetstream.v1",
        edge_capabilities: &edge,
        aggregator_capabilities: &agg,
    })
    .expect_err("unauthorized redundancy status must fail closed");
    assert!(matches!(unauthorized, DcqError::FailClosed(_)));
}
