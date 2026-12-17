use std::collections::HashMap;

use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use base64::Engine;
use dcq::{
    redundancy_status_payload, validate_redundancy_status, validate_redundancy_status_evidence,
    DcqError, RedundancyMember, RedundancyStatusEvidence,
};
use ed25519_dalek::{Signer, SigningKey};

#[test]
fn hard_stop_on_insufficient_edges() {
    let same_domain = vec![
        RedundancyMember {
            node_id: "node-a".to_string(),
            fault_domain_id: "az1".to_string(),
            live: true,
        },
        RedundancyMember {
            node_id: "node-b".to_string(),
            fault_domain_id: "az1".to_string(),
            live: true,
        },
    ];
    let err = validate_redundancy_status("node-a", 2, &same_domain)
        .expect_err("distinct-fault-domain threshold not met");
    assert!(matches!(err, DcqError::HardStop(_)));

    let distinct_domains = vec![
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
    validate_redundancy_status("node-a", 2, &distinct_domains)
        .expect("minimum redundancy satisfied");

    let err = validate_redundancy_status("edge-z", 2, &distinct_domains)
        .expect_err("local node must be listed in attestation");
    assert!(matches!(err, DcqError::FailClosed(_)));
}

fn signer_allowlist() -> HashMap<String, String> {
    let signing_key = SigningKey::from_bytes(&[9u8; 32]);
    let mut allowlist = HashMap::new();
    allowlist.insert(
        "cp-key-1".to_string(),
        BASE64_STANDARD.encode(signing_key.verifying_key().to_bytes()),
    );
    allowlist
}

fn sign_redundancy_payload(
    signing_key: &SigningKey,
    evidence: RedundancyStatusEvidence<'_>,
    redundancy_status_epoch: u64,
    redundancy_min_edges: u32,
    members: &[RedundancyMember],
) -> String {
    let payload = redundancy_status_payload(
        evidence,
        redundancy_status_epoch,
        redundancy_min_edges,
        members,
    )
    .expect("payload");
    BASE64_STANDARD.encode(signing_key.sign(&payload).to_bytes())
}

#[test]
fn attestation_evidence_valid_signature_expected() {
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
    let signing_key = SigningKey::from_bytes(&[9u8; 32]);
    let allowlist = signer_allowlist();
    let mut evidence = RedundancyStatusEvidence {
        venue: "EXAMPLE",
        surface: Some("market"),
        expected_venue: "EXAMPLE",
        expected_surface: Some("market"),
        observed_at_ns: 100,
        lease_expires_ns: 200,
        now_ns: 150,
        signer_key_id: "cp-key-1",
        signature_ed25519: "",
        signer_allowlist: &allowlist,
    };
    let signature = sign_redundancy_payload(&signing_key, evidence, 3, 2, &members);
    evidence.signature_ed25519 = &signature;
    validate_redundancy_status_evidence(evidence, 3, 2, &members).expect("evidence valid");
}

#[test]
fn attestation_evidence_scope_mismatch_fail_closed_expected() {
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
    let signing_key = SigningKey::from_bytes(&[9u8; 32]);
    let allowlist = signer_allowlist();
    let mut evidence = RedundancyStatusEvidence {
        venue: "EXAMPLE",
        surface: Some("market"),
        expected_venue: "EXAMPLE",
        expected_surface: Some("futures"),
        observed_at_ns: 100,
        lease_expires_ns: 200,
        now_ns: 150,
        signer_key_id: "cp-key-1",
        signature_ed25519: "",
        signer_allowlist: &allowlist,
    };
    let signature = sign_redundancy_payload(&signing_key, evidence, 3, 2, &members);
    evidence.signature_ed25519 = &signature;
    let err = validate_redundancy_status_evidence(evidence, 3, 2, &members)
        .expect_err("scope mismatch must fail closed");
    assert!(matches!(err, DcqError::FailClosed(_)));
}

#[test]
fn attestation_evidence_lease_expired_hard_stop_expected() {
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
    let signing_key = SigningKey::from_bytes(&[9u8; 32]);
    let allowlist = signer_allowlist();
    let mut evidence = RedundancyStatusEvidence {
        venue: "EXAMPLE",
        surface: Some("market"),
        expected_venue: "EXAMPLE",
        expected_surface: Some("market"),
        observed_at_ns: 100,
        lease_expires_ns: 120,
        now_ns: 130,
        signer_key_id: "cp-key-1",
        signature_ed25519: "",
        signer_allowlist: &allowlist,
    };
    let signature = sign_redundancy_payload(&signing_key, evidence, 3, 2, &members);
    evidence.signature_ed25519 = &signature;
    let err = validate_redundancy_status_evidence(evidence, 3, 2, &members)
        .expect_err("expired lease must hard-stop");
    assert!(matches!(err, DcqError::HardStop(_)));
}

#[test]
fn attestation_evidence_forged_signature_fail_closed_expected() {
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
    let allowlist = signer_allowlist();
    let evidence = RedundancyStatusEvidence {
        venue: "EXAMPLE",
        surface: Some("market"),
        expected_venue: "EXAMPLE",
        expected_surface: Some("market"),
        observed_at_ns: 100,
        lease_expires_ns: 200,
        now_ns: 150,
        signer_key_id: "cp-key-1",
        signature_ed25519:
            "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA==",
        signer_allowlist: &allowlist,
    };
    let err = validate_redundancy_status_evidence(evidence, 3, 2, &members)
        .expect_err("forged signature must fail");
    assert!(matches!(err, DcqError::FailClosed(_)));
}
