use dcq::{
    evaluate_transport_epoch_renegotiation, resolve_cert_claim_scope,
    validate_transport_dispatch_binding, validate_transport_handshake, CertClaimScope,
    TransportCapabilities, TransportEpochAction,
};

fn capabilities(profile_id: &str) -> TransportCapabilities {
    TransportCapabilities {
        transport_profile_id: profile_id.to_string(),
        transport_profile_version: 7,
        transport_capability_epoch: 11,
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
fn startup_dispatch_binding_fixed() {
    let binding =
        validate_transport_dispatch_binding("jetstream.v1", "jetstream.v1").expect("binding");
    assert_eq!(binding.transport_profile_id(), "jetstream.v1");

    assert!(validate_transport_dispatch_binding("jetstream.v1", "custom.v1").is_err());
    assert!(validate_transport_dispatch_binding("", "jetstream.v1").is_err());
}

#[test]
fn startup_edge_aggregator_handshake_mismatch_hard_stop() {
    let edge = capabilities("jetstream.v1");
    let agg = capabilities("jetstream.v1");
    validate_transport_handshake(&edge, &agg).expect("match");

    let mut digest_mismatch = agg.clone();
    digest_mismatch.transport_capability_digest = "deadbeef".to_string();
    assert!(validate_transport_handshake(&edge, &digest_mismatch).is_err());

    let mut required_not_supported = agg.clone();
    required_not_supported.supported_capabilities = vec!["stream_full_backpressure".to_string()];
    assert!(validate_transport_handshake(&edge, &required_not_supported).is_err());

    let mut unknown_capability = agg;
    unknown_capability.supported_capabilities = vec![
        "auth_principal_binding".to_string(),
        "publish_headers".to_string(),
        "unlisted_capability".to_string(),
    ];
    assert!(validate_transport_handshake(&edge, &unknown_capability).is_err());
}

#[test]
fn non_jetstream_profile_claim_scope_performance_allowed() {
    let binding = validate_transport_dispatch_binding("custom.v1", "custom.v1")
        .expect("non-jetstream profile can bind");
    assert_eq!(binding.transport_profile_id(), "custom.v1");

    // Claim scope resolution must not be forced by transport_profile_id.
    let scope = resolve_cert_claim_scope(false, None).expect("default non-windows scope");
    assert_eq!(scope, CertClaimScope::Performance);
}

#[test]
fn epoch_bump_pause_retry_then_hard_stop() {
    let paused = evaluate_transport_epoch_renegotiation(3, 4, 30, 0, false).expect("paused");
    assert_eq!(
        paused,
        TransportEpochAction::PauseRetry {
            target_epoch: 4,
            remaining_retry_window_s: 30,
        }
    );

    let paused_near_expiry =
        evaluate_transport_epoch_renegotiation(3, 4, 30, 29, false).expect("paused");
    assert_eq!(
        paused_near_expiry,
        TransportEpochAction::PauseRetry {
            target_epoch: 4,
            remaining_retry_window_s: 1,
        }
    );

    let resumed = evaluate_transport_epoch_renegotiation(3, 4, 30, 5, true).expect("resumed");
    assert_eq!(
        resumed,
        TransportEpochAction::ResumeAtEpoch { active_epoch: 4 }
    );

    let stable = evaluate_transport_epoch_renegotiation(3, 3, 30, 0, false).expect("stable");
    assert_eq!(stable, TransportEpochAction::Continue { active_epoch: 3 });

    assert!(evaluate_transport_epoch_renegotiation(3, 4, 30, 30, false).is_err());
}
