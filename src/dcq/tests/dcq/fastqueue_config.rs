use dcq::{
    validate_fastqueue_capacity_matches_header, validate_fastqueue_no_bp_payload_contract,
    FastQueueNoBpPayloadContractInput,
};

fn contract() -> FastQueueNoBpPayloadContractInput {
    FastQueueNoBpPayloadContractInput {
        fastqueue_capacity_bytes: 1 << 20,
        fastqueue_queue_bytes_header: 1 << 20,
        fastqueue_max_payload_bytes: 1024,
        fastqueue_block_alignment_bytes: 8,
        fastqueue_write_block_bytes: 0,
        fastqueue_record_stride_bytes: 1032,
        adapter_scratch_bytes: 1024,
        sink_capacity_bytes: 1024,
        expected_peak_ingest_bytes_per_sec: 1_000,
        consumer_stall_budget_us: 1_000,
    }
}

fn assert_rejected(input: FastQueueNoBpPayloadContractInput) {
    assert!(validate_fastqueue_no_bp_payload_contract(input).is_err());
}

#[test]
fn capacity_matches_header() {
    validate_fastqueue_capacity_matches_header(1 << 20, 1 << 20).expect("equal queue bytes");
    assert!(validate_fastqueue_capacity_matches_header(1 << 20, (1 << 20) - 1).is_err());
}

#[test]
fn no_bp_payload_contract_rejects_unproven_buffer_capacity_expected() {
    validate_fastqueue_no_bp_payload_contract(contract()).expect("matching no_bp payload contract");

    assert_rejected(FastQueueNoBpPayloadContractInput {
        adapter_scratch_bytes: 512,
        ..contract()
    });
    assert_rejected(FastQueueNoBpPayloadContractInput {
        sink_capacity_bytes: 512,
        ..contract()
    });
    assert_rejected(FastQueueNoBpPayloadContractInput {
        fastqueue_max_payload_bytes: 1024,
        fastqueue_record_stride_bytes: 1024,
        ..contract()
    });
    assert_rejected(FastQueueNoBpPayloadContractInput {
        fastqueue_max_payload_bytes: 1024,
        fastqueue_record_stride_bytes: 1028,
        ..contract()
    });
    validate_fastqueue_no_bp_payload_contract(FastQueueNoBpPayloadContractInput {
        fastqueue_max_payload_bytes: 1024,
        fastqueue_block_alignment_bytes: 16,
        fastqueue_record_stride_bytes: 1040,
        ..contract()
    })
    .expect("non-8 FastQueue alignment must prove the aligned max stride");
    assert_rejected(FastQueueNoBpPayloadContractInput {
        fastqueue_max_payload_bytes: 1024,
        fastqueue_block_alignment_bytes: 16,
        fastqueue_record_stride_bytes: 1032,
        ..contract()
    });
    assert_rejected(FastQueueNoBpPayloadContractInput {
        fastqueue_block_alignment_bytes: 4,
        ..contract()
    });
    assert_rejected(FastQueueNoBpPayloadContractInput {
        fastqueue_capacity_bytes: 1024,
        fastqueue_queue_bytes_header: 1024,
        fastqueue_max_payload_bytes: 1024,
        fastqueue_record_stride_bytes: 2048,
        adapter_scratch_bytes: 1024,
        sink_capacity_bytes: 1024,
        ..contract()
    });
    assert_rejected(FastQueueNoBpPayloadContractInput {
        fastqueue_capacity_bytes: 1024,
        fastqueue_queue_bytes_header: 1024,
        fastqueue_max_payload_bytes: 128,
        fastqueue_write_block_bytes: 0,
        fastqueue_record_stride_bytes: 136,
        adapter_scratch_bytes: 128,
        sink_capacity_bytes: 128,
        expected_peak_ingest_bytes_per_sec: 10_000_000,
        ..contract()
    });
}

#[test]
fn no_bp_payload_contract_accounts_for_write_counter_reservation_slack_expected() {
    validate_fastqueue_no_bp_payload_contract(FastQueueNoBpPayloadContractInput {
        fastqueue_capacity_bytes: 1096,
        fastqueue_queue_bytes_header: 1096,
        fastqueue_write_block_bytes: 64,
        expected_peak_ingest_bytes_per_sec: 1_000,
        consumer_stall_budget_us: 1_000,
        ..contract()
    })
    .expect("capacity covers stride plus cached write-counter slack");

    assert_rejected(FastQueueNoBpPayloadContractInput {
        fastqueue_capacity_bytes: 1088,
        fastqueue_queue_bytes_header: 1088,
        fastqueue_write_block_bytes: 64,
        expected_peak_ingest_bytes_per_sec: 1_000,
        consumer_stall_budget_us: 1_000,
        ..contract()
    });
    assert_rejected(FastQueueNoBpPayloadContractInput {
        fastqueue_write_block_bytes: 24,
        ..contract()
    });
    assert_rejected(FastQueueNoBpPayloadContractInput {
        fastqueue_write_block_bytes: 1 << 21,
        ..contract()
    });
}
