use dcq::NotCertifiedReasonCode;

#[test]
fn reason_code_mapping_expected() {
    let code = NotCertifiedReasonCode::ArtifactMissing {
        artifact_id: "cert_state_json".to_string(),
    }
    .code();
    assert_eq!(code, "NOT_CERTIFIED_ARTIFACT_MISSING_cert_state_json");
    assert_eq!(
        NotCertifiedReasonCode::PerfCpuEvidenceMissing.code(),
        "NOT_CERTIFIED_PERF_CPU_EVIDENCE_MISSING"
    );
    assert_eq!(
        NotCertifiedReasonCode::BenchStability.code(),
        "NOT_CERTIFIED_BENCH_STABILITY"
    );
    assert_eq!(
        NotCertifiedReasonCode::IoringOptionalFlagMissing.code(),
        "NOT_CERTIFIED_IORING_OPTIONAL_FLAG_MISSING"
    );
    assert_eq!(
        NotCertifiedReasonCode::VmDirtyRatioConflict.code(),
        "NOT_CERTIFIED_VM_DIRTY_RATIO_CONFLICT"
    );
    assert_eq!(
        NotCertifiedReasonCode::BenchCrc32cThroughput.code(),
        "NOT_CERTIFIED_BENCH_CRC32C_THROUGHPUT"
    );
    assert_eq!(
        NotCertifiedReasonCode::SysfsRequired.code(),
        "NOT_CERTIFIED_SYSFS_REQUIRED"
    );
    assert_eq!(
        NotCertifiedReasonCode::Irqbalance.code(),
        "NOT_CERTIFIED_IRQBALANCE"
    );
    assert_eq!(
        NotCertifiedReasonCode::KthreadOnIsocpu.code(),
        "NOT_CERTIFIED_KTHREAD_ON_ISOCPU"
    );
}
