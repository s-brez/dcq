//! Central NOT_CERTIFIED reason-code registry.

use serde::{Deserialize, Serialize};

/// Enumerated certification failure reason code.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum NotCertifiedReasonCode {
    /// WSL2 environment is not cert-eligible.
    EnvWsl2,
    /// Artifact missing.
    ArtifactMissing {
        /// Stable artifact identifier.
        artifact_id: String,
    },
    /// Artifact schema validation failed.
    ArtifactSchema {
        /// Stable artifact identifier.
        artifact_id: String,
    },
    /// Artifact mismatch across required copies.
    ArtifactMismatch,
    /// CPU perf evidence is missing.
    PerfCpuEvidenceMissing,
    /// Benchmark histogram integrity gate failed.
    BenchHistIntegrity,
    /// Benchmark stability gate failed across the 3 required runs.
    BenchStability,
    /// Benchmark achieved-rate backpressure gate failed.
    BenchBackpressure,
    /// Benchmark offered-rate stability gate failed.
    GeneratorUnderdrive,
    /// CRC32C throughput gate failed against certified minima.
    BenchCrc32cThroughput,
    /// Benchmark writeback-lag gate failed.
    WritebackLag,
    /// Benchmark PSI-pressure gate failed.
    PsiPressure,
    /// Shared-vCPU sustained interference gate failed.
    Interference,
    /// Build tag mismatch.
    BuildTagMismatch,
    /// Required build metadata missing.
    BuildMetadataMissing,
    /// OS noise coverage insufficient.
    OsNoiseCoverage,
    /// Preflight gate failure.
    Preflight,
    /// Config override mismatch.
    ConfigOverride,
    /// Storage key ambiguity.
    StorageKeyAmbiguous,
    /// ext4 journal checksum gate failed.
    Ext4JournalChecksum,
    /// ext4 max_batch_time mismatch.
    Ext4MaxBatchTime,
    /// ext4 min_batch_time mismatch.
    Ext4MinBatchTime,
    /// ext4 journal_ioprio mismatch.
    Ext4JournalIoprio,
    /// ext4 data mode mismatch.
    Ext4DataMode,
    /// ext4 barrier mismatch.
    Ext4Barrier,
    /// ext4 fast_commit feature missing/disabled.
    Ext4FastCommitDisabled,
    /// io_uring optional setup flag supported but missing from effective flags.
    IoringOptionalFlagMissing,
    /// vm.dirty_ratio or vm.dirty_background_ratio conflict with certified policy.
    VmDirtyRatioConflict,
    /// vm.stat_interval mismatch.
    VmStatInterval,
    /// kernel.numa_balancing mismatch.
    NumaBalancing,
    /// Required sysfs value mismatch.
    SysfsRequired,
    /// KSM was enabled when profile required it disabled.
    KsmEnabled,
    /// irqbalance process was active during certified run.
    Irqbalance,
    /// IRQ affinity included isolated CPUs.
    IrqAffinity,
    /// Kernel thread CPU mask included isolated CPUs.
    KthreadOnIsocpu,
    /// Required probe unavailable.
    ProbeUnavailable {
        /// Stable probe identifier.
        probe_id: String,
    },
    /// Generic env drift reason suffix.
    Env {
        /// Stable environment detail suffix.
        detail: String,
    },
}

impl NotCertifiedReasonCode {
    /// Stable reason-code string.
    pub fn code(&self) -> String {
        match self {
            Self::EnvWsl2 => "NOT_CERTIFIED_ENV_WSL2".to_string(),
            Self::ArtifactMissing { artifact_id } => {
                format!("NOT_CERTIFIED_ARTIFACT_MISSING_{artifact_id}")
            }
            Self::ArtifactSchema { artifact_id } => {
                format!("NOT_CERTIFIED_ARTIFACT_SCHEMA_{artifact_id}")
            }
            Self::ArtifactMismatch => "NOT_CERTIFIED_ARTIFACT_MISMATCH".to_string(),
            Self::PerfCpuEvidenceMissing => "NOT_CERTIFIED_PERF_CPU_EVIDENCE_MISSING".to_string(),
            Self::BenchHistIntegrity => "NOT_CERTIFIED_BENCH_HIST_INTEGRITY".to_string(),
            Self::BenchStability => "NOT_CERTIFIED_BENCH_STABILITY".to_string(),
            Self::BenchBackpressure => "NOT_CERTIFIED_BENCH_BACKPRESSURE".to_string(),
            Self::GeneratorUnderdrive => "NOT_CERTIFIED_GENERATOR_UNDERDRIVE".to_string(),
            Self::BenchCrc32cThroughput => "NOT_CERTIFIED_BENCH_CRC32C_THROUGHPUT".to_string(),
            Self::WritebackLag => "NOT_CERTIFIED_WRITEBACK_LAG".to_string(),
            Self::PsiPressure => "NOT_CERTIFIED_PSI_PRESSURE".to_string(),
            Self::Interference => "NOT_CERTIFIED_INTERFERENCE".to_string(),
            Self::BuildTagMismatch => "NOT_CERTIFIED_BUILD_TAG_MISMATCH".to_string(),
            Self::BuildMetadataMissing => "NOT_CERTIFIED_BUILD_METADATA_MISSING".to_string(),
            Self::OsNoiseCoverage => "NOT_CERTIFIED_OS_NOISE_COVERAGE".to_string(),
            Self::Preflight => "NOT_CERTIFIED_PREFLIGHT".to_string(),
            Self::ConfigOverride => "NOT_CERTIFIED_CONFIG_OVERRIDE".to_string(),
            Self::StorageKeyAmbiguous => "NOT_CERTIFIED_STORAGE_KEY_AMBIGUOUS".to_string(),
            Self::Ext4JournalChecksum => "NOT_CERTIFIED_EXT4_JOURNAL_CHECKSUM".to_string(),
            Self::Ext4MaxBatchTime => "NOT_CERTIFIED_EXT4_MAX_BATCH_TIME".to_string(),
            Self::Ext4MinBatchTime => "NOT_CERTIFIED_EXT4_MIN_BATCH_TIME".to_string(),
            Self::Ext4JournalIoprio => "NOT_CERTIFIED_EXT4_JOURNAL_IOPRIO".to_string(),
            Self::Ext4DataMode => "NOT_CERTIFIED_EXT4_DATA_MODE".to_string(),
            Self::Ext4Barrier => "NOT_CERTIFIED_EXT4_BARRIER".to_string(),
            Self::Ext4FastCommitDisabled => "NOT_CERTIFIED_EXT4_FAST_COMMIT_DISABLED".to_string(),
            Self::IoringOptionalFlagMissing => {
                "NOT_CERTIFIED_IORING_OPTIONAL_FLAG_MISSING".to_string()
            }
            Self::ProbeUnavailable { probe_id } => {
                format!("NOT_CERTIFIED_PROBE_UNAVAILABLE_{probe_id}")
            }
            Self::VmDirtyRatioConflict => "NOT_CERTIFIED_VM_DIRTY_RATIO_CONFLICT".to_string(),
            Self::VmStatInterval => "NOT_CERTIFIED_VM_STAT_INTERVAL".to_string(),
            Self::NumaBalancing => "NOT_CERTIFIED_NUMA_BALANCING".to_string(),
            Self::SysfsRequired => "NOT_CERTIFIED_SYSFS_REQUIRED".to_string(),
            Self::KsmEnabled => "NOT_CERTIFIED_KSM_ENABLED".to_string(),
            Self::Irqbalance => "NOT_CERTIFIED_IRQBALANCE".to_string(),
            Self::IrqAffinity => "NOT_CERTIFIED_IRQ_AFFINITY".to_string(),
            Self::KthreadOnIsocpu => "NOT_CERTIFIED_KTHREAD_ON_ISOCPU".to_string(),
            Self::Env { detail } => format!("NOT_CERTIFIED_ENV_{detail}"),
        }
    }
}
