use super::*;

#[cold]
#[inline(never)]
pub(super) fn seal_invalid_format_error(field: &'static str, reason: &'static str) -> DcqError {
    DcqError::InvalidFormat(field, reason)
}

#[cold]
#[inline(never)]
pub(super) fn seal_hard_stop_error(reason: &'static str) -> DcqError {
    DcqError::HardStop(reason)
}

#[cold]
#[inline(never)]
pub(super) fn seal_fail_closed_error(reason: &'static str) -> DcqError {
    DcqError::FailClosed(reason)
}

#[cold]
#[inline(never)]
pub(crate) fn validate_single_pass_crc_dispatch(
    limits: AppendLimits,
    runtime_policy: SealRuntimePolicy,
) -> Result<()> {
    if !limits.require_single_pass_crc32c {
        return Ok(());
    }
    let kernel = match runtime_policy.selected_crc_kernel_family {
        Some(kernel) => kernel,
        None if !runtime_policy.certified && crc32c_hardware_available() => CrcKernelFamily::K1,
        None => {
            return Err(seal_fail_closed_error(
                "single-pass CRC32C requires hardware CRC32C dispatch",
            ));
        }
    };
    if kernel == CrcKernelFamily::K0 {
        return Err(seal_fail_closed_error(
            "single-pass CRC32C requires hardware CRC32C support",
        ));
    }
    if !selected_crc_kernel_supported(kernel) {
        return Err(seal_fail_closed_error(
            "startup-selected CRC kernel family is unsupported on this CPU",
        ));
    }
    Ok(())
}

const CRC32C_POLY_REV: u32 = 0x82F6_3B78;

const fn crc32c_sw_table() -> [u32; 256] {
    let mut table = [0u32; 256];
    let mut i = 0usize;
    while i < 256 {
        let mut crc = i as u32;
        let mut bit = 0u8;
        while bit < 8 {
            crc = if (crc & 1) != 0 {
                (crc >> 1) ^ CRC32C_POLY_REV
            } else {
                crc >> 1
            };
            bit += 1;
        }
        table[i] = crc;
        i += 1;
    }
    table
}

const CRC32C_SW_TABLE: [u32; 256] = crc32c_sw_table();

#[inline(always)]
fn crc32c_append_software(crc_prev: u32, bytes: &[u8]) -> u32 {
    let mut crc = !crc_prev;
    for &next in bytes {
        let idx = ((crc ^ (next as u32)) & 0xff) as usize;
        crc = CRC32C_SW_TABLE[idx] ^ (crc >> 8);
    }
    !crc
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "sse4.2")]
#[allow(unsafe_code)]
unsafe fn crc32c_append_x86_sse42(crc_prev: u32, mut bytes: &[u8]) -> u32 {
    use core::arch::x86_64::{_mm_crc32_u64, _mm_crc32_u8};

    let mut crc = (!crc_prev) as u64;
    while bytes.len() >= 8 {
        // SAFETY: `bytes` has at least 8 bytes here and we only read within
        // that range using an unaligned load.
        let next = unsafe { std::ptr::read_unaligned(bytes.as_ptr() as *const u64) };
        crc = _mm_crc32_u64(crc, u64::from_le(next));
        bytes = &bytes[8..];
    }
    let mut crc32 = crc as u32;
    for &next in bytes {
        crc32 = _mm_crc32_u8(crc32, next);
    }
    !crc32
}

#[cfg(target_arch = "aarch64")]
#[target_feature(enable = "crc")]
#[allow(unsafe_code)]
unsafe fn crc32c_append_aarch64_crc(crc_prev: u32, mut bytes: &[u8]) -> u32 {
    use core::arch::aarch64::{__crc32cb, __crc32cd};

    let mut crc = !crc_prev;
    while bytes.len() >= 8 {
        // SAFETY: `bytes` has at least 8 bytes here and we only read within
        // that range using an unaligned load.
        let next = unsafe { std::ptr::read_unaligned(bytes.as_ptr() as *const u64) };
        crc = __crc32cd(crc, u64::from_le(next));
        bytes = &bytes[8..];
    }
    for &next in bytes {
        crc = __crc32cb(crc, next);
    }
    !crc
}

fn selected_crc_kernel_supported(kernel: CrcKernelFamily) -> bool {
    match kernel {
        CrcKernelFamily::K0 => true,
        CrcKernelFamily::K1 => {
            #[cfg(target_arch = "x86_64")]
            {
                return std::arch::is_x86_feature_detected!("sse4.2");
            }
            #[cfg(target_arch = "aarch64")]
            {
                return std::arch::is_aarch64_feature_detected!("crc");
            }
            #[allow(unreachable_code)]
            false
        }
        CrcKernelFamily::K2 => {
            // K2 is reserved until the AVX2/PCLMUL fused writer is implemented
            // and benchmark-gated. Treat manual selection as unsupported rather
            // than silently running the K1 kernel under a stronger label.
            false
        }
        CrcKernelFamily::K3 => {
            // K3 is reserved until the AVX-512 fused writer is implemented and
            // benchmark-gated.
            false
        }
    }
}

pub(crate) type CrcAppendDispatch = fn(u32, &[u8]) -> u32;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct FusedRecordWrite {
    pub(crate) crc32c: u32,
    pub(crate) used_non_temporal_store: bool,
}

#[inline(always)]
fn crc32c_append_dispatch_k0(crc_prev: u32, bytes: &[u8]) -> u32 {
    crc32c_append_software(crc_prev, bytes)
}

#[inline(always)]
#[allow(unsafe_code)]
fn crc32c_append_dispatch_k1(crc_prev: u32, bytes: &[u8]) -> u32 {
    #[cfg(target_arch = "x86_64")]
    {
        // SAFETY: startup validation requires SSE4.2 support before selecting
        // kernel K1, and dispatch selection is startup-fixed for the run.
        return unsafe { crc32c_append_x86_sse42(crc_prev, bytes) };
    }
    #[cfg(target_arch = "aarch64")]
    {
        // SAFETY: startup validation requires ARM CRC support before selecting
        // kernel K1, and dispatch selection is startup-fixed for the run.
        return unsafe { crc32c_append_aarch64_crc(crc_prev, bytes) };
    }
    #[allow(unreachable_code)]
    crc32c_append_software(crc_prev, bytes)
}

#[inline(always)]
fn crc32c_append_dispatch_k2(crc_prev: u32, bytes: &[u8]) -> u32 {
    let _ = (crc_prev, bytes);
    unreachable!("CRC32C kernel K2 is reserved and must fail startup validation")
}

#[inline(always)]
fn crc32c_append_dispatch_k3(crc_prev: u32, bytes: &[u8]) -> u32 {
    let _ = (crc_prev, bytes);
    unreachable!("CRC32C kernel K3 is reserved and must fail startup validation")
}

pub(super) fn effective_crc_kernel_family(runtime_policy: SealRuntimePolicy) -> CrcKernelFamily {
    match runtime_policy.selected_crc_kernel_family {
        Some(selected) => selected,
        None if crc32c_hardware_available() => CrcKernelFamily::K1,
        None => CrcKernelFamily::K0,
    }
}

pub(crate) fn resolve_crc32c_append_dispatch(
    runtime_policy: SealRuntimePolicy,
) -> CrcAppendDispatch {
    match effective_crc_kernel_family(runtime_policy) {
        CrcKernelFamily::K0 => crc32c_append_dispatch_k0,
        CrcKernelFamily::K1 => crc32c_append_dispatch_k1,
        CrcKernelFamily::K2 => crc32c_append_dispatch_k2,
        CrcKernelFamily::K3 => crc32c_append_dispatch_k3,
    }
}

fn validate_crc32c_extend_semantics_startup() -> bool {
    let lhs = [0x01u8, 0x23, 0x45, 0x67, 0x89, 0xabu8, 0xcd, 0xef];
    let rhs = [0x10u8, 0x32, 0x54, 0x76, 0x98, 0xbau8, 0xdc, 0xfe];
    let mut combined = [0u8; 16];
    combined[..lhs.len()].copy_from_slice(&lhs);
    combined[lhs.len()..].copy_from_slice(&rhs);
    crc32c_append(crc32c_of(&lhs), &rhs) == crc32c_of(&combined)
}

fn benchmark_crc32c_one_size_gbps(sample: &[u8], iterations: u32) -> f64 {
    let started = Instant::now();
    let mut rolling_crc = 0u32;
    for _ in 0..iterations {
        rolling_crc = crc32c_append(rolling_crc, sample);
    }
    std::hint::black_box(rolling_crc);
    let elapsed = started.elapsed().as_secs_f64();
    if elapsed == 0.0 {
        return f64::INFINITY;
    }
    let bytes_total = (sample.len() as f64) * (iterations as f64);
    let gib_total = bytes_total / (1024.0 * 1024.0 * 1024.0);
    gib_total / elapsed
}

/// Deterministic startup CRC32C throughput microbench.
pub fn benchmark_crc32c_throughput_gbps(iterations_per_size: u32) -> Result<Crc32cThroughputGbps> {
    if iterations_per_size == 0 {
        return Err(seal_fail_closed_error(
            "crc32c startup throughput benchmark iterations must be > 0",
        ));
    }
    let mut sample = [0u8; 1024];
    for (index, byte) in sample.iter_mut().enumerate() {
        *byte = (index as u8).wrapping_mul(31).wrapping_add(7);
    }
    Ok(Crc32cThroughputGbps {
        tiny: benchmark_crc32c_one_size_gbps(&sample[..64], iterations_per_size),
        small: benchmark_crc32c_one_size_gbps(&sample[..140], iterations_per_size),
        medium: benchmark_crc32c_one_size_gbps(&sample[..512], iterations_per_size),
        large: benchmark_crc32c_one_size_gbps(&sample[..1024], iterations_per_size),
    })
}

/// Startup CRC32C dispatch + throughput gate for certified runs.
pub fn validate_crc32c_startup_dispatch_and_throughput(
    certified: bool,
    require_single_pass_crc32c: bool,
    selected_crc_kernel_family: Option<CrcKernelFamily>,
    throughput_min_gbps: Option<Crc32cThroughputGbps>,
    benchmark_iterations_per_size: u32,
) -> Result<Crc32cThroughputGbps> {
    if crc32c_of(b"123456789") != CRC32C_TEST_VECTOR {
        return Err(seal_fail_closed_error(
            "crc32c startup self-test vector mismatch",
        ));
    }
    if !validate_crc32c_extend_semantics_startup() {
        return Err(seal_fail_closed_error(
            "crc32c startup extend semantics self-test failed",
        ));
    }

    if require_single_pass_crc32c {
        let Some(kernel) = selected_crc_kernel_family else {
            if certified {
                return Err(seal_fail_closed_error(
                    "single-pass CRC32C requires startup-selected CRC dispatch",
                ));
            }
            let measured = benchmark_crc32c_throughput_gbps(benchmark_iterations_per_size)?;
            return Ok(measured);
        };
        if !selected_crc_kernel_supported(kernel) {
            return Err(seal_fail_closed_error(
                "startup-selected CRC kernel family is unsupported on this CPU",
            ));
        }
        if certified && kernel == CrcKernelFamily::K0 {
            return Err(seal_fail_closed_error(
                "certified single-pass CRC32C requires non-scalar dispatch",
            ));
        }
    }

    let measured = benchmark_crc32c_throughput_gbps(benchmark_iterations_per_size)?;
    if !certified {
        return Ok(measured);
    }

    let minimum = throughput_min_gbps.ok_or_else(|| {
        seal_fail_closed_error("certified startup requires crc32c throughput minima")
    })?;
    if !minimum.finite_and_non_negative() {
        return Err(seal_fail_closed_error(
            "certified startup crc32c throughput minima must be finite and non-negative",
        ));
    }
    if !measured.finite_and_non_negative() {
        return Err(seal_fail_closed_error(
            "crc32c startup throughput benchmark produced non-finite measurements",
        ));
    }
    if !measured.meets_or_exceeds(minimum) {
        return Err(seal_fail_closed_error(
            "crc32c startup throughput benchmark below certified minimum",
        ));
    }
    Ok(measured)
}

/// Select a deterministic CRC kernel family.
pub fn select_crc_kernel_family(certified: bool) -> Result<CrcKernelFamily> {
    if certified && !crc32c_hardware_available() {
        return Err(DcqError::FailClosed(
            "certified run requires hardware CRC32C support",
        ));
    }

    #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
    {
        if std::arch::is_x86_feature_detected!("sse4.2") {
            return Ok(CrcKernelFamily::K1);
        }
    }

    #[cfg(target_arch = "aarch64")]
    {
        if std::arch::is_aarch64_feature_detected!("crc") {
            return Ok(CrcKernelFamily::K1);
        }
    }

    Ok(CrcKernelFamily::K0)
}
