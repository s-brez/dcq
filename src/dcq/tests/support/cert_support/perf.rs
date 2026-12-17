use super::*;

#[cfg(target_os = "linux")]
pub(super) fn allowed_cpus_linux() -> std::collections::HashSet<u32> {
    let Ok(status) = std::fs::read_to_string("/proc/self/status") else {
        return std::collections::HashSet::new();
    };
    let Some(allowed_list) = status
        .lines()
        .find_map(|line| line.strip_prefix("Cpus_allowed_list:"))
    else {
        return std::collections::HashSet::new();
    };
    parse_cpu_list(allowed_list.trim())
}

#[cfg(target_os = "linux")]
pub(super) fn isolated_cpus_linux() -> std::collections::HashSet<u32> {
    if let Ok(raw) = std::fs::read_to_string("/sys/devices/system/cpu/isolated") {
        let parsed = parse_cpu_list(raw.trim());
        if !parsed.is_empty() {
            return parsed;
        }
    }

    let mut out = std::collections::HashSet::new();
    let Ok(cmdline) = std::fs::read_to_string("/proc/cmdline") else {
        return out;
    };
    for token in cmdline.split_whitespace() {
        let Some(value) = token.strip_prefix("isolcpus=") else {
            continue;
        };
        for part in value.split(',') {
            if part.bytes().any(|byte| byte.is_ascii_digit()) {
                out.extend(parse_cpu_list(part));
            }
        }
    }
    out
}

#[cfg(target_os = "linux")]
fn parse_cpu_list(raw: &str) -> std::collections::HashSet<u32> {
    let mut out = std::collections::HashSet::new();
    for token in raw
        .split(',')
        .map(str::trim)
        .filter(|token| !token.is_empty())
    {
        if let Some((start_raw, end_raw)) = token.split_once('-') {
            let Ok(start) = start_raw.parse::<u32>() else {
                continue;
            };
            let Ok(end) = end_raw.parse::<u32>() else {
                continue;
            };
            if start > end {
                continue;
            }
            for cpu in start..=end {
                out.insert(cpu);
            }
            continue;
        }
        if let Ok(cpu) = token.parse::<u32>() {
            out.insert(cpu);
        }
    }
    out
}

fn write_tar_size_octal(field: &mut [u8], value: usize) {
    let mut octal = format!("{value:o}").into_bytes();
    if octal.len() + 1 > field.len() {
        panic!("tar size field overflow");
    }
    while octal.len() + 1 < field.len() {
        octal.insert(0, b'0');
    }
    field.fill(0);
    let len = octal.len();
    field[..len].copy_from_slice(&octal);
}

fn write_perf_diag_bundle(run_dir: &Path, bundle_entries: &[(&str, &[u8])]) -> String {
    const TAR_BLOCK_BYTES: usize = 512;
    let mut tar_bytes = Vec::new();
    for (entry_path, entry_bytes) in bundle_entries {
        let path_bytes = entry_path.as_bytes();
        assert!(path_bytes.len() <= 100, "test tar entry path too long");
        let mut header = [0u8; TAR_BLOCK_BYTES];
        header[..path_bytes.len()].copy_from_slice(path_bytes);
        write_tar_size_octal(&mut header[124..136], entry_bytes.len());
        header[156] = b'0';
        tar_bytes.extend_from_slice(&header);
        tar_bytes.extend_from_slice(entry_bytes);
        let pad = (TAR_BLOCK_BYTES - (entry_bytes.len() % TAR_BLOCK_BYTES)) % TAR_BLOCK_BYTES;
        if pad > 0 {
            tar_bytes.resize(tar_bytes.len() + pad, 0);
        }
    }
    tar_bytes.resize(tar_bytes.len() + TAR_BLOCK_BYTES * 2, 0);

    let bundle_payload =
        zstd::stream::encode_all(Cursor::new(tar_bytes), 1).expect("encode zstd tar payload");
    let bundle_path = run_dir.join("perf_diag_bundle.tar.zst");
    write_artifact(&bundle_path, &bundle_payload);
    sha256_file(&bundle_path)
}

pub(crate) fn write_perf_diag_artifacts(run_dir: &Path, observed_at_ns: u64) -> String {
    let bundle_entries: Vec<_> = PERF_DIAG_EVIDENCE_FILES
        .iter()
        .map(|&file| (file, b"unavailable: performance claims disabled".as_slice()))
        .collect();
    let observed_bundle_sha256 = write_perf_diag_bundle(run_dir, &bundle_entries);
    write_json_artifact(
        &run_dir.join("perf_diag_unavailable.json"),
        json!({
            "perf_diag_unavailable": true,
            "reason": "performance_claims_disabled",
            "observed_at_ns": observed_at_ns
        }),
    );
    write_json_artifact(
        &run_dir.join("perf_diag.json"),
        json!({
            "bundle_sha256": observed_bundle_sha256,
            "generated_at_ns": observed_at_ns,
            "files": PERF_DIAG_EVIDENCE_FILES,
            "perf_c2c_included": false,
            "perf_diag_available": false,
            "cargo_asm_included": false,
            "cargo_llvm_lines_included": false,
            "perf_stat_included": false,
            "perf_topdown_included": false,
            "cargo_asm_hot_functions": PERF_DIAG_HOT_FUNCTIONS,
            "cargo_llvm_lines_hot_functions": PERF_DIAG_HOT_FUNCTIONS,
            "perf_stat_counters": PERF_STAT_REQUIRED_COUNTERS,
            "perf_stat_workload_command": PERF_STAT_WORKLOAD_COMMAND,
            "perf_c2c_command": PERF_C2C_WORKLOAD_COMMAND,
            "perf_topdown_command": PERF_TOPDOWN_WORKLOAD_COMMAND,
            "cargo_asm_command": PERF_DIAG_HOT_FUNCTIONS
                .iter()
                .map(|symbol| format!("cargo asm --rust --lib {symbol}"))
                .collect::<Vec<_>>(),
            "cargo_llvm_lines_command": "cargo llvm-lines --lib",
            "perf_stat_command": PERF_STAT_WORKLOAD_COMMAND,
            "perf_diag_source": "explicit_unavailable_markers"
        }),
    );
    observed_bundle_sha256
}

pub(crate) fn assert_perf_diag_artifacts_content(run_dir: &Path) {
    let perf_diag: Value = serde_json::from_slice(
        &std::fs::read(run_dir.join("perf_diag.json")).expect("read perf_diag"),
    )
    .expect("parse perf_diag");
    let perf_diag_available = perf_diag
        .get("perf_diag_available")
        .and_then(Value::as_bool)
        .expect("perf_diag_available bool");
    assert_eq!(
        perf_diag.get("perf_c2c_included").and_then(Value::as_bool),
        Some(perf_diag_available)
    );
    assert_eq!(
        perf_diag.get("cargo_asm_included").and_then(Value::as_bool),
        Some(perf_diag_available)
    );
    assert_eq!(
        perf_diag
            .get("cargo_llvm_lines_included")
            .and_then(Value::as_bool),
        Some(perf_diag_available)
    );
    assert_eq!(
        perf_diag.get("perf_stat_included").and_then(Value::as_bool),
        Some(perf_diag_available)
    );
    assert_eq!(
        perf_diag
            .get("perf_topdown_included")
            .and_then(Value::as_bool),
        Some(perf_diag_available)
    );
    assert_eq!(
        perf_diag
            .get("perf_stat_workload_command")
            .and_then(Value::as_str),
        Some(PERF_STAT_WORKLOAD_COMMAND)
    );
    assert_eq!(
        perf_diag.get("perf_c2c_command").and_then(Value::as_str),
        Some(PERF_C2C_WORKLOAD_COMMAND)
    );
    assert_eq!(
        perf_diag
            .get("perf_topdown_command")
            .and_then(Value::as_str),
        Some(PERF_TOPDOWN_WORKLOAD_COMMAND)
    );
    assert_eq!(
        perf_diag.get("perf_diag_source").and_then(Value::as_str),
        Some(if perf_diag_available {
            "real_tool_output"
        } else {
            "explicit_unavailable_markers"
        })
    );
    assert_eq!(
        perf_diag
            .get("cargo_asm_command")
            .and_then(Value::as_array)
            .expect("cargo_asm_command array")
            .iter()
            .map(|value| value.as_str().expect("cargo_asm_command string"))
            .collect::<Vec<_>>(),
        PERF_DIAG_HOT_FUNCTIONS
            .iter()
            .map(|symbol| format!("cargo asm --rust --lib {symbol}"))
            .collect::<Vec<_>>()
    );
    assert_eq!(
        perf_diag
            .get("cargo_llvm_lines_command")
            .and_then(Value::as_str),
        Some("cargo llvm-lines --lib")
    );
    assert_eq!(
        perf_diag.get("perf_stat_command").and_then(Value::as_str),
        Some(PERF_STAT_WORKLOAD_COMMAND)
    );
    assert!(perf_diag.get("perf_diag_available").is_some());
    let files = perf_diag
        .get("files")
        .and_then(Value::as_array)
        .expect("perf_diag files array")
        .iter()
        .map(|value| value.as_str().expect("perf_diag file string"))
        .collect::<Vec<_>>();
    assert_eq!(files.as_slice(), PERF_DIAG_EVIDENCE_FILES);
    assert_eq!(
        perf_diag
            .get("cargo_asm_hot_functions")
            .and_then(Value::as_array)
            .expect("cargo_asm_hot_functions")
            .iter()
            .map(|value| value.as_str().expect("cargo_asm_hot_function string"))
            .collect::<Vec<_>>(),
        PERF_DIAG_HOT_FUNCTIONS.as_slice()
    );
    assert_eq!(
        perf_diag
            .get("cargo_llvm_lines_hot_functions")
            .and_then(Value::as_array)
            .expect("cargo_llvm_lines_hot_functions")
            .iter()
            .map(|value| {
                value
                    .as_str()
                    .expect("cargo_llvm_lines_hot_function string")
            })
            .collect::<Vec<_>>(),
        PERF_DIAG_HOT_FUNCTIONS.as_slice()
    );
    assert_eq!(
        perf_diag
            .get("perf_stat_counters")
            .and_then(Value::as_array)
            .expect("perf_stat_counters")
            .iter()
            .map(|value| value.as_str().expect("perf_stat_counter string"))
            .collect::<Vec<_>>(),
        PERF_STAT_REQUIRED_COUNTERS.as_slice()
    );
    let observed_bundle_sha256 = perf_diag
        .get("bundle_sha256")
        .and_then(Value::as_str)
        .expect("bundle_sha256 field");
    assert_eq!(
        observed_bundle_sha256,
        sha256_file(&run_dir.join("perf_diag_bundle.tar.zst")),
        "perf_diag bundle digest must match the on-disk bundle"
    );
    let bundle_bytes = zstd::stream::decode_all(
        std::fs::File::open(run_dir.join("perf_diag_bundle.tar.zst"))
            .expect("open perf_diag bundle"),
    )
    .expect("decode perf_diag bundle");
    let bundle_text = String::from_utf8(bundle_bytes).expect("perf_diag bundle utf8");
    if perf_diag_available {
        for marker in PERF_DIAG_HOT_FUNCTIONS {
            assert!(
                bundle_text.contains(marker),
                "perf_diag bundle must include marker {marker}"
            );
        }
        for counter in PERF_STAT_REQUIRED_COUNTERS {
            assert!(
                bundle_text.contains(counter),
                "perf_diag bundle must include counter {counter}"
            );
        }
        for file_name in PERF_DIAG_EVIDENCE_FILES {
            assert!(
                bundle_text.contains(file_name),
                "perf_diag bundle must include entry {file_name}"
            );
        }
    } else {
        assert!(
            bundle_text.contains("unavailable")
                || bundle_text.contains("available=false")
                || bundle_text.contains("not installed")
                || bundle_text.contains("command unavailable"),
            "perf_diag bundle must record explicit unavailability when tool capture fails"
        );
    }
}
