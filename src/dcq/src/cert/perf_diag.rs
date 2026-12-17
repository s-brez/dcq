#[derive(Debug, Deserialize)]
struct TransportNegotiationTupleArtifact {
    transport_profile_id: String,
    transport_profile_version: u64,
    transport_capability_epoch: u64,
    transport_capability_digest: String,
}

#[derive(Debug, Deserialize)]
struct HistogramMetaArtifact {
    expected_interval: f64,
    encoding: String,
    window_start_ns: u64,
    window_end_ns: u64,
    co_correction_applied: bool,
    histogram_id: String,
}

fn validate_transport_negotiation_tuple_artifact(
    run_dir: &Path,
    expected_transport_capability_manifest: Option<&TransportCapabilityManifest>,
    reasons: &mut Vec<NotCertifiedReasonCode>,
) {
    let Some(preflight) = parse_json_artifact(
        &run_dir.join("dcq_preflight_checklist.json"),
        "dcq_preflight_checklist",
        reasons,
    ) else {
        return;
    };
    let Some(transport_negotiation) = preflight.get("transport_negotiation").cloned() else {
        push_reason_once(
            reasons,
            NotCertifiedReasonCode::ArtifactSchema {
                artifact_id: "transport_negotiation_tuple".to_string(),
            },
        );
        return;
    };
    let tuple: TransportNegotiationTupleArtifact =
        match serde_json::from_value(transport_negotiation) {
            Ok(tuple) => tuple,
            Err(_) => {
                push_reason_once(
                    reasons,
                    NotCertifiedReasonCode::ArtifactSchema {
                        artifact_id: "transport_negotiation_tuple".to_string(),
                    },
                );
                return;
            }
        };
    if tuple.transport_profile_id.is_empty() || !tuple.transport_profile_id.is_ascii() {
        push_reason_once(
            reasons,
            NotCertifiedReasonCode::ArtifactSchema {
                artifact_id: "transport_negotiation_tuple".to_string(),
            },
        );
        return;
    }
    if tuple.transport_profile_version == 0 || tuple.transport_profile_version > u32::MAX as u64 {
        push_reason_once(
            reasons,
            NotCertifiedReasonCode::ArtifactSchema {
                artifact_id: "transport_negotiation_tuple".to_string(),
            },
        );
        return;
    }
    if tuple.transport_capability_epoch == 0
        || !is_lower_hex_sha256(&tuple.transport_capability_digest)
    {
        push_reason_once(
            reasons,
            NotCertifiedReasonCode::ArtifactSchema {
                artifact_id: "transport_negotiation_tuple".to_string(),
            },
        );
        return;
    }

    let Some(expected_transport_capability_manifest) = expected_transport_capability_manifest
    else {
        return;
    };
    let Ok(expected_digest) =
        transport_capability_manifest_digest_sha256(expected_transport_capability_manifest)
    else {
        push_reason_once(
            reasons,
            NotCertifiedReasonCode::ArtifactSchema {
                artifact_id: "transport_negotiation_tuple".to_string(),
            },
        );
        return;
    };
    if tuple.transport_profile_id != expected_transport_capability_manifest.transport_profile_id
        || tuple.transport_profile_version
            != expected_transport_capability_manifest.transport_profile_version
        || tuple.transport_capability_epoch
            != expected_transport_capability_manifest.transport_capability_epoch
        || tuple.transport_capability_digest != expected_digest
    {
        push_reason_once(reasons, NotCertifiedReasonCode::ArtifactMismatch);
    }
}

fn is_lower_hex_sha256(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

fn sha256_file_hex(path: &Path) -> Option<String> {
    let bytes = fs::read(path).ok()?;
    Some(format!("{:x}", Sha256::digest(bytes)))
}

fn parse_perf_diag_file_list(perf_diag: &Value) -> Option<Vec<&str>> {
    let values = perf_diag.get("files")?.as_array()?;
    let mut files = Vec::with_capacity(values.len());
    for value in values {
        files.push(value.as_str()?);
    }
    Some(files)
}

fn perf_diag_file_is_cargo_asm(name: &str) -> bool {
    name.contains("cargo_asm")
        || name.contains("cargo-asm")
        || name.contains("asm.")
        || name.ends_with(".s")
}

fn perf_diag_file_is_cargo_llvm_lines(name: &str) -> bool {
    name.contains("cargo_llvm_lines")
        || name.contains("cargo-llvm-lines")
        || name.contains("llvm-lines")
        || name.contains("llvm_lines")
}

fn perf_diag_file_is_perf_stat(name: &str) -> bool {
    name.contains("perf_stat") || name.contains("perf-stat") || name.contains("perfstat")
}

fn perf_diag_file_is_perf_c2c(name: &str) -> bool {
    name.contains("perf_c2c") || name.contains("perf-c2c") || name.contains("c2c")
}

fn perf_diag_file_is_perf_topdown(name: &str) -> bool {
    name.contains("perf_topdown")
        || name.contains("perf-topdown")
        || name.contains("topdown")
        || name.contains("topdownl1")
}

fn perf_diag_lists_cargo_asm_file(files: &[&str]) -> bool {
    files.iter().any(|name| perf_diag_file_is_cargo_asm(name))
}

fn perf_diag_lists_cargo_llvm_lines_file(files: &[&str]) -> bool {
    files
        .iter()
        .any(|name| perf_diag_file_is_cargo_llvm_lines(name))
}

fn perf_diag_lists_perf_stat_file(files: &[&str]) -> bool {
    files.iter().any(|name| perf_diag_file_is_perf_stat(name))
}

fn perf_diag_lists_perf_c2c_file(files: &[&str]) -> bool {
    files.iter().any(|name| perf_diag_file_is_perf_c2c(name))
}

fn perf_diag_lists_perf_topdown_file(files: &[&str]) -> bool {
    files
        .iter()
        .any(|name| perf_diag_file_is_perf_topdown(name))
}

fn parse_perf_diag_non_empty_string_array<'a>(
    perf_diag: &'a Value,
    field: &str,
) -> Option<Vec<&'a str>> {
    let values = perf_diag.get(field)?.as_array()?;
    if values.is_empty() {
        return None;
    }
    let mut parsed = Vec::with_capacity(values.len());
    for value in values {
        let item = value.as_str()?.trim();
        if item.is_empty() {
            return None;
        }
        parsed.push(item);
    }
    Some(parsed)
}

fn perf_diag_hot_function_bindings_present(
    perf_diag: &Value,
    reasons: &mut Vec<NotCertifiedReasonCode>,
) -> bool {
    let Some(cargo_asm_hot_functions) =
        parse_perf_diag_non_empty_string_array(perf_diag, "cargo_asm_hot_functions")
    else {
        push_perf_diag_schema_reason(reasons);
        return false;
    };
    let Some(cargo_llvm_lines_hot_functions) =
        parse_perf_diag_non_empty_string_array(perf_diag, "cargo_llvm_lines_hot_functions")
    else {
        push_perf_diag_schema_reason(reasons);
        return false;
    };

    if cargo_asm_hot_functions.iter().any(|name| {
        cargo_llvm_lines_hot_functions
            .iter()
            .any(|candidate| name.eq_ignore_ascii_case(candidate))
    }) {
        true
    } else {
        push_perf_diag_schema_reason(reasons);
        false
    }
}

fn perf_diag_perf_stat_counters_cover_required(
    perf_diag: &Value,
    reasons: &mut Vec<NotCertifiedReasonCode>,
) -> bool {
    let Some(counters) = parse_perf_diag_non_empty_string_array(perf_diag, "perf_stat_counters")
    else {
        push_perf_diag_schema_reason(reasons);
        return false;
    };
    const REQUIRED_COUNTERS: [&str; 5] = [
        "cycles",
        "instructions",
        "branches",
        "branch-misses",
        "context-switches",
    ];
    for required in REQUIRED_COUNTERS {
        if !counters
            .iter()
            .any(|counter| counter.eq_ignore_ascii_case(required))
        {
            push_perf_diag_schema_reason(reasons);
            return false;
        }
    }
    true
}

fn perf_diag_perf_stat_workload_command_is_bound(
    perf_diag: &Value,
    reasons: &mut Vec<NotCertifiedReasonCode>,
) -> bool {
    let Some(command) = perf_diag
        .get("perf_stat_workload_command")
        .and_then(Value::as_str)
    else {
        push_perf_diag_schema_reason(reasons);
        return false;
    };
    let command = command.trim();
    if command.is_empty() {
        push_perf_diag_schema_reason(reasons);
        return false;
    }
    let command_lc = command.to_ascii_lowercase();
    if !command_lc.contains("perf stat") {
        push_perf_diag_schema_reason(reasons);
        return false;
    }
    // Require a DCQ-scoped workload target and reject trivial placeholders.
    if !command_lc.contains("dcq")
        || command_lc == "perf stat true"
        || command_lc.ends_with(" true")
    {
        push_perf_diag_schema_reason(reasons);
        return false;
    }
    true
}

fn perf_diag_perf_c2c_command_is_bound(
    perf_diag: &Value,
    reasons: &mut Vec<NotCertifiedReasonCode>,
) -> bool {
    let Some(command) = perf_diag.get("perf_c2c_command").and_then(Value::as_str) else {
        push_perf_diag_schema_reason(reasons);
        return false;
    };
    let command = command.trim();
    if command.is_empty() {
        push_perf_diag_schema_reason(reasons);
        return false;
    }
    let command_lc = command.to_ascii_lowercase();
    if !command_lc.contains("perf c2c")
        || !command_lc.contains("cargo test")
        || !command_lc.contains("dcq")
    {
        push_perf_diag_schema_reason(reasons);
        return false;
    }
    true
}

fn perf_diag_perf_topdown_command_is_bound(
    perf_diag: &Value,
    reasons: &mut Vec<NotCertifiedReasonCode>,
) -> bool {
    let Some(command) = perf_diag
        .get("perf_topdown_command")
        .and_then(Value::as_str)
    else {
        push_perf_diag_schema_reason(reasons);
        return false;
    };
    let command = command.trim();
    if command.is_empty() {
        push_perf_diag_schema_reason(reasons);
        return false;
    }
    let command_lc = command.to_ascii_lowercase();
    if !command_lc.contains("perf stat")
        || !command_lc.contains("topdownl1")
        || !command_lc.contains("dcq")
    {
        push_perf_diag_schema_reason(reasons);
        return false;
    }
    true
}

fn perf_diag_bundle_entry_matches(entry_name: &str, expected_name: &str) -> bool {
    entry_name == expected_name
        || entry_name
            .strip_prefix("./")
            .is_some_and(|name| name == expected_name)
        || entry_name.ends_with(&format!("/{expected_name}"))
}

fn perf_diag_text_contains_any_marker(content: &str, markers: &[&str]) -> bool {
    if markers.is_empty() {
        return false;
    }
    let content_lc = content.to_ascii_lowercase();
    markers
        .iter()
        .map(|marker| marker.trim().to_ascii_lowercase())
        .filter(|marker| !marker.is_empty())
        .any(|marker| content_lc.contains(marker.as_str()))
}

fn perf_diag_text_contains_all_markers(content: &str, markers: &[&str]) -> bool {
    if markers.is_empty() {
        return false;
    }
    let content_lc = content.to_ascii_lowercase();
    markers
        .iter()
        .map(|marker| marker.trim().to_ascii_lowercase())
        .filter(|marker| !marker.is_empty())
        .all(|marker| content_lc.contains(marker.as_str()))
}

const TAR_BLOCK_BYTES: usize = 512;

fn parse_tar_octal(size_field: &[u8]) -> Option<u64> {
    let bytes = size_field
        .iter()
        .copied()
        .take_while(|byte| *byte != 0)
        .collect::<Vec<_>>();
    let text = std::str::from_utf8(&bytes).ok()?.trim();
    if text.is_empty() {
        return Some(0);
    }
    text.bytes().try_fold(0u64, |acc, byte| {
        if !(b'0'..=b'7').contains(&byte) {
            return None;
        }
        acc.checked_mul(8)
            .and_then(|value| value.checked_add(u64::from(byte - b'0')))
    })
}

fn parse_tar_text_field(field: &[u8]) -> Option<&str> {
    let end = field
        .iter()
        .position(|byte| *byte == 0)
        .unwrap_or(field.len());
    let text = std::str::from_utf8(&field[..end]).ok()?.trim();
    if text.is_empty() {
        None
    } else {
        Some(text)
    }
}

fn parse_tar_entry_name(header: &[u8]) -> Option<String> {
    let name = parse_tar_text_field(&header[0..100])?;
    let prefix = parse_tar_text_field(&header[345..500]);
    Some(match prefix {
        Some(prefix) => format!("{prefix}/{name}"),
        None => name.to_string(),
    })
}

fn push_perf_diag_schema_reason(reasons: &mut Vec<NotCertifiedReasonCode>) {
    push_reason_once(
        reasons,
        NotCertifiedReasonCode::ArtifactSchema {
            artifact_id: "perf_diag".to_string(),
        },
    );
}

fn perf_diag_bundle_cpu_evidence_files_present(
    perf_diag_bundle_path: &Path,
    files: &[&str],
    cargo_asm_hot_functions: &[&str],
    cargo_llvm_lines_hot_functions: &[&str],
    perf_stat_counters: &[&str],
    reasons: &mut Vec<NotCertifiedReasonCode>,
) -> bool {
    let mut required_cargo_asm = Vec::new();
    let mut required_cargo_llvm_lines = Vec::new();
    let mut required_perf_stat = Vec::new();
    let mut required_perf_c2c = Vec::new();
    let mut required_perf_topdown = Vec::new();
    for file in files {
        if perf_diag_file_is_cargo_asm(file) {
            required_cargo_asm.push(*file);
        }
        if perf_diag_file_is_cargo_llvm_lines(file) {
            required_cargo_llvm_lines.push(*file);
        }
        if perf_diag_file_is_perf_stat(file) {
            required_perf_stat.push(*file);
        }
        if perf_diag_file_is_perf_c2c(file) {
            required_perf_c2c.push(*file);
        }
        if perf_diag_file_is_perf_topdown(file) {
            required_perf_topdown.push(*file);
        }
    }

    let bundle_bytes =
        match fs::File::open(perf_diag_bundle_path).and_then(zstd::stream::decode_all) {
            Ok(bytes) => bytes,
            Err(_) => {
                push_perf_diag_schema_reason(reasons);
                return false;
            }
        };

    let mut cargo_asm_present = false;
    let mut cargo_llvm_lines_present = false;
    let mut perf_stat_present = false;
    let mut perf_c2c_present = false;
    let mut perf_topdown_present = false;
    let mut cargo_asm_evidence = Vec::new();
    let mut cargo_llvm_lines_evidence = Vec::new();
    let mut perf_stat_evidence = Vec::new();
    let mut perf_c2c_evidence = Vec::new();
    let mut perf_topdown_evidence = Vec::new();
    let mut cursor = 0usize;
    while cursor + TAR_BLOCK_BYTES <= bundle_bytes.len() {
        let header = &bundle_bytes[cursor..cursor + TAR_BLOCK_BYTES];
        if header.iter().all(|byte| *byte == 0) {
            break;
        }
        let Some(entry_name) = parse_tar_entry_name(header) else {
            push_perf_diag_schema_reason(reasons);
            return false;
        };
        let Some(entry_size_u64) = parse_tar_octal(&header[124..136]) else {
            push_perf_diag_schema_reason(reasons);
            return false;
        };
        let Some(entry_size) = usize::try_from(entry_size_u64).ok() else {
            push_perf_diag_schema_reason(reasons);
            return false;
        };
        let entry_type = header[156];
        let entry_is_file = entry_type == 0 || entry_type == b'0';
        let data_start = match cursor.checked_add(TAR_BLOCK_BYTES) {
            Some(value) => value,
            None => {
                push_perf_diag_schema_reason(reasons);
                return false;
            }
        };
        let data_end = match data_start.checked_add(entry_size) {
            Some(value) => value,
            None => {
                push_perf_diag_schema_reason(reasons);
                return false;
            }
        };
        if data_end > bundle_bytes.len() {
            push_perf_diag_schema_reason(reasons);
            return false;
        }

        if entry_is_file && entry_size > 0 {
            let entry_payload = String::from_utf8_lossy(&bundle_bytes[data_start..data_end]);
            if !cargo_asm_present
                && required_cargo_asm
                    .iter()
                    .any(|name| perf_diag_bundle_entry_matches(&entry_name, name))
            {
                cargo_asm_present = true;
                cargo_asm_evidence.push(entry_payload.to_string());
            }
            if !cargo_llvm_lines_present
                && required_cargo_llvm_lines
                    .iter()
                    .any(|name| perf_diag_bundle_entry_matches(&entry_name, name))
            {
                cargo_llvm_lines_present = true;
                cargo_llvm_lines_evidence.push(entry_payload.to_string());
            }
            if !perf_stat_present
                && required_perf_stat
                    .iter()
                    .any(|name| perf_diag_bundle_entry_matches(&entry_name, name))
            {
                perf_stat_present = true;
                perf_stat_evidence.push(entry_payload.to_string());
            }
            if !perf_c2c_present
                && required_perf_c2c
                    .iter()
                    .any(|name| perf_diag_bundle_entry_matches(&entry_name, name))
            {
                perf_c2c_present = true;
                perf_c2c_evidence.push(entry_payload.to_string());
            }
            if !perf_topdown_present
                && required_perf_topdown
                    .iter()
                    .any(|name| perf_diag_bundle_entry_matches(&entry_name, name))
            {
                perf_topdown_present = true;
                perf_topdown_evidence.push(entry_payload.to_string());
            }
        }

        let padded_data_len = match entry_size.checked_add(TAR_BLOCK_BYTES - 1) {
            Some(value) => value / TAR_BLOCK_BYTES * TAR_BLOCK_BYTES,
            None => {
                push_perf_diag_schema_reason(reasons);
                return false;
            }
        };
        cursor = match data_start.checked_add(padded_data_len) {
            Some(value) => value,
            None => {
                push_perf_diag_schema_reason(reasons);
                return false;
            }
        };
    }

    if !(cargo_asm_present
        && cargo_llvm_lines_present
        && perf_stat_present
        && perf_c2c_present
        && perf_topdown_present)
    {
        return false;
    }
    if !cargo_asm_evidence
        .iter()
        .any(|entry| perf_diag_text_contains_any_marker(entry, cargo_asm_hot_functions))
    {
        push_perf_diag_schema_reason(reasons);
        return false;
    }
    if !cargo_llvm_lines_evidence
        .iter()
        .any(|entry| perf_diag_text_contains_any_marker(entry, cargo_llvm_lines_hot_functions))
    {
        push_perf_diag_schema_reason(reasons);
        return false;
    }
    if !perf_stat_evidence
        .iter()
        .any(|entry| perf_diag_text_contains_all_markers(entry, perf_stat_counters))
    {
        push_perf_diag_schema_reason(reasons);
        return false;
    }
    if !perf_c2c_evidence
        .iter()
        .any(|entry| perf_diag_text_contains_any_marker(entry, &["perf c2c", "c2c"]))
    {
        push_perf_diag_schema_reason(reasons);
        return false;
    }
    if !perf_topdown_evidence
        .iter()
        .any(|entry| perf_diag_text_contains_any_marker(entry, &["topdownl1", "topdown"]))
    {
        push_perf_diag_schema_reason(reasons);
        return false;
    }
    true
}

fn validate_perf_cpu_evidence_artifacts(run_dir: &Path, reasons: &mut Vec<NotCertifiedReasonCode>) {
    let tuning_report_path = run_dir.join("tuning_report.json");
    let performance_claims_enabled =
        match parse_json_artifact(&tuning_report_path, "tuning_report", reasons) {
            Some(value) => {
                let Some(performance_claims_enabled) = value
                    .get("performance_claims_enabled")
                    .and_then(Value::as_bool)
                else {
                    push_reason_once(
                        reasons,
                        NotCertifiedReasonCode::ArtifactSchema {
                            artifact_id: "tuning_report".to_string(),
                        },
                    );
                    return;
                };
                performance_claims_enabled
            }
            None => return,
        };

    let perf_diag_unavailable_path = run_dir.join("perf_diag_unavailable.json");
    let perf_diag_path = run_dir.join("perf_diag.json");
    let perf_diag_bundle_path = run_dir.join("perf_diag_bundle.tar.zst");
    let perf_diag = if perf_diag_path.exists() {
        parse_json_artifact(&perf_diag_path, "perf_diag", reasons)
    } else {
        None
    };
    let perf_diag_available = perf_diag
        .as_ref()
        .and_then(|value| value.get("perf_diag_available").and_then(Value::as_bool));
    let perf_diag_claim_present =
        perf_diag_available == Some(true) && perf_diag_bundle_path.exists();

    if !performance_claims_enabled && !perf_diag_claim_present {
        if !perf_diag_path.exists() && perf_diag_bundle_path.exists() {
            push_reason_once(
                reasons,
                NotCertifiedReasonCode::ArtifactMissing {
                    artifact_id: normalize_artifact_id("perf_diag.json"),
                },
            );
            return;
        }
        if perf_diag_available == Some(true) && !perf_diag_bundle_path.exists() {
            push_reason_once(
                reasons,
                NotCertifiedReasonCode::ArtifactMissing {
                    artifact_id: normalize_artifact_id("perf_diag_bundle.tar.zst"),
                },
            );
            return;
        }
        if !perf_diag_unavailable_path.exists() {
            push_reason_once(
                reasons,
                NotCertifiedReasonCode::ArtifactMissing {
                    artifact_id: normalize_artifact_id("perf_diag_unavailable.json"),
                },
            );
            return;
        }
        let Some(perf_diag_unavailable) = parse_json_artifact(
            &perf_diag_unavailable_path,
            "perf_diag_unavailable",
            reasons,
        ) else {
            return;
        };
        if perf_diag_unavailable
            .get("perf_diag_unavailable")
            .and_then(Value::as_bool)
            != Some(true)
        {
            push_reason_once(
                reasons,
                NotCertifiedReasonCode::ArtifactSchema {
                    artifact_id: "perf_diag_unavailable".to_string(),
                },
            );
            return;
        }
        if perf_diag_bundle_path.exists() {
            push_reason_once(
                reasons,
                NotCertifiedReasonCode::ArtifactSchema {
                    artifact_id: "perf_diag_unavailable".to_string(),
                },
            );
        }
        return;
    }

    if perf_diag_unavailable_path.exists() {
        push_reason_once(
            reasons,
            NotCertifiedReasonCode::ArtifactSchema {
                artifact_id: "perf_diag_unavailable".to_string(),
            },
        );
        return;
    }

    // Perf evidence artifacts are an explicit declaration of a codegen-sensitive
    // micro-optimization claim and therefore require assembly reality-check
    // evidence regardless of tuning_report.performance_claims_enabled.
    if !perf_diag_path.exists() {
        push_reason_once(
            reasons,
            NotCertifiedReasonCode::ArtifactMissing {
                artifact_id: normalize_artifact_id("perf_diag.json"),
            },
        );
        return;
    }
    if !perf_diag_bundle_path.exists() {
        push_reason_once(
            reasons,
            NotCertifiedReasonCode::ArtifactMissing {
                artifact_id: normalize_artifact_id("perf_diag_bundle.tar.zst"),
            },
        );
        return;
    }

    let Some(perf_diag) = perf_diag else {
        return;
    };
    if !perf_cpu_evidence_included(&perf_diag, &perf_diag_bundle_path, reasons) {
        push_reason_once(reasons, NotCertifiedReasonCode::PerfCpuEvidenceMissing);
    }
}

