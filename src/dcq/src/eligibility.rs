//! Eligibility and header-only validation helpers.

use std::collections::BTreeMap;

use serde_json::Value;

use crate::constants::DCQ_U64_UNDEF;
use crate::error::{DcqError, Result};

/// Header-only eligibility rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HeaderOnlyEligibility {
    /// Whether payload parsing is forbidden.
    pub header_only: bool,
}

/// One pinned eligibility rule.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EligibilityRule {
    /// Surface identifier from the pinned eligibility table.
    pub surface: String,
    /// DBN rtype.
    pub rtype: u16,
    /// Whether eligibility is header-sufficient.
    pub header_sufficient: bool,
    /// Whether `ts_event` is mandatory for replay eligibility.
    pub ts_event_required: bool,
    /// Whether payload parsing is allowed in bounded diagnostic workers.
    pub payload_parsing_allowed: bool,
}

/// Parsed, pinned eligibility table loaded from static JSON configuration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EligibilityTable {
    rules: BTreeMap<(String, u16), EligibilityRule>,
}

impl EligibilityTable {
    /// Parse and validate an eligibility table from static JSON.
    ///
    /// Required top-level fields:
    /// - `table_version` (string)
    /// - `rules` (array)
    ///
    /// Each rule must contain:
    /// - `surface` (string, non-empty ASCII)
    /// - `rtype` (u16)
    /// - `header_sufficient` (bool)
    /// - `ts_event_required` (bool)
    /// - `payload_parsing_allowed` (bool)
    pub fn from_static_json(value: &Value) -> Result<Self> {
        let object = value.as_object().ok_or(DcqError::InvalidFormat(
            "eligibility_table",
            "top-level must be an object",
        ))?;
        let table_version =
            object
                .get("table_version")
                .and_then(Value::as_str)
                .ok_or(DcqError::InvalidFormat(
                    "eligibility_table.table_version",
                    "must be a string",
                ))?;
        if table_version.is_empty() {
            return Err(DcqError::Empty("eligibility_table.table_version"));
        }
        let rules =
            object
                .get("rules")
                .and_then(Value::as_array)
                .ok_or(DcqError::InvalidFormat(
                    "eligibility_table.rules",
                    "must be an array",
                ))?;
        if rules.is_empty() {
            return Err(DcqError::InvalidFormat(
                "eligibility_table.rules",
                "must contain at least one rule",
            ));
        }

        let mut parsed = BTreeMap::<(String, u16), EligibilityRule>::new();
        for rule in rules {
            let rule_obj = rule.as_object().ok_or(DcqError::InvalidFormat(
                "eligibility_table.rules[]",
                "rule entry must be an object",
            ))?;
            let surface =
                rule_obj
                    .get("surface")
                    .and_then(Value::as_str)
                    .ok_or(DcqError::InvalidFormat(
                        "eligibility_table.rules[].surface",
                        "must be a string",
                    ))?;
            if surface.is_empty() {
                return Err(DcqError::Empty("eligibility_table.rules[].surface"));
            }
            if !surface.is_ascii() {
                return Err(DcqError::NonAscii("eligibility_table.rules[].surface"));
            }

            let rtype_u64 =
                rule_obj
                    .get("rtype")
                    .and_then(Value::as_u64)
                    .ok_or(DcqError::InvalidFormat(
                        "eligibility_table.rules[].rtype",
                        "must be an unsigned integer",
                    ))?;
            let rtype = u16::try_from(rtype_u64).map_err(|_| {
                DcqError::InvalidFormat("eligibility_table.rules[].rtype", "must fit in u16")
            })?;
            let header_sufficient = rule_obj
                .get("header_sufficient")
                .and_then(Value::as_bool)
                .ok_or(DcqError::InvalidFormat(
                    "eligibility_table.rules[].header_sufficient",
                    "must be a bool",
                ))?;
            let ts_event_required = rule_obj
                .get("ts_event_required")
                .and_then(Value::as_bool)
                .ok_or(DcqError::InvalidFormat(
                    "eligibility_table.rules[].ts_event_required",
                    "must be a bool",
                ))?;
            let payload_parsing_allowed = rule_obj
                .get("payload_parsing_allowed")
                .and_then(Value::as_bool)
                .ok_or(DcqError::InvalidFormat(
                    "eligibility_table.rules[].payload_parsing_allowed",
                    "must be a bool",
                ))?;

            if header_sufficient && payload_parsing_allowed {
                return Err(DcqError::FailClosed(
                    "header-sufficient eligibility rule cannot allow payload parsing",
                ));
            }

            let rule = EligibilityRule {
                surface: surface.to_string(),
                rtype,
                header_sufficient,
                ts_event_required,
                payload_parsing_allowed,
            };
            let key = (rule.surface.clone(), rule.rtype);
            if parsed.insert(key, rule).is_some() {
                return Err(DcqError::FailClosed(
                    "duplicate eligibility rule for (surface, rtype)",
                ));
            }
        }

        Ok(Self { rules: parsed })
    }

    /// Resolve one rule by `(surface, rtype)`.
    pub fn rule(&self, surface: &str, rtype: u16) -> Result<&EligibilityRule> {
        self.rules
            .get(&(surface.to_string(), rtype))
            .ok_or(DcqError::FailClosed(
                "eligibility rule missing for (surface, rtype)",
            ))
    }

    /// Rule count in the pinned table.
    pub fn len(&self) -> usize {
        self.rules.len()
    }

    /// Whether the parsed table is empty.
    pub fn is_empty(&self) -> bool {
        self.rules.is_empty()
    }
}

/// Eligibility verdict for one record.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EligibilityVerdict {
    /// Record may proceed toward replay eligibility flow.
    ReplayEligible,
    /// Record must be quarantined.
    Quarantine,
}

/// Validate that the eligibility source is static JSON and not dynamically mutable.
pub fn validate_static_eligibility_table_policy(
    loaded_from_static_json: bool,
    dynamic_updates_enabled: bool,
    runtime_version_pinning_enabled: bool,
) -> Result<()> {
    if !loaded_from_static_json {
        return Err(DcqError::FailClosed(
            "eligibility table must be loaded from static JSON configuration",
        ));
    }
    if dynamic_updates_enabled {
        return Err(DcqError::FailClosed(
            "dynamic eligibility-table updates are forbidden",
        ));
    }
    if runtime_version_pinning_enabled {
        return Err(DcqError::FailClosed(
            "runtime eligibility version pinning is forbidden",
        ));
    }
    Ok(())
}

/// Enforce header-only fast path behavior.
pub fn enforce_header_only_fast_path(
    eligibility: HeaderOnlyEligibility,
    payload_parsing_invoked: bool,
) -> Result<()> {
    if eligibility.header_only && payload_parsing_invoked {
        return Err(DcqError::HardStop(
            "payload parsing is forbidden for header-only eligibility",
        ));
    }
    Ok(())
}

/// Enforce hot-path payload parsing policy using a resolved eligibility rule.
pub fn enforce_eligibility_hot_path_policy(
    rule: &EligibilityRule,
    payload_parsing_invoked: bool,
    on_hot_path: bool,
) -> Result<()> {
    if payload_parsing_invoked && on_hot_path {
        return Err(DcqError::HardStop(
            "payload parsing on eligibility hot path is forbidden",
        ));
    }
    if payload_parsing_invoked && !rule.payload_parsing_allowed {
        return Err(DcqError::HardStop(
            "payload parsing invoked for non-whitelisted eligibility rule",
        ));
    }
    if payload_parsing_invoked && rule.header_sufficient {
        return Err(DcqError::HardStop(
            "payload parsing is forbidden for header-sufficient eligibility rule",
        ));
    }
    Ok(())
}

/// Resolve header-only policy for one `(surface, rtype)` pair.
pub fn resolve_header_only_eligibility(
    table: &EligibilityTable,
    surface: &str,
    rtype: u16,
) -> Result<HeaderOnlyEligibility> {
    let rule = table.rule(surface, rtype)?;
    Ok(HeaderOnlyEligibility {
        header_only: rule.header_sufficient,
    })
}

/// Evaluate mandatory `ts_event` rule for replay eligibility.
pub fn evaluate_ts_event_eligibility(rule: &EligibilityRule, ts_event: u64) -> EligibilityVerdict {
    if rule.ts_event_required && ts_event == DCQ_U64_UNDEF {
        EligibilityVerdict::Quarantine
    } else {
        EligibilityVerdict::ReplayEligible
    }
}
