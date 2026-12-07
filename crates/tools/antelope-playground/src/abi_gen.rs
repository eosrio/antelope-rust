//! Antelope ABI (`eosio::abi/1.2`) synthesis, validation, and `rs_abieos` JSON <-> binary codec.
//!
//! Supports:
//! - Parsing `//@abi` doc-annotations directly from Rust / WAT / C++ contract source into
//!   canonical `eosio::abi/1.2` JSON:
//!   - `//@abi action inc(user:name, delta:uint64)`
//!   - `//@abi action sum(a:uint64, b:uint64) -> uint64`
//!   - `//@abi table counts i64 { owner:name, count:uint64 }`
//!   - `//@abi struct transfer_args { from:name, to:name, amount:uint64 }`
//!   - `//@abi type account_name = name`
//! - Validating and serializing ABI JSON into Antelope `setabi` binary blobs via pure-Rust
//!   `rs_abieos` (`Abieos` + `AbiHandle`).
//! - Encoding/decoding action payloads and table rows between JSON and binary/hex.

use std::collections::BTreeSet;
use std::str::FromStr;

use antelope_primitives::Name;
use rs_abieos::{AbiHandle, Abieos};
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::types::{CompileDiagnostic, DiagnosticLevel};

/// Canonical Antelope ABI version string emitted by [`synthesize_abi_from_source`].
pub const ABI_VERSION_1_2: &str = "eosio::abi/1.2";

/// Errors produced during `//@abi` annotation parsing, ABI validation, or `rs_abieos` conversion.
#[derive(Debug, Clone, Error, PartialEq, Eq)]
pub enum AbiError {
    /// Syntax error in a `//@abi` annotation comment.
    #[error("invalid //@abi annotation at line {line}: {message}")]
    AnnotationSyntax {
        line: u32,
        message: String,
        hint: Option<String>,
    },
    /// Invalid Antelope Base32 name in an action or table declaration.
    #[error("invalid Antelope name `{name}` at line {line}: {reason}")]
    InvalidName {
        line: u32,
        name: String,
        reason: String,
    },
    /// Supplied or synthesized ABI JSON failed syntax or `rs_abieos` schema validation.
    #[error("ABI validation failed: {message}")]
    Validation {
        message: String,
        hint: Option<String>,
    },
    /// `rs_abieos` failed to serialize JSON into binary.
    #[error("ABI json_to_bin failed for type `{type_name}`: {message}")]
    JsonToBin { type_name: String, message: String },
    /// `rs_abieos` failed to deserialize binary/hex into JSON.
    #[error("ABI bin_to_json failed for type `{type_name}`: {message}")]
    BinToJson { type_name: String, message: String },
    /// Invalid hex string passed to a binary decoding helper.
    #[error("invalid hex input: {0}")]
    InvalidHex(String),
}

impl AbiError {
    /// Converts this ABI error into a structured [`CompileDiagnostic`] with AI-actionable hints.
    pub fn to_diagnostic(&self) -> CompileDiagnostic {
        match self {
            Self::AnnotationSyntax {
                line,
                message,
                hint,
            } => CompileDiagnostic {
                level: DiagnosticLevel::Error,
                code: "ABI_ANNOTATION_SYNTAX".to_owned(),
                message: message.clone(),
                line: Some(*line),
                column: Some(1),
                hint: hint.clone().or_else(|| {
                    Some(
                        "Expected `//@abi action name(field:type, ...)` or `//@abi table name i64 { field:type, ... }`."
                            .to_owned(),
                    )
                }),
            },
            Self::InvalidName { line, name, reason } => CompileDiagnostic {
                level: DiagnosticLevel::Error,
                code: "ABI_INVALID_NAME".to_owned(),
                message: format!("invalid Antelope name `{name}`: {reason}"),
                line: Some(*line),
                column: Some(1),
                hint: Some(
                    "Antelope names must be 1..=12 chars of `a-z`, `1-5`, `.` (13th char `a-j` / `1-5` / `.`), with no trailing dot."
                        .to_owned(),
                ),
            },
            Self::Validation { message, hint } => CompileDiagnostic {
                level: DiagnosticLevel::Error,
                code: "ABI_VALIDATION_FAILED".to_owned(),
                message: message.clone(),
                line: None,
                column: None,
                hint: hint.clone().or_else(|| {
                    Some(
                        "Ensure ABI JSON uses `\"version\": \"eosio::abi/1.2\"` and all action/table types reference valid built-in or declared struct types."
                            .to_owned(),
                    )
                }),
            },
            Self::JsonToBin { type_name, message } => CompileDiagnostic {
                level: DiagnosticLevel::Error,
                code: "ABI_JSON_TO_BIN_FAILED".to_owned(),
                message: format!("failed encoding `{type_name}`: {message}"),
                line: None,
                column: None,
                hint: Some(
                    "Check that JSON keys and value formats match the ABI struct field definitions."
                        .to_owned(),
                ),
            },
            Self::BinToJson { type_name, message } => CompileDiagnostic {
                level: DiagnosticLevel::Error,
                code: "ABI_BIN_TO_JSON_FAILED".to_owned(),
                message: format!("failed decoding `{type_name}`: {message}"),
                line: None,
                column: None,
                hint: Some(
                    "Check that the binary payload matches the field layout of the ABI type."
                        .to_owned(),
                ),
            },
            Self::InvalidHex(msg) => CompileDiagnostic {
                level: DiagnosticLevel::Error,
                code: "ABI_INVALID_HEX".to_owned(),
                message: format!("invalid hex payload: {msg}"),
                line: None,
                column: None,
                hint: Some("Provide an even-length hexadecimal string (optional `0x` prefix).".to_owned()),
            },
        }
    }
}

/// Validated Antelope ABI JSON paired with its compiled binary `eosio::setabi` payload.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CompiledAbi {
    /// Canonical validated Antelope ABI JSON string (`eosio::abi/1.2` or compatible).
    pub abi_json: String,
    /// Binary-serialized ABI bytes ready for `eosio::setabi`.
    pub abi_binary: Vec<u8>,
}

/// Flexible binary payload input accepted by [`abi_bin_to_json`]: either raw bytes or hex string.
pub trait IntoAbiBytes {
    /// Converts `self` into raw binary bytes (hex-decoding strings with optional `0x` prefix).
    fn into_abi_bytes(self) -> Result<Vec<u8>, AbiError>;
}

impl IntoAbiBytes for &[u8] {
    fn into_abi_bytes(self) -> Result<Vec<u8>, AbiError> {
        Ok(self.to_vec())
    }
}

impl IntoAbiBytes for Vec<u8> {
    fn into_abi_bytes(self) -> Result<Vec<u8>, AbiError> {
        Ok(self)
    }
}

impl IntoAbiBytes for &Vec<u8> {
    fn into_abi_bytes(self) -> Result<Vec<u8>, AbiError> {
        Ok(self.clone())
    }
}

impl IntoAbiBytes for &str {
    fn into_abi_bytes(self) -> Result<Vec<u8>, AbiError> {
        let cleaned: String = self.chars().filter(|c| !c.is_ascii_whitespace()).collect();
        let trimmed = cleaned
            .strip_prefix("0x")
            .or_else(|| cleaned.strip_prefix("0X"))
            .unwrap_or(&cleaned);
        hex::decode(trimmed).map_err(|e| AbiError::InvalidHex(e.to_string()))
    }
}

impl IntoAbiBytes for &String {
    fn into_abi_bytes(self) -> Result<Vec<u8>, AbiError> {
        self.as_str().into_abi_bytes()
    }
}

impl IntoAbiBytes for String {
    fn into_abi_bytes(self) -> Result<Vec<u8>, AbiError> {
        self.as_str().into_abi_bytes()
    }
}

// ============================================================================
// Canonical `eosio::abi/1.2` JSON Model (for `//@abi` synthesis)
// ============================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
struct AbiTypeDefJson {
    new_type_name: String,
    #[serde(rename = "type")]
    target_type: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct AbiFieldJson {
    name: String,
    #[serde(rename = "type")]
    field_type: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct AbiStructJson {
    name: String,
    base: String,
    fields: Vec<AbiFieldJson>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct AbiActionJson {
    name: String,
    #[serde(rename = "type")]
    action_type: String,
    ricardian_contract: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct AbiTableJson {
    name: String,
    index_type: String,
    key_names: Vec<String>,
    key_types: Vec<String>,
    #[serde(rename = "type")]
    table_type: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct AbiActionResultJson {
    name: String,
    result_type: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct AbiDefJson {
    version: String,
    types: Vec<AbiTypeDefJson>,
    structs: Vec<AbiStructJson>,
    actions: Vec<AbiActionJson>,
    tables: Vec<AbiTableJson>,
    ricardian_clauses: Vec<serde_json::Value>,
    error_messages: Vec<serde_json::Value>,
    abi_extensions: Vec<serde_json::Value>,
    variants: Vec<serde_json::Value>,
    action_results: Vec<AbiActionResultJson>,
}

impl Default for AbiDefJson {
    fn default() -> Self {
        Self {
            version: ABI_VERSION_1_2.to_owned(),
            types: Vec::new(),
            structs: Vec::new(),
            actions: Vec::new(),
            tables: Vec::new(),
            ricardian_clauses: Vec::new(),
            error_messages: Vec::new(),
            abi_extensions: Vec::new(),
            variants: Vec::new(),
            action_results: Vec::new(),
        }
    }
}

/// Parses optional `//@abi` doc-annotations from contract source into canonical
/// `eosio::abi/1.2` JSON.
///
/// Supported directives (leading `//`, `///`, or `;;` for WAT comments are accepted):
/// - `//@abi action inc(user:name, delta:uint64)`
/// - `//@abi action sum(a:uint64, b:uint64) -> uint64`
/// - `//@abi action ping()` or `//@abi action ping`
/// - `//@abi table counts i64 { owner:name, count:uint64 }`
/// - `//@abi table counts { owner:name, count:uint64 }` (defaults `index_type` to `i64`)
/// - `//@abi table counts i64 count_row` (references a `//@abi struct count_row { ... }`)
/// - `//@abi struct count_row { owner:name, count:uint64 }`
/// - `//@abi struct derived : base { extra:uint32 }`
/// - `//@abi type user_id = uint64`
///
/// Returns `Ok(None)` when the source contains no `//@abi` directives.
pub fn synthesize_abi_from_source(source: &str) -> Result<Option<String>, AbiError> {
    let mut abi = AbiDefJson::default();
    let mut struct_names: BTreeSet<String> = BTreeSet::new();
    let mut action_names: BTreeSet<String> = BTreeSet::new();
    let mut table_names: BTreeSet<String> = BTreeSet::new();
    let mut found_any = false;

    for (idx, raw_line) in source.lines().enumerate() {
        let line_no = (idx + 1) as u32;
        let Some(directive) = extract_abi_directive(raw_line) else {
            continue;
        };
        found_any = true;

        let mut parts = directive.splitn(2, char::is_whitespace);
        let kind = parts.next().unwrap_or("").trim();
        let rest = parts.next().unwrap_or("").trim();

        match kind {
            "action" => parse_action_directive(
                line_no,
                rest,
                &mut abi,
                &mut struct_names,
                &mut action_names,
            )?,
            "table" => {
                parse_table_directive(line_no, rest, &mut abi, &mut struct_names, &mut table_names)?
            }
            "struct" => parse_struct_directive(line_no, rest, &mut abi, &mut struct_names)?,
            "type" => parse_type_directive(line_no, rest, &mut abi)?,
            other => {
                return Err(AbiError::AnnotationSyntax {
                    line: line_no,
                    message: format!("unknown //@abi directive `{other}`"),
                    hint: Some(
                        "Supported //@abi directives are `action`, `table`, `struct`, and `type`."
                            .to_owned(),
                    ),
                });
            }
        }
    }

    if !found_any {
        return Ok(None);
    }

    let json = serde_json::to_string_pretty(&abi).map_err(|e| AbiError::Validation {
        message: format!("failed serializing synthesized ABI JSON: {e}"),
        hint: None,
    })?;
    Ok(Some(json))
}

fn extract_abi_directive(raw_line: &str) -> Option<&str> {
    let trimmed = raw_line.trim();
    let after_comment = trimmed
        .strip_prefix("///")
        .or_else(|| trimmed.strip_prefix("//"))
        .or_else(|| trimmed.strip_prefix(";;"))?;
    let after_ws = after_comment.trim_start();
    let body = after_ws.strip_prefix("@abi")?;
    // Ensure `@abi` is followed by whitespace (not `@abigen` etc.).
    if body.is_empty() || !body.starts_with(char::is_whitespace) {
        return None;
    }
    Some(body.trim())
}

fn validate_antelope_name(line: u32, raw: &str) -> Result<(), AbiError> {
    if raw.is_empty() {
        return Err(AbiError::InvalidName {
            line,
            name: raw.to_owned(),
            reason: "name cannot be empty".to_owned(),
        });
    }
    Name::from_str(raw).map_err(|e| AbiError::InvalidName {
        line,
        name: raw.to_owned(),
        reason: e.to_string(),
    })?;
    Ok(())
}

fn validate_identifier(line: u32, raw: &str, label: &str) -> Result<(), AbiError> {
    if raw.is_empty()
        || !raw
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'.')
    {
        return Err(AbiError::AnnotationSyntax {
            line,
            message: format!("invalid {label} `{raw}`"),
            hint: Some(format!(
                "{label} must be non-empty ASCII alphanumeric, `_`, or `.`."
            )),
        });
    }
    Ok(())
}

fn validate_abi_type_name(line: u32, raw: &str) -> Result<(), AbiError> {
    if raw.is_empty() || raw.chars().any(char::is_whitespace) {
        return Err(AbiError::AnnotationSyntax {
            line,
            message: format!("invalid ABI type `{raw}`"),
            hint: Some(
                "Use valid Antelope ABI types such as `name`, `uint64`, `int64`, `string`, `asset`, `checksum256`, `uint8[]`, or a declared struct name."
                    .to_owned(),
            ),
        });
    }
    Ok(())
}

fn parse_field_list(line: u32, inner: &str) -> Result<Vec<AbiFieldJson>, AbiError> {
    let trimmed = inner.trim();
    if trimmed.is_empty() {
        return Ok(Vec::new());
    }
    let mut fields = Vec::new();
    let mut seen = BTreeSet::new();
    for entry in trimmed.split(',') {
        let entry = entry.trim();
        if entry.is_empty() {
            continue;
        }
        let Some((fname, ftype)) = entry.split_once(':') else {
            return Err(AbiError::AnnotationSyntax {
                line,
                message: format!("malformed field `{entry}`; expected `name:type`"),
                hint: Some(
                    "Separate field names and Antelope ABI types with `:`, e.g. `user:name, delta:uint64`."
                        .to_owned(),
                ),
            });
        };
        let fname = fname.trim();
        let ftype = ftype.trim();
        validate_identifier(line, fname, "field name")?;
        validate_abi_type_name(line, ftype)?;
        if !seen.insert(fname.to_owned()) {
            return Err(AbiError::AnnotationSyntax {
                line,
                message: format!("duplicate field `{fname}`"),
                hint: Some("Each field in a struct or action must have a unique name.".to_owned()),
            });
        }
        fields.push(AbiFieldJson {
            name: fname.to_owned(),
            field_type: ftype.to_owned(),
        });
    }
    Ok(fields)
}

fn parse_action_directive(
    line: u32,
    rest: &str,
    abi: &mut AbiDefJson,
    struct_names: &mut BTreeSet<String>,
    action_names: &mut BTreeSet<String>,
) -> Result<(), AbiError> {
    if rest.is_empty() {
        return Err(AbiError::AnnotationSyntax {
            line,
            message: "missing action declaration after `//@abi action`".to_owned(),
            hint: Some("Example: `//@abi action inc(user:name, delta:uint64)`".to_owned()),
        });
    }

    // Split optional `-> <result_type>` suffix first.
    let (sig_part, return_type) = match rest.split_once("->") {
        Some((left, right)) => {
            let ret = right.trim();
            validate_abi_type_name(line, ret)?;
            (left.trim(), Some(ret.to_owned()))
        }
        None => (rest.trim(), None),
    };

    let (action_name, fields) = if let Some(open_idx) = sig_part.find('(') {
        let Some(close_idx) = sig_part.rfind(')') else {
            return Err(AbiError::AnnotationSyntax {
                line,
                message: format!("unclosed `(` in action `{sig_part}`"),
                hint: Some("Example: `//@abi action inc(user:name, delta:uint64)`".to_owned()),
            });
        };
        if close_idx < open_idx || !sig_part[close_idx + 1..].trim().is_empty() {
            return Err(AbiError::AnnotationSyntax {
                line,
                message: format!("unexpected trailing tokens in action `{sig_part}`"),
                hint: Some(
                    "Use `//@abi action name(a:type, b:type)` or `... -> return_type`.".to_owned(),
                ),
            });
        }
        let name = sig_part[..open_idx].trim();
        let params = &sig_part[open_idx + 1..close_idx];
        (name, parse_field_list(line, params)?)
    } else {
        (sig_part, Vec::new())
    };

    validate_antelope_name(line, action_name)?;
    if !action_names.insert(action_name.to_owned()) {
        return Err(AbiError::AnnotationSyntax {
            line,
            message: format!("duplicate //@abi action `{action_name}`"),
            hint: Some("Declare each action name at most once.".to_owned()),
        });
    }

    let struct_name = allocate_unique_struct_name(action_name, "_args", struct_names);
    abi.structs.push(AbiStructJson {
        name: struct_name.clone(),
        base: String::new(),
        fields,
    });
    abi.actions.push(AbiActionJson {
        name: action_name.to_owned(),
        action_type: struct_name,
        ricardian_contract: String::new(),
    });
    if let Some(ret_ty) = return_type {
        abi.action_results.push(AbiActionResultJson {
            name: action_name.to_owned(),
            result_type: ret_ty,
        });
    }
    Ok(())
}

fn parse_table_directive(
    line: u32,
    rest: &str,
    abi: &mut AbiDefJson,
    struct_names: &mut BTreeSet<String>,
    table_names: &mut BTreeSet<String>,
) -> Result<(), AbiError> {
    if rest.is_empty() {
        return Err(AbiError::AnnotationSyntax {
            line,
            message: "missing table declaration after `//@abi table`".to_owned(),
            hint: Some(
                "Example: `//@abi table counts i64 { owner:name, count:uint64 }`".to_owned(),
            ),
        });
    }

    if let Some(open_brace) = rest.find('{') {
        let Some(close_brace) = rest.rfind('}') else {
            return Err(AbiError::AnnotationSyntax {
                line,
                message: format!("unclosed `{{` in table `{rest}`"),
                hint: Some(
                    "Example: `//@abi table counts i64 { owner:name, count:uint64 }`".to_owned(),
                ),
            });
        };
        if close_brace < open_brace || !rest[close_brace + 1..].trim().is_empty() {
            return Err(AbiError::AnnotationSyntax {
                line,
                message: format!("unexpected trailing tokens after `}}` in table `{rest}`"),
                hint: None,
            });
        }
        let header_tokens: Vec<&str> = rest[..open_brace].split_whitespace().collect();
        let (table_name, index_type) = match header_tokens.as_slice() {
            [name] => (*name, "i64"),
            [name, idx_ty] => (*name, *idx_ty),
            _ => {
                return Err(AbiError::AnnotationSyntax {
                    line,
                    message: format!(
                        "invalid table header `{}` before `{{`",
                        rest[..open_brace].trim()
                    ),
                    hint: Some(
                        "Expected `//@abi table <name> [i64] { field:type, ... }`.".to_owned(),
                    ),
                });
            }
        };
        validate_antelope_name(line, table_name)?;
        validate_table_index_type(line, index_type)?;
        if !table_names.insert(table_name.to_owned()) {
            return Err(AbiError::AnnotationSyntax {
                line,
                message: format!("duplicate //@abi table `{table_name}`"),
                hint: Some("Declare each table name at most once.".to_owned()),
            });
        }

        let fields = parse_field_list(line, &rest[open_brace + 1..close_brace])?;
        if fields.is_empty() {
            return Err(AbiError::AnnotationSyntax {
                line,
                message: format!("table `{table_name}` row struct must declare at least one field"),
                hint: Some(
                    "Include at least the primary key field, e.g. `{ owner:name, count:uint64 }`."
                        .to_owned(),
                ),
            });
        }

        let row_struct_name =
            allocate_unique_struct_name(&format!("{table_name}_row"), "_t", struct_names);
        abi.structs.push(AbiStructJson {
            name: row_struct_name.clone(),
            base: String::new(),
            fields,
        });
        abi.tables.push(AbiTableJson {
            name: table_name.to_owned(),
            index_type: index_type.to_owned(),
            key_names: Vec::new(),
            key_types: Vec::new(),
            table_type: row_struct_name,
        });
        Ok(())
    } else {
        // Reference form: `//@abi table <name> <index_type> <struct_type>`
        let tokens: Vec<&str> = rest.split_whitespace().collect();
        let (table_name, index_type, row_type) = match tokens.as_slice() {
            [name, idx_ty, ty] => (*name, *idx_ty, *ty),
            _ => {
                return Err(AbiError::AnnotationSyntax {
                    line,
                    message: format!("invalid table directive `{rest}`"),
                    hint: Some(
                        "Expected `//@abi table <name> i64 { field:type, ... }` or `//@abi table <name> i64 <struct_type>`."
                            .to_owned(),
                    ),
                });
            }
        };
        validate_antelope_name(line, table_name)?;
        validate_table_index_type(line, index_type)?;
        validate_abi_type_name(line, row_type)?;
        if !table_names.insert(table_name.to_owned()) {
            return Err(AbiError::AnnotationSyntax {
                line,
                message: format!("duplicate //@abi table `{table_name}`"),
                hint: None,
            });
        }
        abi.tables.push(AbiTableJson {
            name: table_name.to_owned(),
            index_type: index_type.to_owned(),
            key_names: Vec::new(),
            key_types: Vec::new(),
            table_type: row_type.to_owned(),
        });
        Ok(())
    }
}

fn validate_table_index_type(line: u32, index_type: &str) -> Result<(), AbiError> {
    if index_type != "i64" {
        return Err(AbiError::AnnotationSyntax {
            line,
            message: format!("unsupported table primary index_type `{index_type}`"),
            hint: Some("Antelope multi-index primary tables use `i64` as `index_type`.".to_owned()),
        });
    }
    Ok(())
}

fn parse_struct_directive(
    line: u32,
    rest: &str,
    abi: &mut AbiDefJson,
    struct_names: &mut BTreeSet<String>,
) -> Result<(), AbiError> {
    let Some(open_brace) = rest.find('{') else {
        return Err(AbiError::AnnotationSyntax {
            line,
            message: format!("missing `{{ ... }}` body in struct `{rest}`"),
            hint: Some(
                "Example: `//@abi struct account_row { owner:name, balance:uint64 }`".to_owned(),
            ),
        });
    };
    let Some(close_brace) = rest.rfind('}') else {
        return Err(AbiError::AnnotationSyntax {
            line,
            message: format!("unclosed `{{` in struct `{rest}`"),
            hint: None,
        });
    };
    if close_brace < open_brace || !rest[close_brace + 1..].trim().is_empty() {
        return Err(AbiError::AnnotationSyntax {
            line,
            message: format!("unexpected trailing tokens after `}}` in struct `{rest}`"),
            hint: None,
        });
    }

    let header = rest[..open_brace].trim();
    let (name, base) = match header.split_once(':') {
        Some((n, b)) => {
            let n = n.trim();
            let b = b.trim();
            validate_identifier(line, n, "struct name")?;
            validate_identifier(line, b, "base struct name")?;
            (n, b)
        }
        None => {
            validate_identifier(line, header, "struct name")?;
            (header, "")
        }
    };

    if !struct_names.insert(name.to_owned()) {
        return Err(AbiError::AnnotationSyntax {
            line,
            message: format!("duplicate //@abi struct `{name}`"),
            hint: None,
        });
    }
    let fields = parse_field_list(line, &rest[open_brace + 1..close_brace])?;
    abi.structs.push(AbiStructJson {
        name: name.to_owned(),
        base: base.to_owned(),
        fields,
    });
    Ok(())
}

fn parse_type_directive(line: u32, rest: &str, abi: &mut AbiDefJson) -> Result<(), AbiError> {
    let Some((new_name, target)) = rest.split_once('=') else {
        return Err(AbiError::AnnotationSyntax {
            line,
            message: format!("malformed //@abi type `{rest}`; expected `<new_type> = <type>`"),
            hint: Some("Example: `//@abi type user_id = uint64`".to_owned()),
        });
    };
    let new_name = new_name.trim();
    let target = target.trim();
    validate_identifier(line, new_name, "type alias name")?;
    validate_abi_type_name(line, target)?;
    abi.types.push(AbiTypeDefJson {
        new_type_name: new_name.to_owned(),
        target_type: target.to_owned(),
    });
    Ok(())
}

fn allocate_unique_struct_name(
    preferred: &str,
    suffix: &str,
    used: &mut BTreeSet<String>,
) -> String {
    if used.insert(preferred.to_owned()) {
        return preferred.to_owned();
    }
    let mut candidate = format!("{preferred}{suffix}");
    let mut counter = 2u32;
    while !used.insert(candidate.clone()) {
        candidate = format!("{preferred}{suffix}{counter}");
        counter += 1;
    }
    candidate
}

// ============================================================================
// Validation & `rs_abieos` JSON <-> Binary Codec API
// ============================================================================

/// Validates an Antelope ABI JSON string via `rs_abieos` (`AbiHandle::from_json`) and
/// compiles it to binary ABI bytes via `Abieos::abi_json_to_bin` (ready for `eosio::setabi`).
pub fn compile_abi_json(abi_json: &str) -> Result<CompiledAbi, AbiError> {
    // 1. Validate JSON syntax first for clear diagnostics.
    serde_json::from_str::<serde_json::Value>(abi_json).map_err(|e| AbiError::Validation {
        message: format!("invalid JSON syntax in ABI: {e}"),
        hint: Some("Verify JSON braces, quotes, and commas in the ABI document.".to_owned()),
    })?;

    // 2. Validate full Antelope ABI schema & type graph via `rs_abieos::AbiHandle`.
    AbiHandle::from_json(abi_json).map_err(|e| AbiError::Validation {
        message: format!("rs_abieos ABI schema validation failed: {e}"),
        hint: None,
    })?;

    // 3. Serialize JSON ABI -> binary ABI blob ready for `eosio::setabi`.
    let abieos = Abieos::new();
    let abi_binary = abieos
        .abi_json_to_bin(abi_json)
        .map_err(|e| AbiError::Validation {
            message: format!("rs_abieos abi_json_to_bin failed: {e}"),
            hint: None,
        })?;

    // 4. Verify the compiled binary ABI reloads cleanly.
    AbiHandle::from_bin(&abi_binary).map_err(|e| AbiError::Validation {
        message: format!("compiled ABI binary round-trip verification failed: {e}"),
        hint: None,
    })?;

    Ok(CompiledAbi {
        abi_json: abi_json.to_owned(),
        abi_binary,
    })
}

/// Resolves the contract ABI from either an explicit `abi_json` override or `//@abi`
/// annotations in `source`, validates it, and compiles it to binary ABI bytes.
pub fn synthesize_and_compile_abi(
    source: &str,
    explicit_abi_json: Option<&str>,
) -> Result<Option<CompiledAbi>, AbiError> {
    let candidate_json = match explicit_abi_json {
        Some(explicit) if !explicit.trim().is_empty() => Some(explicit.to_owned()),
        _ => synthesize_abi_from_source(source)?,
    };

    match candidate_json {
        Some(json) => Ok(Some(compile_abi_json(&json)?)),
        None => Ok(None),
    }
}

/// Decodes a compiled binary ABI blob back into its JSON representation via `rs_abieos`.
pub fn abi_bin_to_json_def(abi_binary: &[u8]) -> Result<String, AbiError> {
    let abieos = Abieos::new();
    abieos
        .abi_bin_to_json(abi_binary)
        .map_err(|e| AbiError::Validation {
            message: format!("rs_abieos abi_bin_to_json failed: {e}"),
            hint: None,
        })
}

/// Resolves `type_name` against `handle`: prefers an exact struct/built-in type name,
/// falling back to action or table name lookup when `type_name` names an action or table
/// whose struct type differs (e.g. table `"counts"` -> struct `"counts_row"`).
fn resolve_abi_type_name(handle: &AbiHandle, type_name: &str) -> Option<String> {
    if let Ok(nm) = Name::from_str(type_name) {
        if let Some(action_ty) = handle.type_for_action(nm.as_u64()) {
            return Some(action_ty.to_owned());
        }
        if let Some(table_ty) = handle.type_for_table(nm.as_u64()) {
            return Some(table_ty.to_owned());
        }
    }
    handle.type_for_table_name(type_name).map(str::to_owned)
}

/// Encodes a JSON value string (`json_str`) into Antelope binary bytes using `abi_json`
/// and `type_name` via `rs_abieos`.
///
/// `type_name` may be any declared ABI struct/type name, built-in Antelope type, or
/// action/table name declared in `abi_json`.
pub fn abi_json_to_bin(
    abi_json: &str,
    type_name: &str,
    json_str: &str,
) -> Result<Vec<u8>, AbiError> {
    let mut handle = AbiHandle::from_json(abi_json).map_err(|e| AbiError::Validation {
        message: format!("failed loading ABI JSON: {e}"),
        hint: None,
    })?;

    match handle.json_to_bin(type_name, json_str) {
        Ok(bytes) => Ok(bytes),
        Err(first_err) => {
            if let Some(resolved) = resolve_abi_type_name(&handle, type_name)
                && resolved != type_name
            {
                return handle
                    .json_to_bin(&resolved, json_str)
                    .map_err(|e| AbiError::JsonToBin {
                        type_name: type_name.to_owned(),
                        message: e.to_string(),
                    });
            }
            Err(AbiError::JsonToBin {
                type_name: type_name.to_owned(),
                message: first_err.to_string(),
            })
        }
    }
}

/// Decodes Antelope binary bytes (or a hex string via [`IntoAbiBytes`]) into a JSON string
/// using `abi_json` and `type_name` via `rs_abieos`.
///
/// `type_name` may be any declared ABI struct/type name, built-in Antelope type, or
/// action/table name declared in `abi_json`.
pub fn abi_bin_to_json<B: IntoAbiBytes>(
    abi_json: &str,
    type_name: &str,
    hex_or_bytes: B,
) -> Result<String, AbiError> {
    let bytes = hex_or_bytes.into_abi_bytes()?;
    let mut handle = AbiHandle::from_json(abi_json).map_err(|e| AbiError::Validation {
        message: format!("failed loading ABI JSON: {e}"),
        hint: None,
    })?;

    match handle.bin_to_json(type_name, &bytes) {
        Ok(json) => Ok(json),
        Err(first_err) => {
            if let Some(resolved) = resolve_abi_type_name(&handle, type_name)
                && resolved != type_name
            {
                return handle
                    .bin_to_json(&resolved, &bytes)
                    .map_err(|e| AbiError::BinToJson {
                        type_name: type_name.to_owned(),
                        message: e.to_string(),
                    });
            }
            Err(AbiError::BinToJson {
                type_name: type_name.to_owned(),
                message: first_err.to_string(),
            })
        }
    }
}
