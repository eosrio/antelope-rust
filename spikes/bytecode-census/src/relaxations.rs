//! Byte-level scanner and MVP normalizer for Antelope `eos-vm` parser relaxations.
//!
//! Post-`CONFIGURABLE_WASM_LIMITS2` (`spring/libraries/chain/webassembly/runtimes/eos-vm.cpp:58-121`),
//! `setcode` disables all four parser relaxations, whereas execution (`apply_options`) keeps three
//! enabled so historical pre-upgrade contracts keep executing:
//!
//! 1. `allow_u32_limits_flags` (`true` in `apply_options`): `limits.flags` in Import/Table/Memory
//!    sections encoded as a multi-byte LEB128 `u32` or a value `> 1` (e.g. Spring's
//!    `varuint_memory_flags` test fixture uses `0x80 0x02` -> 256).
//! 2. `allow_invalid_empty_local_set` (`true` in `apply_options`): a local declaration entry with
//!    `count == 0` paired with a non-MVP `valtype` byte.
//! 3. `allow_zero_blocktype` (`true` in `apply_options`): `block`/`loop`/`if` using `0x00` instead
//!    of `0x40` for an empty block type.
//! 4. `allow_code_after_function_end` (`false` in `apply_options`, `true` in legacy pre-CWL2
//!    `setcode_options`): trailing bytes inside a function body after its closing `end` (`0x0B`).

/// Per-module detection results from byte-level inspection of WASM sections.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct RelaxationScan {
    /// Any `limits.flags` in Import/Table/Memory used multi-byte LEB128 or a value `> 1`.
    pub allow_u32_limits_flags: bool,
    /// Any function local decl had `count == 0` with an invalid MVP `valtype`.
    pub allow_invalid_empty_local_set: bool,
    /// Any `block`/`loop`/`if` encoded an empty blocktype as `0x00`.
    pub allow_zero_blocktype: bool,
    /// Any function body contained trailing bytes after its top-level closing `end` (`0x0B`).
    pub allow_code_after_function_end: bool,
    /// True if raw byte scanning stopped early due to malformed framing or an unrecognized post-MVP opcode.
    pub incomplete_raw_scan: bool,
    /// If any of the 4 relaxations were triggered and normalization succeeded, contains the
    /// strict-MVP-normalized WASM module bytes so `wasmparser` can still inspect every opcode.
    pub normalized_wasm: Option<Vec<u8>>,
}

impl RelaxationScan {
    /// Returns `true` if any of the 3 execution-time (`apply_options`) relaxations were detected.
    #[must_use]
    pub const fn any_execution_relaxation(&self) -> bool {
        self.allow_u32_limits_flags
            || self.allow_invalid_empty_local_set
            || self.allow_zero_blocktype
    }

    /// Returns `true` if any of the 4 relaxations (including trailing code) were detected.
    #[must_use]
    pub const fn any_relaxation(&self) -> bool {
        self.any_execution_relaxation() || self.allow_code_after_function_end
    }
}

#[inline]
const fn is_mvp_valtype(b: u8) -> bool {
    matches!(b, 0x7C..=0x7F)
}

/// Reads an unsigned LEB128 `u32`, returning `(value, bytes_consumed)`.
fn read_varu32(bytes: &[u8], pos: &mut usize) -> Option<(u32, usize)> {
    let start = *pos;
    let mut result: u32 = 0;
    let mut shift: u32 = 0;
    for _ in 0..5 {
        let byte = *bytes.get(*pos)?;
        *pos += 1;
        let low = u32::from(byte & 0x7F);
        if shift == 28 && (byte & 0xF0) != 0 {
            return None;
        }
        result |= low << shift;
        if (byte & 0x80) == 0 {
            return Some((result, *pos - start));
        }
        shift += 7;
    }
    None
}

/// Skips a signed LEB128 of up to `max_bytes` bytes (5 for `i32`/`s33`, 10 for `i64`).
fn skip_vars(bytes: &[u8], pos: &mut usize, max_bytes: usize) -> Option<usize> {
    let start = *pos;
    for _ in 0..max_bytes {
        let byte = *bytes.get(*pos)?;
        *pos += 1;
        if (byte & 0x80) == 0 {
            return Some(*pos - start);
        }
    }
    None
}

fn write_varu32(out: &mut Vec<u8>, mut value: u32) {
    loop {
        let mut byte = (value & 0x7F) as u8;
        value >>= 7;
        if value != 0 {
            byte |= 0x80;
        }
        out.push(byte);
        if value == 0 {
            break;
        }
    }
}

fn copy_varu32(bytes: &[u8], pos: &mut usize, out: &mut Vec<u8>) -> Option<u32> {
    let start = *pos;
    let (val, _) = read_varu32(bytes, pos)?;
    out.extend_from_slice(&bytes[start..*pos]);
    Some(val)
}

fn scan_and_rewrite_limits(
    bytes: &[u8],
    pos: &mut usize,
    out: &mut Vec<u8>,
    scan: &mut RelaxationScan,
) -> Option<()> {
    let flags_start = *pos;
    let (flags_val, flags_len) = read_varu32(bytes, pos)?;
    if flags_len > 1 || flags_val > 1 {
        scan.allow_u32_limits_flags = true;
        out.push((flags_val & 1) as u8);
    } else {
        out.extend_from_slice(&bytes[flags_start..*pos]);
    }
    // Initial limit (min)
    copy_varu32(bytes, pos, out)?;
    // Optional maximum limit when bit 0 is set
    if (flags_val & 1) != 0 {
        copy_varu32(bytes, pos, out)?;
    }
    Some(())
}

fn rewrite_import_section(payload: &[u8], scan: &mut RelaxationScan) -> Option<Vec<u8>> {
    let mut pos = 0usize;
    let mut out = Vec::with_capacity(payload.len());
    let count = copy_varu32(payload, &mut pos, &mut out)?;
    for _ in 0..count {
        // module string
        let mod_len = copy_varu32(payload, &mut pos, &mut out)? as usize;
        let mod_end = pos.checked_add(mod_len)?;
        out.extend_from_slice(payload.get(pos..mod_end)?);
        pos = mod_end;
        // field string
        let field_len = copy_varu32(payload, &mut pos, &mut out)? as usize;
        let field_end = pos.checked_add(field_len)?;
        out.extend_from_slice(payload.get(pos..field_end)?);
        pos = field_end;
        // import kind
        let kind = *payload.get(pos)?;
        pos += 1;
        out.push(kind);
        match kind {
            0x00 => {
                // Function type index
                copy_varu32(payload, &mut pos, &mut out)?;
            }
            0x01 => {
                // Table: elemtype + limits
                let elemtype = *payload.get(pos)?;
                pos += 1;
                out.push(elemtype);
                scan_and_rewrite_limits(payload, &mut pos, &mut out, scan)?;
            }
            0x02 => {
                // Memory: limits
                scan_and_rewrite_limits(payload, &mut pos, &mut out, scan)?;
            }
            0x03 => {
                // Global: valtype + mutability
                let valtype = *payload.get(pos)?;
                let mutability = *payload.get(pos + 1)?;
                pos += 2;
                out.push(valtype);
                out.push(mutability);
            }
            _ => return None,
        }
    }
    if pos != payload.len() {
        return None;
    }
    Some(out)
}

fn rewrite_table_section(payload: &[u8], scan: &mut RelaxationScan) -> Option<Vec<u8>> {
    let mut pos = 0usize;
    let mut out = Vec::with_capacity(payload.len());
    let count = copy_varu32(payload, &mut pos, &mut out)?;
    for _ in 0..count {
        let elemtype = *payload.get(pos)?;
        pos += 1;
        out.push(elemtype);
        scan_and_rewrite_limits(payload, &mut pos, &mut out, scan)?;
    }
    if pos != payload.len() {
        return None;
    }
    Some(out)
}

fn rewrite_memory_section(payload: &[u8], scan: &mut RelaxationScan) -> Option<Vec<u8>> {
    let mut pos = 0usize;
    let mut out = Vec::with_capacity(payload.len());
    let count = copy_varu32(payload, &mut pos, &mut out)?;
    for _ in 0..count {
        scan_and_rewrite_limits(payload, &mut pos, &mut out, scan)?;
    }
    if pos != payload.len() {
        return None;
    }
    Some(out)
}

fn rewrite_code_body(body: &[u8], scan: &mut RelaxationScan) -> Option<Vec<u8>> {
    let mut pos = 0usize;
    let (local_decl_count, _) = read_varu32(body, &mut pos)?;

    let mut kept_locals: Vec<(u32, u8)> = Vec::with_capacity(local_decl_count.min(4096) as usize);
    for _ in 0..local_decl_count {
        let (n, _) = read_varu32(body, &mut pos)?;
        let valtype = *body.get(pos)?;
        pos += 1;
        if n == 0 && !is_mvp_valtype(valtype) {
            scan.allow_invalid_empty_local_set = true;
            // Drop invalid empty local set when normalizing to strict MVP.
            continue;
        }
        kept_locals.push((n, valtype));
    }

    let mut expr_out = Vec::with_capacity(body.len().saturating_sub(pos));
    let mut depth: usize = 1;

    while pos < body.len() {
        let op = *body.get(pos)?;
        pos += 1;
        expr_out.push(op);

        match op {
            // 0-immediate control & parametric & numeric ops (MVP + sign-extension)
            0x00 | 0x01 | 0x05 | 0x0F | 0x1A | 0x1B | 0x45..=0xC4 => {}
            // Structured control: block, loop, if
            0x02..=0x04 => {
                depth = depth.checked_add(1)?;
                let bt = *body.get(pos)?;
                if bt == 0x00 {
                    // In Antelope MVP (`allow_zero_blocktype`), `0x00` means empty block type (`0x40`).
                    // Note: in post-MVP multi-value WASM, `0x00` can also mean type index 0 (`s33`);
                    // Antelope `(0,0)` does not enable multi-value, so `0x00` here is always either
                    // the Antelope relaxation or a post-MVP multi-value construct.
                    scan.allow_zero_blocktype = true;
                    pos += 1;
                    expr_out.push(0x40);
                } else if bt == 0x40 || is_mvp_valtype(bt) {
                    pos += 1;
                    expr_out.push(bt);
                } else {
                    // Multi-value s33 type index (non-MVP)
                    let start = pos;
                    skip_vars(body, &mut pos, 5)?;
                    expr_out.extend_from_slice(&body[start..pos]);
                }
            }
            // end
            0x0B => {
                depth -= 1;
                if depth == 0 {
                    if pos < body.len() {
                        scan.allow_code_after_function_end = true;
                    }
                    break;
                }
            }
            // 1x varu32 immediate
            0x0C | 0x0D | 0x10 | 0x20..=0x24 | 0x3F | 0x40 => {
                copy_varu32(body, &mut pos, &mut expr_out)?;
            }
            // br_table: vec(labelidx) + default labelidx
            0x0E => {
                let target_count = copy_varu32(body, &mut pos, &mut expr_out)?;
                for _ in 0..=target_count {
                    copy_varu32(body, &mut pos, &mut expr_out)?;
                }
            }
            // call_indirect: typeidx + tableidx (0x00 in MVP)
            0x11 => {
                copy_varu32(body, &mut pos, &mut expr_out)?;
                copy_varu32(body, &mut pos, &mut expr_out)?;
            }
            // Memory load/store: align + offset
            0x28..=0x3E => {
                copy_varu32(body, &mut pos, &mut expr_out)?;
                copy_varu32(body, &mut pos, &mut expr_out)?;
            }
            // i32.const
            0x41 => {
                let start = pos;
                skip_vars(body, &mut pos, 5)?;
                expr_out.extend_from_slice(&body[start..pos]);
            }
            // i64.const
            0x42 => {
                let start = pos;
                skip_vars(body, &mut pos, 10)?;
                expr_out.extend_from_slice(&body[start..pos]);
            }
            // f32.const
            0x43 => {
                let end = pos.checked_add(4)?;
                expr_out.extend_from_slice(body.get(pos..end)?);
                pos = end;
            }
            // f64.const
            0x44 => {
                let end = pos.checked_add(8)?;
                expr_out.extend_from_slice(body.get(pos..end)?);
                pos = end;
            }
            // 0xFC saturating-trunc / bulk-memory / table prefix (post-MVP)
            0xFC => {
                let sub = copy_varu32(body, &mut pos, &mut expr_out)?;
                match sub {
                    0..=7 => {}
                    8 | 10 | 12 | 14 => {
                        copy_varu32(body, &mut pos, &mut expr_out)?;
                        copy_varu32(body, &mut pos, &mut expr_out)?;
                    }
                    9 | 11 | 13 | 15..=17 => {
                        copy_varu32(body, &mut pos, &mut expr_out)?;
                    }
                    _ => return None,
                }
            }
            // Unrecognized / post-MVP opcode
            _ => return None,
        }
    }

    if depth != 0 {
        return None;
    }

    let mut out = Vec::with_capacity(body.len());
    write_varu32(&mut out, u32::try_from(kept_locals.len()).ok()?);
    for (n, vt) in kept_locals {
        write_varu32(&mut out, n);
        out.push(vt);
    }
    out.extend_from_slice(&expr_out);
    Some(out)
}

fn rewrite_code_section(payload: &[u8], scan: &mut RelaxationScan) -> Option<Vec<u8>> {
    let mut pos = 0usize;
    let mut out = Vec::with_capacity(payload.len());
    let func_count = copy_varu32(payload, &mut pos, &mut out)?;
    for _ in 0..func_count {
        let (body_size, _) = read_varu32(payload, &mut pos)?;
        let body_end = pos.checked_add(body_size as usize)?;
        let body = payload.get(pos..body_end)?;
        pos = body_end;
        let rewritten = rewrite_code_body(body, scan)?;
        write_varu32(&mut out, u32::try_from(rewritten.len()).ok()?);
        out.extend_from_slice(&rewritten);
    }
    if pos != payload.len() {
        return None;
    }
    Some(out)
}

/// Scans a raw WASM binary for the 4 Antelope `eos-vm` parser relaxations and, if any are found,
/// produces a strict-MVP-normalized binary in `RelaxationScan::normalized_wasm`.
#[must_use]
pub fn scan_raw_relaxations(wasm: &[u8]) -> RelaxationScan {
    let mut scan = RelaxationScan::default();
    if wasm.len() < 8 || &wasm[..4] != b"\0asm" || wasm[4..8] != [1, 0, 0, 0] {
        scan.incomplete_raw_scan = true;
        return scan;
    }

    let mut normalized = Vec::with_capacity(wasm.len());
    normalized.extend_from_slice(&wasm[..8]);

    let mut pos = 8usize;
    while pos < wasm.len() {
        let sec_id = wasm[pos];
        pos += 1;
        let Some((sec_len, _)) = read_varu32(wasm, &mut pos) else {
            scan.incomplete_raw_scan = true;
            return scan;
        };
        let Some(sec_end) = pos.checked_add(sec_len as usize) else {
            scan.incomplete_raw_scan = true;
            return scan;
        };
        let Some(payload) = wasm.get(pos..sec_end) else {
            scan.incomplete_raw_scan = true;
            return scan;
        };
        pos = sec_end;

        let rewritten_payload = match sec_id {
            2 => rewrite_import_section(payload, &mut scan),
            4 => rewrite_table_section(payload, &mut scan),
            5 => rewrite_memory_section(payload, &mut scan),
            10 => rewrite_code_section(payload, &mut scan),
            _ => Some(payload.to_vec()),
        };

        let Some(new_payload) = rewritten_payload else {
            scan.incomplete_raw_scan = true;
            return scan;
        };

        normalized.push(sec_id);
        if let Ok(len_u32) = u32::try_from(new_payload.len()) {
            write_varu32(&mut normalized, len_u32);
            normalized.extend_from_slice(&new_payload);
        } else {
            scan.incomplete_raw_scan = true;
            return scan;
        }
    }

    if scan.any_relaxation() {
        scan.normalized_wasm = Some(normalized);
    }
    scan
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Verbatim `varuint_memory_flags` fixture from `spring/unittests/contracts/test_wasts.hpp:871-878`.
    const SPRING_VARUINT_MEMORY_FLAGS: &[u8] = &[
        0x00, b'a', b's', b'm', 0x01, 0x00, 0x00, 0x00, // header
        0x01, 0x07, 0x01, 0x60, 0x03, 0x7e, 0x7e, 0x7e, 0x00, // type: (i64,i64,i64)->()
        0x03, 0x02, 0x01, 0x00, // func 0 -> type 0
        0x04, 0x08, 0x01, 0x70, 0x80, 0x02, 0x80, 0x80, 0x80,
        0x00, // table flags = varu32(256)
        0x07, 0x09, 0x01, 0x05, b'a', b'p', b'p', b'l', b'y', 0x00, 0x00, // export apply
        0x0a, 0x04, 0x01, 0x02, 0x00, 0x0b, // code: empty body
    ];

    #[test]
    fn detects_and_normalizes_spring_varuint_memory_flags() {
        let scan = scan_raw_relaxations(SPRING_VARUINT_MEMORY_FLAGS);
        assert!(scan.allow_u32_limits_flags);
        assert!(!scan.allow_invalid_empty_local_set);
        assert!(!scan.allow_zero_blocktype);
        assert!(!scan.allow_code_after_function_end);
        assert!(!scan.incomplete_raw_scan);

        let normalized = scan
            .normalized_wasm
            .as_ref()
            .expect("normalized bytes present");
        let mut validator = wasmparser::Validator::new_with_features(wasmparser::WasmFeatures::MVP);
        assert!(
            validator.validate_all(normalized).is_ok(),
            "normalized module should validate under strict MVP"
        );
    }

    #[test]
    fn detects_empty_local_set_zero_blocktype_and_trailing_code() {
        // Minimal module with:
        // - 1 local entry (count=0, invalid valtype=0x00)
        // - `block 0x00 end` (zero blocktype)
        // - trailing `nop` (0x01) after function closing `end` (0x0B)
        let wasm: &[u8] = &[
            0x00, b'a', b's', b'm', 0x01, 0x00, 0x00, 0x00, // header
            0x01, 0x07, 0x01, 0x60, 0x03, 0x7e, 0x7e, 0x7e, 0x00, // type
            0x03, 0x02, 0x01, 0x00, // func
            0x07, 0x09, 0x01, 0x05, b'a', b'p', b'p', b'l', b'y', 0x00, 0x00, // export
            0x0a, 0x0a, 0x01, // code section: 1 body
            0x08, // body_size = 8
            0x01, 0x00, 0x00, // 1 local decl: count=0, invalid valtype=0x00
            0x02, 0x00, 0x0b, // block (bt=0x00), end
            0x0b, // function end
            0x01, // trailing nop after function end
        ];
        let scan = scan_raw_relaxations(wasm);
        assert!(!scan.allow_u32_limits_flags);
        assert!(scan.allow_invalid_empty_local_set);
        assert!(scan.allow_zero_blocktype);
        assert!(scan.allow_code_after_function_end);
        assert!(!scan.incomplete_raw_scan);

        let normalized = scan
            .normalized_wasm
            .as_ref()
            .expect("normalized bytes present");
        let mut validator = wasmparser::Validator::new_with_features(wasmparser::WasmFeatures::MVP);
        assert!(
            validator.validate_all(normalized).is_ok(),
            "normalized module should validate under strict MVP"
        );
    }
}
