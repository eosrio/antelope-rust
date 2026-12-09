//! Defense-in-depth source policy applied to user contract sources before they reach a host
//! compiler (`rustc` or C++ CDT).
//!
//! The playground compiles untrusted source text on the developer's machine. Both compilers can
//! read arbitrary host files at compile time and embed them into the produced WASM or echo them
//! back in diagnostics (Rust `include_bytes!`/`include_str!`/`include!`/`#[path]`, `env!`; C/C++
//! `#include`/`#embed` of absolute or parent-relative paths). This module rejects those constructs
//! with a lightweight lexer so that compiled sources can only reach files inside their own
//! temporary workspace plus the toolchain's standard library and system headers.
//!
//! # Limits (read before relying on this)
//! - This is a lexical deny-list, not a sandbox. It is designed to fail closed (reject when in
//!   doubt), but it cannot prove that a compiler will never touch another file: compiler bugs,
//!   toolchain plugins, or future language features may open new paths. The primary controls
//!   against remote abuse are the HTTP API's Host/Origin checks and session token.
//! - Both lexers only accept ASCII outside comments and string/char literals, and reject ASCII
//!   characters that cannot start a token (control characters, `\`, and for Rust also `` ` ``).
//!   Compilers skip or reinterpret such characters (Unicode whitespace such as U+200E, characters
//!   outside `XID_Start`, NUL, universal character names) and keep going, so accepting them would
//!   let a construct hide from this lexer while the compiler still sees it.
//! - Rust: char literals and lifetimes are split exactly like `rustc_lexer` does (`'ab'` is one
//!   char literal), and any literal `rustc_lexer` would consider unterminated is rejected.
//! - Rust: the identifiers in [`RUST_FORBIDDEN_IDENTS`] are rejected anywhere outside comments
//!   and literals. `macro_rules!` (and nightly `macro`) are rejected too, so an identifier can
//!   only ever reach a macro-call or attribute position by being written there literally; that
//!   is what makes the attribute-scoped `path` check sound. Inside attributes, `path` and
//!   `feature(...)` (nightly feature gates such as inline assembly on wasm32) are rejected.
//!   After a successful `rustc` run the compiler additionally verifies its dep-info: every file
//!   read must lie inside the temporary workspace and no environment variable may be tracked.
//!   When `rustc` fails instead, its diagnostics are withheld (replaced by a single policy
//!   violation) if the dep-info it wrote after macro expansion lists an outside file, or if any
//!   diagnostic span points at a file outside the workspace and the Rust toolchain's own sources.
//!   Error messages that merely name a path (for example "couldn't read `...`") still reach the
//!   caller, so whether a host path exists may remain observable after a lexer bypass.
//! - C/C++: include-family directives must use a literal, relative header name without `..`
//!   segments; macro-expanded include operands, token pasting (`##`), inline assembly, raw string
//!   literals and trigraphs are rejected so the lexer cannot be desynchronised from clang's.
//!   The Docker CDT path additionally runs inside a container that only mounts the temporary
//!   workspace; the native `cdt-cpp` path runs as the current user with no OS-level sandbox.
//! - WAT (`wat::parse_str`) and raw WASM inputs are parsed in-process and never open files, so no
//!   policy is needed for them.

use std::fmt;

/// Rust identifiers rejected in user sources, with the reason reported to the user.
pub const RUST_FORBIDDEN_IDENTS: &[(&str, &str)] = &[
    (
        "include",
        "`include!` splices an arbitrary host file into the contract",
    ),
    ("include_str", "`include_str!` reads an arbitrary host file"),
    (
        "include_bytes",
        "`include_bytes!` reads an arbitrary host file",
    ),
    ("env", "`env!` reads the compiler's process environment"),
    (
        "option_env",
        "`option_env!` reads the compiler's process environment",
    ),
    (
        "debugger_visualizer",
        "`#[debugger_visualizer]` embeds an arbitrary host file",
    ),
    ("asm", "inline assembly can embed host files (`.incbin`)"),
    (
        "global_asm",
        "inline assembly can embed host files (`.incbin`)",
    ),
    (
        "naked_asm",
        "inline assembly can embed host files (`.incbin`)",
    ),
    (
        "macro_rules",
        "declarative macros can forward identifiers past this check; write the code out instead",
    ),
    (
        "macro",
        "declarative macros can forward identifiers past this check; write the code out instead",
    ),
];

/// C/C++ identifiers rejected in user sources.
const CPP_FORBIDDEN_IDENTS: &[(&str, &str)] = &[
    ("asm", "inline assembly can embed host files (`.incbin`)"),
    ("__asm", "inline assembly can embed host files (`.incbin`)"),
    (
        "__asm__",
        "inline assembly can embed host files (`.incbin`)",
    ),
];

/// A rejected construct in a user contract source.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SourcePolicyViolation {
    /// Human-readable description of the rejected construct.
    pub message: String,
    /// 1-based line in the user's source.
    pub line: u32,
    /// 1-based column in the user's source.
    pub column: u32,
}

impl fmt::Display for SourcePolicyViolation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{} (line {}, col {})",
            self.message, self.line, self.column
        )
    }
}

impl std::error::Error for SourcePolicyViolation {}

/// Hint attached to policy violations in compiler diagnostics.
pub const SOURCE_POLICY_HINT: &str = "The playground compiles untrusted sources and only allows them to read files inside their own temporary workspace. Inline the data you need as a literal instead of reading it from the host filesystem or environment.";

type PolicyResult = Result<(), SourcePolicyViolation>;

/// Character stream with 1-based source positions.
struct Cursor {
    chars: Vec<char>,
    /// Original `(line, column)` of every char (after any line splicing).
    pos: Vec<(u32, u32)>,
    i: usize,
}

impl Cursor {
    fn from_plain(src: &str) -> Self {
        let mut chars = Vec::with_capacity(src.len());
        let mut pos = Vec::with_capacity(src.len());
        let (mut line, mut col) = (1u32, 1u32);
        for c in src.chars() {
            chars.push(c);
            pos.push((line, col));
            if c == '\n' {
                line += 1;
                col = 1;
            } else {
                col += 1;
            }
        }
        Self { chars, pos, i: 0 }
    }

    fn peek(&self, k: usize) -> Option<char> {
        self.chars.get(self.i + k).copied()
    }

    fn at(&self, idx: usize) -> (u32, u32) {
        self.pos
            .get(idx)
            .or_else(|| self.pos.last())
            .copied()
            .unwrap_or((1, 1))
    }

    fn violation(&self, idx: usize, message: impl Into<String>) -> SourcePolicyViolation {
        let (line, column) = self.at(idx);
        SourcePolicyViolation {
            message: message.into(),
            line,
            column,
        }
    }

    fn read_ident(&mut self, is_continue: fn(char) -> bool) -> String {
        let start = self.i;
        while self.peek(0).is_some_and(is_continue) {
            self.i += 1;
        }
        self.chars[start..self.i].iter().collect()
    }
}

// Identifiers are deliberately ASCII-only: non-ASCII outside comments and literals is rejected,
// because `rustc_lexer` uses `XID_Start`/`XID_Continue` and Unicode `Pattern_White_Space`, which
// `char::is_alphabetic`/`char::is_whitespace` do not match.
fn is_rust_ident_start(c: char) -> bool {
    c == '_' || c.is_ascii_alphabetic()
}

fn is_rust_ident_continue(c: char) -> bool {
    c == '_' || c.is_ascii_alphanumeric()
}

/// Whitespace as defined by `rustc_lexer` restricted to ASCII.
fn is_rust_ascii_whitespace(c: char) -> bool {
    matches!(c, ' ' | '\t' | '\n' | '\r' | '\u{b}' | '\u{c}')
}

/// ASCII punctuation that starts a valid `rustc_lexer` token (quotes are handled separately).
fn is_rust_punct(c: char) -> bool {
    ";,.(){}[]@#~?:$=!<>-&|+*/^%".contains(c)
}

/// Largest number of `#` delimiters `rustc` accepts around a raw string.
const RUST_MAX_RAW_STR_HASHES: usize = 255;

/// Rejects a non-ASCII or non-token character found outside comments and literals.
fn rust_stray_char(cur: &Cursor, idx: usize, c: char) -> SourcePolicyViolation {
    if c.is_ascii() {
        cur.violation(
            idx,
            format!(
                "character {c:?} is not allowed outside comments and literals in playground Rust sources"
            ),
        )
    } else {
        cur.violation(
            idx,
            format!(
                "non-ASCII character U+{:04X} is not allowed outside comments and literals in playground Rust sources",
                u32::from(c)
            ),
        )
    }
}

fn check_rust_ident(cur: &Cursor, start: usize, ident: &str, in_attr: bool) -> PolicyResult {
    if let Some((name, why)) = RUST_FORBIDDEN_IDENTS.iter().find(|(n, _)| *n == ident) {
        return Err(cur.violation(
            start,
            format!("identifier `{name}` is not allowed in playground Rust sources: {why}"),
        ));
    }
    if in_attr && ident == "path" {
        return Err(cur.violation(
            start,
            "`#[path = ...]` is not allowed in playground Rust sources: it loads a module from an arbitrary host file",
        ));
    }
    if in_attr && ident == "feature" {
        // `cfg(feature = "x")` is fine; `#![feature(...)]` unlocks nightly-only file access.
        let mut k = 0usize;
        while cur.peek(k).is_some_and(|c| c == ' ' || c == '\t') {
            k += 1;
        }
        if cur.peek(k) != Some('=') {
            return Err(cur.violation(
                start,
                "`#![feature(...)]` is not allowed in playground Rust sources",
            ));
        }
    }
    Ok(())
}

/// Tracks whether the lexer is inside an attribute (`#[...]` / `#![...]`).
#[derive(Default)]
struct RustAttrState {
    /// `#` (optionally followed by `!`) was the previous token.
    pending: bool,
    /// Bracket depth inside the current attribute (`0` = not in an attribute).
    depth: usize,
}

/// Rejects Rust sources that can read host files or the compiler environment at compile time.
pub fn check_rust_source(src: &str) -> PolicyResult {
    let mut cur = Cursor::from_plain(src);
    // `rustc` strips a leading shebang line (`#!` not followed by `[`) and, on newer toolchains,
    // a leading `---` frontmatter block without lexing them. Neither is valid contract code, so
    // reject both instead of modelling them.
    if let Some(after) = src.strip_prefix("#!") {
        let rest = after.trim_start_matches(is_rust_ascii_whitespace);
        if !rest.starts_with('[') {
            return Err(cur.violation(
                0,
                "shebang lines are not allowed in playground Rust sources",
            ));
        }
    }
    let leading_ws = src.len() - src.trim_start_matches(is_rust_ascii_whitespace).len();
    if src[leading_ws..].starts_with('-') {
        return Err(cur.violation(
            src[..leading_ws].chars().count(),
            "frontmatter (`---`) is not allowed in playground Rust sources",
        ));
    }
    let mut attr = RustAttrState::default();
    while let Some(c) = cur.peek(0) {
        let start = cur.i;
        match c {
            c if is_rust_ascii_whitespace(c) => {
                cur.i += 1;
                continue;
            }
            '/' if cur.peek(1) == Some('/') => {
                while cur.peek(0).is_some_and(|c| c != '\n') {
                    cur.i += 1;
                }
                continue;
            }
            '/' if cur.peek(1) == Some('*') => {
                // Rust block comments nest.
                cur.i += 2;
                let mut depth = 1usize;
                while depth > 0 {
                    match (cur.peek(0), cur.peek(1)) {
                        (None, _) => {
                            return Err(cur.violation(start, "unterminated block comment"));
                        }
                        (Some('/'), Some('*')) => {
                            depth += 1;
                            cur.i += 2;
                        }
                        (Some('*'), Some('/')) => {
                            depth -= 1;
                            cur.i += 2;
                        }
                        _ => cur.i += 1,
                    }
                }
                continue;
            }
            '#' if attr.depth == 0 => {
                cur.i += 1;
                attr.pending = true;
                continue;
            }
            '!' if attr.pending => {
                cur.i += 1;
                continue;
            }
            '[' => {
                if attr.depth > 0 {
                    attr.depth += 1;
                } else if attr.pending {
                    attr.depth = 1;
                }
                cur.i += 1;
            }
            ']' => {
                attr.depth = attr.depth.saturating_sub(1);
                cur.i += 1;
            }
            '"' => skip_rust_quoted(&mut cur, start)?,
            '\'' => skip_rust_char_or_lifetime(&mut cur, start)?,
            c if c.is_ascii_digit() => {
                while cur.peek(0).is_some_and(is_rust_ident_continue) {
                    cur.i += 1;
                }
            }
            c if is_rust_ident_start(c) => {
                let in_attr = attr.depth > 0;
                let ident = cur.read_ident(is_rust_ident_continue);
                match (ident.as_str(), cur.peek(0)) {
                    ("r" | "br" | "cr", Some('"')) => skip_rust_raw_string(&mut cur, start)?,
                    ("r" | "br" | "cr", Some('#')) if matches!(cur.peek(1), Some('#' | '"')) => {
                        skip_rust_raw_string(&mut cur, start)?;
                    }
                    ("r", Some('#')) if cur.peek(1).is_some_and(is_rust_ident_start) => {
                        // Raw identifier `r#name`: `r#include_bytes!` is still `include_bytes!`.
                        cur.i += 1;
                        let raw = cur.read_ident(is_rust_ident_continue);
                        check_rust_ident(&cur, start, &raw, in_attr)?;
                    }
                    ("b" | "c", Some('"')) => {
                        let q = cur.i;
                        skip_rust_quoted(&mut cur, q)?;
                    }
                    ("b", Some('\'')) => {
                        // Byte literals never lex as lifetimes.
                        let q = cur.i;
                        cur.i += 1;
                        skip_rust_single_quoted(&mut cur, q)?;
                    }
                    _ => check_rust_ident(&cur, start, &ident, in_attr)?,
                }
            }
            c if is_rust_punct(c) => cur.i += 1,
            c => return Err(rust_stray_char(&cur, start, c)),
        }
        // Any token other than `#`, `!` (after `#`), whitespace or a comment ends a pending `#`.
        attr.pending = false;
    }
    Ok(())
}

/// Skips a `"..."` literal starting at the opening quote (escapes honoured).
fn skip_rust_quoted(cur: &mut Cursor, start: usize) -> PolicyResult {
    cur.i += 1;
    loop {
        match cur.peek(0) {
            None => return Err(cur.violation(start, "unterminated string literal")),
            Some('\\') => cur.i += 2,
            Some('"') => {
                cur.i += 1;
                return Ok(());
            }
            Some(_) => cur.i += 1,
        }
    }
}

/// Skips a raw string whose `r`/`br`/`cr` prefix has already been consumed.
fn skip_rust_raw_string(cur: &mut Cursor, start: usize) -> PolicyResult {
    let mut hashes = 0usize;
    while cur.peek(0) == Some('#') {
        hashes += 1;
        cur.i += 1;
    }
    if hashes > RUST_MAX_RAW_STR_HASHES {
        return Err(cur.violation(start, "raw string literal has too many `#` delimiters"));
    }
    if cur.peek(0) != Some('"') {
        return Err(cur.violation(start, "malformed raw string literal"));
    }
    cur.i += 1;
    loop {
        match cur.peek(0) {
            None => return Err(cur.violation(start, "unterminated raw string literal")),
            Some('"') if (1..=hashes).all(|k| cur.peek(k) == Some('#')) => {
                cur.i += 1 + hashes;
                return Ok(());
            }
            Some(_) => cur.i += 1,
        }
    }
}

/// Skips a char literal or a lifetime starting at `'`, mirroring `rustc_lexer`'s
/// `lifetime_or_char` so both lexers split the source at the same points.
fn skip_rust_char_or_lifetime(cur: &mut Cursor, start: usize) -> PolicyResult {
    cur.i += 1;
    let (first, second) = (cur.peek(0), cur.peek(1));
    let can_be_lifetime =
        second != Some('\'') && first.is_some_and(|c| is_rust_ident_start(c) || c.is_ascii_digit());
    if !can_be_lifetime {
        if first.is_some_and(|c| !c.is_ascii()) && second != Some('\'') {
            // `rustc` decides between a lifetime and a char literal with `XID_Start`, which
            // this lexer does not model.
            return Err(rust_stray_char(cur, cur.i, first.unwrap_or_default()));
        }
        return skip_rust_single_quoted(cur, start);
    }
    if first == Some('r') && second == Some('#') && cur.peek(2).is_some_and(is_rust_ident_start) {
        // Raw lifetime `'r#name`.
        cur.i += 2;
        cur.read_ident(is_rust_ident_continue);
        return Ok(());
    }
    // The first char may be a digit, which is not an identifier start.
    cur.i += 1;
    cur.read_ident(is_rust_ident_continue);
    if cur.peek(0) == Some('\'') {
        // `'ab'`: a (multi-char) char literal, not a lifetime followed by a new quote.
        cur.i += 1;
    }
    Ok(())
}

/// Skips the body of a char or byte literal whose opening `'` has already been consumed,
/// mirroring `rustc_lexer`'s `single_quoted_string`. Literals it would leave unterminated are
/// rejected.
fn skip_rust_single_quoted(cur: &mut Cursor, start: usize) -> PolicyResult {
    if cur.peek(1) == Some('\'') && cur.peek(0).is_some_and(|c| c != '\\') {
        cur.i += 2;
        return Ok(());
    }
    loop {
        match cur.peek(0) {
            Some('\'') => {
                cur.i += 1;
                return Ok(());
            }
            None | Some('/') => break,
            Some('\n') if cur.peek(1) != Some('\'') => break,
            Some('\\') => cur.i += 2,
            Some(_) => cur.i += 1,
        }
    }
    Err(cur.violation(start, "unterminated character literal"))
}

// ---------------------------------------------------------------------------------------------
// C / C++
// ---------------------------------------------------------------------------------------------

// ASCII-only, like the Rust lexer: non-ASCII outside comments and literals is rejected.
fn is_cpp_ident_start(c: char) -> bool {
    c == '_' || c == '$' || c.is_ascii_alphabetic()
}

fn is_cpp_ident_continue(c: char) -> bool {
    c == '_' || c == '$' || c.is_ascii_alphanumeric()
}

/// Returns `true` for characters clang may skip or reinterpret outside comments and literals:
/// non-ASCII (Unicode whitespace, extended identifiers), control characters other than ASCII
/// whitespace (clang ignores NUL), and `\` (universal character names such as `i`).
fn is_cpp_stray_char(c: char) -> bool {
    !c.is_ascii()
        || c == '\\'
        || (c.is_ascii_control() && !matches!(c, '\t' | '\n' | '\r' | '\u{b}' | '\u{c}'))
}

/// Performs translation phase 2 (backslash-newline splicing, including clang's tolerance for
/// whitespace between the backslash and the newline) while remembering original positions.
fn splice_cpp_lines(src: &str) -> Cursor {
    let plain = Cursor::from_plain(src);
    let mut chars = Vec::with_capacity(plain.chars.len());
    let mut pos = Vec::with_capacity(plain.chars.len());
    let mut i = 0usize;
    while i < plain.chars.len() {
        if plain.chars[i] == '\\' {
            let mut j = i + 1;
            while matches!(plain.chars.get(j), Some(' ' | '\t' | '\u{b}' | '\u{c}')) {
                j += 1;
            }
            if plain.chars.get(j) == Some(&'\r') {
                j += 1;
            }
            if plain.chars.get(j) == Some(&'\n') {
                i = j + 1;
                continue;
            }
        }
        chars.push(plain.chars[i]);
        pos.push(plain.pos[i]);
        i += 1;
    }
    Cursor { chars, pos, i: 0 }
}

/// Returns `true` if a header name could resolve outside the compiler's search directories.
fn is_unsafe_header_name(name: &str) -> bool {
    let n = name.trim();
    n.starts_with('/')
        || n.starts_with('\\')
        || n.starts_with('~')
        || n.contains(':')
        || n.split(['/', '\\']).any(|seg| seg.trim() == "..")
}

/// Skips horizontal/vertical whitespace and comments (comments may span lines: in phase 3 they
/// become a single space, so a directive keeps going across them).
fn skip_cpp_ws_and_comments(cur: &mut Cursor, stop_at_newline: bool) -> PolicyResult {
    loop {
        match (cur.peek(0), cur.peek(1)) {
            (Some('\n'), _) if stop_at_newline => return Ok(()),
            (Some(c), _) if c.is_whitespace() => cur.i += 1,
            (Some('/'), Some('/')) => {
                while cur.peek(0).is_some_and(|c| c != '\n') {
                    cur.i += 1;
                }
            }
            (Some('/'), Some('*')) => skip_cpp_block_comment(cur)?,
            _ => return Ok(()),
        }
    }
}

fn skip_cpp_block_comment(cur: &mut Cursor) -> PolicyResult {
    let start = cur.i;
    cur.i += 2;
    loop {
        match (cur.peek(0), cur.peek(1)) {
            (None, _) => return Err(cur.violation(start, "unterminated block comment")),
            (Some('*'), Some('/')) => {
                cur.i += 2;
                return Ok(());
            }
            _ => cur.i += 1,
        }
    }
}

/// Skips a `"..."` or `'...'` literal. Ordinary literals cannot span lines, so an unterminated
/// literal ends at the newline (matching clang's recovery) rather than swallowing later lines.
fn skip_cpp_quoted(cur: &mut Cursor) -> String {
    let quote = cur.peek(0).unwrap_or('"');
    cur.i += 1;
    let mut content = String::new();
    while let Some(c) = cur.peek(0) {
        match c {
            '\n' => break,
            '\\' => {
                content.push(c);
                cur.i += 1;
                if let Some(n) = cur.peek(0)
                    && n != '\n'
                {
                    content.push(n);
                    cur.i += 1;
                }
            }
            c if c == quote => {
                cur.i += 1;
                break;
            }
            c => {
                content.push(c);
                cur.i += 1;
            }
        }
    }
    content
}

/// Reads an include-family operand (`"name"` or `<name>`) at the cursor. Returns `None` when the
/// operand is not a literal header name (for example a macro).
fn read_header_name(cur: &mut Cursor) -> Option<String> {
    let close = match cur.peek(0)? {
        '"' => '"',
        '<' => '>',
        _ => return None,
    };
    cur.i += 1;
    let mut name = String::new();
    while let Some(c) = cur.peek(0) {
        if c == '\n' {
            return None;
        }
        cur.i += 1;
        if c == close {
            return Some(name);
        }
        name.push(c);
    }
    None
}

fn is_include_family_directive(name: &str) -> bool {
    name.contains("include") || name.contains("embed") || name == "import"
}

fn check_header_operand(cur: &mut Cursor, start: usize, what: &str) -> PolicyResult {
    match read_header_name(cur) {
        Some(name) if is_unsafe_header_name(&name) => Err(cur.violation(
            start,
            format!(
                "{what} of `{name}` is not allowed in playground C++ sources: header names must be relative and must not contain `..`"
            ),
        )),
        Some(_) => Ok(()),
        None => Err(cur.violation(
            start,
            format!(
                "{what} must name a literal \"header\" or <header>; macro-expanded operands are not allowed in playground C++ sources"
            ),
        )),
    }
}

/// Handles a `#` / `%:` token at `start` (cursor already past it).
fn check_cpp_hash(cur: &mut Cursor, start: usize) -> PolicyResult {
    // Token pasting can synthesise identifiers (for example `as##m`) that this lexer never sees.
    let pasting =
        matches!(cur.peek(0), Some('#')) || (cur.peek(0) == Some('%') && cur.peek(1) == Some(':'));
    if pasting {
        return Err(cur.violation(
            start,
            "token pasting (`##`) is not allowed in playground C++ sources",
        ));
    }
    skip_cpp_ws_and_comments(cur, true)?;
    if !cur.peek(0).is_some_and(is_cpp_ident_start) {
        return Ok(());
    }
    let directive = cur.read_ident(is_cpp_ident_continue);
    if is_include_family_directive(&directive) {
        skip_cpp_ws_and_comments(cur, true)?;
        return check_header_operand(cur, start, &format!("`#{directive}`"));
    }
    if directive == "pragma" {
        let line_start = cur.i;
        while cur.peek(0).is_some_and(|c| c != '\n') {
            cur.i += 1;
        }
        let rest: String = cur.chars[line_start..cur.i].iter().collect();
        if rest.contains("include") || rest.contains("embed") || rest.contains("dependency") {
            return Err(cur.violation(
                start,
                "`#pragma` directives that reference other files are not allowed in playground C++ sources",
            ));
        }
    }
    Ok(())
}

/// Rejects C/C++ sources that can read host files outside the compiler's search directories.
pub fn check_cpp_source(src: &str) -> PolicyResult {
    // Trigraphs (`??=` is `#`, `??/` is `\`) would let a directive hide from this lexer.
    if let Some(off) = src.find("??").filter(|&off| {
        src[off + 2..]
            .chars()
            .next()
            .is_some_and(|c| "=/'()!<>-".contains(c))
    }) {
        let cur = Cursor::from_plain(src);
        let idx = src[..off].chars().count();
        return Err(cur.violation(idx, "trigraphs are not allowed in playground C++ sources"));
    }

    let mut cur = splice_cpp_lines(src);
    while let Some(c) = cur.peek(0) {
        let start = cur.i;
        match c {
            '/' if matches!(cur.peek(1), Some('/' | '*')) => {
                skip_cpp_ws_and_comments(&mut cur, false)?;
            }
            '"' | '\'' => {
                skip_cpp_quoted(&mut cur);
            }
            '#' => {
                cur.i += 1;
                check_cpp_hash(&mut cur, start)?;
            }
            '%' if cur.peek(1) == Some(':') => {
                cur.i += 2;
                check_cpp_hash(&mut cur, start)?;
            }
            c if c.is_ascii_digit()
                || (c == '.' && cur.peek(1).is_some_and(|d| d.is_ascii_digit())) =>
            {
                skip_cpp_pp_number(&mut cur);
            }
            c if is_cpp_ident_start(c) => {
                let ident = cur.read_ident(is_cpp_ident_continue);
                check_cpp_ident(&mut cur, start, &ident)?;
            }
            c if is_cpp_stray_char(c) => {
                let what = if c.is_ascii() {
                    format!("character {c:?}")
                } else {
                    format!("non-ASCII character U+{:04X}", u32::from(c))
                };
                return Err(cur.violation(
                    start,
                    format!(
                        "{what} is not allowed outside comments and literals in playground C++ sources"
                    ),
                ));
            }
            _ => cur.i += 1,
        }
    }
    Ok(())
}

/// Skips a preprocessing number, including C++14 digit separators (`1'000`) and exponents.
fn skip_cpp_pp_number(cur: &mut Cursor) {
    cur.i += 1;
    while let Some(c) = cur.peek(0) {
        let exponent_sign =
            matches!(c, 'e' | 'E' | 'p' | 'P') && matches!(cur.peek(1), Some('+' | '-'));
        let digit_separator = c == '\'' && cur.peek(1).is_some_and(is_cpp_ident_continue);
        if exponent_sign || digit_separator {
            cur.i += 2;
        } else if c == '.' || is_cpp_ident_continue(c) {
            cur.i += 1;
        } else {
            break;
        }
    }
}

fn check_cpp_ident(cur: &mut Cursor, start: usize, ident: &str) -> PolicyResult {
    let next = cur.peek(0);
    // Encoding prefixes introduce string/char literals; any raw string is rejected because its
    // body is exempt from line splicing and could hide a directive from this lexer.
    if matches!(ident, "R" | "LR" | "uR" | "UR" | "u8R") && next == Some('"') {
        return Err(cur.violation(
            start,
            "raw string literals are not allowed in playground C++ sources",
        ));
    }
    if matches!(ident, "L" | "u" | "U" | "u8") && matches!(next, Some('"' | '\'')) {
        skip_cpp_quoted(cur);
        return Ok(());
    }
    if let Some((name, why)) = CPP_FORBIDDEN_IDENTS.iter().find(|(n, _)| *n == ident) {
        return Err(cur.violation(
            start,
            format!("`{name}` is not allowed in playground C++ sources: {why}"),
        ));
    }
    if matches!(
        ident,
        "__has_include" | "__has_include_next" | "__has_embed"
    ) {
        skip_cpp_ws_and_comments(cur, false)?;
        if cur.peek(0) != Some('(') {
            return Err(cur.violation(start, format!("malformed `{ident}`")));
        }
        cur.i += 1;
        skip_cpp_ws_and_comments(cur, false)?;
        return check_header_operand(cur, start, &format!("`{ident}`"));
    }
    if matches!(ident, "_Pragma" | "__pragma") {
        skip_cpp_ws_and_comments(cur, false)?;
        if cur.peek(0) == Some('(') {
            cur.i += 1;
            skip_cpp_ws_and_comments(cur, false)?;
        }
        if matches!(cur.peek(0), Some('"')) {
            let body = skip_cpp_quoted(cur);
            if body.contains("include") || body.contains("embed") || body.contains("dependency") {
                return Err(cur.violation(
                    start,
                    "pragmas that reference other files are not allowed in playground C++ sources",
                ));
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rust_rejected(src: &str) -> SourcePolicyViolation {
        check_rust_source(src).expect_err("expected Rust source to be rejected")
    }

    fn cpp_rejected(src: &str) -> SourcePolicyViolation {
        check_cpp_source(src).expect_err("expected C++ source to be rejected")
    }

    #[test]
    fn prr_085_rust_rejects_host_file_reads() {
        for src in [
            "static S: &[u8] = include_bytes!(\"/etc/hostname\");",
            "static S: &str = include_str!(\"../../secret.txt\");",
            "include!(\"C:/x.rs\");",
            "static S: &[u8] = core::include_bytes!(\"/x\");",
            "static S: &[u8] = r#include_bytes!(\"/x\");",
            "#[path = \"/tmp/x.rs\"] mod m;",
            "#[cfg_attr(all(), path = \"../x.rs\")] mod m;",
            "const K: &str = env!(\"HOME\");",
            "const K: Option<&str> = option_env!(\"HOME\");",
            "#[doc = include_str!(\"/x\")] pub struct S;",
            "#[debugger_visualizer(gdb_script_file = \"/x\")] mod m {}",
            "core::arch::global_asm!(\".incbin \\\"/x\\\"\");",
            "#[r#path = \"/x\"] mod m;",
            "#![feature(decl_macro)]",
            "#![cfg_attr(all(), feature(asm_experimental_arch))]",
            "# [ path = \"/x\" ] mod m;",
            "#![doc = \"x\"] #[path = \"/x\"] mod m;",
            "use core::include_bytes as ib; static S: &[u8] = ib!(\"/x\");",
            // `macro_rules!` can forward a bare identifier into macro-call position.
            "macro_rules! m { ($i:ident) => { $i!(\"/x\") } } static S: &[u8] = m!(include_bytes);",
            "macro_rules! m { ($i:ident) => { #[$i = \"/x\"] mod x; } } m!(path);",
        ] {
            let v = rust_rejected(src);
            assert!(v.message.contains("not allowed"), "{src}: {v}");
        }
    }

    #[test]
    fn prr_085_rust_reports_position() {
        let v = rust_rejected("fn a() {}\n  static S: &[u8] = include_bytes!(\"/x\");\n");
        assert_eq!((v.line, v.column), (2, 21));
    }

    #[test]
    fn prr_085_rust_allows_mentions_in_comments_and_literals() {
        let src = r##"
// include_bytes!("/etc/hostname") in a line comment
/* outer /* nested include_str!("/x") */ still comment env!("X") */
/// doc comment mentioning #[path = "/x"]
const A: &str = "include_bytes!(\"/x\") and env!(\"HOME\")";
const B: &str = r#"path = "/etc" "#;
const C: &[u8] = b"include!";
const D: char = '"';
const E: u8 = b'\'';
fn f<'env>(x: &'env str) -> &'env str { x }
fn derive(path: &[u8]) -> usize { let feature = path.len(); feature }
#[cfg(feature = "std")]
fn only_std() {}
#[cfg_attr(feature = "x", inline)]
fn maybe_inline(v: [u8; 2]) -> u8 { v[0] }
#[link(wasm_import_module = "env")]
extern "C" { fn prints(p: *const u8); }
#[no_mangle]
pub extern "C" fn apply(_r: u64, _c: u64, _a: u64) { let paths = 1u64; let _ = paths; }
"##;
        check_rust_source(src).expect("benign source must pass");
    }

    #[test]
    fn prr_085_rust_string_quote_does_not_hide_following_code() {
        // A char literal holding `"` must not open a string that swallows the include.
        let v = rust_rejected("const Q: char = '\"';\nstatic S: &[u8] = include_bytes!(\"/x\");");
        assert_eq!(v.line, 2);
    }

    #[test]
    fn prr_085_rust_rejects_lexer_desync_bypasses() {
        for src in [
            // U+200E is whitespace to rustc_lexer but not to `char::is_whitespace`.
            "#\u{200E}[path = \"secret.txt\"] mod m;",
            "#\u{200F}[path = \"secret.txt\"] mod m;",
            "#!\u{2028}[path = \"secret.txt\"] mod m;",
            // U+2E2F is alphabetic but not XID_Start: rustc skips it and expands `include!`.
            "\u{2E2F}include!(\"secret.txt\");",
            "x\u{2E2F}include!(\"secret.txt\");",
            // `'ab'` is one char literal to rustc, not a lifetime followed by a new quote.
            "const A: char = 'ab'\\; include!(\"secret.txt\"); const Z: char = 'z';",
            "const A: char = 'ab'; include!(\"secret.txt\"); const Z: char = 'z';",
            "const A: u8 = b'ab'; include!(\"secret.txt\"); const Z: u8 = b'z';",
            // rustc skips unknown ASCII characters with a non-fatal error.
            "#\u{1}[path = \"secret.txt\"] mod m;",
            "#`[path = \"secret.txt\"] mod m;",
            // A leading shebang line is not lexed by rustc.
            "#! \"\nconst X: &str = include_str!(\"secret.txt\");\n// \"",
            "---\n\"\n---\ninclude!(\"secret.txt\");",
        ] {
            let v = rust_rejected(src);
            assert!(v.message.contains("not allowed"), "{src:?}: {v}");
        }
    }

    #[test]
    fn prr_085_rust_rejects_unterminated_char_literals() {
        for src in [
            "const A: char = '\\x; include!(\"/x\");",
            "const B: char = 'a/'; include!(\"/x\");",
            "const A: char = '\\",
            "const A: u8 = b'",
        ] {
            let v = rust_rejected(src);
            assert!(
                v.message.contains("unterminated") || v.message.contains("not allowed"),
                "{src:?}: {v}"
            );
        }
        // Raw strings with more `#` than rustc accepts are rejected too.
        let hashes = "#".repeat(256);
        rust_rejected(&format!("const S: &str = r{hashes}\"x\"{hashes};"));
    }

    #[test]
    fn prr_085_rust_allows_unicode_inside_comments_and_literals() {
        let src = concat!(
            "// caf\u{e9} \u{200E}\n",
            "/* \u{2E2F} */\n",
            "const S: &str = \"\u{e9}\u{200E}\";\n",
            "const C: char = '\u{e9}';\n",
            "const R: &str = r#\"\u{2028}\"#;\n",
            "const E: char = '\\u{e9}';\n",
            "const Q: char = '\\'';\n",
            "const N: char = '\\n';\n",
            "const B: char = '\\\\';\n",
            "const D: char = '/';\n",
            "fn f<'a, 'r#b>(x: &'a u8, _y: &'r#b u8) -> &'a u8 { 'outer: loop { break 'outer x; } }\n",
        );
        check_rust_source(src).expect("Unicode in comments and literals must pass");
    }

    #[test]
    fn prr_085_cpp_rejects_lexer_desync_bypasses() {
        for src in [
            // clang ignores NUL and treats some Unicode as whitespace.
            "#\u{0}include \"/x\"\n",
            "#\u{200E}include \"/x\"\n",
            "\u{2E2F}asm(\"\");\n",
            // Universal character names can spell an identifier.
            "#\\u0069nclude \"/x\"\n",
            "void f() { \\u0061sm(\"\"); }\n",
        ] {
            let v = cpp_rejected(src);
            assert!(v.message.contains("not allowed"), "{src:?}: {v}");
        }
        check_cpp_source("// caf\u{e9}\nstatic const char* s = \"caf\u{e9}\";\n")
            .expect("Unicode in comments and literals must pass");
    }

    #[test]
    fn prr_085_cpp_rejects_host_file_reads() {
        for src in [
            "#include \"/etc/hostname\"\n",
            "#include </etc/hostname>\n",
            "#include \"../../secret.h\"\n",
            "#include <eosio/../../../../x>\n",
            "#include \"C:\\\\x.h\"\n",
            "#include \"\\\\\\\\server\\\\share\\\\x\"\n",
            "  #  include_next \"/x\"\n",
            "#import \"/x\"\n",
            "#embed \"/x\"\n",
            "#__include_macros \"/x\"\n",
            "#/* c */include \"/x\"\n",
            "#/* multi\nline */include \"/x\"\n",
            "%:include \"/x\"\n",
            "#inc\\\nlude \"/x\"\n",
            "#include \\  \n\"/x\"\n",
            "#define P \"/x\"\n#include P\n",
            "#if __has_include(\"/x\")\n#endif\n",
            "#pragma include_alias(\"a.h\", \"/x\")\n",
            "_Pragma(\"include_alias(\\\"a.h\\\", \\\"/x\\\")\")\n",
            "asm(\".incbin \\\"/x\\\"\");\n",
            "void f() { __asm__(\"\"); }\n",
            "#define CAT(a, b) a##b\n",
            "#define CAT(a, b) a%:%:b\n",
            "const char* s = R\"(x)\";\n",
            "??=include \"/x\"\n",
            // A string containing `/*` must not hide the next line's directive.
            "const char* s = \"/*\";\n#include \"/x\"\n// */\n",
        ] {
            let v = cpp_rejected(src);
            assert!(v.message.contains("not allowed"), "{src:?}: {v}");
        }
    }

    #[test]
    fn prr_085_cpp_reports_original_line_after_splice() {
        let v = cpp_rejected("int a;\n#define X 1 \\\n  + 2\n#include \"/x\"\n");
        assert_eq!(v.line, 4);
    }

    #[test]
    fn prr_085_cpp_allows_regular_contract() {
        let src = r##"#include <eosio/eosio.hpp>
#include "local_header.hpp"
#include <eosio/asset.hpp> // "/etc/hostname"
/* #include "/x" inside a comment */
#define STR(x) #x
using namespace eosio;
// asm in a comment and "asm" in a string are fine
static const char* msg = "#include \"/x\" __asm__";
static const int big = 1'000'000;
static const char q = '"';
class [[eosio::contract]] hello : public contract {
public:
  using contract::contract;
  [[eosio::action]] void hi(name user) { print("Hello, ", user); }
};
"##;
        check_cpp_source(src).expect("benign CDT contract must pass");
    }
}
