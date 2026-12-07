//! Embedded `#![no_std]` pure-Rust Antelope smart contract SDK prelude.
//!
//! Automatically bundled alongside user/agent Rust contract code when compiling with
//! [`crate::types::CompilerFrontend::Rust`]. Exposes safe, zero-allocation wrappers
//! over Spring's `env.*` WebAssembly 1.0 MVP host intrinsics without requiring C++ CDT
//! or external crates.

/// Complete zero-dependency `#![no_std]` Rust Antelope SDK module source (`antelope_sdk.rs`).
///
/// NOTE: This string is guest smart contract source compiled by
/// `rustc --target wasm32-unknown-unknown` in a temporary directory; it is never
/// compiled into the host `antelope-playground` crate (which enforces `unsafe_code = "deny"`).
pub const ANTELOPE_RUST_SDK_SOURCE: &str = r#"// Auto-bundled zero-dependency Antelope `#![no_std]` smart contract SDK.
#![allow(dead_code, unused_imports)]

/// Raw Spring `env.*` WebAssembly host intrinsic declarations matching
/// `antelope-wasm-frontend::signatures::ENV_HOST_SIGNATURES` 1:1.
pub mod raw {
    #[link(wasm_import_module = "env")]
    extern "C" {
        // Action / execution context
        pub fn read_action_data(msg: *mut u8, len: u32) -> u32;
        pub fn action_data_size() -> u32;
        pub fn current_receiver() -> u64;
        pub fn set_action_return_value(data: *const u8, len: u32);

        // Authorization & accounts
        pub fn require_auth(name: u64);
        pub fn require_auth2(name: u64, permission: u64);
        pub fn has_auth(name: u64) -> i32;
        pub fn require_recipient(name: u64);
        pub fn is_account(name: u64) -> i32;

        // System context
        pub fn current_time() -> u64;
        pub fn publication_time() -> u64;
        pub fn get_sender() -> u64;

        // Diagnostics & assertions
        pub fn prints_l(cstr: *const u8, len: u32);
        pub fn printi(value: i64);
        pub fn printui(value: u64);
        pub fn printn(name: u64);
        pub fn printhex(data: *const u8, len: u32);
        pub fn eosio_assert(test: u32, msg: *const u8);
        pub fn eosio_assert_message(test: u32, msg: *const u8, len: u32);
        pub fn eosio_assert_code(test: u32, code: u64);

        // Multi-index primary i64 database table API
        pub fn db_store_i64(
            scope: u64,
            table: u64,
            payer: u64,
            id: u64,
            data: *const u8,
            len: u32,
        ) -> i32;
        pub fn db_update_i64(itr: i32, payer: u64, data: *const u8, len: u32);
        pub fn db_remove_i64(itr: i32);
        pub fn db_get_i64(itr: i32, data: *mut u8, len: u32) -> i32;
        pub fn db_next_i64(itr: i32, primary: *mut u64) -> i32;
        pub fn db_previous_i64(itr: i32, primary: *mut u64) -> i32;
        pub fn db_find_i64(code: u64, scope: u64, table: u64, id: u64) -> i32;
        pub fn db_lowerbound_i64(code: u64, scope: u64, table: u64, id: u64) -> i32;
        pub fn db_upperbound_i64(code: u64, scope: u64, table: u64, id: u64) -> i32;
        pub fn db_end_i64(code: u64, scope: u64, table: u64) -> i32;

        // Inline actions & crypto
        pub fn send_inline(serialized_action: *const u8, size: u32);
        pub fn sha256(data: *const u8, len: u32, hash: *mut u8);
    }
}

/// Pure-loop byte copy using volatile accesses so LLVM never lowers to bulk-memory `memory.copy`.
#[inline(never)]
pub fn copy_bytes(dst: &mut [u8], src: &[u8]) -> usize {
    let n = if dst.len() < src.len() {
        dst.len()
    } else {
        src.len()
    };
    let mut i = 0usize;
    while i < n {
        unsafe {
            let b = core::ptr::read_volatile(src.as_ptr().add(i));
            core::ptr::write_volatile(dst.as_mut_ptr().add(i), b);
        }
        i += 1;
    }
    n
}

/// Pure-loop byte zeroing using volatile stores so LLVM never lowers to bulk-memory `memory.fill`.
#[inline(never)]
pub fn zero_bytes(dst: &mut [u8]) {
    let mut i = 0usize;
    while i < dst.len() {
        unsafe {
            core::ptr::write_volatile(dst.as_mut_ptr().add(i), 0);
        }
        i += 1;
    }
}

/// Converts a single ASCII character to its 5-bit Antelope Base32 symbol (`0..=31`).
#[inline]
pub const fn char_to_symbol(c: u8) -> u64 {
    if c >= b'a' && c <= b'z' {
        (c - b'a') as u64 + 6
    } else if c >= b'1' && c <= b'5' {
        (c - b'1') as u64 + 1
    } else {
        0
    }
}

/// Compile-time Antelope Base32 name encoder (`eosio::name`), matching Spring's
/// `string_to_uint64_t` bit layout (12 x 5-bit chars + 1 x 4-bit 13th char).
#[inline]
pub const fn name(s: &str) -> u64 {
    let bytes = s.as_bytes();
    let mut n = 0u64;
    let mut i = 0usize;
    while i < bytes.len() && i < 12 {
        n |= (char_to_symbol(bytes[i]) & 0x1f) << (64 - 5 * (i + 1));
        i += 1;
    }
    if bytes.len() > 12 {
        n |= char_to_symbol(bytes[12]) & 0x0f;
    }
    n
}

/// Strongly typed 64-bit Antelope Base32 account/action/table name wrapper.
#[derive(Copy, Clone, PartialEq, Eq, PartialOrd, Ord, Default)]
#[repr(transparent)]
pub struct Name(pub u64);

impl Name {
    pub const EMPTY: Self = Self(0);

    #[inline]
    pub const fn new(s: &str) -> Self {
        Self(name(s))
    }

    #[inline]
    pub const fn from_raw(raw: u64) -> Self {
        Self(raw)
    }

    #[inline]
    pub const fn as_u64(self) -> u64 {
        self.0
    }

    #[inline]
    pub const fn is_empty(self) -> bool {
        self.0 == 0
    }
}

impl From<Name> for u64 {
    #[inline]
    fn from(n: Name) -> u64 {
        n.0
    }
}

impl From<u64> for Name {
    #[inline]
    fn from(v: u64) -> Self {
        Self(v)
    }
}

// ============================================================================
// Action, Authorization & System Context Wrappers
// ============================================================================

/// Returns the byte length of the current action's serialized payload.
#[inline]
pub fn action_data_size() -> usize {
    unsafe { raw::action_data_size() as usize }
}

/// Copies the current action's serialized payload into `buf`, returning bytes read.
#[inline]
pub fn read_action_data(buf: &mut [u8]) -> usize {
    unsafe { raw::read_action_data(buf.as_mut_ptr(), buf.len() as u32) as usize }
}

/// Asserts that `account` has signed the current action.
#[inline]
pub fn require_auth(account: u64) {
    unsafe { raw::require_auth(account) };
}

/// Asserts that `account@permission` has signed the current action.
#[inline]
pub fn require_auth2(account: u64, permission: u64) {
    unsafe { raw::require_auth2(account, permission) };
}

/// Returns `true` if `account` authorized the current action.
#[inline]
pub fn has_auth(account: u64) -> bool {
    unsafe { raw::has_auth(account) != 0 }
}

/// Adds `account` to the notification recipient set for the current action.
#[inline]
pub fn require_recipient(account: u64) {
    unsafe { raw::require_recipient(account) };
}

/// Returns `true` if `account` exists on chain.
#[inline]
pub fn is_account(account: u64) -> bool {
    unsafe { raw::is_account(account) != 0 }
}

/// Returns the account currently executing this `apply` invocation.
#[inline]
pub fn current_receiver() -> u64 {
    unsafe { raw::current_receiver() }
}

/// Returns the current block timestamp in microseconds since the Unix epoch.
#[inline]
pub fn current_time() -> u64 {
    unsafe { raw::current_time() }
}

/// Returns the transaction publication timestamp in microseconds since the Unix epoch.
#[inline]
pub fn publication_time() -> u64 {
    unsafe { raw::publication_time() }
}

/// Returns the inline action sender account (or `0` for top-level actions).
#[inline]
pub fn get_sender() -> u64 {
    unsafe { raw::get_sender() }
}

/// Sets the action return value bytes (`ACTION_RETURN_VALUE` protocol feature).
#[inline]
pub fn set_action_return_value(data: &[u8]) {
    unsafe { raw::set_action_return_value(data.as_ptr(), data.len() as u32) };
}

/// Dispatches an FC-serialized inline action.
#[inline]
pub fn send_inline(serialized_action: &[u8]) {
    unsafe { raw::send_inline(serialized_action.as_ptr(), serialized_action.len() as u32) };
}

/// Computes SHA-256 over `data` using the host `env.sha256` intrinsic.
#[inline]
pub fn sha256(data: &[u8]) -> [u8; 32] {
    let mut out = [0u8; 32];
    unsafe { raw::sha256(data.as_ptr(), data.len() as u32, out.as_mut_ptr()) };
    out
}

// ============================================================================
// Diagnostics & Assertions
// ============================================================================

/// Writes UTF-8 text to the contract console (`env.prints_l`).
#[inline]
pub fn print_str(s: &str) {
    unsafe { raw::prints_l(s.as_ptr(), s.len() as u32) };
}

/// Writes a signed 64-bit integer to the contract console (`env.printi`).
#[inline]
pub fn print_i64(value: i64) {
    unsafe { raw::printi(value) };
}

/// Writes an unsigned 64-bit integer to the contract console (`env.printui`).
#[inline]
pub fn print_u64(value: u64) {
    unsafe { raw::printui(value) };
}

/// Writes a Base32 Antelope name to the contract console (`env.printn`).
#[inline]
pub fn print_name(value: u64) {
    unsafe { raw::printn(value) };
}

/// Writes lowercase hex bytes to the contract console (`env.printhex`).
#[inline]
pub fn print_hex(data: &[u8]) {
    unsafe { raw::printhex(data.as_ptr(), data.len() as u32) };
}

/// Cold assertion failure path forwarding a NUL-terminated message to `env.eosio_assert(0, ...)`.
#[cold]
#[inline(never)]
pub fn assert_fail(msg: &str) -> ! {
    let bytes = msg.as_bytes();
    let mut buf = [0u8; 256];
    let n = if bytes.len() < 255 { bytes.len() } else { 255 };
    copy_bytes(&mut buf[..n], &bytes[..n]);
    buf[n] = 0;
    unsafe { raw::eosio_assert(0, buf.as_ptr()) };
    loop {}
}

/// Asserts that `cond` is true, aborting the action with `msg` via `env.eosio_assert` otherwise.
#[inline]
pub fn check(cond: bool, msg: &str) {
    if !cond {
        assert_fail(msg);
    }
}

/// Asserts that `cond` is true, aborting the action with numeric `code` via `env.eosio_assert_code`.
#[inline]
pub fn check_code(cond: bool, code: u64) {
    if !cond {
        unsafe { raw::eosio_assert_code(0, code) };
    }
}

// ============================================================================
// Multi-Index Primary i64 Table API
// ============================================================================

/// Safe wrapper over Spring's primary `i64` multi-index table intrinsics (`db_*_i64`).
#[derive(Copy, Clone)]
pub struct TableI64 {
    pub code: u64,
    pub scope: u64,
    pub table: u64,
}

impl TableI64 {
    /// Constructs a handle for `(code, scope, table)`.
    #[inline]
    pub const fn new(code: u64, scope: u64, table: u64) -> Self {
        Self { code, scope, table }
    }

    /// Finds the row with `primary_key`. Returns `>= 0` iterator if found, or `< 0` if absent.
    #[inline]
    pub fn find(&self, primary_key: u64) -> i32 {
        unsafe { raw::db_find_i64(self.code, self.scope, self.table, primary_key) }
    }

    /// Reads the raw bytes of the row at `itr` into `buf`, returning bytes copied
    /// (or the full row byte length when `buf` is empty).
    #[inline]
    pub fn get(&self, itr: i32, buf: &mut [u8]) -> usize {
        let n = unsafe { raw::db_get_i64(itr, buf.as_mut_ptr(), buf.len() as u32) };
        if n > 0 { n as usize } else { 0 }
    }

    /// Inserts a new row keyed by `primary_key`, billed to `payer`, returning its iterator.
    #[inline]
    pub fn store(&self, payer: u64, primary_key: u64, data: &[u8]) -> i32 {
        unsafe {
            raw::db_store_i64(
                self.scope,
                self.table,
                payer,
                primary_key,
                data.as_ptr(),
                data.len() as u32,
            )
        }
    }

    /// Updates the existing row at `itr` with new `data` (`payer == 0` keeps the current payer).
    #[inline]
    pub fn update(&self, itr: i32, payer: u64, data: &[u8]) {
        unsafe { raw::db_update_i64(itr, payer, data.as_ptr(), data.len() as u32) };
    }

    /// Removes the existing row at `itr`.
    #[inline]
    pub fn remove(&self, itr: i32) {
        unsafe { raw::db_remove_i64(itr) };
    }

    /// Returns an iterator to the first row with primary key `>= id` (or `< 0` if end).
    #[inline]
    pub fn lower_bound(&self, id: u64) -> i32 {
        unsafe { raw::db_lowerbound_i64(self.code, self.scope, self.table, id) }
    }

    /// Returns an iterator to the first row with primary key `> id` (or `< 0` if end).
    #[inline]
    pub fn upper_bound(&self, id: u64) -> i32 {
        unsafe { raw::db_upperbound_i64(self.code, self.scope, self.table, id) }
    }

    /// Advances `itr` to the next row, returning `(next_itr, next_primary_key)`.
    #[inline]
    pub fn next(&self, itr: i32) -> (i32, u64) {
        let mut primary: u64 = 0;
        let next = unsafe { raw::db_next_i64(itr, &mut primary as *mut u64) };
        (next, primary)
    }

    /// Moves `itr` to the previous row, returning `(prev_itr, prev_primary_key)`.
    #[inline]
    pub fn previous(&self, itr: i32) -> (i32, u64) {
        let mut primary: u64 = 0;
        let prev = unsafe { raw::db_previous_i64(itr, &mut primary as *mut u64) };
        (prev, primary)
    }

    /// Returns the end-iterator sentinel (`< 0`) for this `(code, scope, table)`.
    #[inline]
    pub fn end(&self) -> i32 {
        unsafe { raw::db_end_i64(self.code, self.scope, self.table) }
    }
}

// ============================================================================
// Zero-Allocation Binary Little-Endian Reader & Writer (Antelope FC Wire Format)
// ============================================================================

/// Zero-allocation little-endian binary reader for action payloads and table rows.
pub struct Reader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    #[inline]
    pub const fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    #[inline]
    pub const fn pos(&self) -> usize {
        self.pos
    }

    #[inline]
    pub const fn remaining(&self) -> usize {
        self.buf.len().saturating_sub(self.pos)
    }

    #[inline]
    pub fn read_fixed(&mut self, len: usize) -> Option<&'a [u8]> {
        let end = self.pos.checked_add(len)?;
        if end > self.buf.len() {
            return None;
        }
        let slice = &self.buf[self.pos..end];
        self.pos = end;
        Some(slice)
    }

    #[inline]
    pub fn read_u8(&mut self) -> Option<u8> {
        let s = self.read_fixed(1)?;
        Some(s[0])
    }

    #[inline]
    pub fn read_bool(&mut self) -> Option<bool> {
        Some(self.read_u8()? != 0)
    }

    #[inline]
    pub fn read_u16(&mut self) -> Option<u16> {
        let s = self.read_fixed(2)?;
        Some(u16::from_le_bytes([s[0], s[1]]))
    }

    #[inline]
    pub fn read_u32(&mut self) -> Option<u32> {
        let s = self.read_fixed(4)?;
        Some(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
    }

    #[inline]
    pub fn read_i32(&mut self) -> Option<i32> {
        self.read_u32().map(|v| v as i32)
    }

    #[inline]
    pub fn read_u64(&mut self) -> Option<u64> {
        let s = self.read_fixed(8)?;
        Some(u64::from_le_bytes([
            s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7],
        ]))
    }

    #[inline]
    pub fn read_i64(&mut self) -> Option<i64> {
        self.read_u64().map(|v| v as i64)
    }

    #[inline]
    pub fn read_name(&mut self) -> Option<u64> {
        self.read_u64()
    }

    /// Reads an Antelope FC unsigned LEB128 (`varuint32`).
    pub fn read_varuint32(&mut self) -> Option<u32> {
        let mut val = 0u32;
        let mut shift = 0u32;
        let mut step = 0u32;
        while step < 5 {
            let b = self.read_u8()?;
            if step == 4 && (b & 0xf0) != 0 {
                return None;
            }
            val |= ((b & 0x7f) as u32) << shift;
            if (b & 0x80) == 0 {
                return Some(val);
            }
            shift += 7;
            step += 1;
        }
        None
    }

    /// Reads a length-prefixed byte slice (`varuint32` length + raw bytes).
    #[inline]
    pub fn read_bytes(&mut self) -> Option<&'a [u8]> {
        let len = self.read_varuint32()? as usize;
        self.read_fixed(len)
    }

    /// Reads a length-prefixed UTF-8 string (`varuint32` length + UTF-8 bytes).
    #[inline]
    pub fn read_str(&mut self) -> Option<&'a str> {
        let bytes = self.read_bytes()?;
        core::str::from_utf8(bytes).ok()
    }
}

/// Zero-allocation little-endian binary writer for action payloads and table rows.
pub struct Writer<'a> {
    buf: &'a mut [u8],
    pos: usize,
}

impl<'a> Writer<'a> {
    #[inline]
    pub fn new(buf: &'a mut [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    #[inline]
    pub const fn len(&self) -> usize {
        self.pos
    }

    #[inline]
    pub const fn is_empty(&self) -> bool {
        self.pos == 0
    }

    #[inline]
    pub fn as_bytes(&self) -> &[u8] {
        &self.buf[..self.pos]
    }

    #[inline]
    pub fn write_fixed(&mut self, data: &[u8]) -> bool {
        let end = match self.pos.checked_add(data.len()) {
            Some(e) if e <= self.buf.len() => e,
            _ => return false,
        };
        copy_bytes(&mut self.buf[self.pos..end], data);
        self.pos = end;
        true
    }

    #[inline]
    pub fn write_u8(&mut self, v: u8) -> bool {
        self.write_fixed(&[v])
    }

    #[inline]
    pub fn write_bool(&mut self, v: bool) -> bool {
        self.write_u8(if v { 1 } else { 0 })
    }

    #[inline]
    pub fn write_u16(&mut self, v: u16) -> bool {
        self.write_fixed(&v.to_le_bytes())
    }

    #[inline]
    pub fn write_u32(&mut self, v: u32) -> bool {
        self.write_fixed(&v.to_le_bytes())
    }

    #[inline]
    pub fn write_i32(&mut self, v: i32) -> bool {
        self.write_fixed(&v.to_le_bytes())
    }

    #[inline]
    pub fn write_u64(&mut self, v: u64) -> bool {
        self.write_fixed(&v.to_le_bytes())
    }

    #[inline]
    pub fn write_i64(&mut self, v: i64) -> bool {
        self.write_fixed(&v.to_le_bytes())
    }

    #[inline]
    pub fn write_name(&mut self, n: u64) -> bool {
        self.write_u64(n)
    }

    /// Writes an Antelope FC unsigned LEB128 (`varuint32`).
    pub fn write_varuint32(&mut self, mut v: u32) -> bool {
        loop {
            let mut b = (v & 0x7f) as u8;
            v >>= 7;
            if v != 0 {
                b |= 0x80;
            }
            if !self.write_u8(b) {
                return false;
            }
            if v == 0 {
                return true;
            }
        }
    }

    /// Writes a length-prefixed byte slice (`varuint32` length + raw bytes).
    #[inline]
    pub fn write_bytes(&mut self, data: &[u8]) -> bool {
        self.write_varuint32(data.len() as u32) && self.write_fixed(data)
    }

    /// Writes a length-prefixed UTF-8 string (`varuint32` length + UTF-8 bytes).
    #[inline]
    pub fn write_str(&mut self, s: &str) -> bool {
        self.write_bytes(s.as_bytes())
    }
}
"#;

/// Default `#[panic_handler]` snippet bundled into `antelope_sdk.rs` unless the user
/// defines a custom `#[panic_handler]` in their contract source.
pub const ANTELOPE_RUST_PANIC_HANDLER: &str = r#"
#[panic_handler]
fn antelope_playground_panic(info: &core::panic::PanicInfo) -> ! {
    let msg = info.message().as_str().unwrap_or("contract panic");
    assert_fail(msg);
}
"#;

/// Prepared guest Rust crate files ready to pass to `rustc --target wasm32-unknown-unknown`.
#[derive(Debug, Clone)]
pub struct WrappedRustContract {
    /// Contents of `lib.rs` (crate root wrapping the user contract source).
    pub lib_rs: String,
    /// Contents of `antelope_sdk.rs` (the bundled zero-dependency SDK module).
    pub sdk_rs: String,
    /// Number of header lines prepended before line 1 of the user source in `lib.rs`.
    /// Subtracting this offset maps `rustc` diagnostics back to exact 1-based user line numbers.
    pub header_lines: u32,
}

/// Wraps a user/agent `#![no_std]` Rust smart contract with `antelope_sdk` while preserving
/// exact 1:1 line-number alignment for compiler diagnostics.
///
/// - Users may freely include or omit `#![no_std]`, `#![no_main]`, `use antelope_sdk::*;`,
///   and `#[panic_handler]`.
/// - The SDK module is declared in the crate-root footer so user inner attributes (`#![...]`)
///   and module doc comments (`//!`) remain valid at the top of the crate.
pub fn wrap_rust_contract_source(user_source: &str) -> WrappedRustContract {
    // Sanitize duplicate `#![no_std]` and `#![no_main]` lines in place without shifting line counts.
    let mut sanitized_user = String::with_capacity(user_source.len() + 64);
    for (idx, line) in user_source.split('\n').enumerate() {
        if idx > 0 {
            sanitized_user.push('\n');
        }
        let trimmed = line.trim();
        if trimmed == "#![no_std]" || trimmed == "#![no_main]" {
            sanitized_user.push_str("// [playground] ");
            sanitized_user.push_str(line);
        } else {
            sanitized_user.push_str(line);
        }
    }

    let user_has_glob_import =
        user_source.contains("antelope_sdk::*") || user_source.contains("crate::antelope_sdk::*");
    let user_has_panic_handler = user_source.contains("#[panic_handler]");

    const HEADER: &str = "#![no_std]\n#![no_main]\n#![allow(dead_code, unused_imports)]\n";
    let header_lines = 3u32;

    let mut lib_rs = String::with_capacity(HEADER.len() + sanitized_user.len() + 128);
    lib_rs.push_str(HEADER);
    lib_rs.push_str(&sanitized_user);
    lib_rs.push_str("\n\nmod antelope_sdk;\n");
    if !user_has_glob_import {
        lib_rs.push_str("use antelope_sdk::*;\n");
    }

    let mut sdk_rs = String::with_capacity(
        ANTELOPE_RUST_SDK_SOURCE.len() + ANTELOPE_RUST_PANIC_HANDLER.len() + 8,
    );
    sdk_rs.push_str(ANTELOPE_RUST_SDK_SOURCE);
    if !user_has_panic_handler {
        sdk_rs.push_str(ANTELOPE_RUST_PANIC_HANDLER);
    }

    WrappedRustContract {
        lib_rs,
        sdk_rs,
        header_lines,
    }
}
