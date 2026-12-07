//! Built-in starter smart contract templates (`hello_wat`, `counter_rs`, `vault_audit_rs`)
//! complete with source code, canonical `eosio::abi/1.2` JSON, sample actions, and security
//! audit invariant rules.

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::fuzzer::InvariantRule;
use crate::sandbox::ActionRequest;
use crate::types::CompilerFrontend;

/// Compiles a WebAssembly Text (`.wat`) template source string into raw `.wasm` bytecode.
pub fn compile_wat_source(wat_source: &str) -> Result<Vec<u8>> {
    wat::parse_str(wat_source).context("failed parsing WAT template source")
}

/// Self-contained starter contract template ready for compiling, deploying, and fuzzing.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContractTemplate {
    pub id: String,
    pub title: String,
    pub description: String,
    pub frontend: CompilerFrontend,
    pub source: String,
    pub abi_json: String,
    pub sample_actions: Vec<ActionRequest>,
    pub sample_invariants: Vec<InvariantRule>,
}

/// Returns the built-in catalog of all 3 starter templates (`hello_wat`, `counter_rs`,
/// and `vault_audit_rs` in safe mode by default).
#[must_use]
pub fn all_templates() -> Vec<ContractTemplate> {
    vec![
        hello_wat_template(),
        counter_rs_template(),
        vault_audit_rs_template(false),
    ]
}

/// Looks up a starter template by ID (`"hello_wat"`, `"counter_rs"`, `"vault_audit_rs"`,
/// or `"vault_audit_rs_vulnerable"`).
#[must_use]
pub fn get_template(id: &str) -> Option<ContractTemplate> {
    match id.trim().to_ascii_lowercase().as_str() {
        "hello_wat" => Some(hello_wat_template()),
        "counter_rs" => Some(counter_rs_template()),
        "vault_audit_rs" | "vault_audit_rs_safe" => Some(vault_audit_rs_template(false)),
        "vault_audit_rs_vulnerable" | "vault_vuln" => Some(vault_audit_rs_template(true)),
        _ => None,
    }
}

/// Minimal zero-dependency WebAssembly Text (`.wat`) contract demonstrating `prints`,
/// `require_auth`, `db_store_i64` / `db_update_i64` / `db_remove_i64`, and
/// `set_action_return_value`. Compiles in `< 1 ms` and passes strict Spring `(0, 0)` MVP checks.
#[must_use]
pub fn hello_wat_template() -> ContractTemplate {
    ContractTemplate {
        id: "hello_wat".to_owned(),
        title: "Hello World (Zero-Dep WAT)".to_owned(),
        description:
            "Minimal strict MVP WebAssembly Text contract with console output (`prints`), \
                      primary multi-index table storage (`greets`), row erasure (`erase`), and \
                      action return value (`set_action_return_value`)."
                .to_owned(),
        frontend: CompilerFrontend::Wat,
        source: HELLO_WAT_SOURCE.to_owned(),
        abi_json: HELLO_WAT_ABI_JSON.to_owned(),
        sample_actions: vec![
            ActionRequest::json("dev", "hi", "alice", json!({ "user": "alice" })),
            ActionRequest::json("dev", "hi", "alice", json!({ "user": "alice" })),
            ActionRequest::json("dev", "erase", "alice", json!({ "user": "alice" })),
        ],
        sample_invariants: vec![
            InvariantRule::RowCountLte {
                code: "dev".to_owned(),
                scope: "dev".to_owned(),
                table: "greets".to_owned(),
                max_rows: 100,
            },
            InvariantRule::NoUnexpectedTraps,
        ],
    }
}

/// Clean `#![no_std]` pure-Rust Antelope smart contract using `antelope_sdk`'s `TableI64`,
/// `require_auth`, `print_str`, `Reader`, and `Writer` with `//@abi` annotations.
#[must_use]
pub fn counter_rs_template() -> ContractTemplate {
    ContractTemplate {
        id: "counter_rs".to_owned(),
        title: "Counter (Rust no_std SDK)".to_owned(),
        description: "Zero-dependency `#![no_std]` Rust Antelope contract using `antelope_sdk` \
                      `TableI64`, `require_auth`, `print_str`, checked overflow guards, and \
                      `//@abi` auto-ABI annotations."
            .to_owned(),
        frontend: CompilerFrontend::Rust,
        source: COUNTER_RS_SOURCE.to_owned(),
        abi_json: COUNTER_RS_ABI_JSON.to_owned(),
        sample_actions: vec![
            ActionRequest::json(
                "dev",
                "inc",
                "alice",
                json!({ "user": "alice", "delta": 5 }),
            ),
            ActionRequest::json("dev", "reset", "alice", json!({ "user": "alice" })),
        ],
        sample_invariants: vec![
            InvariantRule::TableFieldNonNegative {
                code: "dev".to_owned(),
                scope: "dev".to_owned(),
                table: "counts".to_owned(),
                field: "count".to_owned(),
            },
            InvariantRule::NoUnexpectedTraps,
        ],
    }
}

/// Realistic deposit/withdraw `#![no_std]` Rust vault contract with an optional `vulnerable` toggle.
///
/// When `vulnerable == true`, `withdraw(owner, amount)` intentionally omits `require_auth(owner)`
/// so developers and AI agents can watch [`crate::fuzzer::InvariantFuzzer`] immediately discover
/// and minimize the unauthorized-withdrawal exploit counterexample!
#[must_use]
pub fn vault_audit_rs_template(vulnerable: bool) -> ContractTemplate {
    let auth_line = if vulnerable {
        "            // AUDIT BUG (vulnerable mode): missing `require_auth(owner);`!"
    } else {
        "            require_auth(owner);"
    };

    let source = format!(
        r#"//@abi action deposit(owner:name, amount:int64)
//@abi action withdraw(owner:name, amount:int64)
//@abi table balances i64 {{ owner:name, balance:int64 }}

use antelope_sdk::*;

#[no_mangle]
pub extern "C" fn apply(receiver: u64, code: u64, action: u64) {{
    if code != receiver {{
        return;
    }}
    let mut buf = [0u8; 64];
    let n = read_action_data(&mut buf);
    let mut reader = Reader::new(&buf[..n]);
    let table = TableI64::new(receiver, receiver, name("balances"));

    if action == name("deposit") {{
        let owner = match reader.read_name() {{
            Some(v) => v,
            None => {{
                check(false, "missing owner");
                return;
            }}
        }};
        let amount = match reader.read_i64() {{
            Some(v) => v,
            None => {{
                check(false, "missing amount");
                return;
            }}
        }};
        require_auth(owner);
        check(amount > 0, "deposit amount must be positive");

        let mut row_buf = [0u8; 16];
        let itr = table.find(owner);
        let new_balance = if itr < 0 {{
            amount
        }} else {{
            let got = table.get(itr, &mut row_buf);
            check(got >= 16, "corrupt balance row");
            let mut rr = Reader::new(&row_buf[..got]);
            let _stored_owner = rr.read_name().unwrap_or(0);
            let current = rr.read_i64().unwrap_or(0);
            match current.checked_add(amount) {{
                Some(v) => v,
                None => {{
                    check(false, "balance overflow");
                    0
                }}
            }}
        }};

        let mut out = [0u8; 16];
        let mut w = Writer::new(&mut out);
        check(w.write_name(owner) && w.write_i64(new_balance), "encode row failed");
        if itr < 0 {{
            table.store(owner, owner, w.as_bytes());
        }} else {{
            table.update(itr, owner, w.as_bytes());
        }}
        print_str("vault deposit ok: ");
        print_i64(new_balance);
        print_str("\n");
    }} else if action == name("withdraw") {{
        let owner = match reader.read_name() {{
            Some(v) => v,
            None => {{
                check(false, "missing owner");
                return;
            }}
        }};
        let amount = match reader.read_i64() {{
            Some(v) => v,
            None => {{
                check(false, "missing amount");
                return;
            }}
        }};
{auth_line}
        check(amount > 0, "withdraw amount must be positive");

        let itr = table.find(owner);
        check(itr >= 0, "vault balance not found");
        let mut row_buf = [0u8; 16];
        let got = table.get(itr, &mut row_buf);
        check(got >= 16, "corrupt balance row");
        let mut rr = Reader::new(&row_buf[..got]);
        let _stored_owner = rr.read_name().unwrap_or(0);
        let current = rr.read_i64().unwrap_or(0);
        check(current >= amount, "insufficient vault balance");

        let remaining = current - amount;
        if remaining == 0 {{
            table.remove(itr);
        }} else {{
            let mut out = [0u8; 16];
            let mut w = Writer::new(&mut out);
            check(w.write_name(owner) && w.write_i64(remaining), "encode row failed");
            table.update(itr, 0, w.as_bytes());
        }}
        print_str("vault withdraw ok: ");
        print_i64(remaining);
        print_str("\n");
    }}
}}
"#
    );

    ContractTemplate {
        id: if vulnerable {
            "vault_audit_rs_vulnerable".to_owned()
        } else {
            "vault_audit_rs".to_owned()
        },
        title: if vulnerable {
            "Vault Security Audit (Vulnerable Mode)".to_owned()
        } else {
            "Vault Security Audit (Patched Mode)".to_owned()
        },
        description: if vulnerable {
            "Deposit/withdraw `#![no_std]` Rust vault contract with an intentional missing \
             `require_auth(owner)` vulnerability in `withdraw` for live invariant-fuzzer exploit \
             demonstration."
                .to_owned()
        } else {
            "Hardened deposit/withdraw `#![no_std]` Rust vault contract enforcing `require_auth`, \
             strict positive-amount checks, overflow guards, and non-negative balance invariants."
                .to_owned()
        },
        frontend: CompilerFrontend::Rust,
        source,
        abi_json: VAULT_AUDIT_ABI_JSON.to_owned(),
        sample_actions: vec![
            ActionRequest::json(
                "dev",
                "deposit",
                "alice",
                json!({ "owner": "alice", "amount": 100 }),
            ),
            ActionRequest::json(
                "dev",
                "withdraw",
                "alice",
                json!({ "owner": "alice", "amount": 25 }),
            ),
        ],
        sample_invariants: vec![
            InvariantRule::TableFieldNonNegative {
                code: "dev".to_owned(),
                scope: "dev".to_owned(),
                table: "balances".to_owned(),
                field: "balance".to_owned(),
            },
            InvariantRule::ActionMustReject {
                account: "dev".to_owned(),
                action: "withdraw".to_owned(),
                forbidden_actor: "bob".to_owned(),
                args_json: json!({ "owner": "alice", "amount": 10 }),
            },
            InvariantRule::NoUnexpectedTraps,
        ],
    }
}

/// Companion strict-MVP WAT implementation of the exact same `vault_audit` deposit/withdraw
/// contract (`VAULT_AUDIT_ABI_JSON`), compiling in `< 1 ms` with `wat::parse_str` for instant
/// offline invariant-fuzzer demonstrations and unit/integration tests.
#[must_use]
pub fn vault_audit_wat_source(vulnerable: bool) -> String {
    let withdraw_auth = if vulnerable {
        "      ;; AUDIT BUG (vulnerable): intentionally omits (call $require_auth (local.get $owner))"
    } else {
        "      (call $require_auth (local.get $owner))"
    };

    format!(
        r#"(module
  (import "env" "read_action_data" (func $read_action_data (param i32 i32) (result i32)))
  (import "env" "require_auth" (func $require_auth (param i64)))
  (import "env" "eosio_assert" (func $eosio_assert (param i32 i32)))
  (import "env" "prints" (func $prints (param i32)))
  (import "env" "db_find_i64" (func $db_find_i64 (param i64 i64 i64 i64) (result i32)))
  (import "env" "db_get_i64" (func $db_get_i64 (param i32 i32 i32) (result i32)))
  (import "env" "db_store_i64" (func $db_store_i64 (param i64 i64 i64 i64 i32 i32) (result i32)))
  (import "env" "db_update_i64" (func $db_update_i64 (param i32 i64 i32 i32)))
  (import "env" "db_remove_i64" (func $db_remove_i64 (param i32)))

  (memory 1)
  (data (i32.const 0)   "amount must be positive\00")
  (data (i32.const 32)  "vault balance not found\00")
  (data (i32.const 64)  "insufficient vault balance\00")
  (data (i32.const 96)  "expected 16-byte payload\00")
  (data (i32.const 128) "vault deposit ok\n\00")
  (data (i32.const 160) "vault withdraw ok\n\00")

  ;; Action constants:
  ;;   deposit  = 0x4aab4c3b20000000
  ;;   withdraw = 0xe3b2d4dcdc000000
  ;; Table constant:
  ;;   balances = 0x39a269a158000000
  (func (export "apply") (param $receiver i64) (param $code i64) (param $action i64)
    (local $n i32)
    (local $owner i64)
    (local $amount i64)
    (local $itr i32)
    (local $cur i64)
    (local $next i64)

    (if (i64.ne (local.get $code) (local.get $receiver))
      (then (return))
    )

    ;; deposit(owner: name, amount: int64)
    (if (i64.eq (local.get $action) (i64.const 0x4aab4c3b20000000))
      (then
        (local.set $n (call $read_action_data (i32.const 256) (i32.const 16)))
        (call $eosio_assert (i32.ge_u (local.get $n) (i32.const 16)) (i32.const 96))
        (local.set $owner (i64.load (i32.const 256)))
        (local.set $amount (i64.load (i32.const 264)))
        (call $require_auth (local.get $owner))
        (call $eosio_assert (i64.gt_s (local.get $amount) (i64.const 0)) (i32.const 0))

        (local.set $itr (call $db_find_i64
          (local.get $receiver)
          (local.get $receiver)
          (i64.const 0x39a269a158000000)
          (local.get $owner)
        ))
        (if (i32.lt_s (local.get $itr) (i32.const 0))
          (then
            (i64.store (i32.const 320) (local.get $owner))
            (i64.store (i32.const 328) (local.get $amount))
            (drop (call $db_store_i64
              (local.get $receiver)
              (i64.const 0x39a269a158000000)
              (local.get $owner)
              (local.get $owner)
              (i32.const 320)
              (i32.const 16)
            ))
          )
          (else
            (drop (call $db_get_i64 (local.get $itr) (i32.const 320) (i32.const 16)))
            (local.set $cur (i64.load (i32.const 328)))
            (local.set $next (i64.add (local.get $cur) (local.get $amount)))
            (i64.store (i32.const 320) (local.get $owner))
            (i64.store (i32.const 328) (local.get $next))
            (call $db_update_i64
              (local.get $itr)
              (local.get $owner)
              (i32.const 320)
              (i32.const 16)
            )
          )
        )
        (call $prints (i32.const 128))
        (return)
      )
    )

    ;; withdraw(owner: name, amount: int64)
    (if (i64.eq (local.get $action) (i64.const 0xe3b2d4dcdc000000))
      (then
        (local.set $n (call $read_action_data (i32.const 256) (i32.const 16)))
        (call $eosio_assert (i32.ge_u (local.get $n) (i32.const 16)) (i32.const 96))
        (local.set $owner (i64.load (i32.const 256)))
        (local.set $amount (i64.load (i32.const 264)))
{withdraw_auth}
        (call $eosio_assert (i64.gt_s (local.get $amount) (i64.const 0)) (i32.const 0))

        (local.set $itr (call $db_find_i64
          (local.get $receiver)
          (local.get $receiver)
          (i64.const 0x39a269a158000000)
          (local.get $owner)
        ))
        (call $eosio_assert (i32.ge_s (local.get $itr) (i32.const 0)) (i32.const 32))
        (drop (call $db_get_i64 (local.get $itr) (i32.const 320) (i32.const 16)))
        (local.set $cur (i64.load (i32.const 328)))
        (call $eosio_assert (i64.ge_s (local.get $cur) (local.get $amount)) (i32.const 64))
        (local.set $next (i64.sub (local.get $cur) (local.get $amount)))

        (if (i64.eqz (local.get $next))
          (then
            (call $db_remove_i64 (local.get $itr))
          )
          (else
            (i64.store (i32.const 320) (local.get $owner))
            (i64.store (i32.const 328) (local.get $next))
            (call $db_update_i64
              (local.get $itr)
              (i64.const 0)
              (i32.const 320)
              (i32.const 16)
            )
          )
        )
        (call $prints (i32.const 160))
        (return)
      )
    )
  )
)
"#
    )
}

/// Canonical `eosio::abi/1.2` JSON for `hello_wat`.
pub const HELLO_WAT_ABI_JSON: &str = r#"{
  "version": "eosio::abi/1.2",
  "types": [],
  "structs": [
    {
      "name": "hi",
      "base": "",
      "fields": [
        { "name": "user", "type": "name" }
      ]
    },
    {
      "name": "erase",
      "base": "",
      "fields": [
        { "name": "user", "type": "name" }
      ]
    },
    {
      "name": "greet_row",
      "base": "",
      "fields": [
        { "name": "user", "type": "name" },
        { "name": "count", "type": "uint64" }
      ]
    }
  ],
  "actions": [
    { "name": "hi", "type": "hi", "ricardian_contract": "" },
    { "name": "erase", "type": "erase", "ricardian_contract": "" }
  ],
  "tables": [
    {
      "name": "greets",
      "index_type": "i64",
      "key_names": [],
      "key_types": [],
      "type": "greet_row"
    }
  ],
  "ricardian_clauses": [],
  "error_messages": [],
  "abi_extensions": [],
  "variants": [],
  "action_results": [
    { "name": "hi", "result_type": "uint64" }
  ]
}"#;

/// Strict WebAssembly 1.0 MVP WAT source for `hello_wat`.
pub const HELLO_WAT_SOURCE: &str = r#"(module
  (import "env" "prints" (func $prints (param i32)))
  (import "env" "read_action_data" (func $read_action_data (param i32 i32) (result i32)))
  (import "env" "require_auth" (func $require_auth (param i64)))
  (import "env" "eosio_assert" (func $eosio_assert (param i32 i32)))
  (import "env" "set_action_return_value" (func $set_action_return_value (param i32 i32)))
  (import "env" "db_find_i64" (func $db_find_i64 (param i64 i64 i64 i64) (result i32)))
  (import "env" "db_get_i64" (func $db_get_i64 (param i32 i32 i32) (result i32)))
  (import "env" "db_store_i64" (func $db_store_i64 (param i64 i64 i64 i64 i32 i32) (result i32)))
  (import "env" "db_update_i64" (func $db_update_i64 (param i32 i64 i32 i32)))
  (import "env" "db_remove_i64" (func $db_remove_i64 (param i32)))

  (memory 1)
  (data (i32.const 0)  "Hello from Antelope Playground!\n\00")
  (data (i32.const 64) "greeting row not found\00")
  (data (i32.const 96) "expected 8-byte name argument\00")

  ;; Action constants:
  ;;   hi     = 0x6b80000000000000
  ;;   erase  = 0x55cd850000000000
  ;; Table constant:
  ;;   greets = 0x65d4ace000000000
  (func (export "apply") (param $receiver i64) (param $code i64) (param $action i64)
    (local $n i32)
    (local $user i64)
    (local $itr i32)
    (local $count i64)

    (if (i64.ne (local.get $code) (local.get $receiver))
      (then (return))
    )

    ;; hi(user: name) -> uint64
    (if (i64.eq (local.get $action) (i64.const 0x6b80000000000000))
      (then
        (local.set $n (call $read_action_data (i32.const 256) (i32.const 8)))
        (call $eosio_assert (i32.ge_u (local.get $n) (i32.const 8)) (i32.const 96))
        (local.set $user (i64.load (i32.const 256)))
        (call $require_auth (local.get $user))
        (call $prints (i32.const 0))

        (local.set $itr (call $db_find_i64
          (local.get $receiver)
          (local.get $receiver)
          (i64.const 0x65d4ace000000000)
          (local.get $user)
        ))
        (if (i32.lt_s (local.get $itr) (i32.const 0))
          (then
            (local.set $count (i64.const 1))
            (i64.store (i32.const 256) (local.get $user))
            (i64.store (i32.const 264) (local.get $count))
            (drop (call $db_store_i64
              (local.get $receiver)
              (i64.const 0x65d4ace000000000)
              (local.get $user)
              (local.get $user)
              (i32.const 256)
              (i32.const 16)
            ))
          )
          (else
            (drop (call $db_get_i64 (local.get $itr) (i32.const 256) (i32.const 16)))
            (local.set $count (i64.add (i64.load (i32.const 264)) (i64.const 1)))
            (i64.store (i32.const 256) (local.get $user))
            (i64.store (i32.const 264) (local.get $count))
            (call $db_update_i64
              (local.get $itr)
              (local.get $user)
              (i32.const 256)
              (i32.const 16)
            )
          )
        )
        (call $set_action_return_value (i32.const 264) (i32.const 8))
        (return)
      )
    )

    ;; erase(user: name)
    (if (i64.eq (local.get $action) (i64.const 0x55cd850000000000))
      (then
        (local.set $n (call $read_action_data (i32.const 256) (i32.const 8)))
        (call $eosio_assert (i32.ge_u (local.get $n) (i32.const 8)) (i32.const 96))
        (local.set $user (i64.load (i32.const 256)))
        (call $require_auth (local.get $user))
        (local.set $itr (call $db_find_i64
          (local.get $receiver)
          (local.get $receiver)
          (i64.const 0x65d4ace000000000)
          (local.get $user)
        ))
        (call $eosio_assert (i32.ge_s (local.get $itr) (i32.const 0)) (i32.const 64))
        (call $db_remove_i64 (local.get $itr))
        (return)
      )
    )
  )
)
"#;

/// Canonical `eosio::abi/1.2` JSON for `counter_rs`.
pub const COUNTER_RS_ABI_JSON: &str = r#"{
  "version": "eosio::abi/1.2",
  "types": [],
  "structs": [
    {
      "name": "inc",
      "base": "",
      "fields": [
        { "name": "user", "type": "name" },
        { "name": "delta", "type": "uint64" }
      ]
    },
    {
      "name": "reset",
      "base": "",
      "fields": [
        { "name": "user", "type": "name" }
      ]
    },
    {
      "name": "count_row",
      "base": "",
      "fields": [
        { "name": "owner", "type": "name" },
        { "name": "count", "type": "uint64" }
      ]
    }
  ],
  "actions": [
    { "name": "inc", "type": "inc", "ricardian_contract": "" },
    { "name": "reset", "type": "reset", "ricardian_contract": "" }
  ],
  "tables": [
    {
      "name": "counts",
      "index_type": "i64",
      "key_names": [],
      "key_types": [],
      "type": "count_row"
    }
  ],
  "ricardian_clauses": [],
  "error_messages": [],
  "abi_extensions": [],
  "variants": [],
  "action_results": [
    { "name": "inc", "result_type": "uint64" }
  ]
}"#;

/// `#![no_std]` Rust Antelope counter contract targeting `antelope_sdk`.
pub const COUNTER_RS_SOURCE: &str = r#"//@abi action inc(user:name, delta:uint64) -> uint64
//@abi action reset(user:name)
//@abi table counts i64 { owner:name, count:uint64 }

use antelope_sdk::*;

#[no_mangle]
pub extern "C" fn apply(receiver: u64, code: u64, action: u64) {
    if code != receiver {
        return;
    }
    let mut buf = [0u8; 64];
    let n = read_action_data(&mut buf);
    let mut reader = Reader::new(&buf[..n]);
    let table = TableI64::new(receiver, receiver, name("counts"));

    if action == name("inc") {
        let user = match reader.read_name() {
            Some(v) => v,
            None => {
                check(false, "missing user");
                return;
            }
        };
        let delta = match reader.read_u64() {
            Some(v) => v,
            None => {
                check(false, "missing delta");
                return;
            }
        };
        require_auth(user);
        check(delta > 0, "delta must be > 0");

        let itr = table.find(user);
        let new_count = if itr < 0 {
            delta
        } else {
            let mut row_buf = [0u8; 16];
            let got = table.get(itr, &mut row_buf);
            check(got >= 16, "corrupt count row");
            let mut rr = Reader::new(&row_buf[..got]);
            let _owner = rr.read_name().unwrap_or(0);
            let current = rr.read_u64().unwrap_or(0);
            match current.checked_add(delta) {
                Some(v) => v,
                None => {
                    check(false, "counter overflow");
                    0
                }
            }
        };

        let mut out = [0u8; 16];
        let mut w = Writer::new(&mut out);
        check(w.write_name(user) && w.write_u64(new_count), "encode row failed");
        if itr < 0 {
            table.store(user, user, w.as_bytes());
        } else {
            table.update(itr, user, w.as_bytes());
        }

        print_str("counter incremented to ");
        print_u64(new_count);
        print_str("\n");

        let ret = new_count.to_le_bytes();
        set_action_return_value(&ret);
    } else if action == name("reset") {
        let user = match reader.read_name() {
            Some(v) => v,
            None => {
                check(false, "missing user");
                return;
            }
        };
        require_auth(user);
        let itr = table.find(user);
        check(itr >= 0, "counter row not found");
        table.remove(itr);
        print_str("counter reset\n");
    }
}
"#;

/// Canonical `eosio::abi/1.2` JSON for `vault_audit_rs` and `vault_audit_wat_source`.
pub const VAULT_AUDIT_ABI_JSON: &str = r#"{
  "version": "eosio::abi/1.2",
  "types": [],
  "structs": [
    {
      "name": "deposit",
      "base": "",
      "fields": [
        { "name": "owner", "type": "name" },
        { "name": "amount", "type": "int64" }
      ]
    },
    {
      "name": "withdraw",
      "base": "",
      "fields": [
        { "name": "owner", "type": "name" },
        { "name": "amount", "type": "int64" }
      ]
    },
    {
      "name": "balance_row",
      "base": "",
      "fields": [
        { "name": "owner", "type": "name" },
        { "name": "balance", "type": "int64" }
      ]
    }
  ],
  "actions": [
    { "name": "deposit", "type": "deposit", "ricardian_contract": "" },
    { "name": "withdraw", "type": "withdraw", "ricardian_contract": "" }
  ],
  "tables": [
    {
      "name": "balances",
      "index_type": "i64",
      "key_names": [],
      "key_types": [],
      "type": "balance_row"
    }
  ],
  "ricardian_clauses": [],
  "error_messages": [],
  "abi_extensions": [],
  "variants": [],
  "action_results": []
}"#;

#[cfg(test)]
mod tests {
    use std::str::FromStr;

    use antelope_primitives::Name;

    use super::*;

    #[test]
    fn wat_name_constants_match_exact_antelope_base32_encoding() {
        assert_eq!(
            Name::from_str("hi").unwrap().as_u64(),
            0x6b80_0000_0000_0000
        );
        assert_eq!(
            Name::from_str("erase").unwrap().as_u64(),
            0x55cd_8500_0000_0000
        );
        assert_eq!(
            Name::from_str("greets").unwrap().as_u64(),
            0x65d4_ace0_0000_0000
        );
        assert_eq!(
            Name::from_str("deposit").unwrap().as_u64(),
            0x4aab_4c3b_2000_0000
        );
        assert_eq!(
            Name::from_str("withdraw").unwrap().as_u64(),
            0xe3b2_d4dc_dc00_0000
        );
        assert_eq!(
            Name::from_str("balances").unwrap().as_u64(),
            0x39a2_69a1_5800_0000
        );
    }

    #[test]
    fn all_templates_catalog_and_wat_sources_compile() {
        let catalog = all_templates();
        assert_eq!(catalog.len(), 3);
        assert!(get_template("hello_wat").is_some());
        assert!(get_template("counter_rs").is_some());
        assert!(get_template("vault_audit_rs").is_some());
        assert!(get_template("vault_audit_rs_vulnerable").is_some());

        let hello_wasm = wat::parse_str(HELLO_WAT_SOURCE).expect("parse hello_wat");
        assert!(hello_wasm.starts_with(b"\0asm"));

        let safe_vault = wat::parse_str(vault_audit_wat_source(false)).expect("parse safe vault");
        let vuln_vault = wat::parse_str(vault_audit_wat_source(true)).expect("parse vuln vault");
        assert!(safe_vault.starts_with(b"\0asm"));
        assert!(vuln_vault.starts_with(b"\0asm"));
        assert_ne!(safe_vault, vuln_vault);
    }
}
