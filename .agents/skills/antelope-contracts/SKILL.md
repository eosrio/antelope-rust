---
name: antelope-contracts
description: Build or adapt Antelope smart contracts in Rust using the antelope-playground SDK. Use for action dispatch, ABI design, authorization, table storage, RAM billing and local deployment on Antelope projects including WAX, Vaulta and Telos.
---

# Develop an Antelope contract

Start with the target chain and existing ABI. For a new local exercise use the playground's `dev` account. For an upgrade, read the deployed ABI, old row layout and the caller's action encoding before editing. Preserve byte order and stored rows or design and test a migration.

## Choose the interface

- With playground MCP, call `playground_status` and inspect `capabilities.rust_frontend_ready`. Read `playground://sdk/rust` for exact signatures and `tools/list` for the current schemas. Tool results encode JSON in `content[0].text`. Check `isError` before decoding it.
- With the CLI, build `cargo build --locked -p antelope-playground` in the antelope-rust checkout if needed. Rust contracts require rustc and the `wasm32-unknown-unknown` target. Use `antelope-playground compile --frontend rust --input contract.rs --json` with the binary on PATH. The JSON contains the compiled bytes. Report the hash and diagnostics instead of pasting the base64.
- Start a new contract from [the owner tally](assets/tally.rs) or request `contract_templates` with `{"id":"counter_rs"}`. The playground injects the SDK and panic handler. Supply a single contract source file. Existing CDT and Cargo projects may have their own build process.

## Design each action

1. Map the action's ordered fields, authorized account and permission, state transition, payer, rejection conditions and observable result. Keep signer and data separate. A name in the payload is a claim.
2. Declare `//@abi action add(owner:name, units:uint64) -> uint64` and `//@abi table totals i64 { owner:name, total:uint64 }` for the example. Read and write fields in declaration order. For this fixed payload, check `action_data_size()` before reading into 16 bytes. Reject malformed input instead of defaulting a missing value.
3. Dispatch by `action`. A direct action has `code == receiver`. Ignore notifications unless the contract intentionally handles them. For token notifications validate the originating token contract, action, recipient, symbol, precision and amount against the intended chain.
4. Call `require_auth(owner)` before a write that spends the owner's authority. Use `require_auth2` only for a specific required permission. Check bounds and arithmetic. Avoid floating point for token quantities.
5. Specify code, scope, table, primary key and RAM payer independently. In the tally, code and scope are both the receiving account. The primary key and payer are the owner. Check the old row length before decoding it. The SDK takes `table.store(payer, primary_key, bytes)` and `table.update(iterator, payer, bytes)`.
6. Inspect the generated ABI and `mvp_valid`. Pass the validated `wasm_base64` and `abi_json` together to `contract_deploy` in a disposable sandbox. Compare `code_hash_hex` with the deployment's `code_hash`. Compare the same artifact within one run. Rebuilding can change the hash because Rust may include a temporary source path.

## Demonstrate the result

Simulate an allowed action with `verify_lockstep: true`. Query the same table and confirm no persistence. Execute locally and verify the expected decoded row, payer and RAM changes. Simulate a different signer with the same payload, invalid values and boundary cases. Check the rejection reason. [The tally case](assets/tally.json) captures these decisions for the example. If available, use `$antelope-contract-testing` to automate the checks.

For another chain, confirm its chain ID, deployed accounts, ABI, enabled features, resource limits and permissions independently. Record which assumptions were tested locally. Keep live publishing, wallet operations and approvals separate from a local build.
