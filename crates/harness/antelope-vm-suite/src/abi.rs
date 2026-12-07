//! Antelope ABI (`eosio::abi/1.2`) binary FC encoders and JSON definitions for
//! `vmtest_primary` and `vmtest_peer`.

use std::str::FromStr;

use antelope_primitives::{CodecError, FcWriter, Name};

/// Minimal Antelope ABI struct field.
pub struct AbiField {
    pub name: &'static str,
    pub field_type: &'static str,
}

/// Minimal Antelope ABI struct definition.
pub struct AbiStruct {
    pub name: &'static str,
    pub base: &'static str,
    pub fields: &'static [AbiField],
}

/// Minimal Antelope ABI action definition.
pub struct AbiAction {
    pub name: &'static str,
    pub action_type: &'static str,
    pub ricardian_contract: &'static str,
}

/// Minimal Antelope ABI table definition.
pub struct AbiTable {
    pub name: &'static str,
    pub index_type: &'static str,
    pub key_names: &'static [&'static str],
    pub key_types: &'static [&'static str],
    pub table_type: &'static str,
}

/// Minimal Antelope ABI action result definition (`eosio::abi/1.2`).
pub struct AbiActionResult {
    pub name: &'static str,
    pub result_type: &'static str,
}

/// Encodes an `eosio::abi/1.2` binary ABI blob suitable for `eosio::setabi`.
pub fn encode_abi_v12(
    structs: &[AbiStruct],
    actions: &[AbiAction],
    tables: &[AbiTable],
    action_results: &[AbiActionResult],
) -> Result<Vec<u8>, CodecError> {
    let mut w = FcWriter::new();
    // version string
    w.write_str("eosio::abi/1.2")?;
    // types: vector<type_def> = []
    w.write_varuint32(0);
    // structs: vector<struct_def>
    w.write_varuint32(structs.len() as u32);
    for s in structs {
        w.write_str(s.name)?;
        w.write_str(s.base)?;
        w.write_varuint32(s.fields.len() as u32);
        for f in s.fields {
            w.write_str(f.name)?;
            w.write_str(f.field_type)?;
        }
    }
    // actions: vector<action_def>
    w.write_varuint32(actions.len() as u32);
    for a in actions {
        let nm = Name::from_str(a.name).expect("valid ABI action name");
        w.write_u64(nm.as_u64());
        w.write_str(a.action_type)?;
        w.write_str(a.ricardian_contract)?;
    }
    // tables: vector<table_def>
    w.write_varuint32(tables.len() as u32);
    for t in tables {
        let nm = Name::from_str(t.name).expect("valid ABI table name");
        w.write_u64(nm.as_u64());
        w.write_str(t.index_type)?;
        w.write_varuint32(t.key_names.len() as u32);
        for kn in t.key_names {
            w.write_str(kn)?;
        }
        w.write_varuint32(t.key_types.len() as u32);
        for kt in t.key_types {
            w.write_str(kt)?;
        }
        w.write_str(t.table_type)?;
    }
    // ricardian_clauses: []
    w.write_varuint32(0);
    // error_messages: []
    w.write_varuint32(0);
    // abi_extensions: []
    w.write_varuint32(0);
    // variants: []
    w.write_varuint32(0);
    // action_results: vector<action_result>
    w.write_varuint32(action_results.len() as u32);
    for ar in action_results {
        let nm = Name::from_str(ar.name).expect("valid ABI action_result name");
        w.write_u64(nm.as_u64());
        w.write_str(ar.result_type)?;
    }
    Ok(w.into_bytes())
}

/// Builds the binary ABI for `vmtest_primary`.
pub fn build_primary_abi() -> Vec<u8> {
    encode_abi_v12(
        &[
            AbiStruct {
                name: "empty",
                base: "",
                fields: &[],
            },
            AbiStruct {
                name: "xcall_args",
                base: "",
                fields: &[
                    AbiField {
                        name: "peer",
                        field_type: "name",
                    },
                    AbiField {
                        name: "nonce",
                        field_type: "uint64",
                    },
                ],
            },
            AbiStruct {
                name: "pong_args",
                base: "",
                fields: &[AbiField {
                    name: "nonce",
                    field_type: "uint64",
                }],
            },
            AbiStruct {
                name: "cfa_args",
                base: "",
                fields: &[AbiField {
                    name: "expected_sha256",
                    field_type: "checksum256",
                }],
            },
            AbiStruct {
                name: "trap_args",
                base: "",
                fields: &[
                    AbiField {
                        name: "mode",
                        field_type: "uint32",
                    },
                    AbiField {
                        name: "other_account",
                        field_type: "name",
                    },
                ],
            },
            AbiStruct {
                name: "result_row",
                base: "",
                fields: &[
                    AbiField {
                        name: "id",
                        field_type: "uint64",
                    },
                    AbiField {
                        name: "digest",
                        field_type: "checksum256",
                    },
                ],
            },
            AbiStruct {
                name: "prim_row",
                base: "",
                fields: &[
                    AbiField {
                        name: "id",
                        field_type: "uint64",
                    },
                    AbiField {
                        name: "val",
                        field_type: "uint64",
                    },
                ],
            },
        ],
        &[
            AbiAction {
                name: "wcore",
                action_type: "empty",
                ricardian_contract: "",
            },
            AbiAction {
                name: "float",
                action_type: "empty",
                ricardian_contract: "",
            },
            AbiAction {
                name: "dbprim",
                action_type: "empty",
                ricardian_contract: "",
            },
            AbiAction {
                name: "dbidx",
                action_type: "empty",
                ricardian_contract: "",
            },
            AbiAction {
                name: "crypto1",
                action_type: "empty",
                ricardian_contract: "",
            },
            AbiAction {
                name: "crypto2",
                action_type: "empty",
                ricardian_contract: "",
            },
            AbiAction {
                name: "bls",
                action_type: "empty",
                ricardian_contract: "",
            },
            AbiAction {
                name: "sysinfo",
                action_type: "empty",
                ricardian_contract: "",
            },
            AbiAction {
                name: "exitok",
                action_type: "empty",
                ricardian_contract: "",
            },
            AbiAction {
                name: "xcall",
                action_type: "xcall_args",
                ricardian_contract: "",
            },
            AbiAction {
                name: "pong",
                action_type: "pong_args",
                ricardian_contract: "",
            },
            AbiAction {
                name: "cfa",
                action_type: "cfa_args",
                ricardian_contract: "",
            },
            AbiAction {
                name: "traps",
                action_type: "trap_args",
                ricardian_contract: "",
            },
        ],
        &[
            AbiTable {
                name: "results",
                index_type: "i64",
                key_names: &[],
                key_types: &[],
                table_type: "result_row",
            },
            AbiTable {
                name: "tprim",
                index_type: "i64",
                key_names: &[],
                key_types: &[],
                table_type: "prim_row",
            },
        ],
        &[
            AbiActionResult {
                name: "wcore",
                result_type: "checksum256",
            },
            AbiActionResult {
                name: "float",
                result_type: "checksum256",
            },
            AbiActionResult {
                name: "dbprim",
                result_type: "checksum256",
            },
            AbiActionResult {
                name: "dbidx",
                result_type: "checksum256",
            },
            AbiActionResult {
                name: "crypto1",
                result_type: "checksum256",
            },
            AbiActionResult {
                name: "crypto2",
                result_type: "checksum256",
            },
            AbiActionResult {
                name: "bls",
                result_type: "checksum256",
            },
            AbiActionResult {
                name: "sysinfo",
                result_type: "checksum256",
            },
            AbiActionResult {
                name: "exitok",
                result_type: "checksum256",
            },
            AbiActionResult {
                name: "xcall",
                result_type: "checksum256",
            },
            AbiActionResult {
                name: "pong",
                result_type: "checksum256",
            },
        ],
    )
    .expect("primary ABI encoding")
}

/// Builds the binary ABI for `vmtest_peer`.
pub fn build_peer_abi() -> Vec<u8> {
    encode_abi_v12(
        &[
            AbiStruct {
                name: "ping_args",
                base: "",
                fields: &[
                    AbiField {
                        name: "caller",
                        field_type: "name",
                    },
                    AbiField {
                        name: "nonce",
                        field_type: "uint64",
                    },
                ],
            },
            AbiStruct {
                name: "result_row",
                base: "",
                fields: &[
                    AbiField {
                        name: "id",
                        field_type: "uint64",
                    },
                    AbiField {
                        name: "digest",
                        field_type: "checksum256",
                    },
                ],
            },
        ],
        &[AbiAction {
            name: "ping",
            action_type: "ping_args",
            ricardian_contract: "",
        }],
        &[AbiTable {
            name: "results",
            index_type: "i64",
            key_names: &[],
            key_types: &[],
            table_type: "result_row",
        }],
        &[AbiActionResult {
            name: "ping",
            result_type: "checksum256",
        }],
    )
    .expect("peer ABI encoding")
}
