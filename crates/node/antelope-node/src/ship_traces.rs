//! Spring `state_history` transaction trace serialization (PRR-059).
//!
//! Mirrors Spring:
//! - `libraries/state_history/include/eosio/state_history/serialization.hpp:586-700`
//!   (`cap_error_code`, `action_trace_v1`, `transaction_trace_v0` with `account_ram_delta`,
//!   `except`, `error_code`, `failed_dtrx_trace` and `partial_transaction_v0`);
//! - `libraries/state_history/include/eosio/state_history/types.hpp:27-67`
//!   (`partial_transaction` built from the packed transaction the trace was emitted with);
//! - `libraries/state_history/trace_converter.cpp` (onblock first, then exactly one trace per
//!   `block->transactions` entry, failing with "missing trace for transaction" otherwise).
//!
//! Spring emits every trace together with the transaction it ran
//! (`controller.cpp` `emit(applied_transaction, std::tie(trace, trx->packed_trx()))`):
//! - input transactions: the block's `packed_transaction` (header, extensions, signatures and
//!   context-free data);
//! - `eosio::onblock`: the implicit onblock transaction (`get_on_block_transaction`), header only;
//! - scheduled (`Id`) receipts: `packed_transaction(dtrx)` built from the generated
//!   transaction body only (`controller.cpp:2842-2846`), so header and extensions with empty
//!   signatures and empty context-free data. This also holds when `eosio::onerror` ran: the
//!   partial still comes from the deferred transaction, and the serializer moves it into the
//!   nested `failed_dtrx_trace` (`serialization.hpp:668-684`).

use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use antelope_chain::{
    ShipBlockDeltas, ShipTraceExtras, TransactionTrace, build_onblock_transaction,
};
use antelope_primitives::{
    BlockHeader, Checksum256, CodecError, Extension, FcDecode, FcEncode, FcReader, FcWriter,
    SignedBlock, Transaction, TransactionHeader, TransactionReceiptHeader, TransactionReceiptTrx,
    TransactionStatus, WireSignature,
};

use crate::ship_server::ShipError;

/// Spring `system_error_code::generic_system_error` (`exceptions.hpp:150`), the ceiling that
/// non-debug SHiP traces cap `error_code` to (`serialization.hpp:586-601`).
pub const SHIP_GENERIC_SYSTEM_ERROR_CODE: u64 = 10_000_000_000_000_000_000;

/// Canonical SHiP table name carrying `generated_transaction_v0` rows (`create_deltas.cpp`).
const GENERATED_TRANSACTION_TABLE: &str = "generated_transaction";

static PARTIAL_UNAVAILABLE_TOTAL: AtomicU64 = AtomicU64::new(0);
static PARTIAL_UNAVAILABLE_WARNED: AtomicBool = AtomicBool::new(false);

/// Process-wide count of scheduled (`Id`) receipt traces written without a `partial`
/// because neither the execution extras nor the block's own `generated_transaction` removal row
/// carried the deferred transaction body.
#[must_use]
pub fn ship_trace_partial_unavailable_total() -> u64 {
    PARTIAL_UNAVAILABLE_TOTAL.load(Ordering::Relaxed)
}

fn note_partial_unavailable(block_num: u32, trx_id: &Checksum256) {
    PARTIAL_UNAVAILABLE_TOTAL.fetch_add(1, Ordering::Relaxed);
    if !PARTIAL_UNAVAILABLE_WARNED.swap(true, Ordering::Relaxed) {
        tracing::warn!(
            block_num,
            trx_id = %trx_id,
            "SHiP trace for a scheduled transaction has no partial_transaction: the deferred \
             transaction body was not available (enable chain-state history so the \
             generated_transaction removal row can supply it); further occurrences are only \
             counted in antelope_ship_trace_partial_unavailable_total"
        );
    }
}

/// Spring `state_history::partial_transaction` (`types.hpp:28-50`), serialized as
/// `partial_transaction_v0` (`serialization.hpp:684-699`).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct PartialTransactionV0 {
    /// Transaction header (`expiration`, TaPoS, `max_net_usage_words`, `max_cpu_usage_ms`,
    /// `delay_sec`).
    pub header: TransactionHeader,
    /// `transaction_extensions`.
    pub transaction_extensions: Vec<Extension>,
    /// Signatures of the packed transaction (empty for onblock and scheduled transactions).
    pub signatures: Vec<WireSignature>,
    /// Unpacked context-free data (empty for onblock and scheduled transactions).
    pub context_free_data: Vec<Vec<u8>>,
}

impl PartialTransactionV0 {
    /// Header-only partial (onblock and scheduled transactions).
    #[must_use]
    pub fn header_only(header: TransactionHeader, transaction_extensions: Vec<Extension>) -> Self {
        Self {
            header,
            transaction_extensions,
            signatures: Vec::new(),
            context_free_data: Vec::new(),
        }
    }

    fn encode_into(&self, w: &mut FcWriter) -> Result<(), ShipError> {
        // `partial_transaction` variant tag `0` = `partial_transaction_v0`.
        w.write_varuint32(0);
        self.header.fc_encode(w)?;
        self.transaction_extensions.fc_encode(w)?;
        self.signatures.fc_encode(w)?;
        let cfd_len =
            u32::try_from(self.context_free_data.len()).map_err(|_| CodecError::ArrayTooLarge {
                len: self.context_free_data.len(),
            })?;
        w.write_varuint32(cfd_len);
        for item in &self.context_free_data {
            w.write_bytes(item)?;
        }
        Ok(())
    }
}

/// One trace handed to [`pack_ship_traces`].
#[derive(Debug, Clone, Copy)]
pub struct ShipTraceInput<'a> {
    /// Core execution trace.
    pub trace: &'a TransactionTrace,
    /// Receipt header written into the trace (`None` writes Spring's no-receipt fallback).
    /// For block transactions this is the block's own receipt header, which Spring's
    /// `trace->receipt` always equals for a valid block.
    pub receipt: Option<&'a TransactionReceiptHeader>,
    /// Non-consensus SHiP extras from core (`None` encodes every optional field as absent).
    pub extras: Option<&'a ShipTraceExtras>,
    /// Partial transaction emitted with the trace (`None` = absent).
    pub partial: Option<&'a PartialTransactionV0>,
}

impl<'a> ShipTraceInput<'a> {
    /// Trace with its own receipt and no extras or partial.
    #[must_use]
    pub fn new(trace: &'a TransactionTrace) -> Self {
        Self {
            trace,
            receipt: trace.receipt.as_ref(),
            extras: None,
            partial: None,
        }
    }

    /// Sets the extras.
    #[must_use]
    pub const fn with_extras(mut self, extras: Option<&'a ShipTraceExtras>) -> Self {
        self.extras = extras;
        self
    }

    /// Sets the partial transaction.
    #[must_use]
    pub const fn with_partial(mut self, partial: Option<&'a PartialTransactionV0>) -> Self {
        self.partial = partial;
        self
    }
}

/// Serializes block execution traces into exact Spring `transaction_trace[]` bytes
/// (`serialization.hpp:558-708`): `onblock` first, then the block transactions in order.
///
/// `debug_mode` is Spring's `trace-history-debug-mode`: it writes the measured `elapsed`
/// values, action console output, full exception text and uncapped error codes. Without it
/// those are `0`, empty, `"Y"` and capped at [`SHIP_GENERIC_SYSTEM_ERROR_CODE`].
pub fn pack_ship_traces(
    onblock: Option<ShipTraceInput<'_>>,
    traces: &[ShipTraceInput<'_>],
    debug_mode: bool,
) -> Result<Vec<u8>, ShipError> {
    let total_count = usize::from(onblock.is_some()) + traces.len();
    let count_u32 =
        u32::try_from(total_count).map_err(|_| CodecError::ArrayTooLarge { len: total_count })?;
    let mut w = FcWriter::new();
    w.write_varuint32(count_u32);
    if let Some(ob) = onblock {
        encode_ship_transaction_trace(&mut w, &ob, TransactionStatus::HardFail as u8, debug_mode)?;
    }
    for tr in traces {
        encode_ship_transaction_trace(&mut w, tr, TransactionStatus::HardFail as u8, debug_mode)?;
    }
    Ok(w.into_bytes())
}

/// Spring `cap_error_code` (`serialization.hpp:586-601`).
const fn cap_error_code(code: Option<u64>) -> Option<u64> {
    match code {
        Some(c) if c >= SHIP_GENERIC_SYSTEM_ERROR_CODE => Some(SHIP_GENERIC_SYSTEM_ERROR_CODE),
        other => other,
    }
}

fn write_except(w: &mut FcWriter, except: Option<&str>, debug_mode: bool) -> Result<(), ShipError> {
    match except {
        None => false.fc_encode(w)?,
        Some(text) => {
            true.fc_encode(w)?;
            w.write_str(if debug_mode { text } else { "Y" })?;
        }
    }
    Ok(())
}

fn write_error_code(
    w: &mut FcWriter,
    code: Option<u64>,
    debug_mode: bool,
) -> Result<(), ShipError> {
    let code = if debug_mode {
        code
    } else {
        cap_error_code(code)
    };
    code.fc_encode(w)?;
    Ok(())
}

fn array_len(len: usize) -> Result<u32, ShipError> {
    Ok(u32::try_from(len).map_err(|_| CodecError::ArrayTooLarge { len })?)
}

fn encode_ship_transaction_trace(
    w: &mut FcWriter,
    input: &ShipTraceInput<'_>,
    no_receipt_status: u8,
    debug_mode: bool,
) -> Result<(), ShipError> {
    let trace = input.trace;
    let extras = input.extras;
    let failed_dtrx = extras.and_then(|e| e.failed_dtrx_trace.as_deref());

    // `transaction_trace` variant tag `0` = `transaction_trace_v0`.
    w.write_varuint32(0);
    trace.id.fc_encode(w)?;
    if let Some(rcpt) = input.receipt {
        // A soft_fail handled by `eosio::onerror` is reported as executed
        // (`serialization.hpp:643-646`).
        let status = if failed_dtrx.is_some() && rcpt.status == TransactionStatus::SoftFail {
            TransactionStatus::Executed
        } else {
            rcpt.status
        };
        status.fc_encode(w)?;
        rcpt.cpu_usage_us.fc_encode(w)?;
        w.write_varuint32(rcpt.net_usage_words.0);
    } else {
        no_receipt_status.fc_encode(w)?;
        0u32.fc_encode(w)?;
        w.write_varuint32(0);
    }
    let elapsed = if debug_mode {
        extras.map_or(0, |e| e.elapsed_us)
    } else {
        0
    };
    elapsed.fc_encode(w)?;
    trace.net_usage.fc_encode(w)?;
    trace.scheduled.fc_encode(w)?;

    w.write_varuint32(array_len(trace.action_traces.len())?);
    for (idx, act) in trace.action_traces.iter().enumerate() {
        // `action_trace` variant tag `1` = `action_trace_v1` (`serialization.hpp:606`).
        w.write_varuint32(1);
        w.write_varuint32(act.action_ordinal);
        w.write_varuint32(act.creator_action_ordinal);
        match &act.receipt {
            None => false.fc_encode(w)?,
            Some(r) => {
                true.fc_encode(w)?;
                // `action_receipt` variant tag `0` = `action_receipt_v0`.
                w.write_varuint32(0);
                r.receiver.fc_encode(w)?;
                r.act_digest.fc_encode(w)?;
                r.global_sequence.fc_encode(w)?;
                r.recv_sequence.fc_encode(w)?;
                w.write_varuint32(array_len(r.auth_sequence.len())?);
                for (acct, seq) in &r.auth_sequence {
                    acct.fc_encode(w)?;
                    seq.fc_encode(w)?;
                }
                w.write_varuint32(r.code_sequence.0);
                w.write_varuint32(r.abi_sequence.0);
            }
        }
        act.receiver.fc_encode(w)?;
        act.act.account.fc_encode(w)?;
        act.act.name.fc_encode(w)?;
        w.write_varuint32(array_len(act.act.authorization.len())?);
        for perm in &act.act.authorization {
            perm.actor.fc_encode(w)?;
            perm.permission.fc_encode(w)?;
        }
        w.write_bytes(&act.act.data)?;
        act.context_free.fc_encode(w)?;
        let act_elapsed = if debug_mode {
            extras
                .and_then(|e| e.action_elapsed_us.get(idx).copied())
                .unwrap_or_else(|| i64::try_from(act.elapsed_us).unwrap_or(i64::MAX))
        } else {
            0
        };
        act_elapsed.fc_encode(w)?;
        w.write_str(if debug_mode { &act.console } else { "" })?;
        w.write_varuint32(array_len(act.account_ram_deltas.len())?);
        for (acct, delta) in &act.account_ram_deltas {
            acct.fc_encode(w)?;
            delta.fc_encode(w)?;
        }
        let (act_except, act_code) = extras
            .and_then(|e| e.action_errors.get(idx))
            .map_or((None, None), |(text, code)| (text.as_deref(), *code));
        write_except(w, act_except, debug_mode)?;
        write_error_code(w, act_code, debug_mode)?;
        w.write_bytes(&act.return_value)?;
    }

    // `account_ram_delta: account_delta?`.
    match extras.and_then(|e| e.account_ram_delta) {
        None => false.fc_encode(w)?,
        Some((account, delta)) => {
            true.fc_encode(w)?;
            account.fc_encode(w)?;
            delta.fc_encode(w)?;
        }
    }
    write_except(w, extras.and_then(|e| e.except.as_deref()), debug_mode)?;
    write_error_code(w, extras.and_then(|e| e.error_code), debug_mode)?;

    // `failed_dtrx_trace: transaction_trace?`, carrying the outer partial
    // (`serialization.hpp:668-674`).
    match failed_dtrx {
        None => false.fc_encode(w)?,
        Some((inner_trace, inner_extras)) => {
            true.fc_encode(w)?;
            let stat = match input.receipt {
                Some(r) if r.status == TransactionStatus::SoftFail => {
                    TransactionStatus::SoftFail as u8
                }
                _ => TransactionStatus::HardFail as u8,
            };
            let inner = ShipTraceInput {
                trace: inner_trace,
                receipt: inner_trace.receipt.as_ref(),
                extras: Some(inner_extras),
                partial: input.partial,
            };
            encode_ship_transaction_trace(w, &inner, stat, debug_mode)?;
        }
    }

    // `partial: partial_transaction?`, suppressed when a failed_dtrx_trace carries it
    // (`serialization.hpp:676-684`).
    match input.partial {
        Some(partial) if failed_dtrx.is_none() => {
            true.fc_encode(w)?;
            partial.encode_into(w)?;
        }
        _ => false.fc_encode(w)?,
    }
    Ok(())
}

/// Inputs for [`derive_ship_trace_partials`] and [`pack_block_ship_traces`].
#[derive(Debug, Clone, Copy)]
pub struct ShipBlockTraceInputs<'a> {
    /// The block the traces belong to.
    pub block: &'a SignedBlock,
    /// Block timestamp in microseconds (`pending_block_time` of the block).
    pub block_time_us: i64,
    /// Previous block ID (TaPoS reference of a pre-`NO_DUPLICATE_DEFERRED_ID` onblock).
    pub prev_block_id: &'a Checksum256,
    /// Whether `NO_DUPLICATE_DEFERRED_ID` is active for this block.
    pub no_dup_deferred_id_active: bool,
    /// Implicit `eosio::onblock` trace (`None` when onblock failed and was rolled back).
    pub onblock: Option<&'a TransactionTrace>,
    /// SHiP extras for the onblock trace.
    pub onblock_extras: Option<&'a ShipTraceExtras>,
    /// One trace per `block.transactions` entry, in block order.
    pub traces: &'a [TransactionTrace],
    /// SHiP extras aligned 1:1 with `traces` (`None` = not collected).
    pub extras: Option<&'a [ShipTraceExtras]>,
    /// The block's own SHiP deltas (fallback source of scheduled transaction bodies).
    pub deltas: Option<&'a ShipBlockDeltas>,
}

/// Partial transactions derived for one block.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ShipTracePartials {
    /// Partial for the onblock trace.
    pub onblock: Option<PartialTransactionV0>,
    /// Partial per block transaction, aligned with `block.transactions`.
    pub traces: Vec<Option<PartialTransactionV0>>,
    /// Scheduled receipts whose partial could not be derived.
    pub unavailable: usize,
}

fn protocol(msg: String) -> ShipError {
    ShipError::Protocol(msg)
}

/// Derives Spring's `partial_transaction` for the onblock trace and every block transaction
/// trace, failing closed on any count or ID mismatch (Spring's `missing trace for transaction`
/// plugin exception, `trace_converter.cpp:30-31`).
pub fn derive_ship_trace_partials(
    inputs: &ShipBlockTraceInputs<'_>,
) -> Result<ShipTracePartials, ShipError> {
    let block = inputs.block;
    let block_num = block.block_num();
    if inputs.traces.len() != block.transactions.len() {
        return Err(protocol(format!(
            "block #{block_num}: {} transaction traces for {} block transactions (missing trace for transaction)",
            inputs.traces.len(),
            block.transactions.len()
        )));
    }
    if let Some(extras) = inputs.extras
        && extras.len() != inputs.traces.len()
    {
        return Err(protocol(format!(
            "block #{block_num}: {} SHiP trace extras for {} transaction traces",
            extras.len(),
            inputs.traces.len()
        )));
    }

    let onblock = match inputs.onblock {
        Some(trace) => Some(derive_onblock_partial(inputs, trace)?),
        None => None,
    };

    let mut partials = Vec::with_capacity(block.transactions.len());
    let mut unavailable = 0usize;
    for (idx, (receipt, trace)) in block
        .transactions
        .iter()
        .zip(inputs.traces.iter())
        .enumerate()
    {
        let extras = inputs.extras.and_then(|e| e.get(idx));
        match &receipt.trx {
            TransactionReceiptTrx::Packed(packed) => {
                let trx = packed.unpack_transaction()?;
                let id = trx.id()?;
                if id != trace.id {
                    return Err(protocol(format!(
                        "block #{block_num}: missing trace for transaction {id} (trace at position {idx} is {})",
                        trace.id
                    )));
                }
                partials.push(Some(PartialTransactionV0 {
                    header: trx.header,
                    transaction_extensions: trx.transaction_extensions,
                    signatures: packed.signatures.clone(),
                    context_free_data: packed.unpack_context_free_data()?,
                }));
            }
            TransactionReceiptTrx::Id(id) => {
                // Spring keys an onerror trace by its failed_dtrx_trace id
                // (`trace_converter.cpp:11-12`).
                let failed = extras.and_then(|e| e.failed_dtrx_trace.as_deref());
                let key = failed.map_or(trace.id, |(inner, _)| inner.id);
                if key != *id {
                    return Err(protocol(format!(
                        "block #{block_num}: missing trace for transaction {id} (trace at position {idx} is {key})"
                    )));
                }
                // The partial is the deferred transaction's own (`controller.cpp:2842-2846`):
                // the nested failed trace carries it when onerror ran.
                let from_extras = failed
                    .and_then(|(_, inner)| inner.partial_header.as_ref())
                    .or_else(|| extras.and_then(|e| e.partial_header.as_ref()))
                    .map(|(header, ext)| PartialTransactionV0::header_only(*header, ext.clone()));
                let partial = match from_extras {
                    Some(p) => Some(p),
                    None => scheduled_partial_from_deltas(inputs.deltas, id)?,
                };
                if partial.is_none() {
                    unavailable += 1;
                    note_partial_unavailable(block_num, id);
                }
                partials.push(partial);
            }
        }
    }
    Ok(ShipTracePartials {
        onblock,
        traces: partials,
        unavailable,
    })
}

/// Rebuilds the implicit onblock transaction (`controller.cpp:4884-4897`) and checks that its
/// ID equals the trace ID. If it does not, the other `NO_DUPLICATE_DEFERRED_ID` setting is
/// tried (chains with a non-default feature digest); the ID check is cryptographic, so this
/// cannot accept a wrong header.
fn derive_onblock_partial(
    inputs: &ShipBlockTraceInputs<'_>,
    trace: &TransactionTrace,
) -> Result<PartialTransactionV0, ShipError> {
    let block_num = inputs.block.block_num();
    let root = trace.action_traces.first().ok_or_else(|| {
        protocol(format!(
            "block #{block_num}: onblock trace {} has no action traces",
            trace.id
        ))
    })?;
    let prev_header = BlockHeader::from_fc_bytes(&root.act.data)?;
    for flag in [
        inputs.no_dup_deferred_id_active,
        !inputs.no_dup_deferred_id_active,
    ] {
        let trx = build_onblock_transaction(
            &prev_header,
            flag,
            inputs.block_time_us,
            inputs.prev_block_id,
        )
        .map_err(|e| protocol(format!("block #{block_num}: rebuild onblock: {e}")))?;
        if trx.id()? == trace.id {
            return Ok(PartialTransactionV0::header_only(
                trx.header,
                trx.transaction_extensions,
            ));
        }
    }
    Err(protocol(format!(
        "block #{block_num}: onblock trace id {} does not match the rebuilt onblock transaction",
        trace.id
    )))
}

/// Finds the block's own `generated_transaction` removal row for `trx_id` and returns the
/// header-only partial of the transaction body it carries.
fn scheduled_partial_from_deltas(
    deltas: Option<&ShipBlockDeltas>,
    trx_id: &Checksum256,
) -> Result<Option<PartialTransactionV0>, ShipError> {
    let Some(table) = deltas.and_then(|d| d.table(GENERATED_TRANSACTION_TABLE)) else {
        return Ok(None);
    };
    for row in table.rows.iter().filter(|r| !r.present) {
        let mut r = FcReader::new(&row.data);
        // `generated_transaction_v0` (`serialization.hpp:385-393`).
        let version = r.read_varuint32()?;
        if version != 0 {
            return Err(ShipError::Codec(CodecError::InvalidVariantTag {
                kind: "generated_transaction",
                tag: version,
            }));
        }
        let _sender = u64::fc_decode(&mut r)?;
        let _sender_id: [u8; 16] = r.read_exact_array()?;
        let _payer = u64::fc_decode(&mut r)?;
        let row_trx_id = Checksum256::fc_decode(&mut r)?;
        if row_trx_id != *trx_id {
            continue;
        }
        let packed_trx = r.read_bytes()?;
        let trx = Transaction::from_fc_bytes(packed_trx)?;
        return Ok(Some(PartialTransactionV0::header_only(
            trx.header,
            trx.transaction_extensions,
        )));
    }
    Ok(None)
}

/// Derives partials and packs the block's complete SHiP `traces` payload exactly as Spring's
/// `trace_converter::pack` would (`trace_converter.cpp:18-38`). Block transaction traces carry
/// the block's own receipt headers.
pub fn pack_block_ship_traces(
    inputs: &ShipBlockTraceInputs<'_>,
    debug_mode: bool,
) -> Result<Vec<u8>, ShipError> {
    let partials = derive_ship_trace_partials(inputs)?;
    let onblock = inputs.onblock.map(|trace| ShipTraceInput {
        trace,
        receipt: trace.receipt.as_ref(),
        extras: inputs.onblock_extras,
        partial: partials.onblock.as_ref(),
    });
    let traces: Vec<ShipTraceInput<'_>> = inputs
        .block
        .transactions
        .iter()
        .zip(inputs.traces.iter())
        .zip(partials.traces.iter())
        .enumerate()
        .map(|(idx, ((receipt, trace), partial))| ShipTraceInput {
            trace,
            receipt: Some(&receipt.header),
            extras: inputs.extras.and_then(|e| e.get(idx)),
            partial: partial.as_ref(),
        })
        .collect();
    pack_ship_traces(onblock, &traces, debug_mode)
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::str::FromStr;

    use antelope_chain::{ActionTrace, ShipRowDelta, ShipTableDelta};
    use antelope_primitives::{
        Action, BlockSlot, CompressionType, Name, PackedTransaction, PermissionLevel,
        SignedBlockHeader, SignedTransaction, TransactionReceipt, VarUint32,
    };

    use super::*;

    const BLOCK_NUM: u32 = 100;
    const BLOCK_TIME_US: i64 = 1_700_000_000_500_000;

    fn id_for_num(num: u32, fill: u8) -> Checksum256 {
        let mut bytes = [fill; 32];
        bytes[..4].copy_from_slice(&num.to_be_bytes());
        Checksum256::from_bytes(bytes)
    }

    fn prev_id() -> Checksum256 {
        id_for_num(BLOCK_NUM - 1, 0x5A)
    }

    fn name(s: &str) -> Name {
        Name::from_str(s).unwrap()
    }

    fn block_with(receipts: Vec<TransactionReceipt>) -> SignedBlock {
        let header = BlockHeader {
            previous: prev_id(),
            ..BlockHeader::default()
        };
        SignedBlock {
            signed_header: SignedBlockHeader {
                header,
                producer_signature: WireSignature::K1([0u8; 65]),
            },
            transactions: receipts,
            block_extensions: Vec::new(),
        }
    }

    fn receipt_header(
        status: TransactionStatus,
        cpu: u32,
        net_words: u32,
    ) -> TransactionReceiptHeader {
        TransactionReceiptHeader {
            status,
            cpu_usage_us: cpu,
            net_usage_words: VarUint32(net_words),
        }
    }

    fn bare_trace(id: Checksum256, receipt: Option<TransactionReceiptHeader>) -> TransactionTrace {
        TransactionTrace {
            id,
            block_num: BLOCK_NUM,
            block_time: BlockSlot(0),
            receipt,
            net_usage: 0,
            scheduled: false,
            action_traces: Vec::new(),
        }
    }

    fn action_trace(data: Vec<u8>) -> ActionTrace {
        ActionTrace {
            action_ordinal: 1,
            creator_action_ordinal: 0,
            closest_unnotified_ancestor_action_ordinal: 0,
            receipt: None,
            receiver: name("eosio"),
            act: Action {
                account: name("eosio"),
                name: name("onblock"),
                authorization: vec![PermissionLevel {
                    actor: name("eosio"),
                    permission: name("active"),
                }],
                data,
            },
            context_free: false,
            console: "hello".into(),
            trx_id: Checksum256::ZERO,
            block_num: BLOCK_NUM,
            block_time: BlockSlot(0),
            account_ram_deltas: BTreeMap::new(),
            return_value: Vec::new(),
            elapsed_us: 0,
            executed_wasm: false,
        }
    }

    /// A signed zlib input transaction with 2 K1 signatures, 2 context-free data entries and 1
    /// transaction extension.
    fn signed_input_trx() -> (PackedTransaction, Checksum256) {
        let trx = Transaction {
            header: TransactionHeader {
                expiration: 0x6565_4321,
                ref_block_num: 0x1234,
                ref_block_prefix: 0xA1B2_C3D4,
                max_net_usage_words: VarUint32(300),
                max_cpu_usage_ms: 7,
                delay_sec: VarUint32(0),
            },
            context_free_actions: Vec::new(),
            actions: vec![Action {
                account: name("eosio.token"),
                name: name("transfer"),
                authorization: vec![PermissionLevel {
                    actor: name("alice"),
                    permission: name("active"),
                }],
                data: vec![1, 2, 3],
            }],
            transaction_extensions: vec![Extension {
                kind: 3,
                data: vec![0xEE, 0xFF],
            }],
        };
        let id = trx.id().unwrap();
        let stx = SignedTransaction {
            transaction: trx,
            signatures: vec![WireSignature::K1([0x11; 65]), WireSignature::K1([0x22; 65])],
            context_free_data: vec![vec![0xC1], vec![0xC2, 0xC3]],
        };
        let packed =
            PackedTransaction::from_signed_transaction(&stx, CompressionType::Zlib).unwrap();
        (packed, id)
    }

    /// Hand-written Spring `partial_transaction_v0` bytes of [`signed_input_trx`]
    /// (`serialization.hpp:684-699`), independent of the encoder under test.
    fn expected_input_partial_bytes() -> Vec<u8> {
        let mut out = vec![0x01, 0x00]; // optional present, variant partial_transaction_v0
        out.extend_from_slice(&0x6565_4321u32.to_le_bytes()); // expiration
        out.extend_from_slice(&0x1234u16.to_le_bytes()); // ref_block_num
        out.extend_from_slice(&0xA1B2_C3D4u32.to_le_bytes()); // ref_block_prefix
        out.extend_from_slice(&[0xAC, 0x02]); // max_net_usage_words = varuint(300)
        out.push(7); // max_cpu_usage_ms
        out.push(0); // delay_sec
        out.extend_from_slice(&[0x01, 0x03, 0x00, 0x02, 0xEE, 0xFF]); // 1 extension {3, [EE FF]}
        out.push(0x02); // 2 signatures
        for fill in [0x11u8, 0x22] {
            out.push(0x00); // K1
            out.extend_from_slice(&[fill; 65]);
        }
        out.extend_from_slice(&[0x02, 0x01, 0xC1, 0x02, 0xC2, 0xC3]); // 2 cfd entries
        out
    }

    /// Spring `transaction_trace_v0` prefix for a trace with no action traces.
    fn trace_prefix(
        id: &Checksum256,
        status: u8,
        cpu: u32,
        net_words: u8,
        scheduled: bool,
    ) -> Vec<u8> {
        let mut out = vec![0x00];
        out.extend_from_slice(id.as_bytes());
        out.push(status);
        out.extend_from_slice(&cpu.to_le_bytes());
        out.push(net_words);
        out.extend_from_slice(&0i64.to_le_bytes()); // elapsed
        out.extend_from_slice(&0u64.to_le_bytes()); // net_usage
        out.push(u8::from(scheduled));
        out.push(0x00); // no action traces
        out
    }

    fn onblock_inputs<'a>(
        block: &'a SignedBlock,
        prev: &'a Checksum256,
        flag: bool,
        onblock: &'a TransactionTrace,
    ) -> ShipBlockTraceInputs<'a> {
        ShipBlockTraceInputs {
            block,
            block_time_us: BLOCK_TIME_US,
            prev_block_id: prev,
            no_dup_deferred_id_active: flag,
            onblock: Some(onblock),
            onblock_extras: None,
            traces: &[],
            extras: None,
            deltas: None,
        }
    }

    fn onblock_trace(no_dup: bool) -> TransactionTrace {
        let prev_header = BlockHeader {
            previous: id_for_num(BLOCK_NUM - 2, 0x33),
            ..BlockHeader::default()
        };
        let trx =
            build_onblock_transaction(&prev_header, no_dup, BLOCK_TIME_US, &prev_id()).unwrap();
        let mut trace = bare_trace(
            trx.id().unwrap(),
            Some(receipt_header(TransactionStatus::Executed, 100, 0)),
        );
        trace.action_traces = vec![action_trace(trx.actions[0].data.clone())];
        trace
    }

    #[test]
    fn pack_ship_traces_emits_partial_transaction_v0_for_input_trx() {
        let (packed, id) = signed_input_trx();
        let block = block_with(vec![TransactionReceipt {
            header: receipt_header(TransactionStatus::Executed, 250, 16),
            trx: TransactionReceiptTrx::Packed(Box::new(packed)),
        }]);
        let traces = [bare_trace(
            id,
            Some(receipt_header(TransactionStatus::Executed, 250, 16)),
        )];
        let extras = [ShipTraceExtras::default()];
        let prev = prev_id();
        let inputs = ShipBlockTraceInputs {
            block: &block,
            block_time_us: BLOCK_TIME_US,
            prev_block_id: &prev,
            no_dup_deferred_id_active: true,
            onblock: None,
            onblock_extras: None,
            traces: &traces,
            extras: Some(&extras),
            deltas: None,
        };
        let bytes = pack_block_ship_traces(&inputs, false).unwrap();

        let mut expected = vec![0x01]; // one trace
        expected.extend(trace_prefix(&id, 0, 250, 16, false));
        expected.extend_from_slice(&[0x00, 0x00, 0x00, 0x00]); // ram delta, except, code, failed
        expected.extend(expected_input_partial_bytes());
        assert_eq!(bytes, expected);
    }

    #[test]
    fn onblock_partial_zero_header_after_no_duplicate_deferred_id() {
        let onblock = onblock_trace(true);
        let block = block_with(Vec::new());
        let prev = prev_id();
        let bytes =
            pack_block_ship_traces(&onblock_inputs(&block, &prev, true, &onblock), false).unwrap();
        let tail: [u8; 18] = [
            0x01, 0x00, // present, partial_transaction_v0
            0, 0, 0, 0, // expiration
            0, 0, // ref_block_num
            0, 0, 0, 0, // ref_block_prefix
            0, 0, 0, // max_net_usage_words, max_cpu_usage_ms, delay_sec
            0, 0, 0, // extensions, signatures, context_free_data
        ];
        assert!(
            bytes.ends_with(&tail),
            "onblock trace must end with an all-zero partial, got {:02x?}",
            &bytes[bytes.len() - tail.len()..]
        );
    }

    #[test]
    fn onblock_partial_pre_activation_uses_expiration_and_tapos() {
        let onblock = onblock_trace(false);
        let block = block_with(Vec::new());
        let prev = prev_id();
        for job_flag in [false, true] {
            // A wrong job flag (non-default feature digest) still finds the matching header.
            let partials =
                derive_ship_trace_partials(&onblock_inputs(&block, &prev, job_flag, &onblock))
                    .unwrap();
            let partial = partials.onblock.expect("onblock partial");
            assert_eq!(partial.header.expiration, 1_700_000_001); // ceil(block time)
            assert_eq!(partial.header.ref_block_num, (BLOCK_NUM - 1) as u16);
            assert_eq!(
                partial.header.ref_block_prefix,
                u32::from_le_bytes([0x5A; 4]),
                "ref_block_prefix comes from bytes 8..12 of the previous block id"
            );
            assert!(partial.signatures.is_empty());
            assert!(partial.context_free_data.is_empty());
        }
    }

    #[test]
    fn derive_partials_fails_closed_on_count_or_id_mismatch() {
        let (packed, id) = signed_input_trx();
        let block = block_with(vec![TransactionReceipt {
            header: receipt_header(TransactionStatus::Executed, 1, 1),
            trx: TransactionReceiptTrx::Packed(Box::new(packed)),
        }]);
        let prev = prev_id();
        let base = ShipBlockTraceInputs {
            block: &block,
            block_time_us: BLOCK_TIME_US,
            prev_block_id: &prev,
            no_dup_deferred_id_active: true,
            onblock: None,
            onblock_extras: None,
            traces: &[],
            extras: None,
            deltas: None,
        };
        // Missing trace.
        assert!(derive_ship_trace_partials(&base).is_err());
        // Wrong trace id.
        let wrong = [bare_trace(id_for_num(7, 7), None)];
        assert!(
            derive_ship_trace_partials(&ShipBlockTraceInputs {
                traces: &wrong,
                ..base
            })
            .is_err()
        );
        // Extras not aligned with traces.
        let right = [bare_trace(id, None)];
        assert!(
            derive_ship_trace_partials(&ShipBlockTraceInputs {
                traces: &right,
                extras: Some(&[]),
                ..base
            })
            .is_err()
        );
        assert!(
            derive_ship_trace_partials(&ShipBlockTraceInputs {
                traces: &right,
                ..base
            })
            .is_ok()
        );
        // Onblock whose id matches neither rebuilt header.
        let mut onblock = onblock_trace(true);
        onblock.id = id_for_num(9, 9);
        let empty_block = block_with(Vec::new());
        let err = derive_ship_trace_partials(&onblock_inputs(&empty_block, &prev, true, &onblock))
            .unwrap_err();
        assert!(err.to_string().contains("onblock"), "{err}");
    }

    fn deferred_trx() -> Transaction {
        Transaction {
            header: TransactionHeader {
                expiration: 1_700_000_100,
                ref_block_num: 42,
                ref_block_prefix: 0x0102_0304,
                max_net_usage_words: VarUint32(0),
                max_cpu_usage_ms: 0,
                delay_sec: VarUint32(5),
            },
            context_free_actions: Vec::new(),
            actions: Vec::new(),
            transaction_extensions: Vec::new(),
        }
    }

    fn expected_deferred_partial_bytes() -> Vec<u8> {
        let mut out = vec![0x01, 0x00];
        out.extend_from_slice(&1_700_000_100u32.to_le_bytes());
        out.extend_from_slice(&42u16.to_le_bytes());
        out.extend_from_slice(&0x0102_0304u32.to_le_bytes());
        out.extend_from_slice(&[0x00, 0x00, 0x05]); // max_net, max_cpu, delay_sec
        out.extend_from_slice(&[0x00, 0x00, 0x00]); // no extensions, signatures, cfd
        out
    }

    fn gto_removal_deltas(trx_id: &Checksum256, trx: &Transaction) -> ShipBlockDeltas {
        let mut row = vec![0x00]; // generated_transaction_v0
        row.extend_from_slice(&name("alice").as_u64().to_le_bytes()); // sender
        row.extend_from_slice(&7u128.to_le_bytes()); // sender_id
        row.extend_from_slice(&name("alice").as_u64().to_le_bytes()); // payer
        row.extend_from_slice(trx_id.as_bytes());
        let packed = trx.to_fc_bytes().unwrap();
        let mut w = FcWriter::new();
        w.write_bytes(&packed).unwrap();
        row.extend(w.into_bytes());
        ShipBlockDeltas {
            block_num: BLOCK_NUM,
            block_id: id_for_num(BLOCK_NUM, 1),
            tables: vec![ShipTableDelta {
                name: GENERATED_TRANSACTION_TABLE.into(),
                rows: vec![ShipRowDelta {
                    present: false,
                    data: row,
                }],
            }],
        }
    }

    #[test]
    fn scheduled_id_receipt_partial_from_extras_or_generated_transaction_removal_row() {
        let trx = deferred_trx();
        let trx_id = id_for_num(0xD0, 0xD0);
        let rcpt = receipt_header(TransactionStatus::Expired, 0, 0);
        let block = block_with(vec![TransactionReceipt {
            header: rcpt,
            trx: TransactionReceiptTrx::Id(trx_id),
        }]);
        let mut trace = bare_trace(trx_id, Some(rcpt));
        trace.scheduled = true;
        let traces = [trace];
        let prev = prev_id();
        let base = ShipBlockTraceInputs {
            block: &block,
            block_time_us: BLOCK_TIME_US,
            prev_block_id: &prev,
            no_dup_deferred_id_active: true,
            onblock: None,
            onblock_extras: None,
            traces: &traces,
            extras: None,
            deltas: None,
        };
        let expected = PartialTransactionV0::header_only(trx.header, Vec::new());

        // 1. Core extras carry the deferred header.
        let extras = [ShipTraceExtras {
            partial_header: Some((trx.header, Vec::new())),
            ..ShipTraceExtras::default()
        }];
        let p = derive_ship_trace_partials(&ShipBlockTraceInputs {
            extras: Some(&extras),
            ..base
        })
        .unwrap();
        assert_eq!(p.traces, vec![Some(expected.clone())]);

        // 2. No extras partial: the block's own generated_transaction removal row supplies it.
        let deltas = gto_removal_deltas(&trx_id, &trx);
        let p = derive_ship_trace_partials(&ShipBlockTraceInputs {
            deltas: Some(&deltas),
            ..base
        })
        .unwrap();
        assert_eq!(p.traces, vec![Some(expected)]);
        assert_eq!(p.unavailable, 0);

        // 3. Neither source: partial absent and counted.
        let before = ship_trace_partial_unavailable_total();
        let p = derive_ship_trace_partials(&base).unwrap();
        assert_eq!(p.traces, vec![None]);
        assert_eq!(p.unavailable, 1);
        assert!(ship_trace_partial_unavailable_total() > before);
    }

    #[test]
    fn expired_id_receipt_trace_encodes_account_ram_delta_and_header_partial() {
        let trx = deferred_trx();
        let trx_id = id_for_num(0xD1, 0xD1);
        let rcpt = receipt_header(TransactionStatus::Expired, 0, 0);
        let block = block_with(vec![TransactionReceipt {
            header: rcpt,
            trx: TransactionReceiptTrx::Id(trx_id),
        }]);
        let mut trace = bare_trace(trx_id, Some(rcpt));
        trace.scheduled = true;
        let traces = [trace];
        let extras = [ShipTraceExtras {
            partial_header: Some((trx.header, Vec::new())),
            account_ram_delta: Some((name("alice"), -1234)),
            elapsed_us: 77,
            ..ShipTraceExtras::default()
        }];
        let prev = prev_id();
        let inputs = ShipBlockTraceInputs {
            block: &block,
            block_time_us: BLOCK_TIME_US,
            prev_block_id: &prev,
            no_dup_deferred_id_active: true,
            onblock: None,
            onblock_extras: None,
            traces: &traces,
            extras: Some(&extras),
            deltas: None,
        };
        let bytes = pack_block_ship_traces(&inputs, false).unwrap();
        let mut expected = vec![0x01];
        expected.extend(trace_prefix(&trx_id, 4, 0, 0, true));
        expected.push(0x01); // account_ram_delta present
        expected.extend_from_slice(&name("alice").as_u64().to_le_bytes());
        expected.extend_from_slice(&(-1234i64).to_le_bytes());
        expected.extend_from_slice(&[0x00, 0x00, 0x00]); // except, error_code, failed_dtrx
        expected.extend(expected_deferred_partial_bytes());
        assert_eq!(bytes, expected);
    }

    #[test]
    fn encode_failed_dtrx_trace_rewrites_status_and_suppresses_outer_partial() {
        let trx = deferred_trx();
        let dtrx_id = id_for_num(0xD2, 0xD2);
        let onerror_id = id_for_num(0xE2, 0xE2);
        let rcpt = receipt_header(TransactionStatus::SoftFail, 55, 0);
        let block = block_with(vec![TransactionReceipt {
            header: rcpt,
            trx: TransactionReceiptTrx::Id(dtrx_id),
        }]);
        let failed_trace = TransactionTrace {
            scheduled: true,
            ..bare_trace(dtrx_id, None)
        };
        let failed_extras = ShipTraceExtras {
            partial_header: Some((trx.header, Vec::new())),
            except: Some("assertion failure with message: nope".into()),
            error_code: Some(SHIP_GENERIC_SYSTEM_ERROR_CODE + 5),
            ..ShipTraceExtras::default()
        };
        let onerror_trace = bare_trace(onerror_id, Some(rcpt));
        let traces = [onerror_trace];
        let extras = [ShipTraceExtras {
            // core reports the onerror transaction's header here; Spring uses the deferred one.
            partial_header: Some((TransactionHeader::default(), Vec::new())),
            account_ram_delta: Some((name("alice"), -10)),
            failed_dtrx_trace: Some(Box::new((failed_trace, failed_extras))),
            ..ShipTraceExtras::default()
        }];
        let prev = prev_id();
        let inputs = ShipBlockTraceInputs {
            block: &block,
            block_time_us: BLOCK_TIME_US,
            prev_block_id: &prev,
            no_dup_deferred_id_active: true,
            onblock: None,
            onblock_extras: None,
            traces: &traces,
            extras: Some(&extras),
            deltas: None,
        };
        let bytes = pack_block_ship_traces(&inputs, false).unwrap();

        let mut expected = vec![0x01];
        // Outer: soft_fail rewritten to executed (0).
        expected.extend(trace_prefix(&onerror_id, 0, 55, 0, false));
        expected.push(0x01);
        expected.extend_from_slice(&name("alice").as_u64().to_le_bytes());
        expected.extend_from_slice(&(-10i64).to_le_bytes());
        expected.extend_from_slice(&[0x00, 0x00]); // outer except, error_code
        expected.push(0x01); // failed_dtrx_trace present
        // Nested: no receipt -> status soft_fail (1), except "Y", capped error code, the
        // deferred transaction's partial.
        expected.extend(trace_prefix(&dtrx_id, 1, 0, 0, true));
        expected.push(0x00); // nested account_ram_delta
        expected.extend_from_slice(&[0x01, 0x01, b'Y']);
        expected.push(0x01);
        expected.extend_from_slice(&SHIP_GENERIC_SYSTEM_ERROR_CODE.to_le_bytes());
        expected.push(0x00); // nested failed_dtrx_trace
        expected.extend(expected_deferred_partial_bytes());
        expected.push(0x00); // outer partial suppressed
        assert_eq!(bytes, expected);
    }

    #[test]
    fn except_and_error_code_capped_in_non_debug_mode_and_verbatim_in_debug_mode() {
        let mut trace = bare_trace(id_for_num(3, 3), None);
        let mut act = action_trace(vec![0xAA]);
        act.elapsed_us = 9;
        trace.action_traces = vec![act];
        let extras = ShipTraceExtras {
            except: Some("boom".into()),
            error_code: Some(u64::MAX),
            action_errors: vec![(Some("act boom".into()), Some(42))],
            elapsed_us: 1234,
            action_elapsed_us: vec![567],
            ..ShipTraceExtras::default()
        };
        let input = ShipTraceInput::new(&trace).with_extras(Some(&extras));

        let encode = |debug: bool| pack_ship_traces(None, &[input], debug).unwrap();
        let action_tail = |debug: bool| {
            // ... context_free, elapsed, console, ram deltas, except, error_code, return_value
            let mut out = vec![0x00];
            out.extend_from_slice(&(if debug { 567i64 } else { 0 }).to_le_bytes());
            if debug {
                out.extend_from_slice(&[0x05, b'h', b'e', b'l', b'l', b'o']);
            } else {
                out.push(0x00);
            }
            out.push(0x00); // no ram deltas
            out.push(0x01);
            if debug {
                out.push(8);
                out.extend_from_slice(b"act boom");
            } else {
                out.extend_from_slice(&[0x01, b'Y']);
            }
            out.push(0x01);
            out.extend_from_slice(&42u64.to_le_bytes());
            out.push(0x00); // return_value
            out
        };
        let trace_tail = |debug: bool| {
            let mut out = vec![0x00]; // account_ram_delta
            out.push(0x01);
            if debug {
                out.push(4);
                out.extend_from_slice(b"boom");
            } else {
                out.extend_from_slice(&[0x01, b'Y']);
            }
            out.push(0x01);
            let code = if debug {
                u64::MAX
            } else {
                SHIP_GENERIC_SYSTEM_ERROR_CODE
            };
            out.extend_from_slice(&code.to_le_bytes());
            out.extend_from_slice(&[0x00, 0x00]); // failed_dtrx_trace, partial
            out
        };
        for debug in [false, true] {
            let bytes = encode(debug);
            let mut expected_tail = action_tail(debug);
            expected_tail.extend(trace_tail(debug));
            assert!(
                bytes.ends_with(&expected_tail),
                "debug={debug}: {:02x?}",
                &bytes[bytes.len().saturating_sub(expected_tail.len())..]
            );
            // No receipt: Spring's hard_fail fallback; elapsed only in debug mode.
            let mut r = FcReader::new(&bytes);
            assert_eq!(r.read_varuint32().unwrap(), 1);
            assert_eq!(r.read_varuint32().unwrap(), 0);
            let _ = Checksum256::fc_decode(&mut r).unwrap();
            assert_eq!(u8::fc_decode(&mut r).unwrap(), 2);
            assert_eq!(u32::fc_decode(&mut r).unwrap(), 0);
            assert_eq!(r.read_varuint32().unwrap(), 0);
            assert_eq!(
                i64::fc_decode(&mut r).unwrap(),
                if debug { 1234 } else { 0 }
            );
        }
    }
}
