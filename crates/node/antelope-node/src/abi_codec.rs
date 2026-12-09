//! Bounded, cancellable `rs_abieos` ABI (de)serialization for the HTTP API (PRR-045 phase 1c).
//!
//! Spring runs every `binary_to_variant` / `variant_to_binary` of the chain API with a yield
//! function built from `abi-serializer-max-time-ms` (default `15`): the deadline is per call
//! (one table row, one action payload), and an overrun throws
//! `abi_serialization_deadline_exception` (`3015010`). Recursion past the maximum depth throws
//! `abi_recursion_depth_exception` (`3015011`).
//!
//! This module maps that onto `rs_abieos`:
//!
//! - [`codec_options`] builds the [`CodecOptions`] of every handle: the default
//!   [`CodecLimits`] (depth, output size, operation and fixed-array budgets) plus
//!   `max_duration_ms`, which `rs_abieos` also applies per call;
//! - [`bin_to_json_value`] / [`json_to_bin`] poll the request's cancel flag (set by the HTTP
//!   connection task once the request timed out), so a worker whose response was already
//!   replaced by a `408` stops decoding instead of running to completion;
//! - [`AbiCodecError::into_api_error`] maps a failure onto Spring's error codes;
//! - [`RequestAbis`] hands out parsed [`AbiHandle`]s for one request. Decoding takes
//!   `&mut AbiHandle`, so handles cannot be shared between threads: they live in a small
//!   per-thread LRU pool ([`THREAD_ABI_POOL_ENTRIES`] entries) keyed by account and ABI digest,
//!   checked out for the request and returned when it ends. A `setabi` (or a fork switch)
//!   changes the digest, so a stale ABI is never used.

use std::cell::RefCell;
use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};

use antelope_crypto::sha256;
use antelope_primitives::{Checksum256, Name};
use rs_abieos::{AbiHandle, CodecLimits, CodecOptions};
use serde_json::Value;

use crate::http_api::{ApiError, SpringRpcError};

/// Parsed ABIs kept per worker thread between requests. Small on purpose: the cache is
/// multiplied by the number of HTTP worker threads, and idle workers exit (dropping it).
pub(crate) const THREAD_ABI_POOL_ENTRIES: usize = 16;

/// [`CodecOptions`] for API (de)serialization: the default `rs_abieos` limits plus Spring's
/// per-call `abi-serializer-max-time-ms` deadline (`None` = no deadline).
#[must_use]
pub(crate) fn codec_options(max_time_ms: Option<u64>) -> CodecOptions {
    CodecOptions::default().with_limits(CodecLimits::default().with_max_duration_ms(max_time_ms))
}

/// Why an ABI (de)serialization stopped.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum AbiCodecError {
    /// The request was cancelled (it already timed out).
    Cancelled,
    /// The per-call `abi-serializer-max-time-ms` deadline expired.
    Deadline(String),
    /// The value nests deeper than the recursion limit.
    RecursionDepth(String),
    /// Any other ABI, unpack or pack failure, including the `rs_abieos` work budgets.
    Other(String),
}

impl AbiCodecError {
    pub(crate) fn classify(msg: String) -> Self {
        let lower = msg.to_ascii_lowercase();
        if lower.contains("serialization cancelled") {
            Self::Cancelled
        } else if lower.contains("deadline exceeded") {
            Self::Deadline(msg)
        } else if lower.contains("recursion limit") {
            Self::RecursionDepth(msg)
        } else {
            Self::Other(msg)
        }
    }

    /// Maps the failure onto Spring's error codes: `abi_serialization_deadline_exception`
    /// (`3015010`), `abi_recursion_depth_exception` (`3015011`) or `abi_exception`
    /// (`3015000`), all HTTP `500`. A cancelled request maps to `deadline_exception` (`408`),
    /// which is what the client already received.
    #[must_use]
    pub(crate) fn into_api_error(self, context: &str) -> ApiError {
        match self {
            Self::Cancelled => ApiError::Timeout(format!(
                "{context}: ABI serialization cancelled: the request exceeded its deadline"
            )),
            Self::Deadline(msg) => ApiError::Spring(SpringRpcError::AbiSerializationDeadline(
                format!("{context}: {msg}"),
            )),
            Self::RecursionDepth(msg) => ApiError::Spring(SpringRpcError::AbiRecursionDepth(
                format!("{context}: {msg}"),
            )),
            Self::Other(msg) => ApiError::AbiError(format!("{context}: {msg}")),
        }
    }
}

/// Fails with [`AbiCodecError::Cancelled`] once `cancel` is set. `rs_abieos` polls the flag
/// only every so many operations, so callers check it before each value as well.
pub(crate) fn ensure_not_cancelled(cancel: &AtomicBool) -> Result<(), AbiCodecError> {
    if cancel.load(Ordering::Relaxed) {
        return Err(AbiCodecError::Cancelled);
    }
    Ok(())
}

/// Decodes `bin` as `type_name` into JSON, honoring the handle's limits and `cancel`.
pub(crate) fn bin_to_json_value(
    handle: &mut AbiHandle,
    type_name: &str,
    bin: &[u8],
    cancel: &AtomicBool,
) -> Result<Value, AbiCodecError> {
    ensure_not_cancelled(cancel)?;
    let mut out = String::new();
    handle
        .bin_to_json_into_with_cancel(type_name, bin, &mut out, cancel)
        .map_err(|e| AbiCodecError::classify(e.to_string()))?;
    serde_json::from_str(&out)
        .map_err(|e| AbiCodecError::Other(format!("decoded '{type_name}' is not JSON: {e}")))
}

/// Encodes `json` as `type_name`, honoring the handle's limits and `cancel`.
pub(crate) fn json_to_bin(
    handle: &mut AbiHandle,
    type_name: &str,
    json: &str,
    cancel: &AtomicBool,
) -> Result<Vec<u8>, AbiCodecError> {
    ensure_not_cancelled(cancel)?;
    let mut out = Vec::new();
    handle
        .json_to_bin_into_with_cancel(type_name, json, &mut out, cancel)
        .map_err(|e| AbiCodecError::classify(e.to_string()))?;
    Ok(out)
}

struct PooledAbi {
    account: Name,
    digest: Checksum256,
    handle: AbiHandle,
}

thread_local! {
    /// Per worker thread, least recently used first.
    static ABI_POOL: RefCell<Vec<PooledAbi>> = const { RefCell::new(Vec::new()) };
}

#[cfg(test)]
thread_local! {
    /// Test probe: ABIs parsed on this thread.
    static ABI_PARSES: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
}

/// Test probe: the number of ABIs parsed on the current thread.
#[cfg(test)]
pub(crate) fn abi_parses_on_this_thread() -> u64 {
    ABI_PARSES.with(std::cell::Cell::get)
}

/// Test probe: the number of handles pooled on the current thread.
#[cfg(test)]
pub(crate) fn pooled_abis_on_this_thread() -> usize {
    ABI_POOL.with(|pool| pool.borrow().len())
}

fn checkout(
    account: Name,
    bytes: &[u8],
    options: &CodecOptions,
) -> Result<(Checksum256, AbiHandle), String> {
    let digest = sha256(bytes);
    let pooled = ABI_POOL.with(|pool| {
        let mut pool = pool.borrow_mut();
        pool.iter()
            .position(|p| p.account == account && p.digest == digest)
            .map(|pos| pool.remove(pos).handle)
    });
    if let Some(mut handle) = pooled {
        if handle.options() == options {
            return Ok((digest, handle));
        }
        if handle.set_options(options.clone()).is_ok() {
            return Ok((digest, handle));
        }
    }
    #[cfg(test)]
    ABI_PARSES.with(|n| n.set(n.get() + 1));
    let handle =
        AbiHandle::from_bin_with_options(bytes, options.clone()).map_err(|e| e.to_string())?;
    Ok((digest, handle))
}

fn checkin(account: Name, digest: Checksum256, handle: AbiHandle) {
    ABI_POOL.with(|pool| {
        let mut pool = pool.borrow_mut();
        pool.retain(|p| !(p.account == account && p.digest == digest));
        pool.push(PooledAbi {
            account,
            digest,
            handle,
        });
        if pool.len() > THREAD_ABI_POOL_ENTRIES {
            let excess = pool.len() - THREAD_ABI_POOL_ENTRIES;
            pool.drain(..excess);
        }
    });
}

enum Slot {
    /// The account has no ABI (or it could not be read).
    Missing,
    /// The ABI does not parse.
    Invalid(String),
    Ready {
        digest: Checksum256,
        handle: Box<AbiHandle>,
    },
}

/// The ABIs used by one request, checked out of the worker's pool and returned on drop.
pub(crate) struct RequestAbis<'c> {
    options: CodecOptions,
    cancel: &'c AtomicBool,
    slots: HashMap<Name, Slot>,
}

impl<'c> RequestAbis<'c> {
    /// Starts a request with Spring's per-call deadline `max_time_ms` and its cancel flag.
    #[must_use]
    pub(crate) fn new(max_time_ms: Option<u64>, cancel: &'c AtomicBool) -> Self {
        Self {
            options: codec_options(max_time_ms),
            cancel,
            slots: HashMap::new(),
        }
    }

    /// The request's cancel flag.
    #[must_use]
    pub(crate) const fn cancel(&self) -> &'c AtomicBool {
        self.cancel
    }

    /// `true` once the request was cancelled.
    #[must_use]
    pub(crate) fn is_cancelled(&self) -> bool {
        self.cancel.load(Ordering::Relaxed)
    }

    /// The handle for `account`, reading its ABI bytes with `load` on first use in this
    /// request (`None` or empty bytes = no ABI). `Ok(None)` when the account has no ABI,
    /// `Err` when its ABI does not parse.
    pub(crate) fn handle(
        &mut self,
        account: Name,
        load: impl FnOnce() -> Option<Vec<u8>>,
    ) -> Result<Option<&mut AbiHandle>, String> {
        let options = &self.options;
        let slot = self.slots.entry(account).or_insert_with(|| {
            match load().filter(|bytes| !bytes.is_empty()) {
                None => Slot::Missing,
                Some(bytes) => match checkout(account, &bytes, options) {
                    Ok((digest, handle)) => Slot::Ready {
                        digest,
                        handle: Box::new(handle),
                    },
                    Err(e) => Slot::Invalid(e),
                },
            }
        });
        match slot {
            Slot::Missing => Ok(None),
            Slot::Invalid(e) => Err(e.clone()),
            Slot::Ready { handle, .. } => Ok(Some(handle)),
        }
    }
}

impl Drop for RequestAbis<'_> {
    fn drop(&mut self) {
        for (account, slot) in self.slots.drain() {
            if let Slot::Ready { digest, handle } = slot {
                checkin(account, digest, *handle);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rs_abieos::Abieos;
    use std::str::FromStr;

    fn abi_bin(json: &str) -> Vec<u8> {
        Abieos::new().abi_json_to_bin(json).expect("compile ABI")
    }

    fn abi_json(structs: &str, actions: &str) -> String {
        format!(
            r#"{{"version":"eosio::abi/1.1","types":[],"structs":[{structs}],"actions":[{actions}],
            "tables":[],"ricardian_clauses":[],"error_messages":[],"abi_extensions":[],"variants":[]}}"#
        )
    }

    fn name(s: &str) -> Name {
        Name::from_str(s).unwrap()
    }

    #[test]
    fn prr045_errors_map_to_spring_abi_codes() {
        let code = |e: AbiCodecError| e.into_api_error("ctx").to_spring_rpc_error().fc_code();
        assert_eq!(
            code(AbiCodecError::classify(
                "ABI serialization deadline exceeded".into()
            )),
            3_015_010
        );
        assert_eq!(
            code(AbiCodecError::classify(
                "ABI recursion limit reached (depth 64 >= 64)".into()
            )),
            3_015_011
        );
        assert_eq!(
            code(AbiCodecError::classify(
                "ABI operation budget exceeded".into()
            )),
            3_015_000
        );
        let cancelled = AbiCodecError::classify("ABI serialization cancelled".into());
        assert_eq!(cancelled, AbiCodecError::Cancelled);
        assert_eq!(
            cancelled
                .into_api_error("ctx")
                .to_spring_rpc_error()
                .http_status(),
            408
        );
    }

    /// A self-recursive optional type and a huge count of empty structs are refused by the
    /// codec limits instead of overflowing the stack or spinning (PRR-014/015 regressions).
    #[test]
    fn prr045_hostile_payloads_hit_codec_limits() {
        let abi = abi_bin(&abi_json(
            r#"{"name":"node","base":"","fields":[{"name":"next","type":"node?"}]},
               {"name":"empty","base":"","fields":[]},
               {"name":"holder","base":"","fields":[{"name":"items","type":"empty[]"}]}"#,
            r#"{"name":"node","type":"node","ricardian_contract":""},
               {"name":"holder","type":"holder","ricardian_contract":""}"#,
        ));
        let cancel = AtomicBool::new(false);
        let mut abis = RequestAbis::new(Some(15), &cancel);
        let handle = abis
            .handle(name("hostile"), || Some(abi.clone()))
            .unwrap()
            .unwrap();

        let mut deep = vec![1u8; 100_000];
        deep.push(0);
        let err = bin_to_json_value(handle, "node", &deep, &cancel).unwrap_err();
        assert!(matches!(err, AbiCodecError::RecursionDepth(_)), "{err:?}");

        // varuint32 count 2^32 - 1 of a zero-width struct.
        let huge = [0xff, 0xff, 0xff, 0xff, 0x0f];
        let err = bin_to_json_value(handle, "holder", &huge, &cancel).unwrap_err();
        assert!(matches!(err, AbiCodecError::Other(_)), "{err:?}");
    }

    #[test]
    fn prr045_deadline_and_cancel_stop_a_decode() {
        let abi = abi_bin(&abi_json(
            r#"{"name":"blob","base":"","fields":[{"name":"items","type":"uint8[]"}]}"#,
            r#"{"name":"blob","type":"blob","ricardian_contract":""}"#,
        ));
        let bin = [3u8, 1, 2, 3];
        let not_cancelled = AtomicBool::new(false);

        // A zero deadline (Spring `abi-serializer-max-time-ms`) expires at the first poll.
        let mut abis = RequestAbis::new(Some(0), &not_cancelled);
        let handle = abis
            .handle(name("blob"), || Some(abi.clone()))
            .unwrap()
            .unwrap();
        let err = bin_to_json_value(handle, "blob", &bin, &not_cancelled).unwrap_err();
        assert!(matches!(err, AbiCodecError::Deadline(_)), "{err:?}");
        let err = json_to_bin(handle, "blob", r#"{"items":[1,2,3]}"#, &not_cancelled).unwrap_err();
        assert!(matches!(err, AbiCodecError::Deadline(_)), "{err:?}");
        drop(abis);

        // The pooled handle picks up the request's limits: the default decodes again.
        let mut abis = RequestAbis::new(Some(15), &not_cancelled);
        let handle = abis
            .handle(name("blob"), || Some(abi.clone()))
            .unwrap()
            .unwrap();
        let val = bin_to_json_value(handle, "blob", &bin, &not_cancelled).unwrap();
        assert_eq!(val, serde_json::json!({"items": [1, 2, 3]}));

        let cancelled = AtomicBool::new(true);
        let err = bin_to_json_value(handle, "blob", &bin, &cancelled).unwrap_err();
        assert_eq!(err, AbiCodecError::Cancelled);
        let err = json_to_bin(handle, "blob", r#"{"items":[]}"#, &cancelled).unwrap_err();
        assert_eq!(err, AbiCodecError::Cancelled);
    }

    #[test]
    fn prr045_thread_pool_reuses_handles_and_is_bounded() {
        let abi_a = abi_bin(&abi_json(
            r#"{"name":"a","base":"","fields":[{"name":"x","type":"uint8"}]}"#,
            r#"{"name":"a","type":"a","ricardian_contract":""}"#,
        ));
        let abi_b = abi_bin(&abi_json(
            r#"{"name":"b","base":"","fields":[{"name":"y","type":"uint16"}]}"#,
            r#"{"name":"a","type":"b","ricardian_contract":""}"#,
        ));
        let cancel = AtomicBool::new(false);
        let parses = abi_parses_on_this_thread();
        for _ in 0..3 {
            let mut abis = RequestAbis::new(Some(15), &cancel);
            assert!(
                abis.handle(name("acct"), || Some(abi_a.clone()))
                    .unwrap()
                    .is_some()
            );
            // A second lookup in the same request does not read the ABI again.
            assert!(
                abis.handle(name("acct"), || unreachable!())
                    .unwrap()
                    .is_some()
            );
        }
        assert_eq!(abi_parses_on_this_thread(), parses + 1);

        // `setabi`: new bytes, new digest, new parse, and the new types are used.
        let mut abis = RequestAbis::new(Some(15), &cancel);
        let handle = abis
            .handle(name("acct"), || Some(abi_b.clone()))
            .unwrap()
            .unwrap();
        assert_eq!(handle.type_for_action(name("a").as_u64()), Some("b"));
        drop(abis);
        assert_eq!(abi_parses_on_this_thread(), parses + 2);

        // Missing and invalid ABIs are reported, not pooled.
        let mut abis = RequestAbis::new(Some(15), &cancel);
        assert!(abis.handle(name("none"), || None).unwrap().is_none());
        assert!(
            abis.handle(name("empty"), || Some(Vec::new()))
                .unwrap()
                .is_none()
        );
        assert!(abis.handle(name("junk"), || Some(vec![0xff; 3])).is_err());
        drop(abis);

        for i in 0..(THREAD_ABI_POOL_ENTRIES as u64 + 8) {
            let mut abis = RequestAbis::new(Some(15), &cancel);
            abis.handle(Name(i + 1), || Some(abi_a.clone()))
                .unwrap()
                .unwrap();
        }
        assert_eq!(pooled_abis_on_this_thread(), THREAD_ABI_POOL_ENTRIES);
    }
}
