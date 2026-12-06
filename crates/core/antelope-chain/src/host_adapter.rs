//! Bridges `antelope-host`'s [`HostBackend`] directly onto `antelope-state`'s
//! [`ChainState`] + [`ActionDbContext`] + [`ActionIteratorCaches`] and `antelope-chain`'s
//! authority, resource-limit, and producer/finalizer state adapters.

use std::collections::BTreeSet;

use antelope_finality::{FinalizerAuthority, FinalizerPolicy};
use antelope_host::{CodeHashInfo, DbSecondaryKey, DbSecondaryKind, HostBackend, HostError};
use antelope_primitives::{
    Action, BlockSigningAuthority, BlockSigningAuthorityV0, BlockSlot, Checksum256, FcDecode,
    FcEncode, FcReader, FcWriter, KeyWeight, Name, PermissionLevel, ProducerAuthority, TimingSpec,
    Transaction, VarUint32, WireBlsPublicKey, WirePublicKey,
};
use antelope_state::backend::FinalizedBackend;
use antelope_state::iterators::{ActionDbContext, ActionIteratorCaches};
use antelope_state::keys::Key256;
use antelope_state::ram::RamDeltaList;
use antelope_state::state::ChainState;
use antelope_state::types::{ResourceLimitsRow, WasmConfig as StateWasmConfig};

use crate::authority::{
    AuthCheckConfig, PermissionLookup, check_actions_authorization, check_permission_authorization,
    well_known_name,
};
use crate::features::{FeatureSet, ProtocolFeature};
use crate::state_adapter::{
    ACCOUNT_FLAG_PRIVILEGED, StatePermissionLookup, add_pending_ram_usage,
    apply_blockchain_parameters_v0, encode_blockchain_parameters_v0, is_account_privileged,
    validate_chain_config_v0, validate_chain_config_v1,
};

fn state_err(err: antelope_state::StateError) -> HostError {
    HostError::Database {
        reason: err.to_string(),
    }
}

fn f128_words_to_bytes(words: [u64; 2]) -> [u8; 16] {
    let mut out = [0u8; 16];
    out[0..8].copy_from_slice(&words[0].to_le_bytes());
    out[8..16].copy_from_slice(&words[1].to_le_bytes());
    out
}

fn f128_bytes_to_words(bytes: [u8; 16]) -> [u64; 2] {
    [
        u64::from_le_bytes(bytes[0..8].try_into().expect("8 bytes")),
        u64::from_le_bytes(bytes[8..16].try_into().expect("8 bytes")),
    ]
}

/// Maximum number of finalizers in a Savanna `set_finalizers` policy (`config.hpp:141`).
pub const MAX_FINALIZERS: usize = 64 * 1024;

/// Maximum byte length of a finalizer description in `set_finalizers` (`config.hpp:142`).
pub const MAX_FINALIZER_DESCRIPTION_SIZE: usize = 256;

enum CacheBacking<'a> {
    Owned(Box<ActionIteratorCaches>),
    Borrowed(&'a mut ActionIteratorCaches),
}

impl CacheBacking<'_> {
    fn as_ref(&self) -> &ActionIteratorCaches {
        match self {
            Self::Owned(c) => c,
            Self::Borrowed(c) => c,
        }
    }

    fn as_mut(&mut self) -> &mut ActionIteratorCaches {
        match self {
            Self::Owned(c) => c,
            Self::Borrowed(c) => c,
        }
    }
}

/// Per-action execution context implementing [`HostBackend`] over live [`ChainState`].
pub struct ApplyHostBackend<'a, B: FinalizedBackend> {
    state: &'a mut ChainState<B>,
    caches: CacheBacking<'a>,
    features: &'a FeatureSet,
    timing: TimingSpec,
    active_producers: &'a [ProducerAuthority],
    last_proposed_producers: &'a [ProducerAuthority],
    next_proposer_version: u32,
    receiver: Name,
    act: &'a Action,
    sender: Name,
    context_free: bool,
    privileged: bool,
    read_only: bool,
    block_num: u32,
    pending_block_time_us: i64,
    publication_time_us: i64,
    trx: &'a Transaction,
    context_free_data: &'a [Vec<u8>],
    max_action_return_value_size: u32,
    max_inline_action_size: u32,
    max_authority_depth: u16,
    max_transaction_delay_sec: u32,
    contracts_console: bool,
    is_speculative_block: bool,
    // Mutable execution outputs drained after `apply()` completes:
    return_value: Vec<u8>,
    console: String,
    already_notified: BTreeSet<Name>,
    new_notified: Vec<Name>,
    inline_actions: Vec<Action>,
    cfa_inline_actions: Vec<Action>,
    ram_deltas: RamDeltaList,
    validate_ram_usage: BTreeSet<Name>,
    proposed_schedule: Option<Vec<ProducerAuthority>>,
    proposed_finalizers: Option<FinalizerPolicy>,
}

/// Immutable per-action parameters for [`ApplyHostBackend::new`].
pub struct ApplyActionParams<'a> {
    /// Active protocol features at the current block.
    pub features: &'a FeatureSet,
    /// Chain slot timing parameters (used by `get_account_creation_time`).
    pub timing: TimingSpec,
    /// Active proposer schedule (`get_active_producers`).
    pub active_producers: &'a [ProducerAuthority],
    /// Most recently proposed/pending/active producer schedule (for deduping `set_proposed_producers`).
    pub last_proposed_producers: &'a [ProducerAuthority],
    /// Next schedule version returned if `set_proposed_producers` proposes a new schedule.
    pub next_proposer_version: u32,
    /// Executing contract account (`receiver`).
    pub receiver: Name,
    /// Action payload being executed.
    pub act: &'a Action,
    /// Inline sender account, or `Name::EMPTY` for top-level actions.
    pub sender: Name,
    /// `true` iff this action is a context-free action.
    pub context_free: bool,
    /// `true` iff `receiver` is privileged.
    pub privileged: bool,
    /// `true` iff running inside a read-only transaction.
    pub read_only: bool,
    /// Current block number.
    pub block_num: u32,
    /// Pending block timestamp in microseconds since Unix epoch.
    pub pending_block_time_us: i64,
    /// Transaction publication time in microseconds since Unix epoch.
    pub publication_time_us: i64,
    /// Enclosing transaction (for `read_transaction` / `get_action` / `tapos_*`).
    pub trx: &'a Transaction,
    /// Context-free data blobs (for `get_context_free_data`).
    pub context_free_data: &'a [Vec<u8>],
    /// `chain_config::max_action_return_value_size`.
    pub max_action_return_value_size: u32,
    /// `chain_config::max_inline_action_size`.
    pub max_inline_action_size: u32,
    /// `chain_config::max_authority_depth`.
    pub max_authority_depth: u16,
    /// `chain_config::max_transaction_delay`.
    pub max_transaction_delay_sec: u32,
    /// Whether to capture `prints*` console output.
    pub contracts_console: bool,
    /// `true` during speculative block production (`controller::is_speculative_block`),
    /// `false` during deterministic block validation / snapshot-forward replay.
    pub is_speculative_block: bool,
    /// Accounts already scheduled for notification in this `apply_context`.
    pub already_notified: BTreeSet<Name>,
}

/// Outputs drained from [`ApplyHostBackend`] once `apply()` finishes.
#[derive(Debug, Default)]
pub struct ApplyHostOutputs {
    /// Action return value bytes set via `set_action_return_value`.
    pub return_value: Vec<u8>,
    /// Captured contract console output.
    pub console: String,
    /// Newly added notification recipients in exact FIFO order.
    pub new_notified: Vec<Name>,
    /// Queued inline actions in exact dispatch order.
    pub inline_actions: Vec<Action>,
    /// Queued context-free inline actions in exact dispatch order.
    pub cfa_inline_actions: Vec<Action>,
    /// Signed RAM deltas emitted by DB mutations in this action.
    pub ram_deltas: RamDeltaList,
    /// Accounts whose RAM quota must be verified at transaction finalize.
    pub validate_ram_usage: BTreeSet<Name>,
    /// Proposed producer schedule set via `set_proposed_producers*`, if any.
    pub proposed_schedule: Option<Vec<ProducerAuthority>>,
    /// Proposed Savanna finalizer policy set via `set_finalizers`, if any.
    pub proposed_finalizers: Option<FinalizerPolicy>,
}

impl<'a, B: FinalizedBackend> ApplyHostBackend<'a, B> {
    /// Constructs a fresh [`ApplyHostBackend`] with a dedicated [`ActionIteratorCaches`].
    pub fn new(state: &'a mut ChainState<B>, params: ApplyActionParams<'a>) -> Self {
        Self::from_backing(
            state,
            CacheBacking::Owned(Box::new(ActionIteratorCaches::new())),
            params,
        )
    }

    /// Constructs an [`ApplyHostBackend`] sharing an `apply_context`-scoped
    /// [`ActionIteratorCaches`] across primary and notified receivers (`apply_context.cpp:44-61, 206-214`).
    pub fn with_caches(
        state: &'a mut ChainState<B>,
        caches: &'a mut ActionIteratorCaches,
        params: ApplyActionParams<'a>,
    ) -> Self {
        Self::from_backing(state, CacheBacking::Borrowed(caches), params)
    }

    /// Configures whether this backend executes inside speculative block production
    /// (`controller::is_speculative_block`).
    #[must_use]
    pub const fn with_speculative_block(mut self, speculative: bool) -> Self {
        self.is_speculative_block = speculative;
        self
    }

    /// Returns `true` iff executing inside a speculative block.
    #[must_use]
    pub const fn is_speculative_block(&self) -> bool {
        self.is_speculative_block
    }

    fn from_backing(
        state: &'a mut ChainState<B>,
        caches: CacheBacking<'a>,
        params: ApplyActionParams<'a>,
    ) -> Self {
        Self {
            state,
            caches,
            features: params.features,
            timing: params.timing,
            active_producers: params.active_producers,
            last_proposed_producers: params.last_proposed_producers,
            next_proposer_version: params.next_proposer_version,
            receiver: params.receiver,
            act: params.act,
            sender: params.sender,
            context_free: params.context_free,
            privileged: params.privileged,
            read_only: params.read_only,
            block_num: params.block_num,
            pending_block_time_us: params.pending_block_time_us,
            publication_time_us: params.publication_time_us,
            trx: params.trx,
            context_free_data: params.context_free_data,
            max_action_return_value_size: params.max_action_return_value_size,
            max_inline_action_size: params.max_inline_action_size,
            max_authority_depth: params.max_authority_depth,
            max_transaction_delay_sec: params.max_transaction_delay_sec,
            contracts_console: params.contracts_console,
            is_speculative_block: params.is_speculative_block,
            return_value: Vec::new(),
            console: String::new(),
            already_notified: params.already_notified,
            new_notified: Vec::new(),
            inline_actions: Vec::new(),
            cfa_inline_actions: Vec::new(),
            ram_deltas: RamDeltaList::new(),
            validate_ram_usage: BTreeSet::new(),
            proposed_schedule: None,
            proposed_finalizers: None,
        }
    }

    /// Consumes the backend and extracts all outputs accumulated during `apply()`.
    #[must_use]
    pub fn into_outputs(self) -> ApplyHostOutputs {
        ApplyHostOutputs {
            return_value: self.return_value,
            console: self.console,
            new_notified: self.new_notified,
            inline_actions: self.inline_actions,
            cfa_inline_actions: self.cfa_inline_actions,
            ram_deltas: self.ram_deltas,
            validate_ram_usage: self.validate_ram_usage,
            proposed_schedule: self.proposed_schedule,
            proposed_finalizers: self.proposed_finalizers,
        }
    }

    fn record_db_ram_deltas(&mut self, deltas: RamDeltaList) -> Result<(), HostError> {
        for entry in deltas.as_slice() {
            let acct = Name::from_raw(entry.account);
            add_pending_ram_usage(self.state, acct, entry.delta, self.block_num).map_err(|e| {
                HostError::Execution {
                    reason: e.to_string(),
                }
            })?;
            if entry.delta > 0 {
                self.validate_ram_usage.insert(acct);
            }
        }
        self.ram_deltas.extend_from(&deltas);
        Ok(())
    }

    fn require_writable(&self, op: &'static str) -> Result<(), HostError> {
        if self.read_only {
            return Err(HostError::ReadOnlyViolation { op });
        }
        Ok(())
    }

    fn with_db<T>(
        &mut self,
        f: impl FnOnce(&mut ActionDbContext<'_, B>) -> Result<T, antelope_state::StateError>,
    ) -> Result<T, HostError> {
        let mut db = ActionDbContext::new(self.state, self.caches.as_mut(), self.receiver.as_u64());
        let out = f(&mut db).map_err(state_err)?;
        let deltas = db.into_ram_deltas();
        if !deltas.is_empty() {
            self.record_db_ram_deltas(deltas)?;
        }
        Ok(out)
    }
}

impl<B: FinalizedBackend> HostBackend for ApplyHostBackend<'_, B> {
    fn receiver(&self) -> Name {
        self.receiver
    }

    fn action_data(&self) -> &[u8] {
        &self.act.data
    }

    fn set_action_return_value(&mut self, data: &[u8]) -> Result<(), HostError> {
        if !self.read_only && data.len() > self.max_action_return_value_size as usize {
            return Err(HostError::Execution {
                reason: format!(
                    "action return value size {} exceeds max {}",
                    data.len(),
                    self.max_action_return_value_size
                ),
            });
        }
        self.return_value = data.to_vec();
        Ok(())
    }

    fn current_time_us(&self) -> u64 {
        self.pending_block_time_us.max(0) as u64
    }

    fn publication_time_us(&self) -> u64 {
        self.publication_time_us.max(0) as u64
    }

    fn block_num(&self) -> u32 {
        self.block_num
    }

    fn sender(&self) -> Name {
        self.sender
    }

    fn is_feature_activated(&self, feature_digest: &Checksum256) -> bool {
        if self.features.is_digest_activated(feature_digest) {
            return true;
        }
        self.state
            .is_protocol_feature_activated(feature_digest.as_bytes())
            .unwrap_or(false)
    }

    fn get_code_hash(&self, account: Name) -> Result<CodeHashInfo, HostError> {
        let meta = self
            .state
            .get_account_metadata(account.as_u64())
            .map_err(state_err)?;
        let Some(m) = meta else {
            return Ok(CodeHashInfo::default());
        };
        if m.code_hash == [0u8; 32] {
            Ok(CodeHashInfo {
                code_sequence: m.code_sequence,
                code_hash: Checksum256::ZERO,
                vm_type: 0,
                vm_version: 0,
            })
        } else {
            Ok(CodeHashInfo {
                code_sequence: m.code_sequence,
                code_hash: Checksum256::from_bytes(m.code_hash),
                vm_type: m.vm_type,
                vm_version: m.vm_version,
            })
        }
    }

    fn is_read_only(&self) -> bool {
        self.read_only
    }

    fn is_context_free(&self) -> bool {
        self.context_free
    }

    fn is_speculative_block(&self) -> bool {
        self.is_speculative_block
    }

    fn is_privileged_receiver(&self) -> bool {
        self.privileged
    }

    fn num_supported_key_types(&self) -> u32 {
        self.state
            .get_protocol_state()
            .ok()
            .flatten()
            .map_or(3, |ps| ps.num_supported_key_types)
    }

    fn contracts_console(&self) -> bool {
        self.contracts_console
    }

    fn console_append(&mut self, text: &str) {
        if self.contracts_console {
            self.console.push_str(text);
        }
    }

    fn require_auth(&mut self, account: Name) -> Result<(), HostError> {
        if self.has_auth(account) {
            Ok(())
        } else {
            Err(HostError::MissingAuthority { account })
        }
    }

    fn require_auth2(&mut self, account: Name, permission: Name) -> Result<(), HostError> {
        if self
            .act
            .authorization
            .iter()
            .any(|a| a.actor == account && a.permission == permission)
        {
            Ok(())
        } else {
            Err(HostError::MissingAuthority { account })
        }
    }

    fn has_auth(&self, account: Name) -> bool {
        self.act.authorization.iter().any(|a| a.actor == account)
    }

    fn require_recipient(&mut self, recipient: Name) -> Result<(), HostError> {
        if self.already_notified.insert(recipient) {
            self.new_notified.push(recipient);
        }
        Ok(())
    }

    fn is_account(&self, account: Name) -> bool {
        self.state
            .get_account(account.as_u64())
            .ok()
            .flatten()
            .is_some()
    }

    fn check_transaction_authorization(
        &mut self,
        trx_bytes: &[u8],
        pubkeys_bytes: &[u8],
        perms_bytes: &[u8],
    ) -> Result<bool, HostError> {
        let mut tr = FcReader::new(trx_bytes);
        let trx = Transaction::fc_decode(&mut tr).map_err(|e| HostError::Execution {
            reason: format!("unpack transaction in check_transaction_authorization: {e}"),
        })?;
        let provided_keys: BTreeSet<WirePublicKey> = if pubkeys_bytes.is_empty() {
            BTreeSet::new()
        } else {
            let mut r = FcReader::new(pubkeys_bytes);
            Vec::<WirePublicKey>::fc_decode(&mut r)
                .map_err(|e| HostError::Execution {
                    reason: format!("unpack provided_keys: {e}"),
                })?
                .into_iter()
                .collect()
        };
        let provided_perms: BTreeSet<PermissionLevel> = if perms_bytes.is_empty() {
            BTreeSet::new()
        } else {
            let mut r = FcReader::new(perms_bytes);
            Vec::<PermissionLevel>::fc_decode(&mut r)
                .map_err(|e| HostError::Execution {
                    reason: format!("unpack provided_permissions: {e}"),
                })?
                .into_iter()
                .collect()
        };
        let lookup = StatePermissionLookup(self.state);
        let cfg = AuthCheckConfig {
            max_authority_depth: self.max_authority_depth,
            max_transaction_delay_sec: self.max_transaction_delay_sec,
            provided_delay_us: i64::from(trx.header.delay_sec.0).saturating_mul(1_000_000),
            allow_unused_keys: false,
            fix_linkauth_restriction_activated: self
                .features
                .is_activated(ProtocolFeature::FixLinkauthRestriction),
            block_num: self.block_num,
        };
        Ok(check_actions_authorization(
            &lookup,
            &trx.actions,
            &provided_keys,
            &provided_perms,
            &BTreeSet::new(),
            &cfg,
        )
        .is_ok())
    }

    fn check_permission_authorization(
        &mut self,
        account: Name,
        permission: Name,
        pubkeys_bytes: &[u8],
        perms_bytes: &[u8],
        delay_us: u64,
    ) -> Result<bool, HostError> {
        let delay_i64 = i64::try_from(delay_us).map_err(|_| HostError::Execution {
            reason: "provided delay is too large".into(),
        })?;
        let provided_keys: BTreeSet<WirePublicKey> = if pubkeys_bytes.is_empty() {
            BTreeSet::new()
        } else {
            let mut r = FcReader::new(pubkeys_bytes);
            Vec::<WirePublicKey>::fc_decode(&mut r)
                .map_err(|e| HostError::Execution {
                    reason: format!("unpack provided_keys: {e}"),
                })?
                .into_iter()
                .collect()
        };
        let provided_perms: BTreeSet<PermissionLevel> = if perms_bytes.is_empty() {
            BTreeSet::new()
        } else {
            let mut r = FcReader::new(perms_bytes);
            Vec::<PermissionLevel>::fc_decode(&mut r)
                .map_err(|e| HostError::Execution {
                    reason: format!("unpack provided_permissions: {e}"),
                })?
                .into_iter()
                .collect()
        };
        let lookup = StatePermissionLookup(self.state);
        let cfg = AuthCheckConfig {
            max_authority_depth: self.max_authority_depth,
            max_transaction_delay_sec: self.max_transaction_delay_sec,
            provided_delay_us: delay_i64,
            allow_unused_keys: false,
            fix_linkauth_restriction_activated: self
                .features
                .is_activated(ProtocolFeature::FixLinkauthRestriction),
            block_num: self.block_num,
        };
        check_permission_authorization(
            &lookup,
            account,
            permission,
            &provided_keys,
            &provided_perms,
            &cfg,
        )
        .map_err(|e| HostError::Execution {
            reason: e.to_string(),
        })
    }

    fn get_permission_last_used(&self, account: Name, permission: Name) -> Result<i64, HostError> {
        let perm = crate::state_adapter::get_chain_permission(
            self.state,
            account.as_u64(),
            permission.as_u64(),
        )
        .map_err(|e| HostError::Execution {
            reason: e.to_string(),
        })?
        .ok_or_else(|| HostError::Execution {
            reason: format!("permission {account}@{permission} not found"),
        })?;
        Ok(perm.last_used)
    }

    fn get_account_creation_time(&self, account: Name) -> Result<i64, HostError> {
        let acct = self
            .state
            .get_account(account.as_u64())
            .map_err(state_err)?
            .ok_or_else(|| HostError::Execution {
                reason: format!("account {account} does not exist"),
            })?;
        self.timing
            .slot_to_timestamp_us(BlockSlot(acct.creation_date))
            .map_err(|e| HostError::Execution {
                reason: format!("creation_date slot conversion failed: {e}"),
            })
    }

    fn send_inline(&mut self, serialized_action: &[u8]) -> Result<(), HostError> {
        if serialized_action.len() > self.max_inline_action_size as usize {
            return Err(HostError::Execution {
                reason: format!(
                    "inline action size {} exceeds max {}",
                    serialized_action.len(),
                    self.max_inline_action_size
                ),
            });
        }
        let mut r = FcReader::new(serialized_action);
        let a = Action::fc_decode(&mut r).map_err(|e| HostError::Execution {
            reason: format!("failed unpacking inline action: {e}"),
        })?;
        if !self.is_account(a.account) {
            return Err(HostError::Execution {
                reason: format!("inline action code account {} does not exist", a.account),
            });
        }
        let lookup = StatePermissionLookup(self.state);
        for auth in &a.authorization {
            if !self.is_account(auth.actor) {
                return Err(HostError::Execution {
                    reason: format!(
                        "inline action authorizing actor {} does not exist",
                        auth.actor
                    ),
                });
            }
            if lookup.find_permission(*auth).is_none() {
                return Err(HostError::Execution {
                    reason: format!(
                        "inline action authorization {}@{} does not exist",
                        auth.actor, auth.permission
                    ),
                });
            }
        }
        if !self.privileged && !self.read_only {
            let mut provided_perms = BTreeSet::new();
            provided_perms.insert(PermissionLevel {
                actor: self.receiver,
                permission: well_known_name("eosio.code"),
            });
            let cfg = AuthCheckConfig {
                max_authority_depth: self.max_authority_depth,
                max_transaction_delay_sec: self.max_transaction_delay_sec,
                provided_delay_us: self
                    .pending_block_time_us
                    .saturating_sub(self.publication_time_us),
                allow_unused_keys: false,
                fix_linkauth_restriction_activated: self
                    .features
                    .is_activated(ProtocolFeature::FixLinkauthRestriction),
                block_num: self.block_num,
            };
            check_actions_authorization(
                &lookup,
                std::slice::from_ref(&a),
                &BTreeSet::new(),
                &provided_perms,
                &BTreeSet::new(),
                &cfg,
            )
            .map_err(|e| HostError::Execution {
                reason: e.to_string(),
            })?;
        }
        self.inline_actions.push(a);
        Ok(())
    }

    fn send_context_free_inline(&mut self, serialized_action: &[u8]) -> Result<(), HostError> {
        if serialized_action.len() > self.max_inline_action_size as usize {
            return Err(HostError::Execution {
                reason: "context-free inline action exceeds max_inline_action_size".into(),
            });
        }
        let mut r = FcReader::new(serialized_action);
        let a = Action::fc_decode(&mut r).map_err(|e| HostError::Execution {
            reason: format!("failed unpacking context-free inline action: {e}"),
        })?;
        if !self.is_account(a.account) {
            return Err(HostError::Execution {
                reason: format!(
                    "context-free inline action account {} does not exist",
                    a.account
                ),
            });
        }
        if !a.authorization.is_empty() {
            return Err(HostError::Execution {
                reason: "context-free actions cannot have authorizations".into(),
            });
        }
        self.cfa_inline_actions.push(a);
        Ok(())
    }

    fn send_deferred(
        &mut self,
        _sender_id: u128,
        _payer: Name,
        _serialized_trx: &[u8],
        _replace_existing: bool,
    ) -> Result<(), HostError> {
        self.require_writable("send_deferred")?;
        if self
            .features
            .is_activated(ProtocolFeature::DisableDeferredTrxsStage1)
        {
            return Ok(());
        }
        Err(HostError::Execution {
            reason: "pre-Savanna deferred transaction creation is not supported".into(),
        })
    }

    fn cancel_deferred(&mut self, sender_id: u128) -> Result<bool, HostError> {
        self.require_writable("cancel_deferred")?;
        if self
            .features
            .is_activated(ProtocolFeature::DisableDeferredTrxsStage1)
        {
            return Ok(false);
        }
        let Some(gto) = self
            .state
            .get_generated_transaction_by_sender_id(self.receiver.as_u64(), sender_id)
            .map_err(state_err)?
        else {
            return Ok(false);
        };
        let removed = self
            .state
            .delete_generated_transaction(&gto.trx_id)
            .map_err(state_err)?;
        Ok(removed)
    }

    fn packed_transaction_bytes(&self) -> Result<Vec<u8>, HostError> {
        self.trx.to_fc_bytes().map_err(|e| HostError::Execution {
            reason: format!("pack transaction: {e}"),
        })
    }

    fn transaction_expiration_sec(&self) -> Result<u32, HostError> {
        Ok(self.trx.header.expiration)
    }

    fn tapos_block_num(&self) -> Result<u32, HostError> {
        Ok(u32::from(self.trx.header.ref_block_num))
    }

    fn tapos_block_prefix(&self) -> Result<u32, HostError> {
        Ok(self.trx.header.ref_block_prefix)
    }

    fn get_action_bytes(&self, action_type: u32, index: u32) -> Result<Option<Vec<u8>>, HostError> {
        let slice = match action_type {
            0 => &self.trx.context_free_actions,
            1 => &self.trx.actions,
            _ => return Ok(None),
        };
        let Some(act) = slice.get(index as usize) else {
            return Ok(None);
        };
        act.to_fc_bytes()
            .map(Some)
            .map_err(|e| HostError::Execution {
                reason: format!("pack action: {e}"),
            })
    }

    fn get_context_free_data(&self, index: u32) -> Result<Option<Vec<u8>>, HostError> {
        Ok(self.context_free_data.get(index as usize).cloned())
    }

    fn is_privileged(&self, account: Name) -> Result<bool, HostError> {
        is_account_privileged(self.state, account).map_err(|e| HostError::Execution {
            reason: e.to_string(),
        })
    }

    fn set_privileged(&mut self, account: Name, is_priv: bool) -> Result<(), HostError> {
        self.require_writable("set_privileged")?;
        let mut meta = self
            .state
            .get_account_metadata(account.as_u64())
            .map_err(state_err)?
            .ok_or_else(|| HostError::Execution {
                reason: format!("account {account} metadata missing"),
            })?;
        if is_priv {
            meta.flags |= ACCOUNT_FLAG_PRIVILEGED;
        } else {
            meta.flags &= !ACCOUNT_FLAG_PRIVILEGED;
        }
        self.state.put_account_metadata(&meta).map_err(state_err)
    }

    fn set_resource_limits(
        &mut self,
        account: Name,
        ram_bytes: i64,
        net_weight: i64,
        cpu_weight: i64,
    ) -> Result<(), HostError> {
        self.require_writable("set_resource_limits")?;
        if ram_bytes < -1 || net_weight < -1 || cpu_weight < -1 {
            return Err(HostError::Execution {
                reason: "invalid negative resource limit (expected >= -1)".into(),
            });
        }
        let existing = self
            .state
            .get_resource_limits(account.as_u64())
            .map_err(state_err)?
            .unwrap_or(ResourceLimitsRow {
                owner: account.as_u64(),
                net_weight: -1,
                cpu_weight: -1,
                ram_bytes: -1,
            });
        let decreased_ram =
            ram_bytes >= 0 && (existing.ram_bytes < 0 || ram_bytes < existing.ram_bytes);
        if let Some(mut rls) = self.state.get_resource_limits_state().map_err(state_err)? {
            let update_total = |total: &mut u64, old: i64, new: i64| {
                if old > 0 {
                    *total = total.saturating_sub(old as u64);
                }
                if new > 0 {
                    *total = total.saturating_add(new as u64);
                }
            };
            update_total(&mut rls.total_ram_bytes, existing.ram_bytes, ram_bytes);
            update_total(&mut rls.total_net_weight, existing.net_weight, net_weight);
            update_total(&mut rls.total_cpu_weight, existing.cpu_weight, cpu_weight);
            self.state
                .put_resource_limits_state(&rls)
                .map_err(state_err)?;
        }
        self.state
            .put_resource_limits(&ResourceLimitsRow {
                owner: account.as_u64(),
                net_weight,
                cpu_weight,
                ram_bytes,
            })
            .map_err(state_err)?;
        if decreased_ram {
            self.validate_ram_usage.insert(account);
        }
        Ok(())
    }

    fn get_resource_limits(&self, account: Name) -> Result<(i64, i64, i64), HostError> {
        let row = self
            .state
            .get_resource_limits(account.as_u64())
            .map_err(state_err)?
            .ok_or_else(|| HostError::Execution {
                reason: format!("resource limits not found for {account}"),
            })?;
        Ok((row.ram_bytes, row.net_weight, row.cpu_weight))
    }

    fn get_active_producers(&self) -> Result<Vec<Name>, HostError> {
        Ok(self
            .active_producers
            .iter()
            .map(|p| p.producer_name)
            .collect())
    }

    fn set_proposed_producers(&mut self, packed: &[u8]) -> Result<i64, HostError> {
        self.require_writable("set_proposed_producers")?;
        let mut r = FcReader::new(packed);
        let legacy =
            Vec::<(Name, WirePublicKey)>::fc_decode(&mut r).map_err(|e| HostError::Execution {
                reason: format!("unpack legacy producer_key schedule: {e}"),
            })?;
        let producers: Vec<ProducerAuthority> = legacy
            .into_iter()
            .map(|(producer_name, key)| ProducerAuthority {
                producer_name,
                authority: BlockSigningAuthority::V0(BlockSigningAuthorityV0 {
                    threshold: 1,
                    keys: vec![KeyWeight { key, weight: 1 }],
                }),
            })
            .collect();
        self.set_proposed_producers_common(producers)
    }

    fn set_proposed_producers_ex(&mut self, format: u64, packed: &[u8]) -> Result<i64, HostError> {
        self.require_writable("set_proposed_producers_ex")?;
        match format {
            0 => self.set_proposed_producers(packed),
            1 => {
                let mut r = FcReader::new(packed);
                let producers = Vec::<ProducerAuthority>::fc_decode(&mut r).map_err(|e| {
                    HostError::Execution {
                        reason: format!("unpack producer_authority schedule: {e}"),
                    }
                })?;
                self.set_proposed_producers_common(producers)
            }
            _ => Err(HostError::Execution {
                reason: format!("unknown producer schedule format {format}"),
            }),
        }
    }

    fn get_blockchain_parameters_packed(&self) -> Result<Vec<u8>, HostError> {
        let gp = self
            .state
            .get_global_property()
            .map_err(state_err)?
            .ok_or_else(|| HostError::Execution {
                reason: "global_property_object missing".into(),
            })?;
        encode_blockchain_parameters_v0(&gp.configuration).map_err(|e| HostError::Execution {
            reason: e.to_string(),
        })
    }

    fn set_blockchain_parameters_packed(&mut self, packed: &[u8]) -> Result<(), HostError> {
        self.require_writable("set_blockchain_parameters_packed")?;
        let mut gp = self
            .state
            .get_global_property()
            .map_err(state_err)?
            .ok_or_else(|| HostError::Execution {
                reason: "global_property_object missing".into(),
            })?;
        let mut next_cfg = gp.configuration;
        apply_blockchain_parameters_v0(&mut next_cfg, packed, self.block_num).map_err(|e| {
            HostError::Execution {
                reason: e.to_string(),
            }
        })?;
        // Exact Spring `chain_config_v0::validate()` (`privileged.cpp:230`, `chain_config.cpp:7-40`).
        validate_chain_config_v0(&next_cfg, self.block_num).map_err(|e| HostError::Execution {
            reason: e.to_string(),
        })?;
        gp.configuration = next_cfg;
        self.state.put_global_property(&gp).map_err(state_err)
    }

    fn get_parameters_packed(&self, packed_parameter_ids: &[u8]) -> Result<Vec<u8>, HostError> {
        let gp = self
            .state
            .get_global_property()
            .map_err(state_err)?
            .ok_or_else(|| HostError::Execution {
                reason: "global_property_object missing".into(),
            })?;
        let cfg = &gp.configuration;
        let mut r = FcReader::new(packed_parameter_ids);
        let ids = Vec::<VarUint32>::fc_decode(&mut r).map_err(|e| HostError::Execution {
            reason: format!("unpack parameter ids: {e}"),
        })?;

        let mut w = FcWriter::new();
        let enc_err = |e: antelope_primitives::CodecError| HostError::Execution {
            reason: e.to_string(),
        };
        VarUint32(ids.len() as u32)
            .fc_encode(&mut w)
            .map_err(enc_err)?;
        let mut visited = [false; 18];
        for uid in ids {
            let id = uid.0 as usize;
            if id >= visited.len() {
                return Err(HostError::Execution {
                    reason: format!("unknown chain_config parameter id {id}"),
                });
            }
            if visited[id] {
                return Err(HostError::Execution {
                    reason: format!("duplicate chain_config parameter id {id}"),
                });
            }
            visited[id] = true;
            if id == 17
                && !self
                    .features
                    .is_activated(ProtocolFeature::ActionReturnValue)
            {
                return Err(HostError::Execution {
                    reason: "config id 17 requires ACTION_RETURN_VALUE protocol feature".into(),
                });
            }
            VarUint32(uid.0).fc_encode(&mut w).map_err(enc_err)?;
            match id {
                0 => cfg.max_block_net_usage.fc_encode(&mut w).map_err(enc_err)?,
                1 => cfg
                    .target_block_net_usage_pct
                    .fc_encode(&mut w)
                    .map_err(enc_err)?,
                2 => cfg
                    .max_transaction_net_usage
                    .fc_encode(&mut w)
                    .map_err(enc_err)?,
                3 => cfg
                    .base_per_transaction_net_usage
                    .fc_encode(&mut w)
                    .map_err(enc_err)?,
                4 => cfg.net_usage_leeway.fc_encode(&mut w).map_err(enc_err)?,
                5 => cfg
                    .context_free_discount_net_usage_num
                    .fc_encode(&mut w)
                    .map_err(enc_err)?,
                6 => cfg
                    .context_free_discount_net_usage_den
                    .fc_encode(&mut w)
                    .map_err(enc_err)?,
                7 => cfg.max_block_cpu_usage.fc_encode(&mut w).map_err(enc_err)?,
                8 => cfg
                    .target_block_cpu_usage_pct
                    .fc_encode(&mut w)
                    .map_err(enc_err)?,
                9 => cfg
                    .max_transaction_cpu_usage
                    .fc_encode(&mut w)
                    .map_err(enc_err)?,
                10 => cfg
                    .min_transaction_cpu_usage
                    .fc_encode(&mut w)
                    .map_err(enc_err)?,
                11 => cfg
                    .max_transaction_lifetime
                    .fc_encode(&mut w)
                    .map_err(enc_err)?,
                12 => cfg
                    .deferred_trx_expiration_window
                    .fc_encode(&mut w)
                    .map_err(enc_err)?,
                13 => cfg
                    .max_transaction_delay
                    .fc_encode(&mut w)
                    .map_err(enc_err)?,
                14 => cfg
                    .max_inline_action_size
                    .fc_encode(&mut w)
                    .map_err(enc_err)?,
                15 => cfg
                    .max_inline_action_depth
                    .fc_encode(&mut w)
                    .map_err(enc_err)?,
                16 => cfg.max_authority_depth.fc_encode(&mut w).map_err(enc_err)?,
                17 => cfg
                    .max_action_return_value_size
                    .fc_encode(&mut w)
                    .map_err(enc_err)?,
                _ => unreachable!(),
            }
        }
        Ok(w.into_bytes())
    }

    fn set_parameters_packed(&mut self, packed_parameters: &[u8]) -> Result<(), HostError> {
        self.require_writable("set_parameters_packed")?;
        let mut gp = self
            .state
            .get_global_property()
            .map_err(state_err)?
            .ok_or_else(|| HostError::Execution {
                reason: "global_property_object missing".into(),
            })?;
        let mut r = FcReader::new(packed_parameters);
        let dec_err = |e: antelope_primitives::CodecError| HostError::Execution {
            reason: format!("unpack chain_config parameter: {e}"),
        };
        let count = VarUint32::fc_decode(&mut r).map_err(dec_err)?.0;
        let mut visited = [false; 18];
        for _ in 0..count {
            let id = VarUint32::fc_decode(&mut r).map_err(dec_err)?.0 as usize;
            if id >= visited.len() {
                return Err(HostError::Execution {
                    reason: format!("unknown chain_config parameter id {id}"),
                });
            }
            if visited[id] {
                return Err(HostError::Execution {
                    reason: format!("duplicate chain_config parameter id {id}"),
                });
            }
            visited[id] = true;
            if id == 17
                && !self
                    .features
                    .is_activated(ProtocolFeature::ActionReturnValue)
            {
                return Err(HostError::Execution {
                    reason: "config id 17 requires ACTION_RETURN_VALUE protocol feature".into(),
                });
            }
            let cfg = &mut gp.configuration;
            match id {
                0 => cfg.max_block_net_usage = u64::fc_decode(&mut r).map_err(dec_err)?,
                1 => cfg.target_block_net_usage_pct = u32::fc_decode(&mut r).map_err(dec_err)?,
                2 => cfg.max_transaction_net_usage = u32::fc_decode(&mut r).map_err(dec_err)?,
                3 => {
                    cfg.base_per_transaction_net_usage = u32::fc_decode(&mut r).map_err(dec_err)?
                }
                4 => cfg.net_usage_leeway = u32::fc_decode(&mut r).map_err(dec_err)?,
                5 => {
                    cfg.context_free_discount_net_usage_num =
                        u32::fc_decode(&mut r).map_err(dec_err)?;
                }
                6 => {
                    cfg.context_free_discount_net_usage_den =
                        u32::fc_decode(&mut r).map_err(dec_err)?;
                }
                7 => cfg.max_block_cpu_usage = u32::fc_decode(&mut r).map_err(dec_err)?,
                8 => cfg.target_block_cpu_usage_pct = u32::fc_decode(&mut r).map_err(dec_err)?,
                9 => cfg.max_transaction_cpu_usage = u32::fc_decode(&mut r).map_err(dec_err)?,
                10 => cfg.min_transaction_cpu_usage = u32::fc_decode(&mut r).map_err(dec_err)?,
                11 => cfg.max_transaction_lifetime = u32::fc_decode(&mut r).map_err(dec_err)?,
                12 => {
                    cfg.deferred_trx_expiration_window = u32::fc_decode(&mut r).map_err(dec_err)?
                }
                13 => cfg.max_transaction_delay = u32::fc_decode(&mut r).map_err(dec_err)?,
                14 => cfg.max_inline_action_size = u32::fc_decode(&mut r).map_err(dec_err)?,
                15 => cfg.max_inline_action_depth = u16::fc_decode(&mut r).map_err(dec_err)?,
                16 => cfg.max_authority_depth = u16::fc_decode(&mut r).map_err(dec_err)?,
                17 => cfg.max_action_return_value_size = u32::fc_decode(&mut r).map_err(dec_err)?,
                _ => unreachable!(),
            }
        }
        // Exact Spring `chain_config_v1::validate()` (`privileged.cpp:266`, `chain_config.cpp:42-46`).
        validate_chain_config_v1(&gp.configuration, self.block_num).map_err(|e| {
            HostError::Execution {
                reason: e.to_string(),
            }
        })?;
        self.state.put_global_property(&gp).map_err(state_err)
    }

    fn get_wasm_parameters_packed(&self, _max_version: u32) -> Result<Vec<u8>, HostError> {
        let gp = self
            .state
            .get_global_property()
            .map_err(state_err)?
            .ok_or_else(|| HostError::Execution {
                reason: "global_property_object missing".into(),
            })?;
        let version = 0u32;
        let c = &gp.wasm_configuration;
        let mut w = FcWriter::new();
        for v in [
            version,
            c.max_mutable_global_bytes,
            c.max_table_elements,
            c.max_section_elements,
            c.max_linear_memory_init,
            c.max_func_local_bytes,
            c.max_nested_structures,
            c.max_symbol_bytes,
            c.max_module_bytes,
            c.max_code_bytes,
            c.max_pages,
            c.max_call_depth,
        ] {
            v.fc_encode(&mut w).map_err(|e| HostError::Execution {
                reason: e.to_string(),
            })?;
        }
        Ok(w.into_bytes())
    }

    fn set_wasm_parameters_packed(&mut self, packed: &[u8]) -> Result<(), HostError> {
        self.require_writable("set_wasm_parameters_packed")?;
        let mut r = FcReader::new(packed);
        let dec = |r: &mut FcReader<'_>| {
            u32::fc_decode(r).map_err(|e| HostError::Execution {
                reason: format!("unpack wasm_config: {e}"),
            })
        };
        let version = dec(&mut r)?;
        if version != 0 {
            return Err(HostError::Execution {
                reason: format!("unknown wasm_parameters version {version}"),
            });
        }
        let cfg = StateWasmConfig {
            max_mutable_global_bytes: dec(&mut r)?,
            max_table_elements: dec(&mut r)?,
            max_section_elements: dec(&mut r)?,
            max_linear_memory_init: dec(&mut r)?,
            max_func_local_bytes: dec(&mut r)?,
            max_nested_structures: dec(&mut r)?,
            max_symbol_bytes: dec(&mut r)?,
            max_module_bytes: dec(&mut r)?,
            max_code_bytes: dec(&mut r)?,
            max_pages: dec(&mut r)?,
            max_call_depth: dec(&mut r)?,
        };
        let fe_cfg = state_wasm_config_to_frontend(&cfg);
        fe_cfg.validate().map_err(|e| HostError::Execution {
            reason: e.to_string(),
        })?;
        let mut gp = self
            .state
            .get_global_property()
            .map_err(state_err)?
            .ok_or_else(|| HostError::Execution {
                reason: "global_property_object missing".into(),
            })?;
        gp.wasm_configuration = cfg;
        self.state.put_global_property(&gp).map_err(state_err)
    }

    fn preactivate_feature(&mut self, digest: &Checksum256) -> Result<(), HostError> {
        self.require_writable("preactivate_feature")?;
        let mut ps = self
            .state
            .get_protocol_state()
            .map_err(state_err)?
            .ok_or_else(|| HostError::Execution {
                reason: "protocol_state_object missing".into(),
            })?;
        let activated_in_state: Vec<[u8; 32]> = ps
            .activated_protocol_features
            .iter()
            .map(|f| f.feature_digest)
            .collect();
        // Full Spring `controller::preactivate_feature` validation (`controller.cpp:5260-5355`):
        // rejects unrecognized, disabled, too-early, already-activated, already-preactivated,
        // and unsatisfied-dependency digests.
        self.features
            .validate_preactivate(
                digest,
                self.pending_block_time_us,
                &activated_in_state,
                &ps.preactivated_protocol_features,
            )
            .map_err(|e| HostError::Execution {
                reason: e.to_string(),
            })?;
        ps.preactivated_protocol_features.push(*digest.as_bytes());
        self.state.put_protocol_state(&ps).map_err(state_err)
    }

    fn set_finalizers(&mut self, format: u64, packed: &[u8]) -> Result<(), HostError> {
        self.require_writable("set_finalizers")?;
        if format != 0 {
            return Err(HostError::Execution {
                reason: format!("unknown finalizer policy format {format}"),
            });
        }
        let mut r = FcReader::new(packed);
        let threshold = u64::fc_decode(&mut r).map_err(|e| HostError::Execution {
            reason: format!("unpack finalizer_policy threshold: {e}"),
        })?;
        let count = antelope_primitives::VarUint32::fc_decode(&mut r)
            .map_err(|e| HostError::Execution {
                reason: format!("unpack finalizer count: {e}"),
            })?
            .0 as usize;
        if count == 0 || count > MAX_FINALIZERS {
            return Err(HostError::Execution {
                reason: format!("invalid finalizer count {count} (max {MAX_FINALIZERS})"),
            });
        }
        let mut finalizers = Vec::with_capacity(count.min(1024));
        for _ in 0..count {
            let description = String::fc_decode(&mut r).map_err(|e| HostError::Execution {
                reason: format!("unpack finalizer description: {e}"),
            })?;
            if description.len() > MAX_FINALIZER_DESCRIPTION_SIZE {
                return Err(HostError::Execution {
                    reason: format!(
                        "finalizer description length {} exceeds max {}",
                        description.len(),
                        MAX_FINALIZER_DESCRIPTION_SIZE
                    ),
                });
            }
            let weight = u64::fc_decode(&mut r).map_err(|e| HostError::Execution {
                reason: format!("unpack finalizer weight: {e}"),
            })?;
            let pk_bytes = Vec::<u8>::fc_decode(&mut r).map_err(|e| HostError::Execution {
                reason: format!("unpack finalizer public_key: {e}"),
            })?;
            let pk_arr: [u8; 96] = pk_bytes.try_into().map_err(|_| HostError::Execution {
                reason: "invalid BLS public key length (expected 96)".into(),
            })?;
            WireBlsPublicKey(pk_arr)
                .validate_wire_encoding()
                .map_err(|e| HostError::Execution {
                    reason: format!("invalid finalizer BLS public key: {e}"),
                })?;
            finalizers.push(FinalizerAuthority {
                description,
                weight,
                public_key: antelope_crypto::BlsPublicKey(pk_arr),
            });
        }
        let policy = FinalizerPolicy {
            generation: 0,
            threshold,
            finalizers,
        };
        policy.validate().map_err(|e| HostError::Execution {
            reason: e.to_string(),
        })?;
        self.proposed_finalizers = Some(policy);
        Ok(())
    }

    // =========================================================================
    // Database Primary Index API (10 ops)
    // =========================================================================

    fn db_store_i64(
        &mut self,
        scope: Name,
        table: Name,
        payer: Name,
        id: u64,
        data: &[u8],
    ) -> Result<i32, HostError> {
        self.require_writable("db_store_i64")?;
        self.with_db(|db| db.db_store_i64(scope.as_u64(), table.as_u64(), payer.as_u64(), id, data))
    }

    fn db_update_i64(&mut self, iterator: i32, payer: Name, data: &[u8]) -> Result<(), HostError> {
        self.require_writable("db_update_i64")?;
        self.with_db(|db| db.db_update_i64(iterator, payer.as_u64(), data))
    }

    fn db_remove_i64(&mut self, iterator: i32) -> Result<(), HostError> {
        self.require_writable("db_remove_i64")?;
        self.with_db(|db| db.db_remove_i64(iterator))
    }

    fn db_get_i64(&self, iterator: i32) -> Result<Vec<u8>, HostError> {
        let (code, scope, table, pk) = self.caches.as_ref().kv.get(iterator).map_err(state_err)?;
        let rec = self
            .state
            .kv_get(code, scope, table, pk)
            .map_err(state_err)?
            .ok_or_else(|| HostError::Database {
                reason: "cached key_value row missing".into(),
            })?;
        Ok(rec.value)
    }

    fn db_next_i64(&mut self, iterator: i32) -> Result<(i32, Option<u64>), HostError> {
        self.with_db(|db| db.db_next_i64(iterator))
    }

    fn db_previous_i64(&mut self, iterator: i32) -> Result<(i32, Option<u64>), HostError> {
        self.with_db(|db| db.db_previous_i64(iterator))
    }

    fn db_find_i64(
        &mut self,
        code: Name,
        scope: Name,
        table: Name,
        id: u64,
    ) -> Result<i32, HostError> {
        self.with_db(|db| db.db_find_i64(code.as_u64(), scope.as_u64(), table.as_u64(), id))
    }

    fn db_lowerbound_i64(
        &mut self,
        code: Name,
        scope: Name,
        table: Name,
        id: u64,
    ) -> Result<i32, HostError> {
        self.with_db(|db| db.db_lowerbound_i64(code.as_u64(), scope.as_u64(), table.as_u64(), id))
    }

    fn db_upperbound_i64(
        &mut self,
        code: Name,
        scope: Name,
        table: Name,
        id: u64,
    ) -> Result<i32, HostError> {
        self.with_db(|db| db.db_upperbound_i64(code.as_u64(), scope.as_u64(), table.as_u64(), id))
    }

    fn db_end_i64(&mut self, code: Name, scope: Name, table: Name) -> Result<i32, HostError> {
        self.with_db(|db| db.db_end_i64(code.as_u64(), scope.as_u64(), table.as_u64()))
    }

    // =========================================================================
    // Database Secondary Index API (50 ops across all 5 index families)
    // =========================================================================

    fn db_sec_store(
        &mut self,
        scope: Name,
        table: Name,
        payer: Name,
        id: u64,
        secondary: DbSecondaryKey,
    ) -> Result<i32, HostError> {
        self.require_writable("db_sec_store")?;
        self.with_db(|db| match secondary {
            DbSecondaryKey::Idx64(v) => {
                db.db_idx64_store(scope.as_u64(), table.as_u64(), payer.as_u64(), id, v)
            }
            DbSecondaryKey::Idx128(v) => {
                db.db_idx128_store(scope.as_u64(), table.as_u64(), payer.as_u64(), id, v)
            }
            DbSecondaryKey::Idx256(v) => db.db_idx256_store(
                scope.as_u64(),
                table.as_u64(),
                payer.as_u64(),
                id,
                Key256(v),
            ),
            DbSecondaryKey::IdxDouble(bits) => {
                db.db_idx_double_store(scope.as_u64(), table.as_u64(), payer.as_u64(), id, bits)
            }
            DbSecondaryKey::IdxLongDouble(words) => db.db_idx_long_double_store(
                scope.as_u64(),
                table.as_u64(),
                payer.as_u64(),
                id,
                f128_words_to_bytes(words),
            ),
        })
    }

    fn db_sec_update(
        &mut self,
        kind: DbSecondaryKind,
        iterator: i32,
        payer: Name,
        secondary: DbSecondaryKey,
    ) -> Result<(), HostError> {
        self.require_writable("db_sec_update")?;
        if kind != secondary.kind() {
            return Err(HostError::Database {
                reason: "secondary index kind mismatch on update".into(),
            });
        }
        self.with_db(|db| match secondary {
            DbSecondaryKey::Idx64(v) => db.db_idx64_update(iterator, payer.as_u64(), v),
            DbSecondaryKey::Idx128(v) => db.db_idx128_update(iterator, payer.as_u64(), v),
            DbSecondaryKey::Idx256(v) => db.db_idx256_update(iterator, payer.as_u64(), Key256(v)),
            DbSecondaryKey::IdxDouble(bits) => {
                db.db_idx_double_update(iterator, payer.as_u64(), bits)
            }
            DbSecondaryKey::IdxLongDouble(words) => {
                db.db_idx_long_double_update(iterator, payer.as_u64(), f128_words_to_bytes(words))
            }
        })
    }

    fn db_sec_remove(&mut self, kind: DbSecondaryKind, iterator: i32) -> Result<(), HostError> {
        self.require_writable("db_sec_remove")?;
        self.with_db(|db| match kind {
            DbSecondaryKind::Idx64 => db.db_idx64_remove(iterator),
            DbSecondaryKind::Idx128 => db.db_idx128_remove(iterator),
            DbSecondaryKind::Idx256 => db.db_idx256_remove(iterator),
            DbSecondaryKind::IdxDouble => db.db_idx_double_remove(iterator),
            DbSecondaryKind::IdxLongDouble => db.db_idx_long_double_remove(iterator),
        })
    }

    fn db_sec_find_primary(
        &mut self,
        kind: DbSecondaryKind,
        code: Name,
        scope: Name,
        table: Name,
        primary: u64,
    ) -> Result<(i32, Option<DbSecondaryKey>), HostError> {
        self.with_db(|db| {
            let (c, s, t) = (code.as_u64(), scope.as_u64(), table.as_u64());
            match kind {
                DbSecondaryKind::Idx64 => {
                    let (itr, v) = db.db_idx64_find_primary(c, s, t, primary)?;
                    Ok((itr, v.map(DbSecondaryKey::Idx64)))
                }
                DbSecondaryKind::Idx128 => {
                    let (itr, v) = db.db_idx128_find_primary(c, s, t, primary)?;
                    Ok((itr, v.map(DbSecondaryKey::Idx128)))
                }
                DbSecondaryKind::Idx256 => {
                    let (itr, v) = db.db_idx256_find_primary(c, s, t, primary)?;
                    Ok((itr, v.map(|k| DbSecondaryKey::Idx256(k.0))))
                }
                DbSecondaryKind::IdxDouble => {
                    let (itr, v) = db.db_idx_double_find_primary(c, s, t, primary)?;
                    Ok((itr, v.map(DbSecondaryKey::IdxDouble)))
                }
                DbSecondaryKind::IdxLongDouble => {
                    let (itr, v) = db.db_idx_long_double_find_primary(c, s, t, primary)?;
                    Ok((
                        itr,
                        v.map(|b| DbSecondaryKey::IdxLongDouble(f128_bytes_to_words(b))),
                    ))
                }
            }
        })
    }

    fn db_sec_find_secondary(
        &mut self,
        code: Name,
        scope: Name,
        table: Name,
        secondary: DbSecondaryKey,
    ) -> Result<(i32, Option<u64>), HostError> {
        self.with_db(|db| {
            let (c, s, t) = (code.as_u64(), scope.as_u64(), table.as_u64());
            match secondary {
                DbSecondaryKey::Idx64(v) => db.db_idx64_find_secondary(c, s, t, v),
                DbSecondaryKey::Idx128(v) => db.db_idx128_find_secondary(c, s, t, v),
                DbSecondaryKey::Idx256(v) => db.db_idx256_find_secondary(c, s, t, Key256(v)),
                DbSecondaryKey::IdxDouble(bits) => db.db_idx_double_find_secondary(c, s, t, bits),
                DbSecondaryKey::IdxLongDouble(words) => {
                    db.db_idx_long_double_find_secondary(c, s, t, f128_words_to_bytes(words))
                }
            }
        })
    }

    fn db_sec_lowerbound(
        &mut self,
        code: Name,
        scope: Name,
        table: Name,
        secondary: DbSecondaryKey,
    ) -> Result<(i32, Option<(u64, DbSecondaryKey)>), HostError> {
        self.with_db(|db| {
            let (c, s, t) = (code.as_u64(), scope.as_u64(), table.as_u64());
            match secondary {
                DbSecondaryKey::Idx64(v) => {
                    let (itr, res) = db.db_idx64_lowerbound(c, s, t, v)?;
                    Ok((itr, res.map(|(pk, k)| (pk, DbSecondaryKey::Idx64(k)))))
                }
                DbSecondaryKey::Idx128(v) => {
                    let (itr, res) = db.db_idx128_lowerbound(c, s, t, v)?;
                    Ok((itr, res.map(|(pk, k)| (pk, DbSecondaryKey::Idx128(k)))))
                }
                DbSecondaryKey::Idx256(v) => {
                    let (itr, res) = db.db_idx256_lowerbound(c, s, t, Key256(v))?;
                    Ok((itr, res.map(|(pk, k)| (pk, DbSecondaryKey::Idx256(k.0)))))
                }
                DbSecondaryKey::IdxDouble(bits) => {
                    let (itr, res) = db.db_idx_double_lowerbound(c, s, t, bits)?;
                    Ok((itr, res.map(|(pk, k)| (pk, DbSecondaryKey::IdxDouble(k)))))
                }
                DbSecondaryKey::IdxLongDouble(words) => {
                    let (itr, res) =
                        db.db_idx_long_double_lowerbound(c, s, t, f128_words_to_bytes(words))?;
                    Ok((
                        itr,
                        res.map(|(pk, b)| {
                            (pk, DbSecondaryKey::IdxLongDouble(f128_bytes_to_words(b)))
                        }),
                    ))
                }
            }
        })
    }

    fn db_sec_upperbound(
        &mut self,
        code: Name,
        scope: Name,
        table: Name,
        secondary: DbSecondaryKey,
    ) -> Result<(i32, Option<(u64, DbSecondaryKey)>), HostError> {
        self.with_db(|db| {
            let (c, s, t) = (code.as_u64(), scope.as_u64(), table.as_u64());
            match secondary {
                DbSecondaryKey::Idx64(v) => {
                    let (itr, res) = db.db_idx64_upperbound(c, s, t, v)?;
                    Ok((itr, res.map(|(pk, k)| (pk, DbSecondaryKey::Idx64(k)))))
                }
                DbSecondaryKey::Idx128(v) => {
                    let (itr, res) = db.db_idx128_upperbound(c, s, t, v)?;
                    Ok((itr, res.map(|(pk, k)| (pk, DbSecondaryKey::Idx128(k)))))
                }
                DbSecondaryKey::Idx256(v) => {
                    let (itr, res) = db.db_idx256_upperbound(c, s, t, Key256(v))?;
                    Ok((itr, res.map(|(pk, k)| (pk, DbSecondaryKey::Idx256(k.0)))))
                }
                DbSecondaryKey::IdxDouble(bits) => {
                    let (itr, res) = db.db_idx_double_upperbound(c, s, t, bits)?;
                    Ok((itr, res.map(|(pk, k)| (pk, DbSecondaryKey::IdxDouble(k)))))
                }
                DbSecondaryKey::IdxLongDouble(words) => {
                    let (itr, res) =
                        db.db_idx_long_double_upperbound(c, s, t, f128_words_to_bytes(words))?;
                    Ok((
                        itr,
                        res.map(|(pk, b)| {
                            (pk, DbSecondaryKey::IdxLongDouble(f128_bytes_to_words(b)))
                        }),
                    ))
                }
            }
        })
    }

    fn db_sec_end(
        &mut self,
        kind: DbSecondaryKind,
        code: Name,
        scope: Name,
        table: Name,
    ) -> Result<i32, HostError> {
        self.with_db(|db| {
            let (c, s, t) = (code.as_u64(), scope.as_u64(), table.as_u64());
            match kind {
                DbSecondaryKind::Idx64 => db.db_idx64_end(c, s, t),
                DbSecondaryKind::Idx128 => db.db_idx128_end(c, s, t),
                DbSecondaryKind::Idx256 => db.db_idx256_end(c, s, t),
                DbSecondaryKind::IdxDouble => db.db_idx_double_end(c, s, t),
                DbSecondaryKind::IdxLongDouble => db.db_idx_long_double_end(c, s, t),
            }
        })
    }

    fn db_sec_next(
        &mut self,
        kind: DbSecondaryKind,
        iterator: i32,
    ) -> Result<(i32, Option<u64>), HostError> {
        self.with_db(|db| match kind {
            DbSecondaryKind::Idx64 => db.db_idx64_next(iterator),
            DbSecondaryKind::Idx128 => db.db_idx128_next(iterator),
            DbSecondaryKind::Idx256 => db.db_idx256_next(iterator),
            DbSecondaryKind::IdxDouble => db.db_idx_double_next(iterator),
            DbSecondaryKind::IdxLongDouble => db.db_idx_long_double_next(iterator),
        })
    }

    fn db_sec_previous(
        &mut self,
        kind: DbSecondaryKind,
        iterator: i32,
    ) -> Result<(i32, Option<u64>), HostError> {
        self.with_db(|db| match kind {
            DbSecondaryKind::Idx64 => db.db_idx64_previous(iterator),
            DbSecondaryKind::Idx128 => db.db_idx128_previous(iterator),
            DbSecondaryKind::Idx256 => db.db_idx256_previous(iterator),
            DbSecondaryKind::IdxDouble => db.db_idx_double_previous(iterator),
            DbSecondaryKind::IdxLongDouble => db.db_idx_long_double_previous(iterator),
        })
    }
}

impl<B: FinalizedBackend> ApplyHostBackend<'_, B> {
    fn set_proposed_producers_common(
        &mut self,
        producers: Vec<ProducerAuthority>,
    ) -> Result<i64, HostError> {
        const MAX_LEGACY_PRODUCERS: usize = 125;
        const MAX_SAVANNA_PROPOSERS: usize = 64 * 1024;

        if producers.is_empty() {
            return Err(HostError::Execution {
                reason: "producer schedule cannot be empty".into(),
            });
        }
        let is_savanna = self.features.is_activated(ProtocolFeature::Savanna);
        let max_count = if is_savanna {
            MAX_SAVANNA_PROPOSERS
        } else {
            MAX_LEGACY_PRODUCERS
        };
        if producers.len() > max_count {
            return Err(HostError::Execution {
                reason: format!(
                    "producer schedule length {} exceeds maximum {}",
                    producers.len(),
                    max_count
                ),
            });
        }
        let mut seen = BTreeSet::new();
        for p in &producers {
            if !self.is_account(p.producer_name) {
                return Err(HostError::Execution {
                    reason: format!("producer {} does not exist", p.producer_name),
                });
            }
            if !seen.insert(p.producer_name) {
                return Err(HostError::Execution {
                    reason: format!("duplicate producer {}", p.producer_name),
                });
            }
            let BlockSigningAuthority::V0(ref auth_v0) = p.authority;
            let mut seen_keys = BTreeSet::new();
            let mut sum_weights = 0u32;
            for kw in &auth_v0.keys {
                if matches!(kw.key, WirePublicKey::Em(_) | WirePublicKey::Ed(_)) {
                    return Err(HostError::Execution {
                        reason: format!(
                            "producer {} cannot use wallet-only key type '{}' for block signing",
                            p.producer_name,
                            kw.key.key_type_name()
                        ),
                    });
                }
                let encoded_key = kw.key.to_fc_bytes().map_err(|e| HostError::Execution {
                    reason: format!("failed encoding producer key: {e}"),
                })?;
                if !seen_keys.insert(encoded_key) {
                    return Err(HostError::Execution {
                        reason: format!(
                            "producer schedule includes a duplicated key for {}",
                            p.producer_name
                        ),
                    });
                }
                sum_weights = sum_weights.saturating_add(u32::from(kw.weight));
            }
            if auth_v0.threshold == 0 {
                return Err(HostError::Execution {
                    reason: format!(
                        "producer schedule includes an authority with threshold 0 for {}",
                        p.producer_name
                    ),
                });
            }
            if sum_weights < auth_v0.threshold {
                return Err(HostError::Execution {
                    reason: format!(
                        "producer schedule includes an unsatisfiable authority for {}",
                        p.producer_name
                    ),
                });
            }
        }
        // Under Savanna (`controller.cpp:5727-5729`, `transaction_context.cpp:883-895`),
        // `set_proposed_producers*` always records the schedule and returns `u32::MAX`;
        // deduplication against the last proposed policy happens later in `assemble_block`
        // (`controller.cpp:491-515, 3469-3479`).
        if is_savanna {
            self.proposed_schedule = Some(producers);
            return Ok(i64::from(u32::MAX));
        }
        if producers == self.last_proposed_producers {
            return Ok(-1);
        }
        self.proposed_schedule = Some(producers);
        Ok(i64::from(self.next_proposer_version))
    }
}

/// Converts `antelope-state`'s `WasmConfig` row into `antelope-wasm-frontend`'s `WasmConfig`.
#[must_use]
pub const fn state_wasm_config_to_frontend(
    cfg: &StateWasmConfig,
) -> antelope_wasm_frontend::WasmConfig {
    antelope_wasm_frontend::WasmConfig {
        max_mutable_global_bytes: cfg.max_mutable_global_bytes,
        max_table_elements: cfg.max_table_elements,
        max_section_elements: cfg.max_section_elements,
        max_linear_memory_init: cfg.max_linear_memory_init,
        max_func_local_bytes: cfg.max_func_local_bytes,
        max_nested_structures: cfg.max_nested_structures,
        max_symbol_bytes: cfg.max_symbol_bytes,
        max_module_bytes: cfg.max_module_bytes,
        max_code_bytes: cfg.max_code_bytes,
        max_pages: cfg.max_pages,
        max_call_depth: cfg.max_call_depth,
    }
}

#[cfg(test)]
mod tests {
    use antelope_crypto::{bls_public_key_from_secret, bls_secret_key_from_seed};
    use antelope_primitives::{TransactionHeader, VarUint32};
    use antelope_state::ReversibleLimits;
    use antelope_state::types::{ResourceUsageRow, UsageAccumulator};

    use super::*;

    fn dummy_trx() -> Transaction {
        Transaction {
            header: TransactionHeader {
                expiration: 1_800_000_000,
                ref_block_num: 0,
                ref_block_prefix: 0,
                max_net_usage_words: VarUint32(0),
                max_cpu_usage_ms: 0,
                delay_sec: VarUint32(0),
            },
            context_free_actions: vec![],
            actions: vec![],
            transaction_extensions: vec![],
        }
    }

    fn dummy_params<'a>(
        features: &'a FeatureSet,
        act: &'a Action,
        trx: &'a Transaction,
        receiver: Name,
    ) -> ApplyActionParams<'a> {
        ApplyActionParams {
            features,
            timing: TimingSpec {
                block_interval_ms: 500,
                epoch_ms: 946_684_800_000,
                blocks_per_round: 12,
            },
            active_producers: &[],
            last_proposed_producers: &[],
            next_proposer_version: 1,
            receiver,
            act,
            sender: Name::EMPTY,
            context_free: false,
            privileged: true,
            read_only: false,
            block_num: 1,
            pending_block_time_us: 1_000_000,
            publication_time_us: 1_000_000,
            trx,
            context_free_data: &[],
            max_action_return_value_size: 256,
            max_inline_action_size: 524_288,
            max_authority_depth: 6,
            max_transaction_delay_sec: 3_888_000,
            contracts_console: false,
            is_speculative_block: false,
            already_notified: BTreeSet::new(),
        }
    }

    #[test]
    fn fork9_shared_iterator_caches_and_set_finalizers_limits() {
        let mut state = ChainState::new_in_memory(ReversibleLimits::default());
        let alice = well_known_name("alice");
        let bob = well_known_name("bob");
        let tbl = well_known_name("items");
        state
            .put_resource_usage(&ResourceUsageRow {
                owner: alice.as_u64(),
                net_usage: UsageAccumulator::default(),
                cpu_usage: UsageAccumulator::default(),
                ram_usage: 0,
            })
            .unwrap();

        let features = FeatureSet::all_savanna_active(1);
        let trx = dummy_trx();
        let act = Action {
            account: alice,
            name: well_known_name("noop"),
            authorization: vec![],
            data: vec![],
        };

        // 1. Shared `ActionIteratorCaches` across primary (`alice`) and notified (`bob`) receivers.
        let mut shared_caches = ActionIteratorCaches::new();
        let itr = {
            let mut b1 = ApplyHostBackend::with_caches(
                &mut state,
                &mut shared_caches,
                dummy_params(&features, &act, &trx, alice),
            );
            b1.db_store_i64(alice, tbl, alice, 42, b"hello").unwrap()
        };
        {
            let b2 = ApplyHostBackend::with_caches(
                &mut state,
                &mut shared_caches,
                dummy_params(&features, &act, &trx, bob),
            );
            assert_eq!(b2.db_get_i64(itr).unwrap(), b"hello");
        }

        // 2. `set_finalizers` accepts 25 (> 21) valid finalizers and rejects >256B description & invalid BLS key.
        let encode_policy = |threshold: u64, entries: &[(String, u64, [u8; 96])]| {
            let mut w = FcWriter::new();
            threshold.fc_encode(&mut w).unwrap();
            VarUint32(entries.len() as u32).fc_encode(&mut w).unwrap();
            for (desc, weight, pk) in entries {
                desc.fc_encode(&mut w).unwrap();
                weight.fc_encode(&mut w).unwrap();
                pk.to_vec().fc_encode(&mut w).unwrap();
            }
            w.into_bytes()
        };

        let entries_25: Vec<_> = (0u8..25)
            .map(|i| {
                let sk = bls_secret_key_from_seed(&[i.wrapping_add(1); 32]).unwrap();
                let pk = bls_public_key_from_secret(&sk).unwrap();
                (format!("fin-{i}"), 1u64, pk.0)
            })
            .collect();
        let packed_25 = encode_policy(17, &entries_25);
        let mut backend =
            ApplyHostBackend::new(&mut state, dummy_params(&features, &act, &trx, alice));
        backend
            .set_finalizers(0, &packed_25)
            .expect("25 finalizers must be accepted under Spring 65536 cap");

        // Description > 256 bytes rejected.
        let mut bad_desc = vec![entries_25[0].clone()];
        bad_desc[0].0 = "x".repeat(257);
        assert!(
            backend
                .set_finalizers(0, &encode_policy(1, &bad_desc))
                .is_err()
        );

        // Off-curve BLS key rejected.
        let bad_key = vec![("bad".to_owned(), 1u64, [0xFFu8; 96])];
        assert!(
            backend
                .set_finalizers(0, &encode_policy(1, &bad_key))
                .is_err()
        );
    }
}
