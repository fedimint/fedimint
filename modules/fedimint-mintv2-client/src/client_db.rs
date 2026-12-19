use std::collections::{BTreeMap, BTreeSet};

use bitcoin_hashes::hash160;
use fedimint_core::core::Account;
use fedimint_core::encoding::{Decodable, Encodable};
use fedimint_core::{OutPointRange, impl_db_lookup, impl_db_record};
use fedimint_mintv2_common::Denomination;
use strum::Display;
use strum_macros::EnumIter;

use crate::SpendableNoteUndecoded;
use crate::issuance::NoteIssuanceRequest;

#[repr(u8)]
#[derive(Clone, Display, EnumIter, Debug)]
pub enum DbKeyPrefix {
    Note = 0x20,
    RecoveryState = 0x21,
    RefundAttempt = 0x22,
}

/// A refund submission and its idempotency record commit together. Keep the
/// record after settlement: a canceled trigger can run again before its state
/// transition commits.
#[derive(Debug, Clone, Encodable, Decodable)]
pub struct RefundAttemptKey(pub fedimint_core::core::OperationId);

#[derive(Debug, Clone, Encodable, Decodable)]
pub struct RefundAttemptPrefix;

impl_db_record!(
    key = RefundAttemptKey,
    value = OutPointRange,
    db_prefix = DbKeyPrefix::RefundAttempt,
);

impl_db_lookup!(key = RefundAttemptKey, query_prefix = RefundAttemptPrefix);

/// Every account's notes share one table, split by the key's leading
/// [`Account`]. Nonces derive from per-account secrets, so two accounts can
/// never produce the same note.
#[derive(Debug, Clone, Encodable, Decodable)]
pub struct SpendableNoteKey(pub Account, pub SpendableNoteUndecoded);

#[derive(Debug, Clone, Encodable, Decodable)]
pub struct SpendableNotePrefix(pub Account);

/// Relies on [`crate::SpendableNote`] encoding its denomination first, so an
/// account and a denomination are a prefix of the whole key.
#[derive(Debug, Clone, Encodable, Decodable)]
pub struct SpendableNoteAmountPrefix(pub Account, pub Denomination);

impl_db_record!(
    key = SpendableNoteKey,
    value = (),
    db_prefix = DbKeyPrefix::Note,
);

impl_db_lookup!(key = SpendableNoteKey, query_prefix = SpendableNotePrefix);

impl_db_lookup!(
    key = SpendableNoteKey,
    query_prefix = SpendableNoteAmountPrefix
);

/// Key for storing recovery progress state
#[derive(Debug, Clone, Encodable, Decodable)]
pub struct RecoveryStateKey;

/// Recovery state that can be checkpointed and resumed
#[derive(Debug, Clone, Encodable, Decodable)]
pub struct RecoveryState {
    /// Next item index to download
    pub next_index: u64,
    /// Total items (for progress calculation)
    pub total_items: u64,
    /// Already recovered note requests, keyed by `nonce_hash` (for efficient
    /// removal when inputs are seen), each with the account whose subtree
    /// re-derived it.
    pub requests: BTreeMap<hash160::Hash, (Account, NoteIssuanceRequest)>,
    /// Nonces seen (to detect duplicates)
    pub nonces: BTreeSet<hash160::Hash>,
}

impl_db_record!(
    key = RecoveryStateKey,
    value = RecoveryState,
    db_prefix = DbKeyPrefix::RecoveryState,
);
