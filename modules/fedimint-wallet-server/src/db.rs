use bitcoin::secp256k1::ecdsa::Signature;
use bitcoin::{BlockHash, OutPoint, TxOut, Txid};
use fedimint_core::db::{DbMigrationError, IDatabaseTransactionOpsCoreTyped};
use fedimint_core::encoding::{Decodable, Encodable};
use fedimint_core::module::ModuleConsensusVersion;
use fedimint_core::{PeerId, impl_db_lookup, impl_db_record};
use fedimint_server_core::migration::{
    ModuleHistoryItem, ServerModuleDbMigrationFnContext, ServerModuleDbMigrationFnContextExt as _,
};
use futures::StreamExt;
use serde::Serialize;
use strum_macros::EnumIter;

use crate::common::{RecoveryItem, WalletInput};
use crate::{
    PEG_OUT_CHANGE_VOUT, PendingTransaction, SpendableUTXO, UnsignedTransaction, Wallet,
    WalletOutputOutcome,
};

#[repr(u8)]
#[derive(Clone, EnumIter, Debug)]
pub enum DbKeyPrefix {
    BlockHash = 0x30,
    Utxo = 0x31,
    BlockCountVote = 0x32,
    FeeRateVote = 0x33,
    UnsignedTransaction = 0x34,
    PendingTransaction = 0x35,
    PegOutTxSigCi = 0x36,
    PegOutBitcoinOutPoint = 0x37,
    PegOutNonce = 0x38,
    ClaimedPegInOutpoint = 0x39,
    ConsensusVersionVote = 0x40,
    UnspentTxOut = 0x41,
    ConsensusVersionVotingActivation = 0x42,
    // Note: this key was added in 0.8, and it is not guaranteed
    // to be present for all past processed blocks, unless Federation
    // was started with fedimint 0.8 or later
    BlockHashByHeight = 0x43,
    RecoveryItem = 0x44,
    ImmatureCoinbase = 0x45,
}

impl std::fmt::Display for DbKeyPrefix {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        write!(f, "{self:?}")
    }
}

#[derive(Clone, Debug, Encodable, Decodable, Serialize)]
pub struct BlockHashKey(pub BlockHash);

#[derive(Clone, Debug, Encodable, Decodable)]
pub struct BlockHashKeyPrefix;

impl_db_record!(
    key = BlockHashKey,
    value = (),
    db_prefix = DbKeyPrefix::BlockHash,
);
impl_db_lookup!(key = BlockHashKey, query_prefix = BlockHashKeyPrefix);

/// Note: only added in 0.8 and not backfilled. See
/// [`DbKeyPrefix::BlockHashByHeight`]
#[derive(Clone, Debug, Encodable, Decodable, Serialize)]
pub struct BlockHashByHeightKey(pub u32);

#[derive(Clone, Debug, Encodable, Decodable, Serialize)]
pub struct BlockHashByHeightValue(pub BlockHash);

#[derive(Clone, Debug, Encodable, Decodable)]
pub struct BlockHashByHeightKeyPrefix;

impl_db_record!(
    key = BlockHashByHeightKey,
    value = BlockHashByHeightValue,
    db_prefix = DbKeyPrefix::BlockHashByHeight,
);
impl_db_lookup!(
    key = BlockHashByHeightKey,
    query_prefix = BlockHashByHeightKeyPrefix
);

#[derive(Clone, Debug, Eq, PartialEq, Encodable, Decodable, Serialize)]
pub struct UTXOKey(pub bitcoin::OutPoint);

#[derive(Clone, Debug, Encodable, Decodable)]
pub struct UTXOPrefixKey;

impl_db_record!(
    key = UTXOKey,
    value = SpendableUTXO,
    db_prefix = DbKeyPrefix::Utxo,
);
impl_db_lookup!(key = UTXOKey, query_prefix = UTXOPrefixKey);

#[derive(Clone, Debug, Encodable, Decodable, Serialize)]
pub struct UnsignedTransactionKey(pub Txid);

#[derive(Clone, Debug, Encodable, Decodable)]
pub struct UnsignedTransactionPrefixKey;

impl_db_record!(
    key = UnsignedTransactionKey,
    value = UnsignedTransaction,
    db_prefix = DbKeyPrefix::UnsignedTransaction,
);
impl_db_lookup!(
    key = UnsignedTransactionKey,
    query_prefix = UnsignedTransactionPrefixKey
);

#[derive(Clone, Debug, Encodable, Decodable, Serialize)]
pub struct PendingTransactionKey(pub Txid);

#[derive(Clone, Debug, Encodable, Decodable)]
pub struct PendingTransactionPrefixKey;

impl_db_record!(
    key = PendingTransactionKey,
    value = PendingTransaction,
    db_prefix = DbKeyPrefix::PendingTransaction,
);
impl_db_lookup!(
    key = PendingTransactionKey,
    query_prefix = PendingTransactionPrefixKey
);

#[derive(Clone, Debug, Encodable, Decodable, Serialize)]
pub struct PegOutTxSignatureCI(pub Txid);

#[derive(Clone, Debug, Encodable, Decodable)]
pub struct PegOutTxSignatureCIPrefix;

impl_db_record!(
    key = PegOutTxSignatureCI,
    value = Vec<Signature>,
    db_prefix = DbKeyPrefix::PegOutTxSigCi,
);
impl_db_lookup!(
    key = PegOutTxSignatureCI,
    query_prefix = PegOutTxSignatureCIPrefix
);

#[derive(Clone, Debug, Encodable, Decodable, Serialize)]
pub struct PegOutBitcoinTransaction(pub fedimint_core::OutPoint);

#[derive(Clone, Debug, Encodable, Decodable)]
pub struct PegOutBitcoinTransactionPrefix;

impl_db_record!(
    key = PegOutBitcoinTransaction,
    value = WalletOutputOutcome,
    db_prefix = DbKeyPrefix::PegOutBitcoinOutPoint,
);

impl_db_lookup!(
    key = PegOutBitcoinTransaction,
    query_prefix = PegOutBitcoinTransactionPrefix
);

#[derive(Clone, Debug, Encodable, Decodable, Serialize)]
pub struct BlockCountVoteKey(pub PeerId);

#[derive(Clone, Debug, Encodable, Decodable)]
pub struct BlockCountVotePrefix;

impl_db_record!(
    key = BlockCountVoteKey,
    value = u32,
    db_prefix = DbKeyPrefix::BlockCountVote
);

impl_db_lookup!(key = BlockCountVoteKey, query_prefix = BlockCountVotePrefix);

#[derive(Clone, Debug, Encodable, Decodable, Serialize)]
pub struct FeeRateVoteKey(pub PeerId);

#[derive(Clone, Debug, Encodable, Decodable)]
pub struct FeeRateVotePrefix;

impl_db_record!(
    key = FeeRateVoteKey,
    value = fedimint_core::Feerate,
    db_prefix = DbKeyPrefix::FeeRateVote
);

impl_db_lookup!(key = FeeRateVoteKey, query_prefix = FeeRateVotePrefix);

#[derive(Clone, Debug, Encodable, Decodable, Serialize)]
pub struct ConsensusVersionVoteKey(pub PeerId);

#[derive(Clone, Debug, Encodable, Decodable)]
pub struct ConsensusVersionVotePrefix;

impl_db_record!(
    key = ConsensusVersionVoteKey,
    value = ModuleConsensusVersion,
    db_prefix = DbKeyPrefix::ConsensusVersionVote
);

impl_db_lookup!(
    key = ConsensusVersionVoteKey,
    query_prefix = ConsensusVersionVotePrefix
);

#[derive(Clone, Debug, Encodable, Decodable)]
pub struct PegOutNonceKey;

impl_db_record!(
    key = PegOutNonceKey,
    value = u64,
    db_prefix = DbKeyPrefix::PegOutNonce
);

#[derive(Clone, Debug, Eq, PartialEq, Encodable, Decodable, Serialize)]
pub struct ClaimedPegInOutpointKey(pub OutPoint);

#[derive(Clone, Debug, Encodable, Decodable)]
pub struct ClaimedPegInOutpointPrefixKey;

impl_db_record!(
    key = ClaimedPegInOutpointKey,
    value = (),
    db_prefix = DbKeyPrefix::ClaimedPegInOutpoint,
);
impl_db_lookup!(
    key = ClaimedPegInOutpointKey,
    query_prefix = ClaimedPegInOutpointPrefixKey
);

/// Migrate to v1, backfilling all previously pegged-in outpoints
pub async fn migrate_to_v1(
    mut ctx: ServerModuleDbMigrationFnContext<'_, Wallet>,
) -> Result<(), DbMigrationError> {
    let outpoints = ctx
        .get_typed_module_history_stream()
        .await
        .filter_map(|item| async {
            match item {
                ModuleHistoryItem::Input(input) => {
                    let outpoint = input
                        .maybe_v0_ref()
                        .expect("can only support V0 wallet inputs")
                        .0
                        .outpoint();

                    Some(outpoint)
                }
                ModuleHistoryItem::Output(_, _) | ModuleHistoryItem::ConsensusItem(_) => None,
            }
        })
        .collect::<Vec<_>>()
        .await;

    let mut dbtx = ctx.dbtx();
    for outpoint in outpoints {
        dbtx.insert_new_entry(&ClaimedPegInOutpointKey(outpoint), &())
            .await;
    }

    Ok(())
}

#[derive(Clone, Debug, Encodable, Decodable, Serialize)]
pub struct UnspentTxOutKey(pub bitcoin::OutPoint);

#[derive(Clone, Debug, Encodable, Decodable)]
pub struct UnspentTxOutPrefix;

impl_db_record!(
    key = UnspentTxOutKey,
    value = TxOut,
    db_prefix = DbKeyPrefix::UnspentTxOut,
);
impl_db_lookup!(key = UnspentTxOutKey, query_prefix = UnspentTxOutPrefix);

#[derive(Clone, Debug, Encodable, Decodable, Serialize)]
pub struct ConsensusVersionVotingActivationKey;

#[derive(Clone, Debug, Encodable, Decodable)]
pub struct ConsensusVersionVotingActivationPrefix;

impl_db_record!(
    key = ConsensusVersionVotingActivationKey,
    value = (),
    db_prefix = DbKeyPrefix::ConsensusVersionVotingActivation,
);
impl_db_lookup!(
    key = ConsensusVersionVotingActivationKey,
    query_prefix = ConsensusVersionVotingActivationPrefix
);

#[derive(Debug, Clone, Copy, Encodable, Decodable, Serialize)]
pub struct RecoveryItemKey(pub u64);

#[derive(Debug, Encodable, Decodable)]
pub struct RecoveryItemKeyPrefix;

impl_db_record!(
    key = RecoveryItemKey,
    value = RecoveryItem,
    db_prefix = DbKeyPrefix::RecoveryItem,
);
impl_db_lookup!(key = RecoveryItemKey, query_prefix = RecoveryItemKeyPrefix);

/// Migrate to v2, backfilling recovery items from module history
pub async fn migrate_to_v2(
    mut ctx: ServerModuleDbMigrationFnContext<'_, Wallet>,
) -> Result<(), DbMigrationError> {
    let mut recovery_items = Vec::new();
    let mut stream = ctx.get_typed_module_history_stream().await;

    while let Some(history_item) = stream.next().await {
        if let ModuleHistoryItem::Input(input) = history_item {
            let (outpoint, script) = match &input {
                WalletInput::V0(input) => {
                    (input.0.outpoint(), input.tx_output().script_pubkey.clone())
                }
                WalletInput::V1(input) => (input.outpoint, input.tx_out.script_pubkey.clone()),
                WalletInput::Default { .. } => continue,
            };
            recovery_items.push(RecoveryItem::Input { outpoint, script });
        }
    }

    drop(stream);

    for (index, item) in recovery_items.into_iter().enumerate() {
        ctx.dbtx()
            .insert_new_entry(&RecoveryItemKey(index as u64), &item)
            .await;
    }

    Ok(())
}

/// Migrate to v3, backfilling the change outputs of all peg-outs made so far.
///
/// Change outputs pay to the peg-in descriptor and so are indistinguishable
/// from user deposits; going forward they are recorded as claimed when the
/// peg-out is created, but transactions built before that change have no such
/// record. Every peg-out we ever made is still listed under
/// [`PegOutBitcoinTransaction`], which is never removed, so the set is
/// recoverable in full.
pub async fn migrate_to_v3(
    mut ctx: ServerModuleDbMigrationFnContext<'_, Wallet>,
) -> Result<(), DbMigrationError> {
    let mut dbtx = ctx.dbtx();

    let change_outpoints = dbtx
        .find_by_prefix(&PegOutBitcoinTransactionPrefix)
        .await
        .map(|(_, outcome)| {
            let WalletOutputOutcome::V0(outcome) = outcome else {
                // Only V0 outcomes have ever been written, but an unknown variant
                // carries no txid we could derive a change outpoint from.
                return None;
            };

            Some(OutPoint {
                txid: outcome.0,
                vout: PEG_OUT_CHANGE_VOUT,
            })
        })
        .collect::<Vec<_>>()
        .await;

    for outpoint in change_outpoints.into_iter().flatten() {
        dbtx.insert_entry(&ClaimedPegInOutpointKey(outpoint), &())
            .await;
    }

    Ok(())
}

/// Height of a scanned block whose coinbase is still immature.
#[derive(Clone, Debug, Encodable, Decodable, Serialize)]
pub struct ImmatureCoinbaseKey(pub u32);

/// Selects the bounded set of coinbase transactions still waiting to mature.
#[derive(Clone, Debug, Encodable, Decodable)]
pub struct ImmatureCoinbasePrefix;

impl_db_record!(
    key = ImmatureCoinbaseKey,
    value = Txid,
    db_prefix = DbKeyPrefix::ImmatureCoinbase
);
impl_db_lookup!(
    key = ImmatureCoinbaseKey,
    query_prefix = ImmatureCoinbasePrefix
);
