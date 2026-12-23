use fedimint_client_module::DynGlobalClientContext;
use fedimint_client_module::sm::{ClientSMDatabaseTransaction, State, StateTransition};
use fedimint_client_module::transaction::{
    ClientInput, ClientInputBundle, TxSubmissionStates, TxSubmissionStatesSM,
};
use fedimint_core::core::OperationId;
use fedimint_core::db::IDatabaseTransactionOpsCoreTyped as _;
use fedimint_core::encoding::{Decodable, Encodable};
use fedimint_core::module::Amounts;
use fedimint_core::runtime::{Duration, sleep};
use fedimint_core::secp256k1::Keypair;
use fedimint_core::util::{BoxStream, FmtCompact};
use fedimint_core::{Amount, OutPoint, OutPointRange, TransactionId};
use fedimint_lnv2_common::contracts::{IncomingContract, fee_from_expiration};
use fedimint_lnv2_common::{LightningInput, LightningInputV0};
use fedimint_logging::LOG_CLIENT_MODULE_LNV2;
use futures::StreamExt as _;
use tpe::AggregateDecryptionKey;
use tracing::{instrument, warn};

use crate::api::LightningFederationApi;
use crate::db::LegacyReceiveEventKey;
use crate::events::ReceivePaymentEvent;
use crate::{LightningClientContext, LightningOperationMeta};

#[derive(Debug, Clone, Eq, PartialEq, Hash, Decodable, Encodable)]
pub struct ReceiveStateMachine {
    pub common: ReceiveSMCommon,
    pub state: ReceiveSMState,
}

impl ReceiveStateMachine {
    #[must_use]
    pub fn update(&self, state: ReceiveSMState) -> Self {
        Self {
            common: self.common.clone(),
            state,
        }
    }
}

#[derive(Debug, Clone, Eq, PartialEq, Hash, Decodable, Encodable)]
pub struct ReceiveSMCommon {
    pub operation_id: OperationId,
    pub contract: IncomingContract,
    pub claim_keypair: Keypair,
    pub agg_decryption_key: AggregateDecryptionKey,
}

#[derive(Debug, Clone, Eq, PartialEq, Hash, Decodable, Encodable)]
pub enum ReceiveSMState {
    Pending,
    /// Terminal claiming state written by clients from before the claim
    /// transaction was watched for rejection. Only kept such that databases
    /// written by those clients still decode; new operations use
    /// [`ReceiveSMState::Claiming`]. Operations parked here whose claim was
    /// rejected can be re-driven with
    /// [`crate::LightningClientModule::reclaim_receive`].
    ClaimingLegacy(Vec<OutPoint>),
    Expired,
    /// Claiming the contract costs more in federation fees than the contract is
    /// worth, so there is nothing to recover. Terminal: the verdict follows
    /// from the contract amount and the federation's fee consensus, so waiting
    /// does not change it.
    Uneconomical,
    Claiming {
        change: OutPointRange,
    },
    Claimed {
        change: OutPointRange,
    },
    Failed,
}

/// State machine that waits on the receipt of a Lightning payment.
///
/// A rejected claim transaction fails the operation instead of being retried.
/// If the incoming contract is still unspent - it is not when another client
/// derived from the same seed claimed it first - the operation can be
/// re-driven with [`crate::LightningClientModule::reclaim_receive`].
///
/// ```mermaid
/// graph LR
/// classDef virtual fill:#fff,stroke-dasharray: 5 5
///
///     Pending -- incoming contract is confirmed --> Claiming
///     Pending -- decryption contract expires --> Expired
///     Pending -- claim fee exceeds the contract --> Uneconomical
///     Claiming -- claim transaction is accepted --> Claimed
///     Claiming -- claim transaction is rejected --> Failed
/// ```
impl State for ReceiveStateMachine {
    type ModuleContext = LightningClientContext;

    fn transitions(
        &self,
        context: &Self::ModuleContext,
        global_context: &DynGlobalClientContext,
    ) -> Vec<StateTransition<Self>> {
        let gc = global_context.clone();
        let ctx = context.clone();

        match &self.state {
            ReceiveSMState::Pending => {
                vec![StateTransition::new(
                    Self::await_incoming_contract(self.common.contract.clone(), gc.clone()),
                    move |dbtx, contract_confirmed, old_state| {
                        Box::pin(Self::transition_incoming_contract(
                            dbtx,
                            old_state,
                            gc.clone(),
                            contract_confirmed,
                        ))
                    },
                )]
            }
            ReceiveSMState::Claiming { change } => {
                let change = *change;

                vec![StateTransition::new(
                    Self::await_claim_decision(gc.clone(), change.txid()),
                    move |dbtx, decision, old_state| {
                        Box::pin(Self::transition_claim_decision(
                            dbtx,
                            old_state,
                            gc.clone(),
                            ctx.clone(),
                            decision,
                            change,
                        ))
                    },
                )]
            }
            ReceiveSMState::ClaimingLegacy(..)
            | ReceiveSMState::Expired
            | ReceiveSMState::Uneconomical
            | ReceiveSMState::Claimed { .. }
            | ReceiveSMState::Failed => {
                vec![]
            }
        }
    }

    fn operation_id(&self) -> OperationId {
        self.common.operation_id
    }
}

impl ReceiveStateMachine {
    #[instrument(target = LOG_CLIENT_MODULE_LNV2, skip(global_context))]
    async fn await_incoming_contract(
        contract: IncomingContract,
        global_context: DynGlobalClientContext,
    ) -> Option<OutPoint> {
        global_context
            .module_api()
            .await_incoming_contract(
                &contract.contract_id(),
                contract.commitment.expiration_or_fee,
            )
            .await
    }

    async fn transition_incoming_contract(
        dbtx: &mut ClientSMDatabaseTransaction<'_, '_>,
        old_state: ReceiveStateMachine,
        global_context: DynGlobalClientContext,
        outpoint: Option<OutPoint>,
    ) -> ReceiveStateMachine {
        let Some(funding_outpoint) = outpoint else {
            return old_state.update(ReceiveSMState::Expired);
        };

        let client_input = ClientInput::<LightningInput> {
            input: LightningInput::V0(LightningInputV0::Incoming(
                funding_outpoint,
                old_state.common.agg_decryption_key,
            )),
            amounts: Amounts::new_bitcoin(old_state.common.contract.commitment.amount),
            keys: vec![old_state.common.claim_keypair],
        };

        let change = match global_context
            .claim_inputs(dbtx, ClientInputBundle::new_no_sm(vec![client_input]))
            .await
        {
            Ok(change_range) => change_range,
            // The contract is the transaction's only input, so the primary module has
            // to top the transaction up exactly when the federation's fees exceed the
            // contract - and a wallet with nothing in it cannot top it up at all.
            // Anyone can address an incoming contract to a published lnurl key, so
            // this has to end in a state rather than a panic: the executor polls this
            // transition, a panic in it takes the whole client down, and because
            // nothing commits it would do so again on every restart.
            Err(err) => {
                warn!(
                    target: LOG_CLIENT_MODULE_LNV2,
                    err = %err.fmt_compact(),
                    amount = %old_state.common.contract.commitment.amount,
                    "Not claiming incoming contract, its amount does not cover the claim fee"
                );

                return old_state.update(ReceiveSMState::Uneconomical);
            }
        };

        old_state.update(ReceiveSMState::Claiming { change })
    }

    #[instrument(target = LOG_CLIENT_MODULE_LNV2, skip(global_context))]
    async fn await_claim_decision(
        global_context: DynGlobalClientContext,
        claim_txid: TransactionId,
    ) -> Result<(), String> {
        await_tx_decision(|| global_context.transaction_update_stream(), claim_txid).await
    }

    async fn transition_claim_decision(
        dbtx: &mut ClientSMDatabaseTransaction<'_, '_>,
        old_state: ReceiveStateMachine,
        global_context: DynGlobalClientContext,
        context: LightningClientContext,
        decision: Result<(), String>,
        change: OutPointRange,
    ) -> ReceiveStateMachine {
        match decision {
            Ok(()) => {
                if dbtx
                    .module_tx()
                    .get_value(&LegacyReceiveEventKey(old_state.common.operation_id))
                    .await
                    .is_none()
                {
                    Self::log_receive_event(&global_context, &context, dbtx, &old_state).await;
                }

                old_state.update(ReceiveSMState::Claimed { change })
            }
            Err(error) => {
                warn!(
                    target: LOG_CLIENT_MODULE_LNV2,
                    error = %error.as_str(),
                    contract_id = ?old_state.common.contract.contract_id(),
                    "The claim transaction was rejected; reclaim_receive can retry the claim if the incoming contract is still unspent"
                );

                old_state.update(ReceiveSMState::Failed)
            }
        }
    }

    async fn log_receive_event(
        global_context: &DynGlobalClientContext,
        context: &LightningClientContext,
        dbtx: &mut ClientSMDatabaseTransaction<'_, '_>,
        old_state: &ReceiveStateMachine,
    ) {
        // The event reports the invoice amount and the gateway fee separately.
        // Manual receives carry the invoice in their operation meta, so the fee
        // is the difference between invoice and contract amount. Lnurl receives
        // do not have an invoice on the client, so the fee is recovered from the
        // fee-encoded contract expiration set by the recurring daemon instead.
        let fee = match context
            .client_ctx
            .get_operation(old_state.common.operation_id)
            .await
            .map(|operation| operation.meta::<LightningOperationMeta>())
        {
            // A receive operation meta with an invoice is only recorded for
            // manually created invoices; lnurl receives have no invoice on the
            // client, so the fee is recovered from the fee-encoded expiration.
            Ok(LightningOperationMeta::Receive(meta)) => meta.gateway_fee(),
            _ => Amount::from_msats(fee_from_expiration(
                old_state.common.contract.commitment.expiration_or_fee,
            )),
        };

        let account = global_context.account(dbtx).await;

        context
            .client_ctx
            .log_event(
                &mut dbtx.module_tx(),
                ReceivePaymentEvent {
                    operation_id: old_state.common.operation_id,
                    amount: old_state.common.contract.commitment.amount + fee,
                    fee,
                    account,
                },
            )
            .await;
    }
}

/// How long to wait before subscribing again to transaction updates whose
/// stream ended before the transaction was decided.
const TX_DECISION_RESUBSCRIBE_DELAY: Duration = Duration::from_secs(1);

/// Waits until the transaction `txid` is accepted or rejected, reading the
/// operation's transaction updates from the streams `subscribe` returns.
///
/// An update stream ends when it falls behind the broadcast of state updates.
/// Waiting on such a stream would never return, so this subscribes again;
/// a new subscription first replays the persisted submission states, so a
/// decision made while the old stream lagged is still seen.
pub(crate) async fn await_tx_decision<'s, F, Fut>(
    subscribe: F,
    txid: TransactionId,
) -> Result<(), String>
where
    F: Fn() -> Fut,
    Fut: std::future::Future<Output = BoxStream<'s, TxSubmissionStatesSM>>,
{
    loop {
        let decision = subscribe()
            .await
            .filter_map(|update| {
                std::future::ready(match update.state {
                    TxSubmissionStates::Accepted(id) if id == txid => Some(Ok(())),
                    TxSubmissionStates::Rejected(id, error) if id == txid => Some(Err(error)),
                    _ => None,
                })
            })
            .next()
            .await;

        if let Some(decision) = decision {
            return decision;
        }

        warn!(
            target: LOG_CLIENT_MODULE_LNV2,
            %txid,
            "The transaction update stream ended before the transaction was decided, subscribing again"
        );

        sleep(TX_DECISION_RESUBSCRIBE_DELAY).await;
    }
}

#[cfg(test)]
mod tests;
