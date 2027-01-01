use std::time::Duration;

use fedimint_client::DynGlobalClientContext;
use fedimint_client_module::module::ClientContext;
use fedimint_client_module::sm::{ClientSMDatabaseTransaction, State, StateTransition};
use fedimint_core::TransactionId;
use fedimint_core::base32::{self, FEDIMINT_PREFIX};
use fedimint_core::core::OperationId;
use fedimint_core::encoding::{Decodable, Encodable};
use fedimint_core::runtime::sleep;
use futures::StreamExt;

use crate::events::{ReceivePaymentStatus, ReceivePaymentUpdateEvent};
use crate::input::{Recovery, RefundTotals};
use crate::{ECash, MintClientContext, MintClientModule, MintOperationMeta, RecoveredAmount};

#[derive(Debug, Clone, Eq, PartialEq, Hash, Decodable, Encodable)]
pub struct ReceiveStateMachine {
    pub common: ReceiveSMCommon,
    pub state: ReceiveSMState,
}

impl ReceiveStateMachine {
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
    pub txid: TransactionId,
}

#[derive(Debug, Clone, Eq, PartialEq, Hash, Decodable, Encodable)]
pub enum ReceiveSMState {
    Pending,
    Success,
    /// The transaction was rejected. This was the final state before it was
    /// followed by the recovery, so what was recovered is unknown.
    Rejected(String),
    // Append variants: the first three discriminants and payloads are persisted.
    /// The transaction was rejected, and the notes that are still unspent are
    /// being refunded into the wallet.
    Recovering(String),
    /// The transaction was rejected, and every refund has settled.
    Recovered {
        error: String,
        /// What was refunded, or `None` if that cannot be told.
        recovered: Option<RecoveredAmount>,
    },
}

impl State for ReceiveStateMachine {
    type ModuleContext = MintClientContext;

    fn transitions(
        &self,
        context: &Self::ModuleContext,
        global_context: &DynGlobalClientContext,
    ) -> Vec<StateTransition<Self>> {
        let client_ctx = context.client_ctx.clone();
        let global_context = global_context.clone();

        match &self.state {
            ReceiveSMState::Pending => vec![StateTransition::new(
                Self::await_tx_outcome(global_context.clone(), self.common.txid),
                move |dbtx, result, old_state| {
                    Box::pin(Self::transition_tx_outcome(
                        client_ctx.clone(),
                        global_context.clone(),
                        dbtx,
                        result,
                        old_state,
                    ))
                },
            )],
            ReceiveSMState::Recovering(..) => vec![StateTransition::new(
                Self::await_recovery(context.clone(), self.common.clone()),
                move |dbtx, recovered, old_state| {
                    Box::pin(Self::transition_recovery(
                        client_ctx.clone(),
                        global_context.clone(),
                        dbtx,
                        recovered,
                        old_state,
                    ))
                },
            )],
            ReceiveSMState::Success
            | ReceiveSMState::Rejected(..)
            | ReceiveSMState::Recovered { .. } => vec![],
        }
    }

    fn operation_id(&self) -> OperationId {
        self.common.operation_id
    }
}

impl ReceiveStateMachine {
    async fn await_tx_outcome(
        global_context: DynGlobalClientContext,
        txid: TransactionId,
    ) -> Result<(), String> {
        global_context.await_tx_accepted(txid).await
    }

    async fn transition_tx_outcome(
        client_ctx: ClientContext<MintClientModule>,
        global_context: DynGlobalClientContext,
        dbtx: &mut ClientSMDatabaseTransaction<'_, '_>,
        result: Result<(), String>,
        old_state: ReceiveStateMachine,
    ) -> ReceiveStateMachine {
        match result {
            Ok(()) => {
                Self::log_final_status(
                    &client_ctx,
                    &global_context,
                    dbtx,
                    &old_state,
                    ReceivePaymentStatus::Success,
                    None,
                )
                .await;

                old_state.update(ReceiveSMState::Success)
            }
            // The final event has to say how much is recovered
            Err(error) => old_state.update(ReceiveSMState::Recovering(error)),
        }
    }

    /// Wait until the refunds of the received notes have settled, and return
    /// what was refunded.
    ///
    /// Notes of this wallet that helped to fund the transaction are refunded
    /// too, but they are not part of the payment.
    async fn await_recovery(
        context: MintClientContext,
        common: ReceiveSMCommon,
    ) -> Option<RecoveredAmount> {
        let client_ctx = context.client_ctx;

        let notes = client_ctx
            .get_operation(common.operation_id)
            .await
            .ok()
            .and_then(|operation| operation.try_meta::<MintOperationMeta>().ok())
            .and_then(|meta| match meta {
                MintOperationMeta::Receive { ecash, .. } => {
                    base32::decode_prefixed::<ECash>(FEDIMINT_PREFIX, &ecash).ok()
                }
                MintOperationMeta::Send { .. } | MintOperationMeta::Reissue { .. } => None,
            })?
            .notes();

        loop {
            // Subscribing first makes sure that no transition is missed
            let mut updates = context
                .notifier
                .subscribe(common.operation_id)
                .await
                .ready_chunks(1024);

            while updates.next().await.is_some() {
                let (active, inactive) = client_ctx
                    .get_own_operation_states(common.operation_id)
                    .await;

                if let Recovery::Settled(totals) =
                    Recovery::from_states(common.txid, &notes, &active, &inactive)
                {
                    return totals.map(RefundTotals::recovered_amount);
                }
            }

            // The updates end if we fall behind reading them
            sleep(Duration::from_secs(1)).await;
        }
    }

    async fn transition_recovery(
        client_ctx: ClientContext<MintClientModule>,
        global_context: DynGlobalClientContext,
        dbtx: &mut ClientSMDatabaseTransaction<'_, '_>,
        recovered: Option<RecoveredAmount>,
        old_state: ReceiveStateMachine,
    ) -> ReceiveStateMachine {
        let ReceiveSMState::Recovering(error) = &old_state.state else {
            panic!("Only a recovering receive can finish its recovery");
        };
        let error = error.clone();

        Self::log_final_status(
            &client_ctx,
            &global_context,
            dbtx,
            &old_state,
            ReceivePaymentStatus::Rejected,
            recovered,
        )
        .await;

        old_state.update(ReceiveSMState::Recovered { error, recovered })
    }

    async fn log_final_status(
        client_ctx: &ClientContext<MintClientModule>,
        global_context: &DynGlobalClientContext,
        dbtx: &mut ClientSMDatabaseTransaction<'_, '_>,
        state: &ReceiveStateMachine,
        status: ReceivePaymentStatus,
        recovered: Option<RecoveredAmount>,
    ) {
        let account = global_context.account(dbtx).await;

        client_ctx
            .log_event(
                &mut dbtx.module_tx(),
                ReceivePaymentUpdateEvent {
                    operation_id: state.common.operation_id,
                    status,
                    recovered,
                    account,
                },
            )
            .await;
    }
}

#[cfg(test)]
mod tests;
