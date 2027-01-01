use std::time::Duration;

use fedimint_client_module::DynGlobalClientContext;
use fedimint_client_module::sm::{ClientSMDatabaseTransaction, State, StateTransition};
use fedimint_client_module::transaction::{ClientInput, ClientInputBundle};
use fedimint_core::core::OperationId;
use fedimint_core::encoding::{Decodable, Encodable};
use fedimint_core::module::Amounts;
use fedimint_core::runtime::sleep;
use fedimint_core::secp256k1::Keypair;
use fedimint_core::time::duration_since_epoch;
use fedimint_core::util::FmtCompact;
use fedimint_core::{Amount, OutPoint};
use fedimint_lnv2_common::contracts::{IncomingContract, fee_from_expiration};
use fedimint_lnv2_common::gateway_api::PaymentFee;
use fedimint_lnv2_common::{ContractId, LightningInput, LightningInputV0};
use fedimint_logging::LOG_CLIENT_MODULE_LNV2;
use tokio::sync::{Semaphore, watch};
use tpe::AggregateDecryptionKey;
use tracing::{instrument, warn};

use crate::api::LightningFederationApi;
use crate::events::ReceivePaymentEvent;
use crate::{LightningClientContext, LightningOperationMeta};

/// How many receives may wait at the guardians at once, for each of the two
/// limits in [`ReceivePolls`]
const MAX_RECEIVE_POLLS: usize = 10;

/// The guardians vote on the time in whole minutes, so they agree that an
/// invoice expired up to this long after it did.
const CONSENSUS_TIME_STEP_SECS: u64 = 60;

/// Limits how many pending receives long-poll the guardians.
///
/// A guardian serves a limited number of requests at once on a client's
/// connection, and the long-poll of a receive occupies one of them until the
/// invoice is paid or expires. The receives above the limit are woken through
/// the stream of funded contracts instead.
#[derive(Debug)]
pub struct ReceivePolls {
    open: Semaphore,
    /// Expired receives do not queue behind open ones, the guardians confirm
    /// their expiry at once.
    expired: Semaphore,
}

impl Default for ReceivePolls {
    fn default() -> Self {
        Self {
            open: Semaphore::new(MAX_RECEIVE_POLLS),
            expired: Semaphore::new(MAX_RECEIVE_POLLS),
        }
    }
}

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
    pub contract: IncomingContract,
    pub claim_keypair: Keypair,
    pub agg_decryption_key: AggregateDecryptionKey,
}

#[derive(Debug, Clone, Eq, PartialEq, Hash, Decodable, Encodable)]
pub enum ReceiveSMState {
    Pending,
    Claiming(Vec<OutPoint>),
    Expired,
    /// Claiming the contract costs more in federation fees than the contract is
    /// worth, so there is nothing to recover. Terminal: the verdict follows
    /// from the contract amount and the federation's fee consensus, so waiting
    /// does not change it.
    Uneconomical,
}

/// State machine that waits on the receipt of a Lightning payment.
///
/// ```mermaid
/// graph LR
/// classDef virtual fill:#fff,stroke-dasharray: 5 5
///
///     Pending -- incoming contract is confirmed --> Claiming
///     Pending -- decryption contract expires --> Expired
///     Pending -- claim fee exceeds the contract --> Uneconomical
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
                    Self::await_incoming_contract(
                        self.common.contract.clone(),
                        gc.clone(),
                        ctx.clone(),
                    ),
                    move |dbtx, contract_confirmed, old_state| {
                        Box::pin(Self::transition_incoming_contract(
                            dbtx,
                            old_state,
                            ctx.clone(),
                            gc.clone(),
                            contract_confirmed,
                        ))
                    },
                )]
            }
            ReceiveSMState::Claiming(..)
            | ReceiveSMState::Expired
            | ReceiveSMState::Uneconomical => {
                vec![]
            }
        }
    }

    fn operation_id(&self) -> OperationId {
        self.common.operation_id
    }
}

impl ReceiveStateMachine {
    #[instrument(target = LOG_CLIENT_MODULE_LNV2, skip(global_context, context))]
    async fn await_incoming_contract(
        contract: IncomingContract,
        global_context: DynGlobalClientContext,
        context: LightningClientContext,
    ) -> Option<OutPoint> {
        let contract_id = contract.contract_id();
        let expiration = contract.commitment.expiration_or_fee;
        let polls = context.receive_polls;

        let _permit = tokio::select! {
            () = await_funded(context.funded_contract, contract_id) => None,
            permit = polls.open.acquire() => Some(permit),
            permit = async {
                await_unix_time(expiration.saturating_add(CONSENSUS_TIME_STEP_SECS)).await;
                polls.expired.acquire().await
            } => Some(permit),
        };

        global_context
            .module_api()
            .await_incoming_contract(&contract_id, expiration)
            .await
    }

    async fn transition_incoming_contract(
        dbtx: &mut ClientSMDatabaseTransaction<'_, '_>,
        old_state: ReceiveStateMachine,
        context: LightningClientContext,
        global_context: DynGlobalClientContext,
        outpoint: Option<OutPoint>,
    ) -> ReceiveStateMachine {
        let Some(outpoint) = outpoint else {
            return old_state.update(ReceiveSMState::Expired);
        };

        let client_input = ClientInput::<LightningInput> {
            input: LightningInput::V0(LightningInputV0::Incoming(
                outpoint,
                old_state.common.agg_decryption_key,
            )),
            amounts: Amounts::new_bitcoin(old_state.common.contract.commitment.amount),
            keys: vec![old_state.common.claim_keypair],
        };

        let change_range = match global_context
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
            // A receive operation meta is only recorded for manually created
            // invoices; lnurl receives have no invoice on the client (and no
            // operation), so the fee is recovered from the fee-encoded expiration.
            Ok(LightningOperationMeta::Receive(meta)) => meta.gateway_fee(),
            _ => encoded_gateway_fee(&old_state.common.contract),
        };

        // Log event when receive completes successfully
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

        old_state.update(ReceiveSMState::Claiming(change_range.into_iter().collect()))
    }
}

/// The gateway fee encoded in the contract's expiration, or zero if it holds
/// none: whoever funds a contract chooses the expiration, and that of an
/// invoice is a time.
fn encoded_gateway_fee(contract: &IncomingContract) -> Amount {
    let amount = contract.commitment.amount;
    let fee = Amount::from_msats(fee_from_expiration(contract.commitment.expiration_or_fee));

    match amount.checked_add(fee) {
        Some(invoiced) if fee <= PaymentFee::RECEIVE_FEE_LIMIT.fee(invoiced.msats) => fee,
        _ => Amount::ZERO,
    }
}

async fn await_funded(
    mut funded_contract: watch::Receiver<Option<ContractId>>,
    contract_id: ContractId,
) {
    if funded_contract
        .wait_for(|funded| *funded == Some(contract_id))
        .await
        .is_err()
    {
        // The client is shutting down
        std::future::pending::<()>().await;
    }
}

/// Lnurl receives carry a fee in place of an expiration, as a time that never
/// comes, so this sleeps in steps every platform's timer can represent.
async fn await_unix_time(unix_time: u64) {
    const MAX_SLEEP_SECS: u64 = 60 * 60;

    while let Some(remaining @ 1..) = unix_time.checked_sub(duration_since_epoch().as_secs()) {
        sleep(Duration::from_secs(remaining.min(MAX_SLEEP_SECS))).await;
    }
}
