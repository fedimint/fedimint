use std::time::{Duration, SystemTime};

use assert_matches::assert_matches;
use bitcoin::hashes::{Hash as _, sha256};
use fedimint_client_module::DynGlobalClientContext;
use fedimint_client_module::sm::{ClientSMDatabaseTransaction, State, StateTransition};
use fedimint_client_module::transaction::{ClientInput, ClientInputBundle};
use fedimint_core::config::FederationId;
use fedimint_core::core::OperationId;
use fedimint_core::encoding::{
    Decodable, DecodeError, Encodable, decode_field_from_finite_reader,
    decode_legacy_system_time_from_finite_reader, encode_legacy_system_time, with_decoding_context,
};
use fedimint_core::module::Amounts;
use fedimint_core::module::registry::ModuleDecoderRegistry;
use fedimint_core::task::sleep;
use fedimint_core::time::duration_since_epoch;
use fedimint_core::util::backoff_util::{api_networking_backoff, custom_backoff};
use fedimint_core::util::{self, FmtCompact as _};
use fedimint_core::{Amount, OutPoint, TransactionId, crit, secp256k1};
use fedimint_ln_common::contracts::outgoing::OutgoingContractData;
use fedimint_ln_common::contracts::{ContractId, FundedContract, IdentifiableContract};
use fedimint_ln_common::route_hints::RouteHint;
use fedimint_ln_common::{LightningGateway, LightningInput, PrunedInvoice};
use fedimint_logging::LOG_CLIENT_MODULE_LN;
use futures::future::pending;
use lightning_invoice::Bolt11Invoice;
use serde::{Deserialize, Serialize};
use thiserror::Error;
use tracing::info;

pub use self::lightningpay::LightningPayStates;
use crate::api::LnFederationApi;
use crate::{LightningClientContext, PayType, set_payment_result};

const RETRY_DELAY: Duration = Duration::from_secs(1);

/// How long after funding the client may ask the gateway to start paying the
/// invoice.
const GATEWAY_PAY_TIMEOUT: Duration = Duration::from_mins(3);

/// The longest wait between checks of whether the gateway claimed the
/// outgoing contract.
const GATEWAY_CLAIM_MAX_CHECK_INTERVAL: Duration = Duration::from_mins(10);

/// `lightningpay` module is needed to suppress the deprecation warning on the
/// enum declaration. Suppressing the deprecation warning on the enum
/// declaration is not enough, since the `derive` statement causes it to be
/// ignored for some reason, so instead the enum declaration is wrapped
/// in its own module.
#[allow(deprecated)]
pub(super) mod lightningpay;

#[derive(Debug, Clone, Eq, PartialEq, Hash, Decodable, Encodable)]
pub struct LightningPayCommon {
    pub operation_id: OperationId,
    pub federation_id: FederationId,
    pub contract: OutgoingContractData,
    pub gateway_fee: Amount,
    pub preimage_auth: sha256::Hash,
    pub invoice: lightning_invoice::Bolt11Invoice,
}

#[derive(Debug, Clone, Eq, PartialEq, Hash, Decodable, Encodable)]
pub struct LightningPayStateMachine {
    pub common: LightningPayCommon,
    pub state: LightningPayStates,
}

impl State for LightningPayStateMachine {
    type ModuleContext = LightningClientContext;

    fn transitions(
        &self,
        context: &Self::ModuleContext,
        global_context: &DynGlobalClientContext,
    ) -> Vec<StateTransition<Self>> {
        match &self.state {
            LightningPayStates::CreatedOutgoingLnContract(created_outgoing_ln_contract) => {
                created_outgoing_ln_contract.transitions(global_context)
            }
            LightningPayStates::Funded(funded) => {
                funded.transitions(self.common.clone(), context.clone(), global_context.clone())
            }
            #[allow(deprecated)]
            LightningPayStates::Refundable(refundable) => {
                refundable.transitions(self.common.clone(), context.clone(), global_context.clone())
            }
            #[allow(deprecated)]
            LightningPayStates::Success(_)
            | LightningPayStates::FundingRejected
            | LightningPayStates::Refund(_)
            | LightningPayStates::Refunded(_)
            | LightningPayStates::Failure(_) => {
                vec![]
            }
        }
    }

    fn operation_id(&self) -> OperationId {
        self.common.operation_id
    }
}

#[derive(Debug, Clone, Eq, PartialEq, Hash, Decodable, Encodable)]
pub struct LightningPayCreatedOutgoingLnContract {
    pub funding_txid: TransactionId,
    pub contract_id: ContractId,
    pub gateway: LightningGateway,
}

impl LightningPayCreatedOutgoingLnContract {
    fn transitions(
        &self,
        global_context: &DynGlobalClientContext,
    ) -> Vec<StateTransition<LightningPayStateMachine>> {
        let txid = self.funding_txid;
        let contract_id = self.contract_id;
        let success_context = global_context.clone();
        let gateway = self.gateway.clone();
        vec![StateTransition::new(
            Self::await_outgoing_contract_funded(success_context, txid, contract_id),
            move |_dbtx, result, old_state| {
                let gateway = gateway.clone();
                Box::pin(async move {
                    Self::transition_outgoing_contract_funded(&result, old_state, gateway)
                })
            },
        )]
    }

    async fn await_outgoing_contract_funded(
        global_context: DynGlobalClientContext,
        txid: TransactionId,
        contract_id: ContractId,
    ) -> Result<u32, GatewayPayError> {
        global_context
            .await_tx_accepted(txid)
            .await
            .map_err(|_| GatewayPayError::OutgoingContractError)?;

        match global_context
            .module_api()
            .await_contract(contract_id)
            .await
            .contract
        {
            FundedContract::Outgoing(contract) => Ok(contract.timelock),
            FundedContract::Incoming(..) => {
                crit!(target: LOG_CLIENT_MODULE_LN, "Federation returned wrong account type");

                pending().await
            }
        }
    }

    fn transition_outgoing_contract_funded(
        result: &Result<u32, GatewayPayError>,
        old_state: LightningPayStateMachine,
        gateway: LightningGateway,
    ) -> LightningPayStateMachine {
        assert_matches!(
            old_state.state,
            LightningPayStates::CreatedOutgoingLnContract(_)
        );

        match result {
            Ok(timelock) => {
                // Success case: funding transaction is accepted
                let common = old_state.common.clone();
                let payload = if gateway.supports_private_payments {
                    PayInvoicePayload::new_pruned(common.clone())
                } else {
                    PayInvoicePayload::new(common.clone())
                };
                LightningPayStateMachine {
                    common: old_state.common,
                    state: LightningPayStates::Funded(LightningPayFunded {
                        payload,
                        gateway,
                        timelock: *timelock,
                        funding_time: fedimint_core::time::now(),
                    }),
                }
            }
            Err(_) => {
                // Failure case: funding transaction is rejected
                LightningPayStateMachine {
                    common: old_state.common,
                    state: LightningPayStates::FundingRejected,
                }
            }
        }
    }
}

#[derive(Debug, Clone, Eq, PartialEq, Hash)]
pub struct LightningPayFunded {
    pub payload: PayInvoicePayload,
    pub gateway: LightningGateway,
    pub timelock: u32,
    /// Time at which the outgoing contract was funded. The client asks the
    /// gateway to start paying only within `GATEWAY_PAY_TIMEOUT` of it.
    pub funding_time: SystemTime,
}

impl Encodable for LightningPayFunded {
    fn consensus_encode<W: std::io::Write>(&self, writer: &mut W) -> Result<(), std::io::Error> {
        self.payload.consensus_encode(writer)?;
        self.gateway.consensus_encode(writer)?;
        self.timelock.consensus_encode(writer)?;
        encode_legacy_system_time(&self.funding_time, writer)
    }
}

impl Decodable for LightningPayFunded {
    fn consensus_decode_partial_from_finite_reader<D: std::io::Read>(
        decoder: &mut D,
        modules: &ModuleDecoderRegistry,
    ) -> Result<Self, DecodeError> {
        Ok(Self {
            payload: decode_field_from_finite_reader(
                decoder,
                modules,
                "Decoding named block field: LightningPayFunded{ ... payload ... }",
            )?,
            gateway: decode_field_from_finite_reader(
                decoder,
                modules,
                "Decoding named block field: LightningPayFunded{ ... gateway ... }",
            )?,
            timelock: decode_field_from_finite_reader(
                decoder,
                modules,
                "Decoding named block field: LightningPayFunded{ ... timelock ... }",
            )?,
            funding_time: with_decoding_context(
                decode_legacy_system_time_from_finite_reader(decoder, modules),
                "Decoding named block field: LightningPayFunded{ ... funding_time ... }",
            )?,
        })
    }
}

#[derive(
    Error, Debug, Hash, Serialize, Deserialize, Encodable, Decodable, Clone, Eq, PartialEq,
)]
#[serde(rename_all = "snake_case")]
pub enum GatewayPayError {
    #[error(
        "Lightning Gateway failed to pay invoice. ErrorCode: {error_code:?} ErrorMessage: {error_message}"
    )]
    GatewayInternalError {
        error_code: Option<u16>,
        error_message: String,
    },
    #[error("OutgoingContract was not created in the federation")]
    OutgoingContractError,
}

impl LightningPayFunded {
    fn transitions(
        &self,
        common: LightningPayCommon,
        context: LightningClientContext,
        global_context: DynGlobalClientContext,
    ) -> Vec<StateTransition<LightningPayStateMachine>> {
        let gateway = self.gateway.clone();
        let payload = self.payload.clone();
        let contract_id = self.payload.contract_id;
        let timelock = self.timelock;
        let payment_hash = *common.invoice.payment_hash();
        let success_common = common.clone();
        let success_context = context.clone();
        let cancel_common = common.clone();
        let cancel_global_context = global_context.clone();
        let cancel_context = context.clone();
        let timeout_common = common;
        let timeout_global_context = global_context.clone();
        let timeout_context = context.clone();
        let cancel_outcome = Self::await_refund_outcome(
            gateway.clone(),
            payload.clone(),
            context.clone(),
            await_contract_cancelled(contract_id, global_context.clone()),
            await_contract_claimed_check(global_context.clone(), contract_id),
        );
        let timelock_outcome = Self::await_refund_outcome(
            gateway.clone(),
            payload.clone(),
            context.clone(),
            await_contract_timeout(global_context.clone(), timelock),
            await_contract_claimed_check(global_context.clone(), contract_id),
        );
        vec![
            StateTransition::new(
                Self::gateway_pay_invoice(
                    gateway,
                    payload,
                    context,
                    self.funding_time,
                    await_gateway_claim(global_context, contract_id),
                ),
                move |dbtx, result, old_state| {
                    let success_context = success_context.clone();
                    Box::pin(Self::transition_outgoing_contract_execution(
                        result,
                        old_state,
                        contract_id,
                        dbtx,
                        payment_hash,
                        success_common.clone(),
                        success_context,
                    ))
                },
            ),
            StateTransition::new(cancel_outcome, move |dbtx, outcome, old_state| {
                Box::pin(Self::transition_refund_outcome(
                    outcome,
                    old_state,
                    contract_id,
                    dbtx,
                    payment_hash,
                    cancel_common.clone(),
                    cancel_global_context.clone(),
                    cancel_context.clone(),
                    format!("Gateway cancelled contract: {contract_id}"),
                ))
            }),
            StateTransition::new(timelock_outcome, move |dbtx, outcome, old_state| {
                Box::pin(Self::transition_refund_outcome(
                    outcome,
                    old_state,
                    contract_id,
                    dbtx,
                    payment_hash,
                    timeout_common.clone(),
                    timeout_global_context.clone(),
                    timeout_context.clone(),
                    format!("Outgoing contract timed out, BlockHeight: {timelock}"),
                ))
            }),
        ]
    }

    /// Waits until the client may refund the outgoing contract, which happens
    /// when `refund_allowed` resolves: the timelock passes or the gateway
    /// cancels the contract. Then finds out whether a refund can still work.
    ///
    /// After either event the gateway can no longer claim the contract, so
    /// `gateway_claimed` shows for good whether it claimed it before. The
    /// gateway can only claim it with the preimage, so a claimed contract means
    /// the invoice was paid and the federation would reject a refund. The
    /// client then asks the gateway for the preimage, as the gateway transition
    /// does, instead of refunding.
    async fn await_refund_outcome(
        gateway: LightningGateway,
        payload: PayInvoicePayload,
        context: LightningClientContext,
        refund_allowed: impl Future<Output = ()>,
        gateway_claimed: impl Future<Output = bool>,
    ) -> RefundOutcome {
        refund_allowed.await;

        if !gateway_claimed.await {
            return RefundOutcome::Refundable;
        }

        info!(
            target: LOG_CLIENT_MODULE_LN,
            contract_id = %payload.contract_id,
            "Gateway claimed the outgoing contract, asking it for the preimage instead of refunding"
        );
        let result = Self::ask_gateway(&gateway, &payload, &context, || true)
            .await
            .expect("Asking the gateway only stops when told to");
        RefundOutcome::ClaimedByGateway(result)
    }

    /// Refunds the outgoing contract, or finishes the payment if the gateway
    /// claimed it, depending on `outcome`.
    #[allow(clippy::too_many_arguments)]
    async fn transition_refund_outcome(
        outcome: RefundOutcome,
        old_state: LightningPayStateMachine,
        contract_id: ContractId,
        dbtx: &mut ClientSMDatabaseTransaction<'_, '_>,
        payment_hash: sha256::Hash,
        common: LightningPayCommon,
        global_context: DynGlobalClientContext,
        context: LightningClientContext,
        refund_reason: String,
    ) -> LightningPayStateMachine {
        match outcome {
            RefundOutcome::Refundable => {
                try_refund_outgoing_contract(
                    old_state,
                    common,
                    dbtx,
                    global_context,
                    refund_reason,
                    context,
                )
                .await
            }
            RefundOutcome::ClaimedByGateway(result) => {
                Self::transition_outgoing_contract_execution(
                    result,
                    old_state,
                    contract_id,
                    dbtx,
                    payment_hash,
                    common,
                    context,
                )
                .await
            }
        }
    }

    async fn gateway_pay_invoice(
        gateway: LightningGateway,
        payload: PayInvoicePayload,
        context: LightningClientContext,
        funding_time: SystemTime,
        gateway_claimed: impl Future<Output = ()>,
    ) -> Result<String, GatewayPayError> {
        // For `GATEWAY_PAY_TIMEOUT` after funding, ask the gateway to pay the
        // invoice. After that, do not start a payment the gateway has not seen,
        // because a payment that succeeds long after the user made it would be
        // unintuitive. A client that restarts late can still have a payment the
        // gateway made in time, though. Once the federation shows that the
        // gateway claimed the contract, which the gateway does only after
        // paying, ask the gateway again for the preimage. The gateway answers a
        // repeated request for the same contract with the payment it already
        // made, and it cannot start a new payment for a claimed contract. The
        // other transitions of `LightningPayFunded` end the wait: the contract
        // times out at `timelock`, or the gateway cancels it.
        let can_start_payment = || {
            fedimint_core::time::now()
                .duration_since(funding_time)
                .unwrap_or_default()
                < GATEWAY_PAY_TIMEOUT
        };
        if let Some(result) =
            Self::ask_gateway(&gateway, &payload, &context, can_start_payment).await
        {
            return result;
        }

        gateway_claimed.await;
        Self::ask_gateway(&gateway, &payload, &context, || true)
            .await
            .expect("Asking the gateway only stops when told to")
    }

    /// Asks the gateway for the preimage until it returns one, retrying with a
    /// backoff of up to 10 seconds between attempts, as the send state machine
    /// of the `lnv2` client does. Returns `None` without asking again once
    /// `keep_asking` returns false.
    async fn ask_gateway(
        gateway: &LightningGateway,
        payload: &PayInvoicePayload,
        context: &LightningClientContext,
        keep_asking: impl Fn() -> bool,
    ) -> Option<Result<String, GatewayPayError>> {
        util::retry("gateway-pay-invoice", api_networking_backoff(), || async {
            if !keep_asking() {
                return Ok(None);
            }
            match context
                .gateway_conn
                .pay_invoice(gateway.clone(), payload.clone())
                .await
                .and_then(|preimage| {
                    verify_gateway_preimage(&preimage, payload.payment_data.payment_hash())?;
                    Ok(preimage)
                }) {
                Ok(preimage) => Ok(Some(Ok(preimage))),
                // Retrying cannot help when the federation has no such contract
                Err(GatewayPayError::OutgoingContractError) => {
                    Ok(Some(Err(GatewayPayError::OutgoingContractError)))
                }
                Err(err) => Err(err),
            }
        })
        .await
        .expect("Number of retries has no limit")
    }

    async fn transition_outgoing_contract_execution(
        result: Result<String, GatewayPayError>,
        old_state: LightningPayStateMachine,
        contract_id: ContractId,
        dbtx: &mut ClientSMDatabaseTransaction<'_, '_>,
        payment_hash: sha256::Hash,
        common: LightningPayCommon,
        context: LightningClientContext,
    ) -> LightningPayStateMachine {
        match result {
            Ok(preimage) => {
                set_payment_result(
                    &mut dbtx.module_tx(),
                    payment_hash,
                    PayType::Lightning(old_state.common.operation_id),
                    contract_id,
                    common.gateway_fee,
                )
                .await;

                // client_ctx is None for the gateway since it does not emit the
                // client events
                if let Some(ref client_ctx) = context.client_ctx
                    && let Some(preimage_bytes) = fedimint_core::hex::decode(&preimage)
                        .ok()
                        .and_then(|bytes| <[u8; 32]>::try_from(bytes).ok())
                {
                    client_ctx
                        .log_event(
                            &mut dbtx.module_tx(),
                            crate::events::SendPaymentUpdateEvent {
                                operation_id: old_state.common.operation_id,
                                status: crate::events::SendPaymentStatus::Success(preimage_bytes),
                            },
                        )
                        .await;
                }

                LightningPayStateMachine {
                    common: old_state.common,
                    state: LightningPayStates::Success(preimage),
                }
            }
            Err(e) => LightningPayStateMachine {
                common: old_state.common,
                state: LightningPayStates::Failure(e.to_string()),
            },
        }
    }
}

#[derive(Debug, Clone, Eq, PartialEq, Hash, Decodable, Encodable)]
// Deprecated: SM skips over this state now and will retry payments until
// cancellation or timeout
pub struct LightningPayRefundable {
    contract_id: ContractId,
    pub block_timelock: u32,
    pub error: GatewayPayError,
}

impl LightningPayRefundable {
    fn transitions(
        &self,
        common: LightningPayCommon,
        context: LightningClientContext,
        global_context: DynGlobalClientContext,
    ) -> Vec<StateTransition<LightningPayStateMachine>> {
        let contract_id = self.contract_id;
        let timeout_global_context = global_context.clone();
        let timeout_common = common.clone();
        let timelock = self.block_timelock;
        let cancel_context = context.clone();
        let timeout_context = context;
        vec![
            StateTransition::new(
                await_contract_cancelled(contract_id, global_context.clone()),
                move |dbtx, (), old_state| {
                    let cancel_context = cancel_context.clone();
                    Box::pin(try_refund_outgoing_contract(
                        old_state,
                        common.clone(),
                        dbtx,
                        global_context.clone(),
                        format!("Refundable: Gateway cancelled contract: {contract_id}"),
                        cancel_context,
                    ))
                },
            ),
            StateTransition::new(
                await_contract_timeout(timeout_global_context.clone(), timelock),
                move |dbtx, (), old_state| {
                    let timeout_context = timeout_context.clone();
                    Box::pin(try_refund_outgoing_contract(
                        old_state,
                        timeout_common.clone(),
                        dbtx,
                        timeout_global_context.clone(),
                        format!(
                            "Refundable: Outgoing contract timed out. ContractId: {contract_id} BlockHeight: {timelock}"
                        ),
                        timeout_context,
                    ))
                },
            ),
        ]
    }
}

/// Checks that the hex `preimage` a gateway returned hashes to `payment_hash`.
///
/// A mismatch is reported as a gateway error, like any other failed gateway
/// response, so the payment stays `Funded` and is refunded on cancellation or
/// timeout.
fn verify_gateway_preimage(
    preimage: &str,
    payment_hash: sha256::Hash,
) -> Result<(), GatewayPayError> {
    let matches = fedimint_core::hex::decode(preimage)
        .is_ok_and(|bytes| sha256::Hash::hash(&bytes) == payment_hash);
    if matches {
        Ok(())
    } else {
        Err(GatewayPayError::GatewayInternalError {
            error_code: None,
            error_message: format!(
                "Gateway returned preimage {preimage} that does not match payment hash {payment_hash}"
            ),
        })
    }
}

/// Waits for a contract with `contract_id` to be cancelled by the gateway.
async fn await_contract_cancelled(contract_id: ContractId, global_context: DynGlobalClientContext) {
    loop {
        // If we fail to get the contract from the federation, we need to keep
        // retrying until we successfully do.
        match global_context
            .module_api()
            .wait_outgoing_contract_cancelled(contract_id)
            .await
        {
            Ok(_) => return,
            Err(error) => {
                info!(target: LOG_CLIENT_MODULE_LN, err = %error.fmt_compact(), "Error waiting for outgoing contract to be cancelled");
            }
        }

        sleep(RETRY_DELAY).await;
    }
}

/// What the client finds once it may refund its outgoing contract, after the
/// timelock passed or the gateway cancelled the contract.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
enum RefundOutcome {
    /// The contract still holds the funds, so the client refunds them.
    Refundable,
    /// The gateway claimed the contract, so it paid the invoice. Holds the
    /// gateway's answer to the request for the preimage.
    ClaimedByGateway(Result<String, GatewayPayError>),
}

/// Waits until the federation shows that the gateway claimed the outgoing
/// contract. The gateway claims the contract only after paying the invoice.
async fn await_gateway_claim(global_context: DynGlobalClientContext, contract_id: ContractId) {
    let mut check_intervals = custom_backoff(
        Duration::from_secs(1),
        GATEWAY_CLAIM_MAX_CHECK_INTERVAL,
        None,
    );
    while !outgoing_contract_claimed(&global_context, contract_id).await {
        sleep(
            check_intervals
                .next()
                .unwrap_or(GATEWAY_CLAIM_MAX_CHECK_INTERVAL),
        )
        .await;
    }
}

/// Owned version of [`outgoing_contract_claimed`], for use as the
/// `gateway_claimed` check of [`LightningPayFunded::await_refund_outcome`].
async fn await_contract_claimed_check(
    global_context: DynGlobalClientContext,
    contract_id: ContractId,
) -> bool {
    outgoing_contract_claimed(&global_context, contract_id).await
}

/// Returns whether the gateway claimed the outgoing contract `contract_id`,
/// which leaves it without funds. Asks the federation again until it answers.
/// A contract the federation does not know counts as not claimed.
async fn outgoing_contract_claimed(
    global_context: &DynGlobalClientContext,
    contract_id: ContractId,
) -> bool {
    loop {
        match global_context
            .module_api()
            .fetch_contract(contract_id)
            .await
        {
            Ok(Some(account)) => return account.amount == Amount::ZERO,
            Ok(None) => return false,
            Err(error) => {
                info!(
                    target: LOG_CLIENT_MODULE_LN,
                    err = %error.fmt_compact(),
                    %contract_id,
                    "Error fetching the outgoing contract"
                );
            }
        }

        sleep(RETRY_DELAY).await;
    }
}

/// Waits until a specific block height at which the contract will be able to be
/// reclaimed.
async fn await_contract_timeout(global_context: DynGlobalClientContext, timelock: u32) {
    global_context
        .module_api()
        .wait_block_height(u64::from(timelock))
        .await;
}

/// Claims a refund for an expired or cancelled outgoing contract
///
/// This can be necessary when the Lightning gateway cannot route the
/// payment, is malicious or offline. The function returns the out point
/// of the e-cash output generated as change.
async fn try_refund_outgoing_contract(
    old_state: LightningPayStateMachine,
    common: LightningPayCommon,
    dbtx: &mut ClientSMDatabaseTransaction<'_, '_>,
    global_context: DynGlobalClientContext,
    error_reason: String,
    context: LightningClientContext,
) -> LightningPayStateMachine {
    let contract_data = common.contract;
    let (refund_key, refund_input) = (
        contract_data.recovery_key,
        contract_data.contract_account.refund(),
    );

    let refund_client_input = ClientInput::<LightningInput> {
        input: refund_input,
        amounts: Amounts::new_bitcoin(contract_data.contract_account.amount),
        keys: vec![refund_key],
    };

    let change_range = global_context
        .claim_inputs(
            dbtx, // The input of the refund tx is managed by this state machine, so no new state
            // machines need to be created
            ClientInputBundle::new_no_sm(vec![refund_client_input]),
        )
        .await
        .expect("Cannot claim input, additional funding needed");

    // client_ctx is None for the gateway since it does not emit the client
    // events
    if let Some(ref client_ctx) = context.client_ctx {
        client_ctx
            .log_event(
                &mut dbtx.module_tx(),
                crate::events::SendPaymentUpdateEvent {
                    operation_id: old_state.common.operation_id,
                    status: crate::events::SendPaymentStatus::Refunded,
                },
            )
            .await;
    }

    LightningPayStateMachine {
        common: old_state.common,
        state: LightningPayStates::Refund(LightningPayRefund {
            txid: change_range.txid(),
            out_points: change_range.into_iter().collect(),
            error_reason,
        }),
    }
}

#[derive(Debug, Clone, Eq, PartialEq, Hash, Decodable, Encodable)]
pub struct LightningPayRefund {
    pub txid: TransactionId,
    pub out_points: Vec<OutPoint>,
    pub error_reason: String,
}

#[derive(Debug, Clone, Eq, PartialEq, Hash, Serialize, Deserialize, Decodable, Encodable)]
pub struct PayInvoicePayload {
    pub federation_id: FederationId,
    pub contract_id: ContractId,
    /// Metadata on how to obtain the preimage
    pub payment_data: PaymentData,
    pub preimage_auth: sha256::Hash,
}

impl PayInvoicePayload {
    fn new(common: LightningPayCommon) -> Self {
        Self {
            contract_id: common.contract.contract_account.contract.contract_id(),
            federation_id: common.federation_id,
            preimage_auth: common.preimage_auth,
            payment_data: PaymentData::Invoice(common.invoice),
        }
    }

    fn new_pruned(common: LightningPayCommon) -> Self {
        Self {
            contract_id: common.contract.contract_account.contract.contract_id(),
            federation_id: common.federation_id,
            preimage_auth: common.preimage_auth,
            payment_data: PaymentData::PrunedInvoice(
                common.invoice.try_into().expect("Invoice has amount"),
            ),
        }
    }
}

/// Data needed to pay an invoice, may be the whole invoice or only the required
/// parts of it.
#[derive(Debug, Clone, Eq, PartialEq, Hash, Serialize, Deserialize, Decodable, Encodable)]
#[serde(rename_all = "snake_case")]
pub enum PaymentData {
    Invoice(Bolt11Invoice),
    PrunedInvoice(PrunedInvoice),
}

impl PaymentData {
    pub fn amount(&self) -> Option<Amount> {
        match self {
            PaymentData::Invoice(invoice) => {
                invoice.amount_milli_satoshis().map(Amount::from_msats)
            }
            PaymentData::PrunedInvoice(PrunedInvoice { amount, .. }) => Some(*amount),
        }
    }

    pub fn destination(&self) -> secp256k1::PublicKey {
        match self {
            PaymentData::Invoice(invoice) => invoice
                .payee_pub_key()
                .copied()
                .unwrap_or_else(|| invoice.recover_payee_pub_key()),
            PaymentData::PrunedInvoice(PrunedInvoice { destination, .. }) => *destination,
        }
    }

    pub fn payment_hash(&self) -> sha256::Hash {
        match self {
            PaymentData::Invoice(invoice) => *invoice.payment_hash(),
            PaymentData::PrunedInvoice(PrunedInvoice { payment_hash, .. }) => *payment_hash,
        }
    }

    pub fn route_hints(&self) -> Vec<RouteHint> {
        match self {
            PaymentData::Invoice(invoice) => {
                invoice.route_hints().into_iter().map(Into::into).collect()
            }
            PaymentData::PrunedInvoice(PrunedInvoice { route_hints, .. }) => route_hints.clone(),
        }
    }

    pub fn is_expired(&self) -> bool {
        self.expiry_timestamp() < duration_since_epoch().as_secs()
    }

    /// Returns the expiry timestamp in seconds since the UNIX epoch
    pub fn expiry_timestamp(&self) -> u64 {
        match self {
            PaymentData::Invoice(invoice) => invoice.expires_at().map_or(u64::MAX, |t| t.as_secs()),
            PaymentData::PrunedInvoice(PrunedInvoice {
                expiry_timestamp, ..
            }) => *expiry_timestamp,
        }
    }
}

#[cfg(test)]
mod tests;
