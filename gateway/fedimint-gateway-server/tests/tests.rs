//! Gateway integration test suite
//!
//! This crate contains integration tests for the gateway API
//! and business logic.
mod federation_name;

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use anyhow::Context;
use assert_matches::assert_matches;
use bitcoin::hashes::{Hash, sha256};
use fedimint_api_client::api::ServerError;
use fedimint_client::ClientHandleArc;
use fedimint_client::error::{OperationLookupError, TransactionSubmitError};
use fedimint_client::transaction::{
    ClientInput, ClientInputBundle, ClientOutput, ClientOutputBundle, TransactionBuilder,
};
use fedimint_client_module::module::OutPointRange;
use fedimint_core::config::FederationId;
use fedimint_core::core::{Account, IntoDynInstance, OperationId};
use fedimint_core::db::IDatabaseTransactionOpsCoreTyped;
use fedimint_core::encoding::Encodable;
use fedimint_core::module::{AmountUnit, Amounts};
use fedimint_core::task::{TaskGroup, sleep_in_test, timeout};
use fedimint_core::time::{duration_since_epoch, now};
use fedimint_core::util::{NextOrPending, SafeUrl, backoff_util, retry};
use fedimint_core::{
    Amount, OutPoint, TransactionId, apply, async_trait_maybe_send, msats, sats, secp256k1,
};
use fedimint_dummy_client::{DummyClientInit, DummyClientModule};
use fedimint_dummy_server::DummyInit;
use fedimint_eventlog::{Event, EventLogIdPrefixAll, UnorderedEventLogIdPrefixAll};
use fedimint_gateway_common::{
    LightningInfo, PaymentLogPayload, SetFeesPayload, SetPaymentPolicyPayload,
};
use fedimint_gateway_server::{Gateway, GatewayState};
use fedimint_gateway_ui::IAdminGateway;
use fedimint_gw_client::pay::{
    OutgoingContractError, OutgoingPaymentError, OutgoingPaymentErrorType,
};
use fedimint_gw_client::{
    GatewayClientModule, GatewayExtPayStates, GatewayExtReceiveStates, GatewayMeta,
    GatewayPayInvoiceError, HandleDirectSwapError, HandleInterceptedHtlcError, Htlc,
    SwapParameters,
};
use fedimint_gwv2_client::events::{
    CompleteLightningPaymentSucceeded, IncomingPaymentStarted, IncomingPaymentSucceeded,
    OutgoingPaymentStarted, OutgoingPaymentSucceeded,
};
use fedimint_gwv2_client::{
    FinalReceiveState, GatewayClientModuleV2, GatewayClientStateMachinesV2, GatewayOperationMetaV2,
    GatewaySendPaymentError, IncomingCircuitKey, RelayDirectSwapError,
};
use fedimint_lightning::{InterceptPaymentRequest, LightningRpcError};
use fedimint_ln_client::api::LnFederationApi;
use fedimint_ln_client::incoming::IncomingSmError;
use fedimint_ln_client::pay::{GatewayPayError, PayInvoicePayload, PaymentData};
use fedimint_ln_client::{
    LightningClientInit, LightningClientModule, LightningOperationMeta,
    LightningOperationMetaVariant, LnPayState, LnReceiveState, MockGatewayConnection,
    OutgoingLightningPayment, PayBolt11InvoiceError, PayType,
};
use fedimint_ln_common::contracts::incoming::IncomingContractOffer;
use fedimint_ln_common::contracts::outgoing::OutgoingContractAccount;
use fedimint_ln_common::contracts::{
    ContractId, EncryptedPreimage, FundedContract, Preimage, PreimageKey,
};
use fedimint_ln_common::{LightningGateway, LightningInput, LightningOutput, PrunedInvoice};
use fedimint_ln_server::LightningInit;
use fedimint_lnv2_common::contracts::{IncomingContract, OutgoingContract, PaymentImage};
use fedimint_lnv2_common::gateway_api::{
    CreateBolt11InvoicePayload, GatewayConnection, PaymentFee, RoutingInfo, SendPaymentPayload,
};
use fedimint_lnv2_common::{
    Bolt11InvoiceDescription as Bolt11InvoiceDescriptionV2, LightningInvoice,
};
use fedimint_logging::LOG_TEST;
use fedimint_testing::btc::BitcoinTest;
use fedimint_testing::db::BYTE_33;
use fedimint_testing::federation::FederationTest;
use fedimint_testing::fixtures::Fixtures;
use fedimint_testing::ln::{FakeLightningTest, MOCK_INVOICE_PREIMAGE};
use fedimint_unknown_server::UnknownInit;
use futures::{Future, StreamExt};
use itertools::Itertools;
use lightning_invoice::{
    Bolt11Invoice, Bolt11InvoiceDescription, Currency, Description, InvoiceBuilder, PaymentSecret,
    RoutingFees,
};
use secp256k1::schnorr::Signature;
use secp256k1::{Keypair, PublicKey, SecretKey};
use tpe::G1Affine;
use tracing::info;

async fn user_pay_invoice(
    ln_module: &LightningClientModule,
    invoice: Bolt11Invoice,
    gateway_id: &PublicKey,
) -> anyhow::Result<OutgoingLightningPayment> {
    ln_module.update_gateway_cache().await?;
    let gateway = ln_module.select_gateway(gateway_id).await;
    Ok(ln_module.pay_bolt11_invoice(gateway, invoice, ()).await?)
}

fn fixtures() -> Fixtures {
    info!(target: LOG_TEST, "Setting up fixtures");
    let fixtures =
        Fixtures::new_primary(DummyClientInit, DummyInit).with_server_only_module(UnknownInit);
    let fixtures = fixtures.with_module(
        LightningClientInit {
            gateway_conn: Some(Arc::new(MockGatewayConnection)),
        },
        LightningInit,
    );

    fixtures.with_module(
        fedimint_lnv2_client::LightningClientInit::default(),
        fedimint_lnv2_server::LightningInit,
    )
}

async fn single_federation_test<B>(
    f: impl FnOnce(
        Gateway,
        FakeLightningTest,
        FederationTest,
        ClientHandleArc, // User Client
        Arc<dyn BitcoinTest>,
    ) -> B
    + Copy,
) -> anyhow::Result<()>
where
    B: Future<Output = anyhow::Result<()>>,
{
    let fixtures = fixtures();
    let other_ln = FakeLightningTest::new();

    let fed = fixtures.new_fed_degraded().await;
    let gateway = fixtures.new_gateway().await;
    fed.connect_gateway(&gateway).await;
    let user_client = fed.new_client().await;

    // if lightning module is present, update the gateway cache
    if let Ok(ln_client) = user_client.get_first_module::<LightningClientModule>() {
        let _ = ln_client.update_gateway_cache().await;
    }

    let bitcoin = fixtures.bitcoin();
    f(gateway, other_ln, fed, user_client, bitcoin).await?;

    Ok(())
}

async fn multi_federation_test<B>(
    f: impl FnOnce(Gateway, FederationTest, FederationTest, Arc<dyn BitcoinTest>) -> B + Copy,
) -> anyhow::Result<()>
where
    B: Future<Output = anyhow::Result<()>>,
{
    let fixtures = fixtures();
    let fed1 = fixtures.new_fed_degraded().await;
    let fed2 = fixtures.new_fed_degraded().await;
    let gateway = fixtures.new_gateway().await;

    f(gateway, fed1, fed2, fixtures.bitcoin()).await?;
    Ok(())
}

fn sha256(data: &[u8]) -> sha256::Hash {
    sha256::Hash::hash(data)
}

/// Helper function for constructing the `PaymentData` that the gateway uses to
/// pay the invoice. LND supports "private" payments where the description is
/// stripped from the invoice.
fn get_payment_data(gateway: Option<LightningGateway>, invoice: Bolt11Invoice) -> PaymentData {
    match gateway {
        Some(g) if g.supports_private_payments => {
            let pruned_invoice: PrunedInvoice = invoice.try_into().expect("Invoice has amount");
            PaymentData::PrunedInvoice(pruned_invoice)
        }
        _ => PaymentData::Invoice(invoice),
    }
}

/// Test helper function for paying a valid BOLT11 invoice with a gateway
/// specified by `gateway_id`.
async fn gateway_pay_valid_invoice(
    invoice: Bolt11Invoice,
    user_client: &ClientHandleArc,
    gateway_client: &ClientHandleArc,
    gateway_id: &PublicKey,
) -> anyhow::Result<()> {
    let user_lightning_module = &user_client.get_first_module::<LightningClientModule>()?;
    let gateway = user_lightning_module.select_gateway(gateway_id).await;

    // User client pays test invoice
    let OutgoingLightningPayment {
        payment_type,
        contract_id,
        fee: _,
    } = user_pay_invoice(user_lightning_module, invoice.clone(), gateway_id).await?;
    match payment_type {
        PayType::Lightning(pay_op) => {
            let mut pay_sub = user_lightning_module
                .subscribe_ln_pay(pay_op)
                .await?
                .into_stream();
            assert_eq!(pay_sub.ok().await?, LnPayState::Created);
            let funded = pay_sub.ok().await?;
            assert_matches!(funded, LnPayState::Funded { .. });

            let payload = PayInvoicePayload {
                federation_id: user_client.federation_id(),
                contract_id,
                payment_data: get_payment_data(gateway, invoice),
                preimage_auth: Hash::hash(&[0; 32]),
            };

            let gw_pay_op = gateway_client
                .get_first_module::<GatewayClientModule>()?
                .gateway_pay_bolt11_invoice(payload)
                .await?;
            let mut gw_pay_sub = gateway_client
                .get_first_module::<GatewayClientModule>()?
                .gateway_subscribe_ln_pay(gw_pay_op)
                .await?
                .into_stream();
            assert_eq!(gw_pay_sub.ok().await?, GatewayExtPayStates::Created);
            assert_matches!(gw_pay_sub.ok().await?, GatewayExtPayStates::Preimage { .. });

            // With simplified dummy module, balance is updated automatically
            // when create_final_inputs_and_outputs is called
            match gw_pay_sub.ok().await? {
                GatewayExtPayStates::Success { .. } => {}
                _ => {
                    panic!("Gateway pay state machine was not successful");
                }
            }
        }
        _ => panic!("Expected Lightning payment!"),
    }
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn test_gateway_client_pay_valid_invoice() -> anyhow::Result<()> {
    single_federation_test(
        |gateway, other_lightning_client, fed, user_client, _| async move {
            let gateway_client = gateway.select_client(fed.id()).await?.into_value();
            // Give user_client initial balance
            let dummy_module = user_client.get_first_module::<DummyClientModule>()?;
            dummy_module
                .mock_receive(sats(1000), AmountUnit::BITCOIN)
                .await;
            assert_eq!(
                user_client.get_balance_for_btc(Account::Primary).await?,
                sats(1000)
            );

            // Create test invoice
            let invoice = other_lightning_client.invoice(sats(250), None)?;
            let gw_fee = gateway
                .handle_get_info()
                .await?
                .federations
                .first()
                .expect("Only one federation")
                .config
                .lightning_fee;
            let outgoing_fee = gw_fee.fee(250000);

            gateway_pay_valid_invoice(
                invoice,
                &user_client,
                &gateway_client,
                &gateway.http_gateway_id().await,
            )
            .await?;

            assert_eq!(
                user_client.get_balance_for_btc(Account::Primary).await?,
                sats(1000 - 250)
                    .checked_sub(outgoing_fee)
                    .expect("Should not be negative")
            );
            assert_eq!(
                gateway_client.get_balance_for_btc(Account::Primary).await?,
                sats(250)
                    .checked_add(outgoing_fee)
                    .expect("Should not wrap around")
            );

            Ok(())
        },
    )
    .await
}

#[tokio::test(flavor = "multi_thread")]
async fn gateway_info_lists_federations_while_lightning_is_disconnected() -> anyhow::Result<()> {
    single_federation_test(|gateway, _, fed, _, _| async move {
        gateway
            .set_gateway_state_out_of_band(GatewayState::Disconnected)
            .await;

        let info = gateway.handle_get_info().await?;
        assert_eq!(info.gateway_state, "Disconnected");
        assert_matches!(info.lightning_info, LightningInfo::NotConnected);
        assert_eq!(
            info.federations
                .iter()
                .map(|federation| federation.federation_id)
                .collect::<Vec<_>>(),
            vec![fed.id()]
        );
        Ok(())
    })
    .await
}

#[tokio::test(flavor = "multi_thread")]
async fn test_gateway_enforces_fees() -> anyhow::Result<()> {
    single_federation_test(
        |gateway, other_lightning_client, fed, user_client, _| async move {
            // Give user_client initial balance
            let dummy_module = user_client.get_first_module::<DummyClientModule>()?;
            dummy_module
                .mock_receive(sats(1000), AmountUnit::BITCOIN)
                .await;
            assert_eq!(
                user_client.get_balance_for_btc(Account::Primary).await?,
                sats(1000)
            );

            let user_lightning_module = user_client.get_first_module::<LightningClientModule>()?;
            let gateway_id = gateway.http_gateway_id().await;
            let mut lightning_gateway = user_lightning_module
                .select_gateway(&gateway_id)
                .await
                .expect("Gateway should be available");
            lightning_gateway.fees = RoutingFees {
                base_msat: 0,
                proportional_millionths: 0,
            };
            let gateway_client = gateway.select_client(fed.id()).await?.into_value();

            let invoice_amount = sats(250);
            let invoice = other_lightning_client.invoice(invoice_amount, None)?;

            // Try to pay an invoice, this should fail since the client will not set the
            // gateway's fees.
            info!(target: LOG_TEST, "### User client paying invoice");
            let OutgoingLightningPayment {
                payment_type,
                contract_id,
                fee: _,
            } = user_lightning_module
                .pay_bolt11_invoice(Some(lightning_gateway.clone()), invoice.clone(), ())
                .await
                .expect("No Lightning Payment was started");
            match payment_type {
                PayType::Lightning(pay_op) => {
                    let mut pay_sub = user_lightning_module
                        .subscribe_ln_pay(pay_op)
                        .await?
                        .into_stream();
                    assert_eq!(pay_sub.ok().await?, LnPayState::Created);
                    let funded = pay_sub.ok().await?;
                    assert_matches!(funded, LnPayState::Funded { .. });
                    info!(target: LOG_TEST, "### User client funded contract");

                    let payload = PayInvoicePayload {
                        federation_id: user_client.federation_id(),
                        contract_id,
                        payment_data: get_payment_data(Some(lightning_gateway), invoice),
                        preimage_auth: Hash::hash(&[0; 32]),
                    };

                    let gw_pay_op = gateway_client
                        .get_first_module::<GatewayClientModule>()?
                        .gateway_pay_bolt11_invoice(payload)
                        .await?;
                    let mut gw_pay_sub = gateway_client
                        .get_first_module::<GatewayClientModule>()?
                        .gateway_subscribe_ln_pay(gw_pay_op)
                        .await?
                        .into_stream();
                    assert_eq!(gw_pay_sub.ok().await?, GatewayExtPayStates::Created);
                    info!(target: LOG_TEST, "### Gateway client started payment");
                    assert_matches!(
                        gw_pay_sub.ok().await?,
                        GatewayExtPayStates::Canceled {
                            error: OutgoingPaymentError {
                                error_type: OutgoingPaymentErrorType::InvalidOutgoingContract {
                                    error: OutgoingContractError::Underfunded(_, _)
                                },
                                ..
                            }
                        }
                    );
                    info!(target: LOG_TEST, "### Gateway client canceled payment");
                }
                _ => panic!("Expected Lightning payment!"),
            }

            Ok(())
        },
    )
    .await
}

#[tokio::test(flavor = "multi_thread")]
async fn test_gateway_cannot_claim_invalid_preimage() -> anyhow::Result<()> {
    single_federation_test(
        |gateway, other_lightning_client, fed, user_client, _| async move {
            let gateway_id = gateway.http_gateway_id().await;
            let gateway_client = gateway.select_client(fed.id()).await.unwrap().into_value();
            // Give user_client initial balance
            let dummy_module = user_client.get_first_module::<DummyClientModule>().unwrap();
            dummy_module
                .mock_receive(sats(1000), AmountUnit::BITCOIN)
                .await;
            assert_eq!(
                user_client.get_balance_for_btc(Account::Primary).await?,
                sats(1000)
            );

            // Fund outgoing contract that the user client expects the gateway to pay
            let invoice = other_lightning_client.invoice(sats(250), None)?;
            let OutgoingLightningPayment {
                payment_type: _,
                contract_id,
                fee: _,
            } = user_pay_invoice(
                &user_client
                    .get_first_module::<LightningClientModule>()
                    .unwrap(),
                invoice.clone(),
                &gateway_id,
            )
            .await?;

            // Try to directly claim the outgoing contract with an invalid preimage
            let gateway_module = gateway_client.get_first_module::<GatewayClientModule>()?;

            let account = gateway_module.api.await_contract(contract_id).await;
            let outgoing_contract = match account.contract {
                FundedContract::Outgoing(contract) => OutgoingContractAccount {
                    amount: account.amount,
                    contract,
                },
                _ => {
                    panic!("Expected OutgoingContract");
                }
            };

            // Bogus preimage
            let preimage = Preimage(rand::random());
            let claim_input = outgoing_contract.claim(preimage);
            let client_input = ClientInput::<LightningInput> {
                input: claim_input,
                amounts: Amounts::new_bitcoin(outgoing_contract.amount),
                keys: vec![gateway_module.redeem_key],
            };

            let tx = TransactionBuilder::new(Account::Primary).with_inputs(
                ClientInputBundle::new_no_sm(vec![client_input]).into_dyn(gateway_module.id),
            );
            let operation_meta_gen = |_: OutPointRange| GatewayMeta::Pay {
                preimage_auth: sha256::Hash::hash(&[]),
            };
            let operation_id = OperationId(*invoice.payment_hash().as_ref());
            let txid = gateway_client
                .finalize_and_submit_transaction(
                    operation_id,
                    fedimint_ln_common::KIND.as_str(),
                    operation_meta_gen,
                    tx,
                )
                .await?
                .txid();

            // Assert that transaction with bogus preimage was rejected
            assert!(
                gateway_client
                    .transaction_updates(operation_id)
                    .await
                    .await_tx_accepted(txid)
                    .await
                    .is_err()
            );
            assert_eq!(
                gateway_client.get_balance_for_btc(Account::Primary).await?,
                sats(0)
            );
            Ok::<_, anyhow::Error>(())
        },
    )
    .await
}

#[tokio::test(flavor = "multi_thread")]
async fn test_gateway_client_pay_unpayable_invoice() -> anyhow::Result<()> {
    single_federation_test(
        |gateway, other_lightning_client, fed, user_client, _| async move {
            let gateway_id = gateway.http_gateway_id().await;
            let gateway_client = gateway.select_client(fed.id()).await?.into_value();
            // Give user client initial balance
            let dummy_module = user_client.get_first_module::<DummyClientModule>()?;
            let lightning_module = user_client.get_first_module::<LightningClientModule>()?;
            dummy_module
                .mock_receive(sats(1000), AmountUnit::BITCOIN)
                .await;
            assert_eq!(
                user_client.get_balance_for_btc(Account::Primary).await?,
                sats(1000)
            );

            // Create invoice that cannot be paid
            let invoice = other_lightning_client.unpayable_invoice(sats(250), None);

            let gateway = lightning_module.select_gateway(&gateway_id).await;

            // User client pays test invoice
            let OutgoingLightningPayment {
                payment_type,
                contract_id,
                fee: _,
            } = user_pay_invoice(&lightning_module, invoice.clone(), &gateway_id).await?;
            match payment_type {
                PayType::Lightning(pay_op) => {
                    let mut pay_sub = lightning_module
                        .subscribe_ln_pay(pay_op)
                        .await?
                        .into_stream();
                    assert_eq!(pay_sub.ok().await?, LnPayState::Created);
                    let funded = pay_sub.ok().await?;
                    assert_matches!(funded, LnPayState::Funded { .. });

                    let payload = PayInvoicePayload {
                        federation_id: user_client.federation_id(),
                        contract_id,
                        payment_data: get_payment_data(gateway, invoice),
                        preimage_auth: Hash::hash(&[0; 32]),
                    };

                    let gw_pay_op = gateway_client
                        .get_first_module::<GatewayClientModule>()?
                        .gateway_pay_bolt11_invoice(payload)
                        .await?;
                    let mut gw_pay_sub = gateway_client
                        .get_first_module::<GatewayClientModule>()?
                        .gateway_subscribe_ln_pay(gw_pay_op)
                        .await?
                        .into_stream();
                    assert_eq!(gw_pay_sub.ok().await?, GatewayExtPayStates::Created);
                    assert_matches!(gw_pay_sub.ok().await?, GatewayExtPayStates::Canceled { .. });
                }
                _ => panic!("Expected Lightning payment!"),
            }

            Ok(())
        },
    )
    .await
}

#[tokio::test(flavor = "multi_thread")]
async fn test_gateway_client_intercept_valid_htlc() -> anyhow::Result<()> {
    single_federation_test(|gateway, _, fed, user_client, _| async move {
        let gateway_id = gateway.http_gateway_id().await;
        let gateway_client = gateway.select_client(fed.id()).await?.into_value();
        // Give gateway client initial balance
        let initial_gateway_balance = sats(1000);
        let dummy_module = gateway_client.get_first_module::<DummyClientModule>()?;
        dummy_module
            .mock_receive(initial_gateway_balance, AmountUnit::BITCOIN)
            .await;
        assert_eq!(
            gateway_client.get_balance_for_btc(Account::Primary).await?,
            sats(1000)
        );

        // User client creates invoice in federation
        let invoice_amount = sats(100);
        let ln_module = user_client.get_first_module::<LightningClientModule>()?;
        let lightning_gateway = ln_module.select_gateway(&gateway_id).await;
        let desc = Description::new("description".to_string())?;
        let (_invoice_op, invoice, _) = ln_module
            .create_bolt11_invoice(
                invoice_amount,
                Bolt11InvoiceDescription::Direct(desc),
                None,
                "test intercept valid HTLC",
                lightning_gateway,
            )
            .await?;

        // Run gateway state machine
        let htlc = Htlc {
            payment_hash: *invoice.payment_hash(),
            incoming_amount_msat: Amount::from_msats(invoice.amount_milli_satoshis().unwrap()),
            outgoing_amount_msat: Amount::from_msats(invoice.amount_milli_satoshis().unwrap()),
            incoming_expiry: u32::MAX,
            short_channel_id: Some(1),
            incoming_chan_id: 2,
            htlc_id: 1,
        };
        let intercept_op = gateway_client
            .get_first_module::<GatewayClientModule>()?
            .gateway_handle_intercepted_htlc(htlc, async { Ok(0) })
            .await?;
        let mut intercept_sub = gateway_client
            .get_first_module::<GatewayClientModule>()?
            .gateway_subscribe_ln_receive(intercept_op)
            .await?
            .into_stream();
        assert_eq!(intercept_sub.ok().await?, GatewayExtReceiveStates::Funding);
        assert_matches!(
            intercept_sub.ok().await?,
            GatewayExtReceiveStates::Preimage { .. }
        );
        assert_eq!(
            initial_gateway_balance.saturating_sub(invoice_amount),
            gateway_client.get_balance_for_btc(Account::Primary).await?
        );

        Ok(())
    })
    .await
}

/// `/stop` drains the payments that are still in flight before shutting the
/// gateway down. It must not hold the state write lock while it does, because
/// finishing an incoming payment goes through `complete_htlc`, which loops on
/// `get_lightning_context` and so needs to read that same lock. Holding it
/// deadlocks the shutdown: the HTLC expires, its sender is refunded, and the
/// ecash the gateway already spent buying the preimage is gone.
#[tokio::test(flavor = "multi_thread")]
async fn test_gateway_shutdown_completes_in_flight_payment() -> anyhow::Result<()> {
    single_federation_test(|gateway, _, fed, user_client, _| async move {
        let gateway_id = gateway.http_gateway_id().await;
        let gateway_client = gateway.select_client(fed.id()).await?.into_value();
        let initial_gateway_balance = sats(1000);
        let dummy_module = gateway_client.get_first_module::<DummyClientModule>()?;
        dummy_module
            .mock_receive(initial_gateway_balance, AmountUnit::BITCOIN)
            .await;

        let invoice_amount = sats(100);
        let ln_module = user_client.get_first_module::<LightningClientModule>()?;
        let lightning_gateway = ln_module.select_gateway(&gateway_id).await;
        let desc = Description::new("description".to_string())?;
        let (_invoice_op, invoice, _) = ln_module
            .create_bolt11_invoice(
                invoice_amount,
                Bolt11InvoiceDescription::Direct(desc),
                None,
                "test shutdown with a payment in flight",
                lightning_gateway,
            )
            .await?;

        let htlc = Htlc {
            payment_hash: *invoice.payment_hash(),
            incoming_amount_msat: Amount::from_msats(invoice.amount_milli_satoshis().unwrap()),
            outgoing_amount_msat: Amount::from_msats(invoice.amount_milli_satoshis().unwrap()),
            incoming_expiry: u32::MAX,
            short_channel_id: Some(1),
            incoming_chan_id: 2,
            htlc_id: 1,
        };
        let intercept_op = gateway_client
            .get_first_module::<GatewayClientModule>()?
            .gateway_handle_intercepted_htlc(htlc, async { Ok(0) })
            .await?;
        let mut intercept_sub = gateway_client
            .get_first_module::<GatewayClientModule>()?
            .gateway_subscribe_ln_receive(intercept_op)
            .await?
            .into_stream();

        // Shut down before the payment had a chance to finish, so the drain has to
        // wait for a completion that calls `complete_htlc`. The task group is a
        // throwaway one: only the draining half of the shutdown is under test.
        timeout(
            Duration::from_secs(30),
            gateway.handle_shutdown_msg(TaskGroup::new()),
        )
        .await
        .expect("Shutdown deadlocked while draining an in-flight payment")?;

        // Shutting down is one-way, so the gateway accepts no further payments.
        assert_eq!(
            gateway.handle_get_info().await?.gateway_state,
            "ShuttingDown"
        );

        // The drained payment ran to completion, so the gateway holds the preimage
        // it paid the federation for.
        assert_eq!(intercept_sub.ok().await?, GatewayExtReceiveStates::Funding);
        assert_matches!(
            intercept_sub.ok().await?,
            GatewayExtReceiveStates::Preimage { .. }
        );
        assert_eq!(
            initial_gateway_balance.saturating_sub(invoice_amount),
            gateway_client.get_balance_for_btc(Account::Primary).await?
        );

        Ok(())
    })
    .await
}

#[tokio::test(flavor = "multi_thread")]
async fn test_gateway_client_intercept_enforces_expiry_boundary() -> anyhow::Result<()> {
    single_federation_test(|gateway, _, fed, user_client, _| async move {
        let gateway_id = gateway.http_gateway_id().await;
        let gateway_client = gateway.select_client(fed.id()).await?.into_value();
        let initial_gateway_balance = sats(1000);
        gateway_client
            .get_first_module::<DummyClientModule>()?
            .mock_receive(initial_gateway_balance, AmountUnit::BITCOIN)
            .await;

        let invoice_amount = sats(100);
        let ln_module = user_client.get_first_module::<LightningClientModule>()?;
        let lightning_gateway = ln_module.select_gateway(&gateway_id).await;
        let (_invoice_op, invoice, _) = ln_module
            .create_bolt11_invoice(
                invoice_amount,
                Bolt11InvoiceDescription::Direct(Description::new("expiry boundary".to_string())?),
                None,
                "test intercept HTLC expiry boundary",
                lightning_gateway,
            )
            .await?;
        let route_hints = invoice.route_hints();
        let route_hint_last_hops = route_hints
            .iter()
            .filter_map(|route_hint| route_hint.0.last())
            .collect::<Vec<_>>();
        assert!(!route_hint_last_hops.is_empty());
        assert!(route_hint_last_hops.iter().all(|hop| {
            hop.cltv_expiry_delta == fedimint_ln_common::LNV1_INCOMING_HTLC_ADVERTISED_EXPIRY_DELTA
        }));

        let current_block_height = 1_000;
        let htlc = Htlc {
            payment_hash: *invoice.payment_hash(),
            incoming_amount_msat: invoice_amount,
            outgoing_amount_msat: invoice_amount,
            incoming_expiry: current_block_height
                + fedimint_gw_client::LNV1_HTLC_EXPIRY_SAFETY_MARGIN,
            short_channel_id: Some(1),
            incoming_chan_id: 2,
            htlc_id: 1,
        };
        let gateway_ln_module = gateway_client.get_first_module::<GatewayClientModule>()?;

        let err = gateway_ln_module
            .gateway_handle_intercepted_htlc(htlc.clone(), async { Ok(current_block_height) })
            .await
            .expect_err("HTLC at the expiry boundary must be rejected");
        assert_matches!(err, HandleInterceptedHtlcError::UnsafeExpiry(_));
        assert_eq!(
            gateway_client.get_balance_for_btc(Account::Primary).await?,
            initial_gateway_balance
        );

        let accepted_htlc = Htlc {
            incoming_expiry: htlc.incoming_expiry + 1,
            ..htlc
        };
        let operation_id = gateway_ln_module
            .gateway_handle_intercepted_htlc(accepted_htlc, async { Ok(current_block_height) })
            .await?;
        let mut receive_updates = gateway_ln_module
            .gateway_subscribe_ln_receive(operation_id)
            .await?
            .into_stream();
        assert_eq!(
            receive_updates.ok().await?,
            GatewayExtReceiveStates::Funding
        );
        assert_matches!(
            receive_updates.ok().await?,
            GatewayExtReceiveStates::Preimage { .. }
        );
        assert_eq!(
            gateway_client.get_balance_for_btc(Account::Primary).await?,
            initial_gateway_balance.saturating_sub(invoice_amount)
        );

        Ok(())
    })
    .await
}

#[tokio::test(flavor = "multi_thread")]
async fn intercepting_reports_a_failing_block_height() -> anyhow::Result<()> {
    single_federation_test(|gateway, _, fed, user_client, _| async move {
        let gateway_id = gateway.http_gateway_id().await;
        let gateway_client = gateway.select_client(fed.id()).await?.into_value();
        let initial_gateway_balance = sats(1000);
        gateway_client
            .get_first_module::<DummyClientModule>()?
            .mock_receive(initial_gateway_balance, AmountUnit::BITCOIN)
            .await;

        let invoice_amount = sats(100);
        let ln_module = user_client.get_first_module::<LightningClientModule>()?;
        let lightning_gateway = ln_module.select_gateway(&gateway_id).await;
        let (_invoice_op, invoice, _) = ln_module
            .create_bolt11_invoice(
                invoice_amount,
                Bolt11InvoiceDescription::Direct(Description::new(
                    "failing block height".to_string(),
                )?),
                None,
                "test intercept HTLC failing block height",
                lightning_gateway,
            )
            .await?;

        let htlc = Htlc {
            payment_hash: *invoice.payment_hash(),
            incoming_amount_msat: invoice_amount,
            outgoing_amount_msat: invoice_amount,
            incoming_expiry: fedimint_gw_client::LNV1_HTLC_EXPIRY_SAFETY_MARGIN + 1,
            short_channel_id: Some(1),
            incoming_chan_id: 2,
            htlc_id: 1,
        };
        let gateway_ln_module = gateway_client.get_first_module::<GatewayClientModule>()?;

        let err = gateway_ln_module
            .gateway_handle_intercepted_htlc(htlc, async {
                Err(LightningRpcError::FailedToGetNodeInfo {
                    failure_reason: "no height".to_string(),
                })
            })
            .await
            .expect_err("a failing height lookup must not be swallowed or reported wrong");
        assert_matches!(err, HandleInterceptedHtlcError::BlockHeight(_));
        assert_eq!(
            gateway_client.get_balance_for_btc(Account::Primary).await?,
            initial_gateway_balance
        );

        Ok(())
    })
    .await
}

#[tokio::test(flavor = "multi_thread")]
async fn test_gateway_client_intercept_same_circuit_replay_is_idempotent() -> anyhow::Result<()> {
    single_federation_test(|gateway, _, fed, user_client, _| async move {
        let gateway_id = gateway.http_gateway_id().await;
        let gateway_client = gateway.select_client(fed.id()).await?.into_value();

        let initial_gateway_balance = sats(1000);
        let dummy_module = gateway_client.get_first_module::<DummyClientModule>()?;
        dummy_module
            .mock_receive(initial_gateway_balance, AmountUnit::BITCOIN)
            .await;

        let invoice_amount = sats(100);
        let ln_module = user_client.get_first_module::<LightningClientModule>()?;
        let lightning_gateway = ln_module.select_gateway(&gateway_id).await;
        let desc = Description::new("description".to_string())?;
        let (_invoice_op, invoice, _) = ln_module
            .create_bolt11_invoice(
                invoice_amount,
                Bolt11InvoiceDescription::Direct(desc),
                None,
                "test intercept same-circuit replay",
                lightning_gateway,
            )
            .await?;

        let htlc = Htlc {
            payment_hash: *invoice.payment_hash(),
            incoming_amount_msat: Amount::from_msats(invoice.amount_milli_satoshis().unwrap()),
            outgoing_amount_msat: Amount::from_msats(invoice.amount_milli_satoshis().unwrap()),
            incoming_expiry: fedimint_gw_client::LNV1_HTLC_EXPIRY_SAFETY_MARGIN + 1,
            short_channel_id: Some(1),
            incoming_chan_id: 2,
            htlc_id: 1,
        };

        let gateway_ln_module = gateway_client.get_first_module::<GatewayClientModule>()?;
        let (first, second) = tokio::join!(
            gateway_ln_module.gateway_handle_intercepted_htlc(htlc.clone(), async { Ok(0) }),
            gateway_ln_module.gateway_handle_intercepted_htlc(htlc.clone(), async { Ok(0) }),
        );
        let first_op = first?;
        let second_op = second?;
        assert_eq!(first_op, second_op);

        let active_replay_op = gateway_ln_module
            .gateway_handle_intercepted_htlc(htlc.clone(), async {
                Err(LightningRpcError::FailedToGetNodeInfo {
                    failure_reason: "backend info must not be queried for active replay"
                        .to_string(),
                })
            })
            .await?;
        assert_eq!(first_op, active_replay_op);

        let mut intercept_sub = gateway_ln_module
            .gateway_subscribe_ln_receive(first_op)
            .await?
            .into_stream();
        assert_eq!(intercept_sub.ok().await?, GatewayExtReceiveStates::Funding);
        assert_matches!(
            intercept_sub.ok().await?,
            GatewayExtReceiveStates::Preimage { .. }
        );
        assert_eq!(
            initial_gateway_balance.saturating_sub(invoice_amount),
            gateway_client.get_balance_for_btc(Account::Primary).await?
        );
        gateway_ln_module.await_completion(first_op).await;

        let terminal_replay_op = gateway_ln_module
            .gateway_handle_intercepted_htlc(htlc, async {
                Err(LightningRpcError::FailedToGetNodeInfo {
                    failure_reason: "backend info must not be queried for inactive replay"
                        .to_string(),
                })
            })
            .await?;
        assert_eq!(first_op, terminal_replay_op);
        assert_eq!(
            initial_gateway_balance.saturating_sub(invoice_amount),
            gateway_client.get_balance_for_btc(Account::Primary).await?
        );

        Ok(())
    })
    .await
}

#[tokio::test(flavor = "multi_thread")]
async fn test_gateway_client_intercept_offer_does_not_exist() -> anyhow::Result<()> {
    single_federation_test(|gateway, _, fed, _, _| async move {
        let gateway_client = gateway.select_client(fed.id()).await?.into_value();
        // Give gateway client initial balance
        let initial_gateway_balance = sats(1000);
        let dummy_module = gateway_client.get_first_module::<DummyClientModule>()?;
        dummy_module
            .mock_receive(initial_gateway_balance, AmountUnit::BITCOIN)
            .await;
        assert_eq!(
            gateway_client.get_balance_for_btc(Account::Primary).await?,
            sats(1000)
        );

        // Create HTLC that doesn't correspond to an offer in the federation
        let htlc = Htlc {
            payment_hash: sha256(&[15]),
            incoming_amount_msat: Amount::from_msats(100),
            outgoing_amount_msat: Amount::from_msats(100),
            incoming_expiry: u32::MAX,
            short_channel_id: Some(1),
            incoming_chan_id: 2,
            htlc_id: 1,
        };

        match gateway_client
            .get_first_module::<GatewayClientModule>()?
            .gateway_handle_intercepted_htlc(htlc, async { Ok(0) })
            .await
        {
            Ok(_) => panic!(
                "Expected incoming offer validation to fail because the offer does not exist"
            ),
            Err(e) => assert_matches!(
                e,
                HandleInterceptedHtlcError::IncomingContract(
                    IncomingSmError::TimeoutFetchingOffer { .. }
                )
            ),
        }

        Ok(())
    })
    .await
}

#[tokio::test(flavor = "multi_thread")]
async fn test_gateway_client_intercept_htlc_no_funds() -> anyhow::Result<()> {
    single_federation_test(|gateway, _, fed, user_client, _| async move {
        let gateway_id = gateway.http_gateway_id().await;
        let gateway_client = gateway.select_client(fed.id()).await?.into_value();
        // User client creates invoice in federation
        let ln_module = user_client.get_first_module::<LightningClientModule>()?;
        let lightning_gateway = ln_module.select_gateway(&gateway_id).await;
        let desc = Description::new("description".to_string())?;
        let (_invoice_op, invoice, _) = ln_module
            .create_bolt11_invoice(
                sats(100),
                Bolt11InvoiceDescription::Direct(desc),
                None,
                "test intercept htlc but with no funds",
                lightning_gateway,
            )
            .await?;

        // Run gateway state machine
        let htlc = Htlc {
            payment_hash: *invoice.payment_hash(),
            incoming_amount_msat: Amount::from_msats(invoice.amount_milli_satoshis().unwrap()),
            outgoing_amount_msat: Amount::from_msats(invoice.amount_milli_satoshis().unwrap()),
            incoming_expiry: u32::MAX,
            short_channel_id: Some(1),
            incoming_chan_id: 2,
            htlc_id: 1,
        };

        // Attempt to route an HTLC while the gateway has no funds
        match gateway_client
            .get_first_module::<GatewayClientModule>()?
            .gateway_handle_intercepted_htlc(htlc, async { Ok(0) })
            .await
        {
            Ok(_) => panic!("Expected incoming offer validation to fail due to lack of funds"),
            Err(e) => assert_matches!(
                e,
                HandleInterceptedHtlcError::Transaction(TransactionSubmitError::InsufficientFunds(
                    _
                ))
            ),
        }

        Ok(())
    })
    .await
}

#[tokio::test(flavor = "multi_thread")]
async fn test_gateway_client_intercept_htlc_invalid_offer() -> anyhow::Result<()> {
    single_federation_test(
        |gateway, other_lightning_client, fed, user_client, _| async move {
            let gateway_client = gateway.select_client(fed.id()).await?.into_value();
            // Give gateway client initial balance
            let initial_gateway_balance = sats(1000);
            let gateway_dummy_module = gateway_client.get_first_module::<DummyClientModule>()?;
            gateway_dummy_module
                .mock_receive(initial_gateway_balance, AmountUnit::BITCOIN)
                .await;
            assert_eq!(
                gateway_client.get_balance_for_btc(Account::Primary).await?,
                sats(1000)
            );

            // Create test invoice
            let invoice = other_lightning_client.unpayable_invoice(sats(250), None);

            // Create offer with a preimage that doesn't correspond to the payment hash of
            // the invoice
            let user_lightning_module = user_client.get_first_module::<LightningClientModule>()?;

            let amount = sats(100);
            let preimage = BYTE_33;
            let ln_output = LightningOutput::new_v0_offer(IncomingContractOffer {
                amount,
                hash: *invoice.payment_hash(),
                encrypted_preimage: EncryptedPreimage::new(
                    &PreimageKey(preimage),
                    &user_lightning_module.cfg.threshold_pub_key,
                ),
                expiry_time: None,
            });
            let client_output = ClientOutput {
                output: ln_output,
                amounts: Amounts::ZERO,
            };
            // The client's receive state machine can be empty because the gateway should
            // not fund this contract
            let tx = TransactionBuilder::new(Account::Primary).with_outputs(
                ClientOutputBundle::new_no_sm(vec![client_output])
                    .into_dyn(user_lightning_module.id),
            );
            let operation_meta_gen = |change_range: OutPointRange| LightningOperationMeta {
                variant: LightningOperationMetaVariant::Receive {
                    out_point: OutPoint {
                        txid: change_range.txid(),
                        out_idx: 0,
                    },
                    invoice: invoice.clone(),
                    gateway_id: None,
                },
                extra_meta: serde_json::to_value("test intercept HTLC with invalid offer")
                    .expect("Failed to serialize string into json"),
            };

            let operation_id = OperationId(*invoice.payment_hash().as_ref());
            let txid = user_client
                .finalize_and_submit_transaction(
                    operation_id,
                    fedimint_ln_common::KIND.as_str(),
                    operation_meta_gen,
                    tx,
                )
                .await?
                .txid();
            user_client
                .transaction_updates(operation_id)
                .await
                .await_tx_accepted(txid)
                .await
                .unwrap();

            // Run gateway state machine
            let htlc = Htlc {
                payment_hash: *invoice.payment_hash(),
                incoming_amount_msat: Amount::from_msats(invoice.amount_milli_satoshis().unwrap()),
                outgoing_amount_msat: Amount::from_msats(invoice.amount_milli_satoshis().unwrap()),
                incoming_expiry: u32::MAX,
                short_channel_id: Some(1),
                incoming_chan_id: 2,
                htlc_id: 1,
            };

            let intercept_op = gateway_client
                .get_first_module::<GatewayClientModule>()?
                .gateway_handle_intercepted_htlc(htlc, async { Ok(0) })
                .await?;
            let mut intercept_sub = gateway_client
                .get_first_module::<GatewayClientModule>()?
                .gateway_subscribe_ln_receive(intercept_op)
                .await?
                .into_stream();
            assert_matches!(intercept_sub.ok().await?, GatewayExtReceiveStates::Funding);

            match intercept_sub.ok().await? {
                GatewayExtReceiveStates::RefundSuccess {
                    out_points: _,
                    error: _,
                } => {
                    // Assert that the gateway got it's refund
                    // With simplified dummy module, balance is automatically restored
                    assert_eq!(
                        initial_gateway_balance,
                        gateway_client.get_balance_for_btc(Account::Primary).await?
                    );
                }
                unexpected_state => panic!(
                    "Gateway receive state machine entered unexpected state: {unexpected_state:?}"
                ),
            }

            Ok(())
        },
    )
    .await
}

#[tokio::test(flavor = "multi_thread")]
async fn test_gateway_cannot_pay_expired_invoice() -> anyhow::Result<()> {
    single_federation_test(
        |gateway, other_lightning_client, _fed, user_client, _| async move {
            let gateway_id = gateway.http_gateway_id().await;
            let invoice = other_lightning_client
                .invoice(sats(1000), 1.into())
                .unwrap();
            assert_eq!(invoice.expiry_time(), Duration::from_secs(1));

            // at seconds granularity, must wait `expiry + 1s` to make sure expired
            sleep_in_test("waiting for invoice to expire", Duration::from_secs(2)).await;

            // Give user_client initial balance
            let dummy_module = user_client.get_first_module::<DummyClientModule>()?;
            dummy_module
                .mock_receive(sats(2000), AmountUnit::BITCOIN)
                .await;
            assert_eq!(
                user_client.get_balance_for_btc(Account::Primary).await?,
                sats(2000)
            );

            // User client attempts to pay the expired invoice — should be
            // rejected immediately by the client-side expiry check.
            let lightning_module = user_client.get_first_module::<LightningClientModule>()?;
            let error = user_pay_invoice(&lightning_module, invoice.clone(), &gateway_id)
                .await
                .expect_err("Payment of expired invoice should fail");
            assert_matches!(
                error.downcast_ref::<PayBolt11InvoiceError>(),
                Some(PayBolt11InvoiceError::InvoiceExpired)
            );

            // Balance should be unchanged since no contract was created
            assert_eq!(
                user_client.get_balance_for_btc(Account::Primary).await?,
                sats(2000)
            );

            Ok(())
        },
    )
    .await
}

/// Funds an outgoing contract for `invoice` through the user client while the
/// invoice is still valid, returning the `PayInvoicePayload` a test can hand
/// to `gateway_pay_bolt11_invoice` after letting the invoice expire.
async fn funded_lnv1_pay_payload(
    user_client: &ClientHandleArc,
    invoice: Bolt11Invoice,
    gateway_id: &PublicKey,
) -> anyhow::Result<PayInvoicePayload> {
    let user_lightning_module = user_client.get_first_module::<LightningClientModule>()?;
    let lightning_gateway = user_lightning_module.select_gateway(gateway_id).await;

    let OutgoingLightningPayment {
        payment_type,
        contract_id,
        fee: _,
    } = user_pay_invoice(&user_lightning_module, invoice.clone(), gateway_id).await?;
    let PayType::Lightning(pay_op) = payment_type else {
        panic!("Expected Lightning payment!");
    };
    let mut pay_sub = user_lightning_module
        .subscribe_ln_pay(pay_op)
        .await?
        .into_stream();
    assert_eq!(pay_sub.ok().await?, LnPayState::Created);
    assert_matches!(pay_sub.ok().await?, LnPayState::Funded { .. });

    Ok(PayInvoicePayload {
        federation_id: user_client.federation_id(),
        contract_id,
        payment_data: get_payment_data(lightning_gateway, invoice),
        preimage_auth: Hash::hash(&[0; 32]),
    })
}

/// The restart-forfeiture scenario on LNv1's Lightning rail: the gateway
/// dispatches the payment, restarts, and its `PayInvoice` state machine
/// re-runs validation only after the invoice has expired. The node still
/// knows the payment, so the recorded expiry refusal must step aside and the
/// state machine must resume to the preimage and claim the contract --
/// cancelling instead would refund the user while the dispatched payment
/// settles, leaving the gateway out of pocket.
#[tokio::test(flavor = "multi_thread")]
async fn lnv1_pay_resumes_expired_invoice_already_dispatched() -> anyhow::Result<()> {
    single_federation_test(
        |gateway, other_lightning_client, fed, user_client, _| async move {
            let gateway_id = gateway.http_gateway_id().await;
            let gateway_client = gateway.select_client(fed.id()).await?.into_value();
            user_client
                .get_first_module::<DummyClientModule>()?
                .mock_receive(sats(1000), AmountUnit::BITCOIN)
                .await;

            let invoice = other_lightning_client.invoice(sats(250), Some(5))?;
            let payload =
                funded_lnv1_pay_payload(&user_client, invoice.clone(), &gateway_id).await?;

            // The pre-restart dispatch: the gateway's own node pays the
            // invoice, so its outbound store knows the payment hash the way
            // a real node would after a crash mid-payment.
            gateway
                .get_lightning_context()
                .await?
                .lnrpc
                .pay(invoice.clone(), 0, Amount::ZERO)
                .await?;

            sleep_in_test(
                "waiting for the dispatched invoice to expire",
                Duration::from_secs(6),
            )
            .await;
            // Guards against the invoice fixture outliving the wait, which
            // would make this test pass without exercising the gate at all.
            assert!(invoice.would_expire(duration_since_epoch()));

            let gw_pay_op = gateway_client
                .get_first_module::<GatewayClientModule>()?
                .gateway_pay_bolt11_invoice(payload)
                .await?;
            let mut gw_pay_sub = gateway_client
                .get_first_module::<GatewayClientModule>()?
                .gateway_subscribe_ln_pay(gw_pay_op)
                .await?
                .into_stream();
            assert_eq!(gw_pay_sub.ok().await?, GatewayExtPayStates::Created);
            assert_matches!(gw_pay_sub.ok().await?, GatewayExtPayStates::Preimage { .. });
            assert_matches!(gw_pay_sub.ok().await?, GatewayExtPayStates::Success { .. });

            Ok(())
        },
    )
    .await
}

/// The other side of LNv1's expiry gate: an expired invoice whose payment was
/// never dispatched anywhere must still cancel the outgoing contract with
/// `InvoiceExpired`, so the user's escrow is returned.
#[tokio::test(flavor = "multi_thread")]
async fn lnv1_pay_cancels_expired_invoice_never_dispatched() -> anyhow::Result<()> {
    single_federation_test(
        |gateway, other_lightning_client, fed, user_client, _| async move {
            let gateway_id = gateway.http_gateway_id().await;
            let gateway_client = gateway.select_client(fed.id()).await?.into_value();
            user_client
                .get_first_module::<DummyClientModule>()?
                .mock_receive(sats(1000), AmountUnit::BITCOIN)
                .await;

            let invoice = other_lightning_client.invoice(sats(250), Some(5))?;
            let payload =
                funded_lnv1_pay_payload(&user_client, invoice.clone(), &gateway_id).await?;

            sleep_in_test(
                "waiting for the undispatched invoice to expire",
                Duration::from_secs(6),
            )
            .await;
            assert!(invoice.would_expire(duration_since_epoch()));

            let gw_pay_op = gateway_client
                .get_first_module::<GatewayClientModule>()?
                .gateway_pay_bolt11_invoice(payload)
                .await?;
            let mut gw_pay_sub = gateway_client
                .get_first_module::<GatewayClientModule>()?
                .gateway_subscribe_ln_pay(gw_pay_op)
                .await?
                .into_stream();
            assert_eq!(gw_pay_sub.ok().await?, GatewayExtPayStates::Created);
            assert_matches!(
                gw_pay_sub.ok().await?,
                GatewayExtPayStates::Canceled {
                    error: OutgoingPaymentError {
                        error_type: OutgoingPaymentErrorType::InvalidOutgoingContract {
                            error: OutgoingContractError::InvoiceExpired(_)
                        },
                        ..
                    }
                }
            );

            Ok(())
        },
    )
    .await
}

/// `/pay_invoice` is unauthenticated and its `payment_data` is caller-supplied,
/// so an amountless BOLT11 invoice reaches `gateway_pay_bolt11_invoice`
/// directly. It must be rejected as an error rather than panicking: the
/// gateway's iroh dispatch spawns handlers on the root task group, where a
/// panic takes down the whole `gatewayd` process.
///
/// No contract has to exist for this — `contract_id` only seeds the
/// `OperationId`, and nothing looks it up before the amount is read.
#[tokio::test(flavor = "multi_thread")]
async fn test_gateway_rejects_amountless_invoice() -> anyhow::Result<()> {
    single_federation_test(|gateway, _, fed, user_client, _| async move {
        let gateway_client = gateway.select_client(fed.id()).await?.into_value();

        let ctx = secp256k1::Secp256k1::new();
        let keypair = Keypair::from_secret_key(&ctx, &SecretKey::from_slice(&[1; 32])?);
        let amountless_invoice = InvoiceBuilder::new(Currency::Regtest)
            .payee_pub_key(keypair.public_key())
            .description(String::new())
            .payment_hash(sha256(&[0; 32]))
            .current_timestamp()
            .min_final_cltv_expiry_delta(0)
            .payment_secret(PaymentSecret([0; 32]))
            .build_signed(|m| ctx.sign_ecdsa_recoverable(m, &SecretKey::from_keypair(&keypair)))?;
        assert!(
            amountless_invoice.amount_milli_satoshis().is_none(),
            "Invoice must carry no amount for this test to be meaningful"
        );

        let payload = PayInvoicePayload {
            federation_id: user_client.federation_id(),
            contract_id: ContractId::from_raw_hash(sha256(&[42; 32])),
            payment_data: PaymentData::Invoice(amountless_invoice),
            preimage_auth: Hash::hash(&[0; 32]),
        };

        let error = gateway_client
            .get_first_module::<GatewayClientModule>()?
            .gateway_pay_bolt11_invoice(payload)
            .await
            .expect_err("Amountless invoice should be rejected");
        assert_matches!(error, GatewayPayInvoiceError::MissingInvoiceAmount);

        Ok(())
    })
    .await
}

/// `set_fees` takes operator-supplied fees whose only bound is `u64`, and
/// `/set_fees` is reachable with the lesser liquidity-manager credential. Both
/// summing the two fee components and converting the result into `RoutingFees`
/// must therefore be total: the conversion runs on every LNv1 payment and on
/// the federation registration that happens at startup, so a persisted
/// out-of-range fee boot-loops an LND gateway.
#[tokio::test(flavor = "multi_thread")]
async fn test_gateway_rejects_fees_it_cannot_announce() -> anyhow::Result<()> {
    single_federation_test(|gateway, _, fed, _, _| async move {
        let federation_id = fed.id();
        let routing_info_before = gateway
            .routing_info_v2(&federation_id)
            .await?
            .expect("Gateway is connected to the federation");

        let template = SetFeesPayload {
            federation_id: Some(federation_id),
            lightning_base: None,
            lightning_parts_per_million: None,
            transaction_base: None,
            transaction_parts_per_million: None,
        };

        let rejected = [
            // Overflows the addition of the lightning and transaction fee, which
            // happens before any limit can be checked.
            SetFeesPayload {
                lightning_base: Some(Amount::from_msats(u64::MAX)),
                ..template.clone()
            },
            SetFeesPayload {
                lightning_parts_per_million: Some(u64::MAX),
                ..template.clone()
            },
            // Sats entered where msats were expected: no overflow, but the value
            // does not fit into the `u32` components of `RoutingFees`.
            SetFeesPayload {
                lightning_base: Some(Amount::from_msats(u64::from(u32::MAX) + 1)),
                ..template.clone()
            },
            SetFeesPayload {
                transaction_parts_per_million: Some(u64::from(u32::MAX) + 1),
                ..template.clone()
            },
        ];

        for payload in rejected {
            let error = gateway
                .handle_set_fees_msg(payload.clone())
                .await
                .expect_err(&format!("Fee outside the limits was accepted: {payload:?}"));
            assert!(
                error.to_string().contains("Error configuring the gateway"),
                "Expected a gateway configuration error, got: {error}"
            );
        }

        // A rejected fee must not have been persisted.
        let routing_info_after = gateway
            .routing_info_v2(&federation_id)
            .await?
            .expect("Gateway is connected to the federation");
        assert_eq!(
            routing_info_before.send_fee_default,
            routing_info_after.send_fee_default
        );
        assert_eq!(
            routing_info_before.receive_fee,
            routing_info_after.receive_fee
        );

        Ok(())
    })
    .await
}

/// The fee limits used to be checked only for federations running LNv2, so a
/// federation with LNv1 alone accepted any fee at all — including one that
/// cannot be converted into the `RoutingFees` that LNv1 registration announces.
#[tokio::test(flavor = "multi_thread")]
async fn test_gateway_enforces_fee_limits_without_lnv2() -> anyhow::Result<()> {
    let fixtures = Fixtures::new_primary(DummyClientInit, DummyInit)
        .with_server_only_module(UnknownInit)
        .with_module(
            LightningClientInit {
                gateway_conn: Some(Arc::new(MockGatewayConnection)),
            },
            LightningInit,
        );

    let fed = fixtures.new_fed_degraded().await;
    let gateway = fixtures.new_gateway().await;
    fed.connect_gateway(&gateway).await;

    let error = gateway
        .handle_set_fees_msg(SetFeesPayload {
            federation_id: Some(fed.id()),
            // A base fee in sats where msats were expected.
            lightning_base: Some(Amount::from_msats(u64::from(u32::MAX) + 1)),
            lightning_parts_per_million: None,
            transaction_base: None,
            transaction_parts_per_million: None,
        })
        .await
        .expect_err("Fee above the send limit was accepted for an LNv1-only federation");
    assert!(
        error.to_string().contains("Total Send fees exceeded"),
        "Expected the send fee limit to be enforced, got: {error}"
    );

    Ok(())
}

/// The note summary used to look up only the legacy mint module, so the Notes
/// tab failed with "No modules found of kind mint" for a federation running
/// MintV2 alone.
#[tokio::test(flavor = "multi_thread")]
async fn test_gateway_note_summary_for_mintv2_federation() -> anyhow::Result<()> {
    let fixtures = Fixtures::new_primary(
        fedimint_mintv2_client::MintClientInit,
        fedimint_mintv2_server::MintInit,
    )
    .with_module(DummyClientInit, DummyInit)
    // The gateway only joins federations with a lightning module.
    .with_module(
        fedimint_lnv2_client::LightningClientInit::default(),
        fedimint_lnv2_server::LightningInit,
    );

    let fed = fixtures.new_fed_not_degraded().await;
    let gateway = fixtures.new_gateway().await;
    fed.connect_gateway(&gateway).await;

    let summary = gateway.handle_get_note_summary_msg(&fed.id()).await?;
    assert!(
        summary.is_empty(),
        "Unfunded gateway has notes: {summary:?}"
    );

    // Fund the gateway by balancing a dummy input with MintV2 notes.
    let client = gateway.select_client(fed.id()).await?.into_value();
    let dummy_input = client
        .get_first_module::<DummyClientModule>()?
        .create_input(sats(11_000));
    let operation_id = OperationId::new_random();
    let outpoint_range = client
        .finalize_and_submit_transaction(
            operation_id,
            "Issue e-cash via dummy module",
            |_| (),
            TransactionBuilder::new(Account::Primary).with_inputs(dummy_input),
        )
        .await?;
    client
        .await_primary_bitcoin_module_outputs(operation_id, outpoint_range.into_iter().collect())
        .await?;

    let summary = gateway.handle_get_note_summary_msg(&fed.id()).await?;
    assert!(!summary.is_empty(), "Funded gateway has no notes");
    assert_eq!(
        summary.total_amount(),
        client.get_balance_for_btc(Account::Primary).await?
    );

    Ok(())
}

/// Asks the gateway for an LNv2 invoice paying an incoming contract keyed to
/// its module key, the way an LNv2 client does.
async fn create_lnv2_invoice(
    gateway: &Gateway,
    federation_id: FederationId,
    preimage: [u8; 32],
) -> anyhow::Result<Bolt11Invoice> {
    let client = gateway.select_client(federation_id).await?.into_value();
    let module = client.get_first_module::<GatewayClientModuleV2>()?;
    let routing_info = gateway
        .routing_info_v2(&federation_id)
        .await?
        .expect("Gateway is connected to the federation");
    let amount = Amount::from_sats(1000);
    let contract = IncomingContract::new(
        module.cfg.tpe_agg_pk,
        [42; 32],
        preimage,
        PaymentImage::Hash(preimage.consensus_hash()),
        routing_info.receive_fee.subtract_from(amount.msats),
        u64::MAX,
        Keypair::new(secp256k1::SECP256K1, &mut rand::thread_rng()).public_key(),
        module.keypair.public_key(),
        Keypair::new(secp256k1::SECP256K1, &mut rand::thread_rng()).public_key(),
    );

    Ok(gateway
        .create_bolt11_invoice_v2(CreateBolt11InvoicePayload {
            federation_id,
            contract,
            amount,
            description: Bolt11InvoiceDescriptionV2::Direct(String::new()),
            expiry_secs: 3600,
        })
        .await?)
}

/// `set_payment_policy` turns receives off for one federation: the LNv2
/// routing info advertises it and requests for new invoices are refused. The
/// payment of an invoice issued before the switch is covered by
/// `test_gateway_payment_policy_fails_lnv2_payment_of_earlier_invoice`.
#[tokio::test(flavor = "multi_thread")]
async fn test_gateway_payment_policy_disables_lnv2_receives() -> anyhow::Result<()> {
    single_federation_test(|gateway, _, fed, _, _| async move {
        let federation_id = fed.id();

        assert!(
            gateway
                .routing_info_v2(&federation_id)
                .await?
                .expect("Gateway is connected to the federation")
                .receive_enabled
        );

        gateway
            .handle_set_payment_policy_msg(SetPaymentPolicyPayload {
                federation_id: Some(federation_id),
                receive_enabled: Some(false),
            })
            .await?;

        assert!(
            !gateway
                .routing_info_v2(&federation_id)
                .await?
                .expect("Gateway is connected to the federation")
                .receive_enabled
        );

        let error = create_lnv2_invoice(&gateway, federation_id, [2; 32])
            .await
            .expect_err("An invoice was created while receives are off");
        assert!(
            error.to_string().contains("Receiving payments is disabled"),
            "Expected the invoice to be refused because receives are off, got: {error}"
        );

        // Turning receives back on restores invoice creation.
        gateway
            .handle_set_payment_policy_msg(SetPaymentPolicyPayload {
                federation_id: Some(federation_id),
                receive_enabled: Some(true),
            })
            .await?;

        assert!(
            gateway
                .routing_info_v2(&federation_id)
                .await?
                .expect("Gateway is connected to the federation")
                .receive_enabled
        );
        create_lnv2_invoice(&gateway, federation_id, [3; 32]).await?;

        Ok(())
    })
    .await
}

/// An LNv2 invoice issued while receives were on is not settled once they are
/// off: the payment that arrives for it is failed back and the gateway funds
/// nothing. The same payment goes through once receives are turned back on.
#[tokio::test(flavor = "multi_thread")]
async fn test_gateway_payment_policy_fails_lnv2_payment_of_earlier_invoice() -> anyhow::Result<()> {
    single_federation_test(|gateway, _, fed, _, _| async move {
        let federation_id = fed.id();
        let initial_gateway_balance = Amount::from_msats(1_000_000_000);
        send_msats_to_gateway(&gateway, federation_id, initial_gateway_balance.msats).await;
        let gateway_client = gateway.select_client(federation_id).await?.into_value();

        let invoice = create_lnv2_invoice(&gateway, federation_id, [4; 32]).await?;
        let invoice_amount_msats = invoice
            .amount_milli_satoshis()
            .expect("The invoice has an amount");

        // The payment of one of the gateway's own HOLD invoices arrives without
        // a federation scid or an incoming circuit.
        let payment_request = InterceptPaymentRequest {
            payment_hash: *invoice.payment_hash(),
            amount_msat: invoice_amount_msats,
            incoming_amount_msat: invoice_amount_msats,
            expiry: u32::MAX,
            incoming_chan_id: 0,
            short_channel_id: None,
            htlc_id: 0,
        };
        let lightning_context = gateway.get_lightning_context().await?;

        gateway
            .handle_set_payment_policy_msg(SetPaymentPolicyPayload {
                federation_id: Some(federation_id),
                receive_enabled: Some(false),
            })
            .await?;

        // The LNv2 rail recognises the payment and cancels its HTLC itself, so
        // this counts as an LNv2 attempt rather than an unmatched payment.
        assert_eq!(
            gateway
                .handle_lightning_payment(payment_request.clone(), &lightning_context)
                .await,
            "lnv2"
        );
        assert_eq!(
            gateway_client.get_balance_for_btc(Account::Primary).await?,
            initial_gateway_balance
        );

        gateway
            .handle_set_payment_policy_msg(SetPaymentPolicyPayload {
                federation_id: Some(federation_id),
                receive_enabled: Some(true),
            })
            .await?;

        assert_eq!(
            gateway
                .handle_lightning_payment(payment_request, &lightning_context)
                .await,
            "lnv2"
        );

        // Accepting the payment funds the incoming contract with the gateway's
        // ecash.
        retry(
            "waiting for the gateway to fund the incoming contract",
            backoff_util::aggressive_backoff(),
            || async {
                let balance = gateway_client.get_balance_for_btc(Account::Primary).await?;
                anyhow::ensure!(
                    balance < initial_gateway_balance,
                    "The gateway has not funded the incoming contract yet"
                );
                Ok(())
            },
        )
        .await?;

        Ok(())
    })
    .await
}

/// LNv1 clients cannot learn that receives are off, so their invoices still
/// route to the gateway. The gateway refuses the intercepted HTLC before
/// touching the federation and fails it back, spending nothing.
#[tokio::test(flavor = "multi_thread")]
async fn test_gateway_payment_policy_disables_lnv1_receives() -> anyhow::Result<()> {
    single_federation_test(|gateway, _, fed, user_client, _| async move {
        let gateway_id = gateway.http_gateway_id().await;
        let gateway_client = gateway.select_client(fed.id()).await?.into_value();
        let initial_gateway_balance = sats(1000);
        gateway_client
            .get_first_module::<DummyClientModule>()?
            .mock_receive(initial_gateway_balance, AmountUnit::BITCOIN)
            .await;

        let invoice_amount = sats(100);
        let ln_module = user_client.get_first_module::<LightningClientModule>()?;
        let lightning_gateway = ln_module.select_gateway(&gateway_id).await;
        let (_invoice_op, invoice, _) = ln_module
            .create_bolt11_invoice(
                invoice_amount,
                Bolt11InvoiceDescription::Direct(Description::new("description".to_string())?),
                None,
                "test receives turned off",
                lightning_gateway,
            )
            .await?;

        let payment_request = InterceptPaymentRequest {
            payment_hash: *invoice.payment_hash(),
            amount_msat: invoice_amount.msats,
            incoming_amount_msat: invoice_amount.msats,
            expiry: u32::MAX,
            incoming_chan_id: 2,
            short_channel_id: Some(1),
            htlc_id: 1,
        };
        let lightning_context = gateway.get_lightning_context().await?;

        gateway
            .handle_set_payment_policy_msg(SetPaymentPolicyPayload {
                federation_id: Some(fed.id()),
                receive_enabled: Some(false),
            })
            .await?;

        assert_eq!(
            gateway
                .handle_lightning_payment(payment_request.clone(), &lightning_context)
                .await,
            "cancel"
        );
        assert_eq!(
            gateway_client.get_balance_for_btc(Account::Primary).await?,
            initial_gateway_balance
        );

        // Once receives are back on, the same HTLC is claimed over LNv1.
        gateway
            .handle_set_payment_policy_msg(SetPaymentPolicyPayload {
                federation_id: Some(fed.id()),
                receive_enabled: Some(true),
            })
            .await?;

        assert_eq!(
            gateway
                .handle_lightning_payment(payment_request, &lightning_context)
                .await,
            "lnv1"
        );

        Ok(())
    })
    .await
}

/// A mistyped federation id must not pass for fees that were changed.
#[tokio::test(flavor = "multi_thread")]
async fn test_gateway_set_fees_requires_a_connected_federation() -> anyhow::Result<()> {
    single_federation_test(|gateway, _, _, _, _| async move {
        let error = gateway
            .handle_set_fees_msg(SetFeesPayload {
                federation_id: Some(FederationId::dummy()),
                lightning_base: Some(Amount::from_sats(1)),
                lightning_parts_per_million: None,
                transaction_base: None,
                transaction_parts_per_million: None,
            })
            .await
            .expect_err("The fees of an unknown federation were changed");
        assert!(
            error
                .to_string()
                .contains("No federation available for prefix"),
            "Expected the unknown federation to be rejected, got: {error}"
        );

        Ok(())
    })
    .await
}

/// A mistyped federation id must not pass for a switch that was flipped, and
/// no federation id at all applies the policy to every connected federation.
#[tokio::test(flavor = "multi_thread")]
async fn test_gateway_payment_policy_requires_a_connected_federation() -> anyhow::Result<()> {
    single_federation_test(|gateway, _, fed, _, _| async move {
        let error = gateway
            .handle_set_payment_policy_msg(SetPaymentPolicyPayload {
                federation_id: Some(FederationId::dummy()),
                receive_enabled: Some(false),
            })
            .await
            .expect_err("The payment policy of an unknown federation was changed");
        assert!(
            error
                .to_string()
                .contains("No federation available for prefix"),
            "Expected the unknown federation to be rejected, got: {error}"
        );

        gateway
            .handle_set_payment_policy_msg(SetPaymentPolicyPayload {
                federation_id: None,
                receive_enabled: Some(false),
            })
            .await?;
        assert!(
            !gateway
                .routing_info_v2(&fed.id())
                .await?
                .expect("Gateway is connected to the federation")
                .receive_enabled
        );

        Ok(())
    })
    .await
}

/// Has a client of `recipient`'s federation create an LNv1 invoice through the
/// gateway, funds its payment from `payer`'s federation, and hands that payment
/// to the gateway. Returns the state the gateway's payment reaches after it is
/// created.
async fn gateway_attempts_lnv1_swap(
    gateway: &Gateway,
    payer: &ClientHandleArc,
    recipient: &ClientHandleArc,
) -> anyhow::Result<GatewayExtPayStates> {
    let gateway_id = gateway.http_gateway_id().await;
    let recipient_ln = recipient.get_first_module::<LightningClientModule>()?;
    recipient_ln.update_gateway_cache().await?;
    let (_receive_op, invoice, _) = recipient_ln
        .create_bolt11_invoice(
            msats(2_500),
            Bolt11InvoiceDescription::Direct(Description::new("swap".to_string())?),
            None,
            "test swap into a federation",
            recipient_ln.select_gateway(&gateway_id).await,
        )
        .await?;

    let payload = funded_lnv1_pay_payload(payer, invoice, &gateway_id).await?;

    let gateway_client = gateway
        .select_client(payer.federation_id())
        .await?
        .into_value();
    let gateway_module = gateway_client.get_first_module::<GatewayClientModule>()?;
    let operation_id = gateway_module.gateway_pay_bolt11_invoice(payload).await?;
    let mut updates = gateway_module
        .gateway_subscribe_ln_pay(operation_id)
        .await?
        .into_stream();
    assert_eq!(updates.ok().await?, GatewayExtPayStates::Created);

    Ok(updates.ok().await?)
}

/// A swap into a federation involves no Lightning payment, so the receive
/// switch cannot rely on the check at HTLC intercept. While receives are off
/// for the recipient's federation, the gateway cancels the payer's contract
/// without funding anything there. Once receives are back on, a swap goes
/// through.
#[tokio::test(flavor = "multi_thread")]
async fn test_gateway_payment_policy_refuses_swaps_into_a_federation() -> anyhow::Result<()> {
    multi_federation_test(|gateway, fed1, fed2, _| async move {
        let id1 = fed1.id();
        let id2 = fed2.id();
        fed1.connect_gateway(&gateway).await;
        fed2.connect_gateway(&gateway).await;
        send_msats_to_gateway(&gateway, id1, 10_000).await;
        send_msats_to_gateway(&gateway, id2, 10_000).await;

        let payer = fed1.new_client().await;
        payer
            .get_first_module::<DummyClientModule>()?
            .mock_receive(sats(100), AmountUnit::BITCOIN)
            .await;
        let recipient = fed2.new_client().await;

        gateway
            .handle_set_payment_policy_msg(SetPaymentPolicyPayload {
                federation_id: Some(id2),
                receive_enabled: Some(false),
            })
            .await?;

        assert_matches!(
            gateway_attempts_lnv1_swap(&gateway, &payer, &recipient).await?,
            GatewayExtPayStates::Canceled {
                error: OutgoingPaymentError {
                    error_type: OutgoingPaymentErrorType::SwapFailed { swap_error },
                    ..
                }
            } if swap_error.contains("Receiving payments is disabled")
        );
        assert_eq!(get_balances(&gateway, vec![id2]).await, vec![10_000]);

        gateway
            .handle_set_payment_policy_msg(SetPaymentPolicyPayload {
                federation_id: Some(id2),
                receive_enabled: Some(true),
            })
            .await?;

        assert_matches!(
            gateway_attempts_lnv1_swap(&gateway, &payer, &recipient).await?,
            GatewayExtPayStates::Preimage { .. }
        );

        Ok(())
    })
    .await
}

#[tokio::test(flavor = "multi_thread")]
async fn test_gateway_executes_swaps_between_connected_federations() -> anyhow::Result<()> {
    multi_federation_test(|gateway, fed1, fed2, _| async move {
        let gateway_id = gateway.http_gateway_id().await;
        let id1 = fed1.invite_code().federation_id();
        let id2 = fed2.invite_code().federation_id();

        fed1.connect_gateway(&gateway).await;
        fed2.connect_gateway(&gateway).await;

        // setting specific routing fees for fed1
        gateway
            .handle_set_fees_msg(SetFeesPayload {
                federation_id: Some(id1),
                lightning_base: Some(Amount::from_msats(10)),
                lightning_parts_per_million: Some(10000),
                transaction_base: None,
                transaction_parts_per_million: None,
            })
            .await?;

        send_msats_to_gateway(&gateway, id1, 10_000).await;
        send_msats_to_gateway(&gateway, id2, 10_000).await;

        let client1 = fed1.new_client().await;
        // if lightning module is present, update the gateway cache
        if let Ok(ln_client) = client1.get_first_module::<LightningClientModule>() {
            let _ = ln_client.update_gateway_cache().await;
        }
        let client2 = fed2.new_client().await;
        // if lightning module is present, update the gateway cache
        if let Ok(ln_client) = client2.get_first_module::<LightningClientModule>() {
            let _ = ln_client.update_gateway_cache().await;
        }

        // Check gateway balances before facilitating direct swap between federations
        let pre_balances = get_balances(&gateway, [id1, id2].to_vec()).await;
        assert_eq!(pre_balances[0], 10_000);
        assert_eq!(pre_balances[1], 10_000);

        let deposit_amt = msats(5_000);
        let client1_dummy_module = client1.get_first_module::<DummyClientModule>()?;
        client1_dummy_module
            .mock_receive(deposit_amt, AmountUnit::BITCOIN)
            .await;
        assert_eq!(
            client1.get_balance_for_btc(Account::Primary).await?,
            deposit_amt
        );

        // User creates invoice in federation 2
        let invoice_amt = msats(2_500);
        let ln_module = client2.get_first_module::<LightningClientModule>()?;
        let lightning_gateway = ln_module.select_gateway(&gateway_id).await;
        let desc = Description::new("description".to_string())?;
        let (receive_op, invoice, _) = ln_module
            .create_bolt11_invoice(
                invoice_amt,
                Bolt11InvoiceDescription::Direct(desc),
                None,
                "test gw swap between federations",
                lightning_gateway,
            )
            .await?;
        let mut receive_sub = ln_module
            .subscribe_ln_receive(receive_op)
            .await?
            .into_stream();

        // A client pays invoice in federation 1
        let gateway_client = gateway.select_client(id1).await?.into_value();
        gateway_pay_valid_invoice(
            invoice,
            &client1,
            &gateway_client,
            &gateway.http_gateway_id().await,
        )
        .await?;

        // A client receives cash via swap in federation 2
        assert_eq!(receive_sub.ok().await?, LnReceiveState::Created);
        let waiting_payment = receive_sub.ok().await?;
        assert_matches!(waiting_payment, LnReceiveState::WaitingForPayment { .. });
        let funded = receive_sub.ok().await?;
        assert_matches!(funded, LnReceiveState::Funded);
        let waiting_funds = receive_sub.ok().await?;
        assert_matches!(waiting_funds, LnReceiveState::AwaitingFunds);
        let claimed = receive_sub.ok().await?;
        assert_matches!(claimed, LnReceiveState::Claimed);
        assert_eq!(
            client2.get_balance_for_btc(Account::Primary).await?,
            invoice_amt
        );

        // Check gateway balances after facilitating direct swap between federations
        let gateway_fed1_balance = gateway_client.get_balance_for_btc(Account::Primary).await?;
        let gateway_fed2_client = gateway.select_client(id2).await?.into_value();
        let gateway_fed2_balance = gateway_fed2_client
            .get_balance_for_btc(Account::Primary)
            .await?;

        // Balance in gateway of sending federation is deducted the invoice amount
        assert_eq!(
            gateway_fed2_balance.msats,
            pre_balances[1] - invoice_amt.msats
        );

        let fee = routing_fees_in_msats(
            &PaymentFee {
                base: Amount::from_msats(10),
                parts_per_million: 10000,
            },
            &invoice_amt,
        );

        // Balance in gateway of receiving federation is increased `invoice_amt` + `fee`
        assert_eq!(
            gateway_fed1_balance.msats,
            pre_balances[0] + invoice_amt.msats + fee
        );

        Ok(())
    })
    .await
}

fn routing_fees_in_msats(routing_fees: &PaymentFee, amount: &Amount) -> u64 {
    ((amount.msats * routing_fees.parts_per_million) / 1_000_000) + routing_fees.base.msats
}

/// Retrieves the balance of each federation the gateway is connected to.
async fn get_balances(gw: &Gateway, ids: Vec<FederationId>) -> Vec<u64> {
    let balances = gw
        .handle_get_balances_msg()
        .await
        .expect("Could not get balances");
    balances
        .ecash_balances
        .into_iter()
        .filter_map(|info| {
            if ids.contains(&info.federation_id) {
                Some(info.ecash_balance_msats.msats)
            } else {
                None
            }
        })
        .collect()
}

/// Turns the gateway's receive policy for `federation_id` on or off.
async fn set_receive_enabled(gateway: &Gateway, federation_id: FederationId, enabled: bool) {
    gateway
        .handle_set_payment_policy_msg(SetPaymentPolicyPayload {
            federation_id: Some(federation_id),
            receive_enabled: Some(enabled),
        })
        .await
        .expect("The gateway is connected to the federation");
}

/// Gives msats to the gateway using the dummy module.
async fn send_msats_to_gateway(gateway: &Gateway, federation_id: FederationId, msats: u64) {
    let client = gateway
        .select_client(federation_id)
        .await
        .expect("Failed to select gateway client")
        .into_value();

    client
        .get_first_module::<DummyClientModule>()
        .unwrap()
        .mock_receive(Amount::from_msats(msats), AmountUnit::BITCOIN)
        .await;

    assert_eq!(
        client
            .get_balance_for_btc(Account::Primary)
            .await
            .expect("Must have primary module"),
        Amount::from_msats(msats)
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn lnv2_incoming_contract_with_invalid_preimage_is_refunded() -> anyhow::Result<()> {
    let fixtures = fixtures();
    let fed = fixtures.new_fed_degraded().await;

    let gateway = fixtures.new_gateway().await;

    fed.connect_gateway(&gateway).await;

    send_msats_to_gateway(&gateway, fed.id(), 1_000_000_000).await;

    let client = gateway.select_client(fed.id()).await?.into_value();

    // by encrypting the preimage with a incorrect aggregate public key the
    // decryption key generated by the federation will not yield the correct
    // preimage of the hash
    let contract = IncomingContract::new(
        tpe::AggregatePublicKey(G1Affine::generator()),
        [42; 32],
        [0; 32],
        PaymentImage::Hash([0_u8; 32].consensus_hash()),
        Amount::from_sats(1000),
        u64::MAX,
        Keypair::new(secp256k1::SECP256K1, &mut rand::thread_rng()).public_key(),
        client
            .get_first_module::<GatewayClientModuleV2>()?
            .keypair
            .public_key(),
        Keypair::new(secp256k1::SECP256K1, &mut rand::thread_rng()).public_key(),
    );

    assert!(contract.verify());

    assert_eq!(
        client
            .get_first_module::<GatewayClientModuleV2>()?
            .relay_direct_swap(contract, 900, true)
            .await?,
        Some(FinalReceiveState::Refunded)
    );

    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn lnv2_relay_persists_every_distinct_incoming_circuit() -> anyhow::Result<()> {
    let fixtures = fixtures();
    let fed = fixtures.new_fed_degraded().await;
    let gateway = fixtures.new_gateway().await;
    fed.connect_gateway(&gateway).await;
    send_msats_to_gateway(&gateway, fed.id(), 1_000_000_000).await;

    let client = gateway.select_client(fed.id()).await?.into_value();
    let module = client.get_first_module::<GatewayClientModuleV2>()?;
    let preimage = [23; 32];
    let payment_hash = preimage.consensus_hash();
    let contract = IncomingContract::new(
        module.cfg.tpe_agg_pk,
        [42; 32],
        preimage,
        PaymentImage::Hash(payment_hash),
        Amount::from_sats(1000),
        u64::MAX,
        Keypair::new(secp256k1::SECP256K1, &mut rand::thread_rng()).public_key(),
        module.keypair.public_key(),
        Keypair::new(secp256k1::SECP256K1, &mut rand::thread_rng()).public_key(),
    );
    let receive_operation_id = OperationId::from_encodable(&contract);
    let commitment = contract.commitment.clone();
    let completion_id = |circuit: IncomingCircuitKey| {
        OperationId::from_encodable(&(
            "gateway-lnv2-incoming-circuit",
            receive_operation_id,
            circuit,
        ))
    };
    let hold = IncomingCircuitKey {
        incoming_chan_id: 0,
        htlc_id: 0,
    };
    let forward = IncomingCircuitKey {
        incoming_chan_id: 42,
        htlc_id: 7,
    };

    let (hold_result, forward_result) = tokio::join!(
        module.relay_incoming_htlc(
            payment_hash,
            hold.incoming_chan_id,
            hold.htlc_id,
            contract.clone(),
            1_000_000,
            u32::MAX,
        ),
        module.relay_incoming_htlc(
            payment_hash,
            forward.incoming_chan_id,
            forward.htlc_id,
            contract.clone(),
            1_000_000,
            u32::MAX,
        ),
    );
    hold_result?;
    forward_result?;

    // Same-circuit replay must not add another operation or state machine.
    module
        .relay_incoming_htlc(
            payment_hash,
            forward.incoming_chan_id,
            forward.htlc_id,
            contract,
            1_000_000,
            u32::MAX,
        )
        .await?;

    let receive_entry = client
        .operation_log()
        .get_operation(receive_operation_id)
        .await
        .expect("receive operation must be persisted");
    assert!(
        !receive_entry
            .meta::<GatewayOperationMetaV2>()
            .waits_for_completion()
    );

    for circuit in [hold, forward] {
        let operation_id = completion_id(circuit);
        let entry = client
            .operation_log()
            .get_operation(operation_id)
            .await
            .expect("circuit completion operation must be persisted");
        assert!(
            entry
                .meta::<GatewayOperationMetaV2>()
                .waits_for_completion()
        );

        let active = module
            .client_ctx
            .get_own_operation_active_states(operation_id)
            .await;
        let inactive = module
            .client_ctx
            .get_own_operation_inactive_states(operation_id)
            .await;
        assert_eq!(active.len() + inactive.len(), 1);
        assert!(
            active
                .into_iter()
                .map(|(state, _)| state)
                .chain(inactive.into_iter().map(|(state, _)| state))
                .all(|state| matches!(state, GatewayClientStateMachinesV2::CircuitComplete(_)))
        );
    }

    let events = incoming_start_events(&client).await;
    assert_eq!(
        events.len(),
        1,
        "race losers and replays must not log starts"
    );
    assert_eq!(events[0].incoming_contract_commitment, commitment);
    assert_eq!(events[0].invoice_amount, Amount::from_msats(1_000_000));

    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn lnv2_expired_incoming_contract_is_rejected() -> anyhow::Result<()> {
    let fixtures = fixtures();
    let fed = fixtures.new_fed_degraded().await;

    let gateway = fixtures.new_gateway().await;

    fed.connect_gateway(&gateway).await;

    send_msats_to_gateway(&gateway, fed.id(), 1_000_000_000).await;

    let client = gateway.select_client(fed.id()).await?.into_value();

    let contract = IncomingContract::new(
        client
            .get_first_module::<GatewayClientModuleV2>()?
            .cfg
            .tpe_agg_pk,
        [42; 32],
        [0; 32],
        PaymentImage::Hash([0_u8; 32].consensus_hash()),
        Amount::from_sats(1000),
        0, // this incoming contract expired on the 1st of January 1970
        Keypair::new(secp256k1::SECP256K1, &mut rand::thread_rng()).public_key(),
        client
            .get_first_module::<GatewayClientModuleV2>()?
            .keypair
            .public_key(),
        Keypair::new(secp256k1::SECP256K1, &mut rand::thread_rng()).public_key(),
    );

    assert!(contract.verify());

    assert_eq!(
        client
            .get_first_module::<GatewayClientModuleV2>()?
            .relay_direct_swap(contract, 900, true)
            .await?,
        Some(FinalReceiveState::Rejected)
    );

    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn lnv2_malleated_incoming_contract_is_rejected() -> anyhow::Result<()> {
    let fixtures = fixtures();
    let fed = fixtures.new_fed_degraded().await;

    let gateway = fixtures.new_gateway().await;

    fed.connect_gateway(&gateway).await;

    send_msats_to_gateway(&gateway, fed.id(), 1_000_000_000).await;

    let client = gateway.select_client(fed.id()).await?.into_value();

    let mut contract = IncomingContract::new(
        client
            .get_first_module::<GatewayClientModuleV2>()?
            .cfg
            .tpe_agg_pk,
        [42; 32],
        [0; 32],
        PaymentImage::Hash([0_u8; 32].consensus_hash()),
        Amount::from_sats(1000),
        u64::MAX,
        Keypair::new(secp256k1::SECP256K1, &mut rand::thread_rng()).public_key(),
        client
            .get_first_module::<GatewayClientModuleV2>()?
            .keypair
            .public_key(),
        Keypair::new(secp256k1::SECP256K1, &mut rand::thread_rng()).public_key(),
    );

    assert!(contract.verify());

    assert_eq!(
        client
            .get_first_module::<GatewayClientModuleV2>()?
            .relay_direct_swap(contract.clone(), 900, true)
            .await?,
        Some(FinalReceiveState::Success([0; 32]))
    );

    contract.commitment.amount = Amount::from_sats(100);

    assert!(!contract.verify());

    assert_eq!(
        client
            .get_first_module::<GatewayClientModuleV2>()?
            .relay_direct_swap(contract, 900, true)
            .await?,
        Some(FinalReceiveState::Rejected)
    );

    Ok(())
}

/// Builds an incoming contract the gateway can fund and decrypt to the
/// preimage `[0; 32]`, for tests driving `relay_direct_swap` directly.
fn decryptable_incoming_contract(client: &ClientHandleArc) -> anyhow::Result<IncomingContract> {
    let module = client.get_first_module::<GatewayClientModuleV2>()?;
    let contract = IncomingContract::new(
        module.cfg.tpe_agg_pk,
        [42; 32],
        [0; 32],
        PaymentImage::Hash([0_u8; 32].consensus_hash()),
        Amount::from_sats(1000),
        u64::MAX,
        Keypair::new(secp256k1::SECP256K1, &mut rand::thread_rng()).public_key(),
        module.keypair.public_key(),
        Keypair::new(secp256k1::SECP256K1, &mut rand::thread_rng()).public_key(),
    );
    assert!(contract.verify());
    Ok(contract)
}

/// The race on the swap rail: a swap that is in flight and has not funded when
/// disabling completes must not fund afterwards.
///
/// The admission below pins the policy, so disabling queues behind it and the
/// swap queues behind disabling, leaving the swap in flight with no funding
/// operation of its own. Releasing the admission lets disabling finish, and the
/// swap must then be refused rather than funding under a policy that is gone.
#[tokio::test(flavor = "multi_thread")]
async fn a_swap_in_flight_when_disabling_completes_cannot_fund() -> anyhow::Result<()> {
    let fixtures = fixtures();
    let fed = fixtures.new_fed_degraded().await;
    let gateway = fixtures.new_gateway().await;
    fed.connect_gateway(&gateway).await;
    send_msats_to_gateway(&gateway, fed.id(), 1_000_000_000).await;

    let client = gateway.select_client(fed.id()).await?.into_value();
    let contract = decryptable_incoming_contract(&client)?;
    let operation_id = OperationId::from_encodable(&contract);
    let balance_before = client.get_balance_for_btc(Account::Primary).await?;

    // A payment that passed the check and has yet to fund.
    let admitted = <Gateway as fedimint_gwv2_client::IGatewayClientV2>::begin_fresh_receive(
        &gateway,
        &fed.id(),
    )
    .await
    .expect("receives are on");

    let disabling = {
        let gateway = gateway.clone();
        let federation_id = fed.id();
        fedimint_core::runtime::spawn("disable-receives", async move {
            gateway
                .handle_set_payment_policy_msg(SetPaymentPolicyPayload {
                    federation_id: Some(federation_id),
                    receive_enabled: Some(false),
                })
                .await
        })
    };
    sleep_in_test(
        "waiting for disabling to queue behind the admitted payment",
        Duration::from_millis(200),
    )
    .await;

    let relaying = {
        let client = client.clone();
        let contract = contract.clone();
        fedimint_core::runtime::spawn("swap-in-flight", async move {
            client
                .get_first_module::<GatewayClientModuleV2>()
                .expect("The federation has an LNv2 module")
                .relay_direct_swap(contract, 900, true)
                .await
        })
    };
    sleep_in_test(
        "waiting for the swap to reach its policy check",
        Duration::from_millis(200),
    )
    .await;

    drop(admitted);

    timeout(Duration::from_secs(10), disabling)
        .await
        .expect("disabling must complete once the admitted payment releases it")
        .expect("the disable task panicked")?;

    let error = timeout(Duration::from_secs(10), relaying)
        .await
        .expect("the swap must resolve once disabling has completed")
        .expect("the swap task panicked")
        .expect_err("a swap in flight when disabling completed must not fund");
    assert!(
        error.to_string().contains("Receiving payments is disabled"),
        "Expected the swap to be refused because receives are off, got: {error}"
    );

    assert_eq!(
        client.get_balance_for_btc(Account::Primary).await?,
        balance_before,
        "the refused swap must not have funded anything"
    );
    assert!(
        !client.operation_exists(operation_id).await,
        "the refused swap must not have created an operation"
    );

    Ok(())
}

/// Turning receives off linearizes against fresh funding. It cannot complete
/// while a payment that passed the policy check has yet to fund, and once it
/// has completed no further payment is admitted. Without that, a payment could
/// read the policy, be paused before its funding operation exists, and still
/// fund after the operator was told receives were off.
#[tokio::test(flavor = "multi_thread")]
async fn disabling_receives_waits_for_an_admitted_payment_to_fund() -> anyhow::Result<()> {
    let fixtures = fixtures();
    let fed = fixtures.new_fed_degraded().await;
    let gateway = fixtures.new_gateway().await;
    fed.connect_gateway(&gateway).await;

    // A payment that passed the check and has not funded yet.
    let admitted = <Gateway as fedimint_gwv2_client::IGatewayClientV2>::begin_fresh_receive(
        &gateway,
        &fed.id(),
    )
    .await
    .expect("receives are on");

    assert!(
        timeout(
            Duration::from_millis(500),
            gateway.handle_set_payment_policy_msg(SetPaymentPolicyPayload {
                federation_id: Some(fed.id()),
                receive_enabled: Some(false),
            }),
        )
        .await
        .is_err(),
        "disabling must not complete while an admitted payment has yet to fund"
    );

    drop(admitted);

    gateway
        .handle_set_payment_policy_msg(SetPaymentPolicyPayload {
            federation_id: Some(fed.id()),
            receive_enabled: Some(false),
        })
        .await?;

    assert!(
        <Gateway as fedimint_gwv2_client::IGatewayClientV2>::begin_fresh_receive(
            &gateway,
            &fed.id()
        )
        .await
        .is_none(),
        "no payment is admitted once disabling has completed"
    );

    Ok(())
}

/// The receive policy is a fresh-dispatch gate on the swap rail: it refuses a
/// swap that has not started, while a swap the gateway already funded still
/// resumes once receives are off. Refusing the resumed one would forfeit the
/// payer's outgoing contract after the recipient had already been paid out of
/// gateway funds.
#[tokio::test(flavor = "multi_thread")]
async fn lnv2_swap_applies_the_receive_policy_only_to_fresh_dispatches() -> anyhow::Result<()> {
    let fixtures = fixtures();
    let fed = fixtures.new_fed_degraded().await;
    let gateway = fixtures.new_gateway().await;
    fed.connect_gateway(&gateway).await;
    send_msats_to_gateway(&gateway, fed.id(), 1_000_000_000).await;

    let client = gateway.select_client(fed.id()).await?.into_value();
    let contract = decryptable_incoming_contract(&client)?;
    let balance_before = client.get_balance_for_btc(Account::Primary).await?;

    set_receive_enabled(&gateway, fed.id(), false).await;

    let error = client
        .get_first_module::<GatewayClientModuleV2>()?
        .relay_direct_swap(contract.clone(), 900, true)
        .await
        .expect_err("a fresh swap is refused while receives are off");
    assert!(
        error.to_string().contains("Receiving payments is disabled"),
        "Expected the swap to be refused because receives are off, got: {error}"
    );
    assert_eq!(
        client.get_balance_for_btc(Account::Primary).await?,
        balance_before,
        "a refused swap must not fund anything"
    );

    set_receive_enabled(&gateway, fed.id(), true).await;

    assert_eq!(
        client
            .get_first_module::<GatewayClientModuleV2>()?
            .relay_direct_swap(contract.clone(), 900, true)
            .await?,
        Some(FinalReceiveState::Success([0; 32]))
    );
    let balance_after_funding = client.get_balance_for_btc(Account::Primary).await?;
    assert!(
        balance_after_funding < balance_before,
        "the swap funds the incoming contract"
    );

    set_receive_enabled(&gateway, fed.id(), false).await;

    assert_eq!(
        client
            .get_first_module::<GatewayClientModuleV2>()?
            .relay_direct_swap(contract, 900, true)
            .await?,
        Some(FinalReceiveState::Success([0; 32])),
        "a swap already funded resumes even though receives are off"
    );
    assert_eq!(
        client.get_balance_for_btc(Account::Primary).await?,
        balance_after_funding,
        "the incoming contract must only be funded once"
    );

    Ok(())
}

/// The same gate on the LNv2 HTLC rail: a fresh receive is refused while
/// receives are off, but a replay and a further circuit for a contract the
/// gateway already funded are still relayed. Dropping those would leave the
/// gateway unable to settle a payment it has already paid for.
#[tokio::test(flavor = "multi_thread")]
async fn lnv2_htlc_applies_the_receive_policy_only_to_fresh_dispatches() -> anyhow::Result<()> {
    let fixtures = fixtures();
    let fed = fixtures.new_fed_degraded().await;
    let gateway = fixtures.new_gateway().await;
    fed.connect_gateway(&gateway).await;
    send_msats_to_gateway(&gateway, fed.id(), 1_000_000_000).await;

    let client = gateway.select_client(fed.id()).await?.into_value();
    let module = client.get_first_module::<GatewayClientModuleV2>()?;
    let preimage = [23; 32];
    let payment_hash = preimage.consensus_hash();
    let contract = IncomingContract::new(
        module.cfg.tpe_agg_pk,
        [42; 32],
        preimage,
        PaymentImage::Hash(payment_hash),
        Amount::from_sats(1000),
        u64::MAX,
        Keypair::new(secp256k1::SECP256K1, &mut rand::thread_rng()).public_key(),
        module.keypair.public_key(),
        Keypair::new(secp256k1::SECP256K1, &mut rand::thread_rng()).public_key(),
    );
    let balance_before = client.get_balance_for_btc(Account::Primary).await?;

    set_receive_enabled(&gateway, fed.id(), false).await;

    let error = module
        .relay_incoming_htlc(payment_hash, 0, 0, contract.clone(), 1_000_000, u32::MAX)
        .await
        .expect_err("a fresh receive is refused while receives are off");
    assert!(
        error.to_string().contains("Receiving payments is disabled"),
        "Expected the receive to be refused because receives are off, got: {error}"
    );
    assert_eq!(
        client.get_balance_for_btc(Account::Primary).await?,
        balance_before,
        "a refused receive must not fund anything"
    );

    set_receive_enabled(&gateway, fed.id(), true).await;

    module
        .relay_incoming_htlc(payment_hash, 0, 0, contract.clone(), 1_000_000, u32::MAX)
        .await?;
    let balance_after_funding = client.get_balance_for_btc(Account::Primary).await?;
    assert!(
        balance_after_funding < balance_before,
        "the relay funds the incoming contract"
    );

    set_receive_enabled(&gateway, fed.id(), false).await;

    module
        .relay_incoming_htlc(payment_hash, 0, 0, contract.clone(), 1_000_000, u32::MAX)
        .await?;
    module
        .relay_incoming_htlc(payment_hash, 42, 7, contract, 1_000_000, u32::MAX)
        .await?;
    assert_eq!(
        client.get_balance_for_btc(Account::Primary).await?,
        balance_after_funding,
        "the incoming contract must only be funded once"
    );

    Ok(())
}

/// The LNv1 intercept applies the policy the same way: a fresh HTLC is refused
/// while receives are off, while a replay of a circuit the gateway already
/// funded still resolves, so the gateway can settle the payment it paid for.
#[tokio::test(flavor = "multi_thread")]
async fn lnv1_intercept_applies_the_receive_policy_only_to_fresh_htlcs() -> anyhow::Result<()> {
    single_federation_test(|gateway, _, fed, user_client, _| async move {
        let gateway_id = gateway.http_gateway_id().await;
        let gateway_client = gateway.select_client(fed.id()).await?.into_value();
        let initial_gateway_balance = sats(1000);
        gateway_client
            .get_first_module::<DummyClientModule>()?
            .mock_receive(initial_gateway_balance, AmountUnit::BITCOIN)
            .await;

        let invoice_amount = sats(100);
        let ln_module = user_client.get_first_module::<LightningClientModule>()?;
        let lightning_gateway = ln_module.select_gateway(&gateway_id).await;
        let (_invoice_op, invoice, _) = ln_module
            .create_bolt11_invoice(
                invoice_amount,
                Bolt11InvoiceDescription::Direct(Description::new("description".to_string())?),
                None,
                "test the receive policy on the intercept",
                lightning_gateway,
            )
            .await?;

        let htlc = Htlc {
            payment_hash: *invoice.payment_hash(),
            incoming_amount_msat: Amount::from_msats(invoice.amount_milli_satoshis().unwrap()),
            outgoing_amount_msat: Amount::from_msats(invoice.amount_milli_satoshis().unwrap()),
            incoming_expiry: fedimint_gw_client::LNV1_HTLC_EXPIRY_SAFETY_MARGIN + 1,
            short_channel_id: Some(1),
            incoming_chan_id: 2,
            htlc_id: 1,
        };
        let gateway_ln_module = gateway_client.get_first_module::<GatewayClientModule>()?;

        set_receive_enabled(&gateway, fed.id(), false).await;

        let error = gateway_ln_module
            .gateway_handle_intercepted_htlc(htlc.clone(), async { Ok(0) })
            .await
            .expect_err("a fresh HTLC is refused while receives are off");
        assert!(
            error.to_string().contains("Receiving payments is disabled"),
            "Expected the HTLC to be refused because receives are off, got: {error}"
        );
        assert_eq!(
            gateway_client.get_balance_for_btc(Account::Primary).await?,
            initial_gateway_balance,
            "a refused HTLC must not fund anything"
        );

        set_receive_enabled(&gateway, fed.id(), true).await;

        let operation_id = gateway_ln_module
            .gateway_handle_intercepted_htlc(htlc.clone(), async { Ok(0) })
            .await?;
        let mut intercept_sub = gateway_ln_module
            .gateway_subscribe_ln_receive(operation_id)
            .await?
            .into_stream();
        assert_eq!(intercept_sub.ok().await?, GatewayExtReceiveStates::Funding);
        assert_matches!(
            intercept_sub.ok().await?,
            GatewayExtReceiveStates::Preimage { .. }
        );
        let funded_balance = gateway_client.get_balance_for_btc(Account::Primary).await?;
        assert_eq!(
            funded_balance,
            initial_gateway_balance.saturating_sub(invoice_amount)
        );

        set_receive_enabled(&gateway, fed.id(), false).await;

        let replay_operation_id = gateway_ln_module
            .gateway_handle_intercepted_htlc(htlc, async {
                Err(LightningRpcError::FailedToGetNodeInfo {
                    failure_reason: "block height must not be queried for a replay".to_string(),
                })
            })
            .await?;
        assert_eq!(
            replay_operation_id, operation_id,
            "a replayed circuit resolves even though receives are off"
        );
        assert_eq!(
            gateway_client.get_balance_for_btc(Account::Primary).await?,
            funded_balance,
            "the replay must not fund anything further"
        );

        Ok(())
    })
    .await
}

/// Read both queues in one snapshot: ordering moves an event between them
/// asynchronously, but durable enqueue must already accompany the operation.
async fn incoming_start_events(client: &ClientHandleArc) -> Vec<IncomingPaymentStarted> {
    let module_id = client
        .get_first_instance(&fedimint_lnv2_common::KIND)
        .expect("lnv2 module not found");
    let mut dbtx = client.db().begin_transaction_nc().await;
    let mut entries = dbtx
        .find_by_prefix(&EventLogIdPrefixAll)
        .await
        .map(|(_, entry)| entry)
        .collect::<Vec<_>>()
        .await;
    entries.extend(
        dbtx.find_by_prefix(&UnorderedEventLogIdPrefixAll)
            .await
            .map(|(_, entry)| entry.inner)
            .collect::<Vec<_>>()
            .await,
    );
    entries
        .into_iter()
        .filter(|entry| {
            entry.kind == IncomingPaymentStarted::KIND && entry.module_id() == Some(module_id)
        })
        .map(|entry| entry.to_event().expect("incoming start event must decode"))
        .collect()
}

/// When a wall-clock gate forbids a fresh dispatch and no swap operation
/// exists, the relay must start nothing and say so -- and the refusal must
/// leave no state behind, so the same swap can still be dispatched once the
/// caller allows it.
#[tokio::test(flavor = "multi_thread")]
async fn lnv2_relay_forbidden_fresh_swap_starts_nothing() -> anyhow::Result<()> {
    let fixtures = fixtures();
    let fed = fixtures.new_fed_degraded().await;
    let gateway = fixtures.new_gateway().await;
    fed.connect_gateway(&gateway).await;
    send_msats_to_gateway(&gateway, fed.id(), 1_000_000_000).await;

    let client = gateway.select_client(fed.id()).await?.into_value();
    let contract = decryptable_incoming_contract(&client)?;
    let balance_before = client.get_balance_for_btc(Account::Primary).await?;

    assert_eq!(
        client
            .get_first_module::<GatewayClientModuleV2>()?
            .relay_direct_swap(contract.clone(), 900, false)
            .await?,
        None,
        "no operation exists and fresh dispatch is forbidden, so nothing may start"
    );
    assert_eq!(
        client.get_balance_for_btc(Account::Primary).await?,
        balance_before,
        "a refused swap must not fund anything"
    );
    assert!(
        incoming_start_events(&client).await.is_empty(),
        "refusing fresh dispatch must not announce an operation"
    );

    assert_eq!(
        client
            .get_first_module::<GatewayClientModuleV2>()?
            .relay_direct_swap(contract, 900, true)
            .await?,
        Some(FinalReceiveState::Success([0; 32])),
        "the refusal must not have consumed or poisoned the swap"
    );

    Ok(())
}

/// The restart-forfeiture scenario on the LNv2 swap rail: the swap was
/// dispatched, the gateway restarted, and by the time the send state machine
/// re-enters, its wall-clock gate forbids fresh dispatches. The relay must
/// join the operation already in flight and hand back its outcome -- without
/// funding a second time.
#[tokio::test(flavor = "multi_thread")]
async fn lnv2_relay_resumes_swap_when_fresh_is_forbidden() -> anyhow::Result<()> {
    let fixtures = fixtures();
    let fed = fixtures.new_fed_degraded().await;
    let gateway = fixtures.new_gateway().await;
    fed.connect_gateway(&gateway).await;
    send_msats_to_gateway(&gateway, fed.id(), 1_000_000_000).await;

    let client = gateway.select_client(fed.id()).await?.into_value();
    let contract = decryptable_incoming_contract(&client)?;
    let balance_before = client.get_balance_for_btc(Account::Primary).await?;

    assert_eq!(
        client
            .get_first_module::<GatewayClientModuleV2>()?
            .relay_direct_swap(contract.clone(), 900, true)
            .await?,
        Some(FinalReceiveState::Success([0; 32]))
    );
    let balance_after_first = client.get_balance_for_btc(Account::Primary).await?;
    assert!(
        balance_after_first < balance_before,
        "the first relay funds the incoming contract"
    );

    assert_eq!(
        client
            .get_first_module::<GatewayClientModuleV2>()?
            .relay_direct_swap(contract, 900, false)
            .await?,
        Some(FinalReceiveState::Success([0; 32])),
        "the re-entrant relay joins the dispatched swap even though fresh dispatch is forbidden"
    );

    assert_eq!(
        client.get_balance_for_btc(Account::Primary).await?,
        balance_after_first,
        "the incoming contract must only be funded once"
    );
    let events = incoming_start_events(&client).await;
    assert_eq!(events.len(), 1, "resuming must not log another start");
    assert_eq!(events[0].invoice_amount, Amount::from_msats(900));

    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn gateway_read_payment_log() -> anyhow::Result<()> {
    let fixtures = fixtures();
    let fed1 = fixtures.new_fed_degraded().await;
    let fed2 = fixtures.new_fed_degraded().await;
    let gateway = fixtures.new_gateway().await;
    fed1.connect_gateway(&gateway).await;
    fed2.connect_gateway(&gateway).await;
    let client1 = gateway.select_client(fed1.id()).await?.into_value();
    let lnv2_module_id = client1
        .get_first_instance(&fedimint_lnv2_common::KIND)
        .expect("lnv2 module not found");
    let mut dbtx = client1.db().begin_transaction().await;
    for _ in 0..10 {
        let mut fed1_module_dbtx = dbtx
            .to_ref_with_prefix_module_id(lnv2_module_id)
            .0
            .into_nc();
        let fed1_lnv2 = client1.get_first_module::<GatewayClientModuleV2>()?;
        let outgoing_payment_event = OutgoingPaymentStarted {
            outgoing_contract: OutgoingContract {
                payment_image: PaymentImage::Hash([0_u8; 32].consensus_hash()),
                amount: Amount::from_msats(120000),
                expiration: 120,
                claim_pk: Keypair::new(secp256k1::SECP256K1, &mut rand::thread_rng()).public_key(),
                refund_pk: fed1_lnv2.keypair.public_key(),
                ephemeral_pk: Keypair::new(secp256k1::SECP256K1, &mut rand::thread_rng())
                    .public_key(),
            },
            min_contract_amount: Amount::from_msats(120000),
            invoice_amount: Amount::from_msats(10000),
            operation_start: now(),
            max_delay: 100,
        };
        fed1_lnv2
            .client_ctx
            .log_event(&mut fed1_module_dbtx, outgoing_payment_event)
            .await;

        fed1_lnv2
            .client_ctx
            .log_event(
                &mut fed1_module_dbtx,
                OutgoingPaymentSucceeded {
                    payment_image: PaymentImage::Hash([0_u8; 32].consensus_hash()),
                    target_federation: Some(fed2.id()),
                },
            )
            .await;
    }

    dbtx.commit_tx().await;

    let client2 = gateway.select_client(fed2.id()).await?.into_value();
    let lnv2_module_id2 = client2
        .get_first_instance(&fedimint_lnv2_common::KIND)
        .expect("lnv2 module not found");
    let mut dbtx = client2.db().begin_transaction().await;
    {
        let fed2_lnv2 = client2.get_first_module::<GatewayClientModuleV2>()?;
        let mut fed2_module_dbtx = dbtx
            .to_ref_with_prefix_module_id(lnv2_module_id2)
            .0
            .into_nc();

        let contract = IncomingContract::new(
            fed2_lnv2.cfg.tpe_agg_pk,
            [42; 32],
            [0; 32],
            PaymentImage::Hash([0_u8; 32].consensus_hash()),
            Amount::from_sats(1000),
            u64::MAX,
            Keypair::new(secp256k1::SECP256K1, &mut rand::thread_rng()).public_key(),
            fed2_lnv2.keypair.public_key(),
            Keypair::new(secp256k1::SECP256K1, &mut rand::thread_rng()).public_key(),
        );

        let incoming_payment_event = IncomingPaymentStarted {
            incoming_contract_commitment: contract.commitment,
            invoice_amount: Amount::from_msats(1200),
            operation_start: now(),
        };
        fed2_lnv2
            .client_ctx
            .log_event(&mut fed2_module_dbtx, incoming_payment_event)
            .await;

        fed2_lnv2
            .client_ctx
            .log_event(
                &mut fed2_module_dbtx,
                IncomingPaymentSucceeded {
                    payment_image: PaymentImage::Hash([0_u8; 32].consensus_hash()),
                },
            )
            .await;

        let complete_payment_event = CompleteLightningPaymentSucceeded {
            payment_image: PaymentImage::Hash([0_u8; 32].consensus_hash()),
        };
        fed2_lnv2
            .client_ctx
            .log_event(&mut fed2_module_dbtx, complete_payment_event)
            .await;
    }

    dbtx.commit_tx().await;

    // Inserting log entries is async so we need to retry until they are available
    retry(
        "Get all transactions",
        backoff_util::custom_backoff(Duration::ZERO, Duration::ZERO, Some(10)),
        || async {
            // There are 10 transactions and 2 events per transaction, so verify that all 20
            // events are returned
            let transactions = gateway
                .handle_payment_log_msg(PaymentLogPayload {
                    end_position: None,
                    pagination_size: 20,
                    federation_id: fed1.id(),
                    event_kinds: vec![],
                })
                .await?;
            if transactions.0.len() == 20 {
                Ok(())
            } else {
                Err(anyhow::anyhow!(
                    "Invalid number of transactions: {}, expected 20",
                    transactions.0.len()
                ))
            }
        },
    )
    .await?;

    // Verify the pagination API works (query 10 events at a time)
    let transactions = gateway
        .handle_payment_log_msg(PaymentLogPayload {
            end_position: None,
            pagination_size: 10,
            federation_id: fed1.id(),
            event_kinds: vec![],
        })
        .await?;
    assert_eq!(transactions.0.len(), 10);

    // Verify transactions are in descending order
    assert!(
        transactions
            .0
            .iter()
            .tuple_windows()
            .all(|(e1, e2)| e1.as_raw().ts_usecs > e2.as_raw().ts_usecs)
    );

    // Verify that we retrieve the rest of the events
    let start_event = transactions
        .0
        .last()
        .expect("no transactions")
        .id()
        .saturating_sub(1);

    let transactions = gateway
        .handle_payment_log_msg(PaymentLogPayload {
            end_position: Some(start_event),
            pagination_size: 20,
            federation_id: fed1.id(),
            event_kinds: vec![],
        })
        .await?;
    assert_eq!(transactions.0.len(), 10);

    // Verify filtering by `EventKind` works
    retry(
        "Get filtered transactions",
        backoff_util::custom_backoff(Duration::ZERO, Duration::ZERO, Some(10)),
        || async {
            let transactions = gateway
                .handle_payment_log_msg(PaymentLogPayload {
                    end_position: None,
                    pagination_size: 20,
                    federation_id: fed2.id(),
                    event_kinds: vec![
                        IncomingPaymentSucceeded::KIND.into(),
                        CompleteLightningPaymentSucceeded::KIND.into(),
                    ],
                })
                .await?;
            if transactions.0.len() == 2 {
                Ok(())
            } else {
                Err(anyhow::anyhow!(
                    "Invalid number of transactions: {}, expected 2",
                    transactions.0.len()
                ))
            }
        },
    )
    .await?;

    Ok(())
}

/// A federation only has to offer one of the two lightning modules, so a
/// gateway routinely serves federations with an LNv1 module and no LNv2 one.
fn lnv1_only_fixtures() -> Fixtures {
    Fixtures::new_primary(DummyClientInit, DummyInit)
        .with_server_only_module(UnknownInit)
        .with_module(
            LightningClientInit {
                gateway_conn: Some(Arc::new(MockGatewayConnection)),
            },
            LightningInit,
        )
}

/// The LNv2 routes are registered unauthenticated, so anyone can point them at
/// any federation the gateway serves. Looking up the LNv2 client module used to
/// `expect` it into existence, which panics for an LNv1-only federation and
/// takes the gateway process down with it over iroh.
#[tokio::test(flavor = "multi_thread")]
async fn lnv2_routes_reject_a_federation_without_an_lnv2_module() -> anyhow::Result<()> {
    let fixtures = lnv1_only_fixtures();
    let fed = fixtures.new_fed_degraded().await;
    let gateway = fixtures.new_gateway().await;
    fed.connect_gateway(&gateway).await;

    assert!(
        gateway.routing_info_v2(&fed.id()).await?.is_none(),
        "a federation without an LNv2 module has no LNv2 routing info"
    );

    let keypair = Keypair::new(secp256k1::SECP256K1, &mut rand::thread_rng());
    let payload = SendPaymentPayload {
        federation_id: fed.id(),
        outpoint: OutPoint {
            txid: TransactionId::from_slice(&[0; 32]).expect("32 bytes is a valid txid"),
            out_idx: 0,
        },
        contract: OutgoingContract {
            payment_image: PaymentImage::Hash([0_u8; 32].consensus_hash()),
            amount: Amount::from_msats(1000),
            expiration: 120,
            claim_pk: keypair.public_key(),
            refund_pk: keypair.public_key(),
            ephemeral_pk: keypair.public_key(),
        },
        invoice: LightningInvoice::Bolt11(FakeLightningTest::new().invoice(sats(1), None)?),
        auth: secp256k1::SECP256K1
            .sign_schnorr(&secp256k1::Message::from_digest([0; 32]), &keypair),
    };

    assert!(
        gateway.send_payment_v2(payload).await.is_err(),
        "a federation without an LNv2 module cannot be asked to send an LNv2 payment"
    );

    Ok(())
}

/// Captures the `SendPaymentPayload` its client built and then parks, leaving
/// the outgoing contract funded so a test can drive the gateway side itself.
#[derive(Debug, Default)]
struct CapturingGatewayConnection {
    routing_info: std::sync::Mutex<Option<RoutingInfo>>,
    captured: std::sync::Mutex<Option<SendPaymentPayload>>,
}

impl CapturingGatewayConnection {
    /// The client keys its contract to the gateway's `module_public_key`, which
    /// does not exist until after the fixtures this connection is built into.
    fn publish(&self, module_public_key: PublicKey) {
        *self.routing_info.lock().expect("Not poisoned") = Some(RoutingInfo {
            lightning_public_key: module_public_key,
            lightning_alias: Some("capturing-gateway".to_string()),
            module_public_key,
            send_fee_default: PaymentFee::TRANSACTION_FEE_DEFAULT,
            send_fee_minimum: PaymentFee::TRANSACTION_FEE_DEFAULT,
            expiration_delta_default: 500,
            expiration_delta_minimum: 144,
            receive_fee: PaymentFee::TRANSACTION_FEE_DEFAULT,
            receive_enabled: true,
        });
    }

    async fn captured(&self) -> SendPaymentPayload {
        retry(
            "waiting for the client to send its payment to the gateway",
            backoff_util::aggressive_backoff(),
            || async {
                self.captured
                    .lock()
                    .expect("Not poisoned")
                    .clone()
                    .context("The client has not sent its payment yet")
            },
        )
        .await
        .expect("The client sends its payment once the contract is accepted")
    }
}

#[apply(async_trait_maybe_send!)]
impl GatewayConnection for CapturingGatewayConnection {
    async fn routing_info(
        &self,
        _gateway_api: SafeUrl,
        _federation_id: &FederationId,
    ) -> Result<Option<RoutingInfo>, ServerError> {
        Ok(self.routing_info.lock().expect("Not poisoned").clone())
    }

    async fn bolt11_invoice(
        &self,
        _gateway_api: SafeUrl,
        _federation_id: FederationId,
        _contract: IncomingContract,
        _amount: Amount,
        _description: fedimint_lnv2_common::Bolt11InvoiceDescription,
        _expiry_secs: u32,
    ) -> Result<Bolt11Invoice, ServerError> {
        unimplemented!("This connection only sends")
    }

    async fn send_payment(
        &self,
        _gateway_api: SafeUrl,
        federation_id: FederationId,
        outpoint: OutPoint,
        contract: OutgoingContract,
        invoice: LightningInvoice,
        auth: Signature,
    ) -> Result<Result<[u8; 32], Signature>, ServerError> {
        *self.captured.lock().expect("Not poisoned") = Some(SendPaymentPayload {
            federation_id,
            outpoint,
            contract,
            invoice,
            auth,
        });

        // Never answer, so the client's state machine stays parked and does not
        // refund the contract out from under the test.
        std::future::pending().await
    }
}

fn capturing_lnv2_fixtures(gateway_conn: Arc<CapturingGatewayConnection>) -> Fixtures {
    Fixtures::new_primary(DummyClientInit, DummyInit)
        .with_server_only_module(UnknownInit)
        .with_module(
            LightningClientInit {
                gateway_conn: Some(Arc::new(MockGatewayConnection)),
            },
            LightningInit,
        )
        .with_module(
            fedimint_lnv2_client::LightningClientInit {
                gateway_conn: Some(gateway_conn),
                ..Default::default()
            },
            fedimint_lnv2_server::LightningInit,
        )
}

/// `/send_payment` is unauthenticated and its operation id is derived from the
/// outgoing contract, which is public in the funding transaction. Joining that
/// operation yields the preimage, so the join has to stay behind the contract's
/// auth signature. It used to run first.
#[tokio::test(flavor = "multi_thread")]
async fn lnv2_send_payment_join_requires_the_contract_auth() -> anyhow::Result<()> {
    let gateway_conn = Arc::new(CapturingGatewayConnection::default());
    let fixtures = capturing_lnv2_fixtures(gateway_conn.clone());
    let fed = fixtures.new_fed_degraded().await;
    let gateway = fixtures.new_gateway().await;
    fed.connect_gateway(&gateway).await;

    let gateway_client = gateway.select_client(fed.id()).await?.into_value();
    gateway_conn.publish(
        gateway_client
            .get_first_module::<GatewayClientModuleV2>()?
            .keypair
            .public_key(),
    );

    let user_client = fed.new_client().await;
    user_client
        .get_first_module::<DummyClientModule>()?
        .mock_receive(sats(10_000), AmountUnit::BITCOIN)
        .await;

    // Funds the outgoing contract and hands us the payload it would have posted.
    let sender = user_client.clone();
    let invoice = FakeLightningTest::new().invoice(sats(1000), None)?;
    fedimint_core::runtime::spawn("lnv2-user-send", async move {
        sender
            .get_first_module::<fedimint_lnv2_client::LightningClientModule>()
            .expect("The federation has an LNv2 module")
            .send(
                Account::Primary,
                invoice,
                Some(SafeUrl::parse("http://capturing-gateway.test").expect("Valid url")),
                serde_json::Value::Null,
            )
            .await
    });

    let payload = gateway_conn.captured().await;

    // The genuine request. This puts the operation on record, and its preimage
    // is what the forged request below must not reach.
    gateway
        .send_payment_v2(payload.clone())
        .await?
        .expect("The gateway pays the invoice and answers with its preimage");

    assert!(
        gateway_client
            .operation_exists(OperationId::from_encodable(&payload.contract))
            .await,
        "the payment has to be on record for the join to be what is under test"
    );

    // Anyone can rebuild this payload from the funding transaction. What they
    // cannot do is sign for the contract's refund key.
    let attacker = Keypair::new(secp256k1::SECP256K1, &mut rand::thread_rng());
    let forged = SendPaymentPayload {
        auth: secp256k1::SECP256K1.sign_schnorr(
            &secp256k1::Message::from_digest(
                *payload.invoice.consensus_hash::<sha256::Hash>().as_ref(),
            ),
            &attacker,
        ),
        ..payload
    };

    let error = gateway
        .send_payment_v2(forged.clone())
        .await
        .expect_err("a forged auth signature must not be answered with the payment in flight")
        .to_string();

    // Naming the check keeps this from passing for an unrelated reason.
    assert!(
        error.contains("Invalid auth signature for the invoice data"),
        "the request must be refused by the auth check, got: {error}"
    );

    // The module itself names the refusal.
    assert_matches!(
        gateway_client
            .get_first_module::<GatewayClientModuleV2>()?
            .send_payment(forged)
            .await,
        Err(GatewaySendPaymentError::InvalidAuthSignature)
    );

    Ok(())
}

/// Funds an outgoing contract for `invoice` through a real client send and
/// returns the `SendPaymentPayload` the client would have posted to the
/// gateway, so a test can drive `send_payment_v2` itself.
async fn captured_lnv2_send_payload(
    gateway: &Gateway,
    gateway_conn: &CapturingGatewayConnection,
    fed: &FederationTest,
    invoice: Bolt11Invoice,
) -> anyhow::Result<SendPaymentPayload> {
    let gateway_client = gateway.select_client(fed.id()).await?.into_value();
    gateway_conn.publish(
        gateway_client
            .get_first_module::<GatewayClientModuleV2>()?
            .keypair
            .public_key(),
    );

    let user_client = fed.new_client().await;
    user_client
        .get_first_module::<DummyClientModule>()?
        .mock_receive(sats(10_000), AmountUnit::BITCOIN)
        .await;

    let sender = user_client.clone();
    fedimint_core::runtime::spawn("lnv2-user-send", async move {
        sender
            .get_first_module::<fedimint_lnv2_client::LightningClientModule>()
            .expect("The federation has an LNv2 module")
            .send(
                Account::Primary,
                invoice,
                Some(SafeUrl::parse("http://capturing-gateway.test").expect("Valid url")),
                serde_json::Value::Null,
            )
            .await
    });

    Ok(gateway_conn.captured().await)
}

/// The scenario behind the restart-forfeiture fix, on the Lightning rail: the
/// gateway dispatches a payment, restarts, and re-enters its send state
/// machine only after the invoice has expired. The node still knows the
/// payment, so the expiry gate must step aside and the state machine must
/// resume to the preimage and claim the contract -- cancelling instead would
/// refund the sender while the dispatched payment settles, leaving the
/// gateway out of pocket.
#[tokio::test(flavor = "multi_thread")]
async fn lnv2_send_resumes_expired_invoice_already_dispatched() -> anyhow::Result<()> {
    let gateway_conn = Arc::new(CapturingGatewayConnection::default());
    let fixtures = capturing_lnv2_fixtures(gateway_conn.clone());
    let fed = fixtures.new_fed_degraded().await;
    let gateway = fixtures.new_gateway().await;
    fed.connect_gateway(&gateway).await;

    let invoice = FakeLightningTest::new().invoice(sats(1000), Some(5))?;
    let payload =
        captured_lnv2_send_payload(&gateway, &gateway_conn, &fed, invoice.clone()).await?;

    // The pre-restart dispatch: the gateway's own node pays the invoice, so
    // its outbound store knows the payment hash the way a real node would
    // after a crash mid-payment.
    gateway
        .get_lightning_context()
        .await?
        .lnrpc
        .pay(invoice.clone(), 0, Amount::ZERO)
        .await?;

    sleep_in_test(
        "waiting for the dispatched invoice to expire",
        Duration::from_secs(6),
    )
    .await;
    // Guards against the invoice fixture outliving the wait, which would
    // make this test pass without exercising the expiry gate at all.
    assert!(invoice.would_expire(duration_since_epoch()));

    let preimage = gateway
        .send_payment_v2(payload)
        .await?
        .expect("the send resumes the dispatched payment instead of forfeiting the contract");
    assert_eq!(preimage, MOCK_INVOICE_PREIMAGE);

    Ok(())
}

/// The other side of the expiry gate: an expired invoice whose payment was
/// never dispatched anywhere must still cancel, handing the sender a forfeit
/// signature that verifies against the contract so they can reclaim their
/// escrow.
#[tokio::test(flavor = "multi_thread")]
async fn lnv2_send_cancels_expired_invoice_never_dispatched() -> anyhow::Result<()> {
    let gateway_conn = Arc::new(CapturingGatewayConnection::default());
    let fixtures = capturing_lnv2_fixtures(gateway_conn.clone());
    let fed = fixtures.new_fed_degraded().await;
    let gateway = fixtures.new_gateway().await;
    fed.connect_gateway(&gateway).await;

    let invoice = FakeLightningTest::new().invoice(sats(1000), Some(5))?;
    let payload =
        captured_lnv2_send_payload(&gateway, &gateway_conn, &fed, invoice.clone()).await?;

    sleep_in_test(
        "waiting for the undispatched invoice to expire",
        Duration::from_secs(6),
    )
    .await;
    assert!(invoice.would_expire(duration_since_epoch()));

    let signature = gateway
        .send_payment_v2(payload.clone())
        .await?
        .expect_err("an expired invoice that was never dispatched is refused");
    assert!(
        payload.contract.verify_forfeit_signature(&signature),
        "the sender must receive a forfeit signature that reclaims the escrow"
    );

    Ok(())
}

/// An amountless BOLT11 invoice is rejected by `validate_outgoing_account`, but
/// the operation log entry written when the payment starts needs the amount
/// before the state machine ever gets that far, and used to `expect` it.
#[tokio::test(flavor = "multi_thread")]
async fn test_gateway_client_rejects_amountless_invoice() -> anyhow::Result<()> {
    single_federation_test(|gateway, _, fed, user_client, _| async move {
        let gateway_client = gateway.select_client(fed.id()).await?.into_value();

        let ctx = secp256k1::Secp256k1::new();
        let keypair = Keypair::new(&ctx, &mut rand::thread_rng());
        let amountless_invoice =
            lightning_invoice::InvoiceBuilder::new(lightning_invoice::Currency::Regtest)
                .description(String::new())
                .payment_hash(sha256(&[0; 32]))
                .current_timestamp()
                .min_final_cltv_expiry_delta(0)
                .payment_secret(lightning_invoice::PaymentSecret([0; 32]))
                .build_signed(|m| ctx.sign_ecdsa_recoverable(m, &keypair.secret_key()))?;

        let error = gateway_client
            .get_first_module::<GatewayClientModule>()?
            .gateway_pay_bolt11_invoice(PayInvoicePayload {
                federation_id: user_client.federation_id(),
                contract_id: sha256(&[0; 32]).into(),
                payment_data: PaymentData::Invoice(amountless_invoice),
                preimage_auth: Hash::hash(&[0; 32]),
            })
            .await
            .expect_err("an invoice without an amount is rejected");

        assert_matches!(error, GatewayPayInvoiceError::MissingInvoiceAmount);

        Ok(())
    })
    .await
}

/// `pay_invoice` is unauthenticated and keys its operation on the contract id,
/// but the state machine's dedupe key covers the whole payload, so a second
/// request that differs only in `preimage_auth` slips past it. That used to
/// panic on the duplicate operation log entry, taking the gateway down.
///
/// Not panicking is not enough on its own: nothing else pins a contract to a
/// single payment attempt, so the duplicate has to be recognised as one and
/// answered with the operation already in flight rather than buying the
/// preimage a second time out of the gateway's own funds.
///
/// Recognising it is only correct for the caller the payment belongs to, since
/// the returned operation yields the preimage and contract ids are visible to
/// every member of the federation. The operation records the `preimage_auth`
/// that started it, and only a request carrying that same one may join it.
#[tokio::test(flavor = "multi_thread")]
async fn test_gateway_client_pay_invoice_is_idempotent_per_contract() -> anyhow::Result<()> {
    single_federation_test(
        |gateway, other_lightning_client, fed, user_client, _| async move {
            let gateway_id = gateway.http_gateway_id().await;
            let gateway_client = gateway.select_client(fed.id()).await?.into_value();

            let dummy_module = user_client.get_first_module::<DummyClientModule>()?;
            dummy_module
                .mock_receive(sats(1000), AmountUnit::BITCOIN)
                .await;

            let lightning_module = user_client.get_first_module::<LightningClientModule>()?;
            let invoice = other_lightning_client.invoice(sats(250), None)?;
            let selected_gateway = lightning_module.select_gateway(&gateway_id).await;

            let OutgoingLightningPayment {
                payment_type,
                contract_id,
                fee: _,
            } = user_pay_invoice(&lightning_module, invoice.clone(), &gateway_id).await?;
            let PayType::Lightning(pay_op) = payment_type else {
                panic!("Expected Lightning payment!");
            };
            let mut pay_sub = lightning_module
                .subscribe_ln_pay(pay_op)
                .await?
                .into_stream();
            assert_eq!(pay_sub.ok().await?, LnPayState::Created);
            assert_matches!(pay_sub.ok().await?, LnPayState::Funded { .. });

            let payload = |preimage_auth| PayInvoicePayload {
                federation_id: user_client.federation_id(),
                contract_id,
                payment_data: get_payment_data(selected_gateway.clone(), invoice.clone()),
                preimage_auth,
            };

            let ours = Hash::hash(&[0; 32]);
            let theirs = Hash::hash(&[1; 32]);

            let gateway_module = gateway_client.get_first_module::<GatewayClientModule>()?;
            let first = gateway_module
                .gateway_pay_bolt11_invoice(payload(ours))
                .await?;
            // Same contract, different `preimage_auth`: a distinct state machine
            // state, so the executor's dedupe does not catch this one.
            assert!(
                matches!(
                    gateway_module
                        .gateway_pay_bolt11_invoice(payload(theirs))
                        .await,
                    Err(GatewayPayInvoiceError::Unauthorized { .. })
                ),
                "a duplicate request must not be answered with someone else's operation"
            );

            // The join is keyed on the authentication the operation recorded,
            // not on the `payment_data` the caller hands us alongside a
            // `contract_id`. Those two are independent fields of the payload, so
            // an authentication the caller holds for some other invoice must not
            // buy them a join here.
            let theirs_invoice = other_lightning_client.invoice(sats(250), None)?;
            assert!(
                matches!(
                    gateway_module
                        .gateway_pay_bolt11_invoice(PayInvoicePayload {
                            payment_data: get_payment_data(
                                selected_gateway.clone(),
                                theirs_invoice
                            ),
                            ..payload(theirs)
                        })
                        .await,
                    Err(GatewayPayInvoiceError::Unauthorized { .. })
                ),
                "an authentication for a different invoice must not join this contract"
            );

            // The authentication is recorded when the operation is created, so
            // our own retry joins right away instead of having to wait for the
            // payment to get far enough along to establish one.
            assert_eq!(
                gateway_module
                    .gateway_pay_bolt11_invoice(payload(ours))
                    .await?,
                first,
                "our own retry joins the payment already in flight"
            );

            assert_eq!(
                gateway_client
                    .operation_log()
                    .paginate_operations_rev(10, None)
                    .await
                    .len(),
                1,
                "the duplicate request must not start a second payment for the contract"
            );

            let mut gw_pay_sub = gateway_module
                .gateway_subscribe_ln_pay(first)
                .await?
                .into_stream();
            assert_eq!(gw_pay_sub.ok().await?, GatewayExtPayStates::Created);
            assert_matches!(gw_pay_sub.ok().await?, GatewayExtPayStates::Preimage { .. });
            assert_matches!(gw_pay_sub.ok().await?, GatewayExtPayStates::Success { .. });

            // Still gated once the payment has completed and the operation has
            // the preimage sitting on it for the taking.
            assert!(
                matches!(
                    gateway_module
                        .gateway_pay_bolt11_invoice(payload(theirs))
                        .await,
                    Err(GatewayPayInvoiceError::Unauthorized { .. })
                ),
                "a mismatched `preimage_auth` must not reach the preimage"
            );
            assert_eq!(
                gateway_module
                    .gateway_pay_bolt11_invoice(payload(ours))
                    .await?,
                first,
                "our own retry still joins the completed payment"
            );

            // One purchase of the preimage, so exactly one claim of the contract.
            let outgoing_fee = gateway
                .handle_get_info()
                .await?
                .federations
                .first()
                .expect("Only one federation")
                .config
                .lightning_fee
                .fee(250_000);
            assert_eq!(
                gateway_client.get_balance_for_btc(Account::Primary).await?,
                sats(250)
                    .checked_add(outgoing_fee)
                    .expect("Should not wrap around")
            );

            Ok(())
        },
    )
    .await
}

/// `Gateway::run` awaits `load_clients` before `start_gateway`, and building a
/// federation client starts its executor, so a `PayInvoice` state machine that
/// was persisted before a restart runs again while the gateway is still
/// `Disconnected`. `get_lightning_context` then reports `FailedToConnect`
/// without any RPC having been attempted, and the send path used to read that
/// local verdict as the lightning node refusing the payment: it cancelled the
/// outgoing contract, refunding a sender whose HTLC the previous process may
/// already have settled and leaving the gateway short the difference.
///
/// Only the lightning node knows whether an HTLC of ours is in flight, so the
/// gateway has to wait until it can ask, rather than answer for it.
#[tokio::test(flavor = "multi_thread")]
async fn test_gateway_waits_to_reach_lightning_before_cancelling_outgoing_payment()
-> anyhow::Result<()> {
    single_federation_test(
        |gateway, other_lightning_client, fed, user_client, _| async move {
            let gateway_id = gateway.http_gateway_id().await;
            let gateway_client = gateway.select_client(fed.id()).await?.into_value();
            user_client
                .get_first_module::<DummyClientModule>()?
                .mock_receive(sats(1000), AmountUnit::BITCOIN)
                .await;

            let lightning_module = user_client.get_first_module::<LightningClientModule>()?;
            let invoice = other_lightning_client.invoice(sats(250), None)?;

            let OutgoingLightningPayment {
                payment_type,
                contract_id,
                fee: _,
            } = user_pay_invoice(&lightning_module, invoice.clone(), &gateway_id).await?;
            let PayType::Lightning(pay_op) = payment_type else {
                panic!("Expected Lightning payment!");
            };
            let mut pay_sub = lightning_module
                .subscribe_ln_pay(pay_op)
                .await?
                .into_stream();
            assert_eq!(pay_sub.ok().await?, LnPayState::Created);
            assert_matches!(pay_sub.ok().await?, LnPayState::Funded { .. });

            // Stand in for the restart: the outgoing contract is funded and the
            // gateway's state machine is about to run against a gateway that has
            // not (re-)established its lightning session yet.
            let lightning_context = gateway.get_lightning_context().await?;
            gateway
                .set_gateway_state_out_of_band(GatewayState::Disconnected)
                .await;

            let gateway_module = gateway_client.get_first_module::<GatewayClientModule>()?;
            let operation_id = gateway_module
                .gateway_pay_bolt11_invoice(PayInvoicePayload {
                    federation_id: user_client.federation_id(),
                    contract_id,
                    payment_data: PaymentData::Invoice(invoice),
                    preimage_auth: Hash::hash(&[0; 32]),
                })
                .await?;
            let mut gw_pay_sub = gateway_module
                .gateway_subscribe_ln_pay(operation_id)
                .await?
                .into_stream();
            assert_eq!(gw_pay_sub.ok().await?, GatewayExtPayStates::Created);

            // Any verdict reached here is one the lightning node was never asked
            // for, and a cancellation cannot be taken back.
            if let Ok(state) = fedimint_core::task::timeout(
                Duration::from_secs(5),
                futures::StreamExt::next(&mut gw_pay_sub),
            )
            .await
            {
                panic!(
                    "Gateway settled the fate of an outgoing payment while not connected to its lightning node: {state:?}"
                );
            }

            // Reconnected, the payment resolves the way it always should have.
            gateway
                .set_gateway_state_out_of_band(GatewayState::Running { lightning_context })
                .await;

            assert_matches!(gw_pay_sub.ok().await?, GatewayExtPayStates::Preimage { .. });
            assert_matches!(gw_pay_sub.ok().await?, GatewayExtPayStates::Success { .. });

            Ok(())
        },
    )
    .await
}

/// A direct swap is the other half of an outgoing contract in a second
/// federation: the gateway funds an incoming contract here to buy the preimage
/// that claims that contract. `gateway_handle_direct_swap` used to have no
/// idempotency guard, so a `GatewayPayInvoice` state machine re-entering after
/// a gateway restart tried to fund the swap a second time. Funding consumed the
/// federation's offer the first time round, so the retry fails -- either
/// waiting out `fetch_and_validate_offer` or bailing on the operation that
/// already exists -- and `buy_preimage_via_direct_swap` reads that as
/// `SwapFailed` and cancels the outgoing contract. The sender is refunded while
/// the recipient is still paid out of the incoming contract the gateway funded.
///
/// The second call has nothing left to fund and everything to gain from the
/// preimage the first one is buying, so hand it that operation.
#[tokio::test(flavor = "multi_thread")]
async fn test_gateway_client_direct_swap_reentry_joins_the_funded_swap() -> anyhow::Result<()> {
    single_federation_test(|gateway, _, fed, user_client, _| async move {
        let gateway_id = gateway.http_gateway_id().await;
        let gateway_client = gateway.select_client(fed.id()).await?.into_value();
        let initial_gateway_balance = sats(1000);
        gateway_client
            .get_first_module::<DummyClientModule>()?
            .mock_receive(initial_gateway_balance, AmountUnit::BITCOIN)
            .await;

        let invoice_amount = sats(100);
        let ln_module = user_client.get_first_module::<LightningClientModule>()?;
        let lightning_gateway = ln_module.select_gateway(&gateway_id).await;
        let (_invoice_op, invoice, _) = ln_module
            .create_bolt11_invoice(
                invoice_amount,
                Bolt11InvoiceDescription::Direct(Description::new("direct swap".to_string())?),
                None,
                "test direct swap re-entry",
                lightning_gateway,
            )
            .await?;

        let swap_params = SwapParameters {
            payment_hash: *invoice.payment_hash(),
            amount_msat: invoice_amount,
        };
        let gateway_module = gateway_client.get_first_module::<GatewayClientModule>()?;
        let first = gateway_module
            .gateway_handle_direct_swap(swap_params.clone(), true)
            .await?
            .expect("a permitted fresh dispatch starts the swap");
        let mut receive_sub = gateway_module
            .gateway_subscribe_ln_receive(first)
            .await?
            .into_stream();
        assert_eq!(receive_sub.ok().await?, GatewayExtReceiveStates::Funding);
        assert_matches!(
            receive_sub.ok().await?,
            GatewayExtReceiveStates::Preimage { .. }
        );

        // The restart: the same swap is asked for again, with the offer that
        // funded it already consumed.
        // A re-entrant call resumes even when a fresh dispatch is forbidden:
        // this is the restart-after-invoice-expiry case, which must join the
        // swap already in flight rather than cancel it.
        let second = fedimint_core::task::timeout(
            Duration::from_secs(30),
            gateway_module.gateway_handle_direct_swap(swap_params, false),
        )
        .await
        .expect("a re-entrant direct swap must not wait on the offer it already consumed")?;

        assert_eq!(
            Some(first),
            second,
            "the re-entrant swap joins the operation already holding the preimage"
        );
        assert_eq!(
            gateway_client.get_balance_for_btc(Account::Primary).await?,
            initial_gateway_balance.saturating_sub(invoice_amount),
            "the incoming contract must only be funded once"
        );

        // The check above the funding helper cannot settle a race on its own, so
        // two callers that both get past it must still end up on one operation.
        let (_invoice_op, concurrent_invoice, _) = ln_module
            .create_bolt11_invoice(
                invoice_amount,
                Bolt11InvoiceDescription::Direct(Description::new("concurrent".to_string())?),
                None,
                "test concurrent direct swap",
                ln_module.select_gateway(&gateway_id).await,
            )
            .await?;
        let concurrent_swap_params = SwapParameters {
            payment_hash: *concurrent_invoice.payment_hash(),
            amount_msat: invoice_amount,
        };
        let (left, right) = tokio::join!(
            gateway_module.gateway_handle_direct_swap(concurrent_swap_params.clone(), true),
            gateway_module.gateway_handle_direct_swap(concurrent_swap_params, true),
        );
        assert_eq!(
            left?, right?,
            "concurrent requests for one swap must share the single funded operation"
        );
        assert_eq!(
            gateway_client.get_balance_for_btc(Account::Primary).await?,
            initial_gateway_balance.saturating_sub(invoice_amount + invoice_amount),
            "the second swap's incoming contract must also only be funded once"
        );

        // A swap that was never started must not start when fresh dispatch is
        // forbidden -- this is the expired-invoice cancel path -- and the
        // refusal must leave the offer intact for a later permitted dispatch.
        let (_invoice_op, refused_invoice, _) = ln_module
            .create_bolt11_invoice(
                invoice_amount,
                Bolt11InvoiceDescription::Direct(Description::new("refused".to_string())?),
                None,
                "test forbidden fresh direct swap",
                ln_module.select_gateway(&gateway_id).await,
            )
            .await?;
        let refused_swap_params = SwapParameters {
            payment_hash: *refused_invoice.payment_hash(),
            amount_msat: invoice_amount,
        };
        assert_eq!(
            gateway_module
                .gateway_handle_direct_swap(refused_swap_params.clone(), false)
                .await?,
            None,
            "no operation exists and fresh dispatch is forbidden, so nothing may start"
        );
        assert_eq!(
            gateway_client.get_balance_for_btc(Account::Primary).await?,
            initial_gateway_balance.saturating_sub(invoice_amount + invoice_amount),
            "a refused swap must not fund anything"
        );
        assert!(
            gateway_module
                .gateway_handle_direct_swap(refused_swap_params, true)
                .await?
                .is_some(),
            "the refusal must not have consumed the offer"
        );

        Ok(())
    })
    .await
}

/// Following an operation that was never started is refused with the lookup
/// failure itself, on both the pay and the receive side.
#[tokio::test(flavor = "multi_thread")]
async fn gateway_client_subscriptions_reject_an_unknown_operation() -> anyhow::Result<()> {
    single_federation_test(|gateway, _, fed, _, _| async move {
        let gateway_client = gateway.select_client(fed.id()).await?.into_value();
        let gateway_module = gateway_client.get_first_module::<GatewayClientModule>()?;
        let unknown = OperationId::new_random();

        assert_matches!(
            gateway_module.gateway_subscribe_ln_pay(unknown).await,
            Err(OperationLookupError::NotFound(_))
        );
        assert_matches!(
            gateway_module.gateway_subscribe_ln_receive(unknown).await,
            Err(OperationLookupError::NotFound(_))
        );

        Ok(())
    })
    .await
}

/// A direct swap for a payment the federation holds no offer for is refused
/// with the offer lookup's own failure, and nothing is funded.
#[tokio::test(flavor = "multi_thread")]
async fn gateway_client_direct_swap_without_an_offer_is_refused() -> anyhow::Result<()> {
    single_federation_test(|gateway, _, fed, _, _| async move {
        let gateway_client = gateway.select_client(fed.id()).await?.into_value();
        let initial_gateway_balance = sats(1000);
        gateway_client
            .get_first_module::<DummyClientModule>()?
            .mock_receive(initial_gateway_balance, AmountUnit::BITCOIN)
            .await;

        let error = gateway_client
            .get_first_module::<GatewayClientModule>()?
            .gateway_handle_direct_swap(
                SwapParameters {
                    payment_hash: sha256(&[15]),
                    amount_msat: Amount::from_msats(100),
                },
                true,
            )
            .await
            .expect_err("There is no offer to fund");

        assert_matches!(
            error,
            HandleDirectSwapError::IncomingContract(IncomingSmError::TimeoutFetchingOffer { .. })
        );
        assert_eq!(
            gateway_client.get_balance_for_btc(Account::Primary).await?,
            initial_gateway_balance
        );

        Ok(())
    })
    .await
}

/// Funding a direct swap needs the gateway's ecash, so a gateway without any
/// is refused when the funding transaction is built.
#[tokio::test(flavor = "multi_thread")]
async fn lnv2_relay_direct_swap_without_funds_is_refused() -> anyhow::Result<()> {
    let fixtures = fixtures();
    let fed = fixtures.new_fed_degraded().await;
    let gateway = fixtures.new_gateway().await;
    fed.connect_gateway(&gateway).await;

    let client = gateway.select_client(fed.id()).await?.into_value();
    let contract = decryptable_incoming_contract(&client)?;
    let operation_id = OperationId::from_encodable(&contract);
    let commitment = contract.commitment.clone();

    assert_matches!(
        client
            .get_first_module::<GatewayClientModuleV2>()?
            .relay_direct_swap(contract.clone(), 900, true)
            .await,
        Err(RelayDirectSwapError::Transaction(
            TransactionSubmitError::InsufficientFunds(_)
        ))
    );
    assert!(
        client
            .operation_log()
            .get_operation(operation_id)
            .await
            .is_none()
    );
    let module = client.get_first_module::<GatewayClientModuleV2>()?;
    assert!(
        module
            .client_ctx
            .get_own_operation_active_states(operation_id)
            .await
            .is_empty()
    );
    assert!(
        module
            .client_ctx
            .get_own_operation_inactive_states(operation_id)
            .await
            .is_empty()
    );
    assert!(incoming_start_events(&client).await.is_empty());

    // A failed finalization must roll back its writes and leave the same
    // contract eligible for a later funded attempt.
    send_msats_to_gateway(&gateway, fed.id(), 1_000_000_000).await;
    assert_eq!(
        client
            .get_first_module::<GatewayClientModuleV2>()?
            .relay_direct_swap(contract, 900, true)
            .await?,
        Some(FinalReceiveState::Success([0; 32]))
    );
    assert!(
        client
            .operation_log()
            .get_operation(operation_id)
            .await
            .is_some()
    );
    let events = incoming_start_events(&client).await;
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].incoming_contract_commitment, commitment);
    assert_eq!(events[0].invoice_amount, Amount::from_msats(900));

    Ok(())
}

/// One preimage settles contracts on either protocol, so cancellation must
/// retain the hash claim that prevents another payout.
#[tokio::test(flavor = "multi_thread")]
async fn lnv2_payout_refuses_lnv1_payment_of_same_hash() -> anyhow::Result<()> {
    let gateway_conn = Arc::new(CapturingGatewayConnection::default());
    let fixtures = capturing_lnv2_fixtures(gateway_conn.clone());
    let fed = fixtures.new_fed_degraded().await;
    let gateway = fixtures.new_gateway().await;
    fed.connect_gateway(&gateway).await;
    let invoice = FakeLightningTest::new().invoice(sats(250), None)?;

    let payload =
        captured_lnv2_send_payload(&gateway, &gateway_conn, &fed, invoice.clone()).await?;
    let preimage = gateway
        .send_payment_v2(payload.clone())
        .await?
        .expect("the gateway pays the invoice over LNv2");
    let gateway_client = gateway.select_client(fed.id()).await?.into_value();
    let gateway_balance = retry(
        "waiting for the original LNv2 contract claim",
        backoff_util::aggressive_backoff(),
        || async {
            let balance = gateway_client.get_balance_for_btc(Account::Primary).await?;
            anyhow::ensure!(
                balance > Amount::ZERO,
                "original claim is not spendable yet"
            );
            Ok(balance)
        },
    )
    .await?;

    let user_client = fed.new_client().await;
    user_client
        .get_first_module::<DummyClientModule>()?
        .mock_receive(sats(1000), AmountUnit::BITCOIN)
        .await;
    let ln_module = user_client.get_first_module::<LightningClientModule>()?;
    ln_module.update_gateway_cache().await?;
    let lightning_gateway = ln_module
        .select_gateway(&gateway.http_gateway_id().await)
        .await;
    let OutgoingLightningPayment {
        payment_type: PayType::Lightning(pay_op),
        contract_id,
        ..
    } = ln_module
        .pay_bolt11_invoice(lightning_gateway.clone(), invoice.clone(), ())
        .await?
    else {
        panic!("Expected a Lightning payment");
    };
    let mut pay_sub = ln_module.subscribe_ln_pay(pay_op).await?.into_stream();
    assert_eq!(pay_sub.ok().await?, LnPayState::Created);
    assert_matches!(pay_sub.ok().await?, LnPayState::Funded { .. });

    let gateway_module = gateway_client.get_first_module::<GatewayClientModule>()?;
    let operation = gateway_module
        .gateway_pay_bolt11_invoice(PayInvoicePayload {
            federation_id: fed.id(),
            contract_id,
            payment_data: get_payment_data(lightning_gateway, invoice),
            preimage_auth: Hash::hash(&[0; 32]),
        })
        .await?;
    let mut gateway_pay_sub = gateway_module
        .gateway_subscribe_ln_pay(operation)
        .await?
        .into_stream();
    assert_eq!(gateway_pay_sub.ok().await?, GatewayExtPayStates::Created);
    assert_matches!(
        gateway_pay_sub.ok().await?,
        GatewayExtPayStates::Canceled {
            error: OutgoingPaymentError {
                error_type: OutgoingPaymentErrorType::PaymentHashAlreadyClaimed,
                ..
            }
        },
        "the refused LNv1 contract is cancelled without another payout"
    );
    assert_eq!(
        gateway_client.get_balance_for_btc(Account::Primary).await?,
        gateway_balance
    );
    assert_eq!(
        gateway.send_payment_v2(payload).await?,
        Ok(preimage),
        "the original LNv2 operation remains available"
    );

    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn lnv1_payout_refuses_lnv2_payment_of_same_hash() -> anyhow::Result<()> {
    let gateway_conn = Arc::new(CapturingGatewayConnection::default());
    let fixtures = capturing_lnv2_fixtures(gateway_conn.clone());
    let fed = fixtures.new_fed_degraded().await;
    let gateway = fixtures.new_gateway().await;
    fed.connect_gateway(&gateway).await;
    let invoice = FakeLightningTest::new().invoice(sats(250), None)?;

    let user_client = fed.new_client().await;
    user_client
        .get_first_module::<DummyClientModule>()?
        .mock_receive(sats(1000), AmountUnit::BITCOIN)
        .await;
    user_client
        .get_first_module::<LightningClientModule>()?
        .update_gateway_cache()
        .await?;
    gateway_pay_valid_invoice(
        invoice.clone(),
        &user_client,
        &gateway.select_client(fed.id()).await?.into_value(),
        &gateway.http_gateway_id().await,
    )
    .await?;

    let payload = captured_lnv2_send_payload(&gateway, &gateway_conn, &fed, invoice).await?;
    assert!(
        gateway.send_payment_v2(payload).await.is_err(),
        "the LNv2 contract is refused without paying again"
    );

    Ok(())
}

/// An LNv1 gateway connection that loses every reply until `reachable` is set,
/// like a client that cannot reach its gateway after sending a payment.
#[derive(Debug, Default)]
struct UnreachableLnV1GatewayConnection {
    reachable: AtomicBool,
}

#[apply(async_trait_maybe_send!)]
impl fedimint_ln_client::GatewayConnection for UnreachableLnV1GatewayConnection {
    async fn verify_gateway_availability(
        &self,
        _gateway: &LightningGateway,
    ) -> Result<(), ServerError> {
        Ok(())
    }

    async fn pay_invoice(
        &self,
        _gateway: LightningGateway,
        _payload: PayInvoicePayload,
    ) -> Result<String, GatewayPayError> {
        if self.reachable.load(Ordering::SeqCst) {
            // A gateway that already paid the invoice returns its preimage
            // again
            Ok(fedimint_core::hex::encode(MOCK_INVOICE_PREIMAGE))
        } else {
            Err(GatewayPayError::GatewayInternalError {
                error_code: Some(404),
                error_message: "Gateway unreachable".to_string(),
            })
        }
    }
}

/// A client that cannot reach the gateway until the timelock of its outgoing
/// contract must not refund a contract the gateway already claimed. The
/// federation would reject that refund, and the paid payment would end in
/// `UnexpectedError`. The client asks the gateway for the preimage instead.
#[tokio::test(flavor = "multi_thread")]
async fn lnv1_payment_claimed_while_gateway_unreachable_succeeds_after_timelock()
-> anyhow::Result<()> {
    if Fixtures::is_real_test() {
        info!(
            target: LOG_TEST,
            "Skipping test as mining past the timelock is too slow in real bitcoind setup"
        );
        return Ok(());
    }

    let gateway_conn = Arc::new(UnreachableLnV1GatewayConnection::default());
    let fixtures = Fixtures::new_primary(DummyClientInit, DummyInit)
        .with_server_only_module(UnknownInit)
        .with_module(
            LightningClientInit {
                gateway_conn: Some(gateway_conn.clone()),
            },
            LightningInit,
        )
        .with_module(
            fedimint_lnv2_client::LightningClientInit::default(),
            fedimint_lnv2_server::LightningInit,
        );
    let fed = fixtures.new_fed_degraded().await;
    let gateway = fixtures.new_gateway().await;
    fed.connect_gateway(&gateway).await;
    let user_client = fed.new_client().await;
    let gateway_client = gateway.select_client(fed.id()).await?.into_value();
    user_client
        .get_first_module::<DummyClientModule>()?
        .mock_receive(sats(1000), AmountUnit::BITCOIN)
        .await;

    let user_ln = user_client.get_first_module::<LightningClientModule>()?;
    let gateway_id = gateway.http_gateway_id().await;
    let invoice = FakeLightningTest::new().invoice(sats(250), None)?;
    let OutgoingLightningPayment {
        payment_type,
        contract_id,
        fee: _,
    } = user_pay_invoice(&user_ln, invoice.clone(), &gateway_id).await?;
    let PayType::Lightning(pay_op) = payment_type else {
        panic!("Expected a Lightning payment");
    };
    let mut pay_sub = user_ln.subscribe_ln_pay(pay_op).await?.into_stream();
    assert_eq!(pay_sub.ok().await?, LnPayState::Created);
    let LnPayState::Funded {
        block_height: timelock,
    } = pay_sub.ok().await?
    else {
        panic!("Expected the outgoing contract to be funded");
    };

    // The gateway pays the invoice and claims the contract, but the client
    // never gets its reply.
    let payload = PayInvoicePayload {
        federation_id: user_client.federation_id(),
        contract_id,
        payment_data: get_payment_data(user_ln.select_gateway(&gateway_id).await, invoice),
        preimage_auth: Hash::hash(&[0; 32]),
    };
    let gateway_ln = gateway_client.get_first_module::<GatewayClientModule>()?;
    let gateway_pay_op = gateway_ln.gateway_pay_bolt11_invoice(payload).await?;
    let mut gateway_pay_sub = gateway_ln
        .gateway_subscribe_ln_pay(gateway_pay_op)
        .await?
        .into_stream();
    assert_eq!(gateway_pay_sub.ok().await?, GatewayExtPayStates::Created);
    assert_matches!(
        gateway_pay_sub.ok().await?,
        GatewayExtPayStates::Preimage { .. }
    );
    assert_matches!(
        gateway_pay_sub.ok().await?,
        GatewayExtPayStates::Success { .. }
    );
    retry(
        "waiting for the gateway's claim of the contract",
        backoff_util::aggressive_backoff_long(),
        || async {
            let account = user_ln
                .api
                .fetch_contract(contract_id)
                .await?
                .context("The federation does not know the contract")?;
            anyhow::ensure!(
                account.amount == Amount::ZERO,
                "The contract still holds {}",
                account.amount
            );
            Ok(())
        },
    )
    .await?;

    // A client that refunds reports it right away after the restart, while
    // the gateway is still unreachable.
    drop(pay_sub);
    let user_client = pass_timelock_and_restart(&fixtures, user_client, timelock).await?;
    let user_ln = user_client.get_first_module::<LightningClientModule>()?;
    let mut pay_sub = user_ln.subscribe_ln_pay(pay_op).await?.into_stream();
    assert_eq!(pay_sub.ok().await?, LnPayState::Created);
    assert_matches!(pay_sub.ok().await?, LnPayState::Funded { .. });
    assert!(
        timeout(Duration::from_secs(10), pay_sub.next())
            .await
            .is_err(),
        "The client must not refund a contract the gateway claimed"
    );

    // Both the gateway transition and the timeout transition ask this gateway
    // for the preimage now, so the success below can come from either. The
    // unit tests in `fedimint-ln-client` cover the timeout transition on its
    // own.
    gateway_conn.reachable.store(true, Ordering::SeqCst);
    let preimage = timeout(Duration::from_secs(60), async {
        loop {
            match pay_sub.ok().await? {
                LnPayState::AwaitingChange => {}
                LnPayState::Success { preimage } => break anyhow::Ok(preimage),
                state => panic!("Expected the payment to succeed, got {state:?}"),
            }
        }
    })
    .await
    .context("The payment did not succeed once the gateway was reachable")??;
    assert_eq!(preimage, fedimint_core::hex::encode(MOCK_INVOICE_PREIMAGE));

    Ok(())
}

/// A client that restarts after the timelock of a contract the gateway never
/// claimed refunds it, even though it cannot reach the gateway.
#[tokio::test(flavor = "multi_thread")]
async fn lnv1_unclaimed_payment_is_refunded_after_timelock_restart() -> anyhow::Result<()> {
    if Fixtures::is_real_test() {
        info!(
            target: LOG_TEST,
            "Skipping test as mining past the timelock is too slow in real bitcoind setup"
        );
        return Ok(());
    }

    let gateway_conn = Arc::new(UnreachableLnV1GatewayConnection::default());
    let fixtures = Fixtures::new_primary(DummyClientInit, DummyInit)
        .with_server_only_module(UnknownInit)
        .with_module(
            LightningClientInit {
                gateway_conn: Some(gateway_conn.clone()),
            },
            LightningInit,
        )
        .with_module(
            fedimint_lnv2_client::LightningClientInit::default(),
            fedimint_lnv2_server::LightningInit,
        );
    let fed = fixtures.new_fed_degraded().await;
    let gateway = fixtures.new_gateway().await;
    fed.connect_gateway(&gateway).await;
    let user_client = fed.new_client().await;
    user_client
        .get_first_module::<DummyClientModule>()?
        .mock_receive(sats(1000), AmountUnit::BITCOIN)
        .await;

    let user_ln = user_client.get_first_module::<LightningClientModule>()?;
    let gateway_id = gateway.http_gateway_id().await;
    let invoice = FakeLightningTest::new().invoice(sats(250), None)?;
    let OutgoingLightningPayment { payment_type, .. } =
        user_pay_invoice(&user_ln, invoice, &gateway_id).await?;
    let PayType::Lightning(pay_op) = payment_type else {
        panic!("Expected a Lightning payment");
    };
    let mut pay_sub = user_ln.subscribe_ln_pay(pay_op).await?.into_stream();
    assert_eq!(pay_sub.ok().await?, LnPayState::Created);
    let LnPayState::Funded {
        block_height: timelock,
    } = pay_sub.ok().await?
    else {
        panic!("Expected the outgoing contract to be funded");
    };
    assert!(user_client.get_balance_for_btc(Account::Primary).await? < sats(1000));

    drop(pay_sub);
    let user_client = pass_timelock_and_restart(&fixtures, user_client, timelock).await?;
    let user_ln = user_client.get_first_module::<LightningClientModule>()?;
    let mut pay_sub = user_ln.subscribe_ln_pay(pay_op).await?.into_stream();
    assert_eq!(pay_sub.ok().await?, LnPayState::Created);
    assert_matches!(pay_sub.ok().await?, LnPayState::Funded { .. });
    timeout(Duration::from_secs(60), async {
        assert_matches!(pay_sub.ok().await?, LnPayState::WaitingForRefund { .. });
        assert_matches!(pay_sub.ok().await?, LnPayState::Refunded { .. });
        anyhow::Ok(())
    })
    .await
    .context("The unclaimed contract was not refunded")??;

    retry(
        "waiting for the refund to reach the wallet",
        backoff_util::aggressive_backoff_long(),
        || async {
            let balance = user_client.get_balance_for_btc(Account::Primary).await?;
            anyhow::ensure!(balance == sats(1000), "The balance is still {balance}");
            Ok(())
        },
    )
    .await?;

    Ok(())
}

/// Mines past `timelock` and waits until the federation's block count passes
/// it, after which only the client can spend the outgoing contract. Then
/// restarts `user_client`, so its state machine asks for the block count again
/// instead of waiting on a request made before the timelock passed.
async fn pass_timelock_and_restart(
    fixtures: &Fixtures,
    user_client: ClientHandleArc,
    timelock: u32,
) -> anyhow::Result<ClientHandleArc> {
    let bitcoin = fixtures.bitcoin();
    let blocks_to_timelock = u64::from(timelock).saturating_sub(bitcoin.get_block_count().await);
    bitcoin.mine_blocks(blocks_to_timelock + 12).await;
    let user_ln = user_client.get_first_module::<LightningClientModule>()?;
    retry(
        "waiting for the federation to pass the timelock",
        backoff_util::aggressive_backoff_long(),
        || async {
            let block_count = user_ln
                .api
                .fetch_consensus_block_count()
                .await?
                .context("The federation has no block count yet")?;
            anyhow::ensure!(
                u64::from(timelock) < block_count,
                "Block count {block_count} has not passed the timelock {timelock}"
            );
            Ok(())
        },
    )
    .await?;

    Ok(Arc::new(
        Arc::try_unwrap(user_client)
            .map_err(|_| anyhow::anyhow!("The test holds the only client handle"))?
            .restart()
            .await?,
    ))
}
