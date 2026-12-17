mod activity_settings;
mod auth_and_setup;
mod error_surfacing;
mod federations;
mod lightning;

use std::collections::{BTreeMap, BTreeSet};
use std::str::FromStr as _;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use ::lightning::offers::offer::OfferBuilder;
use async_trait::async_trait;
use axum::Router;
use axum::body::{Body, to_bytes};
use axum::http::{Method, Request, StatusCode, header};
use axum::response::Response;
use bitcoin::hashes::{Hash as _, sha256};
use bitcoin::secp256k1::{Keypair, PublicKey, Secp256k1, SecretKey};
use bitcoin::{Address, Network, Txid};
use fedimint_core::config::FederationId;
use fedimint_core::invite_code::InviteCode;
use fedimint_core::task::TaskGroup;
use fedimint_core::util::SafeUrl;
use fedimint_core::{Amount, PeerId, TieredCounts, TieredMulti};
use fedimint_gateway_common::{
    ChainSource, ChannelInfo, CloseChannelsWithPeerRequest, CloseChannelsWithPeerResponse,
    ConnectFedPayload, ConnectPeerRequest, ConnectorType, CreateInvoiceForOperatorPayload,
    CreateOfferPayload, CreateOfferResponse, DepositAddressPayload, FederationBalanceInfo,
    FederationConfig, FederationInfo, GatewayBalances, GatewayInfo, LeaveFedPayload, LightningInfo,
    LightningMode, ListTransactionsPayload, ListTransactionsResponse, MnemonicResponse,
    OpenChannelRequest, PayInvoiceForOperatorPayload, PayOfferPayload, PayOfferResponse,
    PaymentLogPayload, PaymentLogResponse, PaymentPolicy, PaymentStats, PaymentSummaryPayload,
    PaymentSummaryResponse, ReceiveEcashPayload, ReceiveEcashResponse, RegisteredProtocol,
    SendOnchainRequest, SetChannelFeesRequest, SetFeesPayload, SetMnemonicPayload,
    SetPaymentPolicyPayload, SpendEcashPayload, SpendEcashResponse, WithdrawPayload,
    WithdrawPreviewPayload, WithdrawPreviewResponse, WithdrawResponse,
};
use fedimint_ln_common::contracts::Preimage;
use fedimint_lnv2_common::gateway_api::PaymentFee;
use fedimint_mint_client::{OOBNotes, SpendableNote};
use fedimint_wallet_client::PegOutFees;
use lightning_invoice::{Bolt11Invoice, Currency, InvoiceBuilder, PaymentSecret};
use tower::ServiceExt as _;

use crate::{IAdminGateway, router};

pub(crate) const TEST_PASSWORD: &str = "super-secret-gateway-pass";

pub(crate) fn sample_v1_oob_notes(fed_id: FederationId, amount: Amount) -> String {
    let secp = Secp256k1::new();
    let sk = SecretKey::from_slice(&[7u8; 32]).expect("valid secret key");
    let keypair = Keypair::from_secret_key(&secp, &sk);
    let note = SpendableNote {
        signature: tbs::Signature(bls12_381::G1Affine::generator()),
        spend_key: keypair,
    };
    let notes = TieredMulti::from_iter([(amount, note)]);
    OOBNotes::new(fed_id.to_prefix(), notes).to_string()
}

pub(crate) fn sample_bolt11_invoice(amount_msats: Option<u64>, desc: &str) -> Bolt11Invoice {
    let ctx = Secp256k1::new();
    let sk = SecretKey::from_slice(&[3u8; 32]).expect("valid secret key");
    let mut builder = InvoiceBuilder::new(Currency::Regtest)
        .description(desc.to_owned())
        .payment_hash(sha256::Hash::hash(&[11u8; 32]))
        .current_timestamp()
        .min_final_cltv_expiry_delta(18)
        .payment_secret(PaymentSecret([22u8; 32]));
    if let Some(msats) = amount_msats {
        builder = builder.amount_milli_satoshis(msats);
    }
    builder
        .build_signed(|m| ctx.sign_ecdsa_recoverable(m, &sk))
        .expect("valid test bolt11 invoice")
}

pub(crate) fn sample_bolt12_offer(amount_msats: Option<u64>, desc: &str) -> String {
    let pubkey =
        PublicKey::from_str("0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798")
            .expect("valid pubkey");
    let mut builder = OfferBuilder::new(pubkey).description(desc.to_owned());
    if let Some(msats) = amount_msats {
        builder = builder.amount_msats(msats);
    }
    builder
        .build()
        .expect("valid test bolt12 offer")
        .to_string()
}

pub(crate) struct MockState {
    pub(crate) configured: bool,
    pub(crate) gateway_info: GatewayInfo,
    pub(crate) get_info_error: Option<String>,
    pub(crate) balances: Result<GatewayBalances, String>,
    pub(crate) payment_summary: Result<PaymentSummaryResponse, String>,
    pub(crate) chain_source: (ChainSource, Network),
    pub(crate) set_mnemonic_error: Option<String>,
    pub(crate) last_set_mnemonic: Option<SetMnemonicPayload>,
    pub(crate) invite_codes: BTreeMap<FederationId, BTreeMap<PeerId, (String, InviteCode)>>,
    pub(crate) note_summary: Result<TieredCounts, String>,
    pub(crate) connect_fed_result: Option<Result<FederationInfo, String>>,
    pub(crate) leave_fed_error: Option<String>,
    pub(crate) set_fees_error: Option<String>,
    pub(crate) set_policy_error: Option<String>,
    pub(crate) deposit_address_result: Result<Address, String>,
    pub(crate) withdraw_preview_result: Result<WithdrawPreviewResponse, String>,
    pub(crate) withdraw_result: Result<WithdrawResponse, String>,
    pub(crate) spend_ecash_result: Result<SpendEcashResponse, String>,
    pub(crate) receive_ecash_result: Result<ReceiveEcashResponse, String>,
    pub(crate) last_set_fees: Option<SetFeesPayload>,
    pub(crate) last_set_policy: Option<SetPaymentPolicyPayload>,
    pub(crate) last_withdraw: Option<WithdrawPayload>,
    // Checkpoint 3 mock fields
    pub(crate) channels: Result<Vec<ChannelInfo>, String>,
    pub(crate) open_channel_result: Result<Txid, String>,
    pub(crate) last_open_channel: Option<OpenChannelRequest>,
    pub(crate) connect_peer_error: Option<String>,
    pub(crate) last_connect_peer: Option<ConnectPeerRequest>,
    pub(crate) close_channel_result: Result<CloseChannelsWithPeerResponse, String>,
    pub(crate) last_close_channel: Option<CloseChannelsWithPeerRequest>,
    pub(crate) set_channel_fees_error: Option<String>,
    pub(crate) last_set_channel_fees: Option<SetChannelFeesRequest>,
    pub(crate) send_onchain_result: Result<Txid, String>,
    pub(crate) last_send_onchain: Option<SendOnchainRequest>,
    pub(crate) ln_onchain_address_result: Result<Address, String>,
    pub(crate) create_invoice_result: Result<Bolt11Invoice, String>,
    pub(crate) pay_invoice_result: Result<Preimage, String>,
    pub(crate) create_offer_result: Result<CreateOfferResponse, String>,
    pub(crate) pay_offer_result: Result<PayOfferResponse, String>,
    pub(crate) last_pay_offer: Option<PayOfferPayload>,
    pub(crate) transactions_result: Result<ListTransactionsResponse, String>,
    pub(crate) last_transactions_payload: Option<ListTransactionsPayload>,
    pub(crate) payment_log_result: Result<PaymentLogResponse, String>,
    pub(crate) last_payment_log_payload: Option<PaymentLogPayload>,
    pub(crate) mnemonic_result: Result<MnemonicResponse, String>,
    pub(crate) shutdown_error: Option<String>,
    pub(crate) calls: Vec<String>,
}

pub(crate) struct MockGatewayApi {
    password_hash: String,
    version: String,
    pub(crate) state: Mutex<MockState>,
}

impl MockGatewayApi {
    pub(crate) fn new(configured: bool) -> Arc<Self> {
        let pubkey = PublicKey::from_str(
            "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798",
        )
        .expect("valid secp256k1 generator pubkey");

        let fed_id = FederationId::dummy();
        let invite_code = InviteCode::new(
            SafeUrl::parse("wss://guardian.example.org:8173").expect("valid url"),
            PeerId::from(0),
            fed_id,
            None,
        );

        let mut registrations = BTreeMap::new();
        registrations.insert(
            RegisteredProtocol::Http,
            (
                SafeUrl::parse("https://gw.example.org").expect("valid url"),
                pubkey,
            ),
        );

        let fed_info = FederationInfo {
            federation_id: fed_id,
            federation_name: Some("Test Federation".to_owned()),
            balance_msat: Amount::from_sats(250_000),
            config: FederationConfig {
                invite_code: invite_code.clone(),
                federation_index: 1,
                lightning_fee: PaymentFee::TRANSACTION_FEE_DEFAULT,
                transaction_fee: PaymentFee::TRANSACTION_FEE_DEFAULT,
                payment_policies: BTreeSet::new(),
                _connector: ConnectorType::Tcp,
            },
            last_backup_time: Some(fedimint_core::time::now()),
        };

        let mut invite_codes = BTreeMap::new();
        let mut peers = BTreeMap::new();
        peers.insert(PeerId::from(0), ("Guardian-0".to_owned(), invite_code));
        invite_codes.insert(fed_id, peers);

        let gateway_info = GatewayInfo {
            version_hash: "abcdef1234567890abcdef1234567890abcdef12".to_owned(),
            federations: vec![fed_info],
            federation_fake_scids: Some(BTreeMap::from([(1, fed_id)])),
            gateway_state: "Running".to_owned(),
            lightning_info: LightningInfo::Connected {
                public_key: pubkey,
                alias: "test-ldk-node".to_owned(),
                network: Network::Regtest,
                block_height: 891_420,
                synced_to_chain: true,
            },
            lightning_mode: LightningMode::Ldk {
                lightning_port: 9735,
                alias: "test-ldk-node".to_owned(),
            },
            registrations,
        };

        let balances = Ok(GatewayBalances {
            onchain_balance_sats: 1_000_000,
            spendable_onchain_balance_sats: Some(850_000),
            lightning_balance_msats: 500_000_000,
            ecash_balances: vec![FederationBalanceInfo {
                federation_id: fed_id,
                ecash_balance_msats: Amount::from_sats(250_000),
            }],
            inbound_lightning_liquidity_msats: 750_000_000,
        });

        let payment_summary = Ok(PaymentSummaryResponse {
            outgoing: PaymentStats {
                average_latency: Some(Duration::from_millis(420)),
                median_latency: Some(Duration::from_millis(310)),
                total_fees: Amount::from_msats(12_500),
                total_success: 14,
                total_failure: 1,
            },
            incoming: PaymentStats {
                average_latency: Some(Duration::from_millis(190)),
                median_latency: Some(Duration::from_millis(150)),
                total_fees: Amount::from_msats(8_200),
                total_success: 22,
                total_failure: 0,
            },
        });

        let sample_addr = Address::p2wsh(bitcoin::Script::new(), Network::Regtest);
        let sample_txid =
            Txid::from_str("4a5e1e4baab89f3a32518a88c31bc87f618f76673e2cc77ab2127b7afdeda33b")
                .expect("valid txid");
        let sample_oob = sample_v1_oob_notes(fed_id, Amount::from_msats(4_096));
        let sample_invoice = sample_bolt11_invoice(Some(50_000), "operator receive");
        let sample_offer = sample_bolt12_offer(Some(50_000), "operator offer");

        let mut note_summary = TieredCounts::default();
        note_summary.inc(Amount::from_sats(100), 3);
        note_summary.inc(Amount::from_sats(1_000), 2);

        Arc::new(Self {
            password_hash: bcrypt::hash(TEST_PASSWORD, 4).expect("bcrypt hash"),
            version: "0.14.0-test".to_owned(),
            state: Mutex::new(MockState {
                configured,
                gateway_info,
                get_info_error: None,
                balances,
                payment_summary,
                chain_source: (
                    ChainSource::Esplora {
                        server_url: SafeUrl::parse("https://esplora.example.org").expect("url"),
                    },
                    Network::Regtest,
                ),
                set_mnemonic_error: None,
                last_set_mnemonic: None,
                invite_codes,
                note_summary: Ok(note_summary),
                connect_fed_result: None,
                leave_fed_error: None,
                set_fees_error: None,
                set_policy_error: None,
                deposit_address_result: Ok(sample_addr.clone()),
                withdraw_preview_result: Ok(WithdrawPreviewResponse {
                    withdraw_amount: Amount::from_sats(50_000),
                    address: sample_addr.to_string(),
                    peg_out_fees: PegOutFees::new(2_500, 680),
                    total_cost: Amount::from_msats(50_425_000),
                    mint_fees: Some(Amount::from_msats(5_000)),
                    flat_peg_out_fee: false,
                }),
                withdraw_result: Ok(WithdrawResponse {
                    txid: sample_txid,
                    fees: PegOutFees::new(2_500, 680),
                }),
                spend_ecash_result: Ok(SpendEcashResponse { notes: sample_oob }),
                receive_ecash_result: Ok(ReceiveEcashResponse {
                    amount: Amount::from_sats(15_000),
                }),
                last_set_fees: None,
                last_set_policy: None,
                last_withdraw: None,
                channels: Ok(Vec::new()),
                open_channel_result: Ok(sample_txid),
                last_open_channel: None,
                connect_peer_error: None,
                last_connect_peer: None,
                close_channel_result: Ok(CloseChannelsWithPeerResponse {
                    num_channels_closed: 1,
                }),
                last_close_channel: None,
                set_channel_fees_error: None,
                last_set_channel_fees: None,
                send_onchain_result: Ok(sample_txid),
                last_send_onchain: None,
                ln_onchain_address_result: Ok(sample_addr),
                create_invoice_result: Ok(sample_invoice),
                pay_invoice_result: Ok(Preimage([0xab; 32])),
                create_offer_result: Ok(CreateOfferResponse {
                    offer: sample_offer,
                }),
                pay_offer_result: Ok(PayOfferResponse {
                    preimage: "cd".repeat(32),
                }),
                last_pay_offer: None,
                transactions_result: Ok(ListTransactionsResponse {
                    transactions: Vec::new(),
                }),
                last_transactions_payload: None,
                payment_log_result: Ok(PaymentLogResponse(Vec::new())),
                last_payment_log_payload: None,
                mnemonic_result: Ok(MnemonicResponse {
                    mnemonic: vec![
                        "abandon".to_owned(),
                        "abandon".to_owned(),
                        "abandon".to_owned(),
                        "abandon".to_owned(),
                        "abandon".to_owned(),
                        "abandon".to_owned(),
                        "abandon".to_owned(),
                        "abandon".to_owned(),
                        "abandon".to_owned(),
                        "abandon".to_owned(),
                        "abandon".to_owned(),
                        "about".to_owned(),
                    ],
                    legacy_federations: Vec::new(),
                }),
                shutdown_error: None,
                calls: Vec::new(),
            }),
        })
    }

    pub(crate) fn set_receive_disabled(&self, disabled: bool) {
        let mut st = self.state.lock().expect("lock");
        if let Some(fed) = st.gateway_info.federations.first_mut() {
            if disabled {
                fed.config
                    .payment_policies
                    .insert(PaymentPolicy::ReceivesDisabled);
            } else {
                fed.config
                    .payment_policies
                    .remove(&PaymentPolicy::ReceivesDisabled);
            }
        }
    }

    pub(crate) fn set_lnd_mode(&self) {
        let mut st = self.state.lock().expect("lock");
        st.gateway_info.lightning_mode = LightningMode::Lnd {
            lnd_rpc_addr: "https://127.0.0.1:10009".to_owned(),
            lnd_tls_cert: "/etc/lnd/tls.cert".to_owned(),
            lnd_macaroon: "/etc/lnd/admin.macaroon".to_owned(),
            lnd_time_pref: 0.75,
            lnd_payment_timeout_secs: 240,
        };
    }
}

#[async_trait]
impl IAdminGateway for MockGatewayApi {
    type Error = String;

    async fn handle_get_info(&self) -> Result<GatewayInfo, Self::Error> {
        let mut st = self.state.lock().expect("lock");
        st.calls.push("get_info".to_owned());
        if let Some(err) = &st.get_info_error {
            return Err(err.clone());
        }
        Ok(GatewayInfo {
            version_hash: st.gateway_info.version_hash.clone(),
            federations: st.gateway_info.federations.clone(),
            federation_fake_scids: st.gateway_info.federation_fake_scids.clone(),
            gateway_state: st.gateway_info.gateway_state.clone(),
            lightning_info: st.gateway_info.lightning_info.clone(),
            lightning_mode: st.gateway_info.lightning_mode.clone(),
            registrations: st.gateway_info.registrations.clone(),
        })
    }

    async fn handle_list_channels_msg(&self) -> Result<Vec<ChannelInfo>, Self::Error> {
        let mut st = self.state.lock().expect("lock");
        st.calls.push("list_channels".to_owned());
        st.channels.clone()
    }

    async fn handle_payment_summary_msg(
        &self,
        _payload: PaymentSummaryPayload,
    ) -> Result<PaymentSummaryResponse, Self::Error> {
        let mut st = self.state.lock().expect("lock");
        st.calls.push("payment_summary".to_owned());
        st.payment_summary.clone()
    }

    async fn handle_leave_federation(
        &self,
        payload: LeaveFedPayload,
    ) -> Result<FederationInfo, Self::Error> {
        let mut st = self.state.lock().expect("lock");
        st.calls.push("leave_federation".to_owned());
        if let Some(err) = &st.leave_fed_error {
            return Err(err.clone());
        }
        if let Some(pos) = st
            .gateway_info
            .federations
            .iter()
            .position(|f| f.federation_id == payload.federation_id)
        {
            Ok(st.gateway_info.federations.remove(pos))
        } else {
            Err(format!(
                "Federation {} not connected",
                payload.federation_id
            ))
        }
    }

    async fn handle_connect_federation(
        &self,
        _payload: ConnectFedPayload,
    ) -> Result<FederationInfo, Self::Error> {
        let mut st = self.state.lock().expect("lock");
        st.calls.push("connect_federation".to_owned());
        if let Some(res) = st.connect_fed_result.clone() {
            return res;
        }
        st.gateway_info
            .federations
            .first()
            .cloned()
            .ok_or_else(|| "No mock federation configured".to_owned())
    }

    async fn handle_set_fees_msg(&self, payload: SetFeesPayload) -> Result<(), Self::Error> {
        let mut st = self.state.lock().expect("lock");
        st.calls.push("set_fees".to_owned());
        st.last_set_fees = Some(payload);
        if let Some(err) = &st.set_fees_error {
            return Err(err.clone());
        }
        Ok(())
    }

    async fn handle_set_payment_policy_msg(
        &self,
        payload: SetPaymentPolicyPayload,
    ) -> Result<(), Self::Error> {
        let mut st = self.state.lock().expect("lock");
        st.calls.push("set_payment_policy".to_owned());
        st.last_set_policy = Some(payload);
        if let Some(err) = &st.set_policy_error {
            return Err(err.clone());
        }
        Ok(())
    }

    async fn handle_mnemonic_msg(&self) -> Result<MnemonicResponse, Self::Error> {
        let mut st = self.state.lock().expect("lock");
        st.calls.push("mnemonic".to_owned());
        st.mnemonic_result.clone()
    }

    async fn handle_open_channel_msg(
        &self,
        payload: OpenChannelRequest,
    ) -> Result<Txid, Self::Error> {
        let mut st = self.state.lock().expect("lock");
        st.calls.push("open_channel".to_owned());
        st.last_open_channel = Some(payload);
        st.open_channel_result.clone()
    }

    async fn handle_connect_peer_msg(
        &self,
        payload: ConnectPeerRequest,
    ) -> Result<(), Self::Error> {
        let mut st = self.state.lock().expect("lock");
        st.calls.push("connect_peer".to_owned());
        st.last_connect_peer = Some(payload);
        if let Some(err) = &st.connect_peer_error {
            return Err(err.clone());
        }
        Ok(())
    }

    async fn handle_close_channels_with_peer_msg(
        &self,
        payload: CloseChannelsWithPeerRequest,
    ) -> Result<CloseChannelsWithPeerResponse, Self::Error> {
        let mut st = self.state.lock().expect("lock");
        st.calls.push("close_channel".to_owned());
        st.last_close_channel = Some(payload);
        st.close_channel_result.clone()
    }

    async fn handle_set_channel_fees_msg(
        &self,
        payload: SetChannelFeesRequest,
    ) -> Result<(), Self::Error> {
        let mut st = self.state.lock().expect("lock");
        st.calls.push("set_channel_fees".to_owned());
        st.last_set_channel_fees = Some(payload);
        if let Some(err) = &st.set_channel_fees_error {
            return Err(err.clone());
        }
        Ok(())
    }

    async fn handle_get_balances_msg(&self) -> Result<GatewayBalances, Self::Error> {
        let mut st = self.state.lock().expect("lock");
        st.calls.push("get_balances".to_owned());
        st.balances.clone()
    }

    async fn handle_send_onchain_msg(
        &self,
        payload: SendOnchainRequest,
    ) -> Result<Txid, Self::Error> {
        let mut st = self.state.lock().expect("lock");
        st.calls.push("send_onchain".to_owned());
        st.last_send_onchain = Some(payload);
        st.send_onchain_result.clone()
    }

    async fn handle_get_ln_onchain_address_msg(&self) -> Result<Address, Self::Error> {
        let mut st = self.state.lock().expect("lock");
        st.calls.push("get_ln_onchain_address".to_owned());
        st.ln_onchain_address_result.clone()
    }

    async fn handle_deposit_address_msg(
        &self,
        _payload: DepositAddressPayload,
    ) -> Result<Address, Self::Error> {
        let mut st = self.state.lock().expect("lock");
        st.calls.push("deposit_address".to_owned());
        st.deposit_address_result.clone()
    }

    async fn handle_receive_ecash_msg(
        &self,
        _payload: ReceiveEcashPayload,
    ) -> Result<ReceiveEcashResponse, Self::Error> {
        let mut st = self.state.lock().expect("lock");
        st.calls.push("receive_ecash".to_owned());
        st.receive_ecash_result.clone()
    }

    async fn handle_create_invoice_for_operator_msg(
        &self,
        _payload: CreateInvoiceForOperatorPayload,
    ) -> Result<Bolt11Invoice, Self::Error> {
        let mut st = self.state.lock().expect("lock");
        st.calls.push("create_invoice".to_owned());
        st.create_invoice_result.clone()
    }

    async fn handle_pay_invoice_for_operator_msg(
        &self,
        _payload: PayInvoiceForOperatorPayload,
    ) -> Result<Preimage, Self::Error> {
        let mut st = self.state.lock().expect("lock");
        st.calls.push("pay_invoice".to_owned());
        st.pay_invoice_result.clone()
    }

    async fn handle_list_transactions_msg(
        &self,
        payload: ListTransactionsPayload,
    ) -> Result<ListTransactionsResponse, Self::Error> {
        let mut st = self.state.lock().expect("lock");
        st.calls.push("list_transactions".to_owned());
        st.last_transactions_payload = Some(payload);
        st.transactions_result.clone()
    }

    async fn handle_spend_ecash_msg(
        &self,
        _payload: SpendEcashPayload,
    ) -> Result<SpendEcashResponse, Self::Error> {
        let mut st = self.state.lock().expect("lock");
        st.calls.push("spend_ecash".to_owned());
        st.spend_ecash_result.clone()
    }

    async fn handle_shutdown_msg(&self, _task_group: TaskGroup) -> Result<(), Self::Error> {
        let mut st = self.state.lock().expect("lock");
        st.calls.push("shutdown".to_owned());
        if let Some(err) = &st.shutdown_error {
            return Err(err.clone());
        }
        Ok(())
    }

    fn get_task_group(&self) -> TaskGroup {
        TaskGroup::new()
    }

    async fn handle_withdraw_msg(
        &self,
        payload: WithdrawPayload,
    ) -> Result<WithdrawResponse, Self::Error> {
        let mut st = self.state.lock().expect("lock");
        st.calls.push("withdraw".to_owned());
        st.last_withdraw = Some(payload);
        st.withdraw_result.clone()
    }

    async fn handle_withdraw_preview_msg(
        &self,
        _payload: WithdrawPreviewPayload,
    ) -> Result<WithdrawPreviewResponse, Self::Error> {
        let mut st = self.state.lock().expect("lock");
        st.calls.push("withdraw_preview".to_owned());
        st.withdraw_preview_result.clone()
    }

    async fn handle_payment_log_msg(
        &self,
        payload: PaymentLogPayload,
    ) -> Result<PaymentLogResponse, Self::Error> {
        let mut st = self.state.lock().expect("lock");
        st.calls.push("payment_log".to_owned());
        st.last_payment_log_payload = Some(payload);
        st.payment_log_result.clone()
    }

    async fn handle_export_invite_codes(
        &self,
    ) -> BTreeMap<FederationId, BTreeMap<PeerId, (String, InviteCode)>> {
        self.state.lock().expect("lock").invite_codes.clone()
    }

    fn get_password_hash(&self) -> String {
        self.password_hash.clone()
    }

    fn gatewayd_version(&self) -> String {
        self.version.clone()
    }

    async fn get_chain_source(&self) -> (ChainSource, Network) {
        self.state.lock().expect("lock").chain_source.clone()
    }

    fn lightning_mode(&self) -> LightningMode {
        self.state
            .lock()
            .expect("lock")
            .gateway_info
            .lightning_mode
            .clone()
    }

    async fn is_configured(&self) -> bool {
        self.state.lock().expect("lock").configured
    }

    async fn handle_set_mnemonic_msg(
        &self,
        payload: SetMnemonicPayload,
    ) -> Result<(), Self::Error> {
        let mut st = self.state.lock().expect("lock");
        st.calls.push("set_mnemonic".to_owned());
        st.last_set_mnemonic = Some(payload);
        if let Some(err) = &st.set_mnemonic_error {
            return Err(err.clone());
        }
        st.configured = true;
        Ok(())
    }

    async fn handle_create_offer_for_operator_msg(
        &self,
        _payload: CreateOfferPayload,
    ) -> Result<CreateOfferResponse, Self::Error> {
        let mut st = self.state.lock().expect("lock");
        st.calls.push("create_offer".to_owned());
        st.create_offer_result.clone()
    }

    async fn handle_pay_offer_for_operator_msg(
        &self,
        payload: PayOfferPayload,
    ) -> Result<PayOfferResponse, Self::Error> {
        let mut st = self.state.lock().expect("lock");
        st.calls.push("pay_offer".to_owned());
        st.last_pay_offer = Some(payload);
        st.pay_offer_result.clone()
    }

    async fn handle_get_note_summary_msg(
        &self,
        _federation_id: &FederationId,
    ) -> Result<TieredCounts, Self::Error> {
        self.state.lock().expect("lock").note_summary.clone()
    }
}

pub(crate) fn test_app(api: Arc<MockGatewayApi>) -> Router {
    router(api)
}

pub(crate) async fn send_req(app: &Router, req: Request<Body>) -> Response {
    app.clone()
        .oneshot(req)
        .await
        .expect("router handles request")
}

pub(crate) async fn body_string(resp: Response) -> String {
    let bytes = to_bytes(resp.into_body(), usize::MAX)
        .await
        .expect("read body");
    String::from_utf8(bytes.to_vec()).expect("utf8 body")
}

pub(crate) async fn login_cookie(app: &Router) -> String {
    let req = Request::builder()
        .method(Method::POST)
        .uri("/login")
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .header("hx-request", "true")
        .body(Body::from(format!("password={TEST_PASSWORD}")))
        .expect("valid request");
    let resp = send_req(app, req).await;
    assert_eq!(resp.status(), StatusCode::OK);
    let set_cookie = resp
        .headers()
        .get(header::SET_COOKIE)
        .and_then(|v| v.to_str().ok())
        .expect("login sets auth cookie");
    set_cookie
        .split(';')
        .next()
        .expect("cookie key=value")
        .to_owned()
}

pub(crate) fn post_form(uri: &str, cookie: &str, form_body: &str) -> Request<Body> {
    Request::builder()
        .method(Method::POST)
        .uri(uri)
        .header(header::COOKIE, cookie)
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .header("hx-request", "true")
        .body(Body::from(form_body.to_owned()))
        .expect("valid form request")
}
