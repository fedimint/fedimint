mod auth_and_setup;

use std::collections::{BTreeMap, BTreeSet};
use std::str::FromStr as _;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use axum::Router;
use axum::body::{Body, to_bytes};
use axum::http::{Method, Request, StatusCode, header};
use axum::response::Response;
use bitcoin::secp256k1::PublicKey;
use bitcoin::{Address, Network, Txid};
use fedimint_core::config::FederationId;
use fedimint_core::invite_code::InviteCode;
use fedimint_core::task::TaskGroup;
use fedimint_core::util::SafeUrl;
use fedimint_core::{Amount, PeerId, TieredCounts};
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
use lightning_invoice::Bolt11Invoice;
use tower::ServiceExt as _;

use crate::{IAdminGateway, router};

pub(crate) const TEST_PASSWORD: &str = "super-secret-gateway-pass";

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

        Arc::new(Self {
            // Fast cost 4 for quick deterministic tests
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
        Ok(Vec::new())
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
        _payload: LeaveFedPayload,
    ) -> Result<FederationInfo, Self::Error> {
        Err("not implemented in checkpoint 1 mock".to_owned())
    }

    async fn handle_connect_federation(
        &self,
        _payload: ConnectFedPayload,
    ) -> Result<FederationInfo, Self::Error> {
        Err("not implemented in checkpoint 1 mock".to_owned())
    }

    async fn handle_set_fees_msg(&self, _payload: SetFeesPayload) -> Result<(), Self::Error> {
        Ok(())
    }

    async fn handle_set_payment_policy_msg(
        &self,
        _payload: SetPaymentPolicyPayload,
    ) -> Result<(), Self::Error> {
        Ok(())
    }

    async fn handle_mnemonic_msg(&self) -> Result<MnemonicResponse, Self::Error> {
        Ok(MnemonicResponse {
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
        })
    }

    async fn handle_open_channel_msg(
        &self,
        _payload: OpenChannelRequest,
    ) -> Result<Txid, Self::Error> {
        Err("not implemented in checkpoint 1 mock".to_owned())
    }

    async fn handle_connect_peer_msg(
        &self,
        _payload: ConnectPeerRequest,
    ) -> Result<(), Self::Error> {
        Ok(())
    }

    async fn handle_close_channels_with_peer_msg(
        &self,
        _payload: CloseChannelsWithPeerRequest,
    ) -> Result<CloseChannelsWithPeerResponse, Self::Error> {
        Ok(CloseChannelsWithPeerResponse {
            num_channels_closed: 1,
        })
    }

    async fn handle_set_channel_fees_msg(
        &self,
        _payload: SetChannelFeesRequest,
    ) -> Result<(), Self::Error> {
        Ok(())
    }

    async fn handle_get_balances_msg(&self) -> Result<GatewayBalances, Self::Error> {
        let mut st = self.state.lock().expect("lock");
        st.calls.push("get_balances".to_owned());
        st.balances.clone()
    }

    async fn handle_send_onchain_msg(
        &self,
        _payload: SendOnchainRequest,
    ) -> Result<Txid, Self::Error> {
        Err("not implemented in checkpoint 1 mock".to_owned())
    }

    async fn handle_get_ln_onchain_address_msg(&self) -> Result<Address, Self::Error> {
        Err("not implemented in checkpoint 1 mock".to_owned())
    }

    async fn handle_deposit_address_msg(
        &self,
        _payload: DepositAddressPayload,
    ) -> Result<Address, Self::Error> {
        Err("not implemented in checkpoint 1 mock".to_owned())
    }

    async fn handle_receive_ecash_msg(
        &self,
        _payload: ReceiveEcashPayload,
    ) -> Result<ReceiveEcashResponse, Self::Error> {
        Err("not implemented in checkpoint 1 mock".to_owned())
    }

    async fn handle_create_invoice_for_operator_msg(
        &self,
        _payload: CreateInvoiceForOperatorPayload,
    ) -> Result<Bolt11Invoice, Self::Error> {
        Err("not implemented in checkpoint 1 mock".to_owned())
    }

    async fn handle_pay_invoice_for_operator_msg(
        &self,
        _payload: PayInvoiceForOperatorPayload,
    ) -> Result<Preimage, Self::Error> {
        Err("not implemented in checkpoint 1 mock".to_owned())
    }

    async fn handle_list_transactions_msg(
        &self,
        _payload: ListTransactionsPayload,
    ) -> Result<ListTransactionsResponse, Self::Error> {
        Ok(ListTransactionsResponse {
            transactions: Vec::new(),
        })
    }

    async fn handle_spend_ecash_msg(
        &self,
        _payload: SpendEcashPayload,
    ) -> Result<SpendEcashResponse, Self::Error> {
        Err("not implemented in checkpoint 1 mock".to_owned())
    }

    async fn handle_shutdown_msg(&self, _task_group: TaskGroup) -> Result<(), Self::Error> {
        Ok(())
    }

    fn get_task_group(&self) -> TaskGroup {
        TaskGroup::new()
    }

    async fn handle_withdraw_msg(
        &self,
        _payload: WithdrawPayload,
    ) -> Result<WithdrawResponse, Self::Error> {
        Err("not implemented in checkpoint 1 mock".to_owned())
    }

    async fn handle_withdraw_preview_msg(
        &self,
        _payload: WithdrawPreviewPayload,
    ) -> Result<WithdrawPreviewResponse, Self::Error> {
        Err("not implemented in checkpoint 1 mock".to_owned())
    }

    async fn handle_payment_log_msg(
        &self,
        _payload: PaymentLogPayload,
    ) -> Result<PaymentLogResponse, Self::Error> {
        Ok(PaymentLogResponse(Vec::new()))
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
        Err("not implemented in checkpoint 1 mock".to_owned())
    }

    async fn handle_pay_offer_for_operator_msg(
        &self,
        _payload: PayOfferPayload,
    ) -> Result<PayOfferResponse, Self::Error> {
        Err("not implemented in checkpoint 1 mock".to_owned())
    }

    async fn handle_get_note_summary_msg(
        &self,
        _federation_id: &FederationId,
    ) -> Result<TieredCounts, Self::Error> {
        Ok(TieredCounts::default())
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
