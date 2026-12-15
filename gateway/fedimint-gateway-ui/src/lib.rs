mod assets;
mod auth;
mod components;
mod error;
mod federations;
mod format;
mod icons;
mod layout;
mod mnemonic;
mod overview;
mod setup;

#[cfg(test)]
mod tests;

use std::collections::BTreeMap;
use std::fmt::Display;
use std::sync::Arc;

use ::bitcoin::{Address, Txid};
use async_trait::async_trait;
use axum::body::Body;
use axum::extract::State;
use axum::http::{HeaderMap, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Router, middleware};
use fedimint_core::bitcoin::Network;
use fedimint_core::config::FederationId;
use fedimint_core::invite_code::InviteCode;
use fedimint_core::task::TaskGroup;
use fedimint_core::{PeerId, TieredCounts};
use fedimint_gateway_common::{
    ChainSource, CloseChannelsWithPeerRequest, CloseChannelsWithPeerResponse, ConnectFedPayload,
    ConnectPeerRequest, CreateInvoiceForOperatorPayload, CreateOfferPayload, CreateOfferResponse,
    DepositAddressPayload, FederationInfo, GatewayBalances, GatewayInfo, LeaveFedPayload,
    LightningMode, ListTransactionsPayload, ListTransactionsResponse, MnemonicResponse,
    OpenChannelRequest, PayInvoiceForOperatorPayload, PayOfferPayload, PayOfferResponse,
    PaymentLogPayload, PaymentLogResponse, PaymentSummaryPayload, PaymentSummaryResponse,
    ReceiveEcashPayload, ReceiveEcashResponse, SendOnchainRequest, SetFeesPayload,
    SetMnemonicPayload, SetPaymentPolicyPayload, SpendEcashPayload, SpendEcashResponse,
    WithdrawPayload, WithdrawPreviewPayload, WithdrawPreviewResponse, WithdrawResponse,
};
use fedimint_ln_common::contracts::Preimage;
use fedimint_ui_common::auth::{UserAuth, csrf_protection_middleware};
use fedimint_ui_common::{LOGIN_ROUTE, ROOT_ROUTE, UiState};
use lightning_invoice::Bolt11Invoice;

use crate::assets::WithGatewayAssetsExt as _;
use crate::auth::{login_form_handler, login_submit_handler, logout_handler};
use crate::federations::{
    connect_federation_handler, federation_detail_handler, federations_view_handler,
    leave_federation_handler,
};
use crate::layout::ActiveNav;
use crate::mnemonic::{mnemonic_iframe_handler, mnemonic_reveal_handler};
use crate::overview::{checkpoint_placeholder_view, health_fragment_handler, overview_handler};
use crate::setup::{create_wallet_handler, recover_wallet_form, recover_wallet_handler};

pub type DynGatewayApi<E> = Arc<dyn IAdminGateway<Error = E> + Send + Sync + 'static>;

// Workspace page routes (all under /ui/* to avoid colliding with unversioned
// gateway RPC API endpoints mounted at /).
pub(crate) const LOGOUT_ROUTE: &str = "/ui/logout";
pub(crate) const HEALTH_FRAGMENT_ROUTE: &str = "/ui/health";
pub(crate) const FEDERATIONS_VIEW_ROUTE: &str = "/ui/federations";
pub(crate) const FEDERATION_DETAIL_VIEW_ROUTE: &str = "/ui/federations/{id}";
pub(crate) const LIGHTNING_CHANNELS_VIEW_ROUTE: &str = "/ui/lightning/channels";
pub(crate) const LIGHTNING_PAYMENTS_VIEW_ROUTE: &str = "/ui/lightning/payments";
pub(crate) const LIGHTNING_WALLET_VIEW_ROUTE: &str = "/ui/lightning/wallet";
pub(crate) const LIGHTNING_TXS_VIEW_ROUTE: &str = "/ui/lightning/transactions";
pub(crate) const LIGHTNING_NODE_VIEW_ROUTE: &str = "/ui/lightning/node";
pub(crate) const ACTIVITY_VIEW_ROUTE: &str = "/ui/activity";
pub(crate) const SETTINGS_VIEW_ROUTE: &str = "/ui/settings";

// Federation action routes
pub(crate) const CONNECT_FEDERATION_ROUTE: &str = "/ui/federations/join";
pub(crate) const LEAVE_FEDERATION_ROUTE: &str = "/ui/federations/{id}/leave";
pub(crate) const SET_FEES_ROUTE: &str = "/ui/federation/set-fees";
pub(crate) const SET_PAYMENT_POLICY_ROUTE: &str = "/ui/federation/set-payment-policy";
pub(crate) const DEPOSIT_ADDRESS_ROUTE: &str = "/ui/federations/deposit-address";
pub(crate) const WITHDRAW_PREVIEW_ROUTE: &str = "/ui/federations/withdraw-preview";
pub(crate) const WITHDRAW_CONFIRM_ROUTE: &str = "/ui/federations/withdraw-confirm";
pub(crate) const SPEND_ECASH_ROUTE: &str = "/ui/federations/spend";
pub(crate) const RECEIVE_ECASH_ROUTE: &str = "/ui/federations/receive";

// Setup, security, and global action routes
pub(crate) const CREATE_WALLET_ROUTE: &str = "/ui/wallet/create";
pub(crate) const RECOVER_WALLET_ROUTE: &str = "/ui/wallet/recover";
pub(crate) const MNEMONIC_IFRAME_ROUTE: &str = "/ui/mnemonic/iframe";
pub(crate) const EXPORT_INVITE_CODES_ROUTE: &str = "/ui/export-invite-codes";

pub fn is_allowed_setup_route(path: &str) -> bool {
    path == ROOT_ROUTE
        || path == LOGIN_ROUTE
        || path.starts_with("/assets/")
        || path == CREATE_WALLET_ROUTE
        || path == RECOVER_WALLET_ROUTE
}

#[async_trait]
pub trait IAdminGateway {
    type Error;

    async fn handle_get_info(&self) -> Result<GatewayInfo, Self::Error>;

    async fn handle_list_channels_msg(
        &self,
    ) -> Result<Vec<fedimint_gateway_common::ChannelInfo>, Self::Error>;

    async fn handle_payment_summary_msg(
        &self,
        PaymentSummaryPayload {
            start_millis,
            end_millis,
        }: PaymentSummaryPayload,
    ) -> Result<PaymentSummaryResponse, Self::Error>;

    async fn handle_leave_federation(
        &self,
        payload: LeaveFedPayload,
    ) -> Result<FederationInfo, Self::Error>;

    async fn handle_connect_federation(
        &self,
        payload: ConnectFedPayload,
    ) -> Result<FederationInfo, Self::Error>;

    async fn handle_set_fees_msg(&self, payload: SetFeesPayload) -> Result<(), Self::Error>;

    async fn handle_set_payment_policy_msg(
        &self,
        payload: SetPaymentPolicyPayload,
    ) -> Result<(), Self::Error>;

    async fn handle_mnemonic_msg(&self) -> Result<MnemonicResponse, Self::Error>;

    async fn handle_open_channel_msg(
        &self,
        payload: OpenChannelRequest,
    ) -> Result<Txid, Self::Error>;

    async fn handle_connect_peer_msg(&self, payload: ConnectPeerRequest)
    -> Result<(), Self::Error>;

    async fn handle_close_channels_with_peer_msg(
        &self,
        payload: CloseChannelsWithPeerRequest,
    ) -> Result<CloseChannelsWithPeerResponse, Self::Error>;

    async fn handle_set_channel_fees_msg(
        &self,
        payload: fedimint_gateway_common::SetChannelFeesRequest,
    ) -> Result<(), Self::Error>;

    async fn handle_get_balances_msg(&self) -> Result<GatewayBalances, Self::Error>;

    async fn handle_send_onchain_msg(
        &self,
        payload: SendOnchainRequest,
    ) -> Result<Txid, Self::Error>;

    async fn handle_get_ln_onchain_address_msg(&self) -> Result<Address, Self::Error>;

    async fn handle_deposit_address_msg(
        &self,
        payload: DepositAddressPayload,
    ) -> Result<Address, Self::Error>;

    async fn handle_receive_ecash_msg(
        &self,
        payload: ReceiveEcashPayload,
    ) -> Result<ReceiveEcashResponse, Self::Error>;

    async fn handle_create_invoice_for_operator_msg(
        &self,
        payload: CreateInvoiceForOperatorPayload,
    ) -> Result<Bolt11Invoice, Self::Error>;

    async fn handle_pay_invoice_for_operator_msg(
        &self,
        payload: PayInvoiceForOperatorPayload,
    ) -> Result<Preimage, Self::Error>;

    async fn handle_list_transactions_msg(
        &self,
        payload: ListTransactionsPayload,
    ) -> Result<ListTransactionsResponse, Self::Error>;

    async fn handle_spend_ecash_msg(
        &self,
        payload: SpendEcashPayload,
    ) -> Result<SpendEcashResponse, Self::Error>;

    async fn handle_shutdown_msg(&self, task_group: TaskGroup) -> Result<(), Self::Error>;

    fn get_task_group(&self) -> TaskGroup;

    async fn handle_withdraw_msg(
        &self,
        payload: WithdrawPayload,
    ) -> Result<WithdrawResponse, Self::Error>;

    async fn handle_withdraw_preview_msg(
        &self,
        payload: WithdrawPreviewPayload,
    ) -> Result<WithdrawPreviewResponse, Self::Error>;

    async fn handle_payment_log_msg(
        &self,
        payload: PaymentLogPayload,
    ) -> Result<PaymentLogResponse, Self::Error>;

    async fn handle_export_invite_codes(
        &self,
    ) -> BTreeMap<FederationId, BTreeMap<PeerId, (String, InviteCode)>>;

    fn get_password_hash(&self) -> String;

    fn gatewayd_version(&self) -> String;

    async fn get_chain_source(&self) -> (ChainSource, Network);

    fn lightning_mode(&self) -> LightningMode;

    async fn is_configured(&self) -> bool;

    async fn handle_set_mnemonic_msg(&self, payload: SetMnemonicPayload)
    -> Result<(), Self::Error>;

    async fn handle_create_offer_for_operator_msg(
        &self,
        payload: CreateOfferPayload,
    ) -> Result<CreateOfferResponse, Self::Error>;

    async fn handle_pay_offer_for_operator_msg(
        &self,
        payload: PayOfferPayload,
    ) -> Result<PayOfferResponse, Self::Error>;

    async fn handle_get_note_summary_msg(
        &self,
        federation_id: &FederationId,
    ) -> Result<TieredCounts, Self::Error>;
}

async fn export_invite_codes_handler<E>(
    State(state): State<UiState<DynGatewayApi<E>>>,
    _auth: UserAuth,
) -> impl IntoResponse
where
    E: Display,
{
    let invite_codes: BTreeMap<FederationId, Vec<InviteCode>> = state
        .api
        .handle_export_invite_codes()
        .await
        .into_iter()
        .map(|(fed_id, peers)| {
            let codes = peers.into_values().map(|(_, code)| code).collect();
            (fed_id, codes)
        })
        .collect();
    let json = match serde_json::to_string_pretty(&invite_codes) {
        Ok(json) => json,
        Err(err) => {
            return Response::builder()
                .status(500)
                .body(Body::from(format!(
                    "Failed to serialize invite codes: {err}"
                )))
                .expect("Failed to build error response");
        }
    };
    let filename = "gateway-invite-codes.json";

    Response::builder()
        .header(header::CONTENT_TYPE, "application/json")
        .header(
            header::CONTENT_DISPOSITION,
            format!("attachment; filename=\"{filename}\""),
        )
        .body(Body::from(json))
        .expect("Failed to build response")
}

// Temporary Checkpoint 1 placeholder handlers replaced in Checkpoint 3.
async fn lightning_channels_placeholder<E: Display>(
    State(state): State<UiState<DynGatewayApi<E>>>,
    _auth: UserAuth,
    headers: HeaderMap,
) -> impl IntoResponse {
    checkpoint_placeholder_view(
        state,
        headers,
        ActiveNav::LightningChannels,
        "Lightning Channels",
        "Checkpoint 3",
        "Inspect channel liquidity, open channels, edit routing fees, and cooperatively or force-close channels via slide-over drawers.",
    )
    .await
}

async fn lightning_payments_placeholder<E: Display>(
    State(state): State<UiState<DynGatewayApi<E>>>,
    _auth: UserAuth,
    headers: HeaderMap,
) -> impl IntoResponse {
    checkpoint_placeholder_view(
        state,
        headers,
        ActiveNav::LightningPayments,
        "Lightning Payments",
        "Checkpoint 3",
        "Unified BOLT11/BOLT12 direct operator send with live decode preview and dual BOLT11/BOLT12 receive with QR codes.",
    )
    .await
}

async fn lightning_wallet_placeholder<E: Display>(
    State(state): State<UiState<DynGatewayApi<E>>>,
    _auth: UserAuth,
    headers: HeaderMap,
) -> impl IntoResponse {
    checkpoint_placeholder_view(
        state,
        headers,
        ActiveNav::LightningWallet,
        "On-Chain Wallet",
        "Checkpoint 3",
        "View total and spendable on-chain balance, generate deposit addresses with QR codes, and send on-chain transactions.",
    )
    .await
}

async fn lightning_txs_placeholder<E: Display>(
    State(state): State<UiState<DynGatewayApi<E>>>,
    _auth: UserAuth,
    headers: HeaderMap,
) -> impl IntoResponse {
    checkpoint_placeholder_view(
        state,
        headers,
        ActiveNav::LightningTransactions,
        "Lightning Transactions",
        "Checkpoint 3",
        "Browse Lightning and on-chain transactions with quick time presets (24h, 7d, 30d) and custom UTC filters.",
    )
    .await
}

async fn lightning_node_placeholder<E: Display>(
    State(state): State<UiState<DynGatewayApi<E>>>,
    _auth: UserAuth,
    headers: HeaderMap,
) -> impl IntoResponse {
    checkpoint_placeholder_view(
        state,
        headers,
        ActiveNav::LightningNode,
        "Node & Peers",
        "Checkpoint 3",
        "Inspect LND/LDK backend details (including LND time preference and timeout) and connect to Lightning peers.",
    )
    .await
}

async fn activity_placeholder<E: Display>(
    State(state): State<UiState<DynGatewayApi<E>>>,
    _auth: UserAuth,
    headers: HeaderMap,
) -> impl IntoResponse {
    checkpoint_placeholder_view(
        state,
        headers,
        ActiveNav::Activity,
        "Activity & Logs",
        "Checkpoint 3",
        "24h payment metrics and paginated per-federation payment event log with 11 event kind filters and JSON inspector.",
    )
    .await
}

async fn settings_placeholder<E: Display>(
    State(state): State<UiState<DynGatewayApi<E>>>,
    _auth: UserAuth,
    headers: HeaderMap,
) -> impl IntoResponse {
    checkpoint_placeholder_view(
        state,
        headers,
        ActiveNav::Settings,
        "Settings & Security",
        "Checkpoint 3",
        "Network registrations, Bitcoin backend credentials, sandboxed secret phrase reveal, invite backup export, and safe shutdown.",
    )
    .await
}

pub fn router<E: Display + Send + Sync + std::fmt::Debug + 'static>(
    api: DynGatewayApi<E>,
) -> Router {
    let app = Router::new()
        .route(ROOT_ROUTE, get(overview_handler))
        .route(
            LOGIN_ROUTE,
            get(login_form_handler).post(login_submit_handler),
        )
        .route(LOGOUT_ROUTE, post(logout_handler))
        .route(HEALTH_FRAGMENT_ROUTE, get(health_fragment_handler))
        .route(FEDERATIONS_VIEW_ROUTE, get(federations_view_handler))
        .route(FEDERATION_DETAIL_VIEW_ROUTE, get(federation_detail_handler))
        .route(CONNECT_FEDERATION_ROUTE, post(connect_federation_handler))
        .route(LEAVE_FEDERATION_ROUTE, post(leave_federation_handler))
        .route(SET_FEES_ROUTE, post(federations::fees::set_fees_handler))
        .route(
            SET_PAYMENT_POLICY_ROUTE,
            post(federations::fees::set_payment_policy_handler),
        )
        .route(
            DEPOSIT_ADDRESS_ROUTE,
            post(federations::wallet::deposit_address_handler),
        )
        .route(
            WITHDRAW_PREVIEW_ROUTE,
            post(federations::wallet::withdraw_preview_handler),
        )
        .route(
            WITHDRAW_CONFIRM_ROUTE,
            post(federations::wallet::withdraw_confirm_handler),
        )
        .route(
            SPEND_ECASH_ROUTE,
            post(federations::ecash::spend_ecash_handler),
        )
        .route(
            RECEIVE_ECASH_ROUTE,
            post(federations::ecash::receive_ecash_handler),
        )
        .route(
            LIGHTNING_CHANNELS_VIEW_ROUTE,
            get(lightning_channels_placeholder),
        )
        .route(
            LIGHTNING_PAYMENTS_VIEW_ROUTE,
            get(lightning_payments_placeholder),
        )
        .route(
            LIGHTNING_WALLET_VIEW_ROUTE,
            get(lightning_wallet_placeholder),
        )
        .route(LIGHTNING_TXS_VIEW_ROUTE, get(lightning_txs_placeholder))
        .route(LIGHTNING_NODE_VIEW_ROUTE, get(lightning_node_placeholder))
        .route(ACTIVITY_VIEW_ROUTE, get(activity_placeholder))
        .route(SETTINGS_VIEW_ROUTE, get(settings_placeholder))
        .route(EXPORT_INVITE_CODES_ROUTE, get(export_invite_codes_handler))
        .route(CREATE_WALLET_ROUTE, post(create_wallet_handler))
        .route(
            RECOVER_WALLET_ROUTE,
            get(recover_wallet_form).post(recover_wallet_handler),
        )
        .route(
            MNEMONIC_IFRAME_ROUTE,
            get(mnemonic_iframe_handler).post(mnemonic_reveal_handler),
        )
        .with_gateway_assets()
        .layer(middleware::from_fn(csrf_protection_middleware));

    app.with_state(UiState::new(api, true))
}
