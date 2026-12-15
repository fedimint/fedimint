use std::fmt::Display;
use std::str::FromStr as _;
use std::time::{Duration, UNIX_EPOCH};

use axum::extract::State;
use axum::http::HeaderMap;
use axum::response::{Html, IntoResponse};
use bitcoin::Address;
use bitcoin::address::NetworkUnchecked;
use fedimint_core::BitcoinAmountOrAll;
use fedimint_core::time::now;
use fedimint_gateway_common::{
    GatewayBalances, ListTransactionsPayload, PaymentDetails, PaymentKind, SendOnchainRequest,
};
use fedimint_logging::LOG_GATEWAY_UI;
use fedimint_ui_common::UiState;
use fedimint_ui_common::auth::UserAuth;
use maud::{Markup, PreEscaped, html};
use tracing::debug;

use crate::components::{amount_span, banner, error_card, field_error, submit_button};
use crate::error::{FieldErrors, RawForm, UiError, hx_error_trigger, render_qr_svg};
use crate::format::abbreviate_middle;
use crate::layout::{ActiveNav, render_page};
use crate::lightning::load_lightning_shell;
use crate::lightning::transactions::render_transaction_row;
use crate::{
    DynGatewayApi, LIGHTNING_TXS_VIEW_ROUTE, LIGHTNING_WALLET_VIEW_ROUTE, LN_ONCHAIN_ADDRESS_ROUTE,
    SEND_ONCHAIN_ROUTE, WALLET_FRAGMENT_ROUTE, icons,
};

#[derive(Default)]
struct SendOnchainFormState {
    address: String,
    amount: String,
    fee_rate: String,
    field_errors: FieldErrors,
    top_error: Option<UiError>,
}

fn close_drawer_and_toast(kind: &str, title: &str, message: &str) -> String {
    serde_json::json!({
        "gw:close-drawer": true,
        "gw:toast": {
            "kind": kind,
            "title": title,
            "message": message,
        }
    })
    .to_string()
}

async fn fetch_recent_onchain_txs<E>(api: &DynGatewayApi<E>) -> Result<Vec<PaymentDetails>, E> {
    let now_ts = now();
    let end_secs = now_ts
        .duration_since(UNIX_EPOCH)
        .expect("System time is after UNIX_EPOCH")
        .as_secs();
    let start_secs = now_ts
        .checked_sub(Duration::from_secs(60 * 60 * 24 * 30))
        .unwrap_or(UNIX_EPOCH)
        .duration_since(UNIX_EPOCH)
        .expect("Start time is after UNIX_EPOCH")
        .as_secs();

    api.handle_list_transactions_msg(ListTransactionsPayload {
        start_secs,
        end_secs,
    })
    .await
    .map(|resp| {
        resp.transactions
            .into_iter()
            .filter(|tx| tx.payment_kind == PaymentKind::Onchain)
            .take(8)
            .collect()
    })
}

/// Renders the Lightning -> On-Chain Wallet workspace (`/ui/lightning/wallet`).
pub(crate) async fn wallet_view_handler<E: Display>(
    State(state): State<UiState<DynGatewayApi<E>>>,
    _auth: UserAuth,
    headers: HeaderMap,
) -> impl IntoResponse {
    debug!(target: LOG_GATEWAY_UI, "Loading Lightning on-chain wallet workspace");
    let (_, _, ctx) = match load_lightning_shell(
        &state,
        &headers,
        ActiveNav::LightningWallet,
        "On-Chain Wallet",
        LIGHTNING_WALLET_VIEW_ROUTE,
    )
    .await
    {
        Ok(loaded) => loaded,
        Err(err_page) => return err_page.into_response(),
    };

    let balances_result = state.api.handle_get_balances_msg().await;
    let recent_txs = fetch_recent_onchain_txs(&state.api).await;

    let content = html! {
        div class="stack" {
            div class="page-header" {
                div {
                    h2 class="page-title" { "On-Chain Wallet" }
                    p class="page-subtitle" {
                        "Bitcoin wallet backing your Lightning node for channel funding, sweeps, and on-chain transfers."
                    }
                }
                div class="page-actions" {
                    button
                        type="button"
                        class="btn"
                        hx-get=(WALLET_FRAGMENT_ROUTE)
                        hx-target="#wallet-container"
                        hx-swap="outerHTML"
                    {
                        (icons::refresh())
                        "Refresh"
                    }
                }
            }

            (render_wallet_container(&balances_result, &recent_txs, None, false))
        }
    };

    render_page(&headers, &ctx, content).into_response()
}

/// Refreshes the on-chain wallet hero and recent activity (`GET
/// /ui/wallet/fragment`).
pub(crate) async fn wallet_fragment_handler<E: Display>(
    State(state): State<UiState<DynGatewayApi<E>>>,
    _auth: UserAuth,
) -> Html<String> {
    let balances_result = state.api.handle_get_balances_msg().await;
    let recent_txs = fetch_recent_onchain_txs(&state.api).await;
    Html(render_wallet_container(&balances_result, &recent_txs, None, false).into_string())
}

fn render_wallet_container<E: Display>(
    balances_result: &Result<GatewayBalances, E>,
    recent_txs: &Result<Vec<PaymentDetails>, E>,
    receipt_txid: Option<&str>,
    oob: bool,
) -> Markup {
    html! {
        div
            id="wallet-container"
            class="stack"
            hx-swap-oob=[if oob { Some("outerHTML:#wallet-container") } else { None }]
        {
            @if let Some(txid) = receipt_txid {
                div class="receipt-card" role="status" {
                    div class="row-between" {
                        strong { "On-Chain Transaction Broadcast" }
                        button
                            type="button"
                            class="btn btn--sm"
                            data-copy=(txid)
                            data-copy-label="true"
                        {
                            (icons::copy())
                            "Copy TxID"
                        }
                    }
                    div class="field-hint" { "Transaction ID" }
                    div class="code-block" { (txid) }
                }
            }

            @match balances_result {
                Err(err) => {
                    @let ui_err = UiError::from_gateway_error(
                        "Failed to load on-chain wallet balance",
                        WALLET_FRAGMENT_ROUTE,
                        err,
                    );
                    (error_card(&ui_err))
                }
                Ok(bal) => {
                    @let total_msats = bal.onchain_balance_sats.saturating_mul(1_000);
                    section class="wallet-hero" {
                        div class="fed-hero-top" {
                            div {
                                div class="treasury-label" { "Total On-Chain Balance" }
                                div id="wallet-balance" class="treasury-amount" {
                                    (amount_span(total_msats))
                                }
                                div class="treasury-sub" {
                                    @if let Some(spendable_sats) = bal.spendable_onchain_balance_sats {
                                        "Spendable now: "
                                        strong id="wallet-spendable-balance" {
                                            (amount_span(spendable_sats.saturating_mul(1_000)))
                                        }
                                        @if spendable_sats < bal.onchain_balance_sats {
                                            " · "
                                            @let locked_msats = bal.onchain_balance_sats.saturating_sub(spendable_sats).saturating_mul(1_000);
                                            (amount_span(locked_msats))
                                            " reserved / unconfirmed"
                                        }
                                    } @else {
                                        "Confirmed + unconfirmed UTXOs"
                                    }
                                }
                            }

                            div class="row-gap" {
                                @if let Some(spendable_sats) = bal.spendable_onchain_balance_sats {
                                    @if spendable_sats < bal.onchain_balance_sats {
                                        span class="pill pill--warning" { "Reserve / Unconfirmed" }
                                    } @else {
                                        span class="pill pill--success" { "All Spendable" }
                                    }
                                }
                            }
                        }

                        @if let Some(spendable_sats) = bal.spendable_onchain_balance_sats {
                            @if 0 < bal.onchain_balance_sats && spendable_sats < bal.onchain_balance_sats {
                                @let spendable_pct = ((spendable_sats as f64 / bal.onchain_balance_sats as f64) * 100.0).min(100.0);
                                @let locked_pct = (100.0 - spendable_pct).max(0.0);
                                div class="liquidity-bar" style="margin-top: 1rem; margin-bottom: 0.25rem;" title="Spendable vs reserved/unconfirmed" {
                                    @if 0 < spendable_sats {
                                        div style=(format!("background: var(--success); width: {spendable_pct:.2}%;")) {}
                                    }
                                    div style=(format!("background: var(--warning); width: {locked_pct:.2}%;")) {}
                                }
                            }
                        }

                        // Action-first Wallet Hero Dock
                        div class="hero-action-dock" {
                            button
                                type="button"
                                class="btn btn--accent"
                                data-open-drawer-template="tpl-wallet-send"
                                data-drawer-title="Send Bitcoin On-Chain"
                            {
                                (icons::upload())
                                "Send Bitcoin"
                            }
                            button
                                type="button"
                                class="btn btn--primary"
                                data-open-drawer-template="tpl-wallet-receive"
                                data-drawer-title="Receive Bitcoin On-Chain"
                            {
                                (icons::qr())
                                "Receive Bitcoin"
                            }
                        }
                    }

                    // Recent on-chain transactions right inside the wallet screen
                    (render_recent_onchain_card(recent_txs))

                    // Slide-over drawer templates
                    template id="tpl-wallet-send" {
                        (render_send_onchain_drawer_form(&SendOnchainFormState::default()))
                    }
                    template id="tpl-wallet-receive" {
                        div class="stack" {
                            p class="secondary" style="margin: 0;" {
                                "Send Bitcoin to this fresh address to fund your gateway's Lightning node wallet."
                            }
                            div
                                id="receive-address-container"
                                hx-get=(LN_ONCHAIN_ADDRESS_ROUTE)
                                hx-trigger="load"
                                hx-swap="innerHTML"
                            {
                                div class="empty-state" style="padding: 1.5rem;" {
                                    span class="muted" { "Generating fresh deposit address..." }
                                }
                            }
                            div class="row-between" {
                                button type="button" class="btn" data-drawer-close="true" { "Close" }
                                button
                                    type="button"
                                    class="btn btn--ghost btn--sm"
                                    hx-get=(LN_ONCHAIN_ADDRESS_ROUTE)
                                    hx-target="#receive-address-container"
                                    hx-swap="innerHTML"
                                {
                                    (icons::refresh())
                                    "Generate Another"
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}

fn render_recent_onchain_card<E: Display>(recent_txs: &Result<Vec<PaymentDetails>, E>) -> Markup {
    html! {
        section class="card" {
            div class="card-header" {
                h3 class="card-title" { "Recent On-Chain Activity (30d)" }
                a
                    href=(LIGHTNING_TXS_VIEW_ROUTE)
                    class="btn btn--ghost btn--sm"
                    hx-get=(LIGHTNING_TXS_VIEW_ROUTE)
                    hx-target="#app-main"
                    hx-swap="innerHTML show:window:top"
                    hx-push-url="true"
                {
                    "All Transactions"
                    (icons::chevron_right())
                }
            }
            @match recent_txs {
                Err(err) => {
                    div class="card-body" {
                        @let ui_err = UiError::from_gateway_error(
                            "Could not load on-chain activity",
                            LIGHTNING_TXS_VIEW_ROUTE,
                            err,
                        );
                        (error_card(&ui_err))
                    }
                }
                Ok(txs) if txs.is_empty() => {
                    div class="empty-state" {
                        div class="empty-icon" { (icons::wallet()) }
                        p class="empty-title" { "No recent on-chain transactions" }
                        p class="empty-desc" {
                            "Deposits, on-chain sends, and channel funding/closes over the last 30 days will appear here."
                        }
                    }
                }
                Ok(txs) => {
                    div class="list-rows" {
                        @for tx in txs {
                            (render_transaction_row(tx))
                        }
                    }
                }
            }
        }
    }
}

fn render_send_onchain_drawer_form(state: &SendOnchainFormState) -> Markup {
    html! {
        div id="drawer-wallet-send-wrap" class="stack" {
            @if let Some(err) = &state.top_error {
                (error_card(err))
            }

            form
                id="send-onchain-form"
                class="form-stack"
                hx-post=(SEND_ONCHAIN_ROUTE)
                hx-target="#drawer-wallet-send-wrap"
                hx-swap="outerHTML"
                hx-disabled-elt="find button[type='submit']"
                novalidate
            {
                div class=(if state.field_errors.get("address").is_some() { "field field--invalid" } else { "field" }) {
                    div class="row-between" {
                        label class="field-label" for="onchain-address" { "Destination Bitcoin Address" }
                        button type="button" class="btn btn--ghost btn--sm" data-paste-target="onchain-address" {
                            "Paste"
                        }
                    }
                    input
                        type="text"
                        class="input mono"
                        id="onchain-address"
                        name="address"
                        value=(state.address)
                        placeholder="bc1q..."
                        required;
                    (field_error(&state.field_errors, "address"))
                }

                div class=(if state.field_errors.get("amount").is_some() { "field field--invalid" } else { "field" }) {
                    label class="field-label" for="onchain-amount" { "Amount (sats or 'all')" }
                    div class="input-group" {
                        input
                            type="text"
                            class="input num"
                            id="onchain-amount"
                            name="amount"
                            value=(state.amount)
                            placeholder="e.g. 50000 or all"
                            required;
                        button
                            type="button"
                            class="btn"
                            data-fill-target="onchain-amount"
                            data-fill-value="all"
                        {
                            "Max (all)"
                        }
                    }
                    (field_error(&state.field_errors, "amount"))
                }

                div class=(if state.field_errors.get("fee_rate_sats_per_vbyte").is_some() { "field field--invalid" } else { "field" }) {
                    label class="field-label" for="onchain-feerate" { "Fee Rate (sat/vB)" }
                    input
                        type="number"
                        class="input num"
                        id="onchain-feerate"
                        name="fee_rate_sats_per_vbyte"
                        value=(state.fee_rate)
                        min="1"
                        placeholder="e.g. 5"
                        required;
                    div class="quick-chips" {
                        button type="button" class="chip-btn" data-fill-target="onchain-feerate" data-fill-value="2" { "Economy · 2 sat/vB" }
                        button type="button" class="chip-btn" data-fill-target="onchain-feerate" data-fill-value="5" { "Normal · 5 sat/vB" }
                        button type="button" class="chip-btn" data-fill-target="onchain-feerate" data-fill-value="15" { "Priority · 15 sat/vB" }
                    }
                    (field_error(&state.field_errors, "fee_rate_sats_per_vbyte"))
                }

                div class="row-between" style="margin-top: 0.35rem;" {
                    button type="button" class="btn" data-drawer-close="true" { "Cancel" }
                    (submit_button("Confirm Send", "btn--accent"))
                }
            }
        }
    }
}

fn parse_bitcoin_amount_or_all(raw: &str) -> Result<BitcoinAmountOrAll, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("Amount is required (enter whole sats or 'all').".to_owned());
    }
    if trimmed.eq_ignore_ascii_case("all") {
        return Ok(BitcoinAmountOrAll::All);
    }
    let sats: u64 = trimmed
        .parse()
        .map_err(|_| format!("Expected a whole number of sats or 'all' (got '{trimmed}')."))?;
    if sats == 0 {
        return Err("Amount must be greater than 0 sats (or 'all').".to_owned());
    }
    Ok(BitcoinAmountOrAll::Amount(bitcoin::Amount::from_sat(sats)))
}

/// Sends on-chain Bitcoin from the Lightning node wallet (`POST
/// /ui/wallet/send`).
pub(crate) async fn send_onchain_handler<E: Display>(
    State(state): State<UiState<DynGatewayApi<E>>>,
    _auth: UserAuth,
    form: RawForm,
) -> impl IntoResponse {
    let mut send_state = SendOnchainFormState {
        address: form.get("address").to_owned(),
        amount: form.get("amount").to_owned(),
        fee_rate: form.get("fee_rate_sats_per_vbyte").to_owned(),
        ..Default::default()
    };

    let address = if send_state.address.is_empty() {
        send_state
            .field_errors
            .insert("address", "Destination Bitcoin address is required.");
        None
    } else {
        match Address::<NetworkUnchecked>::from_str(&send_state.address) {
            Ok(addr) => Some(addr),
            Err(err) => {
                send_state
                    .field_errors
                    .insert("address", format!("Invalid Bitcoin address: {err}"));
                None
            }
        }
    };

    let amount = match parse_bitcoin_amount_or_all(&send_state.amount) {
        Ok(amt) => Some(amt),
        Err(err) => {
            send_state.field_errors.insert("amount", err);
            None
        }
    };

    let fee_rate = if send_state.fee_rate.is_empty() {
        send_state
            .field_errors
            .insert("fee_rate_sats_per_vbyte", "Fee rate (sat/vB) is required.");
        None
    } else {
        match send_state.fee_rate.parse::<u64>() {
            Ok(v) if 0 < v => Some(v),
            Ok(_) => {
                send_state.field_errors.insert(
                    "fee_rate_sats_per_vbyte",
                    "Fee rate must be at least 1 sat/vB.",
                );
                None
            }
            Err(_) => {
                send_state.field_errors.insert(
                    "fee_rate_sats_per_vbyte",
                    "Fee rate must be a positive integer (sat/vB).",
                );
                None
            }
        }
    };

    if !send_state.field_errors.is_empty() {
        let ui_err = UiError::validation(
            "Invalid on-chain send parameters",
            SEND_ONCHAIN_ROUTE,
            "Please fix the highlighted fields below and try again.",
        );
        let trigger = hx_error_trigger(&ui_err);
        send_state.top_error = Some(ui_err);
        let markup = render_send_onchain_drawer_form(&send_state);
        return ([("HX-Trigger", trigger)], Html(markup.into_string())).into_response();
    }

    let payload = SendOnchainRequest {
        address: address.expect("validated above"),
        amount: amount.expect("validated above"),
        fee_rate_sats_per_vbyte: fee_rate.expect("validated above"),
    };

    let send_result = state.api.handle_send_onchain_msg(payload).await;

    match send_result {
        Ok(txid) => {
            let txid_str = txid.to_string();
            let balances = state.api.handle_get_balances_msg().await;
            let recent_txs = fetch_recent_onchain_txs(&state.api).await;
            let trigger = close_drawer_and_toast(
                "success",
                "On-chain transaction sent",
                &format!("TxID: {}", abbreviate_middle(&txid_str, 10, 10)),
            );
            let oob_wallet = render_wallet_container(&balances, &recent_txs, Some(&txid_str), true);
            let body = html! {
                (oob_wallet)
                (banner("success", Some("On-Chain Transaction Broadcast"), &format!("TxID: {txid_str}")))
            };
            ([("HX-Trigger", trigger)], Html(body.into_string())).into_response()
        }
        Err(err) => {
            let ui_err = UiError::from_gateway_error(
                "Failed to send on-chain transaction",
                SEND_ONCHAIN_ROUTE,
                err,
            );
            let trigger = hx_error_trigger(&ui_err);
            send_state.top_error = Some(ui_err);
            let markup = render_send_onchain_drawer_form(&send_state);
            ([("HX-Trigger", trigger)], Html(markup.into_string())).into_response()
        }
    }
}

/// Generates a new Lightning node on-chain deposit address (`GET
/// /ui/wallet/receive`).
pub(crate) async fn generate_receive_address_handler<E: Display>(
    State(state): State<UiState<DynGatewayApi<E>>>,
    _auth: UserAuth,
) -> impl IntoResponse {
    match state.api.handle_get_ln_onchain_address_msg().await {
        Ok(address) => {
            let addr_str = address.to_string();
            let qr_result = render_qr_svg(&address.to_qr_uri());
            let markup = html! {
                div class="qr-card" {
                    div class="row-between" {
                        strong { "On-Chain Deposit Address" }
                        button
                            type="button"
                            class="btn btn--sm"
                            data-copy=(addr_str)
                            data-copy-label="true"
                        {
                            (icons::copy())
                            "Copy Address"
                        }
                    }

                    div class="code-block" { (addr_str) }

                    @match qr_result {
                        Ok(svg_html) => {
                            div class="qr-frame" {
                                (PreEscaped(svg_html))
                            }
                        }
                        Err(qr_err) => {
                            (banner(
                                "warning",
                                Some("QR code unavailable"),
                                &format!("Copy the address text above directly ({qr_err})."),
                            ))
                        }
                    }
                }
            };
            Html(markup.into_string()).into_response()
        }
        Err(err) => {
            let ui_err = UiError::from_gateway_error(
                "Failed to generate on-chain deposit address",
                LN_ONCHAIN_ADDRESS_ROUTE,
                err,
            );
            let trigger = hx_error_trigger(&ui_err);
            (
                [("HX-Trigger", trigger)],
                Html(error_card(&ui_err).into_string()),
            )
                .into_response()
        }
    }
}
