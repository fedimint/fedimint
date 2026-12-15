use std::fmt::Display;
use std::str::FromStr as _;
use std::time::{Duration, UNIX_EPOCH};

use axum::extract::State;
use axum::http::HeaderMap;
use axum::response::{Html, IntoResponse};
use chrono::{DateTime, Utc};
use fedimint_core::time::{duration_since_epoch, now};
use fedimint_gateway_common::{
    CreateInvoiceForOperatorPayload, CreateOfferPayload, GatewayBalances, LightningMode,
    ListTransactionsPayload, PayInvoiceForOperatorPayload, PayOfferPayload, PaymentDetails,
    PaymentKind,
};
use fedimint_logging::LOG_GATEWAY_UI;
use fedimint_ui_common::UiState;
use fedimint_ui_common::auth::UserAuth;
use lightning::offers::offer::{Amount as OfferAmount, Offer};
use lightning_invoice::{Bolt11Invoice, Bolt11InvoiceDescriptionRef};
use maud::{Markup, PreEscaped, html};
use tracing::debug;

use crate::components::{
    amount_span, banner, copyable_inline, error_card, field_error, submit_button,
};
use crate::error::{
    FieldErrors, RawForm, UiError, hx_error_trigger, hx_toast_trigger, render_qr_svg,
};
use crate::format::abbreviate_middle;
use crate::layout::{ActiveNav, render_page};
use crate::lightning::load_lightning_shell;
use crate::lightning::transactions::render_transaction_row;
use crate::{
    CREATE_RECEIVE_INVOICE_ROUTE, DETECT_PAYMENT_TYPE_ROUTE, DynGatewayApi,
    LIGHTNING_PAYMENTS_VIEW_ROUTE, LIGHTNING_TXS_VIEW_ROUTE, PAY_UNIFIED_ROUTE,
    PAYMENTS_FRAGMENT_ROUTE, icons,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PaymentStringType {
    Bolt11,
    Bolt12,
    Unknown,
}

fn detect_payment_type(payment_string: &str) -> PaymentStringType {
    let lower = payment_string.trim().to_ascii_lowercase();
    if lower.starts_with("lnbc") || lower.starts_with("lntb") || lower.starts_with("lnbcrt") {
        PaymentStringType::Bolt11
    } else if lower.starts_with("lno") {
        PaymentStringType::Bolt12
    } else {
        PaymentStringType::Unknown
    }
}

#[derive(Default)]
struct SendFormState {
    payment_string: String,
    amount_msats: String,
    payer_note: String,
    field_errors: FieldErrors,
    top_error: Option<UiError>,
    receipt_preimage: Option<(String, String)>, // (kind label, preimage)
}

#[derive(Default)]
struct ReceiveFormState {
    amount_msats: String,
    description: String,
    field_errors: FieldErrors,
    top_error: Option<UiError>,
    results: Option<ReceiveResults>,
}

#[derive(Default)]
struct ReceiveResults {
    bolt11_invoice: Option<String>,
    bolt12_offer: Option<String>,
    bolt12_supported: bool,
    bolt11_error: Option<String>,
    bolt12_error: Option<String>,
}

async fn fetch_recent_ln_payments<E>(api: &DynGatewayApi<E>) -> Result<Vec<PaymentDetails>, E> {
    let now_ts = now();
    let end_secs = now_ts
        .duration_since(UNIX_EPOCH)
        .expect("System time is after UNIX_EPOCH")
        .as_secs();
    let start_secs = now_ts
        .checked_sub(Duration::from_secs(60 * 60 * 24 * 7))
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
            .filter(|tx| tx.payment_kind != PaymentKind::Onchain)
            .take(6)
            .collect()
    })
}

/// Renders the Lightning -> Payments workspace (`/ui/lightning/payments`).
pub(crate) async fn payments_view_handler<E: Display>(
    State(state): State<UiState<DynGatewayApi<E>>>,
    _auth: UserAuth,
    headers: HeaderMap,
) -> impl IntoResponse {
    debug!(target: LOG_GATEWAY_UI, "Loading Lightning payments workspace");
    let (_, _, ctx) = match load_lightning_shell(
        &state,
        &headers,
        ActiveNav::LightningPayments,
        "Payments",
        LIGHTNING_PAYMENTS_VIEW_ROUTE,
    )
    .await
    {
        Ok(loaded) => loaded,
        Err(err_page) => return err_page.into_response(),
    };

    let is_lnd = matches!(state.api.lightning_mode(), LightningMode::Lnd { .. });
    let balances_result = state.api.handle_get_balances_msg().await;
    let recent_payments = fetch_recent_ln_payments(&state.api).await;

    let content = html! {
        div class="stack" {
            div class="page-header" {
                div {
                    h2 class="page-title" { "Lightning Payments" }
                    p class="page-subtitle" {
                        "Pay BOLT11 invoices"
                        @if !is_lnd { " and BOLT12 offers" }
                        " directly from the gateway's Lightning node or generate operator receive requests."
                    }
                }
                div class="page-actions" {
                    button
                        type="button"
                        class="btn"
                        hx-get=(PAYMENTS_FRAGMENT_ROUTE)
                        hx-target="#payments-container"
                        hx-swap="outerHTML"
                    {
                        (icons::refresh())
                        "Refresh Balances"
                    }
                }
            }

            (render_payments_container(
                &balances_result,
                &SendFormState::default(),
                &ReceiveFormState::default(),
                is_lnd,
            ))

            (render_recent_ln_payments_card(&recent_payments))
        }
    };

    render_page(&headers, &ctx, content).into_response()
}

fn render_recent_ln_payments_card<E: Display>(recent: &Result<Vec<PaymentDetails>, E>) -> Markup {
    html! {
        section class="card" {
            div class="card-header" {
                h3 class="card-title" { "Recent Lightning Payments (7d)" }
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
            @match recent {
                Err(err) => {
                    div class="card-body" {
                        @let ui_err = UiError::from_gateway_error(
                            "Could not load recent Lightning payments",
                            LIGHTNING_TXS_VIEW_ROUTE,
                            err,
                        );
                        (error_card(&ui_err))
                    }
                }
                Ok(txs) if txs.is_empty() => {
                    div class="empty-state" {
                        div class="empty-icon" { (icons::payments()) }
                        p class="empty-title" { "No Lightning payments in the last 7 days" }
                        p class="empty-desc" {
                            "Direct operator BOLT11 and BOLT12 sends or receives will appear here."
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

/// Refreshes the payments balances & forms container (`GET
/// /ui/payments/fragment`).
pub(crate) async fn payments_fragment_handler<E: Display>(
    State(state): State<UiState<DynGatewayApi<E>>>,
    _auth: UserAuth,
) -> Html<String> {
    let is_lnd = matches!(state.api.lightning_mode(), LightningMode::Lnd { .. });
    let balances_result = state.api.handle_get_balances_msg().await;
    Html(
        render_payments_container(
            &balances_result,
            &SendFormState::default(),
            &ReceiveFormState::default(),
            is_lnd,
        )
        .into_string(),
    )
}

fn render_payments_container<E: Display>(
    balances_result: &Result<GatewayBalances, E>,
    send_state: &SendFormState,
    receive_state: &ReceiveFormState,
    is_lnd: bool,
) -> Markup {
    html! {
        div id="payments-container" class="stack" {
            @match balances_result {
                Err(err) => {
                    @let ui_err = UiError::from_gateway_error(
                        "Failed to load Lightning balances",
                        PAYMENTS_FRAGMENT_ROUTE,
                        err,
                    );
                    (error_card(&ui_err))
                }
                Ok(bal) => {
                    div class="grid-2" {
                        div class="card" {
                            div class="card-body" {
                                div class="rail-head" {
                                    span class="rail-swatch" style="background: var(--rail-lightning);" {}
                                    "Lightning Outbound Balance"
                                }
                                div id="lightning-balance" class="rail-value" {
                                    (amount_span(bal.lightning_balance_msats))
                                }
                                div class="rail-meta" { "Available to send over Lightning" }
                            }
                        }
                        div class="card" {
                            div class="card-body" {
                                div class="rail-head" {
                                    span class="rail-swatch" style="background: var(--rail-inbound);" {}
                                    "Lightning Inbound Liquidity"
                                }
                                div class="rail-value" {
                                    (amount_span(bal.inbound_lightning_liquidity_msats))
                                }
                                div class="rail-meta" { "Available to receive over Lightning" }
                            }
                        }
                    }

                    div class="grid-2" {
                        (render_send_card(send_state, is_lnd))
                        (render_receive_card(receive_state, is_lnd))
                    }
                }
            }
        }
    }
}

fn render_send_card(state: &SendFormState, is_lnd: bool) -> Markup {
    let preview_markup = if state.payment_string.trim().is_empty() {
        html! {}
    } else {
        render_detection_preview(
            &state.payment_string,
            Some(&state.amount_msats),
            Some(&state.payer_note),
            &state.field_errors,
            is_lnd,
        )
    };

    html! {
        section class="card" {
            div class="card-header" {
                h3 class="card-title" { "Send Payment" }
                span class="pill" {
                    @if is_lnd { "BOLT11" } @else { "BOLT11 · BOLT12" }
                }
            }
            div class="card-body stack" {
                @if let Some((kind_label, preimage)) = &state.receipt_preimage {
                    div class="receipt-card" role="status" {
                        div class="row-between" {
                            strong { (kind_label) " Paid" }
                            button
                                type="button"
                                class="btn btn--sm"
                                data-copy=(preimage)
                                data-copy-label="true"
                            {
                                (icons::copy())
                                "Copy Preimage"
                            }
                        }
                        div class="field-hint" { "Payment Preimage" }
                        div class="code-block" { (preimage) }
                    }
                }

                @if let Some(err) = &state.top_error {
                    (error_card(err))
                }

                form
                    id="unified-send-form"
                    class="form-stack"
                    hx-post=(PAY_UNIFIED_ROUTE)
                    hx-target="#payments-container"
                    hx-swap="outerHTML"
                    hx-disabled-elt="find button[type='submit']"
                    novalidate
                {
                    div class=(if state.field_errors.get("payment_string").is_some() { "field field--invalid" } else { "field" }) {
                        div class="row-between" {
                            label class="field-label" for="payment_string" {
                                @if is_lnd {
                                    "BOLT11 Invoice"
                                } @else {
                                    "BOLT11 Invoice or BOLT12 Offer"
                                }
                            }
                            button type="button" class="btn btn--ghost btn--sm" data-paste-target="payment_string" {
                                "Paste"
                            }
                        }
                        textarea
                            class="textarea mono"
                            id="payment_string"
                            name="payment_string"
                            rows="3"
                            placeholder=(if is_lnd { "lnbc..." } else { "lnbc... or lno1..." })
                            required
                            hx-post=(DETECT_PAYMENT_TYPE_ROUTE)
                            hx-trigger="input changed delay:350ms"
                            hx-target="#payment-detect-preview"
                            hx-swap="innerHTML"
                            hx-include="[name='payment_string']"
                        { (state.payment_string) }
                        (field_error(&state.field_errors, "payment_string"))
                    }

                    div id="payment-detect-preview" {
                        (preview_markup)
                    }

                    div {
                        button
                            type="submit"
                            id="send-submit-btn"
                            class="btn btn--accent"
                        {
                            span class="btn-spinner" aria-hidden="true" {}
                            span { "Pay Now" }
                        }
                    }
                }
            }
        }
    }
}

fn render_receive_card(state: &ReceiveFormState, is_lnd: bool) -> Markup {
    html! {
        section class="card" {
            div class="card-header" {
                h3 class="card-title" { "Receive Payment" }
                span class="pill" {
                    @if is_lnd { "BOLT11" } @else { "BOLT11 · BOLT12" }
                }
            }
            div class="card-body stack" {
                @if let Some(err) = &state.top_error {
                    (error_card(err))
                }

                form
                    id="create-ln-invoice-form"
                    class="form-stack"
                    hx-post=(CREATE_RECEIVE_INVOICE_ROUTE)
                    hx-target="#payments-container"
                    hx-swap="outerHTML"
                    hx-disabled-elt="find button[type='submit']"
                    novalidate
                {
                    div class=(if state.field_errors.get("amount_msats").is_some() { "field field--invalid" } else { "field" }) {
                        label class="field-label" for="receive-amount-msats" {
                            "Amount (msats)"
                            @if !is_lnd {
                                span class="muted" style="font-weight: 400;" { "(optional for BOLT12)" }
                            }
                        }
                        input
                            type="number"
                            class="input num"
                            id="receive-amount-msats"
                            name="amount_msats"
                            value=(state.amount_msats)
                            data-msat-hint="receive-amount-hint"
                            min="1"
                            placeholder="e.g. 10000000";
                        div class="quick-chips" {
                            button type="button" class="chip-btn" data-fill-target="receive-amount-msats" data-fill-value="1000000" { "1k sats" }
                            button type="button" class="chip-btn" data-fill-target="receive-amount-msats" data-fill-value="10000000" { "10k sats" }
                            button type="button" class="chip-btn" data-fill-target="receive-amount-msats" data-fill-value="50000000" { "50k sats" }
                            button type="button" class="chip-btn" data-fill-target="receive-amount-msats" data-fill-value="100000000" { "100k sats" }
                        }
                        span id="receive-amount-hint" class="field-hint num" {
                            @if is_lnd {
                                "Required on external LND (BOLT12 offers are only supported on internal LDK)."
                            } @else {
                                "1 sat = 1,000 msats · leave blank for an amountless BOLT12 offer"
                            }
                        }
                        (field_error(&state.field_errors, "amount_msats"))
                    }

                    div class="field" {
                        label class="field-label" for="receive-description" {
                            "Description"
                            span class="muted" style="font-weight: 400;" { "(optional)" }
                        }
                        input
                            type="text"
                            class="input"
                            id="receive-description"
                            name="description"
                            value=(state.description)
                            placeholder="Payment memo...";
                    }

                    div {
                        (submit_button("Generate Payment Request", "btn--primary"))
                    }
                }

                @if let Some(results) = &state.results {
                    (render_receive_results(results))
                }
            }
        }
    }
}

fn render_receive_results(results: &ReceiveResults) -> Markup {
    let has_bolt11 = results.bolt11_invoice.is_some();
    let has_bolt12 = results.bolt12_offer.is_some();
    let show_tabs = has_bolt11
        || has_bolt12
        || results.bolt11_error.is_some()
        || results.bolt12_error.is_some();

    if !show_tabs {
        return html! {};
    }

    let default_tab = if has_bolt11 {
        "bolt11"
    } else if has_bolt12 || results.bolt12_supported {
        "bolt12"
    } else {
        "bolt11"
    };

    html! {
        div class="stack" style="margin-top: 0.25rem;" {
            hr class="divider";

            div class="tabs" role="tablist" aria-label="Generated payment requests" {
                button
                    type="button"
                    role="tab"
                    class=(if default_tab == "bolt11" { "tab-btn active" } else { "tab-btn" })
                    aria-selected=(if default_tab == "bolt11" { "true" } else { "false" })
                    data-tab-group="ln-receive"
                    data-tab-target="bolt11"
                    data-tab-sync-url="false"
                {
                    "BOLT11 Invoice"
                    @if !has_bolt11 {
                        " "
                        span class="muted" style="font-size: 0.75rem;" { "(unavailable)" }
                    }
                }

                @if results.bolt12_supported {
                    button
                        type="button"
                        role="tab"
                        class=(if default_tab == "bolt12" { "tab-btn active" } else { "tab-btn" })
                        aria-selected=(if default_tab == "bolt12" { "true" } else { "false" })
                        data-tab-group="ln-receive"
                        data-tab-target="bolt12"
                        data-tab-sync-url="false"
                    {
                        "BOLT12 Offer"
                        @if !has_bolt12 && results.bolt12_error.is_some() {
                            " "
                            span class="muted" style="font-size: 0.75rem;" { "(error)" }
                        }
                    }
                }
            }

            div
                class="tab-panel"
                data-tab-panel-group="ln-receive"
                data-tab-panel="bolt11"
                hidden[default_tab != "bolt11"]
            {
                @if let Some(invoice) = &results.bolt11_invoice {
                    (render_payment_qr_card("BOLT11 Invoice", invoice))
                } @else if let Some(err) = &results.bolt11_error {
                    (banner("warning", Some("BOLT11 unavailable"), err))
                } @else {
                    (banner("info", None, "Enter an amount to generate a BOLT11 invoice."))
                }
            }

            @if results.bolt12_supported {
                div
                    class="tab-panel"
                    data-tab-panel-group="ln-receive"
                    data-tab-panel="bolt12"
                    hidden[default_tab != "bolt12"]
                {
                    @if let Some(offer) = &results.bolt12_offer {
                        (render_payment_qr_card("BOLT12 Offer", offer))
                    } @else if let Some(err) = &results.bolt12_error {
                        @let ui_err = UiError::from_gateway_error(
                            "Failed to generate BOLT12 offer",
                            CREATE_RECEIVE_INVOICE_ROUTE,
                            err,
                        );
                        (error_card(&ui_err))
                    }
                }
            }
        }
    }
}

fn render_payment_qr_card(label: &str, value: &str) -> Markup {
    let qr_result = render_qr_svg(value);
    html! {
        div class="qr-card" {
            div class="row-between" {
                strong { (label) }
                button
                    type="button"
                    class="btn btn--sm"
                    data-copy=(value)
                    data-copy-label="true"
                {
                    (icons::copy())
                    "Copy"
                }
            }
            div class="code-block" { (value) }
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
                        &format!("Copy the payment string above directly ({qr_err})."),
                    ))
                }
            }
        }
    }
}

fn render_detection_preview(
    raw_input: &str,
    amount_prefill: Option<&str>,
    note_prefill: Option<&str>,
    field_errors: &FieldErrors,
    is_lnd: bool,
) -> Markup {
    let trimmed = raw_input.trim();
    if trimmed.is_empty() {
        return html! {
            div data-send-submit-disabled="false" {}
        };
    }

    match detect_payment_type(trimmed) {
        PaymentStringType::Bolt12 if is_lnd => html! {
            div data-send-submit-disabled="true" {
                (banner(
                    "danger",
                    Some("BOLT12 offers are not supported with external LND"),
                    "Please paste a BOLT11 invoice instead, or run the gateway with internal LDK.",
                ))
            }
        },
        PaymentStringType::Bolt12 => match Offer::from_str(trimmed) {
            Ok(offer) => {
                let usable = matches!(offer.amount(), Some(OfferAmount::Bitcoin { .. }) | None);
                let offer_desc = offer.description().map(|d| d.to_string());

                html! {
                    div class="preview-card" data-send-submit-disabled=(if usable { "false" } else { "true" }) {
                        div class="row-between" {
                            strong { "Decoded BOLT12 Offer" }
                            span class="pill pill--info" { "BOLT12" }
                        }

                        @if let Some(desc) = offer_desc.filter(|s| !s.trim().is_empty()) {
                            div class="kpi-row" {
                                span class="kpi-label" { "Description" }
                                span class="kpi-val" { (desc) }
                            }
                        }

                        @match offer.amount() {
                            Some(OfferAmount::Bitcoin { amount_msats }) => {
                                div class="field" {
                                    label class="field-label" for="bolt12-amount-msats" {
                                        "Amount (msats)"
                                        span class="muted" style="font-weight: 400;" { "(fixed by offer)" }
                                    }
                                    input
                                        type="number"
                                        class="input num"
                                        id="bolt12-amount-msats"
                                        name="amount_msats"
                                        value=(amount_msats)
                                        readonly;
                                    span class="field-hint" {
                                        "Equals " (amount_span(amount_msats))
                                    }
                                }
                            }
                            Some(_) => {
                                (banner(
                                    "danger",
                                    Some("Unsupported offer currency"),
                                    "Only Bitcoin-denominated BOLT12 offers are supported.",
                                ))
                            }
                            None => {
                                div class=(if field_errors.get("amount_msats").is_some() { "field field--invalid" } else { "field" }) {
                                    label class="field-label" for="bolt12-amount-msats" {
                                        "Amount (msats)"
                                        span class="muted" style="font-weight: 400;" { "(required)" }
                                    }
                                    input
                                        type="number"
                                        class="input num"
                                        id="bolt12-amount-msats"
                                        name="amount_msats"
                                        value=(amount_prefill.unwrap_or(""))
                                        min="1"
                                        placeholder="Enter amount in msats"
                                        required;
                                    (field_error(field_errors, "amount_msats"))
                                }
                            }
                        }

                        @if usable {
                            div class="field" {
                                label class="field-label" for="bolt12-payer-note" {
                                    "Payer Note"
                                    span class="muted" style="font-weight: 400;" { "(optional)" }
                                }
                                input
                                    type="text"
                                    class="input"
                                    id="bolt12-payer-note"
                                    name="payer_note"
                                    value=(note_prefill.unwrap_or(""))
                                    placeholder="Optional note to recipient";
                            }
                        }
                    }
                }
            }
            Err(err) => html! {
                div data-send-submit-disabled="true" {
                    (banner(
                        "warning",
                        Some("Invalid BOLT12 Offer"),
                        &format!("Could not decode offer: {err:?}"),
                    ))
                }
            },
        },
        PaymentStringType::Bolt11 => match Bolt11Invoice::from_str(trimmed) {
            Ok(invoice) => {
                let expired = invoice.would_expire(duration_since_epoch());
                let amount = invoice.amount_milli_satoshis();
                let payee = invoice.payee_pub_key().map(ToString::to_string);
                let payment_hash = invoice.payment_hash().to_string();
                let expires_at = invoice.expires_at().map(|dur| {
                    let dt = DateTime::<Utc>::from(UNIX_EPOCH + dur);
                    dt.format("%Y-%m-%d %H:%M:%S UTC").to_string()
                });
                let description = match invoice.description() {
                    Bolt11InvoiceDescriptionRef::Direct(d) => {
                        let s = d.as_inner().0.as_str();
                        if s.is_empty() {
                            None
                        } else {
                            Some(s.to_owned())
                        }
                    }
                    Bolt11InvoiceDescriptionRef::Hash(_) => None,
                };

                html! {
                    div class="preview-card" data-send-submit-disabled="false" {
                        div class="row-between" {
                            strong { "Decoded BOLT11 Invoice" }
                            div class="row-gap" {
                                span class="pill pill--info" { "BOLT11" }
                                @if expired {
                                    span class="pill pill--danger" { "Expired" }
                                }
                            }
                        }

                        @if expired {
                            (banner(
                                "warning",
                                Some("Invoice is expired"),
                                "This invoice's expiry timestamp has passed and payment will likely fail.",
                            ))
                        }

                        div class="kpi-list" {
                            div class="kpi-row" {
                                span class="kpi-label" { "Amount" }
                                span class="kpi-val" {
                                    @match amount {
                                        Some(msats) => {
                                            (amount_span(msats))
                                            " "
                                            span class="muted num" style="font-size: 0.76rem; font-weight: 400;" {
                                                (format!("({msats} msats)"))
                                            }
                                        }
                                        None => { span class="muted" { "Amount not specified" } }
                                    }
                                }
                            }

                            @if let Some(desc) = description {
                                div class="kpi-row" {
                                    span class="kpi-label" { "Description" }
                                    span class="kpi-val" { (desc) }
                                }
                            }

                            div class="kpi-row" {
                                span class="kpi-label" { "Payee Public Key" }
                                span class="kpi-val" {
                                    @if let Some(pk) = &payee {
                                        (copyable_inline(pk, &abbreviate_middle(pk, 8, 8)))
                                    } @else {
                                        span class="muted" { "Embedded in signature" }
                                    }
                                }
                            }

                            div class="kpi-row" {
                                span class="kpi-label" { "Payment Hash" }
                                span class="kpi-val" {
                                    (copyable_inline(&payment_hash, &abbreviate_middle(&payment_hash, 8, 8)))
                                }
                            }

                            div class="kpi-row" {
                                span class="kpi-label" { "Expires At" }
                                span class="kpi-val num" {
                                    @if let Some(ts) = expires_at {
                                        (ts)
                                    } @else {
                                        span class="muted" { "No expiry" }
                                    }
                                }
                            }
                        }
                    }
                }
            }
            Err(err) => html! {
                div data-send-submit-disabled="true" {
                    (banner(
                        "warning",
                        Some("Invalid BOLT11 Invoice"),
                        &format!("Could not decode invoice: {err}"),
                    ))
                }
            },
        },
        PaymentStringType::Unknown => html! {
            div data-send-submit-disabled="true" {
                (banner(
                    "warning",
                    Some("Unrecognized payment string"),
                    "Paste a BOLT11 invoice (starting with lnbc/lntb/lnbcrt) or a BOLT12 offer (starting with lno).",
                ))
            }
        },
    }
}

/// Live payment string decoder & preview (`POST /ui/payments/detect`).
pub(crate) async fn detect_payment_type_handler<E: Display>(
    State(state): State<UiState<DynGatewayApi<E>>>,
    _auth: UserAuth,
    form: RawForm,
) -> Html<String> {
    let is_lnd = matches!(state.api.lightning_mode(), LightningMode::Lnd { .. });
    let payment_string = form.get("payment_string");
    let markup =
        render_detection_preview(payment_string, None, None, &FieldErrors::default(), is_lnd);
    Html(markup.into_string())
}

/// Unified operator payment sender (`POST /ui/payments/send`).
/// Always fetches updated Lightning balances AFTER the payment completes so the
/// displayed balance immediately reflects the spent amount.
pub(crate) async fn pay_unified_handler<E: Display>(
    State(state): State<UiState<DynGatewayApi<E>>>,
    _auth: UserAuth,
    form: RawForm,
) -> impl IntoResponse {
    let is_lnd = matches!(state.api.lightning_mode(), LightningMode::Lnd { .. });
    let payment_string = form.get("payment_string").to_owned();
    let amount_raw = form.get("amount_msats").to_owned();
    let payer_note_raw = form.get("payer_note").to_owned();

    let mut send_state = SendFormState {
        payment_string: payment_string.clone(),
        amount_msats: amount_raw.clone(),
        payer_note: payer_note_raw.clone(),
        ..Default::default()
    };

    if payment_string.is_empty() {
        send_state.field_errors.insert(
            "payment_string",
            "Please enter a BOLT11 invoice or BOLT12 offer.",
        );
        let ui_err = UiError::validation(
            "Missing payment string",
            PAY_UNIFIED_ROUTE,
            "Enter a BOLT11 invoice or BOLT12 offer to pay.",
        );
        let trigger = hx_error_trigger(&ui_err);
        send_state.top_error = Some(ui_err);
        let balances = state.api.handle_get_balances_msg().await;
        let markup =
            render_payments_container(&balances, &send_state, &ReceiveFormState::default(), is_lnd);
        return ([("HX-Trigger", trigger)], Html(markup.into_string())).into_response();
    }

    match detect_payment_type(&payment_string) {
        PaymentStringType::Bolt12 if is_lnd => {
            let ui_err = UiError::from_gateway_error(
                "BOLT12 not supported on LND",
                PAY_UNIFIED_ROUTE,
                "BOLT12 offers are not supported with LND. Please use a BOLT11 invoice.",
            );
            let trigger = hx_error_trigger(&ui_err);
            send_state.field_errors.insert(
                "payment_string",
                "External LND does not support paying BOLT12 offers.",
            );
            send_state.top_error = Some(ui_err);
            let balances = state.api.handle_get_balances_msg().await;
            let markup = render_payments_container(
                &balances,
                &send_state,
                &ReceiveFormState::default(),
                is_lnd,
            );
            ([("HX-Trigger", trigger)], Html(markup.into_string())).into_response()
        }
        PaymentStringType::Bolt12 => {
            let offer = match Offer::from_str(&payment_string) {
                Ok(o) => o,
                Err(err) => {
                    let msg = format!("Invalid BOLT12 offer: {err:?}");
                    send_state.field_errors.insert("payment_string", &msg);
                    let ui_err =
                        UiError::validation("Invalid BOLT12 offer", PAY_UNIFIED_ROUTE, msg);
                    let trigger = hx_error_trigger(&ui_err);
                    send_state.top_error = Some(ui_err);
                    let balances = state.api.handle_get_balances_msg().await;
                    let markup = render_payments_container(
                        &balances,
                        &send_state,
                        &ReceiveFormState::default(),
                        is_lnd,
                    );
                    return ([("HX-Trigger", trigger)], Html(markup.into_string())).into_response();
                }
            };

            let parsed_amount = match offer.amount() {
                Some(OfferAmount::Bitcoin { amount_msats }) => Some(amount_msats),
                Some(_) => {
                    let msg = "Only Bitcoin-denominated BOLT12 offers are supported.";
                    send_state.field_errors.insert("payment_string", msg);
                    let ui_err =
                        UiError::validation("Unsupported offer currency", PAY_UNIFIED_ROUTE, msg);
                    let trigger = hx_error_trigger(&ui_err);
                    send_state.top_error = Some(ui_err);
                    let balances = state.api.handle_get_balances_msg().await;
                    let markup = render_payments_container(
                        &balances,
                        &send_state,
                        &ReceiveFormState::default(),
                        is_lnd,
                    );
                    return ([("HX-Trigger", trigger)], Html(markup.into_string())).into_response();
                }
                None => {
                    if amount_raw.is_empty() {
                        send_state.field_errors.insert(
                            "amount_msats",
                            "Amount (msats) is required for variable-amount BOLT12 offers.",
                        );
                        None
                    } else {
                        match amount_raw.parse::<u64>() {
                            Ok(v) if 0 < v => Some(v),
                            _ => {
                                send_state.field_errors.insert(
                                    "amount_msats",
                                    "Amount must be a positive integer in msats.",
                                );
                                None
                            }
                        }
                    }
                }
            };

            if !send_state.field_errors.is_empty() {
                let ui_err = UiError::validation(
                    "Invalid BOLT12 payment parameters",
                    PAY_UNIFIED_ROUTE,
                    "Please enter a valid positive amount in msats.",
                );
                let trigger = hx_error_trigger(&ui_err);
                send_state.top_error = Some(ui_err);
                let balances = state.api.handle_get_balances_msg().await;
                let markup = render_payments_container(
                    &balances,
                    &send_state,
                    &ReceiveFormState::default(),
                    is_lnd,
                );
                return ([("HX-Trigger", trigger)], Html(markup.into_string())).into_response();
            }

            let offer_payload = PayOfferPayload {
                offer: payment_string,
                amount: parsed_amount.map(fedimint_core::Amount::from_msats),
                quantity: None,
                payer_note: if payer_note_raw.is_empty() {
                    None
                } else {
                    Some(payer_note_raw)
                },
            };

            let pay_res = state
                .api
                .handle_pay_offer_for_operator_msg(offer_payload)
                .await;
            // Fetch updated balances AFTER payment completes.
            let balances = state.api.handle_get_balances_msg().await;

            match pay_res {
                Ok(resp) => {
                    let trigger = hx_toast_trigger(
                        "success",
                        "BOLT12 offer paid",
                        &format!("Preimage: {}", abbreviate_middle(&resp.preimage, 8, 8)),
                    );
                    let ok_state = SendFormState {
                        receipt_preimage: Some(("BOLT12 Offer".to_owned(), resp.preimage)),
                        ..Default::default()
                    };
                    let markup = render_payments_container(
                        &balances,
                        &ok_state,
                        &ReceiveFormState::default(),
                        is_lnd,
                    );
                    ([("HX-Trigger", trigger)], Html(markup.into_string())).into_response()
                }
                Err(err) => {
                    let ui_err = UiError::from_gateway_error(
                        "Failed to pay BOLT12 offer",
                        PAY_UNIFIED_ROUTE,
                        err,
                    );
                    let trigger = hx_error_trigger(&ui_err);
                    send_state.top_error = Some(ui_err);
                    let markup = render_payments_container(
                        &balances,
                        &send_state,
                        &ReceiveFormState::default(),
                        is_lnd,
                    );
                    ([("HX-Trigger", trigger)], Html(markup.into_string())).into_response()
                }
            }
        }
        PaymentStringType::Bolt11 => {
            let invoice = match Bolt11Invoice::from_str(&payment_string) {
                Ok(inv) => inv,
                Err(err) => {
                    let msg = format!("Invalid BOLT11 invoice: {err}");
                    send_state.field_errors.insert("payment_string", &msg);
                    let ui_err =
                        UiError::validation("Invalid BOLT11 invoice", PAY_UNIFIED_ROUTE, msg);
                    let trigger = hx_error_trigger(&ui_err);
                    send_state.top_error = Some(ui_err);
                    let balances = state.api.handle_get_balances_msg().await;
                    let markup = render_payments_container(
                        &balances,
                        &send_state,
                        &ReceiveFormState::default(),
                        is_lnd,
                    );
                    return ([("HX-Trigger", trigger)], Html(markup.into_string())).into_response();
                }
            };

            let pay_res = state
                .api
                .handle_pay_invoice_for_operator_msg(PayInvoiceForOperatorPayload { invoice })
                .await;
            // Fetch updated balances AFTER payment completes.
            let balances = state.api.handle_get_balances_msg().await;

            match pay_res {
                Ok(preimage) => {
                    let preimage_str = preimage.to_string();
                    let trigger = hx_toast_trigger(
                        "success",
                        "BOLT11 invoice paid",
                        &format!("Preimage: {}", abbreviate_middle(&preimage_str, 8, 8)),
                    );
                    let ok_state = SendFormState {
                        receipt_preimage: Some(("BOLT11 Invoice".to_owned(), preimage_str)),
                        ..Default::default()
                    };
                    let markup = render_payments_container(
                        &balances,
                        &ok_state,
                        &ReceiveFormState::default(),
                        is_lnd,
                    );
                    ([("HX-Trigger", trigger)], Html(markup.into_string())).into_response()
                }
                Err(err) => {
                    let ui_err = UiError::from_gateway_error(
                        "Failed to pay BOLT11 invoice",
                        PAY_UNIFIED_ROUTE,
                        err,
                    );
                    let trigger = hx_error_trigger(&ui_err);
                    send_state.top_error = Some(ui_err);
                    let markup = render_payments_container(
                        &balances,
                        &send_state,
                        &ReceiveFormState::default(),
                        is_lnd,
                    );
                    ([("HX-Trigger", trigger)], Html(markup.into_string())).into_response()
                }
            }
        }
        PaymentStringType::Unknown => {
            let msg = "Could not detect payment type. Please provide a valid BOLT11 invoice (lnbc/lntb/lnbcrt) or BOLT12 offer (lno).";
            send_state.field_errors.insert("payment_string", msg);
            let ui_err = UiError::validation("Unrecognized payment string", PAY_UNIFIED_ROUTE, msg);
            let trigger = hx_error_trigger(&ui_err);
            send_state.top_error = Some(ui_err);
            let balances = state.api.handle_get_balances_msg().await;
            let markup = render_payments_container(
                &balances,
                &send_state,
                &ReceiveFormState::default(),
                is_lnd,
            );
            ([("HX-Trigger", trigger)], Html(markup.into_string())).into_response()
        }
    }
}

/// Generates BOLT11 invoice and/or BOLT12 offer (`POST /ui/payments/receive`).
pub(crate) async fn create_receive_invoice_handler<E: Display>(
    State(state): State<UiState<DynGatewayApi<E>>>,
    _auth: UserAuth,
    form: RawForm,
) -> impl IntoResponse {
    let is_lnd = matches!(state.api.lightning_mode(), LightningMode::Lnd { .. });
    let amount_raw = form.get("amount_msats").to_owned();
    let description_raw = form.get("description").to_owned();

    let mut receive_state = ReceiveFormState {
        amount_msats: amount_raw.clone(),
        description: description_raw.clone(),
        ..Default::default()
    };

    let amount_msats = if amount_raw.is_empty() {
        None
    } else {
        match amount_raw.parse::<u64>() {
            Ok(v) if 0 < v => Some(v),
            Ok(_) => {
                receive_state
                    .field_errors
                    .insert("amount_msats", "Amount must be greater than 0 msats.");
                None
            }
            Err(_) => {
                receive_state.field_errors.insert(
                    "amount_msats",
                    "Amount must be a positive integer in msats.",
                );
                None
            }
        }
    };

    if is_lnd && amount_msats.is_none() && receive_state.field_errors.is_empty() {
        receive_state.field_errors.insert(
            "amount_msats",
            "Amount is required when using external LND (BOLT12 offers are not supported on LND).",
        );
    }

    if !receive_state.field_errors.is_empty() {
        let ui_err = UiError::validation(
            "Invalid receive parameters",
            CREATE_RECEIVE_INVOICE_ROUTE,
            receive_state
                .field_errors
                .get("amount_msats")
                .unwrap_or("Check the amount field below."),
        );
        let trigger = hx_error_trigger(&ui_err);
        receive_state.top_error = Some(ui_err);
        let balances = state.api.handle_get_balances_msg().await;
        let markup =
            render_payments_container(&balances, &SendFormState::default(), &receive_state, is_lnd);
        return ([("HX-Trigger", trigger)], Html(markup.into_string())).into_response();
    }

    let description = if description_raw.is_empty() {
        None
    } else {
        Some(description_raw)
    };

    let mut results = ReceiveResults {
        bolt12_supported: !is_lnd,
        ..Default::default()
    };

    if let Some(msats) = amount_msats {
        let bolt11_payload = CreateInvoiceForOperatorPayload {
            amount_msats: msats,
            expiry_secs: None,
            description: description.clone(),
        };
        match state
            .api
            .handle_create_invoice_for_operator_msg(bolt11_payload)
            .await
        {
            Ok(invoice) => results.bolt11_invoice = Some(invoice.to_string()),
            Err(err) => results.bolt11_error = Some(format!("Failed to create BOLT11: {err}")),
        }
    } else {
        results.bolt11_error = Some("Amount is required for a BOLT11 invoice.".to_owned());
    }

    if !is_lnd {
        let bolt12_payload = CreateOfferPayload {
            amount: amount_msats.map(fedimint_core::Amount::from_msats),
            description,
            expiry_secs: None,
            quantity: None,
        };
        match state
            .api
            .handle_create_offer_for_operator_msg(bolt12_payload)
            .await
        {
            Ok(resp) => results.bolt12_offer = Some(resp.offer),
            Err(err) => results.bolt12_error = Some(err.to_string()),
        }
    }

    let any_success = results.bolt11_invoice.is_some() || results.bolt12_offer.is_some();
    let trigger = if any_success {
        hx_toast_trigger(
            "success",
            "Payment request created",
            "Copy or scan the QR code below.",
        )
    } else {
        let combined = [
            results.bolt11_error.as_deref(),
            results.bolt12_error.as_deref(),
        ]
        .into_iter()
        .flatten()
        .collect::<Vec<_>>()
        .join(" | ");
        let ui_err = UiError::from_gateway_error(
            "Failed to generate payment request",
            CREATE_RECEIVE_INVOICE_ROUTE,
            combined,
        );
        hx_error_trigger(&ui_err)
    };

    receive_state.results = Some(results);
    let balances = state.api.handle_get_balances_msg().await;
    let markup =
        render_payments_container(&balances, &SendFormState::default(), &receive_state, is_lnd);
    ([("HX-Trigger", trigger)], Html(markup.into_string())).into_response()
}
