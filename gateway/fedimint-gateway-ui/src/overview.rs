use std::fmt::Display;
use std::time::{Duration, UNIX_EPOCH};

use axum::extract::State;
use axum::http::HeaderMap;
use axum::response::{Html, IntoResponse};
use fedimint_core::Amount;
use fedimint_core::time::now;
use fedimint_gateway_common::{
    FederationInfo, GatewayBalances, GatewayInfo, LightningInfo, LightningMode, PaymentStats,
    PaymentSummaryPayload, PaymentSummaryResponse,
};
use fedimint_logging::LOG_GATEWAY_UI;
use fedimint_ui_common::UiState;
use fedimint_ui_common::auth::UserAuth;
use maud::{Markup, html};
use tracing::debug;

use crate::components::{amount_span, banner, error_card};
use crate::error::UiError;
use crate::format::{abbreviate_middle, format_duration, format_relative_time};
use crate::layout::{ActiveNav, ShellContext, render_health_strip, render_page};
use crate::{
    ACTIVITY_VIEW_ROUTE, DynGatewayApi, EXPORT_INVITE_CODES_ROUTE, FEDERATIONS_VIEW_ROUTE,
    HEALTH_FRAGMENT_ROUTE, LIGHTNING_CHANNELS_VIEW_ROUTE, LIGHTNING_NODE_VIEW_ROUTE,
    LIGHTNING_PAYMENTS_VIEW_ROUTE, LIGHTNING_WALLET_VIEW_ROUTE, SETTINGS_VIEW_ROUTE, icons, setup,
};

pub(crate) async fn overview_handler<E>(
    State(state): State<UiState<DynGatewayApi<E>>>,
    auth: UserAuth,
    headers: HeaderMap,
) -> impl IntoResponse
where
    E: Display,
{
    if !state.api.is_configured().await {
        return setup::setup_view(State(state), auth).await.into_response();
    }

    let version = state.api.gatewayd_version();
    debug!(target: LOG_GATEWAY_UI, "Loading overview workspace");

    let gateway_info = match state.api.handle_get_info().await {
        Ok(info) => info,
        Err(err) => {
            let ui_err = UiError::from_gateway_error("Failed to fetch gateway info", "/", err);
            let ctx = ShellContext::fallback(ActiveNav::Overview, "Overview", version);
            return render_page(&headers, &ctx, error_card(&ui_err)).into_response();
        }
    };

    let (_, network) = state.api.get_chain_source().await;
    let balances_result = state.api.handle_get_balances_msg().await;
    let payment_summary = fetch_24h_summary(&state.api).await;

    let ctx = ShellContext::from_info(
        ActiveNav::Overview,
        "Overview",
        version,
        Some(network),
        &gateway_info,
    );

    let content = render_overview_content(&gateway_info, &balances_result, &payment_summary);
    render_page(&headers, &ctx, content).into_response()
}

async fn fetch_24h_summary<E>(api: &DynGatewayApi<E>) -> Result<PaymentSummaryResponse, E> {
    let now_ts = now();
    let end_millis = now_ts
        .duration_since(UNIX_EPOCH)
        .expect("System time is after UNIX_EPOCH")
        .as_millis() as u64;
    let start_millis = now_ts
        .checked_sub(Duration::from_secs(60 * 60 * 24))
        .unwrap_or(UNIX_EPOCH)
        .duration_since(UNIX_EPOCH)
        .expect("Start time is after UNIX_EPOCH")
        .as_millis() as u64;

    api.handle_payment_summary_msg(PaymentSummaryPayload {
        start_millis,
        end_millis,
    })
    .await
}

fn render_overview_content<E: Display>(
    info: &GatewayInfo,
    balances_result: &Result<GatewayBalances, E>,
    payment_summary: &Result<PaymentSummaryResponse, E>,
) -> Markup {
    html! {
        div class="stack" {
            div class="page-header" {
                div {
                    h2 class="page-title" { "Gateway Overview" }
                    p class="page-subtitle" {
                        "Unified liquidity across Lightning channels, connected federations, and on-chain funds."
                    }
                }
                div class="page-actions" {
                    a
                        href=(LIGHTNING_PAYMENTS_VIEW_ROUTE)
                        class="btn btn--accent"
                        hx-get=(LIGHTNING_PAYMENTS_VIEW_ROUTE)
                        hx-target="#app-main"
                        hx-swap="innerHTML show:window:top"
                        hx-push-url="true"
                    {
                        (icons::payments())
                        "Send / Receive"
                    }
                    a
                        href=(FEDERATIONS_VIEW_ROUTE)
                        class="btn"
                        hx-get=(FEDERATIONS_VIEW_ROUTE)
                        hx-target="#app-main"
                        hx-swap="innerHTML show:window:top"
                        hx-push-url="true"
                    {
                        (icons::plus())
                        "Federations"
                    }
                    a
                        href=(LIGHTNING_CHANNELS_VIEW_ROUTE)
                        class="btn"
                        hx-get=(LIGHTNING_CHANNELS_VIEW_ROUTE)
                        hx-target="#app-main"
                        hx-swap="innerHTML show:window:top"
                        hx-push-url="true"
                    {
                        (icons::channels())
                        "Channels"
                    }
                    a href=(EXPORT_INVITE_CODES_ROUTE) class="btn" {
                        "Export Invite Codes"
                    }
                }
            }

            (render_treasury_hero(info, balances_result))

            (render_gateway_urls_card(info))

            div class="grid-2" {
                (render_payment_flow_card(payment_summary))
                (render_federations_card(&info.federations))
            }

            (render_node_snapshot_card(info))
        }
    }
}

fn render_treasury_hero<E: Display>(
    info: &GatewayInfo,
    balances_result: &Result<GatewayBalances, E>,
) -> Markup {
    let ecash_total_msats: u64 = info
        .federations
        .iter()
        .fold(0u64, |acc, fed| acc.saturating_add(fed.balance_msat.msats));

    html! {
        section class="treasury-hero" aria-label="Unified Treasury" {
            @match balances_result {
                Ok(bal) => {
                    @let onchain_msats = bal.onchain_balance_sats.saturating_mul(1_000);
                    @let ln_msats = bal.lightning_balance_msats;
                    @let total_msats = ln_msats
                        .saturating_add(ecash_total_msats)
                        .saturating_add(onchain_msats);
                    @let denom = total_msats.max(1) as f64;
                    @let ln_pct = (ln_msats as f64 / denom) * 100.0;
                    @let ecash_pct = (ecash_total_msats as f64 / denom) * 100.0;
                    @let onchain_pct = (onchain_msats as f64 / denom) * 100.0;

                    div class="treasury-top" {
                        div {
                            div class="treasury-label" { "Total Treasury Balance" }
                            div class="treasury-amount" { (amount_span(total_msats)) }
                            div class="treasury-sub" {
                                "Combined Lightning outbound, federation ecash, and on-chain wallet funds."
                            }
                        }
                        div class="row-gap" {
                            span class="pill pill--info" {
                                "Inbound LN: " (amount_span(bal.inbound_lightning_liquidity_msats))
                            }
                        }
                    }

                    div class="liquidity-bar" aria-label="Treasury allocation" {
                        @if 0 < total_msats {
                            @if 0 < ln_msats {
                                div class="liquidity-seg--lightning" style=(format!("width: {ln_pct:.2}%;")) title="Lightning Outbound" {}
                            }
                            @if 0 < ecash_total_msats {
                                div class="liquidity-seg--ecash" style=(format!("width: {ecash_pct:.2}%;")) title="Federation Ecash" {}
                            }
                            @if 0 < onchain_msats {
                                div class="liquidity-seg--onchain" style=(format!("width: {onchain_pct:.2}%;")) title="On-Chain Wallet" {}
                            }
                        }
                    }

                    div class="rail-cards" {
                        a
                            href=(LIGHTNING_CHANNELS_VIEW_ROUTE)
                            class="rail-card rail-card--link"
                            hx-get=(LIGHTNING_CHANNELS_VIEW_ROUTE)
                            hx-target="#app-main"
                            hx-swap="innerHTML show:window:top"
                            hx-push-url="true"
                        {
                            div class="rail-head" {
                                span class="rail-swatch" style="background: var(--rail-lightning);" {}
                                "Lightning Outbound"
                            }
                            div class="rail-value" { (amount_span(ln_msats)) }
                            div class="rail-meta" { "Available to route outgoing payments" }
                        }

                        a
                            href=(FEDERATIONS_VIEW_ROUTE)
                            class="rail-card rail-card--link"
                            hx-get=(FEDERATIONS_VIEW_ROUTE)
                            hx-target="#app-main"
                            hx-swap="innerHTML show:window:top"
                            hx-push-url="true"
                        {
                            div class="rail-head" {
                                span class="rail-swatch" style="background: var(--rail-ecash);" {}
                                "Federation Ecash"
                            }
                            div class="rail-value" { (amount_span(ecash_total_msats)) }
                            div class="rail-meta" {
                                (format!("Across {} federation(s)", info.federations.len()))
                            }
                        }

                        a
                            href=(LIGHTNING_WALLET_VIEW_ROUTE)
                            class="rail-card rail-card--link"
                            hx-get=(LIGHTNING_WALLET_VIEW_ROUTE)
                            hx-target="#app-main"
                            hx-swap="innerHTML show:window:top"
                            hx-push-url="true"
                        {
                            div class="rail-head" {
                                span class="rail-swatch" style="background: var(--rail-onchain);" {}
                                "On-Chain Wallet"
                            }
                            div class="rail-value" { (amount_span(onchain_msats)) }
                            div class="rail-meta" {
                                @if let Some(spendable_sats) = bal.spendable_onchain_balance_sats {
                                    "Spendable: " (amount_span(spendable_sats.saturating_mul(1_000)))
                                    @if spendable_sats < bal.onchain_balance_sats {
                                        " (locked/unconfirmed reserve)"
                                    }
                                } @else {
                                    "Confirmed + unconfirmed"
                                }
                            }
                        }

                        a
                            href=(LIGHTNING_CHANNELS_VIEW_ROUTE)
                            class="rail-card rail-card--link"
                            hx-get=(LIGHTNING_CHANNELS_VIEW_ROUTE)
                            hx-target="#app-main"
                            hx-swap="innerHTML show:window:top"
                            hx-push-url="true"
                        {
                            div class="rail-head" {
                                span class="rail-swatch" style="background: var(--rail-inbound);" {}
                                "Lightning Inbound"
                            }
                            div class="rail-value" { (amount_span(bal.inbound_lightning_liquidity_msats)) }
                            div class="rail-meta" { "Available to receive over Lightning" }
                        }
                    }
                }
                Err(err) => {
                    @let ui_err = UiError::from_gateway_error(
                        "Lightning & on-chain balances unavailable",
                        "/balances",
                        err,
                    );
                    div class="stack" {
                        div class="treasury-top" {
                            div {
                                div class="treasury-label" { "Federation Ecash Balance" }
                                div class="treasury-amount" { (amount_span(ecash_total_msats)) }
                                div class="treasury-sub" {
                                    "Lightning and on-chain balances could not be fetched."
                                }
                            }
                        }
                        (error_card(&ui_err))
                    }
                }
            }
        }
    }
}

fn render_payment_flow_card<E: Display>(summary: &Result<PaymentSummaryResponse, E>) -> Markup {
    html! {
        section class="card" {
            div class="card-header" {
                h3 class="card-title" { "Payment Flow (Last 24h)" }
                a
                    href=(ACTIVITY_VIEW_ROUTE)
                    class="btn btn--ghost btn--sm"
                    hx-get=(ACTIVITY_VIEW_ROUTE)
                    hx-target="#app-main"
                    hx-swap="innerHTML show:window:top"
                    hx-push-url="true"
                {
                    "View Event Log"
                    (icons::chevron_right())
                }
            }
            div class="card-body" {
                @match summary {
                    Ok(s) => {
                        div class="grid-2" {
                            (render_direction_stats("Outgoing", &s.outgoing))
                            (render_direction_stats("Incoming", &s.incoming))
                        }
                    }
                    Err(err) => {
                        @let ui_err = UiError::from_gateway_error(
                            "Failed to load 24h payment summary",
                            "/payment_summary",
                            err,
                        );
                        (error_card(&ui_err))
                    }
                }
            }
        }
    }
}

fn render_direction_stats(title: &str, stats: &PaymentStats) -> Markup {
    html! {
        div {
            div class="row-between" style="margin-bottom: 0.55rem;" {
                strong { (title) }
                span class="pill" {
                    span class="num" { (stats.total_success) " ok" }
                    " · "
                    span class="num" { (stats.total_failure) " fail" }
                }
            }
            div class="kpi-list" {
                div class="kpi-row" {
                    span class="kpi-label" { "Fees" }
                    span class="kpi-val" { (amount_span(stats.total_fees.msats)) }
                }
                div class="kpi-row" {
                    span class="kpi-label" { "Avg Latency" }
                    span class="kpi-val num" {
                        (stats.average_latency.map(format_duration).unwrap_or_else(|| "—".to_owned()))
                    }
                }
                div class="kpi-row" {
                    span class="kpi-label" { "Median Latency" }
                    span class="kpi-val num" {
                        (stats.median_latency.map(format_duration).unwrap_or_else(|| "—".to_owned()))
                    }
                }
            }
        }
    }
}

fn render_federations_card(federations: &[FederationInfo]) -> Markup {
    html! {
        section class="card" {
            div class="card-header" {
                h3 class="card-title" { "Connected Federations" }
                a
                    href=(FEDERATIONS_VIEW_ROUTE)
                    class="btn btn--ghost btn--sm"
                    hx-get=(FEDERATIONS_VIEW_ROUTE)
                    hx-target="#app-main"
                    hx-swap="innerHTML show:window:top"
                    hx-push-url="true"
                {
                    "Manage All"
                    (icons::chevron_right())
                }
            }
            @if federations.is_empty() {
                div class="empty-state" {
                    div class="empty-icon" { (icons::layers()) }
                    p class="empty-title" { "No federations connected" }
                    p class="empty-desc" {
                        "Connect a Fedimint federation using an invite code or restore from a JSON backup."
                    }
                    a
                        href=(FEDERATIONS_VIEW_ROUTE)
                        class="btn btn--primary btn--sm"
                        hx-get=(FEDERATIONS_VIEW_ROUTE)
                        hx-target="#app-main"
                        hx-swap="innerHTML show:window:top"
                        hx-push-url="true"
                    {
                        (icons::plus())
                        "Connect Federation"
                    }
                }
            } @else {
                div class="list-rows" {
                    @for fed in federations {
                        @let href = format!("/ui/federations/{}", fed.federation_id);
                        @let name = fed.federation_name.clone().unwrap_or_else(|| "Unnamed Federation".to_owned());
                        @let backup = fed.last_backup_time.map(format_relative_time).unwrap_or_else(|| "Never".to_owned());
                        a
                            href=(href)
                            class="list-row list-row--link"
                            hx-get=(href)
                            hx-target="#app-main"
                            hx-swap="innerHTML show:window:top"
                            hx-push-url="true"
                        {
                            div class="list-row-main" {
                                div class="list-row-title" {
                                    span { (name) }
                                    @if !fed.config.receive_enabled() {
                                        span class="pill pill--danger" { "Receives disabled" }
                                    }
                                    @if fed.balance_msat == Amount::ZERO {
                                        span class="pill pill--warning" { "Empty" }
                                    }
                                }
                                div class="list-row-meta" {
                                    "Last backup: " (backup)
                                }
                            }
                            div class="row-gap" {
                                strong { (amount_span(fed.balance_msat.msats)) }
                                span class="muted" { (icons::chevron_right()) }
                            }
                        }
                    }
                }
            }
        }
    }
}

/// The registration URLs are what guardians enter to have their federation use
/// this gateway, so they are shown in full rather than summarized.
fn render_gateway_urls_card(info: &GatewayInfo) -> Markup {
    html! {
        section class="card" {
            div class="card-header" {
                h3 class="card-title" { "Register This Gateway with a Federation" }
            }
            div class="card-body stack" {
                @if info.registrations.is_empty() {
                    (banner(
                        "warning",
                        Some("No gateway URL available"),
                        "Federations need a gateway URL to register this gateway. Configure an HTTP API address or an Iroh listen address, then restart gatewayd.",
                    ))
                } @else {
                    p class="gateway-url-hint" {
                        "Federations need this gateway's URL to use it for Lightning payments. "
                        strong { "Copy a URL below and send it to the federation's guardians" }
                        ", who add it in the Lightning V2 section of their guardian dashboard."
                    }
                    @for (protocol, (url, _)) in &info.registrations {
                        @let url = url.to_string();
                        div class="gateway-url-row" {
                            span class="pill pill--accent" { (format!("{protocol:?}")) }
                            code class="gateway-url mono" { (url) }
                            button
                                type="button"
                                class="btn btn--accent btn--sm"
                                data-copy=(url)
                                data-copy-label="true"
                                aria-label=(format!("Copy {protocol:?} gateway URL"))
                            {
                                "Copy URL"
                            }
                        }
                    }
                }
            }
        }
    }
}

fn render_node_snapshot_card(info: &GatewayInfo) -> Markup {
    let mode_label = match &info.lightning_mode {
        LightningMode::Lnd { .. } => "External LND",
        LightningMode::Ldk { .. } => "Internal LDK",
    };

    html! {
        section class="card" {
            div class="card-header" {
                h3 class="card-title" { "Node & Network Snapshot" }
                div class="row-gap" {
                    a
                        href=(LIGHTNING_NODE_VIEW_ROUTE)
                        class="btn btn--ghost btn--sm"
                        hx-get=(LIGHTNING_NODE_VIEW_ROUTE)
                        hx-target="#app-main"
                        hx-swap="innerHTML show:window:top"
                        hx-push-url="true"
                    {
                        "Node & Peers"
                    }
                    a
                        href=(SETTINGS_VIEW_ROUTE)
                        class="btn btn--ghost btn--sm"
                        hx-get=(SETTINGS_VIEW_ROUTE)
                        hx-target="#app-main"
                        hx-swap="innerHTML show:window:top"
                        hx-push-url="true"
                    {
                        "Settings"
                    }
                }
            }
            div class="card-body" {
                div class="grid-3" {
                    div {
                        div class="treasury-label" { "Lightning Backend" }
                        div style="margin-top: 0.25rem; font-weight: 600;" { (mode_label) }
                    }
                    div {
                        div class="treasury-label" { "Node Alias" }
                        div style="margin-top: 0.25rem; font-weight: 600;" {
                            @match &info.lightning_info {
                                LightningInfo::Connected { alias, .. } if !alias.is_empty() => { (alias) }
                                _ => { span class="muted" { "—" } }
                            }
                        }
                    }
                    div {
                        div class="treasury-label" { "Node Public Key" }
                        div style="margin-top: 0.25rem;" {
                            @match &info.lightning_info {
                                LightningInfo::Connected { public_key, .. } => {
                                    @let pk = public_key.to_string();
                                    button
                                        type="button"
                                        class="btn btn--ghost btn--sm mono"
                                        style="padding-left: 0;"
                                        data-copy=(pk)
                                        data-copy-label="true"
                                        title=(format!("{pk} (click to copy)"))
                                    {
                                        (abbreviate_middle(&pk, 8, 8))
                                    }
                                }
                                LightningInfo::NotConnected => {
                                    span class="muted" { "Not connected" }
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}

/// Lightweight 30s health heartbeat polling endpoint for the top bar.
pub(crate) async fn health_fragment_handler<E>(
    State(state): State<UiState<DynGatewayApi<E>>>,
    _auth: UserAuth,
) -> Html<String>
where
    E: Display,
{
    match state.api.handle_get_info().await {
        Ok(info) => {
            Html(render_health_strip(&info.gateway_state, &info.lightning_info).into_string())
        }
        Err(err) => {
            let markup = html! {
                div
                    id="health-status"
                    class="health-strip"
                    hx-get=(HEALTH_FRAGMENT_ROUTE)
                    hx-trigger="every 30s, gw:poll from:body"
                    hx-swap="outerHTML"
                {
                    span class="pill pill--danger" title=(err.to_string()) {
                        span class="dot dot--danger" {}
                        "Status Error"
                    }
                }
            };
            Html(markup.into_string())
        }
    }
}
