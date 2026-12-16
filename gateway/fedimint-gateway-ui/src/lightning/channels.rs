use std::fmt::Display;
use std::str::FromStr as _;

use axum::extract::State;
use axum::http::HeaderMap;
use axum::response::{Html, IntoResponse};
use bitcoin::OutPoint;
use bitcoin::secp256k1::PublicKey;
use fedimint_gateway_common::{
    ChannelInfo, CloseChannelsWithPeerRequest, LightningMode, OpenChannelRequest, PendingOpen,
    SetChannelFeesRequest,
};
use fedimint_logging::LOG_GATEWAY_UI;
use fedimint_ui_common::UiState;
use fedimint_ui_common::auth::UserAuth;
use maud::{Markup, html};
use tracing::debug;

use crate::components::{
    amount_span, banner, copyable_inline, error_card, field_error, submit_button,
};
use crate::error::{FieldErrors, RawForm, UiError, hx_error_trigger};
use crate::format::{abbreviate_middle, format_with_commas};
use crate::layout::{ActiveNav, render_page};
use crate::lightning::{close_drawer_and_toast, load_lightning_shell, render_connect_peer_drawer};
use crate::{
    CHANNEL_FRAGMENT_ROUTE, CLOSE_CHANNEL_ROUTE, DynGatewayApi, LIGHTNING_CHANNELS_VIEW_ROUTE,
    OPEN_CHANNEL_ROUTE, SET_CHANNEL_FEES_ROUTE, icons,
};

#[derive(Default)]
struct OpenChannelFormValues {
    pubkey: String,
    host: String,
    channel_size_sats: String,
    fee_rate_sats_per_vbyte: String,
    base_fee_msat: String,
    parts_per_million: String,
    preset_peer: bool,
    preset_host: bool,
}

#[derive(Default)]
struct SetFeesFormValues {
    funding_outpoint: String,
    base_fee_msat: String,
    parts_per_million: String,
}

#[derive(Default)]
struct CloseChannelFormValues {
    pubkey: String,
    force: bool,
    sats_per_vbyte: String,
    peer_label: String,
}

/// Renders the Lightning -> Channels workspace (`/ui/lightning/channels`).
pub(crate) async fn channels_view_handler<E: Display>(
    State(state): State<UiState<DynGatewayApi<E>>>,
    _auth: UserAuth,
    headers: HeaderMap,
) -> impl IntoResponse {
    debug!(target: LOG_GATEWAY_UI, "Loading Lightning channels workspace");
    let (_, _, ctx) = match load_lightning_shell(
        &state,
        &headers,
        ActiveNav::LightningChannels,
        "Channels",
        LIGHTNING_CHANNELS_VIEW_ROUTE,
    )
    .await
    {
        Ok(loaded) => loaded,
        Err(err_page) => return err_page.into_response(),
    };

    let is_lnd = matches!(state.api.lightning_mode(), LightningMode::Lnd { .. });
    let channels_result = state.api.handle_list_channels_msg().await;

    let content = html! {
        div class="stack" {
            div class="page-header" {
                div {
                    h2 class="page-title" { "Lightning Channels" }
                    p class="page-subtitle" {
                        "Monitor outbound and inbound capacity, open channels, tune routing fees, and close channels."
                    }
                }
                div class="page-actions" {
                    button
                        type="button"
                        class="btn"
                        hx-get=(CHANNEL_FRAGMENT_ROUTE)
                        hx-target="#channels-container"
                        hx-swap="outerHTML"
                    {
                        (icons::refresh())
                        "Refresh"
                    }
                    button
                        type="button"
                        class="btn"
                        data-open-drawer-template="tpl-connect-peer"
                        data-drawer-title="Connect Lightning Peer"
                    {
                        (icons::server())
                        "Connect Peer"
                    }
                    button
                        type="button"
                        class="btn btn--accent"
                        data-open-drawer-template="tpl-open-channel"
                        data-drawer-title="Open New Channel"
                    {
                        (icons::plus())
                        "Open Channel"
                    }
                }
            }

            (channels_fragment_markup(&channels_result, None, is_lnd, false))

            template id="tpl-connect-peer" {
                (render_connect_peer_drawer())
            }
        }
    };

    render_page(&headers, &ctx, content).into_response()
}

/// Refreshes the channels summary and table (`GET /ui/channels/fragment`).
pub(crate) async fn channels_fragment_handler<E: Display>(
    State(state): State<UiState<DynGatewayApi<E>>>,
    _auth: UserAuth,
) -> Html<String> {
    let is_lnd = matches!(state.api.lightning_mode(), LightningMode::Lnd { .. });
    let channels_result = state.api.handle_list_channels_msg().await;
    Html(channels_fragment_markup(&channels_result, None, is_lnd, false).into_string())
}

fn channels_fragment_markup<E: Display>(
    channels_result: &Result<Vec<ChannelInfo>, E>,
    notice: Option<Markup>,
    is_lnd: bool,
    oob: bool,
) -> Markup {
    let has_opening = channels_result
        .as_ref()
        .is_ok_and(|channels| channels.iter().any(|ch| ch.pending_open.is_some()));

    html! {
        div
            id="channels-container"
            class="stack"
            hx-swap-oob=[if oob { Some("outerHTML:#channels-container") } else { None }]
            // Poll only while a channel is opening, so it turns active by itself.
            hx-get=[has_opening.then_some(CHANNEL_FRAGMENT_ROUTE)]
            hx-trigger=[has_opening.then_some("every 5s")]
            hx-swap=[has_opening.then_some("outerHTML")]
        {
            @if let Some(banner_markup) = notice {
                (banner_markup)
            }

            @match channels_result {
                Err(err) => {
                    @let ui_err = UiError::from_gateway_error(
                        "Failed to load Lightning channels",
                        CHANNEL_FRAGMENT_ROUTE,
                        err,
                    );
                    (error_card(&ui_err))
                }
                Ok(channels) => {
                    @let (opening, open): (Vec<&ChannelInfo>, Vec<&ChannelInfo>) =
                        channels.iter().partition(|ch| ch.pending_open.is_some());
                    // Liquidity of opening channels cannot be used yet.
                    @let total_outbound_sats: u64 = open
                        .iter()
                        .fold(0u64, |acc, ch| acc.saturating_add(ch.outbound_liquidity_sats));
                    @let total_inbound_sats: u64 = open
                        .iter()
                        .fold(0u64, |acc, ch| acc.saturating_add(ch.inbound_liquidity_sats));
                    @let active_count = open.iter().filter(|ch| ch.is_active).count();
                    @let total_cap_sats = total_outbound_sats.saturating_add(total_inbound_sats);
                    @let denom = total_cap_sats.max(1) as f64;
                    @let out_pct = (total_outbound_sats as f64 / denom) * 100.0;
                    @let in_pct = (total_inbound_sats as f64 / denom) * 100.0;

                    div class="grid-3" {
                        div class="card" {
                            div class="card-body" {
                                div class="treasury-label" { "Channels" }
                                div class="rail-value num" { (channels.len()) }
                                div class="rail-meta" {
                                    (format!("{active_count} active · {} inactive", open.len().saturating_sub(active_count)))
                                    @if !opening.is_empty() {
                                        (format!(" · {} opening", opening.len()))
                                    }
                                }
                            }
                        }
                        div class="card" {
                            div class="card-body" {
                                div class="rail-head" {
                                    span class="rail-swatch" style="background: var(--rail-lightning);" {}
                                    "Total Outbound"
                                }
                                div class="rail-value" {
                                    (amount_span(total_outbound_sats.saturating_mul(1_000)))
                                }
                                div class="rail-meta" { "Local send capacity" }
                            }
                        }
                        div class="card" {
                            div class="card-body" {
                                div class="rail-head" {
                                    span class="rail-swatch" style="background: var(--rail-inbound);" {}
                                    "Total Inbound"
                                }
                                div class="rail-value" {
                                    (amount_span(total_inbound_sats.saturating_mul(1_000)))
                                }
                                div class="rail-meta" { "Remote receive capacity" }
                            }
                        }
                    }

                    @if 0 < total_cap_sats {
                        div class="card" {
                            div class="card-body" style="padding: 0.9rem 1.25rem;" {
                                div class="row-between" style="font-size: 0.78rem; margin-bottom: 0.45rem;" {
                                    span class="secondary num" {
                                        "Outbound " (format!("{out_pct:.1}%"))
                                    }
                                    span class="secondary num" {
                                        "Inbound " (format!("{in_pct:.1}%"))
                                    }
                                }
                                div class="liquidity-bar" style="margin: 0;" {
                                    @if 0 < total_outbound_sats {
                                        div class="liquidity-seg--lightning" style=(format!("width: {out_pct:.2}%;")) {}
                                    }
                                    @if 0 < total_inbound_sats {
                                        div class="liquidity-seg--inbound" style=(format!("width: {in_pct:.2}%;")) {}
                                    }
                                }
                            }
                        }
                    }

                    @if channels.is_empty() {
                        div class="card" {
                            div class="empty-state" {
                                div class="empty-icon" { (icons::channels()) }
                                p class="empty-title" { "No channels open" }
                                p class="empty-desc" {
                                    "Open a Lightning channel with a peer to provide outbound and inbound liquidity for your connected federations."
                                }
                                button
                                    type="button"
                                    class="btn btn--accent btn--sm"
                                    data-open-drawer-template="tpl-open-channel"
                                    data-drawer-title="Open New Channel"
                                {
                                    (icons::plus())
                                    "Open Channel"
                                }
                            }
                        }
                    } @else {
                        section class="card" {
                            div class="table-wrap" {
                                table class="data-table" {
                                    thead {
                                        tr {
                                            th { "Peer" }
                                            th { "Funding OutPoint" }
                                            th { "Capacity" }
                                            th { "Status" }
                                            th { "Routing Fees" }
                                            th { "Liquidity" }
                                            th style="text-align: right;" { "Actions" }
                                        }
                                    }
                                    tbody {
                                        @for (idx, ch) in opening.iter().chain(&open).enumerate() {
                                            (render_channel_row(idx, ch))
                                        }
                                    }
                                }
                            }
                        }

                        // Per-channel slide-over action drawer templates keyed by unique row index
                        @for (idx, ch) in opening.iter().chain(&open).enumerate() {
                            (render_channel_row_templates(idx, ch, is_lnd))
                        }
                    }
                }
            }

            // Global Open New Channel drawer template
            template id="tpl-open-channel" {
                (render_open_channel_form(
                    &OpenChannelFormValues::default(),
                    &FieldErrors::default(),
                    None,
                    is_lnd,
                ))
            }
        }
    }
}

fn channel_unique_key(idx: usize, ch: &ChannelInfo) -> String {
    match &ch.funding_outpoint {
        Some(op) => {
            let sanitized: String = op
                .to_string()
                .chars()
                .map(|c| if c.is_ascii_alphanumeric() { c } else { '-' })
                .collect();
            format!("{idx}-{sanitized}")
        }
        None => format!("{idx}-{}", ch.remote_pubkey),
    }
}

fn opening_progress(pending: &PendingOpen) -> String {
    match (pending.confirmations, pending.confirmations_required) {
        (Some(confirmations), Some(required)) => {
            format!("{confirmations} of {required} confirmations")
        }
        _ => "Awaiting confirmations".to_owned(),
    }
}

fn render_channel_row(idx: usize, ch: &ChannelInfo) -> Markup {
    let key = channel_unique_key(idx, ch);
    let pk_str = ch.remote_pubkey.to_string();
    let pk_short = abbreviate_middle(&pk_str, 8, 8);
    let peer_title = ch
        .remote_node_alias
        .as_deref()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or(&pk_short);

    let size = ch.channel_size_sats.max(1) as f64;
    let out_pct = ((ch.outbound_liquidity_sats as f64 / size) * 100.0).min(100.0);
    let in_pct = ((ch.inbound_liquidity_sats as f64 / size) * 100.0).min(100.0);

    let open_tpl_id = format!("tpl-ch-open-{key}");
    let fees_tpl_id = format!("tpl-ch-fees-{key}");
    let close_tpl_id = format!("tpl-ch-close-{key}");

    html! {
        tr {
            td {
                div class="list-row-main" {
                    div class="list-row-title" style="font-size: 0.86rem;" {
                        @if let Some(alias) = ch.remote_node_alias.as_deref().filter(|s| !s.trim().is_empty()) {
                            span { (alias) }
                        } @else {
                            span class="muted" { "Unnamed peer" }
                        }
                    }
                    div class="row-gap" style="gap: 0.35rem;" {
                        (copyable_inline(&pk_str, &pk_short))
                        @if let Some(addr) = ch.remote_address.as_deref().filter(|s| !s.trim().is_empty()) {
                            span class="list-row-meta mono" { (addr) }
                        }
                    }
                }
            }
            td {
                @if let Some(op) = &ch.funding_outpoint {
                    @let op_str = op.to_string();
                    (copyable_inline(&op_str, &abbreviate_middle(&op_str, 8, 8)))
                } @else {
                    span class="muted" { "Pending" }
                }
            }
            td class="num" {
                strong { (amount_span(ch.channel_size_sats.saturating_mul(1_000))) }
            }
            td {
                @if let Some(pending) = &ch.pending_open {
                    span class="pill pill--warning" {
                        span class="dot dot--warning" {}
                        "Opening"
                    }
                    div class="list-row-meta" { (opening_progress(pending)) }
                } @else if ch.is_active {
                    span class="pill pill--success" {
                        span class="dot dot--success" {}
                        "Active"
                    }
                } @else {
                    span class="pill" {
                        span class="dot dot--muted" {}
                        "Inactive"
                    }
                }
            }
            td class="num" style="white-space: nowrap;" {
                @if ch.base_fee_msat.is_some() || ch.parts_per_million.is_some() {
                    div {
                        (ch.base_fee_msat.map(format_with_commas).unwrap_or_else(|| "—".to_owned()))
                        " msat"
                    }
                    div class="list-row-meta" {
                        (ch.parts_per_million.map(format_with_commas).unwrap_or_else(|| "—".to_owned()))
                        " ppm"
                    }
                } @else {
                    span class="muted" { "—" }
                }
            }
            td {
                div class="ch-liquidity" {
                    div class="ch-liquidity-bar" {
                        @if 0 < ch.outbound_liquidity_sats {
                            div class="liquidity-seg--lightning" style=(format!("width: {out_pct:.2}%;")) title="Outbound" {}
                        }
                        @if 0 < ch.inbound_liquidity_sats {
                            div class="liquidity-seg--inbound" style=(format!("width: {in_pct:.2}%;")) title="Inbound" {}
                        }
                    }
                    div class="ch-liquidity-meta" {
                        span class="num" {
                            span class="rail-swatch" style="display:inline-block;background:var(--rail-lightning);margin-right:4px;" {}
                            (amount_span(ch.outbound_liquidity_sats.saturating_mul(1_000)))
                        }
                        span class="num" {
                            span class="rail-swatch" style="display:inline-block;background:var(--rail-inbound);margin-right:4px;" {}
                            (amount_span(ch.inbound_liquidity_sats.saturating_mul(1_000)))
                        }
                    }
                }
            }
            td style="text-align: right; white-space: nowrap;" {
                div class="row-gap" style="justify-content: flex-end; gap: 0.35rem;" {
                    button
                        type="button"
                        class="btn btn--sm"
                        title=(format!("Open another channel with {peer_title}"))
                        data-open-drawer-template=(open_tpl_id)
                        data-drawer-title=(format!("Open Channel — {peer_title}"))
                    {
                        (icons::plus())
                        "Open"
                    }
                    @if ch.funding_outpoint.is_some() && ch.pending_open.is_none() {
                        button
                            type="button"
                            class="btn btn--sm"
                            title="Edit channel routing fees"
                            data-open-drawer-template=(fees_tpl_id)
                            data-drawer-title=(format!("Routing Fees — {peer_title}"))
                        {
                            "Fees"
                        }
                    }
                    @if ch.pending_open.is_none() {
                        button
                            type="button"
                            class="btn btn--sm btn--danger-outline"
                            title=(format!("Close channels with {peer_title}"))
                            data-open-drawer-template=(close_tpl_id)
                            data-drawer-title=(format!("Close Channels — {peer_title}"))
                        {
                            "Close"
                        }
                    }
                }
            }
        }
    }
}

fn render_channel_row_templates(idx: usize, ch: &ChannelInfo, is_lnd: bool) -> Markup {
    let key = channel_unique_key(idx, ch);
    let pk_str = ch.remote_pubkey.to_string();
    let pk_short = abbreviate_middle(&pk_str, 8, 8);
    let peer_label = ch
        .remote_node_alias
        .clone()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| pk_short.clone());

    let open_values = OpenChannelFormValues {
        pubkey: pk_str.clone(),
        host: ch.remote_address.clone().unwrap_or_default(),
        preset_peer: true,
        preset_host: ch
            .remote_address
            .as_deref()
            .is_some_and(|s| !s.trim().is_empty()),
        ..Default::default()
    };

    let close_values = CloseChannelFormValues {
        pubkey: pk_str,
        force: false,
        sats_per_vbyte: String::new(),
        peer_label,
    };

    html! {
        template id=(format!("tpl-ch-open-{key}")) {
            (render_open_channel_form(&open_values, &FieldErrors::default(), None, is_lnd))
        }

        @if let Some(op) = ch.funding_outpoint {
            @let fee_values = SetFeesFormValues {
                funding_outpoint: op.to_string(),
                base_fee_msat: ch.base_fee_msat.unwrap_or(0).to_string(),
                parts_per_million: ch.parts_per_million.unwrap_or(0).to_string(),
            };
            template id=(format!("tpl-ch-fees-{key}")) {
                (render_set_fees_form(&fee_values, &FieldErrors::default(), None))
            }
        }

        template id=(format!("tpl-ch-close-{key}")) {
            (render_close_channel_form(&close_values, &FieldErrors::default(), None, is_lnd, &key))
        }
    }
}

fn render_open_channel_form(
    values: &OpenChannelFormValues,
    field_errors: &FieldErrors,
    top_error: Option<&UiError>,
    is_lnd: bool,
) -> Markup {
    html! {
        div id="drawer-channel-form-wrap" class="stack" {
            @if let Some(err) = top_error {
                (error_card(err))
            }

            form
                class="form-stack"
                hx-post=(OPEN_CHANNEL_ROUTE)
                hx-target="#drawer-channel-form-wrap"
                hx-swap="outerHTML"
                hx-disabled-elt="find button[type='submit']"
                novalidate
            {
                input type="hidden" name="push_amount_sats" value="0";
                input type="hidden" name="preset_peer" value=(if values.preset_peer { "true" } else { "false" });
                input type="hidden" name="preset_host" value=(if values.preset_host { "true" } else { "false" });

                @if values.preset_peer {
                    input type="hidden" name="pubkey" value=(values.pubkey);
                    div class="field" {
                        span class="field-label" { "Remote Peer Public Key" }
                        div class="code-block" { (&values.pubkey) }
                        (field_error(field_errors, "pubkey"))
                    }
                } @else {
                    div class=(if field_errors.get("pubkey").is_some() { "field field--invalid" } else { "field" }) {
                        label class="field-label" for="open-ch-pubkey" { "Remote Node Public Key" }
                        input
                            type="text"
                            class="input mono"
                            id="open-ch-pubkey"
                            name="pubkey"
                            value=(values.pubkey)
                            placeholder="03abcd..."
                            required;
                        (field_error(field_errors, "pubkey"))
                    }
                }

                @if values.preset_host {
                    input type="hidden" name="host" value=(values.host);
                    div class="field" {
                        span class="field-label" { "Peer Host" }
                        div class="code-block" { (&values.host) }
                        (field_error(field_errors, "host"))
                    }
                } @else {
                    div class=(if field_errors.get("host").is_some() { "field field--invalid" } else { "field" }) {
                        label class="field-label" for="open-ch-host" { "Peer Host" }
                        input
                            type="text"
                            class="input mono"
                            id="open-ch-host"
                            name="host"
                            value=(values.host)
                            placeholder="1.2.3.4:9735"
                            required;
                        (field_error(field_errors, "host"))
                    }
                }

                div class=(if field_errors.get("channel_size_sats").is_some() { "field field--invalid" } else { "field" }) {
                    label class="field-label" for="open-ch-size" { "Channel Size (sats)" }
                    input
                        type="number"
                        class="input num"
                        id="open-ch-size"
                        name="channel_size_sats"
                        value=(values.channel_size_sats)
                        min="1"
                        placeholder="1000000"
                        required;
                    (field_error(field_errors, "channel_size_sats"))
                }

                @if is_lnd {
                    div class=(if field_errors.get("fee_rate_sats_per_vbyte").is_some() { "field field--invalid" } else { "field" }) {
                        label class="field-label" for="open-ch-feerate" {
                            "Funding Tx Feerate (sat/vB)"
                            span class="muted" style="font-weight: 400;" { "(optional)" }
                        }
                        input
                            type="number"
                            class="input num"
                            id="open-ch-feerate"
                            name="fee_rate_sats_per_vbyte"
                            value=(values.fee_rate_sats_per_vbyte)
                            min="1"
                            placeholder="Leave blank for LND default";
                        (field_error(field_errors, "fee_rate_sats_per_vbyte"))
                    }
                }

                div class="grid-2" {
                    div class=(if field_errors.get("base_fee_msat").is_some() { "field field--invalid" } else { "field" }) {
                        label class="field-label" for="open-ch-base-fee" {
                            "Base Fee (msat)"
                            span class="muted" style="font-weight: 400;" { "(optional)" }
                        }
                        input
                            type="number"
                            class="input num"
                            id="open-ch-base-fee"
                            name="base_fee_msat"
                            value=(values.base_fee_msat)
                            min="0"
                            placeholder="Node default";
                        (field_error(field_errors, "base_fee_msat"))
                    }

                    div class=(if field_errors.get("parts_per_million").is_some() { "field field--invalid" } else { "field" }) {
                        label class="field-label" for="open-ch-ppm" {
                            "Fee Rate (ppm)"
                            span class="muted" style="font-weight: 400;" { "(optional)" }
                        }
                        input
                            type="number"
                            class="input num"
                            id="open-ch-ppm"
                            name="parts_per_million"
                            value=(values.parts_per_million)
                            min="0"
                            placeholder="Node default";
                        (field_error(field_errors, "parts_per_million"))
                    }
                }

                div class="row-gap" style="justify-content: flex-end; margin-top: 0.35rem;" {
                    button type="button" class="btn" data-drawer-close="true" { "Cancel" }
                    (submit_button("Confirm Open Channel", "btn--accent"))
                }
            }
        }
    }
}

fn render_set_fees_form(
    values: &SetFeesFormValues,
    field_errors: &FieldErrors,
    top_error: Option<&UiError>,
) -> Markup {
    html! {
        div id="drawer-channel-form-wrap" class="stack" {
            @if let Some(err) = top_error {
                (error_card(err))
            }

            div class="field" {
                span class="field-label" { "Channel Funding OutPoint" }
                div class="code-block" { (&values.funding_outpoint) }
            }

            form
                class="form-stack"
                hx-post=(SET_CHANNEL_FEES_ROUTE)
                hx-target="#drawer-channel-form-wrap"
                hx-swap="outerHTML"
                hx-disabled-elt="find button[type='submit']"
                novalidate
            {
                input type="hidden" name="funding_outpoint" value=(values.funding_outpoint);

                div class=(if field_errors.get("base_fee_msat").is_some() { "field field--invalid" } else { "field" }) {
                    label class="field-label" for="edit-ch-base-fee" { "Base Fee (msat)" }
                    input
                        type="number"
                        class="input num"
                        id="edit-ch-base-fee"
                        name="base_fee_msat"
                        value=(values.base_fee_msat)
                        min="0"
                        required;
                    (field_error(field_errors, "base_fee_msat"))
                }

                div class=(if field_errors.get("parts_per_million").is_some() { "field field--invalid" } else { "field" }) {
                    label class="field-label" for="edit-ch-ppm" { "Fee Rate (ppm)" }
                    input
                        type="number"
                        class="input num"
                        id="edit-ch-ppm"
                        name="parts_per_million"
                        value=(values.parts_per_million)
                        min="0"
                        required;
                    (field_error(field_errors, "parts_per_million"))
                }

                div class="row-gap" style="justify-content: flex-end; margin-top: 0.35rem;" {
                    button type="button" class="btn" data-drawer-close="true" { "Cancel" }
                    (submit_button("Save Routing Fees", "btn--accent"))
                }
            }
        }
    }
}

fn render_close_channel_form(
    values: &CloseChannelFormValues,
    field_errors: &FieldErrors,
    top_error: Option<&UiError>,
    is_lnd: bool,
    unique_key: &str,
) -> Markup {
    let force_id = format!("close-force-{unique_key}");
    let feerate_id = format!("close-feerate-{unique_key}");

    html! {
        div id="drawer-channel-form-wrap" class="stack" {
            @if let Some(err) = top_error {
                (error_card(err))
            }

            (banner(
                "warning",
                Some("Closes all channels with this peer"),
                "Closing targets every open channel shared with this peer public key. Prefer cooperative close unless the peer is permanently offline.",
            ))

            div class="field" {
                span class="field-label" { "Remote Peer" }
                div class="code-block" { (&values.pubkey) }
                (field_error(field_errors, "pubkey"))
            }

            form
                class="form-stack"
                hx-post=(CLOSE_CHANNEL_ROUTE)
                hx-target="#drawer-channel-form-wrap"
                hx-swap="outerHTML"
                hx-disabled-elt="find button[type='submit']"
                novalidate
            {
                input type="hidden" name="pubkey" value=(values.pubkey);
                input type="hidden" name="peer_label" value=(values.peer_label);
                input type="hidden" name="unique_key" value=(unique_key);

                label class="check-row" for=(force_id) {
                    input
                        type="checkbox"
                        id=(force_id)
                        name="force"
                        value="true"
                        checked[values.force]
                        data-disable-target=[if is_lnd { Some(feerate_id.as_str()) } else { None }];
                    div {
                        div style="font-weight: 600;" { "Force Close" }
                        div class="field-hint" {
                            "Unilaterally broadcasts the latest commitment transaction. Funds may be timelocked before spending."
                        }
                    }
                }

                @if is_lnd {
                    div class=(if field_errors.get("sats_per_vbyte").is_some() { "field field--invalid" } else { "field" }) {
                        label class="field-label" for=(feerate_id) { "Closing Fee Rate (sat/vB)" }
                        input
                            type="number"
                            class="input num"
                            id=(feerate_id)
                            name="sats_per_vbyte"
                            value=(values.sats_per_vbyte)
                            min="1"
                            step="1"
                            disabled[values.force]
                            placeholder="e.g. 5";
                        span class="field-hint" {
                            "Required by LND for cooperative channel close; ignored when Force Close is selected."
                        }
                        (field_error(field_errors, "sats_per_vbyte"))
                    }
                } @else {
                    p class="field-hint" style="margin: 0;" {
                        "Internal LDK automatically estimates closing transaction fees."
                    }
                }

                div class="row-gap" style="justify-content: flex-end; margin-top: 0.35rem;" {
                    button type="button" class="btn" data-drawer-close="true" { "Cancel" }
                    (submit_button("Confirm Close", "btn--danger"))
                }
            }
        }
    }
}

fn parse_optional_u64(
    form: &RawForm,
    field: &str,
    label: &str,
    min_value: u64,
    errors: &mut FieldErrors,
) -> Option<u64> {
    let raw = form.get(field);
    if raw.is_empty() {
        return None;
    }
    match raw.parse::<u64>() {
        Ok(val) if val < min_value => {
            errors.insert(field, format!("{label} must be at least {min_value}."));
            None
        }
        Ok(val) => Some(val),
        Err(_) => {
            errors.insert(field, format!("{label} must be a non-negative integer."));
            None
        }
    }
}

/// Opens a new Lightning channel (`POST /ui/channels/open`).
pub(crate) async fn open_channel_handler<E: Display>(
    State(state): State<UiState<DynGatewayApi<E>>>,
    _auth: UserAuth,
    form: RawForm,
) -> impl IntoResponse {
    let is_lnd = matches!(state.api.lightning_mode(), LightningMode::Lnd { .. });
    let values = OpenChannelFormValues {
        pubkey: form.get("pubkey").to_owned(),
        host: form.get("host").to_owned(),
        channel_size_sats: form.get("channel_size_sats").to_owned(),
        fee_rate_sats_per_vbyte: form.get("fee_rate_sats_per_vbyte").to_owned(),
        base_fee_msat: form.get("base_fee_msat").to_owned(),
        parts_per_million: form.get("parts_per_million").to_owned(),
        preset_peer: form.get_bool("preset_peer"),
        preset_host: form.get_bool("preset_host"),
    };

    let mut field_errors = FieldErrors::default();

    let pubkey = if values.pubkey.is_empty() {
        field_errors.insert("pubkey", "Remote node public key is required.");
        None
    } else {
        match PublicKey::from_str(&values.pubkey) {
            Ok(pk) => Some(pk),
            Err(err) => {
                field_errors.insert("pubkey", format!("Invalid secp256k1 public key: {err}"));
                None
            }
        }
    };

    if values.host.is_empty() {
        field_errors.insert("host", "Peer host (e.g. 1.2.3.4:9735) is required.");
    }

    let channel_size_sats = if values.channel_size_sats.is_empty() {
        field_errors.insert("channel_size_sats", "Channel size in sats is required.");
        None
    } else {
        match values.channel_size_sats.parse::<u64>() {
            Ok(0) => {
                field_errors.insert(
                    "channel_size_sats",
                    "Channel size must be greater than 0 sats.",
                );
                None
            }
            Ok(sats) => Some(sats),
            Err(_) => {
                field_errors.insert(
                    "channel_size_sats",
                    "Channel size must be a whole number of sats.",
                );
                None
            }
        }
    };

    let push_amount_sats = parse_optional_u64(
        &form,
        "push_amount_sats",
        "Push amount",
        0,
        &mut field_errors,
    )
    .unwrap_or(0);

    let fee_rate_sats_per_vbyte = if is_lnd {
        parse_optional_u64(
            &form,
            "fee_rate_sats_per_vbyte",
            "Funding feerate",
            1,
            &mut field_errors,
        )
    } else {
        None
    };

    let base_fee_msat =
        parse_optional_u64(&form, "base_fee_msat", "Base fee", 0, &mut field_errors);
    let parts_per_million = parse_optional_u64(
        &form,
        "parts_per_million",
        "Fee rate (ppm)",
        0,
        &mut field_errors,
    );

    if !field_errors.is_empty() {
        let ui_err = UiError::validation(
            "Invalid channel parameters",
            OPEN_CHANNEL_ROUTE,
            "Please correct the highlighted channel parameters below.",
        );
        let trigger = hx_error_trigger(&ui_err);
        let markup = render_open_channel_form(&values, &field_errors, Some(&ui_err), is_lnd);
        return ([("HX-Trigger", trigger)], Html(markup.into_string())).into_response();
    }

    let payload = OpenChannelRequest {
        pubkey: pubkey.expect("validated above"),
        host: values.host.clone(),
        channel_size_sats: channel_size_sats.expect("validated above"),
        push_amount_sats,
        fee_rate_sats_per_vbyte,
        base_fee_msat,
        parts_per_million,
    };

    match state.api.handle_open_channel_msg(payload).await {
        Ok(txid) => {
            let txid_str = txid.to_string();
            let channels_result = state.api.handle_list_channels_msg().await;
            let notice = html! {
                div class="receipt-card" role="status" {
                    div class="row-between" {
                        strong { "Channel open initiated" }
                        button
                            type="button"
                            class="btn btn--sm"
                            data-copy=(txid_str)
                            data-copy-label="true"
                        {
                            (icons::copy())
                            "Copy TxID"
                        }
                    }
                    div class="code-block" { (txid_str) }
                }
            };
            let trigger = close_drawer_and_toast(
                "success",
                "Channel open initiated",
                &format!("Funding TxID: {}", abbreviate_middle(&txid_str, 10, 10)),
            );
            let oob_channels =
                channels_fragment_markup(&channels_result, Some(notice), is_lnd, true);
            let body = html! {
                (oob_channels)
                (banner("success", Some("Channel open initiated"), &format!("Funding TxID: {txid_str}")))
            };
            (trigger, Html(body.into_string())).into_response()
        }
        Err(err) => {
            let ui_err =
                UiError::from_gateway_error("Failed to open channel", OPEN_CHANNEL_ROUTE, err);
            let trigger = hx_error_trigger(&ui_err);
            let markup =
                render_open_channel_form(&values, &FieldErrors::default(), Some(&ui_err), is_lnd);
            ([("HX-Trigger", trigger)], Html(markup.into_string())).into_response()
        }
    }
}

/// Updates advertised routing fees for a specific channel (`POST
/// /ui/channels/fees`).
pub(crate) async fn set_channel_fees_handler<E: Display>(
    State(state): State<UiState<DynGatewayApi<E>>>,
    _auth: UserAuth,
    form: RawForm,
) -> impl IntoResponse {
    let is_lnd = matches!(state.api.lightning_mode(), LightningMode::Lnd { .. });
    let values = SetFeesFormValues {
        funding_outpoint: form.get("funding_outpoint").to_owned(),
        base_fee_msat: form.get("base_fee_msat").to_owned(),
        parts_per_million: form.get("parts_per_million").to_owned(),
    };

    let mut field_errors = FieldErrors::default();

    let funding_outpoint = match OutPoint::from_str(&values.funding_outpoint) {
        Ok(op) => Some(op),
        Err(err) => {
            field_errors.insert(
                "funding_outpoint",
                format!("Invalid funding outpoint: {err}"),
            );
            None
        }
    };

    let base_fee_msat = if values.base_fee_msat.is_empty() {
        field_errors.insert("base_fee_msat", "Base fee (msat) is required.");
        None
    } else {
        match values.base_fee_msat.parse::<u64>() {
            Ok(v) => Some(v),
            Err(_) => {
                field_errors.insert("base_fee_msat", "Base fee must be a non-negative integer.");
                None
            }
        }
    };

    let parts_per_million = if values.parts_per_million.is_empty() {
        field_errors.insert("parts_per_million", "Fee rate (ppm) is required.");
        None
    } else {
        match values.parts_per_million.parse::<u64>() {
            Ok(v) => Some(v),
            Err(_) => {
                field_errors.insert(
                    "parts_per_million",
                    "Fee rate must be a non-negative integer.",
                );
                None
            }
        }
    };

    if !field_errors.is_empty() {
        let ui_err = UiError::validation(
            "Invalid channel fee settings",
            SET_CHANNEL_FEES_ROUTE,
            "Please fix the highlighted routing fee values below.",
        );
        let trigger = hx_error_trigger(&ui_err);
        let markup = render_set_fees_form(&values, &field_errors, Some(&ui_err));
        return ([("HX-Trigger", trigger)], Html(markup.into_string())).into_response();
    }

    let outpoint = funding_outpoint.expect("validated above");
    let payload = SetChannelFeesRequest {
        funding_outpoint: outpoint,
        base_fee_msat: base_fee_msat.expect("validated above"),
        parts_per_million: parts_per_million.expect("validated above"),
    };

    match state.api.handle_set_channel_fees_msg(payload).await {
        Ok(()) => {
            let channels_result = state.api.handle_list_channels_msg().await;
            let msg = format!("Updated routing fees on channel {outpoint}.");
            let notice = banner("success", Some("Routing fees updated"), &msg);
            let trigger = close_drawer_and_toast("success", "Routing fees updated", &msg);
            let oob_channels =
                channels_fragment_markup(&channels_result, Some(notice), is_lnd, true);
            let body = html! {
                (oob_channels)
                (banner("success", Some("Routing fees updated"), &msg))
            };
            (trigger, Html(body.into_string())).into_response()
        }
        Err(err) => {
            let ui_err = UiError::from_gateway_error(
                "Failed to update channel routing fees",
                SET_CHANNEL_FEES_ROUTE,
                err,
            );
            let trigger = hx_error_trigger(&ui_err);
            let markup = render_set_fees_form(&values, &FieldErrors::default(), Some(&ui_err));
            ([("HX-Trigger", trigger)], Html(markup.into_string())).into_response()
        }
    }
}

/// Closes channels with a peer (`POST /ui/channels/close`).
pub(crate) async fn close_channel_handler<E: Display>(
    State(state): State<UiState<DynGatewayApi<E>>>,
    _auth: UserAuth,
    form: RawForm,
) -> impl IntoResponse {
    let is_lnd = matches!(state.api.lightning_mode(), LightningMode::Lnd { .. });
    let unique_key = form.get_non_empty("unique_key").unwrap_or("drawer");
    let values = CloseChannelFormValues {
        pubkey: form.get("pubkey").to_owned(),
        force: form.get_bool("force"),
        sats_per_vbyte: form.get("sats_per_vbyte").to_owned(),
        peer_label: form.get("peer_label").to_owned(),
    };

    let mut field_errors = FieldErrors::default();

    let pubkey = match PublicKey::from_str(&values.pubkey) {
        Ok(pk) => Some(pk),
        Err(err) => {
            field_errors.insert("pubkey", format!("Invalid peer public key: {err}"));
            None
        }
    };

    let sats_per_vbyte = if is_lnd && !values.force {
        if values.sats_per_vbyte.is_empty() {
            field_errors.insert(
                "sats_per_vbyte",
                "Closing fee rate (sat/vB) is required by LND for cooperative close.",
            );
            None
        } else {
            match values.sats_per_vbyte.parse::<u64>() {
                Ok(0) => {
                    field_errors.insert("sats_per_vbyte", "Fee rate must be at least 1 sat/vB.");
                    None
                }
                Ok(rate) => Some(rate),
                Err(_) => {
                    field_errors.insert(
                        "sats_per_vbyte",
                        "Fee rate must be a positive integer (sat/vB).",
                    );
                    None
                }
            }
        }
    } else {
        None
    };

    if !field_errors.is_empty() {
        let ui_err = UiError::validation(
            "Invalid channel close parameters",
            CLOSE_CHANNEL_ROUTE,
            "Please check the highlighted close parameters below.",
        );
        let trigger = hx_error_trigger(&ui_err);
        let markup =
            render_close_channel_form(&values, &field_errors, Some(&ui_err), is_lnd, unique_key);
        return ([("HX-Trigger", trigger)], Html(markup.into_string())).into_response();
    }

    let payload = CloseChannelsWithPeerRequest {
        pubkey: pubkey.expect("validated above"),
        force: values.force,
        sats_per_vbyte,
    };

    match state.api.handle_close_channels_with_peer_msg(payload).await {
        Ok(resp) => {
            let channels_result = state.api.handle_list_channels_msg().await;
            let close_kind = if values.force { "force-close" } else { "close" };
            let msg = format!(
                "Initiated {close_kind} for {} channel(s).",
                resp.num_channels_closed
            );
            let notice = banner("success", Some("Channel close initiated"), &msg);
            let trigger = close_drawer_and_toast("success", "Channel close initiated", &msg);
            let oob_channels =
                channels_fragment_markup(&channels_result, Some(notice), is_lnd, true);
            let body = html! {
                (oob_channels)
                (banner("success", Some("Channel close initiated"), &msg))
            };
            (trigger, Html(body.into_string())).into_response()
        }
        Err(err) => {
            let ui_err =
                UiError::from_gateway_error("Failed to close channel", CLOSE_CHANNEL_ROUTE, err);
            let trigger = hx_error_trigger(&ui_err);
            let markup = render_close_channel_form(
                &values,
                &FieldErrors::default(),
                Some(&ui_err),
                is_lnd,
                unique_key,
            );
            ([("HX-Trigger", trigger)], Html(markup.into_string())).into_response()
        }
    }
}
