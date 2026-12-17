pub(crate) mod details;
pub(crate) mod ecash;
pub(crate) mod fees;
pub(crate) mod wallet;

use std::collections::BTreeMap;
use std::fmt::Display;
use std::str::FromStr as _;

use axum::Json;
use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, header};
use axum::response::{Html, IntoResponse, Redirect};
use fedimint_core::config::FederationId;
use fedimint_core::invite_code::InviteCode;
use fedimint_core::{Amount, PeerId, TieredCounts};
use fedimint_gateway_common::{
    ConnectFedPayload, FederationInfo, LeaveFedPayload, PaymentLogPayload, PaymentLogResponse,
};
use fedimint_ui_common::UiState;
use fedimint_ui_common::auth::UserAuth;
use maud::{Markup, html};
use serde::{Deserialize, Serialize};

use crate::activity::{EventSelection, render_event_badge, summarize_event_payload};
use crate::components::{amount_span, banner, error_card, field_error, submit_button};
use crate::error::{FieldErrors, RawForm, UiError, hx_error_trigger, hx_toast_trigger};
use crate::format::{abbreviate_middle, format_relative_time, format_utc_timestamp_usecs};
use crate::layout::{ActiveNav, ShellContext, render_page};
use crate::{
    ACTIVITY_VIEW_ROUTE, CONNECT_FEDERATION_ROUTE, DynGatewayApi, EXPORT_INVITE_CODES_ROUTE,
    FEDERATION_ACTIVITY_FRAGMENT_ROUTE, FEDERATIONS_VIEW_ROUTE, icons,
};

#[derive(Default, Deserialize)]
pub(crate) struct FederationsQuery {
    pub(crate) left: Option<String>,
}

#[derive(Default, Deserialize)]
pub(crate) struct FederationDetailQuery {
    pub(crate) joined: Option<String>,
}

#[derive(Serialize)]
struct ConnectFedJsonResponse {
    status: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    federation_info: Option<FederationInfo>,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<String>,
}

/// Renders the Federations directory workspace (`/ui/federations`).
pub(crate) async fn federations_view_handler<E>(
    State(state): State<UiState<DynGatewayApi<E>>>,
    _auth: UserAuth,
    headers: HeaderMap,
    Query(query): Query<FederationsQuery>,
) -> impl IntoResponse
where
    E: Display,
{
    let version = state.api.gatewayd_version();
    let gateway_info = match state.api.handle_get_info().await {
        Ok(info) => info,
        Err(err) => {
            let ui_err = UiError::from_gateway_error(
                "Failed to load federations",
                FEDERATIONS_VIEW_ROUTE,
                err,
            );
            let ctx = ShellContext::fallback(ActiveNav::Federations, "Federations", version);
            return render_page(&headers, &ctx, error_card(&ui_err)).into_response();
        }
    };

    let (_, network) = state.api.get_chain_source().await;
    let ctx = ShellContext::from_info(
        ActiveNav::Federations,
        "Federations",
        version,
        Some(network),
        &gateway_info,
    );

    let total_ecash_msats: u64 = gateway_info
        .federations
        .iter()
        .fold(0u64, |acc, fed| acc.saturating_add(fed.balance_msat.msats));
    let is_running = gateway_info.gateway_state == "Running";

    let content = html! {
        div class="stack" {
            @if let Some(left_name) = query.left.as_deref().filter(|s| !s.trim().is_empty()) {
                div class="banner banner--success" role="status" {
                    span class="banner-icon" { (icons::check_circle()) }
                    div class="banner-body" {
                        div class="banner-title" { "Left " (left_name) }
                        div {
                            "Federation removed. "
                            a href=(EXPORT_INVITE_CODES_ROUTE) style="text-decoration: underline; font-weight: 600;" {
                                "Export your updated invite codes backup"
                            }
                            "."
                        }
                    }
                }
            }

            div class="page-header" {
                div {
                    h2 class="page-title" { "Federations" }
                    p class="page-subtitle" {
                        "Manage connected Fedimint federations, fee policies, peg-in/out liquidity, and ecash."
                    }
                }
                div class="page-actions" {
                    button
                        type="button"
                        class="btn btn--accent"
                        data-open-drawer-template="tpl-connect-federation"
                        data-drawer-title="Connect a New Federation"
                    {
                        (icons::plus())
                        "Connect Federation"
                    }
                    @if is_running {
                        button
                            type="button"
                            class="btn"
                            data-open-drawer-template="tpl-batch-recover"
                            data-drawer-title="Recover Federations from Backup"
                        {
                            (icons::upload())
                            "Recover from File"
                        }
                    } @else {
                        button
                            type="button"
                            class="btn"
                            disabled
                            title="Gateway must be in Running state to import and recover federations"
                        {
                            (icons::upload())
                            "Recover from File"
                        }
                    }
                    a href=(EXPORT_INVITE_CODES_ROUTE) class="btn" {
                        (icons::download())
                        "Export Invite Codes"
                    }
                }
            }

            div class="grid-3" {
                div class="card" {
                    div class="card-body" {
                        div class="treasury-label" { "Connected Federations" }
                        div class="rail-value num" { (gateway_info.federations.len()) }
                        div class="rail-meta" {
                            @let disabled_count = gateway_info.federations.iter().filter(|f| !f.config.receive_enabled()).count();
                            @if 0 < disabled_count {
                                (format!("{disabled_count} with receives disabled"))
                            } @else {
                                "All accepting incoming receives"
                            }
                        }
                    }
                }
                div class="card" {
                    div class="card-body" {
                        div class="treasury-label" { "Total Ecash Liquidity" }
                        div class="rail-value" { (amount_span(total_ecash_msats)) }
                        div class="rail-meta" { "Combined balance across federations" }
                    }
                }
                div class="card" {
                    div class="card-body" {
                        div class="treasury-label" { "Gateway Status" }
                        div class="rail-value" { (&gateway_info.gateway_state) }
                        div class="rail-meta" {
                            @if is_running {
                                "Ready to join or recover federations"
                            } @else {
                                "Wait for Running state to batch-recover"
                            }
                        }
                    }
                }
            }

            @if gateway_info.federations.is_empty() {
                div class="card" {
                    div class="empty-state" {
                        div class="empty-icon" { (icons::layers()) }
                        p class="empty-title" { "No federations connected yet" }
                        p class="empty-desc" {
                            "Paste a federation invite code to join, or upload a gateway-invite-codes.json backup to recover previously joined federations."
                        }
                        div class="row-gap" {
                            button
                                type="button"
                                class="btn btn--accent"
                                data-open-drawer-template="tpl-connect-federation"
                                data-drawer-title="Connect a New Federation"
                            {
                                (icons::plus())
                                "Connect Federation"
                            }
                            @if is_running {
                                button
                                    type="button"
                                    class="btn"
                                    data-open-drawer-template="tpl-batch-recover"
                                    data-drawer-title="Recover Federations from Backup"
                                {
                                    (icons::upload())
                                    "Recover from File"
                                }
                            }
                        }
                    }
                }
            } @else {
                div class="grid-2" {
                    @for fed in &gateway_info.federations {
                        (render_federation_summary_card(fed))
                    }
                }
            }

            (render_connect_drawer_template())
            (render_batch_recover_drawer_template())
        }
    };

    render_page(&headers, &ctx, content).into_response()
}

fn render_federation_summary_card(fed: &FederationInfo) -> Markup {
    let name = fed
        .federation_name
        .clone()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| "Unnamed Federation".to_owned());
    let fed_id_str = fed.federation_id.to_string();
    let href = format!("/ui/federations/{fed_id_str}");
    let last_backup = fed
        .last_backup_time
        .map(format_relative_time)
        .unwrap_or_else(|| "Never".to_owned());

    html! {
        div class="fed-card" {
            div class="row-between" {
                div class="list-row-main" {
                    div class="list-row-title" {
                        a
                            href=(href)
                            hx-get=(href)
                            hx-target="#app-main"
                            hx-swap="innerHTML show:window:top"
                            hx-push-url="true"
                        {
                            (name)
                        }
                        @if fed.config.receive_enabled() {
                            span class="pill pill--success" {
                                span class="dot dot--success" {}
                                "Receives ON"
                            }
                        } @else {
                            span class="pill pill--danger" {
                                span class="dot dot--danger" {}
                                "Receives disabled"
                            }
                        }
                    }
                    div class="list-row-meta mono" {
                        (abbreviate_middle(&fed_id_str, 10, 8))
                    }
                }

                a
                    href=(href)
                    class="btn btn--sm"
                    hx-get=(href)
                    hx-target="#app-main"
                    hx-swap="innerHTML show:window:top"
                    hx-push-url="true"
                {
                    "Open"
                    (icons::chevron_right())
                }
            }

            div class="row-between" {
                div {
                    div class="treasury-label" { "Ecash Balance" }
                    div class="rail-value" {
                        (amount_span(fed.balance_msat.msats))
                        @if fed.balance_msat == Amount::ZERO {
                            " "
                            span class="pill pill--warning" { "Empty" }
                        }
                    }
                }
                div style="text-align: right;" {
                    div class="treasury-label" { "Last Backup" }
                    div class="rail-meta" style="margin-top: 0.35rem;" { (last_backup) }
                }
            }

            hr class="divider";

            div class="row-between" style="font-size: 0.78rem;" {
                span class="secondary num" {
                    "LN Fee: " (fed.config.lightning_fee.base.msats) " msat + " (fed.config.lightning_fee.parts_per_million) " ppm"
                }
                span class="secondary num" {
                    "Tx Fee: " (fed.config.transaction_fee.base.msats) " msat + " (fed.config.transaction_fee.parts_per_million) " ppm"
                }
            }
        }
    }
}

fn render_connect_form(
    invite_code: &str,
    recover: bool,
    field_errors: &FieldErrors,
    top_error: Option<&UiError>,
) -> Markup {
    html! {
        div id="connect-fed-form-wrap" class="stack" {
            @if let Some(err) = top_error {
                (error_card(err))
            }

            form
                class="form-stack"
                hx-post=(CONNECT_FEDERATION_ROUTE)
                hx-target="#connect-fed-form-wrap"
                hx-swap="outerHTML"
                hx-disabled-elt="find button[type='submit']"
            {
                div class=(if field_errors.get("invite_code").is_some() { "field field--invalid" } else { "field" }) {
                    label class="field-label" for="connect-invite-code" { "Federation Invite Code" }
                    textarea
                        class="textarea mono"
                        id="connect-invite-code"
                        name="invite_code"
                        rows="3"
                        placeholder="fed11qgq..."
                        required
                    { (invite_code) }
                    span class="field-hint" {
                        "Paste an invite code from any guardian in the federation."
                    }
                    (field_error(field_errors, "invite_code"))
                }

                label class="check-row" for="connect-recover-checkbox" {
                    input
                        type="checkbox"
                        id="connect-recover-checkbox"
                        name="recover"
                        value="true"
                        checked[recover];
                    div {
                        div style="font-weight: 600; font-size: 0.86rem;" { "Recover existing ecash state" }
                        div class="field-hint" {
                            "Check this if this gateway mnemonic was previously connected to this federation. Recovery may take a few minutes."
                        }
                    }
                }

                div class="row-between" {
                    button type="button" class="btn" data-drawer-close="true" { "Cancel" }
                    (submit_button("Connect Federation", "btn--accent"))
                }
            }
        }
    }
}

fn render_connect_drawer_template() -> Markup {
    html! {
        template id="tpl-connect-federation" {
            (render_connect_form("", false, &FieldErrors::default(), None))
        }
    }
}

fn render_batch_recover_drawer_template() -> Markup {
    html! {
        template id="tpl-batch-recover" {
            div id="batch-recovery-root" class="stack" {
                div id="batch-recovery-error" class="err-card" role="alert" hidden {}

                div id="batch-step-select" class="stack" {
                    (banner(
                        "warning",
                        Some("Recovery takes time per federation"),
                        "Keep this tab open until recovery finishes. The drawer stays locked while federations are actively recovering.",
                    ))

                    div class="field" {
                        label class="field-label" for="invite-codes-file" {
                            "Invite Codes Backup File (.json)"
                        }
                        input
                            type="file"
                            class="input"
                            id="invite-codes-file"
                            name="invite_codes"
                            accept=".json,application/json";
                        span class="field-hint" {
                            "Upload a gateway-invite-codes.json file exported from this or another gateway (max 1 MB)."
                        }
                    }

                    div class="row-between" {
                        button type="button" class="btn" data-drawer-close="true" { "Cancel" }
                        button
                            type="button"
                            class="btn btn--accent"
                            data-start-batch-recovery="true"
                        {
                            (icons::upload())
                            "Start Recovery"
                        }
                    }
                }

                div id="batch-step-progress" class="stack" hidden {
                    div class="row-between" style="font-size: 0.84rem;" {
                        span id="batch-progress-text" { "Preparing..." }
                        strong id="batch-progress-pct" class="num" { "0%" }
                    }
                    div class="progress-track" {
                        div id="batch-progress-fill" class="progress-fill" {}
                    }
                    div class="card" {
                        div id="batch-status-list" class="list-rows" {}
                    }
                }

                div id="batch-step-results" class="stack" hidden {
                    div id="batch-results-summary" class="banner" {}
                    div id="batch-results-details" {}
                    div class="row-between" {
                        span {}
                        button
                            type="button"
                            class="btn btn--primary"
                            data-finish-batch-recovery="true"
                        {
                            "Done & Refresh"
                        }
                    }
                }
            }
        }
    }
}

/// Renders the dedicated single-federation workspace (`/ui/federations/{id}`).
pub(crate) async fn federation_detail_handler<E>(
    State(state): State<UiState<DynGatewayApi<E>>>,
    _auth: UserAuth,
    Path(id): Path<String>,
    Query(query): Query<FederationDetailQuery>,
    headers: HeaderMap,
) -> impl IntoResponse
where
    E: Display,
{
    let version = state.api.gatewayd_version();
    let fed_id = match FederationId::from_str(&id) {
        Ok(id) => id,
        Err(err) => {
            let ui_err = UiError::validation(
                "Invalid Federation ID",
                format!("/ui/federations/{id}"),
                format!("'{id}' is not a valid federation ID: {err}"),
            );
            let ctx = ShellContext::fallback(ActiveNav::Federations, "Federation", version);
            return render_page(&headers, &ctx, error_card(&ui_err)).into_response();
        }
    };

    let gateway_info = match state.api.handle_get_info().await {
        Ok(info) => info,
        Err(err) => {
            let ui_err = UiError::from_gateway_error(
                "Failed to fetch gateway info",
                format!("/ui/federations/{fed_id}"),
                err,
            );
            let ctx = ShellContext::fallback(ActiveNav::Federation(fed_id), "Federation", version);
            return render_page(&headers, &ctx, error_card(&ui_err)).into_response();
        }
    };

    let (_, network) = state.api.get_chain_source().await;
    let Some(fed) = gateway_info
        .federations
        .iter()
        .find(|f| f.federation_id == fed_id)
    else {
        let ui_err = UiError::validation(
            "Federation not connected",
            format!("/ui/federations/{fed_id}"),
            format!("Federation {fed_id} is not currently connected to this gateway."),
        );
        let ctx = ShellContext::from_info(
            ActiveNav::Federations,
            "Federation Not Found",
            version,
            Some(network),
            &gateway_info,
        );
        let content = html! {
            div class="stack" {
                (error_card(&ui_err))
                div {
                    a
                        href=(FEDERATIONS_VIEW_ROUTE)
                        class="btn"
                        hx-get=(FEDERATIONS_VIEW_ROUTE)
                        hx-target="#app-main"
                        hx-swap="innerHTML show:window:top"
                        hx-push-url="true"
                    {
                        "Back to Federations"
                    }
                }
            }
        };
        return render_page(&headers, &ctx, content).into_response();
    };

    let fed_name = fed
        .federation_name
        .clone()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| "Unnamed Federation".to_owned());

    let invite_codes_all = state.api.handle_export_invite_codes().await;
    let empty_map: BTreeMap<PeerId, (String, InviteCode)> = BTreeMap::new();
    let fed_codes = invite_codes_all.get(&fed_id).unwrap_or(&empty_map);
    let note_summary: Result<TieredCounts, E> =
        state.api.handle_get_note_summary_msg(&fed_id).await;
    let recent_events = fetch_recent_events(&state.api, fed_id).await;

    let ctx = ShellContext::from_info(
        ActiveNav::Federation(fed_id),
        fed_name.clone(),
        version,
        Some(network),
        &gateway_info,
    );

    let content = render_federation_workspace(
        fed,
        &fed_name,
        fed_codes,
        &note_summary,
        &recent_events,
        query.joined.is_some(),
    );

    render_page(&headers, &ctx, content).into_response()
}

fn render_federation_workspace<E: Display>(
    fed: &FederationInfo,
    fed_name: &str,
    invite_codes: &BTreeMap<PeerId, (String, InviteCode)>,
    note_summary: &Result<TieredCounts, E>,
    recent_events: &Result<PaymentLogResponse, E>,
    just_joined: bool,
) -> Markup {
    let fed_id = fed.federation_id;
    let fed_id_str = fed_id.to_string();
    let last_backup = fed
        .last_backup_time
        .map(format_relative_time)
        .unwrap_or_else(|| "Never".to_owned());
    let leave_route = format!("/ui/federations/{fed_id_str}/leave");
    let deposit_tpl_id = format!("tpl-fed-deposit-{fed_id_str}");
    let withdraw_tpl_id = format!("tpl-fed-withdraw-{fed_id_str}");
    let spend_tpl_id = format!("tpl-fed-spend-{fed_id_str}");
    let receive_tpl_id = format!("tpl-fed-receive-{fed_id_str}");

    html! {
        div class="stack" {
            @if just_joined {
                div class="banner banner--success" role="status" {
                    span class="banner-icon" { (icons::check_circle()) }
                    div class="banner-body" {
                        div class="banner-title" { "Successfully joined " (fed_name) }
                        div {
                            "Back up your connection list now: "
                            a href=(EXPORT_INVITE_CODES_ROUTE) style="text-decoration: underline; font-weight: 600;" {
                                "Export Invite Codes"
                            }
                            "."
                        }
                    }
                }
            }

            div id=(format!("fed-leave-error-{fed_id_str}")) {}

            div {
                nav class="breadcrumb" aria-label="Breadcrumb" {
                    a
                        href=(FEDERATIONS_VIEW_ROUTE)
                        hx-get=(FEDERATIONS_VIEW_ROUTE)
                        hx-target="#app-main"
                        hx-swap="innerHTML show:window:top"
                        hx-push-url="true"
                    {
                        "Federations"
                    }
                    span { "/" }
                    span { (fed_name) }
                }

                // Action-First Federation Hero
                section class="fed-hero fed-hero--stacked" {
                    div class="fed-hero-top" {
                        div class="stack" style="gap: 0.45rem;" {
                            div class="row-gap" {
                                h2 class="page-title" { (fed_name) }
                                (render_policy_badge(fed_id, fed.config.receive_enabled(), false))
                            }

                            div class="row-gap" style="font-size: 0.8rem;" {
                                button
                                    type="button"
                                    class="btn btn--ghost btn--sm mono"
                                    style="padding-left: 0;"
                                    data-copy=(fed_id_str)
                                    data-copy-label="true"
                                    title=(format!("Federation ID: {fed_id_str} (click to copy)"))
                                {
                                    (icons::copy())
                                    (abbreviate_middle(&fed_id_str, 12, 10))
                                }
                                span class="muted" { "·" }
                                span class="secondary" { "Last backup: " strong { (last_backup) } }
                            }
                        }

                        div style="text-align: right;" {
                            div class="treasury-label" { "Ecash Balance" }
                            (render_balance_display(fed_id, fed.balance_msat, false))
                        }
                    }

                    // Primary slide-over action dock (replaces old Deposit/Withdraw/Ecash tabs)
                    div class="hero-action-dock" {
                        button
                            type="button"
                            class="btn btn--accent"
                            data-open-drawer-template=(deposit_tpl_id)
                            data-drawer-title=(format!("On-Chain Deposit (Peg-In) — {fed_name}"))
                        {
                            (icons::download())
                            "Deposit"
                        }
                        button
                            type="button"
                            class="btn btn--primary"
                            data-open-drawer-template=(withdraw_tpl_id)
                            data-drawer-title=(format!("On-Chain Withdraw (Peg-Out) — {fed_name}"))
                        {
                            (icons::upload())
                            "Withdraw"
                        }
                        button
                            type="button"
                            class="btn"
                            data-open-drawer-template=(spend_tpl_id)
                            data-drawer-title=(format!("Spend Ecash — {fed_name}"))
                        {
                            (icons::payments())
                            "Spend Ecash"
                        }
                        button
                            type="button"
                            class="btn"
                            data-open-drawer-template=(receive_tpl_id)
                            data-drawer-title=(format!("Receive Ecash — {fed_name}"))
                        {
                            (icons::plus())
                            "Receive Ecash"
                        }
                    }
                }
            }

            // Row 1: Fees (with live 100k-sat calculator) & Incoming Payment Policy switch
            (fees::render_tab(fed))

            // Row 2: Recent Federation Events + Ecash Note Distribution
            div class="grid-2" {
                (render_recent_events_card(fed_id, recent_events))
                (details::render_notes_tab(note_summary, false))
            }

            // Row 3: Guardians & Invite Codes
            (details::render_peers_tab(fed_id, invite_codes))

            // Row 4: Separated Danger Zone
            section class="card card--danger" {
                div class="card-header" {
                    h3 class="card-title" { "Danger Zone" }
                }
                div class="card-body row-between" {
                    div class="stack" style="gap: 0.2rem;" {
                        strong { "Leave " (fed_name) }
                        span class="secondary" style="font-size: 0.84rem;" {
                            "Disconnect this gateway from the federation and remove its routing registration. Withdraw or spend remaining ecash first."
                        }
                    }
                    form
                        method="post"
                        action=(leave_route)
                        hx-post=(leave_route)
                        hx-target=(format!("#fed-leave-error-{fed_id_str}"))
                        hx-swap="innerHTML"
                        hx-disabled-elt="find button[type='submit']"
                        data-confirm-title=(format!("Leave {fed_name}?"))
                        data-confirm-body="You will disconnect from this federation and remove its gateway registration. You will need to re-join this federation later to access any remaining ecash balance."
                        data-confirm-label="Leave Federation"
                        data-confirm-danger="true"
                    {
                        (submit_button("Leave Federation", "btn--danger-outline"))
                    }
                }
            }

            // Slide-over action drawer templates
            template id=(deposit_tpl_id) {
                (wallet::render_deposit_drawer(fed_id))
            }
            template id=(withdraw_tpl_id) {
                (wallet::render_withdraw_drawer(fed_id))
            }
            template id=(spend_tpl_id) {
                (ecash::render_spend_drawer(fed_id))
            }
            template id=(receive_tpl_id) {
                (ecash::render_receive_drawer(fed_id))
            }
        }
    }
}

async fn fetch_recent_events<E: Display>(
    api: &DynGatewayApi<E>,
    federation_id: FederationId,
) -> Result<PaymentLogResponse, E> {
    let events = EventSelection::all();
    api.handle_payment_log_msg(PaymentLogPayload {
        end_position: None,
        pagination_size: 5,
        federation_id,
        event_kinds: events.event_kinds,
        module_events: events.module_events,
    })
    .await
}

/// Refreshes the "Recent Federation Activity" card, and along with it the
/// federation's balance and note denominations
/// (`GET /ui/federations/{id}/activity`).
pub(crate) async fn federation_activity_fragment_handler<E: Display>(
    State(state): State<UiState<DynGatewayApi<E>>>,
    _auth: UserAuth,
    Path(federation_id): Path<FederationId>,
) -> Html<String> {
    let recent_events = fetch_recent_events(&state.api, federation_id).await;
    let note_summary = state.api.handle_get_note_summary_msg(&federation_id).await;

    let markup = html! {
        (render_recent_events_card(federation_id, &recent_events))
        // Keep showing the last known notes and balance if they can't be loaded.
        @if let Ok(notes) = &note_summary {
            // The balance is the sum of the notes. Unlike the balances API, the
            // note summary doesn't involve the Lightning node, so it is cheap to
            // poll and also works while the node is down.
            (render_balance_display(federation_id, notes.total_amount(), true))
            (details::render_notes_tab(&note_summary, true))
        }
    };
    Html(markup.into_string())
}

fn render_recent_events_card<E: Display>(
    federation_id: FederationId,
    events_result: &Result<PaymentLogResponse, E>,
) -> Markup {
    let activity_href = format!("{ACTIVITY_VIEW_ROUTE}?federation_id={federation_id}");
    let refresh_href =
        FEDERATION_ACTIVITY_FRAGMENT_ROUTE.replace("{id}", &federation_id.to_string());
    html! {
        section
            id="fed-activity-card"
            class="card"
            hx-get=(refresh_href)
            // Withdrawing, spending and receiving announce their success with a
            // toast. The delay gives the client time to add the new events to its
            // log. Polling picks up deposits and Lightning payments.
            hx-trigger="gw:toast from:body delay:500ms, every 5s"
            hx-target="this"
            hx-swap="outerHTML"
        {
            div class="card-header" {
                h3 class="card-title" { "Recent Federation Activity" }
                a
                    href=(activity_href)
                    class="btn btn--ghost btn--sm"
                    hx-get=(activity_href)
                    hx-target="#app-main"
                    hx-swap="innerHTML show:window:top"
                    hx-push-url="true"
                {
                    "Full Log"
                    (icons::chevron_right())
                }
            }
            @match events_result {
                Err(err) => {
                    div class="card-body" {
                        @let ui_err = UiError::from_gateway_error(
                            "Could not load recent events",
                            "/ui/payment-log",
                            err,
                        );
                        (error_card(&ui_err))
                    }
                }
                Ok(PaymentLogResponse(entries)) if entries.is_empty() => {
                    div class="empty-state" {
                        div class="empty-icon" { (icons::activity()) }
                        p class="empty-title" { "No recent activity yet" }
                        p class="empty-desc" {
                            "Lightning swaps, deposits, withdrawals, and ecash operations for this federation will appear here."
                        }
                    }
                }
                Ok(PaymentLogResponse(entries)) => {
                    div class="list-rows" {
                        @for entry in entries {
                            @let raw = entry.as_raw();
                            @let summary = summarize_event_payload(entry);
                            div class="list-row" {
                                div class="list-row-main" {
                                    div class="list-row-title" {
                                        (render_event_badge(entry))
                                        span class="mono muted" style="font-size: 0.74rem;" {
                                            "#" (u64::from(entry.id()))
                                        }
                                    }
                                    @if let Some(s) = summary {
                                        div class="list-row-meta num" { (s) }
                                    }
                                }
                                div class="list-row-meta num" style="white-space: nowrap;" {
                                    (format_utc_timestamp_usecs(raw.ts_usecs))
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}

pub(crate) fn render_policy_badge(
    federation_id: FederationId,
    receive_enabled: bool,
    oob: bool,
) -> Markup {
    html! {
        span
            id=(format!("fed-policy-badge-{federation_id}"))
            class=(if receive_enabled { "pill pill--success" } else { "pill pill--danger" })
            title=(if receive_enabled {
                "Incoming Lightning payments for this federation are enabled"
            } else {
                "Incoming Lightning payments for this federation are rejected"
            })
            hx-swap-oob=[if oob { Some("true") } else { None }]
        {
            span class=(if receive_enabled { "dot dot--success" } else { "dot dot--danger" }) {}
            (if receive_enabled { "Receives enabled" } else { "Receives disabled" })
        }
    }
}

pub(crate) fn render_balance_display(
    federation_id: FederationId,
    balance: Amount,
    oob: bool,
) -> Markup {
    html! {
        div
            id=(format!("fed-balance-{federation_id}"))
            class="fed-balance-big"
            hx-swap-oob=[if oob { Some("true") } else { None }]
        {
            (amount_span(balance.msats))
            @if balance == Amount::ZERO {
                div style="margin-top: 0.2rem;" {
                    span class="pill pill--warning" { "Zero balance" }
                }
            }
        }
    }
}

/// Safely fetches the updated balance for a federation after an operation
/// (withdraw, spend ecash, receive ecash). Never panics and never substitutes
/// `Amount::ZERO` when the balance query fails.
pub(crate) async fn fetch_balance_oob_or_warning<E: Display>(
    api: &DynGatewayApi<E>,
    federation_id: FederationId,
) -> (Option<Markup>, Option<Markup>) {
    match api.handle_get_balances_msg().await {
        Ok(balances) => {
            if let Some(found) = balances
                .ecash_balances
                .into_iter()
                .find(|b| b.federation_id == federation_id)
            {
                (
                    Some(render_balance_display(
                        federation_id,
                        found.ecash_balance_msats,
                        true,
                    )),
                    None,
                )
            } else {
                (
                    None,
                    Some(banner(
                        "warning",
                        Some("Balance display not refreshed"),
                        "The operation succeeded, but this federation's updated balance was not found in the response. Refresh the page to view the latest balance.",
                    )),
                )
            }
        }
        Err(err) => (
            None,
            Some(banner(
                "warning",
                Some("Balance display could not refresh"),
                &format!(
                    "The operation succeeded, but refreshing balances failed ({err}). Your funds are unaffected — refresh the page once the backend recovers."
                ),
            )),
        ),
    }
}

/// Connects or recovers a federation. Supports both `Accept: application/json`
/// (batch recovery modal) and HTMX HTML form submission.
pub(crate) async fn connect_federation_handler<E: Display>(
    headers: HeaderMap,
    State(state): State<UiState<DynGatewayApi<E>>>,
    _auth: UserAuth,
    form: RawForm,
) -> impl IntoResponse {
    let accepts_json = headers
        .get(header::ACCEPT)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.contains("application/json"));

    let invite_code = form.get("invite_code").to_owned();
    let recover = form.get_bool("recover");

    if invite_code.is_empty() {
        if accepts_json {
            return Json(ConnectFedJsonResponse {
                status: "error".to_owned(),
                federation_info: None,
                error: Some("Invite code is required.".to_owned()),
            })
            .into_response();
        }
        let mut field_errors = FieldErrors::default();
        field_errors.insert("invite_code", "Please paste a federation invite code.");
        let ui_err = UiError::validation(
            "Missing invite code",
            CONNECT_FEDERATION_ROUTE,
            "An invite code is required to connect a federation.",
        );
        return Html(
            render_connect_form(&invite_code, recover, &field_errors, Some(&ui_err)).into_string(),
        )
        .into_response();
    }

    let payload = ConnectFedPayload {
        invite_code: invite_code.clone(),
        use_tor: None,
        recover: if recover { Some(true) } else { None },
    };

    match state.api.handle_connect_federation(payload).await {
        Ok(info) => {
            if accepts_json {
                Json(ConnectFedJsonResponse {
                    status: "success".to_owned(),
                    federation_info: Some(info),
                    error: None,
                })
                .into_response()
            } else {
                let dest = format!("/ui/federations/{}?joined=1", info.federation_id);
                let is_htmx = headers
                    .get("hx-request")
                    .and_then(|v| v.to_str().ok())
                    .is_some_and(|v| v.eq_ignore_ascii_case("true"));
                if is_htmx {
                    ([("HX-Redirect", dest.as_str())], Html(String::new())).into_response()
                } else {
                    Redirect::to(&dest).into_response()
                }
            }
        }
        Err(err) => {
            if accepts_json {
                Json(ConnectFedJsonResponse {
                    status: "error".to_owned(),
                    federation_info: None,
                    error: Some(format!("Failed to join federation: {err}")),
                })
                .into_response()
            } else {
                let ui_err = UiError::from_gateway_error(
                    "Failed to connect federation",
                    CONNECT_FEDERATION_ROUTE,
                    err,
                );
                let trigger = hx_error_trigger(&ui_err);
                (
                    [("HX-Trigger", trigger)],
                    Html(
                        render_connect_form(
                            &invite_code,
                            recover,
                            &FieldErrors::default(),
                            Some(&ui_err),
                        )
                        .into_string(),
                    ),
                )
                    .into_response()
            }
        }
    }
}

/// Leaves a connected federation.
pub(crate) async fn leave_federation_handler<E: Display>(
    State(state): State<UiState<DynGatewayApi<E>>>,
    Path(id): Path<String>,
    headers: HeaderMap,
    _auth: UserAuth,
) -> impl IntoResponse {
    let endpoint = format!("/ui/federations/{id}/leave");
    let federation_id = match FederationId::from_str(&id) {
        Ok(fed_id) => fed_id,
        Err(err) => {
            let ui_err = UiError::validation(
                "Failed to leave federation",
                &endpoint,
                format!("Invalid federation ID '{id}': {err}"),
            );
            let trigger = hx_error_trigger(&ui_err);
            return (
                [("HX-Trigger", trigger)],
                Html(error_card(&ui_err).into_string()),
            )
                .into_response();
        }
    };

    match state
        .api
        .handle_leave_federation(LeaveFedPayload { federation_id })
        .await
    {
        Ok(info) => {
            let fed_name = info
                .federation_name
                .unwrap_or_else(|| "Unnamed Federation".to_owned());
            let encoded: String =
                url::form_urlencoded::byte_serialize(fed_name.as_bytes()).collect();
            let dest = format!("{FEDERATIONS_VIEW_ROUTE}?left={encoded}");
            let is_htmx = headers
                .get("hx-request")
                .and_then(|v| v.to_str().ok())
                .is_some_and(|v| v.eq_ignore_ascii_case("true"));
            if is_htmx {
                let toast = hx_toast_trigger(
                    "success",
                    "Left federation",
                    &format!("Successfully left {fed_name}."),
                );
                (
                    [("HX-Redirect", dest), ("HX-Trigger", toast)],
                    Html(String::new()),
                )
                    .into_response()
            } else {
                Redirect::to(&dest).into_response()
            }
        }
        Err(err) => {
            let ui_err = UiError::from_gateway_error("Failed to leave federation", &endpoint, err);
            let trigger = hx_error_trigger(&ui_err);
            (
                [("HX-Trigger", trigger)],
                Html(error_card(&ui_err).into_string()),
            )
                .into_response()
        }
    }
}
