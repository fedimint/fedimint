use std::fmt::Display;

use axum::extract::{Query, State};
use axum::http::HeaderMap;
use axum::response::{Html, IntoResponse, Redirect};
use fedimint_core::bitcoin::Network;
use fedimint_gateway_common::{ChainSource, GatewayInfo};
use fedimint_logging::LOG_GATEWAY_UI;
use fedimint_ui_common::UiState;
use fedimint_ui_common::auth::UserAuth;
use maud::{Markup, html};
use serde::Deserialize;
use tracing::debug;

use crate::components::{banner, copyable_inline, error_card, gateway_status_pill, submit_button};
use crate::error::{UiError, hx_error_trigger, hx_toast_trigger};
use crate::format::{abbreviate_middle, short_version_hash};
use crate::layout::{ActiveNav, ShellContext, render_page};
use crate::{
    DynGatewayApi, EXPORT_INVITE_CODES_ROUTE, SETTINGS_VIEW_ROUTE, STOP_GATEWAY_ROUTE, icons,
    mnemonic,
};

#[derive(Default, Deserialize)]
pub(crate) struct SettingsQuery {
    pub(crate) stopped: Option<String>,
}

/// Renders the Settings & Security workspace (`/ui/settings`).
pub(crate) async fn settings_view_handler<E: Display>(
    State(state): State<UiState<DynGatewayApi<E>>>,
    _auth: UserAuth,
    headers: HeaderMap,
    Query(query): Query<SettingsQuery>,
) -> impl IntoResponse {
    debug!(target: LOG_GATEWAY_UI, "Loading Settings & Security workspace");
    let version = state.api.gatewayd_version();
    let (chain_source, network) = state.api.get_chain_source().await;

    let gateway_info = match state.api.handle_get_info().await {
        Ok(info) => info,
        Err(err) => {
            let ui_err = UiError::from_gateway_error(
                "Failed to load gateway settings",
                SETTINGS_VIEW_ROUTE,
                err,
            );
            let ctx = ShellContext::fallback(ActiveNav::Settings, "Settings", version);
            return render_page(&headers, &ctx, error_card(&ui_err)).into_response();
        }
    };

    let ctx = ShellContext::from_info(
        ActiveNav::Settings,
        "Settings",
        version.clone(),
        Some(network),
        &gateway_info,
    );

    let content = html! {
        div class="stack" {
            @if query.stopped.as_deref() == Some("1") {
                (banner(
                    "warning",
                    Some("Gateway shutdown initiated"),
                    "gatewayd is draining in-flight payments and shutting down safely.",
                ))
            }

            div class="page-header" {
                div {
                    h2 class="page-title" { "Settings & Security" }
                    p class="page-subtitle" {
                        "Network endpoint registrations, Bitcoin chain source, secret phrase recovery, and daemon controls."
                    }
                }
            }

            div class="grid-2" {
                (render_appearance_card())
                (render_bitcoin_backend_card(&chain_source, network))
            }

            div class="grid-2" {
                (render_registrations_card(&gateway_info, &version))
                (mnemonic::render_card())
            }

            (render_backup_card())
            (render_danger_zone_card())
        }
    };

    render_page(&headers, &ctx, content).into_response()
}

fn render_appearance_card() -> Markup {
    html! {
        section class="card" {
            div class="card-header" {
                h3 class="card-title" { "Appearance & Units" }
                span class="pill" { "Saved locally" }
            }
            div class="card-body stack" {
                div class="field" {
                    span class="field-label" { "Color Theme" }
                    div class="theme-choice-grid" {
                        button
                            type="button"
                            class="theme-choice"
                            data-theme-choice="light"
                            aria-pressed="false"
                        {
                            div class="theme-swatch theme-swatch--light" {}
                            strong { "Light" }
                        }
                        button
                            type="button"
                            class="theme-choice"
                            data-theme-choice="dark"
                            aria-pressed="false"
                        {
                            div class="theme-swatch theme-swatch--dark" {}
                            strong { "Obsidian Dark" }
                        }
                    }
                }

                div class="field" {
                    span class="field-label" { "Default Balance Display Unit" }
                    div class="row-between" {
                        span class="field-hint" { "Applies across treasury, channels, wallets, and fees." }
                        div class="segmented" role="group" aria-label="Preferred display unit" {
                            button type="button" class="segmented-btn" data-unit-choice="btc" { "BTC" }
                            button type="button" class="segmented-btn" data-unit-choice="sats" { "sats" }
                            button type="button" class="segmented-btn" data-unit-choice="msats" { "msats" }
                        }
                    }
                }
            }
        }
    }
}

fn render_registrations_card(info: &GatewayInfo, version: &str) -> Markup {
    html! {
        section class="card" {
            div class="card-header" {
                h3 class="card-title" { "Gateway Network Registrations" }
                (gateway_status_pill(&info.gateway_state))
            }
            div class="card-body stack" {
                div class="kpi-list" {
                    div class="kpi-row" {
                        span class="kpi-label" { "Gateway Version" }
                        span class="kpi-val num" { "v" (version) }
                    }
                    @if !info.version_hash.trim().is_empty() {
                        div class="kpi-row" {
                            span class="kpi-label" { "Commit Hash" }
                            span class="kpi-val" {
                                (copyable_inline(&info.version_hash, &short_version_hash(&info.version_hash)))
                            }
                        }
                    }
                }

                @if info.registrations.is_empty() {
                    (banner(
                        "info",
                        Some("No public registrations found"),
                        "No HTTP or Iroh endpoints are currently registered for this gateway.",
                    ))
                } @else {
                    div class="table-wrap" {
                        table class="data-table" {
                            thead {
                                tr {
                                    th { "Protocol" }
                                    th { "Endpoint URL" }
                                    th { "Pubkey ID" }
                                }
                            }
                            tbody {
                                @for (protocol, (url, pubkey)) in &info.registrations {
                                    @let url_str = url.to_string();
                                    @let pk_str = pubkey.to_string();
                                    tr {
                                        td {
                                            span class="pill pill--accent" { (format!("{protocol:?}")) }
                                        }
                                        td {
                                            (copyable_inline(&url_str, &url_str))
                                        }
                                        td {
                                            (copyable_inline(&pk_str, &abbreviate_middle(&pk_str, 8, 8)))
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}

fn render_bitcoin_backend_card(chain_source: &ChainSource, network: Network) -> Markup {
    html! {
        section class="card" {
            div class="card-header" {
                h3 class="card-title" { "Bitcoin Backend" }
                @if matches!(chain_source, ChainSource::Bitcoind { .. }) {
                    span class="pill pill--info" { "Bitcoind RPC" }
                } @else {
                    span class="pill pill--info" { "Esplora" }
                }
            }
            div class="card-body" {
                div class="kpi-list" {
                    div class="kpi-row" {
                        span class="kpi-label" { "Network" }
                        span class="kpi-val" { (network) }
                    }
                    @match chain_source {
                        ChainSource::Bitcoind {
                            username,
                            password,
                            server_url,
                        } => {
                            @let url_str = server_url.to_string();
                            div class="kpi-row" {
                                span class="kpi-label" { "Backend Type" }
                                span class="kpi-val" { "Bitcoind" }
                            }
                            div class="kpi-row" {
                                span class="kpi-label" { "Server URL" }
                                span class="kpi-val" {
                                    (copyable_inline(&url_str, &url_str))
                                }
                            }
                            div class="kpi-row" {
                                span class="kpi-label" { "RPC Username" }
                                span class="kpi-val mono" { (username) }
                            }
                            div class="kpi-row" {
                                span class="kpi-label" { "RPC Password" }
                                div class="row-gap" {
                                    span
                                        id="btc-password"
                                        class="kpi-val mono"
                                        data-secret=(password)
                                    {
                                        "••••••••"
                                    }
                                    button
                                        type="button"
                                        id="btc-password-toggle-btn"
                                        class="btn btn--sm"
                                        data-toggle-secret="btc-password"
                                        data-showing="false"
                                    {
                                        "Show"
                                    }
                                }
                            }
                        }
                        ChainSource::Esplora { server_url } => {
                            @let url_str = server_url.to_string();
                            div class="kpi-row" {
                                span class="kpi-label" { "Backend Type" }
                                span class="kpi-val" { "Esplora" }
                            }
                            div class="kpi-row" {
                                span class="kpi-label" { "Server URL" }
                                span class="kpi-val" {
                                    (copyable_inline(&url_str, &url_str))
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}

fn render_backup_card() -> Markup {
    html! {
        section class="card" {
            div class="card-header" {
                h3 class="card-title" { "Backup & Export" }
            }
            div class="card-body row-between" {
                div class="stack" style="gap: 0.25rem; max-width: 640px;" {
                    strong { "Export Federation Invite Codes" }
                    p class="secondary" style="margin: 0;" {
                        "Download gateway-invite-codes.json containing invite codes for every connected federation. Keep this file alongside your 12-word secret phrase so you can batch-recover all federations if needed."
                    }
                }
                a href=(EXPORT_INVITE_CODES_ROUTE) class="btn" {
                    (icons::download())
                    "Download Invite Codes JSON"
                }
            }
        }
    }
}

fn render_danger_zone_card() -> Markup {
    html! {
        section class="card card--danger" {
            div class="card-header" {
                h3 class="card-title" { "Danger Zone" }
            }
            div class="card-body stack" {
                div id="shutdown-result" {}

                div class="row-between" {
                    div class="stack" style="gap: 0.25rem; max-width: 640px;" {
                        strong { "Safely Stop Gateway" }
                        p class="secondary" style="margin: 0;" {
                            "Gracefully stops accepting new incoming payments, drains in-flight HTLCs, and shuts down the gatewayd daemon."
                        }
                    }

                    form
                        method="post"
                        action=(STOP_GATEWAY_ROUTE)
                        hx-post=(STOP_GATEWAY_ROUTE)
                        hx-target="#shutdown-result"
                        hx-swap="innerHTML"
                        hx-disabled-elt="find button[type='submit']"
                        data-confirm-title="Safely Stop Gateway?"
                        data-confirm-body="This will stop accepting new payments, wait for in-flight payments to drain, and shut down gatewayd. You will need to restart the daemon from your host or service manager."
                        data-confirm-label="Stop Gateway"
                        data-confirm-danger="true"
                    {
                        (submit_button("Safely Stop Gateway", "btn--danger"))
                    }
                }
            }
        }
    }
}

/// Initiates safe shutdown of `gatewayd` (`POST /ui/stop`).
pub(crate) async fn stop_gateway_handler<E: Display>(
    State(state): State<UiState<DynGatewayApi<E>>>,
    _auth: UserAuth,
    headers: HeaderMap,
) -> impl IntoResponse {
    let is_htmx = headers
        .get("hx-request")
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.eq_ignore_ascii_case("true"));

    match state
        .api
        .handle_shutdown_msg(state.api.get_task_group())
        .await
    {
        Ok(()) => {
            if is_htmx {
                let trigger = hx_toast_trigger(
                    "warning",
                    "Gateway shutting down",
                    "Draining in-flight payments and shutting down safely.",
                );
                let markup = banner(
                    "warning",
                    Some("Gateway is safely shutting down..."),
                    "In-flight payments are draining. This web interface will disconnect once shutdown finishes.",
                );
                ([("HX-Trigger", trigger)], Html(markup.into_string())).into_response()
            } else {
                Redirect::to(&format!("{SETTINGS_VIEW_ROUTE}?stopped=1")).into_response()
            }
        }
        Err(err) => {
            let ui_err =
                UiError::from_gateway_error("Failed to stop gateway", STOP_GATEWAY_ROUTE, err);
            let trigger = hx_error_trigger(&ui_err);
            (
                [("HX-Trigger", trigger)],
                Html(error_card(&ui_err).into_string()),
            )
                .into_response()
        }
    }
}
