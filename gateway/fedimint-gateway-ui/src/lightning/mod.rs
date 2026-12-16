pub(crate) mod channels;
pub(crate) mod payments;
pub(crate) mod transactions;
pub(crate) mod wallet;

use std::fmt::Display;
use std::str::FromStr as _;

use axum::extract::State;
use axum::http::HeaderMap;
use axum::response::{Html, IntoResponse};
use fedimint_core::bitcoin::Network;
use fedimint_gateway_common::{
    ConnectPeerRequest, GatewayInfo, LightningInfo, LightningMode, NodeAddress,
};
use fedimint_logging::LOG_GATEWAY_UI;
use fedimint_ui_common::UiState;
use fedimint_ui_common::auth::UserAuth;
use maud::{Markup, html};
use tracing::debug;

use crate::components::{
    banner, copyable_inline, error_card, field_error, lightning_sync_pill, submit_button,
};
use crate::error::{FieldErrors, RawForm, UiError, hx_error_trigger, hx_toast_trigger};
use crate::format::abbreviate_middle;
use crate::layout::{ActiveNav, ShellContext, render_page};
use crate::{
    CONNECT_PEER_ROUTE, DynGatewayApi, LIGHTNING_CHANNELS_VIEW_ROUTE, LIGHTNING_NODE_VIEW_ROUTE,
    icons,
};

/// Response header that closes the action drawer and shows a toast.
///
/// It must fire after the swap: closing the drawer detaches the submitting
/// form, and htmx resolves out-of-band targets from that form's root, so
/// closing it first (`HX-Trigger`) silently drops the page updates.
fn close_drawer_and_toast(kind: &str, title: &str, message: &str) -> [(&'static str, String); 1] {
    let events = serde_json::json!({
        "gw:close-drawer": true,
        "gw:toast": {
            "kind": kind,
            "title": title,
            "message": message,
        }
    });
    [("HX-Trigger-After-Swap", events.to_string())]
}

/// Loads `GatewayInfo` and chain `Network` for any Lightning workspace page,
/// returning either `(GatewayInfo, Network, ShellContext)` or a rendered error
/// page.
pub(crate) async fn load_lightning_shell<E: Display>(
    state: &UiState<DynGatewayApi<E>>,
    headers: &HeaderMap,
    active: ActiveNav,
    title: &str,
    endpoint: &str,
) -> Result<(GatewayInfo, Network, ShellContext), Html<String>> {
    let version = state.api.gatewayd_version();
    let (_, network) = state.api.get_chain_source().await;
    match state.api.handle_get_info().await {
        Ok(info) => {
            let ctx = ShellContext::from_info(active, title, version, Some(network), &info);
            Ok((info, network, ctx))
        }
        Err(err) => {
            let ui_err = UiError::from_gateway_error("Failed to fetch gateway info", endpoint, err);
            let ctx = ShellContext::fallback(active, title, version);
            Err(render_page(headers, &ctx, error_card(&ui_err)))
        }
    }
}

/// Renders the Lightning -> Node & Peers workspace (`/ui/lightning/node`).
pub(crate) async fn node_view_handler<E: Display>(
    State(state): State<UiState<DynGatewayApi<E>>>,
    _auth: UserAuth,
    headers: HeaderMap,
) -> impl IntoResponse {
    debug!(target: LOG_GATEWAY_UI, "Loading Lightning node & peers workspace");
    let (info, chain_network, ctx) = match load_lightning_shell(
        &state,
        &headers,
        ActiveNav::LightningNode,
        "Node & Peers",
        LIGHTNING_NODE_VIEW_ROUTE,
    )
    .await
    {
        Ok(loaded) => loaded,
        Err(err_page) => return err_page.into_response(),
    };

    let content = html! {
        div class="stack" {
            div class="page-header" {
                div {
                    h2 class="page-title" { "Node & Peers" }
                    p class="page-subtitle" {
                        "Lightning backend configuration, sync telemetry, and direct peer connections."
                    }
                }
                div class="page-actions" {
                    a
                        href=(LIGHTNING_CHANNELS_VIEW_ROUTE)
                        class="btn btn--accent"
                        hx-get=(LIGHTNING_CHANNELS_VIEW_ROUTE)
                        hx-target="#app-main"
                        hx-swap="innerHTML show:window:top"
                        hx-push-url="true"
                    {
                        (icons::channels())
                        "Manage Channels"
                    }
                }
            }

            div class="grid-2" {
                (render_node_details_card(&info, chain_network))
                (render_connect_peer_card("", &FieldErrors::default(), None, None))
            }
        }
    };

    render_page(&headers, &ctx, content).into_response()
}

fn render_node_details_card(info: &GatewayInfo, chain_network: Network) -> Markup {
    let (block_height, network, alias, pubkey) = if info.gateway_state == "Syncing" {
        (0, chain_network, None, None)
    } else {
        match &info.lightning_info {
            LightningInfo::Connected {
                network,
                block_height,
                alias,
                public_key,
                ..
            } => (
                *block_height,
                *network,
                Some(alias.clone()),
                Some(*public_key),
            ),
            LightningInfo::NotConnected => (0, chain_network, None, None),
        }
    };

    let mode_badge = match &info.lightning_mode {
        LightningMode::Lnd { .. } => "External LND",
        LightningMode::Ldk { .. } => "Internal LDK",
    };

    html! {
        section class="card" {
            div class="card-header" {
                h3 class="card-title" { "Lightning Node Details" }
                div class="row-gap" {
                    span class="pill pill--accent" { (mode_badge) }
                    (lightning_sync_pill(&info.gateway_state, &info.lightning_info))
                }
            }
            div class="card-body stack" {
                div class="kpi-list" {
                    div class="kpi-row" {
                        span class="kpi-label" { "Node Type" }
                        span class="kpi-val" { (mode_badge) }
                    }
                    div class="kpi-row" {
                        span class="kpi-label" { "Network" }
                        span class="kpi-val" { (network) }
                    }
                    div class="kpi-row" {
                        span class="kpi-label" { "Block Height" }
                        span class="kpi-val num" { (block_height) }
                    }
                    @if let Some(a) = &alias {
                        div class="kpi-row" {
                            span class="kpi-label" { "Alias" }
                            span class="kpi-val" {
                                @if a.is_empty() {
                                    span class="muted" { "—" }
                                } @else {
                                    (a)
                                }
                            }
                        }
                    }
                    @if let Some(pk) = &pubkey {
                        @let pk_str = pk.to_string();
                        div class="kpi-row" {
                            span class="kpi-label" { "Public Key" }
                            span class="kpi-val" {
                                (copyable_inline(&pk_str, &abbreviate_middle(&pk_str, 10, 10)))
                            }
                        }
                    }

                    @match &info.lightning_mode {
                        LightningMode::Lnd {
                            lnd_rpc_addr,
                            lnd_tls_cert,
                            lnd_macaroon,
                            lnd_time_pref,
                            lnd_payment_timeout_secs,
                        } => {
                            div class="kpi-row" {
                                span class="kpi-label" { "RPC Address" }
                                span class="kpi-val mono" style="font-size: 0.78rem; word-break: break-all; text-align: right;" {
                                    (lnd_rpc_addr)
                                }
                            }
                            div class="kpi-row" {
                                span class="kpi-label" { "TLS Cert Path" }
                                span class="kpi-val mono" style="font-size: 0.78rem; word-break: break-all; text-align: right;" {
                                    (lnd_tls_cert)
                                }
                            }
                            div class="kpi-row" {
                                span class="kpi-label" { "Macaroon Path" }
                                span class="kpi-val mono" style="font-size: 0.78rem; word-break: break-all; text-align: right;" {
                                    (lnd_macaroon)
                                }
                            }
                            div class="kpi-row" {
                                span class="kpi-label" title="-1.0 optimizes purely for fees; 1.0 optimizes purely for reliability" {
                                    "LND Time Preference"
                                }
                                span class="kpi-val num" {
                                    (format!("{lnd_time_pref:.2}"))
                                    " "
                                    span class="muted" style="font-weight: 400; font-size: 0.76rem;" {
                                        "(-1 fees · +1 speed)"
                                    }
                                }
                            }
                            div class="kpi-row" {
                                span class="kpi-label" { "LND Payment Timeout" }
                                span class="kpi-val num" {
                                    (format!("{lnd_payment_timeout_secs}s"))
                                }
                            }
                        }
                        LightningMode::Ldk {
                            lightning_port,
                            alias: configured_alias,
                        } => {
                            div class="kpi-row" {
                                span class="kpi-label" { "Listening Port" }
                                span class="kpi-val num" { (lightning_port) }
                            }
                            @if alias.is_none() && !configured_alias.is_empty() {
                                div class="kpi-row" {
                                    span class="kpi-label" { "Configured Alias" }
                                    span class="kpi-val" { (configured_alias) }
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}

pub(crate) fn render_connect_peer_drawer() -> Markup {
    render_connect_peer_card("", &FieldErrors::default(), None, None)
}

fn render_connect_peer_card(
    node_address_val: &str,
    field_errors: &FieldErrors,
    success_msg: Option<&str>,
    top_error: Option<&UiError>,
) -> Markup {
    html! {
        section id="connect-peer-card" class="card" {
            div class="card-header" {
                h3 class="card-title" { "Connect Peer" }
            }
            div class="card-body stack" {
                p class="secondary" style="margin: 0;" {
                    "Establish a direct Lightning P2P connection before opening a channel. Default port 9735 is used if omitted."
                }

                @if let Some(msg) = success_msg {
                    (banner("success", Some("Peer connected"), msg))
                }

                @if let Some(err) = top_error {
                    (error_card(err))
                }

                form
                    class="form-stack"
                    hx-post=(CONNECT_PEER_ROUTE)
                    hx-target="#connect-peer-card"
                    hx-swap="outerHTML"
                    hx-disabled-elt="find button[type='submit']"
                    novalidate
                {
                    div class=(if field_errors.get("node_address").is_some() { "field field--invalid" } else { "field" }) {
                        label class="field-label" for="peer-node-address" { "Peer Node Address" }
                        input
                            type="text"
                            class="input mono"
                            id="peer-node-address"
                            name="node_address"
                            value=(node_address_val)
                            placeholder="03abcd...@1.2.3.4:9735"
                            required;
                        span class="field-hint" {
                            "Format: <66-hex-pubkey>@<host-or-ip>[:port]"
                        }
                        (field_error(field_errors, "node_address"))
                    }

                    div {
                        (submit_button("Connect to Peer", "btn--accent"))
                    }
                }
            }
        }
    }
}

/// Connects to a Lightning peer (`POST /ui/peers/connect`).
pub(crate) async fn connect_peer_handler<E: Display>(
    State(state): State<UiState<DynGatewayApi<E>>>,
    _auth: UserAuth,
    form: RawForm,
) -> impl IntoResponse {
    let raw_addr = form.get("node_address");
    let mut field_errors = FieldErrors::default();

    let node_address = if raw_addr.is_empty() {
        field_errors.insert("node_address", "Peer node address is required.");
        None
    } else {
        match NodeAddress::from_str(raw_addr) {
            Ok(addr) => Some(addr),
            Err(err) => {
                field_errors.insert("node_address", err);
                None
            }
        }
    };

    let Some(node_address) = node_address else {
        let ui_err = UiError::validation(
            "Invalid peer address",
            CONNECT_PEER_ROUTE,
            field_errors
                .get("node_address")
                .unwrap_or("Check the peer node address format."),
        );
        let trigger = hx_error_trigger(&ui_err);
        let markup = render_connect_peer_card(raw_addr, &field_errors, None, Some(&ui_err));
        return ([("HX-Trigger", trigger)], Html(markup.into_string())).into_response();
    };

    let display_addr = node_address.to_string();
    match state
        .api
        .handle_connect_peer_msg(ConnectPeerRequest { node_address })
        .await
    {
        Ok(()) => {
            let msg = format!("Connected to {display_addr}");
            let trigger = hx_toast_trigger("success", "Peer connected", &msg);
            let markup = render_connect_peer_card("", &FieldErrors::default(), Some(&msg), None);
            ([("HX-Trigger", trigger)], Html(markup.into_string())).into_response()
        }
        Err(err) => {
            let ui_err =
                UiError::from_gateway_error("Failed to connect to peer", CONNECT_PEER_ROUTE, err);
            let trigger = hx_error_trigger(&ui_err);
            let markup =
                render_connect_peer_card(raw_addr, &FieldErrors::default(), None, Some(&ui_err));
            ([("HX-Trigger", trigger)], Html(markup.into_string())).into_response()
        }
    }
}
