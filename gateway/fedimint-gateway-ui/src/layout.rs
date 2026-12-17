use axum::http::HeaderMap;
use axum::response::Html;
use fedimint_core::bitcoin::Network;
use fedimint_core::config::FederationId;
use fedimint_gateway_common::{GatewayInfo, LightningInfo, LightningMode};
use fedimint_ui_common::ROOT_ROUTE;
use fedimint_ui_common::assets::HTMX_JS_ROUTE;
use maud::{DOCTYPE, Markup, html};

use crate::assets::{GATEWAY_CSS_ROUTE, GATEWAY_ICON_ROUTE, GATEWAY_JS_ROUTE};
use crate::components::{
    gateway_brand_mark, gateway_status_pill, lightning_sync_pill, theme_init_script,
    theme_toggle_button,
};
use crate::format::{abbreviate_middle, short_version_hash};
use crate::{
    ACTIVITY_VIEW_ROUTE, FEDERATIONS_VIEW_ROUTE, HEALTH_FRAGMENT_ROUTE,
    LIGHTNING_CHANNELS_VIEW_ROUTE, LIGHTNING_NODE_VIEW_ROUTE, LIGHTNING_PAYMENTS_VIEW_ROUTE,
    LIGHTNING_TXS_VIEW_ROUTE, LIGHTNING_WALLET_VIEW_ROUTE, LOGOUT_ROUTE, SETTINGS_VIEW_ROUTE,
    icons,
};

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum ActiveNav {
    Overview,
    Federations,
    Federation(FederationId),
    LightningChannels,
    LightningPayments,
    LightningWallet,
    LightningTransactions,
    LightningNode,
    Activity,
    Settings,
}

#[derive(Debug, Clone)]
pub(crate) struct NavFederation {
    pub(crate) id: FederationId,
    pub(crate) name: String,
    pub(crate) receive_enabled: bool,
}

pub(crate) struct ShellContext {
    pub(crate) active: ActiveNav,
    pub(crate) page_title: String,
    pub(crate) gatewayd_version: String,
    pub(crate) version_hash: Option<String>,
    pub(crate) network: Option<Network>,
    pub(crate) lightning_backend: &'static str,
    pub(crate) gateway_state: String,
    pub(crate) lightning_info: LightningInfo,
    pub(crate) federations: Vec<NavFederation>,
}

impl ShellContext {
    pub(crate) fn from_info(
        active: ActiveNav,
        page_title: impl Into<String>,
        gatewayd_version: String,
        network: Option<Network>,
        info: &GatewayInfo,
    ) -> Self {
        let federations = info
            .federations
            .iter()
            .map(|f| NavFederation {
                id: f.federation_id,
                name: f
                    .federation_name
                    .clone()
                    .filter(|s| !s.trim().is_empty())
                    .unwrap_or_else(|| abbreviate_middle(&f.federation_id.to_string(), 6, 4)),
                receive_enabled: f.config.receive_enabled(),
            })
            .collect();

        let version_hash = if info.version_hash.trim().is_empty() {
            None
        } else {
            Some(info.version_hash.clone())
        };

        let lightning_backend = match info.lightning_mode {
            LightningMode::Lnd { .. } => "LND",
            LightningMode::Ldk { .. } => "LDK",
        };

        Self {
            active,
            page_title: page_title.into(),
            gatewayd_version,
            version_hash,
            network,
            lightning_backend,
            gateway_state: info.gateway_state.clone(),
            lightning_info: info.lightning_info.clone(),
            federations,
        }
    }

    pub(crate) fn fallback(
        active: ActiveNav,
        page_title: impl Into<String>,
        gatewayd_version: String,
    ) -> Self {
        Self {
            active,
            page_title: page_title.into(),
            gatewayd_version,
            version_hash: None,
            network: None,
            lightning_backend: "Lightning",
            gateway_state: "Disconnected".to_owned(),
            lightning_info: LightningInfo::NotConnected,
            federations: Vec::new(),
        }
    }
}

pub(crate) fn is_htmx_main_swap(headers: &HeaderMap) -> bool {
    let is_htmx = headers
        .get("hx-request")
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.eq_ignore_ascii_case("true"));
    let targets_main = headers
        .get("hx-target")
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v == "app-main");
    is_htmx && targets_main
}

fn common_head(title: &str) -> Markup {
    html! {
        meta charset="utf-8";
        meta name="viewport" content="width=device-width, initial-scale=1.0";
        (theme_init_script())
        link rel="icon" type="image/png" href=(GATEWAY_ICON_ROUTE);
        link rel="stylesheet" href=(GATEWAY_CSS_ROUTE);
        script defer src=(HTMX_JS_ROUTE) {}
        script defer src=(GATEWAY_JS_ROUTE) {}
        title { (title) " — Fedimint Gateway" }
    }
}

pub(crate) fn render_health_strip(gateway_state: &str, lightning_info: &LightningInfo) -> Markup {
    html! {
        div
            id="health-status"
            class="health-strip"
            hx-get=(HEALTH_FRAGMENT_ROUTE)
            hx-trigger="every 30s, gw:poll from:body"
            hx-swap="outerHTML"
            // Lets app.js notice when the Lightning connection is lost
            data-gateway-state=(gateway_state)
        {
            (gateway_status_pill(gateway_state))
            (lightning_sync_pill(gateway_state, lightning_info))
        }
    }
}

fn nav_link(href: &str, active: bool, icon: Markup, label: &str, badge: Option<usize>) -> Markup {
    let class = if active {
        "nav-item active"
    } else {
        "nav-item"
    };
    html! {
        a
            href=(href)
            class=(class)
            hx-get=(href)
            hx-target="#app-main"
            hx-swap="innerHTML show:window:top"
            hx-push-url="true"
        {
            span class="nav-icon" { (icon) }
            span class="nav-label" { (label) }
            @if let Some(count) = badge {
                span class="nav-badge num" { (count) }
            }
        }
    }
}

fn render_sidebar_nav(ctx: &ShellContext, oob: bool) -> Markup {
    html! {
        nav
            id="sidebar-nav"
            class="sidebar-nav"
            aria-label="Primary navigation"
            hx-swap-oob=[if oob { Some("true") } else { None }]
        {
            div {
                div class="nav-section-label" { "Workspace" }
                div class="nav-list" {
                    (nav_link(
                        ROOT_ROUTE,
                        ctx.active == ActiveNav::Overview,
                        icons::home(),
                        "Overview",
                        None,
                    ))
                    (nav_link(
                        FEDERATIONS_VIEW_ROUTE,
                        ctx.active == ActiveNav::Federations,
                        icons::layers(),
                        "Federations",
                        Some(ctx.federations.len()),
                    ))
                    @if !ctx.federations.is_empty() {
                        div class="nav-sublist" {
                            @for fed in &ctx.federations {
                                @let href = format!("/ui/federations/{}", fed.id);
                                @let is_active = ctx.active == ActiveNav::Federation(fed.id);
                                a
                                    href=(href)
                                    class=(if is_active { "nav-subitem active" } else { "nav-subitem" })
                                    hx-get=(href)
                                    hx-target="#app-main"
                                    hx-swap="innerHTML show:window:top"
                                    hx-push-url="true"
                                    title=(if fed.receive_enabled { &fed.name } else { "Receives disabled" })
                                {
                                    span
                                        id=(format!("sidebar-fed-dot-{}", fed.id))
                                        class=(if fed.receive_enabled { "dot dot--success" } else { "dot dot--danger" })
                                    {}
                                    span class="nav-label" { (&fed.name) }
                                }
                            }
                        }
                    }
                }
            }

            div {
                div class="nav-section-label" { "Lightning" }
                div class="nav-list" {
                    (nav_link(
                        LIGHTNING_CHANNELS_VIEW_ROUTE,
                        ctx.active == ActiveNav::LightningChannels,
                        icons::channels(),
                        "Channels",
                        None,
                    ))
                    (nav_link(
                        LIGHTNING_PAYMENTS_VIEW_ROUTE,
                        ctx.active == ActiveNav::LightningPayments,
                        icons::payments(),
                        "Payments",
                        None,
                    ))
                    (nav_link(
                        LIGHTNING_WALLET_VIEW_ROUTE,
                        ctx.active == ActiveNav::LightningWallet,
                        icons::wallet(),
                        "On-Chain Wallet",
                        None,
                    ))
                    (nav_link(
                        LIGHTNING_TXS_VIEW_ROUTE,
                        ctx.active == ActiveNav::LightningTransactions,
                        icons::list(),
                        "Transactions",
                        None,
                    ))
                    (nav_link(
                        LIGHTNING_NODE_VIEW_ROUTE,
                        ctx.active == ActiveNav::LightningNode,
                        icons::server(),
                        "Node & Peers",
                        None,
                    ))
                }
            }

            div {
                div class="nav-section-label" { "Operations" }
                div class="nav-list" {
                    (nav_link(
                        ACTIVITY_VIEW_ROUTE,
                        ctx.active == ActiveNav::Activity,
                        icons::activity(),
                        "Activity & Logs",
                        None,
                    ))
                    (nav_link(
                        SETTINGS_VIEW_ROUTE,
                        ctx.active == ActiveNav::Settings,
                        icons::settings(),
                        "Settings",
                        None,
                    ))
                }
            }
        }
    }
}

fn render_global_overlays() -> Markup {
    html! {
        // Slide-over Action Drawer (used by transactional forms)
        div id="action-drawer" class="drawer-backdrop" hidden {
            div class="drawer-panel" role="dialog" aria-modal="true" aria-labelledby="action-drawer-title" {
                div class="drawer-header" {
                    h2 id="action-drawer-title" class="drawer-title" { "Action" }
                    button
                        type="button"
                        id="action-drawer-close"
                        class="btn btn--ghost btn--icon"
                        data-drawer-close="true"
                        aria-label="Close drawer"
                    {
                        (icons::close())
                    }
                }
                div id="action-drawer-body" class="drawer-body" {}
            }
        }

        // Session Diagnostics / Error History Drawer
        div id="diag-drawer" class="drawer-backdrop" hidden {
            div class="drawer-panel" role="dialog" aria-modal="true" aria-labelledby="diag-drawer-title" {
                div class="drawer-header" {
                    h2 id="diag-drawer-title" class="drawer-title" { "Diagnostics & Error Log" }
                    div class="row-gap" {
                        button type="button" class="btn btn--sm" data-diag-clear="true" { "Clear" }
                        button
                            type="button"
                            class="btn btn--ghost btn--icon"
                            data-diag-close="true"
                            aria-label="Close diagnostics"
                        {
                            (icons::close())
                        }
                    }
                }
                div class="drawer-body" {
                    div id="diag-list" class="stack" {}
                }
            }
        }

        // In-App Confirmation Modal (replaces native browser confirm())
        div id="confirm-modal" class="modal-backdrop" hidden {
            div class="modal-dialog" role="alertdialog" aria-modal="true" aria-labelledby="confirm-modal-title" {
                div class="modal-header" {
                    h2 id="confirm-modal-title" class="drawer-title" { "Confirm Action" }
                    button
                        type="button"
                        class="btn btn--ghost btn--icon"
                        data-confirm-cancel="true"
                        aria-label="Cancel"
                    {
                        (icons::close())
                    }
                }
                div id="confirm-modal-body" class="modal-body" {}
                div class="modal-footer" {
                    button type="button" class="btn" data-confirm-cancel="true" { "Cancel" }
                    button type="button" id="confirm-modal-ok" class="btn btn--danger" data-confirm-ok="true" { "Confirm" }
                }
            }
        }

        // Command & Quick-Jump Palette (Cmd+K / Ctrl+K)
        div id="cmdk-modal" class="modal-backdrop" hidden {
            div class="cmdk-dialog" role="dialog" aria-modal="true" aria-label="Quick command palette" {
                div class="cmdk-input-wrap" {
                    span class="muted" { (icons::search()) }
                    input
                        type="text"
                        id="cmdk-input"
                        class="cmdk-input"
                        placeholder="Jump to workspace, federation, or paste lnbc / lno1 / fed1..."
                        autocomplete="off";
                    button
                        type="button"
                        class="btn btn--ghost btn--icon"
                        data-cmdk-close="true"
                        aria-label="Close command palette"
                    {
                        (icons::close())
                    }
                }
                div id="cmdk-results" class="cmdk-results" {}
                div class="cmdk-footer" {
                    span { "Paste BOLT11, BOLT12, or fed1 invite code to jump straight to action" }
                    span { "↑↓ navigate · ↵ select · Esc close" }
                }
            }
        }

        // Floating Toast Stack
        div id="toast-stack" class="toast-stack" aria-live="polite" {}
    }
}

/// Renders either the full "Node Studio" App Shell or an SPA-like `#app-main`
/// partial swap with OOB updates for the top bar and active sidebar state.
pub(crate) fn render_page(
    headers: &HeaderMap,
    ctx: &ShellContext,
    content: Markup,
) -> Html<String> {
    if is_htmx_main_swap(headers) {
        let partial = html! {
            title { (ctx.page_title) " — Fedimint Gateway" }
            h1 id="topbar-title" class="topbar-title" hx-swap-oob="true" { (ctx.page_title) }
            (render_sidebar_nav(ctx, true))
            (content)
        };
        return Html(partial.into_string());
    }

    let page = html! {
        (DOCTYPE)
        html lang="en" {
            head {
                (common_head(&ctx.page_title))
            }
            body {
                div class="app-shell" {
                    div id="sidebar-backdrop" class="sidebar-backdrop" {}

                    aside id="app-sidebar" class="sidebar" {
                        div class="sidebar-brand" {
                            (gateway_brand_mark("brand-mark--sm"))
                            div class="brand-text" {
                                span class="brand-name" { "Fedimint Gateway" }
                                span class="brand-sub" {
                                    (ctx.lightning_backend)
                                    @if let Some(net) = ctx.network {
                                        " · " (net)
                                    }
                                }
                            }
                        }

                        (render_sidebar_nav(ctx, false))

                        div class="sidebar-footer" {
                            div class="version-block" {
                                span { "v" (ctx.gatewayd_version) }
                                @if let Some(hash) = &ctx.version_hash {
                                    span
                                        class="version-hash"
                                        data-copy=(hash)
                                        title=(format!("Commit {hash} (click to copy)"))
                                    {
                                        (short_version_hash(hash))
                                    }
                                }
                            }
                            form method="post" action=(LOGOUT_ROUTE) {
                                button
                                    type="submit"
                                    class="btn btn--ghost btn--sm"
                                    title="Sign out"
                                {
                                    (icons::logout())
                                    "Sign out"
                                }
                            }
                        }
                    }

                    div class="app-column" {
                        header class="topbar" {
                            div class="topbar-left" {
                                button
                                    type="button"
                                    class="btn btn--ghost btn--icon topbar-menu-btn"
                                    data-sidebar-toggle="true"
                                    aria-label="Open navigation menu"
                                {
                                    (icons::menu())
                                }
                                h1 id="topbar-title" class="topbar-title" { (ctx.page_title) }
                            }

                            div class="topbar-right" {
                                button
                                    type="button"
                                    class="cmdk-trigger"
                                    data-cmdk-open="true"
                                    title="Quick jump or paste invoice / invite code (Ctrl+K / Cmd+K)"
                                {
                                    (icons::search())
                                    span class="cmdk-trigger-label" { "Jump or paste…" }
                                    span class="kbd" { "⌘K" }
                                }

                                (render_health_strip(&ctx.gateway_state, &ctx.lightning_info))

                                div class="segmented" role="group" aria-label="Display unit" {
                                    button type="button" class="segmented-btn" data-unit-choice="btc" { "BTC" }
                                    button type="button" class="segmented-btn active" data-unit-choice="sats" { "sats" }
                                    button type="button" class="segmented-btn" data-unit-choice="msats" { "msats" }
                                }

                                (theme_toggle_button())

                                button
                                    type="button"
                                    class="btn btn--ghost btn--sm diag-btn"
                                    data-diag-open="true"
                                    title="Open diagnostics and error log"
                                {
                                    (icons::alert_triangle())
                                    span id="diag-count" class="diag-count" hidden { "0" }
                                }
                            }
                        }

                        div id="conn-banner" class="conn-banner" role="alert" hidden {
                            div class="conn-banner-msg" {
                                (icons::alert_triangle())
                                span id="conn-banner-text" {
                                    "Cannot reach gatewayd — the daemon may be restarting or offline."
                                }
                            }
                            button type="button" class="btn btn--sm" data-retry-health="true" {
                                (icons::refresh())
                                "Retry now"
                            }
                        }

                        main id="app-main" class="app-main" {
                            (content)
                        }
                    }
                }

                (render_global_overlays())
            }
        }
    };

    Html(page.into_string())
}

/// Standalone centered shell used for Login and Unconfigured Setup/Recovery.
pub(crate) fn render_auth_shell(
    title: &str,
    subtitle: &str,
    wide: bool,
    version: &str,
    content: Markup,
) -> Html<String> {
    let card_class = if wide {
        "auth-card auth-card--wide"
    } else {
        "auth-card"
    };

    let page = html! {
        (DOCTYPE)
        html lang="en" {
            head {
                (common_head(title))
            }
            body {
                div class="auth-shell" {
                    div class="auth-corner-controls" {
                        (theme_toggle_button())
                        button
                            type="button"
                            class="btn btn--ghost btn--sm diag-btn"
                            data-diag-open="true"
                            title="Open diagnostics and error log"
                        {
                            (icons::alert_triangle())
                            span id="diag-count" class="diag-count" hidden { "0" }
                        }
                    }

                    div class=(card_class) {
                        div class="auth-brand" {
                            (gateway_brand_mark("brand-mark--lg"))
                            div {
                                h1 class="auth-title" { (title) }
                                p class="auth-subtitle" { (subtitle) }
                            }
                        }
                        (content)
                    }

                    div class="auth-footer" {
                        "Fedimint Gateway · v" (version)
                    }
                }

                (render_global_overlays())
            }
        }
    };

    Html(page.into_string())
}
