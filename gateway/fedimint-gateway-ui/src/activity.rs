use std::fmt::Display;
use std::str::FromStr as _;
use std::time::{Duration, UNIX_EPOCH};

use axum::extract::{RawQuery, State};
use axum::http::HeaderMap;
use axum::response::{Html, IntoResponse};
use fedimint_core::config::FederationId;
use fedimint_core::core::ModuleKind;
use fedimint_core::time::now;
use fedimint_eventlog::{Event, EventKind, EventLogId, PersistedLogEntry};
use fedimint_gateway_common::{
    FederationInfo, ModuleEvent, PaymentLogPayload, PaymentLogResponse, PaymentStats,
    PaymentSummaryPayload, PaymentSummaryResponse,
};
use fedimint_gwv2_client::events::{
    CompleteLightningPaymentSucceeded, IncomingPaymentFailed, IncomingPaymentStarted,
    IncomingPaymentSucceeded, OutgoingPaymentFailed, OutgoingPaymentStarted,
    OutgoingPaymentSucceeded,
};
use fedimint_logging::LOG_GATEWAY_UI;
use fedimint_mint_client::events::{OOBNotesReissued, OOBNotesSpent};
use fedimint_mintv2_client as mintv2;
use fedimint_ui_common::UiState;
use fedimint_ui_common::auth::UserAuth;
use fedimint_wallet_client::events::{DepositConfirmed, WithdrawRequest};
use fedimint_walletv2_client::events as walletv2;
use maud::{Markup, html};
use tracing::debug;

use crate::components::{amount_span, banner, error_card};
use crate::error::{UiError, hx_error_trigger};
use crate::format::{
    abbreviate_middle, format_duration, format_msats_default, format_utc_timestamp_usecs,
    format_with_commas,
};
use crate::layout::{ActiveNav, ShellContext, render_page};
use crate::{ACTIVITY_VIEW_ROUTE, DynGatewayApi, FEDERATIONS_VIEW_ROUTE, PAYMENT_LOG_ROUTE, icons};

const PAGINATION_SIZE: usize = 10;

/// An event the UI can show and filter by.
struct EventFilter {
    label: &'static str,
    /// Set for events whose kind is also used by other modules. `payment-send`
    /// for example is logged by the mint and wallet modules, v1 and v2.
    module: Option<ModuleKind>,
    kind: EventKind,
}

impl EventFilter {
    const fn any_module<E: Event>(label: &'static str) -> Self {
        Self {
            label,
            module: None,
            kind: E::KIND,
        }
    }

    const fn one_module<E: Event>(label: &'static str) -> Self {
        Self {
            label,
            module: E::MODULE,
            kind: E::KIND,
        }
    }

    /// Value identifying this event in the `event_kinds` query parameter.
    fn query_value(&self) -> String {
        match &self.module {
            Some(module) => module_event_query_value(module, &self.kind),
            None => self.kind.to_string(),
        }
    }
}

const LIGHTNING_EVENTS: &[EventFilter] = &[
    EventFilter::any_module::<OutgoingPaymentStarted>("Outgoing Started"),
    EventFilter::any_module::<OutgoingPaymentSucceeded>("Outgoing Succeeded"),
    EventFilter::any_module::<OutgoingPaymentFailed>("Outgoing Failed"),
    EventFilter::any_module::<IncomingPaymentStarted>("Incoming Started"),
    EventFilter::any_module::<IncomingPaymentSucceeded>("Incoming Succeeded"),
    EventFilter::any_module::<IncomingPaymentFailed>("Incoming Failed"),
    EventFilter::any_module::<CompleteLightningPaymentSucceeded>("Complete LN Payment"),
];

/// Wallet events. The first two are logged by the v1 wallet module, the others
/// by walletv2.
const WALLET_EVENTS: &[EventFilter] = &[
    EventFilter::any_module::<WithdrawRequest>("Withdraw Request"),
    EventFilter::any_module::<DepositConfirmed>("Deposit Confirmed"),
    EventFilter::one_module::<walletv2::SendPaymentEvent>("Withdrawal Started"),
    EventFilter::one_module::<walletv2::SendPaymentUpdateEvent>("Withdrawal Result"),
    EventFilter::one_module::<walletv2::ReceivePaymentEvent>("Deposit Started"),
    EventFilter::one_module::<walletv2::ReceivePaymentUpdateEvent>("Deposit Result"),
];

/// E-cash events. The first two are logged by the v1 mint module, the others by
/// mintv2.
const ECASH_EVENTS: &[EventFilter] = &[
    EventFilter::any_module::<OOBNotesSpent>("Notes Spent"),
    EventFilter::any_module::<OOBNotesReissued>("Notes Reissued"),
    EventFilter::one_module::<mintv2::SendPaymentEvent>("E-cash Spent"),
    EventFilter::one_module::<mintv2::ReceivePaymentEvent>("E-cash Receive Started"),
    EventFilter::one_module::<mintv2::ReceivePaymentUpdateEvent>("E-cash Receive Result"),
];

/// Payload fields holding e-cash that whoever sees it may be able to redeem.
const ECASH_PAYLOAD_FIELDS: &[&str] = &["ecash", "oob_notes"];

fn module_event_query_value(module: &ModuleKind, kind: &EventKind) -> String {
    format!("{module}/{kind}")
}

/// The events a payment log request asks for.
#[derive(Clone, Default)]
pub(crate) struct EventSelection {
    pub(crate) event_kinds: Vec<EventKind>,
    pub(crate) module_events: Vec<ModuleEvent>,
}

impl EventSelection {
    /// Every event the UI knows about.
    pub(crate) fn all() -> Self {
        let mut selection = Self::default();
        for filter in LIGHTNING_EVENTS
            .iter()
            .chain(WALLET_EVENTS)
            .chain(ECASH_EVENTS)
        {
            selection.push_query_value(&filter.query_value());
        }
        selection
    }

    fn is_empty(&self) -> bool {
        self.event_kinds.is_empty() && self.module_events.is_empty()
    }

    fn push_query_value(&mut self, value: &str) {
        match value.split_once('/') {
            Some((module, kind)) => self.module_events.push(ModuleEvent {
                module: ModuleKind::clone_from_str(module),
                kind: EventKind::from(kind.to_owned()),
            }),
            None => self.event_kinds.push(EventKind::from(value.to_owned())),
        }
    }

    fn query_values(&self) -> impl Iterator<Item = String> + '_ {
        self.event_kinds.iter().map(ToString::to_string).chain(
            self.module_events
                .iter()
                .map(|event| module_event_query_value(&event.module, &event.kind)),
        )
    }
}

/// Decodes `entry` if it is an `E` logged by the module that defines `E`.
fn decode_module_event<E: Event>(entry: &PersistedLogEntry) -> Option<E> {
    let raw = entry.as_raw();
    if raw.kind != E::KIND || raw.module_kind() != E::MODULE.as_ref() {
        return None;
    }
    raw.to_event()
}

/// Label and pill class for events of the v2 wallet and mint modules.
fn v2_event_badge(entry: &PersistedLogEntry) -> Option<(&'static str, &'static str)> {
    if decode_module_event::<walletv2::SendPaymentEvent>(entry).is_some() {
        return Some(("Withdrawal Started", "pill pill--info"));
    }
    if let Some(event) = decode_module_event::<walletv2::SendPaymentUpdateEvent>(entry) {
        return Some(match event.status {
            walletv2::SendPaymentStatus::Success(_) => {
                ("Withdrawal Succeeded", "pill pill--success")
            }
            walletv2::SendPaymentStatus::Aborted => ("Withdrawal Aborted", "pill pill--danger"),
        });
    }
    if decode_module_event::<walletv2::ReceivePaymentEvent>(entry).is_some() {
        return Some(("Deposit Started", "pill pill--info"));
    }
    if let Some(event) = decode_module_event::<walletv2::ReceivePaymentUpdateEvent>(entry) {
        return Some(match event.status {
            walletv2::ReceivePaymentStatus::Success => ("Deposit Succeeded", "pill pill--success"),
            walletv2::ReceivePaymentStatus::Aborted => ("Deposit Aborted", "pill pill--danger"),
        });
    }
    if decode_module_event::<mintv2::SendPaymentEvent>(entry).is_some() {
        return Some(("E-cash Spent", "pill pill--accent"));
    }
    if decode_module_event::<mintv2::ReceivePaymentEvent>(entry).is_some() {
        return Some(("E-cash Receive Started", "pill pill--info"));
    }
    if let Some(event) = decode_module_event::<mintv2::ReceivePaymentUpdateEvent>(entry) {
        return Some(match event.status {
            mintv2::ReceivePaymentStatus::Success => ("E-cash Received", "pill pill--success"),
            mintv2::ReceivePaymentStatus::Rejected => ("E-cash Rejected", "pill pill--danger"),
        });
    }
    None
}

/// Renders a human-readable, semantically colored pill for a structured event
/// kind.
pub(crate) fn render_event_badge(entry: &PersistedLogEntry) -> Markup {
    let kind = &entry.as_raw().kind;
    let (label, pill_class) = if let Some(badge) = v2_event_badge(entry) {
        badge
    } else if *kind == OutgoingPaymentSucceeded::KIND {
        ("Outgoing Succeeded", "pill pill--success")
    } else if *kind == IncomingPaymentSucceeded::KIND {
        ("Incoming Succeeded", "pill pill--success")
    } else if *kind == CompleteLightningPaymentSucceeded::KIND {
        ("Complete LN Payment", "pill pill--success")
    } else if *kind == OutgoingPaymentFailed::KIND {
        ("Outgoing Failed", "pill pill--danger")
    } else if *kind == IncomingPaymentFailed::KIND {
        ("Incoming Failed", "pill pill--danger")
    } else if *kind == OutgoingPaymentStarted::KIND {
        ("Outgoing Started", "pill pill--info")
    } else if *kind == IncomingPaymentStarted::KIND {
        ("Incoming Started", "pill pill--info")
    } else if *kind == DepositConfirmed::KIND {
        ("Deposit Confirmed", "pill pill--warning")
    } else if *kind == WithdrawRequest::KIND {
        ("Withdraw Request", "pill pill--warning")
    } else if *kind == OOBNotesSpent::KIND {
        ("Notes Spent", "pill pill--accent")
    } else if *kind == OOBNotesReissued::KIND {
        ("Notes Reissued", "pill pill--accent")
    } else {
        return html! {
            span class="pill mono" { (kind) }
        };
    };

    html! {
        span class=(pill_class) title=(kind.to_string()) { (label) }
    }
}

/// Extracts a concise operator-friendly summary from a persisted event's JSON
/// payload so logs are scannable at a glance without opening raw JSON.
pub(crate) fn summarize_event_payload(entry: &PersistedLogEntry) -> Option<String> {
    if let Some(summary) = summarize_walletv2_event(entry) {
        return Some(summary);
    }

    let val: serde_json::Value = serde_json::from_slice(&entry.as_raw().payload).ok()?;
    let obj = val.as_object()?;
    let mut parts = Vec::new();

    for key in [
        "amount_msats",
        "amount",
        "outgoing_amount",
        "incoming_amount",
        "fee",
        "fees",
    ] {
        if let Some(msats) = obj.get(key).and_then(serde_json::Value::as_u64) {
            let label = if key.contains("fee") { "Fee" } else { "Amount" };
            parts.push(format!("{label}: {}", format_msats_default(msats)));
            if parts.len() == 2 {
                break;
            }
        }
    }

    for key in ["payment_hash", "txid", "contract_id", "operation_id"] {
        if let Some(s) = obj.get(key).and_then(serde_json::Value::as_str)
            && !s.is_empty()
        {
            parts.push(format!("{key}: {}", abbreviate_middle(s, 6, 6)));
            break;
        }
    }

    if let Some(reason) = obj
        .get("error")
        .or_else(|| obj.get("reason"))
        .and_then(serde_json::Value::as_str)
        && !reason.is_empty()
    {
        let trimmed: String = reason.chars().take(64).collect();
        parts.push(trimmed);
    }

    if parts.is_empty() {
        None
    } else {
        Some(parts.join(" · "))
    }
}

/// Summarizes walletv2 events, whose amounts are in sats rather than msats and
/// whose transaction id is nested in the payment status.
fn summarize_walletv2_event(entry: &PersistedLogEntry) -> Option<String> {
    let summarize = |value: bitcoin::Amount, fee: bitcoin::Amount| {
        format!(
            "Amount: {} sats · Fee: {} sats",
            format_with_commas(value.to_sat()),
            format_with_commas(fee.to_sat())
        )
    };

    if let Some(event) = decode_module_event::<walletv2::SendPaymentEvent>(entry) {
        return Some(summarize(event.value, event.fee));
    }
    if let Some(event) = decode_module_event::<walletv2::ReceivePaymentEvent>(entry) {
        return Some(summarize(event.value, event.fee));
    }
    if let Some(event) = decode_module_event::<walletv2::SendPaymentUpdateEvent>(entry)
        && let walletv2::SendPaymentStatus::Success(txid) = event.status
    {
        return Some(format!(
            "txid: {}",
            abbreviate_middle(&txid.to_string(), 6, 6)
        ));
    }
    None
}

/// Pretty-prints an event for the details view, leaving out any e-cash in it.
fn event_details_json(entry: &PersistedLogEntry) -> String {
    let Ok(mut json) = serde_json::to_value(entry) else {
        return "<invalid json>".to_owned();
    };

    if let Some(payload) = json
        .get_mut("payload")
        .and_then(serde_json::Value::as_object_mut)
    {
        for field in ECASH_PAYLOAD_FIELDS {
            if let Some(ecash) = payload.get_mut(*field) {
                *ecash = "<hidden: redeemable e-cash>".into();
            }
        }
    }

    serde_json::to_string_pretty(&json).unwrap_or_else(|_| "<invalid json>".to_owned())
}

/// Renders the Activity & Logs workspace (`/ui/activity`).
pub(crate) async fn activity_view_handler<E: Display>(
    State(state): State<UiState<DynGatewayApi<E>>>,
    _auth: UserAuth,
    headers: HeaderMap,
    RawQuery(raw_query): RawQuery,
) -> impl IntoResponse {
    debug!(target: LOG_GATEWAY_UI, "Loading Activity & Logs workspace");
    let version = state.api.gatewayd_version();
    let (_, network) = state.api.get_chain_source().await;

    let gateway_info = match state.api.handle_get_info().await {
        Ok(info) => info,
        Err(err) => {
            let ui_err = UiError::from_gateway_error(
                "Failed to fetch gateway info",
                ACTIVITY_VIEW_ROUTE,
                err,
            );
            let ctx = ShellContext::fallback(ActiveNav::Activity, "Activity & Logs", version);
            return render_page(&headers, &ctx, error_card(&ui_err)).into_response();
        }
    };

    let ctx = ShellContext::from_info(
        ActiveNav::Activity,
        "Activity & Logs",
        version,
        Some(network),
        &gateway_info,
    );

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

    let summary_result = state
        .api
        .handle_payment_summary_msg(PaymentSummaryPayload {
            start_millis,
            end_millis,
        })
        .await;

    let parsed_query = parse_payment_log_query(raw_query.as_deref());
    let requested_fed_id = parsed_query
        .federation_id
        .as_deref()
        .and_then(|s| FederationId::from_str(s).ok())
        .filter(|id| {
            gateway_info
                .federations
                .iter()
                .any(|f| f.federation_id == *id)
        });

    let initial_fed_id =
        requested_fed_id.or_else(|| gateway_info.federations.first().map(|f| f.federation_id));
    let all_events = EventSelection::all();
    let initial_log_markup = match initial_fed_id {
        Some(fed_id) => {
            let log_res = state
                .api
                .handle_payment_log_msg(PaymentLogPayload {
                    end_position: None,
                    pagination_size: PAGINATION_SIZE,
                    federation_id: fed_id,
                    event_kinds: all_events.event_kinds.clone(),
                    module_events: all_events.module_events.clone(),
                })
                .await;
            render_payment_log_result(&log_res, fed_id, None, &all_events)
        }
        None => html! {
            div class="empty-state" {
                div class="empty-icon" { (icons::activity()) }
                p class="empty-title" { "No federations connected" }
                p class="empty-desc" {
                    "Connect a federation to inspect its structured payment, wallet, and ecash event log."
                }
                a
                    href=(FEDERATIONS_VIEW_ROUTE)
                    class="btn btn--primary btn--sm"
                    hx-get=(FEDERATIONS_VIEW_ROUTE)
                    hx-target="#app-main"
                    hx-swap="innerHTML show:window:top"
                    hx-push-url="true"
                {
                    "Go to Federations"
                }
            }
        },
    };

    let content = html! {
        div class="stack" {
            div class="page-header" {
                div {
                    h2 class="page-title" { "Activity & Logs" }
                    p class="page-subtitle" {
                        "24-hour Lightning payment throughput, fees, latency metrics, and per-federation event inspection."
                    }
                }
            }

            (render_summary_section(&summary_result))

            (render_payment_log_section(
                &gateway_info.federations,
                initial_fed_id,
                initial_log_markup,
            ))
        }
    };

    render_page(&headers, &ctx, content).into_response()
}

fn render_summary_section<E: Display>(summary: &Result<PaymentSummaryResponse, E>) -> Markup {
    html! {
        section class="card" {
            div class="card-header" {
                h3 class="card-title" { "Payment Summary (Last 24h)" }
                span class="pill" { "Rolling 24h window" }
            }
            div class="card-body" {
                @match summary {
                    Ok(s) => {
                        div class="grid-2" {
                            (render_stats_panel("Outgoing Payments", &s.outgoing, "pill--info"))
                            (render_stats_panel("Incoming Payments", &s.incoming, "pill--success"))
                        }
                    }
                    Err(err) => {
                        @let ui_err = UiError::from_gateway_error(
                            "Failed to load 24h payment summary",
                            ACTIVITY_VIEW_ROUTE,
                            err,
                        );
                        (error_card(&ui_err))
                    }
                }
            }
        }
    }
}

fn render_stats_panel(title: &str, stats: &PaymentStats, badge_class: &str) -> Markup {
    let total_attempts = stats.total_success.saturating_add(stats.total_failure);
    let success_rate = if 0 < total_attempts {
        format!(
            "{:.1}%",
            (stats.total_success as f64 / total_attempts as f64) * 100.0
        )
    } else {
        "—".to_owned()
    };

    html! {
        div class="rail-card" {
            div class="row-between" style="margin-bottom: 0.7rem;" {
                strong { (title) }
                span class=(format!("pill {badge_class} num")) {
                    "Success rate: " (success_rate)
                }
            }
            div class="kpi-list" {
                div class="kpi-row" {
                    span class="kpi-label" { "Succeeded" }
                    span class="kpi-val num" style="color: var(--success);" { (stats.total_success) }
                }
                div class="kpi-row" {
                    span class="kpi-label" { "Failed" }
                    span class="kpi-val num" style=(if 0 < stats.total_failure { "color: var(--danger);" } else { "" }) {
                        (stats.total_failure)
                    }
                }
                div class="kpi-row" {
                    span class="kpi-label" { "Total Fees" }
                    span class="kpi-val" { (amount_span(stats.total_fees.msats)) }
                }
                div class="kpi-row" {
                    span class="kpi-label" { "Average Latency" }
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

fn render_payment_log_section(
    federations: &[FederationInfo],
    selected_fed: Option<FederationId>,
    initial_content: Markup,
) -> Markup {
    html! {
        section class="card" {
            div class="card-header" {
                h3 class="card-title" { "Federation Payment Events" }
                span class="pill" { "Page size: " (PAGINATION_SIZE) }
            }
            div class="card-body stack" {
                @if !federations.is_empty() {
                    form id="payment-log-form" class="stack" {
                        div class="log-toolbar" {
                            div class="field" style="flex: 1; min-width: 220px;" {
                                label class="field-label" for="payment-log-fed" { "Federation" }
                                select
                                    id="payment-log-fed"
                                    class="select"
                                    name="federation_id"
                                    hx-get=(PAYMENT_LOG_ROUTE)
                                    hx-trigger="change"
                                    hx-target="#payment-log-content"
                                    hx-include="#payment-log-form"
                                {
                                    @for fed in federations {
                                        @let name = fed.federation_name.clone()
                                            .filter(|s| !s.trim().is_empty())
                                            .unwrap_or_else(|| abbreviate_middle(&fed.federation_id.to_string(), 8, 6));
                                        option
                                            value=(fed.federation_id.to_string())
                                            selected[selected_fed == Some(fed.federation_id)]
                                        {
                                            (name)
                                        }
                                    }
                                }
                            }

                            div class="row-gap" style="align-self: flex-end;" {
                                button
                                    type="button"
                                    id="payment-log-refresh-btn"
                                    class="btn"
                                    hx-get=(PAYMENT_LOG_ROUTE)
                                    hx-target="#payment-log-content"
                                    hx-include="#payment-log-form"
                                {
                                    (icons::refresh())
                                    "Refresh"
                                }
                            }
                        }

                        // Instant 1-click category strip
                        div class="row-between" {
                            div class="quick-chips" role="group" aria-label="Quick event category filters" {
                                button type="button" class="chip-btn active" data-log-category="all" { "All Events" }
                                button type="button" class="chip-btn" data-log-category="lightning" { "Lightning (" (LIGHTNING_EVENTS.len()) ")" }
                                button type="button" class="chip-btn" data-log-category="wallet" { "Wallet (" (WALLET_EVENTS.len()) ")" }
                                button type="button" class="chip-btn" data-log-category="ecash" { "E-cash (" (ECASH_EVENTS.len()) ")" }
                            }
                            button
                                type="button"
                                class="btn btn--ghost btn--sm"
                                data-toggle-hidden="advanced-event-filters"
                            {
                                "Customize " (LIGHTNING_EVENTS.len() + WALLET_EVENTS.len() + ECASH_EVENTS.len()) " event kinds"
                            }
                        }

                        div id="advanced-event-filters" class="filter-panel" hidden {
                            div class="filter-panel-body stack" style="border-top: none;" {
                                (render_event_category("Lightning", "lightning", LIGHTNING_EVENTS))
                                (render_event_category("Wallet", "wallet", WALLET_EVENTS))
                                (render_event_category("E-cash", "ecash", ECASH_EVENTS))

                                div class="row-gap" {
                                    button
                                        type="button"
                                        class="btn btn--primary btn--sm"
                                        hx-get=(PAYMENT_LOG_ROUTE)
                                        hx-target="#payment-log-content"
                                        hx-include="#payment-log-form"
                                    {
                                        "Apply Custom Filters"
                                    }
                                }
                            }
                        }
                    }
                }

                div id="payment-log-content" {
                    (initial_content)
                }
            }
        }
    }
}

fn render_event_category(title: &str, group_key: &str, events: &[EventFilter]) -> Markup {
    html! {
        div class="stack" style="gap: 0.45rem;" {
            div class="row-between" {
                strong style="font-size: 0.84rem;" { (title) }
                div class="row-gap" style="gap: 0.35rem;" {
                    button
                        type="button"
                        class="btn btn--sm btn--ghost"
                        data-toggle-group=(group_key)
                        data-toggle-state="true"
                    {
                        "All"
                    }
                    button
                        type="button"
                        class="btn btn--sm btn--ghost"
                        data-toggle-group=(group_key)
                        data-toggle-state="false"
                    {
                        "None"
                    }
                }
            }
            div class="chip-grid" {
                @for filter in events {
                    label class="filter-chip" {
                        input
                            type="checkbox"
                            class=(format!("event-group-{group_key}"))
                            name="event_kinds"
                            value=(filter.query_value())
                            checked;
                        span { (filter.label) }
                    }
                }
            }
        }
    }
}

struct ParsedLogQuery {
    federation_id: Option<String>,
    end_position_raw: Option<String>,
    events: EventSelection,
}

fn parse_payment_log_query(query: Option<&str>) -> ParsedLogQuery {
    let mut parsed = ParsedLogQuery {
        federation_id: None,
        end_position_raw: None,
        events: EventSelection::default(),
    };
    let Some(query) = query else {
        return parsed;
    };

    for (key, value) in url::form_urlencoded::parse(query.as_bytes()) {
        match key.as_ref() {
            "federation_id" if parsed.federation_id.is_none() => {
                let v = value.trim();
                if !v.is_empty() {
                    parsed.federation_id = Some(v.to_owned());
                }
            }
            "end_position" if parsed.end_position_raw.is_none() => {
                let v = value.trim();
                if !v.is_empty() {
                    parsed.end_position_raw = Some(v.to_owned());
                }
            }
            "event_kinds" | "event_kinds[]" => {
                let v = value.trim();
                if !v.is_empty() {
                    parsed.events.push_query_value(v);
                }
            }
            _ => {}
        }
    }
    parsed
}

fn build_payment_log_url(
    federation_id: FederationId,
    end_position: Option<EventLogId>,
    events: &EventSelection,
) -> String {
    let mut ser = url::form_urlencoded::Serializer::new(String::new());
    ser.append_pair("federation_id", &federation_id.to_string());
    if let Some(pos) = end_position {
        ser.append_pair("end_position", &u64::from(pos).to_string());
    }
    for value in events.query_values() {
        ser.append_pair("event_kinds", &value);
    }
    format!("{PAYMENT_LOG_ROUTE}?{}", ser.finish())
}

/// Paginated payment log fragment handler (`GET /ui/payment-log`).
pub(crate) async fn payment_log_fragment_handler<E: Display>(
    State(state): State<UiState<DynGatewayApi<E>>>,
    _auth: UserAuth,
    RawQuery(raw_query): RawQuery,
) -> impl IntoResponse {
    let parsed = parse_payment_log_query(raw_query.as_deref());

    let Some(fed_raw) = parsed.federation_id else {
        let markup = banner(
            "warning",
            Some("No federation selected"),
            "Choose a federation from the selector above to load payment events.",
        );
        return Html(markup.into_string()).into_response();
    };

    let federation_id = match FederationId::from_str(&fed_raw) {
        Ok(id) => id,
        Err(err) => {
            let ui_err = UiError::validation(
                "Invalid federation ID",
                PAYMENT_LOG_ROUTE,
                format!("Could not parse federation_id '{fed_raw}': {err}"),
            );
            let trigger = hx_error_trigger(&ui_err);
            return (
                [("HX-Trigger", trigger)],
                Html(error_card(&ui_err).into_string()),
            )
                .into_response();
        }
    };

    let end_position = match parsed.end_position_raw {
        None => None,
        Some(raw) => match EventLogId::from_str(&raw) {
            Ok(id) => Some(id),
            Err(_) => {
                let ui_err = UiError::validation(
                    "Invalid pagination cursor",
                    PAYMENT_LOG_ROUTE,
                    format!("Expected a non-negative event log ID for end_position (got '{raw}')."),
                );
                let trigger = hx_error_trigger(&ui_err);
                return (
                    [("HX-Trigger", trigger)],
                    Html(error_card(&ui_err).into_string()),
                )
                    .into_response();
            }
        },
    };

    let events = if parsed.events.is_empty() {
        EventSelection::all()
    } else {
        parsed.events
    };

    let result = state
        .api
        .handle_payment_log_msg(PaymentLogPayload {
            end_position,
            pagination_size: PAGINATION_SIZE,
            federation_id,
            event_kinds: events.event_kinds.clone(),
            module_events: events.module_events.clone(),
        })
        .await;

    let markup = render_payment_log_result(&result, federation_id, end_position, &events);
    Html(markup.into_string()).into_response()
}

fn render_payment_log_result<E: Display>(
    result: &Result<PaymentLogResponse, E>,
    federation_id: FederationId,
    current_end_position: Option<EventLogId>,
    events: &EventSelection,
) -> Markup {
    match result {
        Err(err) => {
            let ui_err = UiError::from_gateway_error(
                "Failed to load payment event log",
                PAYMENT_LOG_ROUTE,
                err,
            );
            error_card(&ui_err)
        }
        Ok(PaymentLogResponse(entries)) if entries.is_empty() => {
            let reset_url = build_payment_log_url(federation_id, None, events);
            html! {
                div class="empty-state" {
                    div class="empty-icon" { (icons::activity()) }
                    p class="empty-title" { "No payment events found" }
                    p class="empty-desc" {
                        "No events matched this federation and filter selection."
                    }
                    @if current_end_position.is_some() {
                        button
                            type="button"
                            class="btn btn--sm"
                            hx-get=(reset_url)
                            hx-target="#payment-log-content"
                        {
                            "Reset to Newest"
                        }
                    }
                }
            }
        }
        Ok(PaymentLogResponse(entries)) => {
            let next_end_position = entries
                .last()
                .expect("entries verified non-empty")
                .id()
                .checked_sub(1);
            let reset_url = build_payment_log_url(federation_id, None, events);

            html! {
                div class="stack" {
                    div class="table-wrap" {
                        table class="data-table" {
                            thead {
                                tr {
                                    th { "ID" }
                                    th { "Event" }
                                    th { "Summary" }
                                    th { "Timestamp (UTC)" }
                                    th style="text-align: right;" { "JSON" }
                                }
                            }
                            tbody {
                                @for (idx, entry) in entries.iter().enumerate() {
                                    @let detail_row_id = format!("payment-details-{idx}");
                                    @let raw = entry.as_raw();
                                    @let summary = summarize_event_payload(entry);
                                    @let pretty_json = event_details_json(entry);
                                    tr {
                                        td class="mono num muted" { "#" (u64::from(entry.id())) }
                                        td {
                                            (render_event_badge(entry))
                                        }
                                        td class="secondary" style="font-size: 0.8rem; max-width: 280px;" {
                                            @if let Some(s) = summary {
                                                span class="num" { (s) }
                                            } @else {
                                                span class="muted" { "—" }
                                            }
                                        }
                                        td class="num" style="white-space: nowrap;" {
                                            (format_utc_timestamp_usecs(raw.ts_usecs))
                                        }
                                        td style="text-align: right;" {
                                            button
                                                type="button"
                                                class="btn btn--sm"
                                                data-toggle-hidden=(detail_row_id)
                                            {
                                                "Details"
                                            }
                                        }
                                    }
                                    tr id=(detail_row_id) hidden {
                                        td colspan="5" {
                                            div class="event-json-box" {
                                                div class="row-between" style="margin-bottom: 0.45rem;" {
                                                    span class="treasury-label" { "Structured Event JSON" }
                                                    button
                                                        type="button"
                                                        class="btn btn--sm"
                                                        data-copy=(pretty_json)
                                                        data-copy-label="true"
                                                    {
                                                        (icons::copy())
                                                        "Copy JSON"
                                                    }
                                                }
                                                pre class="event-json-pre" { (pretty_json) }
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }

                    div class="row-between" {
                        div {
                            @if current_end_position.is_some() {
                                button
                                    type="button"
                                    class="btn btn--sm"
                                    hx-get=(reset_url)
                                    hx-target="#payment-log-content"
                                {
                                    "Reset to Newest"
                                }
                            }
                        }
                        div {
                            @if let Some(next_pos) = next_end_position {
                                @let next_url = build_payment_log_url(federation_id, Some(next_pos), events);
                                button
                                    type="button"
                                    class="btn btn--sm btn--primary"
                                    hx-get=(next_url)
                                    hx-target="#payment-log-content"
                                {
                                    "Older Events (Next)"
                                    (icons::chevron_right())
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}
