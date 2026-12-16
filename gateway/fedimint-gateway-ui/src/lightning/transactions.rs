use std::collections::HashMap;
use std::fmt::Display;
use std::time::{Duration, UNIX_EPOCH};

use axum::extract::{Query, State};
use axum::http::HeaderMap;
use axum::response::{Html, IntoResponse};
use chrono::offset::LocalResult;
use chrono::{DateTime, NaiveDateTime, TimeZone as _, Utc};
use fedimint_core::time::now;
use fedimint_gateway_common::{
    ListTransactionsPayload, ListTransactionsResponse, PaymentDetails, PaymentDirection,
    PaymentKind, PaymentStatus,
};
use fedimint_logging::LOG_GATEWAY_UI;
use fedimint_ui_common::UiState;
use fedimint_ui_common::auth::UserAuth;
use maud::{Markup, html};
use tracing::debug;

use crate::components::{amount_span, banner, copyable_inline, error_card};
use crate::error::UiError;
use crate::format::abbreviate_middle;
use crate::layout::{ActiveNav, render_page};
use crate::lightning::load_lightning_shell;
use crate::{DynGatewayApi, LIGHTNING_TXS_VIEW_ROUTE, TRANSACTIONS_FRAGMENT_ROUTE, icons};

const SECS_24H: u64 = 60 * 60 * 24;
pub(crate) const SECS_7D: u64 = SECS_24H * 7;
pub(crate) const SECS_30D: u64 = SECS_24H * 30;

fn parse_utc_datetime_local(raw: &str) -> Option<u64> {
    let trimmed = raw.trim();
    let naive = NaiveDateTime::parse_from_str(trimmed, "%Y-%m-%dT%H:%M:%S")
        .or_else(|_| NaiveDateTime::parse_from_str(trimmed, "%Y-%m-%dT%H:%M"))
        .ok()?;
    let dt: DateTime<Utc> = Utc.from_utc_datetime(&naive);
    u64::try_from(dt.timestamp()).ok()
}

fn format_datetime_local_utc(secs: u64) -> String {
    match Utc.timestamp_opt(secs as i64, 0) {
        LocalResult::Single(dt) => dt.format("%Y-%m-%dT%H:%M:%S").to_string(),
        _ => "1970-01-01T00:00:00".to_owned(),
    }
}

fn format_display_utc(secs: u64) -> String {
    match Utc.timestamp_opt(secs as i64, 0) {
        LocalResult::Single(dt) => dt.format("%Y-%m-%d %H:%M:%S UTC").to_string(),
        _ => "1970-01-01 00:00:00 UTC".to_owned(),
    }
}

fn default_range_secs(window_secs: u64) -> (u64, u64) {
    let now_ts = now();
    let end_secs = now_ts
        .duration_since(UNIX_EPOCH)
        .expect("System time is after UNIX_EPOCH")
        .as_secs();
    let start_secs = now_ts
        .checked_sub(Duration::from_secs(window_secs))
        .unwrap_or(UNIX_EPOCH)
        .duration_since(UNIX_EPOCH)
        .expect("Start time is after UNIX_EPOCH")
        .as_secs();
    // The end of the range is exclusive, so shift the window to include payments
    // made this second.
    (start_secs + 1, end_secs + 1)
}

/// Lists transactions within the time range, newest first.
async fn fetch_transactions<E>(
    api: &DynGatewayApi<E>,
    start_secs: u64,
    end_secs: u64,
) -> Result<ListTransactionsResponse, E> {
    let mut response = api
        .handle_list_transactions_msg(ListTransactionsPayload {
            start_secs,
            end_secs,
        })
        .await?;
    response
        .transactions
        .sort_by_key(|tx| std::cmp::Reverse(tx.timestamp_secs));
    Ok(response)
}

/// Lists the newest `limit` transactions within the last `window_secs` that
/// match `filter`.
pub(crate) async fn fetch_recent_transactions<E>(
    api: &DynGatewayApi<E>,
    window_secs: u64,
    limit: usize,
    filter: impl Fn(&PaymentDetails) -> bool,
) -> Result<Vec<PaymentDetails>, E> {
    let (start_secs, end_secs) = default_range_secs(window_secs);
    let response = fetch_transactions(api, start_secs, end_secs).await?;
    Ok(response
        .transactions
        .into_iter()
        .filter(filter)
        .take(limit)
        .collect())
}

/// Renders the Lightning -> Transactions workspace
/// (`/ui/lightning/transactions`).
pub(crate) async fn transactions_view_handler<E: Display>(
    State(state): State<UiState<DynGatewayApi<E>>>,
    _auth: UserAuth,
    headers: HeaderMap,
) -> impl IntoResponse {
    debug!(target: LOG_GATEWAY_UI, "Loading Lightning transactions workspace");
    let (_, _, ctx) = match load_lightning_shell(
        &state,
        &headers,
        ActiveNav::LightningTransactions,
        "Transactions",
        LIGHTNING_TXS_VIEW_ROUTE,
    )
    .await
    {
        Ok(loaded) => loaded,
        Err(err_page) => return err_page.into_response(),
    };

    let (start_secs, end_secs) = default_range_secs(SECS_24H);
    let transactions_result = fetch_transactions(&state.api, start_secs, end_secs).await;

    let content = html! {
        div class="stack" {
            div class="page-header" {
                div {
                    h2 class="page-title" { "Lightning Transactions" }
                    p class="page-subtitle" {
                        "Inspect direct Lightning payments and on-chain transactions recorded by the node."
                    }
                }
            }

            (render_transactions_container(
                &transactions_result,
                start_secs,
                end_secs,
                Some("24h"),
                None,
            ))
        }
    };

    render_page(&headers, &ctx, content).into_response()
}

/// Queries Lightning transactions for a preset or custom UTC time range
/// (`GET /ui/transactions/fragment`).
pub(crate) async fn transactions_fragment_handler<E: Display>(
    State(state): State<UiState<DynGatewayApi<E>>>,
    _auth: UserAuth,
    Query(params): Query<HashMap<String, String>>,
) -> Html<String> {
    let active_preset = params.get("preset").map(String::as_str);

    let (start_secs, end_secs, preset_used) = match active_preset {
        Some("24h") => {
            let (s, e) = default_range_secs(SECS_24H);
            (s, e, Some("24h"))
        }
        Some("7d") => {
            let (s, e) = default_range_secs(SECS_7D);
            (s, e, Some("7d"))
        }
        Some("30d") => {
            let (s, e) = default_range_secs(SECS_30D);
            (s, e, Some("30d"))
        }
        _ => {
            let (default_start, default_end) = default_range_secs(SECS_24H);
            let start = params
                .get("start_secs")
                .and_then(|s| parse_utc_datetime_local(s))
                .unwrap_or(default_start);
            let end = params
                .get("end_secs")
                .and_then(|s| parse_utc_datetime_local(s))
                .unwrap_or(default_end);
            (start, end, None)
        }
    };

    if end_secs < start_secs {
        let warning = Some("Start timestamp must be earlier than or equal to End timestamp.");
        let empty = Ok(ListTransactionsResponse {
            transactions: Vec::new(),
        });
        return Html(
            render_transactions_container::<E>(&empty, start_secs, end_secs, preset_used, warning)
                .into_string(),
        );
    }

    let transactions_result = fetch_transactions(&state.api, start_secs, end_secs).await;

    Html(
        render_transactions_container(
            &transactions_result,
            start_secs,
            end_secs,
            preset_used,
            None,
        )
        .into_string(),
    )
}

fn render_transactions_container<E: Display>(
    transactions_result: &Result<ListTransactionsResponse, E>,
    start_secs: u64,
    end_secs: u64,
    active_preset: Option<&str>,
    range_warning: Option<&str>,
) -> Markup {
    let start_dt = format_datetime_local_utc(start_secs);
    let end_dt = format_datetime_local_utc(end_secs);

    html! {
        div id="transactions-container" class="stack" {
            section class="card" {
                div class="card-body stack" {
                    div class="row-between" {
                        div class="row-gap" {
                            span class="treasury-label" { "Quick Range" }
                            @for (preset_key, preset_label) in [("24h", "Last 24h"), ("7d", "Last 7d"), ("30d", "Last 30d")] {
                                @let is_active = active_preset == Some(preset_key);
                                button
                                    type="button"
                                    class=(if is_active { "btn btn--sm btn--accent" } else { "btn btn--sm" })
                                    hx-get=(format!("{TRANSACTIONS_FRAGMENT_ROUTE}?preset={preset_key}"))
                                    hx-target="#transactions-container"
                                    hx-swap="outerHTML"
                                {
                                    (preset_label)
                                }
                            }
                        }
                        span class="field-hint" { "All timestamps shown in UTC" }
                    }

                    form
                        class="tx-filter-bar"
                        hx-get=(TRANSACTIONS_FRAGMENT_ROUTE)
                        hx-target="#transactions-container"
                        hx-swap="outerHTML"
                    {
                        div class="field" {
                            label class="field-label" for="tx-start-secs" { "Start (UTC)" }
                            input
                                type="datetime-local"
                                class="input num"
                                id="tx-start-secs"
                                name="start_secs"
                                step="1"
                                value=(start_dt);
                        }

                        div class="field" {
                            label class="field-label" for="tx-end-secs" { "End (UTC)" }
                            input
                                type="datetime-local"
                                class="input num"
                                id="tx-end-secs"
                                name="end_secs"
                                step="1"
                                value=(end_dt);
                        }

                        div class="tx-filter-actions" {
                            button type="submit" class="btn btn--primary" {
                                span class="btn-spinner" aria-hidden="true" {}
                                (icons::refresh())
                                span { "Apply Range" }
                            }
                        }
                    }

                    @if let Some(warn) = range_warning {
                        (banner("warning", Some("Invalid date range"), warn))
                    }
                }
            }

            @match transactions_result {
                Err(err) => {
                    @let ui_err = UiError::from_gateway_error(
                        "Failed to load Lightning transactions",
                        TRANSACTIONS_FRAGMENT_ROUTE,
                        err,
                    );
                    (error_card(&ui_err))
                }
                Ok(resp) => {
                    @if resp.transactions.is_empty() {
                        div class="card" {
                            div class="empty-state" {
                                div class="empty-icon" { (icons::list()) }
                                p class="empty-title" { "No transactions in this time range" }
                                p class="empty-desc" {
                                    "Try widening the quick range (7d or 30d) or selecting a custom UTC start and end time."
                                }
                            }
                        }
                    } @else {
                        section class="card" {
                            div class="card-header" {
                                h3 class="card-title" { "Transaction Timeline" }
                                span class="pill num" { (format!("{} item(s)", resp.transactions.len())) }
                            }
                            div class="list-rows" {
                                @for tx in &resp.transactions {
                                    (render_transaction_row(tx))
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}

pub(crate) fn render_transaction_row(tx: &PaymentDetails) -> Markup {
    let kind_label = match tx.payment_kind {
        PaymentKind::Bolt11 => "BOLT11",
        PaymentKind::Bolt12Offer => "BOLT12 Offer",
        PaymentKind::Bolt12Refund => "BOLT12 Refund",
        PaymentKind::Onchain => "On-Chain",
    };

    let (dir_label, dir_sign) = match tx.direction {
        PaymentDirection::Outbound => ("Outbound", "−"),
        PaymentDirection::Inbound => ("Inbound", "+"),
    };

    let status_pill = match tx.status {
        PaymentStatus::Succeeded => html! {
            span class="pill pill--success" {
                span class="dot dot--success" {}
                "Succeeded"
            }
        },
        PaymentStatus::Pending => html! {
            span class="pill pill--warning" {
                span class="dot dot--warning" {}
                "Pending"
            }
        },
        PaymentStatus::Failed => html! {
            span class="pill pill--danger" {
                span class="dot dot--danger" {}
                "Failed"
            }
        },
    };

    html! {
        div class="list-row" {
            div class="list-row-main" {
                div class="list-row-title" {
                    span class="pill pill--info" { (kind_label) }
                    span { (dir_label) }
                    (status_pill)
                }

                @if let Some(txid) = &tx.txid {
                    @let txid_str = txid.to_string();
                    div class="row-gap" style="margin-top: 0.2rem; font-size: 0.78rem;" {
                        span class="muted" { "TxID:" }
                        (copyable_inline(&txid_str, &abbreviate_middle(&txid_str, 8, 8)))
                    }
                }

                @if tx.payment_hash.is_some() || tx.preimage.is_some() {
                    div class="row-gap" style="margin-top: 0.2rem; font-size: 0.78rem;" {
                        @if let Some(hash) = &tx.payment_hash {
                            @let hash_str = hash.to_string();
                            span class="muted" { "Hash:" }
                            (copyable_inline(&hash_str, &abbreviate_middle(&hash_str, 8, 8)))
                        }
                        @if let Some(preimage) = &tx.preimage {
                            span class="muted" { "Preimage:" }
                            (copyable_inline(preimage, &abbreviate_middle(preimage, 8, 8)))
                        }
                    }
                }
            }

            div style="text-align: right; flex-shrink: 0;" {
                div class="num" style="font-weight: 700; font-size: 0.94rem;" {
                    (dir_sign)
                    (amount_span(tx.amount.msats))
                }
                div class="list-row-meta num" {
                    (format_display_utc(tx.timestamp_secs))
                }
            }
        }
    }
}
