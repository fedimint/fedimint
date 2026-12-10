pub mod audit;
pub(crate) mod availability;
pub mod bitcoin;
pub(crate) mod consensus_explorer;
pub mod general;
pub mod invite;
pub mod latency;
pub mod modules;

#[cfg(test)]
mod tests;

use axum::Router;
use axum::body::Body;
use axum::extract::{Form, State};
use axum::http::{StatusCode, header};
use axum::response::{Html, IntoResponse, Response};
use axum::routing::{get, post};
use axum_extra::extract::cookie::CookieJar;
use chrono::{NaiveDate, Utc};
use consensus_explorer::consensus_explorer_view;
use fedimint_core::config::META_FEDERATION_NAME_KEY;
use fedimint_metrics::{Encoder, REGISTRY, TextEncoder};
use fedimint_server_core::dashboard_ui::{DashboardApiModuleExt, DynDashboardApi};
use fedimint_ui_common::assets::WithStaticRoutesExt;
use fedimint_ui_common::auth::UserAuth;
use fedimint_ui_common::{
    CONNECTIVITY_CHECK_ROUTE, LOGIN_ROUTE, LoginInput, ROOT_ROUTE, UiState,
    connectivity_check_handler, dashboard_layout, login_form, login_submit_response,
    single_card_layout_with_version,
};
use maud::html;
use {
    fedimint_lnv2_server, fedimint_meta_server, fedimint_mintv2_server, fedimint_wallet_server,
    fedimint_walletv2_server,
};

use crate::dashboard::modules::{lnv2, meta, mintv2, wallet, walletv2};
use crate::{DOWNLOAD_BACKUP_ROUTE, EXPLORER_IDX_ROUTE, EXPLORER_ROUTE, METRICS_ROUTE};

// Dashboard login form handler
async fn login_form_handler(State(state): State<UiState<DynDashboardApi>>) -> impl IntoResponse {
    let version = state.api.fedimintd_version().await;
    let version_hash = state.api.fedimintd_version_hash().await;
    Html(
        single_card_layout_with_version(
            "Enter Password",
            login_form(None),
            &version,
            version_hash.as_deref(),
        )
        .into_string(),
    )
}

// Dashboard login submit handler. Only mounted when the guardian has a
// password configured, so `auth()` is always `Some` here.
async fn login_submit(
    State(state): State<UiState<DynDashboardApi>>,
    jar: CookieJar,
    Form(input): Form<LoginInput>,
) -> impl IntoResponse {
    login_submit_response(
        state
            .api
            .auth_ui()
            .expect("login route is mounted only when auth is configured"),
        state.auth_cookie_name,
        state.auth_cookie_value,
        jar,
        input,
    )
}

// Download backup handler
async fn download_backup(
    State(state): State<UiState<DynDashboardApi>>,
    user_auth: UserAuth,
) -> impl IntoResponse {
    let backup = state
        .api
        .download_guardian_config_backup(&user_auth.guardian_auth_token)
        .await;
    let guardian_id = state.api.guardian_id().await;
    let guardian_names = state.api.guardian_names().await;
    let guardian_name = guardian_names
        .get(&guardian_id)
        .map(String::as_str)
        .unwrap_or_default();
    let filename = guardian_backup_filename(Utc::now().date_naive(), guardian_name);

    Response::builder()
        .header(header::CONTENT_TYPE, "application/x-tar")
        .header(
            header::CONTENT_DISPOSITION,
            format!("attachment; filename=\"{filename}\""),
        )
        .body(Body::from(backup.tar_archive_bytes))
        .expect("Failed to build response")
}

/// Keep the peer component portable and safe inside a quoted HTTP filename.
fn guardian_backup_filename(date: NaiveDate, peer_name: &str) -> String {
    // Bound the component so the complete filename fits common filesystem limits.
    let sanitized: String = peer_name
        .chars()
        .take(64)
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '-' | '_') {
                c
            } else {
                '_'
            }
        })
        .collect();
    let peer_name = sanitized.trim_matches(['-', '_']);
    let peer_name = if peer_name.is_empty() {
        "guardian"
    } else {
        peer_name
    };
    format!(
        "{}-{peer_name}-guardian-backup.tar",
        date.format("%Y-%m-%d")
    )
}

// Prometheus metrics handler
async fn metrics_handler(_user_auth: UserAuth) -> impl IntoResponse {
    let metric_families = REGISTRY.gather();
    let result = || -> Result<String, Box<dyn std::error::Error>> {
        let mut buffer = Vec::new();
        let encoder = TextEncoder::new();
        encoder.encode(&metric_families, &mut buffer)?;
        Ok(String::from_utf8(buffer)?)
    };
    match result() {
        Ok(metrics) => (
            StatusCode::OK,
            [(header::CONTENT_TYPE, "text/plain; charset=utf-8")],
            metrics,
        )
            .into_response(),
        Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, format!("{e:?}")).into_response(),
    }
}

/// Whether the federation can receive on-chain, which gates handing out its
/// invite code.
///
/// An idle federation completes a session only about every half hour, so its
/// session count is a slow signal that consensus is running. We use the
/// consensus block count of whichever wallet module is present instead, which
/// is non zero only once a threshold of peers has voted on it and hence exactly
/// the point from which the wallet can process a deposit. A federation without
/// a wallet module has no deposits to wait for, so for it we fall back to its
/// first completed session.
async fn ready_for_onchain_receive(api: &DynDashboardApi) -> bool {
    if let Some(wallet) = api.get_module::<fedimint_walletv2_server::Wallet>() {
        return wallet.consensus_block_count_ui().await > 0;
    }

    if let Some(wallet) = api.get_module::<fedimint_wallet_server::Wallet>() {
        return wallet.consensus_block_count_ui().await > 0;
    }

    api.session_count().await > 0
}

// Main dashboard view
async fn dashboard_view(
    State(state): State<UiState<DynDashboardApi>>,
    _auth: UserAuth,
) -> impl IntoResponse {
    let guardian_names = state.api.guardian_names().await;
    let meta = if let Some(meta_module) = state.api.get_module::<fedimint_meta_server::Meta>() {
        meta_module.get_consensus_json().await
    } else {
        None
    };
    let federation_name = resolve_federation_name(meta.as_ref(), state.api.federation_name().await);
    let session_count = state.api.session_count().await;
    let fedimintd_version = state.api.fedimintd_version().await;
    let fedimintd_version_hash = state.api.fedimintd_version_hash().await;
    let consensus_ord_latency = state.api.consensus_ord_latency().await;
    let p2p_connection_status = state.api.p2p_connection_status().await;
    let invite_code = state.api.federation_invite_code().await;
    let audit_summary = state.api.federation_audit().await;
    let bitcoin_rpc_url = state.api.bitcoin_rpc_url().await;
    let bitcoin_rpc_status = state.api.bitcoin_rpc_status().await;
    let ready_for_onchain_receive = ready_for_onchain_receive(&state.api).await;

    let content = html! {
        div class="row gy-4" {
            div class="col-md-6" {
                (general::render(federation_name.as_deref(), session_count, &guardian_names))
            }

            div class="col-md-6" {
                (invite::render(&invite_code, ready_for_onchain_receive))
            }
        }

        div class="row gy-4 mt-2" {
            div class="col-lg-6" {
                (audit::render(&audit_summary))
            }

            div class="col-lg-6" {
                (latency::render(consensus_ord_latency, &p2p_connection_status))
            }
        }

        div class="row gy-4 mt-2" {
            div class="col-12" {
                (availability::loading())
            }
        }

        div class="row gy-4 mt-2" {
            div class="col-12" {
                (bitcoin::render(bitcoin_rpc_url, &bitcoin_rpc_status))
            }
        }

        // Conditionally add Lightning V2 UI if the module is available
        @if let Some(lightning) = state.api.get_module::<fedimint_lnv2_server::Lightning>() {
            div class="row gy-4 mt-2" {
                div class="col-12" {
                    (lnv2::render(lightning).await)
                }
            }
        }

        // Conditionally add Wallet V2 UI if the module is available
        @if let Some(walletv2_module) = state.api.get_module::<fedimint_walletv2_server::Wallet>() {
            (walletv2::render(walletv2_module).await)
        }

        // Conditionally add Mint V2 UI if the module is available
        @if let Some(mint_module) = state.api.get_module::<fedimint_mintv2_server::Mint>() {
            div class="row gy-4 mt-2" {
                div class="col-12" {
                    (mintv2::render(mint_module).await)
                }
            }
        }

        // Conditionally add Wallet UI if the module is available
        @if let Some(wallet_module) = state.api.get_module::<fedimint_wallet_server::Wallet>() {
            div class="row gy-4 mt-2" {
                div class="col-12" {
                    (wallet::render(wallet_module).await)
                }
            }
        }

        // Conditionally add Meta UI if the module is available
        @if let Some(meta_module) = state.api.get_module::<fedimint_meta_server::Meta>() {
            div class="row gy-4 mt-2" {
                div class="col-12" {
                    (meta::render(meta_module).await)
                }
            }
        }

        // Guardian Backup
        div class="row gy-4 mt-2" {
            div class="col-12" {
                div class="card" {
                    div class="card-header dashboard-header" { "Guardian Backup" }
                    div class="card-body" {
                        div class="alert alert-warning mb-3" {
                            "You only need to download this backup once. Use it to restore your guardian if your server fails. Store this file securely since anyone with it can run your guardian node."
                        }
                        a href="/download-backup" class="btn btn-primary" {
                            "Download"
                        }
                    }
                }
            }
        }
    };

    Html(
        dashboard_layout(
            content,
            &fedimintd_version,
            fedimintd_version_hash.as_deref(),
        )
        .into_string(),
    )
    .into_response()
}

fn resolve_federation_name(
    meta: Option<&serde_json::Value>,
    legacy_name: Option<String>,
) -> Option<String> {
    meta.and_then(|json| json.get(META_FEDERATION_NAME_KEY))
        .and_then(|value| value.as_str())
        .map(String::from)
        .or(legacy_name)
}

pub fn router(api: DynDashboardApi) -> Router {
    let requires_auth = api.auth_ui().is_some();

    let mut app = Router::new()
        .route(ROOT_ROUTE, get(dashboard_view))
        .route(EXPLORER_ROUTE, get(consensus_explorer_view))
        .route(EXPLORER_IDX_ROUTE, get(consensus_explorer_view))
        .route(DOWNLOAD_BACKUP_ROUTE, get(download_backup))
        .route(METRICS_ROUTE, get(metrics_handler))
        .route(availability::ROUTE, get(availability::view))
        .route(
            CONNECTIVITY_CHECK_ROUTE,
            get(connectivity_check_handler::<DynDashboardApi>),
        )
        .with_static_routes();

    if requires_auth {
        app = app.route(LOGIN_ROUTE, get(login_form_handler).post(login_submit));
    }

    // routeradd LNv2 gateway routes if the module exists
    if api
        .get_module::<fedimint_lnv2_server::Lightning>()
        .is_some()
    {
        app = app
            .route(lnv2::LNV2_ADD_ROUTE, post(lnv2::post_add))
            .route(lnv2::LNV2_REMOVE_ROUTE, post(lnv2::post_remove));
    }

    // Only add Meta module routes if the module exists
    if api.get_module::<fedimint_meta_server::Meta>().is_some() {
        app = app
            .route(meta::META_SUBMIT_ROUTE, post(meta::post_submit))
            .route(meta::META_SET_ROUTE, post(meta::post_set))
            .route(meta::META_RESET_ROUTE, post(meta::post_reset))
            .route(meta::META_DELETE_ROUTE, post(meta::post_delete))
            .route(meta::META_MERGE_ROUTE, post(meta::post_merge))
            .route(meta::META_VALUE_INPUT_ROUTE, get(meta::get_value_input));
    }

    // Finalize the router with state
    app.with_state(UiState::new(api, requires_auth))
}
