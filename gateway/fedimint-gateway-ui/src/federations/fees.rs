use std::fmt::Display;
use std::str::FromStr as _;

use axum::extract::State;
use axum::response::{Html, IntoResponse};
use fedimint_core::Amount;
use fedimint_core::config::FederationId;
use fedimint_gateway_common::{FederationInfo, SetFeesPayload, SetPaymentPolicyPayload};
use fedimint_logging::LOG_GATEWAY_UI;
use fedimint_ui_common::UiState;
use fedimint_ui_common::auth::UserAuth;
use maud::{Markup, html};
use tracing::info;

use crate::components::{error_card, field_error, submit_button};
use crate::error::{FieldErrors, RawForm, UiError, hx_error_trigger, hx_toast_trigger};
use crate::federations::render_policy_badge;
use crate::{DynGatewayApi, SET_FEES_ROUTE, SET_PAYMENT_POLICY_ROUTE};

struct FeeFormValues {
    lightning_base: String,
    lightning_ppm: String,
    transaction_base: String,
    transaction_ppm: String,
}

impl FeeFormValues {
    fn from_federation(fed: &FederationInfo) -> Self {
        Self {
            lightning_base: fed.config.lightning_fee.base.msats.to_string(),
            lightning_ppm: fed.config.lightning_fee.parts_per_million.to_string(),
            transaction_base: fed.config.transaction_fee.base.msats.to_string(),
            transaction_ppm: fed.config.transaction_fee.parts_per_million.to_string(),
        }
    }
}

pub(crate) fn render_tab(fed: &FederationInfo) -> Markup {
    let values = FeeFormValues::from_federation(fed);
    html! {
        div class="grid-2" {
            (render_fees_card(fed.federation_id, &values, &FieldErrors::default(), None))
            (render_policy_card(fed.federation_id, fed.config.receive_enabled(), None))
        }
    }
}

fn render_fees_card(
    federation_id: FederationId,
    values: &FeeFormValues,
    field_errors: &FieldErrors,
    top_error: Option<&UiError>,
) -> Markup {
    let card_id = format!("fed-fees-card-{federation_id}");
    html! {
        section id=(card_id) class="card" {
            div class="card-header" {
                h3 class="card-title" { "Routing & Transaction Fees" }
            }
            div class="card-body stack" {
                @if let Some(err) = top_error {
                    (error_card(err))
                }

                form
                    class="form-stack"
                    data-fee-calc="true"
                    hx-post=(SET_FEES_ROUTE)
                    hx-target=(format!("#{card_id}"))
                    hx-swap="outerHTML"
                    hx-disabled-elt="find button[type='submit']"
                    novalidate
                {
                    input type="hidden" name="federation_id" value=(federation_id.to_string());

                    div class="grid-2" {
                        div class=(if field_errors.get("lightning_base").is_some() { "field field--invalid" } else { "field" }) {
                            label class="field-label" for=(format!("ln-base-{federation_id}")) {
                                "Lightning Base Fee (msat)"
                            }
                            input
                                type="number"
                                min="0"
                                step="1"
                                class="input num"
                                id=(format!("ln-base-{federation_id}"))
                                name="lightning_base"
                                value=(values.lightning_base)
                                required;
                            span class="field-hint" {
                                "Fixed fee charged on outgoing Lightning payments."
                            }
                            (field_error(field_errors, "lightning_base"))
                        }

                        div class=(if field_errors.get("lightning_parts_per_million").is_some() { "field field--invalid" } else { "field" }) {
                            label class="field-label" for=(format!("ln-ppm-{federation_id}")) {
                                "Lightning Fee Rate (ppm)"
                            }
                            input
                                type="number"
                                min="0"
                                step="1"
                                class="input num"
                                id=(format!("ln-ppm-{federation_id}"))
                                name="lightning_parts_per_million"
                                value=(values.lightning_ppm)
                                required;
                            span class="field-hint" {
                                "Proportional fee (1 ppm = 0.0001%) on outgoing payments."
                            }
                            (field_error(field_errors, "lightning_parts_per_million"))
                        }
                    }

                    div class="grid-2" {
                        div class=(if field_errors.get("transaction_base").is_some() { "field field--invalid" } else { "field" }) {
                            label class="field-label" for=(format!("tx-base-{federation_id}")) {
                                "Transaction Base Fee (msat)"
                            }
                            input
                                type="number"
                                min="0"
                                step="1"
                                class="input num"
                                id=(format!("tx-base-{federation_id}"))
                                name="transaction_base"
                                value=(values.transaction_base)
                                required;
                            span class="field-hint" {
                                "Fixed fee covering federation mint transaction costs."
                            }
                            (field_error(field_errors, "transaction_base"))
                        }

                        div class=(if field_errors.get("transaction_parts_per_million").is_some() { "field field--invalid" } else { "field" }) {
                            label class="field-label" for=(format!("tx-ppm-{federation_id}")) {
                                "Transaction Fee Rate (ppm)"
                            }
                            input
                                type="number"
                                min="0"
                                step="1"
                                class="input num"
                                id=(format!("tx-ppm-{federation_id}"))
                                name="transaction_parts_per_million"
                                value=(values.transaction_ppm)
                                required;
                            span class="field-hint" {
                                "Proportional fee covering federation transaction fees."
                            }
                            (field_error(field_errors, "transaction_parts_per_million"))
                        }
                    }

                    div class="fee-calc-preview" {
                        span class="secondary" { "Est. routing fee on a 100,000 sat payment:" }
                        strong class="num" data-fee-calc-out="true" { "—" }
                    }

                    div class="row-between" {
                        span class="field-hint" { "Changes apply immediately and re-register LNv1 routing info." }
                        (submit_button("Save Fees", "btn--accent"))
                    }
                }
            }
        }
    }
}

fn render_policy_card(
    federation_id: FederationId,
    receive_enabled: bool,
    top_error: Option<&UiError>,
) -> Markup {
    let card_id = format!("fed-policy-card-{federation_id}");
    html! {
        section id=(card_id) class="card" {
            div class="card-header" {
                h3 class="card-title" { "Incoming Payment Policy" }
                @if receive_enabled {
                    span class="pill pill--success" {
                        span class="dot dot--success" {}
                        "Enabled"
                    }
                } @else {
                    span class="pill pill--danger" {
                        span class="dot dot--danger" {}
                        "Disabled"
                    }
                }
            }
            div class="card-body stack" {
                @if let Some(err) = top_error {
                    (error_card(err))
                }

                p class="secondary" style="margin: 0;" {
                    "Controls whether this gateway accepts incoming Lightning payments on behalf of this federation's clients."
                }

                @if receive_enabled {
                    div class="policy-switch-row" {
                        div class="stack" style="gap: 0.15rem;" {
                            strong { "Accept Incoming Lightning Receives" }
                            span class="field-hint" {
                                "Accepting new invoices and incoming swaps into this federation."
                            }
                        }

                        form
                            hx-post=(SET_PAYMENT_POLICY_ROUTE)
                            hx-target=(format!("#{card_id}"))
                            hx-swap="outerHTML"
                            hx-disabled-elt="find button[type='submit']"
                            data-confirm-title="Disable incoming receives?"
                            data-confirm-body="Incoming Lightning payments for this federation will be rejected, including swaps from other federations and payments of invoices that were already issued."
                            data-confirm-label="Disable Receives"
                            data-confirm-danger="true"
                        {
                            input type="hidden" name="federation_id" value=(federation_id.to_string());
                            input type="hidden" name="receive_enabled" value="false";
                            button
                                type="submit"
                                class="toggle-switch toggle-switch--on"
                                role="switch"
                                aria-checked="true"
                                aria-label="Disable incoming receives"
                                title="Click to disable incoming receives"
                            {
                                span class="toggle-switch-knob" {}
                            }
                        }
                    }

                    div class="banner banner--info" {
                        div class="banner-body" {
                            div class="banner-title" { "Accepting incoming payments" }
                            div {
                                "Disabling receives will refuse new invoices, fail back incoming payments for already-issued invoices, and reject swaps into this federation."
                            }
                        }
                    }
                } @else {
                    div class="policy-switch-row" {
                        div class="stack" style="gap: 0.15rem;" {
                            strong { "Accept Incoming Lightning Receives" }
                            span class="field-hint" {
                                "Paused — incoming payments for this federation are rejected."
                            }
                        }

                        form
                            hx-post=(SET_PAYMENT_POLICY_ROUTE)
                            hx-target=(format!("#{card_id}"))
                            hx-swap="outerHTML"
                            hx-disabled-elt="find button[type='submit']"
                        {
                            input type="hidden" name="federation_id" value=(federation_id.to_string());
                            input type="hidden" name="receive_enabled" value="true";
                            button
                                type="submit"
                                class="toggle-switch"
                                role="switch"
                                aria-checked="false"
                                aria-label="Enable incoming receives"
                                title="Click to enable incoming receives"
                            {
                                span class="toggle-switch-knob" {}
                            }
                        }
                    }

                    div class="banner banner--warning" {
                        div class="banner-body" {
                            div class="banner-title" { "Incoming payments are paused" }
                            div {
                                "Clients of this federation cannot receive Lightning payments through this gateway until receives are re-enabled."
                            }
                        }
                    }
                }
            }
        }
    }
}

fn parse_u64_field(
    form: &RawForm,
    key: &str,
    label: &str,
    errors: &mut FieldErrors,
) -> Option<u64> {
    let raw = form.get(key);
    if raw.is_empty() {
        errors.insert(key, format!("{label} is required."));
        return None;
    }
    match raw.parse::<u64>() {
        Ok(val) => Some(val),
        Err(_) => {
            errors.insert(
                key,
                format!("{label} must be a non-negative whole number (got '{raw}')."),
            );
            None
        }
    }
}

pub(crate) async fn set_fees_handler<E: Display>(
    State(state): State<UiState<DynGatewayApi<E>>>,
    _auth: UserAuth,
    form: RawForm,
) -> impl IntoResponse {
    let fed_id_raw = form.get("federation_id");
    let federation_id = match FederationId::from_str(fed_id_raw) {
        Ok(id) => id,
        Err(err) => {
            let ui_err = UiError::validation(
                "Invalid federation ID",
                SET_FEES_ROUTE,
                format!("Could not parse federation_id '{fed_id_raw}': {err}"),
            );
            let trigger = hx_error_trigger(&ui_err);
            return (
                [("HX-Trigger", trigger)],
                Html(error_card(&ui_err).into_string()),
            )
                .into_response();
        }
    };

    let values = FeeFormValues {
        lightning_base: form.get("lightning_base").to_owned(),
        lightning_ppm: form.get("lightning_parts_per_million").to_owned(),
        transaction_base: form.get("transaction_base").to_owned(),
        transaction_ppm: form.get("transaction_parts_per_million").to_owned(),
    };

    let mut field_errors = FieldErrors::default();
    let ln_base = parse_u64_field(
        &form,
        "lightning_base",
        "Lightning Base Fee",
        &mut field_errors,
    );
    let ln_ppm = parse_u64_field(
        &form,
        "lightning_parts_per_million",
        "Lightning Fee Rate (ppm)",
        &mut field_errors,
    );
    let tx_base = parse_u64_field(
        &form,
        "transaction_base",
        "Transaction Base Fee",
        &mut field_errors,
    );
    let tx_ppm = parse_u64_field(
        &form,
        "transaction_parts_per_million",
        "Transaction Fee Rate (ppm)",
        &mut field_errors,
    );

    if !field_errors.is_empty() {
        let ui_err = UiError::validation(
            "Invalid fee values",
            SET_FEES_ROUTE,
            "One or more fee values are invalid.",
        );
        return Html(
            render_fees_card(federation_id, &values, &field_errors, Some(&ui_err)).into_string(),
        )
        .into_response();
    }

    let payload = SetFeesPayload {
        federation_id: Some(federation_id),
        lightning_base: ln_base.map(Amount::from_msats),
        lightning_parts_per_million: ln_ppm,
        transaction_base: tx_base.map(Amount::from_msats),
        transaction_parts_per_million: tx_ppm,
    };

    info!(
        target: LOG_GATEWAY_UI,
        %federation_id,
        "Updating federation routing and transaction fees"
    );

    match state.api.handle_set_fees_msg(payload).await {
        Ok(()) => {
            let toast = hx_toast_trigger(
                "success",
                "Fees updated",
                "Federation routing and transaction fees saved.",
            );
            (
                [("HX-Trigger", toast)],
                Html(
                    render_fees_card(federation_id, &values, &FieldErrors::default(), None)
                        .into_string(),
                ),
            )
                .into_response()
        }
        Err(err) => {
            let ui_err = UiError::from_gateway_error("Failed to update fees", SET_FEES_ROUTE, err);
            let trigger = hx_error_trigger(&ui_err);
            (
                [("HX-Trigger", trigger)],
                Html(
                    render_fees_card(
                        federation_id,
                        &values,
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

pub(crate) async fn set_payment_policy_handler<E: Display>(
    State(state): State<UiState<DynGatewayApi<E>>>,
    _auth: UserAuth,
    form: RawForm,
) -> impl IntoResponse {
    let fed_id_raw = form.get("federation_id");
    let federation_id = match FederationId::from_str(fed_id_raw) {
        Ok(id) => id,
        Err(err) => {
            let ui_err = UiError::validation(
                "Invalid federation ID",
                SET_PAYMENT_POLICY_ROUTE,
                format!("Could not parse federation_id '{fed_id_raw}': {err}"),
            );
            let trigger = hx_error_trigger(&ui_err);
            return (
                [("HX-Trigger", trigger)],
                Html(error_card(&ui_err).into_string()),
            )
                .into_response();
        }
    };

    let receive_enabled = match form.get("receive_enabled") {
        "true" => true,
        "false" => false,
        other => {
            let ui_err = UiError::validation(
                "Invalid payment policy value",
                SET_PAYMENT_POLICY_ROUTE,
                format!("Expected 'true' or 'false' for receive_enabled (got '{other}')."),
            );
            let trigger = hx_error_trigger(&ui_err);
            return (
                [("HX-Trigger", trigger)],
                Html(error_card(&ui_err).into_string()),
            )
                .into_response();
        }
    };

    let payload = SetPaymentPolicyPayload {
        federation_id: Some(federation_id),
        receive_enabled: Some(receive_enabled),
    };

    info!(
        target: LOG_GATEWAY_UI,
        %federation_id,
        receive_enabled,
        "Updating federation payment policy"
    );

    match state.api.handle_set_payment_policy_msg(payload).await {
        Ok(()) => {
            let toast_msg = if receive_enabled {
                "Incoming Lightning receives are now enabled for this federation."
            } else {
                "Incoming Lightning receives are now disabled for this federation."
            };
            let toast = hx_toast_trigger("success", "Payment policy updated", toast_msg);
            let markup = html! {
                (render_policy_card(federation_id, receive_enabled, None))
                (render_policy_badge(federation_id, receive_enabled, true))
                span
                    id=(format!("sidebar-fed-dot-{federation_id}"))
                    class=(if receive_enabled { "dot dot--success" } else { "dot dot--danger" })
                    hx-swap-oob="true"
                {}
            };
            ([("HX-Trigger", toast)], Html(markup.into_string())).into_response()
        }
        Err(err) => {
            let ui_err = UiError::from_gateway_error(
                "Failed to update payment policy",
                SET_PAYMENT_POLICY_ROUTE,
                err,
            );
            let trigger = hx_error_trigger(&ui_err);
            // Keep previous state in card (opposite of the attempted flip)
            let previous_state = !receive_enabled;
            (
                [("HX-Trigger", trigger)],
                Html(
                    render_policy_card(federation_id, previous_state, Some(&ui_err)).into_string(),
                ),
            )
                .into_response()
        }
    }
}
