use std::fmt::Display;
use std::str::FromStr as _;

use axum::extract::State;
use axum::response::{Html, IntoResponse};
use fedimint_core::Amount;
use fedimint_core::base32::{self, FEDIMINT_PREFIX};
use fedimint_core::config::FederationId;
use fedimint_gateway_common::{ReceiveEcashPayload, SpendEcashPayload};
use fedimint_mint_client::OOBNotes;
use fedimint_ui_common::UiState;
use fedimint_ui_common::auth::UserAuth;
use maud::{Markup, html};

use crate::components::{amount_span, banner, error_card, field_error, submit_button};
use crate::error::{
    FieldErrors, RawForm, UiError, close_drawer_and_toast, hx_error_trigger, hx_toast_trigger,
};
use crate::federations::{fetch_balance_oob_or_warning, render_balance_display};
use crate::{DynGatewayApi, RECEIVE_ECASH_ROUTE, SPEND_ECASH_ROUTE, icons};

pub(crate) fn render_spend_drawer(federation_id: FederationId) -> Markup {
    render_spend_card(federation_id, "", &FieldErrors::default(), None)
}

pub(crate) fn render_receive_drawer(federation_id: FederationId) -> Markup {
    render_receive_card(federation_id, "", &FieldErrors::default(), None)
}

fn render_spend_card(
    federation_id: FederationId,
    amount_val: &str,
    field_errors: &FieldErrors,
    result_markup: Option<Markup>,
) -> Markup {
    let card_id = format!("fed-spend-card-{federation_id}");
    let input_id = format!("spend-amount-{federation_id}");
    let hint_id = format!("spend-hint-{federation_id}");
    html! {
        div id=(card_id) class="stack" {
            p class="secondary" style="margin: 0;" {
                "Generate out-of-band ecash notes (v1 or v2 depending on federation mint) from this federation's balance."
            }

            form
                class="form-stack"
                hx-post=(SPEND_ECASH_ROUTE)
                hx-target=(format!("#{card_id}"))
                hx-swap="outerHTML"
                hx-disabled-elt="find button[type='submit']"
                novalidate
            {
                input type="hidden" name="federation_id" value=(federation_id.to_string());

                div class=(if field_errors.get("amount").is_some() { "field field--invalid" } else { "field" }) {
                    label class="field-label" for=(input_id) { "Amount (msats)" }
                    input
                        type="number"
                        min="1"
                        step="1"
                        class="input num"
                        id=(input_id)
                        name="amount"
                        value=(amount_val)
                        data-msat-hint=(hint_id)
                        placeholder="e.g. 10000000"
                        required;
                    div class="quick-chips" {
                        button type="button" class="chip-btn" data-fill-target=(input_id) data-fill-value="1000000" { "1k sats" }
                        button type="button" class="chip-btn" data-fill-target=(input_id) data-fill-value="10000000" { "10k sats" }
                        button type="button" class="chip-btn" data-fill-target=(input_id) data-fill-value="50000000" { "50k sats" }
                        button type="button" class="chip-btn" data-fill-target=(input_id) data-fill-value="100000000" { "100k sats" }
                    }
                    span id=(hint_id) class="field-hint num" { "1 sat = 1,000 msats" }
                    (field_error(field_errors, "amount"))
                }

                div class="row-between" {
                    button type="button" class="btn" data-drawer-close="true" { "Cancel" }
                    (submit_button("Generate Ecash", "btn--accent"))
                }
            }

            @if let Some(res) = result_markup {
                (res)
            }
        }
    }
}

fn render_receive_card(
    federation_id: FederationId,
    notes_val: &str,
    field_errors: &FieldErrors,
    result_markup: Option<Markup>,
) -> Markup {
    let card_id = format!("fed-receive-card-{federation_id}");
    let input_id = format!("receive-notes-{federation_id}");
    html! {
        div id=(card_id) class="stack" {
            p class="secondary" style="margin: 0;" {
                "Paste out-of-band ecash notes to reissue them into the gateway's federation balance."
            }

            form
                class="form-stack"
                hx-post=(RECEIVE_ECASH_ROUTE)
                hx-target=(format!("#{card_id}"))
                hx-swap="outerHTML"
                hx-disabled-elt="find button[type='submit']"
                novalidate
            {
                input type="hidden" name="federation_id" value=(federation_id.to_string());

                div class=(if field_errors.get("notes").is_some() { "field field--invalid" } else { "field" }) {
                    div class="row-between" {
                        label class="field-label" for=(input_id) { "Ecash Notes" }
                        button type="button" class="btn btn--ghost btn--sm" data-paste-target=(input_id) {
                            "Paste"
                        }
                    }
                    textarea
                        class="textarea mono"
                        id=(input_id)
                        name="notes"
                        rows="5"
                        placeholder="Paste ecash string here..."
                        required
                    { (notes_val) }
                    (field_error(field_errors, "notes"))
                }

                div class="row-between" {
                    button type="button" class="btn" data-drawer-close="true" { "Cancel" }
                    (submit_button("Receive Ecash", "btn--accent"))
                }
            }

            @if let Some(res) = result_markup {
                (res)
            }
        }
    }
}

pub(crate) async fn spend_ecash_handler<E: Display>(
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
                SPEND_ECASH_ROUTE,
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

    let amount_raw = form.get("amount").to_owned();
    let mut field_errors = FieldErrors::default();
    let parsed_msats = match amount_raw.parse::<u64>() {
        Ok(msats) if 0 < msats => Some(msats),
        Ok(_) => {
            field_errors.insert("amount", "Amount must be at least 1 msat.");
            None
        }
        Err(_) => {
            field_errors.insert(
                "amount",
                format!("Amount must be a positive whole number of msats (got '{amount_raw}')."),
            );
            None
        }
    };

    if !field_errors.is_empty() {
        return Html(
            render_spend_card(federation_id, &amount_raw, &field_errors, None).into_string(),
        )
        .into_response();
    }

    let requested_amount = Amount::from_msats(parsed_msats.expect("amount validated"));
    let payload = SpendEcashPayload {
        federation_id,
        amount: requested_amount,
    };

    match state.api.handle_spend_ecash_msg(payload).await {
        Ok(response) => {
            let notes_string = response.notes;
            let actual_amount = if let Ok(ecash) = base32::decode_prefixed::<
                fedimint_mintv2_client::ECash,
            >(FEDIMINT_PREFIX, &notes_string)
            {
                ecash.amount()
            } else if let Ok(notes) = notes_string.parse::<OOBNotes>() {
                notes.total_amount()
            } else {
                let ui_err = UiError::from_gateway_error(
                    "Failed to decode generated ecash",
                    SPEND_ECASH_ROUTE,
                    "Gateway returned ecash notes that could not be parsed as ECash or OOBNotes.",
                );
                let trigger = hx_error_trigger(&ui_err);
                return (
                    [("HX-Trigger", trigger)],
                    Html(
                        render_spend_card(
                            federation_id,
                            &amount_raw,
                            &FieldErrors::default(),
                            Some(error_card(&ui_err)),
                        )
                        .into_string(),
                    ),
                )
                    .into_response();
            };

            let overspent = requested_amount < actual_amount;
            let (oob_balance, balance_warning) =
                fetch_balance_oob_or_warning(&state.api, federation_id).await;
            let notes_out_id = format!("generated-notes-{federation_id}");

            let result_markup = html! {
                div class="stack" {
                    div class="receipt-card" {
                        div class="row-between" {
                            div class="row-gap" {
                                strong { "Ecash Generated" }
                                span class="pill pill--success" { (amount_span(actual_amount.msats)) }
                            }
                            button
                                type="button"
                                class="btn btn--sm"
                                data-copy-from=(notes_out_id)
                                data-copy-label="true"
                            {
                                (icons::copy())
                                "Copy Notes"
                            }
                        }

                        @if overspent {
                            (banner(
                                "warning",
                                Some("Denomination rounding"),
                                &format!(
                                    "Spent {} ({} more than requested due to available note denominations).",
                                    actual_amount,
                                    actual_amount.saturating_sub(requested_amount)
                                ),
                            ))
                        }

                        textarea
                            id=(notes_out_id)
                            class="textarea mono"
                            rows="4"
                            readonly
                            style="font-size: 0.78rem;"
                        { (notes_string) }
                    }

                    @if let Some(warn) = balance_warning {
                        (warn)
                    }
                }
            };

            let toast = hx_toast_trigger(
                "success",
                "Ecash generated",
                &format!("Created {actual_amount} of ecash notes."),
            );

            let full = html! {
                (render_spend_card(federation_id, "", &FieldErrors::default(), Some(result_markup)))
                @if let Some(oob) = oob_balance {
                    (oob)
                }
            };

            ([("HX-Trigger", toast)], Html(full.into_string())).into_response()
        }
        Err(err) => {
            let ui_err =
                UiError::from_gateway_error("Failed to generate ecash", SPEND_ECASH_ROUTE, err);
            let trigger = hx_error_trigger(&ui_err);
            (
                [("HX-Trigger", trigger)],
                Html(
                    render_spend_card(
                        federation_id,
                        &amount_raw,
                        &FieldErrors::default(),
                        Some(error_card(&ui_err)),
                    )
                    .into_string(),
                ),
            )
                .into_response()
        }
    }
}

pub(crate) async fn receive_ecash_handler<E: Display>(
    State(state): State<UiState<DynGatewayApi<E>>>,
    _auth: UserAuth,
    form: RawForm,
) -> impl IntoResponse {
    let card_fed_id = FederationId::from_str(form.get("federation_id")).ok();
    let notes_str = form.get("notes").to_owned();
    let mut field_errors = FieldErrors::default();

    let federation_id_prefix = if notes_str.is_empty() {
        field_errors.insert("notes", "Please paste ecash notes to redeem.");
        None
    } else if let Ok(ecash) =
        base32::decode_prefixed::<fedimint_mintv2_client::ECash>(FEDIMINT_PREFIX, &notes_str)
    {
        match ecash.mint() {
            Some(fed_id) => Some(fed_id.to_prefix()),
            None => {
                field_errors.insert("notes", "Invalid ecash format: missing federation ID.");
                None
            }
        }
    } else if let Ok(notes) = notes_str.parse::<OOBNotes>() {
        Some(notes.federation_id_prefix())
    } else {
        field_errors.insert(
            "notes",
            "Invalid ecash format: could not parse as v1 OOBNotes or v2 ECash.",
        );
        None
    };

    if !field_errors.is_empty() {
        if let Some(fid) = card_fed_id {
            return Html(render_receive_card(fid, &notes_str, &field_errors, None).into_string())
                .into_response();
        }
        let ui_err = UiError::validation(
            "Invalid ecash notes",
            RECEIVE_ECASH_ROUTE,
            field_errors
                .get("notes")
                .unwrap_or("Invalid ecash notes format."),
        );
        return Html(error_card(&ui_err).into_string()).into_response();
    }

    let prefix = federation_id_prefix.expect("validated above");
    let payload = ReceiveEcashPayload {
        notes: notes_str.clone(),
    };

    match state.api.handle_receive_ecash_msg(payload).await {
        Ok(response) => {
            // Safely query updated balance without panicking if balances fail or
            // the federation is absent.
            let (oob_balance, balance_warning) = match state.api.handle_get_balances_msg().await {
                Ok(balances) => {
                    if let Some(found) = balances
                        .ecash_balances
                        .into_iter()
                        .find(|b| b.federation_id.to_prefix() == prefix)
                    {
                        (
                            Some(render_balance_display(
                                found.federation_id,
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
                                "Ecash was redeemed, but the federation balance could not be matched automatically. Refresh the page to view the updated balance.",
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
                            "Ecash was redeemed, but refreshing balances failed ({err}). Refresh the page once the backend recovers."
                        ),
                    )),
                ),
            };

            let toast_title = "Ecash received";
            let toast_message = format!("Credited {} to federation balance.", response.amount);
            // Keep the drawer open if it has a warning to show.
            let trigger = if balance_warning.is_none() {
                close_drawer_and_toast("success", toast_title, &toast_message)
            } else {
                [(
                    "HX-Trigger",
                    hx_toast_trigger("success", toast_title, &toast_message),
                )]
            };

            let result_markup = html! {
                div class="stack" {
                    div class="receipt-card" {
                        div class="row-between" {
                            strong { "Ecash received successfully" }
                            span class="pill pill--success" { (amount_span(response.amount.msats)) }
                        }
                    }
                    @if let Some(warn) = balance_warning {
                        (warn)
                    }
                }
            };

            let body = if let Some(fid) = card_fed_id {
                html! {
                    (render_receive_card(fid, "", &FieldErrors::default(), Some(result_markup)))
                    @if let Some(oob) = oob_balance {
                        (oob)
                    }
                }
            } else {
                html! {
                    (result_markup)
                    @if let Some(oob) = oob_balance {
                        (oob)
                    }
                }
            };

            (trigger, Html(body.into_string())).into_response()
        }
        Err(err) => {
            let ui_err =
                UiError::from_gateway_error("Failed to receive ecash", RECEIVE_ECASH_ROUTE, err);
            let trigger = hx_error_trigger(&ui_err);
            let body = if let Some(fid) = card_fed_id {
                render_receive_card(
                    fid,
                    &notes_str,
                    &FieldErrors::default(),
                    Some(error_card(&ui_err)),
                )
            } else {
                error_card(&ui_err)
            };
            ([("HX-Trigger", trigger)], Html(body.into_string())).into_response()
        }
    }
}
