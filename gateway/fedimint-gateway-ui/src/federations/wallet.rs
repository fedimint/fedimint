use std::fmt::Display;
use std::str::FromStr as _;

use axum::extract::State;
use axum::response::{Html, IntoResponse};
use bitcoin::Address;
use bitcoin::address::NetworkUnchecked;
use fedimint_core::BitcoinAmountOrAll;
use fedimint_core::config::FederationId;
use fedimint_gateway_common::{
    DepositAddressPayload, FederationInfo, WithdrawPayload, WithdrawPreviewPayload,
    WithdrawPreviewResponse,
};
use fedimint_ui_common::UiState;
use fedimint_ui_common::auth::UserAuth;
use fedimint_wallet_client::PegOutFees;
use maud::{Markup, PreEscaped, html};

use crate::components::{amount_span, banner, error_card, field_error, submit_button};
use crate::error::{
    FieldErrors, RawForm, UiError, hx_error_trigger, hx_toast_trigger, render_qr_svg,
};
use crate::federations::fetch_balance_oob_or_warning;
use crate::{
    DEPOSIT_ADDRESS_ROUTE, DynGatewayApi, WITHDRAW_CONFIRM_ROUTE, WITHDRAW_PREVIEW_ROUTE, icons,
};

pub(crate) fn render_tab(fed: &FederationInfo) -> Markup {
    html! {
        div class="grid-2" {
            (render_deposit_card(fed.federation_id))
            (render_withdraw_card(fed.federation_id, "", "", &FieldErrors::default(), None))
        }
    }
}

fn render_deposit_card(federation_id: FederationId) -> Markup {
    let result_id = format!("fed-deposit-result-{federation_id}");
    html! {
        section class="card" {
            div class="card-header" {
                h3 class="card-title" { "On-Chain Deposit (Peg-In)" }
            }
            div class="card-body stack" {
                p class="secondary" style="margin: 0;" {
                    "Generate a fresh Bitcoin address to deposit on-chain funds into this federation as ecash."
                }

                form
                    hx-post=(DEPOSIT_ADDRESS_ROUTE)
                    hx-target=(format!("#{result_id}"))
                    hx-swap="innerHTML"
                    hx-disabled-elt="find button[type='submit']"
                {
                    input type="hidden" name="federation_id" value=(federation_id.to_string());
                    (submit_button("Generate Deposit Address", "btn--accent"))
                }

                div id=(result_id) {}
            }
        }
    }
}

fn render_withdraw_card(
    federation_id: FederationId,
    amount_val: &str,
    address_val: &str,
    field_errors: &FieldErrors,
    result_markup: Option<Markup>,
) -> Markup {
    let card_id = format!("fed-withdraw-card-{federation_id}");
    let amount_id = format!("withdraw-amount-{federation_id}");
    let address_id = format!("withdraw-address-{federation_id}");
    let result_id = format!("fed-withdraw-result-{federation_id}");

    html! {
        section id=(card_id) class="card" {
            div class="card-header" {
                h3 class="card-title" { "On-Chain Withdraw (Peg-Out)" }
            }
            div class="card-body stack" {
                p class="secondary" style="margin: 0;" {
                    "Withdraw ecash from this federation to an on-chain Bitcoin address. Step 1 quotes fees; Step 2 broadcasts."
                }

                form
                    class="form-stack"
                    hx-post=(WITHDRAW_PREVIEW_ROUTE)
                    hx-target=(format!("#{card_id}"))
                    hx-swap="outerHTML"
                    hx-disabled-elt="find button[type='submit']"
                    novalidate
                {
                    input type="hidden" name="federation_id" value=(federation_id.to_string());

                    div class=(if field_errors.get("amount").is_some() { "field field--invalid" } else { "field" }) {
                        label class="field-label" for=(amount_id) { "Amount (sats or 'all')" }
                        div class="input-group" {
                            input
                                type="text"
                                class="input num"
                                id=(amount_id)
                                name="amount"
                                value=(amount_val)
                                placeholder="e.g. 100000 or all"
                                required;
                            button
                                type="button"
                                class="btn"
                                data-fill-target=(amount_id)
                                data-fill-value="all"
                            {
                                "Max (all)"
                            }
                        }
                        (field_error(field_errors, "amount"))
                    }

                    div class=(if field_errors.get("address").is_some() { "field field--invalid" } else { "field" }) {
                        label class="field-label" for=(address_id) { "Destination Bitcoin Address" }
                        input
                            type="text"
                            class="input mono"
                            id=(address_id)
                            name="address"
                            value=(address_val)
                            placeholder="bc1q..."
                            required;
                        (field_error(field_errors, "address"))
                    }

                    div {
                        (submit_button("Preview Withdrawal", "btn--primary"))
                    }
                }

                div id=(result_id) {
                    @if let Some(res) = result_markup {
                        (res)
                    }
                }
            }
        }
    }
}

pub(crate) async fn deposit_address_handler<E: Display>(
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
                DEPOSIT_ADDRESS_ROUTE,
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

    match state
        .api
        .handle_deposit_address_msg(DepositAddressPayload { federation_id })
        .await
    {
        Ok(address) => {
            let addr_str = address.to_string();
            let qr_result = render_qr_svg(&address.to_qr_uri());
            let markup = html! {
                div class="qr-card" {
                    div class="row-between" {
                        strong { "Deposit Address" }
                        button
                            type="button"
                            class="btn btn--sm"
                            data-copy=(addr_str)
                            data-copy-label="true"
                        {
                            (icons::copy())
                            "Copy Address"
                        }
                    }

                    div class="code-block" { (addr_str) }

                    @match qr_result {
                        Ok(svg_html) => {
                            div class="qr-frame" {
                                (PreEscaped(svg_html))
                            }
                        }
                        Err(qr_err) => {
                            (banner(
                                "warning",
                                Some("QR code unavailable"),
                                &format!("Copy the address text above directly ({qr_err})."),
                            ))
                        }
                    }
                }
            };
            Html(markup.into_string()).into_response()
        }
        Err(err) => {
            let ui_err = UiError::from_gateway_error(
                "Failed to generate deposit address",
                DEPOSIT_ADDRESS_ROUTE,
                err,
            );
            let trigger = hx_error_trigger(&ui_err);
            (
                [("HX-Trigger", trigger)],
                Html(error_card(&ui_err).into_string()),
            )
                .into_response()
        }
    }
}

fn parse_bitcoin_amount_or_all(raw: &str) -> Result<BitcoinAmountOrAll, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("Amount is required (enter whole sats or 'all').".to_owned());
    }
    if trimmed.eq_ignore_ascii_case("all") {
        return Ok(BitcoinAmountOrAll::All);
    }
    let sats: u64 = trimmed
        .parse()
        .map_err(|_| format!("Expected a whole number of sats or 'all' (got '{trimmed}')."))?;
    Ok(BitcoinAmountOrAll::Amount(bitcoin::Amount::from_sat(sats)))
}

fn render_preview_markup(
    federation_id: FederationId,
    is_max: bool,
    response: &WithdrawPreviewResponse,
) -> Markup {
    let result_id = format!("fed-withdraw-result-{federation_id}");
    let sats = response.withdraw_amount.sats_round_down();
    let amount_label = if is_max {
        format!("{sats} sats (max)")
    } else {
        format!("{sats} sats")
    };

    html! {
        div class="preview-card" {
            div class="row-between" {
                strong { "Withdrawal Preview" }
                span class="pill pill--info" { "Quoted Fees" }
            }

            div class="kpi-list" {
                div class="kpi-row" {
                    span class="kpi-label" { "Amount" }
                    span class="kpi-val num" { (amount_label) }
                }
                div class="kpi-row" {
                    span class="kpi-label" { "Destination" }
                    span class="kpi-val mono" style="font-size: 0.78rem; word-break: break-all; text-align: right;" {
                        (&response.address)
                    }
                }
                // A flat walletv2 fee has no real fee rate or transaction weight.
                @if !response.flat_peg_out_fee {
                    div class="kpi-row" {
                        span class="kpi-label" { "Fee Rate" }
                        span class="kpi-val num" { (format!("{} sats/kvB", response.peg_out_fees.fee_rate.sats_per_kvb)) }
                    }
                    div class="kpi-row" {
                        span class="kpi-label" { "Transaction Size" }
                        span class="kpi-val num" { (format!("{} weight units", response.peg_out_fees.total_weight)) }
                    }
                }
                div class="kpi-row" {
                    span class="kpi-label" { "Peg-out Fee" }
                    span class="kpi-val num" { (format!("{} sats", response.peg_out_fees.amount().to_sat())) }
                }
                @if let Some(federation_fee) = response.mint_fees {
                    div class="kpi-row" {
                        span class="kpi-label" { "Federation Fee (est.)" }
                        span class="kpi-val num" { (format!("~{} msats", federation_fee.msats)) }
                    }
                }
                div class="kpi-row" {
                    span class="kpi-label" { strong { "Total Deducted" } }
                    span class="kpi-val" {
                        strong { (amount_span(response.total_cost.msats)) }
                        " "
                        span class="muted num" style="font-size: 0.76rem;" {
                            (format!("({} msats)", response.total_cost.msats))
                        }
                    }
                }
            }

            div class="row-gap" {
                form
                    hx-post=(WITHDRAW_CONFIRM_ROUTE)
                    hx-target=(format!("#{result_id}"))
                    hx-swap="innerHTML"
                    hx-disabled-elt="find button[type='submit']"
                {
                    input type="hidden" name="federation_id" value=(federation_id.to_string());
                    input type="hidden" name="amount" value=(sats.to_string());
                    input type="hidden" name="address" value=(&response.address);
                    input type="hidden" name="fee_rate_sats_per_kvb" value=(response.peg_out_fees.fee_rate.sats_per_kvb.to_string());
                    input type="hidden" name="total_weight" value=(response.peg_out_fees.total_weight.to_string());
                    (submit_button("Confirm Withdrawal", "btn--accent"))
                }

                button
                    type="button"
                    class="btn"
                    data-clear-target=(result_id)
                {
                    "Cancel"
                }
            }
        }
    }
}

pub(crate) async fn withdraw_preview_handler<E: Display>(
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
                WITHDRAW_PREVIEW_ROUTE,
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
    let address_raw = form.get("address").to_owned();
    let mut field_errors = FieldErrors::default();

    let parsed_amount = match parse_bitcoin_amount_or_all(&amount_raw) {
        Ok(amt) => Some(amt),
        Err(msg) => {
            field_errors.insert("amount", msg);
            None
        }
    };

    let parsed_address: Option<Address<NetworkUnchecked>> = if address_raw.is_empty() {
        field_errors.insert("address", "Destination Bitcoin address is required.");
        None
    } else {
        match address_raw.parse() {
            Ok(addr) => Some(addr),
            Err(err) => {
                field_errors.insert("address", format!("Invalid Bitcoin address: {err}"));
                None
            }
        }
    };

    if !field_errors.is_empty() {
        let ui_err = UiError::validation(
            "Invalid withdrawal details",
            WITHDRAW_PREVIEW_ROUTE,
            "Please correct the highlighted fields below.",
        );
        return Html(
            render_withdraw_card(
                federation_id,
                &amount_raw,
                &address_raw,
                &field_errors,
                Some(error_card(&ui_err)),
            )
            .into_string(),
        )
        .into_response();
    }

    let amount = parsed_amount.expect("amount validated above");
    let address = parsed_address.expect("address validated above");
    let is_max = matches!(amount, BitcoinAmountOrAll::All);

    let payload = WithdrawPreviewPayload {
        federation_id,
        amount,
        address,
    };

    match state.api.handle_withdraw_preview_msg(payload).await {
        Ok(response) => Html(
            render_withdraw_card(
                federation_id,
                &amount_raw,
                &address_raw,
                &FieldErrors::default(),
                Some(render_preview_markup(federation_id, is_max, &response)),
            )
            .into_string(),
        )
        .into_response(),
        Err(err) => {
            let ui_err = UiError::from_gateway_error(
                "Could not preview withdrawal",
                WITHDRAW_PREVIEW_ROUTE,
                err,
            );
            let trigger = hx_error_trigger(&ui_err);
            (
                [("HX-Trigger", trigger)],
                Html(
                    render_withdraw_card(
                        federation_id,
                        &amount_raw,
                        &address_raw,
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

pub(crate) async fn withdraw_confirm_handler<E: Display>(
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
                WITHDRAW_CONFIRM_ROUTE,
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

    let amount_sats: u64 = match form.get("amount").parse() {
        Ok(v) => v,
        Err(err) => {
            let ui_err = UiError::validation(
                "Invalid withdrawal amount",
                WITHDRAW_CONFIRM_ROUTE,
                format!("Quoted amount is invalid: {err}"),
            );
            let trigger = hx_error_trigger(&ui_err);
            return (
                [("HX-Trigger", trigger)],
                Html(error_card(&ui_err).into_string()),
            )
                .into_response();
        }
    };

    let address: Address<NetworkUnchecked> = match form.get("address").parse() {
        Ok(addr) => addr,
        Err(err) => {
            let ui_err = UiError::validation(
                "Invalid destination address",
                WITHDRAW_CONFIRM_ROUTE,
                format!("Could not parse Bitcoin address: {err}"),
            );
            let trigger = hx_error_trigger(&ui_err);
            return (
                [("HX-Trigger", trigger)],
                Html(error_card(&ui_err).into_string()),
            )
                .into_response();
        }
    };

    let fee_rate: u64 = match form.get("fee_rate_sats_per_kvb").parse() {
        Ok(v) => v,
        Err(err) => {
            let ui_err = UiError::validation(
                "Invalid quoted fee rate",
                WITHDRAW_CONFIRM_ROUTE,
                format!("Quoted fee_rate_sats_per_kvb is invalid: {err}"),
            );
            let trigger = hx_error_trigger(&ui_err);
            return (
                [("HX-Trigger", trigger)],
                Html(error_card(&ui_err).into_string()),
            )
                .into_response();
        }
    };

    let total_weight: u64 = match form.get("total_weight").parse() {
        Ok(v) => v,
        Err(err) => {
            let ui_err = UiError::validation(
                "Invalid quoted weight",
                WITHDRAW_CONFIRM_ROUTE,
                format!("Quoted total_weight is invalid: {err}"),
            );
            let trigger = hx_error_trigger(&ui_err);
            return (
                [("HX-Trigger", trigger)],
                Html(error_card(&ui_err).into_string()),
            )
                .into_response();
        }
    };

    let withdraw_payload = WithdrawPayload {
        federation_id,
        amount: BitcoinAmountOrAll::Amount(bitcoin::Amount::from_sat(amount_sats)),
        address,
        quoted_fees: Some(PegOutFees::new(fee_rate, total_weight)),
    };

    match state.api.handle_withdraw_msg(withdraw_payload).await {
        Ok(response) => {
            let (oob_balance, balance_warning) =
                fetch_balance_oob_or_warning(&state.api, federation_id).await;
            let txid_str = response.txid.to_string();
            let toast = hx_toast_trigger(
                "success",
                "Withdrawal broadcast",
                &format!("Peg-out transaction submitted ({txid_str})."),
            );

            let markup = html! {
                div class="stack" {
                    div class="receipt-card" {
                        div class="row-between" {
                            strong { "Withdrawal successful" }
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
                        div class="secondary num" style="font-size: 0.83rem;" {
                            "Peg-out Fee: " (format!("{} sats", response.fees.amount().to_sat()))
                        }
                    }

                    @if let Some(warn) = balance_warning {
                        (warn)
                    }
                }

                @if let Some(oob) = oob_balance {
                    (oob)
                }
            };

            ([("HX-Trigger", toast)], Html(markup.into_string())).into_response()
        }
        Err(err) => {
            let ui_err =
                UiError::from_gateway_error("Withdrawal failed", WITHDRAW_CONFIRM_ROUTE, err);
            let trigger = hx_error_trigger(&ui_err);
            (
                [("HX-Trigger", trigger)],
                Html(error_card(&ui_err).into_string()),
            )
                .into_response()
        }
    }
}
