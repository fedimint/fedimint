use std::collections::HashSet;
use std::fmt::Display;

use axum::extract::State;
use axum::response::{IntoResponse, Redirect};
use bip39::Language;
use fedimint_gateway_common::SetMnemonicPayload;
use fedimint_ui_common::auth::UserAuth;
use fedimint_ui_common::{ROOT_ROUTE, UiState};
use maud::{Markup, PreEscaped, html};

use crate::components::{banner, error_card, field_error, submit_button};
use crate::error::{FieldErrors, RawForm, UiError};
use crate::layout::render_auth_shell;
use crate::{CREATE_WALLET_ROUTE, DynGatewayApi, RECOVER_WALLET_ROUTE, icons};

fn render_setup_content(error: Option<&UiError>) -> Markup {
    html! {
        div class="stack" {
            @if let Some(err) = error {
                (error_card(err))
            }

            (banner(
                "info",
                Some("Initial wallet setup required"),
                "Create a new 12-word recovery phrase or restore an existing one to start the gateway.",
            ))

            form
                action=(CREATE_WALLET_ROUTE)
                method="post"
                hx-disabled-elt="find button[type='submit']"
            {
                button type="submit" class="setup-option setup-option--primary" {
                    div {
                        div class="setup-option-title" { "Create New Wallet" }
                        div class="setup-option-desc" {
                            "Generate a fresh 12-word BIP39 recovery phrase for this gateway."
                        }
                    }
                    span class="nav-icon" { (icons::chevron_right()) }
                }
            }

            a href=(RECOVER_WALLET_ROUTE) class="setup-option" {
                div {
                    div class="setup-option-title" { "Recover Existing Wallet" }
                    div class="setup-option-desc" {
                        "Restore from an existing 12-word BIP39 recovery phrase."
                    }
                }
                span class="nav-icon" { (icons::chevron_right()) }
            }
        }
    }
}

/// Renders the initial unconfigured setup chooser (Create New vs Recover).
pub(crate) async fn setup_view<E>(
    State(state): State<UiState<DynGatewayApi<E>>>,
    _auth: UserAuth,
) -> impl IntoResponse
where
    E: Display,
{
    let version = state.api.gatewayd_version();
    render_auth_shell(
        "Set Up Gateway",
        "Configure your gateway's wallet before accepting payments.",
        false,
        &version,
        render_setup_content(None),
    )
}

/// Generates a new mnemonic and initializes the gateway.
pub(crate) async fn create_wallet_handler<E>(
    State(state): State<UiState<DynGatewayApi<E>>>,
    _auth: UserAuth,
) -> impl IntoResponse
where
    E: Display,
{
    match state
        .api
        .handle_set_mnemonic_msg(SetMnemonicPayload { words: None })
        .await
    {
        Ok(()) => Redirect::to(ROOT_ROUTE).into_response(),
        Err(err) => {
            let ui_err =
                UiError::from_gateway_error("Failed to create wallet", CREATE_WALLET_ROUTE, err);
            let version = state.api.gatewayd_version();
            render_auth_shell(
                "Set Up Gateway",
                "Configure your gateway's wallet before accepting payments.",
                false,
                &version,
                render_setup_content(Some(&ui_err)),
            )
            .into_response()
        }
    }
}

fn render_recover_content(
    words: &[String; 12],
    field_errors: &FieldErrors,
    top_error: Option<&UiError>,
) -> Markup {
    let wordlist_json = serde_json::to_string(&Language::English.word_list().to_vec())
        .expect("English BIP39 word list serializes to JSON");

    html! {
        div class="stack" {
            @if let Some(err) = top_error {
                (error_card(err))
            }

            (banner(
                "warning",
                Some("Re-join federations after recovery"),
                "After restoring your phrase, re-join your previous federations (individually or from a gateway-invite-codes.json backup) to recover ecash.",
            ))

            p class="field-hint" style="margin: 0;" {
                "Tip: You can paste all 12 words at once into Word 1 and they will fill automatically."
            }

            form
                id="recover-wallet-form"
                class="form-stack"
                action=(RECOVER_WALLET_ROUTE)
                method="post"
                novalidate
            {
                div class="mnemonic-grid" {
                    @for i in 1..=12usize {
                        @let key = format!("word{i}");
                        @let val = &words[i - 1];
                        @let has_err = field_errors.get(&key).is_some();
                        div class=(if has_err { "field field--invalid" } else { "field" }) {
                            div class="input-group" {
                                span class="input-group-prefix num" { (i) }
                                input
                                    type="text"
                                    class="input mono"
                                    id=(key)
                                    name=(key)
                                    value=(val)
                                    placeholder=(format!("Word {i}"))
                                    required
                                    autocomplete="off"
                                    autocapitalize="none"
                                    spellcheck="false";
                            }
                            (field_error(field_errors, &key))
                        }
                    }
                }

                div class="row-between" {
                    a href=(ROOT_ROUTE) class="btn" { "Back" }
                    (submit_button("Recover Wallet", "btn--accent btn--lg"))
                }
            }

            script {
                (PreEscaped(format!("window.FM_BIP39_WORDS = {wordlist_json};")))
            }
        }
    }
}

/// Renders the 12-word recovery form.
pub(crate) async fn recover_wallet_form<E>(
    State(state): State<UiState<DynGatewayApi<E>>>,
    _auth: UserAuth,
) -> impl IntoResponse
where
    E: Display,
{
    let version = state.api.gatewayd_version();
    let empty_words: [String; 12] = std::array::from_fn(|_| String::new());
    render_auth_shell(
        "Recover Wallet",
        "Enter your 12-word English BIP39 recovery phrase.",
        true,
        &version,
        render_recover_content(&empty_words, &FieldErrors::default(), None),
    )
}

/// Validates and submits the 12 recovery words, preserving every entered word
/// when validation or backend recovery fails.
pub(crate) async fn recover_wallet_handler<E>(
    State(state): State<UiState<DynGatewayApi<E>>>,
    _auth: UserAuth,
    form: RawForm,
) -> impl IntoResponse
where
    E: Display,
{
    let words: [String; 12] = std::array::from_fn(|idx| {
        let key = format!("word{}", idx + 1);
        form.get(&key).to_ascii_lowercase()
    });

    let valid_wordlist: HashSet<&'static str> =
        Language::English.word_list().iter().copied().collect();
    let mut field_errors = FieldErrors::default();

    for (idx, word) in words.iter().enumerate() {
        let key = format!("word{}", idx + 1);
        if word.is_empty() {
            field_errors.insert(key, format!("Word {} is required.", idx + 1));
        } else if !valid_wordlist.contains(word.as_str()) {
            field_errors.insert(
                key,
                format!("'{word}' is not in the English BIP39 wordlist."),
            );
        }
    }

    if !field_errors.is_empty() {
        let count = field_errors.iter().count();
        let top_err = UiError::validation(
            "Invalid recovery phrase",
            RECOVER_WALLET_ROUTE,
            format!("{count} word(s) need attention before recovery can proceed."),
        );
        let version = state.api.gatewayd_version();
        return render_auth_shell(
            "Recover Wallet",
            "Enter your 12-word English BIP39 recovery phrase.",
            true,
            &version,
            render_recover_content(&words, &field_errors, Some(&top_err)),
        )
        .into_response();
    }

    let phrase = words.join(" ");
    match state
        .api
        .handle_set_mnemonic_msg(SetMnemonicPayload {
            words: Some(phrase),
        })
        .await
    {
        Ok(()) => Redirect::to(ROOT_ROUTE).into_response(),
        Err(err) => {
            let ui_err =
                UiError::from_gateway_error("Failed to recover wallet", RECOVER_WALLET_ROUTE, err);
            let version = state.api.gatewayd_version();
            render_auth_shell(
                "Recover Wallet",
                "Enter your 12-word English BIP39 recovery phrase.",
                true,
                &version,
                render_recover_content(&words, &FieldErrors::default(), Some(&ui_err)),
            )
            .into_response()
        }
    }
}
