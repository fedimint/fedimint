use std::collections::HashMap;
use std::fmt::Display;

use axum::extract::{Query, State};
use axum::http::header;
use axum::response::{Html, IntoResponse};
use fedimint_core::config::FederationId;
use fedimint_ui_common::UiState;
use fedimint_ui_common::auth::UserAuth;
use maud::{DOCTYPE, Markup, PreEscaped, html};

use crate::error::RawForm;
use crate::{DynGatewayApi, MNEMONIC_IFRAME_ROUTE};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum IframeTheme {
    Light,
    Dark,
}

impl IframeTheme {
    fn from_opt(raw: Option<&str>) -> Self {
        match raw.map(str::trim) {
            Some("dark") => Self::Dark,
            _ => Self::Light,
        }
    }
}

/// Renders the Gateway Secret Phrase card with password-protected reveal.
/// The form submits directly to a strict `sandbox=""` iframe so the mnemonic
/// never passes through parent page JavaScript.
pub(crate) fn render_card() -> Markup {
    html! {
        section class="card" {
            div class="card-header" {
                h3 class="card-title" { "Gateway Secret Phrase" }
                span class="pill pill--warning" { "Sandboxed" }
            }

            div class="card-body stack" {
                p class="secondary" style="margin: 0;" {
                    "Re-enter your gateway password to reveal your 12-word recovery phrase inside an isolated, script-disabled frame."
                }

                form
                    id="mnemonic-reveal-form"
                    method="post"
                    action=(MNEMONIC_IFRAME_ROUTE)
                    target="mnemonic-iframe"
                    class="stack"
                    style="gap: 0.65rem;"
                {
                    input type="hidden" id="mnemonic-theme-input" name="theme" value="light";
                    div class="input-group" {
                        input
                            type="password"
                            id="mnemonic-password-input"
                            name="password"
                            class="input"
                            placeholder="Enter password to reveal"
                            autocomplete="current-password"
                            required;
                        button type="submit" class="btn btn--primary" {
                            "Show"
                        }
                        button
                            type="button"
                            class="btn"
                            data-hide-mnemonic="true"
                        {
                            "Hide"
                        }
                    }
                }

                // Strictly sandboxed iframe: scripts are completely disabled
                // and the parent page never receives the mnemonic bytes.
                iframe
                    name="mnemonic-iframe"
                    id="mnemonic-iframe"
                    src=(MNEMONIC_IFRAME_ROUTE)
                    sandbox=""
                    class="mnemonic-iframe"
                    title="Gateway Secret Phrase"
                {}
            }
        }
    }
}

/// Theme-matched inline styles for the isolated sandboxed iframe.
fn iframe_styles(theme: IframeTheme) -> Markup {
    let css = match theme {
        IframeTheme::Dark => {
            r#"
                * { box-sizing: border-box; }
                body {
                    font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
                    margin: 0;
                    padding: 0.9rem 1rem;
                    background-color: #0e1219;
                    color: #f1f6fc;
                    font-size: 14px;
                    line-height: 1.45;
                }
                ol {
                    display: grid;
                    grid-template-columns: repeat(2, minmax(0, 1fr));
                    column-gap: 2rem;
                    font-size: 0.98rem;
                    font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
                    padding-left: 1.6rem;
                    margin: 0;
                }
                li {
                    margin-bottom: 0.3rem;
                    color: #f1f6fc;
                }
                li::marker { color: #667b99; }
                .placeholder {
                    color: #98abc4;
                    font-size: 0.88rem;
                    display: flex;
                    align-items: center;
                    justify-content: center;
                    text-align: center;
                    min-height: 205px;
                }
                .error {
                    color: #fecaca;
                    padding: 0.75rem 0.85rem;
                    background-color: rgba(248, 113, 113, 0.14);
                    border: 1px solid rgba(248, 113, 113, 0.35);
                    border-radius: 8px;
                    font-size: 0.86rem;
                }
                .warning {
                    color: #fde68a;
                    padding: 0.65rem 0.8rem;
                    background-color: rgba(251, 191, 36, 0.12);
                    border: 1px solid rgba(251, 191, 36, 0.32);
                    border-radius: 8px;
                    margin-bottom: 0.85rem;
                    font-size: 0.82rem;
                }
                .legacy {
                    margin-top: 0.9rem;
                    color: #fde68a;
                    padding: 0.65rem 0.8rem;
                    background-color: rgba(251, 191, 36, 0.12);
                    border: 1px solid rgba(251, 191, 36, 0.35);
                    border-radius: 8px;
                    font-size: 0.8rem;
                }
                .legacy ul {
                    margin: 0.4rem 0 0;
                    padding-left: 1.15rem;
                    font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
                    font-size: 0.74rem;
                    word-break: break-all;
                }
            "#
        }
        IframeTheme::Light => {
            r#"
                * { box-sizing: border-box; }
                body {
                    font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
                    margin: 0;
                    padding: 0.9rem 1rem;
                    background-color: #ffffff;
                    color: #0c1424;
                    font-size: 14px;
                    line-height: 1.45;
                }
                ol {
                    display: grid;
                    grid-template-columns: repeat(2, minmax(0, 1fr));
                    column-gap: 2rem;
                    font-size: 0.98rem;
                    font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
                    padding-left: 1.6rem;
                    margin: 0;
                }
                li {
                    margin-bottom: 0.3rem;
                    color: #0c1424;
                }
                li::marker { color: #627794; }
                .placeholder {
                    color: #627794;
                    font-size: 0.88rem;
                    display: flex;
                    align-items: center;
                    justify-content: center;
                    text-align: center;
                    min-height: 205px;
                }
                .error {
                    color: #991b1b;
                    padding: 0.75rem 0.85rem;
                    background-color: #fef2f2;
                    border: 1px solid #fecaca;
                    border-radius: 8px;
                    font-size: 0.86rem;
                }
                .warning {
                    color: #92400e;
                    padding: 0.65rem 0.8rem;
                    background-color: #fffbeb;
                    border: 1px solid #fde68a;
                    border-radius: 8px;
                    margin-bottom: 0.85rem;
                    font-size: 0.82rem;
                }
                .legacy {
                    margin-top: 0.9rem;
                    color: #92400e;
                    padding: 0.65rem 0.8rem;
                    background-color: #fffbeb;
                    border: 1px solid #fcd34d;
                    border-radius: 8px;
                    font-size: 0.8rem;
                }
                .legacy ul {
                    margin: 0.4rem 0 0;
                    padding-left: 1.15rem;
                    font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
                    font-size: 0.74rem;
                    word-break: break-all;
                }
            "#
        }
    };

    html! {
        style {
            (PreEscaped(css))
        }
    }
}

fn render_iframe_doc(theme: IframeTheme, body: Markup) -> Markup {
    html! {
        (DOCTYPE)
        html {
            head {
                meta charset="utf-8";
                meta name="viewport" content="width=device-width, initial-scale=1.0";
                (iframe_styles(theme))
            }
            body {
                (body)
            }
        }
    }
}

fn render_iframe_initial(theme: IframeTheme) -> Markup {
    render_iframe_doc(
        theme,
        html! {
            div class="placeholder" {
                "Enter your password above to reveal the 12-word secret phrase."
            }
        },
    )
}

fn render_iframe_revealed(
    theme: IframeTheme,
    mnemonic: &[String],
    legacy_federations: &[FederationId],
) -> Markup {
    render_iframe_doc(
        theme,
        html! {
            div class="warning" {
                "Never share these words with anyone. Store them securely offline."
            }
            // Reads left to right, like the form for entering the words when
            // recovering a wallet.
            ol {
                @for word in mnemonic {
                    li { (word) }
                }
            }
            @if !legacy_federations.is_empty() {
                div class="legacy" {
                    strong { "Legacy Federations Notice: " }
                    "The following pre-v0.5.0 federation(s) do not derive their secrets from this 12-word mnemonic and cannot be recovered from it alone. Back up their separate database directories or migrate funds out:"
                    ul {
                        @for fed_id in legacy_federations {
                            li { (fed_id.to_string()) }
                        }
                    }
                }
            }
        },
    )
}

fn render_iframe_error(theme: IframeTheme, message: &str) -> Markup {
    render_iframe_doc(
        theme,
        html! {
            div class="error" {
                strong { "Error: " }
                (message)
            }
        },
    )
}

/// Security headers for mnemonic iframe responses.
fn iframe_security_headers() -> [(header::HeaderName, &'static str); 4] {
    [
        (
            header::CACHE_CONTROL,
            "no-store, no-cache, must-revalidate, private",
        ),
        (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
        (header::X_FRAME_OPTIONS, "SAMEORIGIN"),
        (
            header::CONTENT_SECURITY_POLICY,
            "default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'self'",
        ),
    ]
}

/// Handler for the initial iframe content (`GET /ui/mnemonic/iframe`).
pub async fn mnemonic_iframe_handler<E>(
    _state: State<UiState<DynGatewayApi<E>>>,
    _auth: UserAuth,
    Query(params): Query<HashMap<String, String>>,
) -> impl IntoResponse
where
    E: Display + Send + Sync + 'static,
{
    let theme = IframeTheme::from_opt(params.get("theme").map(String::as_str));
    let markup = render_iframe_initial(theme);
    (iframe_security_headers(), Html(markup.into_string())).into_response()
}

/// Handler for revealing the mnemonic (`POST /ui/mnemonic/iframe`).
/// Verifies the password and renders the 12-word mnemonic plus any
/// `legacy_federations` warning inside the sandboxed frame.
pub(crate) async fn mnemonic_reveal_handler<E>(
    State(state): State<UiState<DynGatewayApi<E>>>,
    _auth: UserAuth,
    form: RawForm,
) -> impl IntoResponse
where
    E: Display + Send + Sync + 'static,
{
    let theme = IframeTheme::from_opt(form.get_non_empty("theme"));
    let password = form.get_raw("password");

    let password_valid = bcrypt::verify(password, &state.api.get_password_hash()).unwrap_or(false);
    if !password_valid {
        let markup = render_iframe_error(theme, "Invalid password. Please try again.");
        return (iframe_security_headers(), Html(markup.into_string())).into_response();
    }

    match state.api.handle_mnemonic_msg().await {
        Ok(response) => {
            let markup =
                render_iframe_revealed(theme, &response.mnemonic, &response.legacy_federations);
            (iframe_security_headers(), Html(markup.into_string())).into_response()
        }
        Err(err) => {
            let markup = render_iframe_error(theme, &format!("Failed to fetch mnemonic: {err}"));
            (iframe_security_headers(), Html(markup.into_string())).into_response()
        }
    }
}
