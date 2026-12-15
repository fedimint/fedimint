use std::fmt::Display;

use axum::extract::{Query, State};
use axum::http::HeaderMap;
use axum::response::{Html, IntoResponse, Redirect};
use axum_extra::extract::CookieJar;
use axum_extra::extract::cookie::{Cookie, SameSite};
use fedimint_ui_common::{LOGIN_ROUTE, ROOT_ROUTE, UiState};
use maud::{Markup, html};
use serde::Deserialize;

use crate::DynGatewayApi;
use crate::components::{banner, field_error, submit_button};
use crate::error::{FieldErrors, RawForm};
use crate::layout::render_auth_shell;

#[derive(Default, Deserialize)]
pub(crate) struct LoginQuery {
    pub(crate) session_expired: Option<String>,
    pub(crate) logged_out: Option<String>,
}

fn render_login_form(error: Option<&str>, field_errors: &FieldErrors) -> Markup {
    html! {
        form
            id="login-form"
            class="form-stack"
            method="post"
            action=(LOGIN_ROUTE)
            hx-post=(LOGIN_ROUTE)
            hx-target="#login-form"
            hx-swap="outerHTML"
            hx-disabled-elt="find button[type='submit']"
        {
            @if let Some(err) = error {
                (banner("danger", Some("Sign-in failed"), err))
            }

            div class=(if field_errors.get("password").is_some() { "field field--invalid" } else { "field" }) {
                label class="field-label" for="login-password" { "Admin Password" }
                input
                    type="password"
                    class="input"
                    id="login-password"
                    name="password"
                    placeholder="Enter gateway admin password"
                    autocomplete="current-password"
                    required
                    autofocus;
                (field_error(field_errors, "password"))
            }

            (submit_button("Sign In", "btn--accent btn--lg btn--full"))
        }
    }
}

pub(crate) async fn login_form_handler<E>(
    State(state): State<UiState<DynGatewayApi<E>>>,
    Query(query): Query<LoginQuery>,
) -> impl IntoResponse
where
    E: Display,
{
    let version = state.api.gatewayd_version();
    let content = html! {
        div class="stack" {
            @if query.session_expired.is_some() {
                (banner(
                    "warning",
                    Some("Session expired"),
                    "Your session is no longer valid (the gateway may have restarted). Please sign in again.",
                ))
            }
            @if query.logged_out.is_some() {
                (banner("info", None, "You have been signed out."))
            }
            (render_login_form(None, &FieldErrors::default()))
        }
    };

    render_auth_shell(
        "Sign in to Gateway",
        "Enter your gateway admin password to continue.",
        false,
        &version,
        content,
    )
}

pub(crate) async fn login_submit_handler<E>(
    State(state): State<UiState<DynGatewayApi<E>>>,
    headers: HeaderMap,
    jar: CookieJar,
    form: RawForm,
) -> impl IntoResponse
where
    E: Display,
{
    let password = form.get_raw("password");
    let is_htmx = headers
        .get("hx-request")
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.eq_ignore_ascii_case("true"));

    let mut field_errors = FieldErrors::default();
    if password.is_empty() {
        field_errors.insert("password", "Please enter your password.");
        if is_htmx {
            return Html(render_login_form(None, &field_errors).into_string()).into_response();
        }
        let version = state.api.gatewayd_version();
        return render_auth_shell(
            "Sign in to Gateway",
            "Enter your gateway admin password to continue.",
            false,
            &version,
            render_login_form(None, &field_errors),
        )
        .into_response();
    }

    if bcrypt::verify(password, &state.api.get_password_hash()).unwrap_or(false) {
        let mut cookie = Cookie::new(state.auth_cookie_name.clone(), state.auth_cookie_value);
        cookie.set_path(ROOT_ROUTE);
        cookie.set_http_only(true);
        cookie.set_same_site(Some(SameSite::Lax));

        let jar = jar.add(cookie);
        if is_htmx {
            return (jar, [("HX-Redirect", ROOT_ROUTE)]).into_response();
        }
        return (jar, Redirect::to(ROOT_ROUTE)).into_response();
    }

    let err_msg = "Invalid password. Check your gateway admin password and try again.";
    if is_htmx {
        return Html(render_login_form(Some(err_msg), &FieldErrors::default()).into_string())
            .into_response();
    }

    let version = state.api.gatewayd_version();
    render_auth_shell(
        "Sign in to Gateway",
        "Enter your gateway admin password to continue.",
        false,
        &version,
        render_login_form(Some(err_msg), &FieldErrors::default()),
    )
    .into_response()
}

pub(crate) async fn logout_handler<E>(
    State(state): State<UiState<DynGatewayApi<E>>>,
    headers: HeaderMap,
    jar: CookieJar,
) -> impl IntoResponse
where
    E: Display,
{
    let mut removal = Cookie::new(state.auth_cookie_name.clone(), String::new());
    removal.set_path(ROOT_ROUTE);
    let jar = jar.remove(removal);

    let dest = format!("{LOGIN_ROUTE}?logged_out=1");
    let is_htmx = headers
        .get("hx-request")
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.eq_ignore_ascii_case("true"));

    if is_htmx {
        return (jar, [("HX-Redirect", dest.as_str())]).into_response();
    }
    (jar, Redirect::to(&dest)).into_response()
}
