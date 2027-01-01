use axum::extract::{FromRequestParts, Request};
use axum::http::request::Parts;
use axum::http::{HeaderMap, Method, StatusCode, header};
use axum::middleware::Next;
use axum::response::{Html, IntoResponse, Redirect, Response};
use axum_extra::extract::CookieJar;
use fedimint_core::net::auth::GuardianAuthToken;
use maud::{DOCTYPE, PreEscaped, html};

use crate::{LOGIN_ROUTE, UiState};

/// Extractor that validates user authentication
pub struct UserAuth {
    /// UserAuth is an axum extractor guaranteeing when the admin password was
    /// verified. This implies we can grant logic holding it access to
    /// fedimint-core internals that require `GuardianAuthToken`, which is a
    /// very similar mechanism.
    pub guardian_auth_token: GuardianAuthToken,
}

impl UserAuth {
    fn authenticated() -> Self {
        Self {
            guardian_auth_token: GuardianAuthToken::new_unchecked(),
        }
    }
}

/// Middleware that rejects state-changing cross-origin browser requests,
/// protecting cookie-authenticated UI routes against CSRF.
///
/// The auth cookie is `HttpOnly` + `SameSite=Lax`, which already keeps
/// browsers from attaching it to cross-site POSTs. This adds an independent
/// layer based on metadata browsers attach automatically:
///
/// - `Sec-Fetch-Site` (all modern browsers): only same-origin and
///   user-initiated (`none`) requests are allowed. Unlike `SameSite=Lax`, this
///   also rejects requests from sibling subdomains (`same-site`).
/// - `Origin` (legacy browsers send it on all cross-site POSTs): its authority
///   must match the request's `Host`.
///
/// Requests carrying neither header (curl and other non-browser clients)
/// pass through; they don't attach cookies ambiently, so CSRF does not
/// apply to them.
pub async fn csrf_protection_middleware(
    request: Request,
    next: Next,
) -> Result<Response, StatusCode> {
    if is_request_origin_allowed(&request) {
        Ok(next.run(request).await)
    } else {
        Err(StatusCode::FORBIDDEN)
    }
}

fn is_request_origin_allowed(request: &Request) -> bool {
    let method = request.method();
    if method == Method::GET || method == Method::HEAD || method == Method::OPTIONS {
        return true;
    }

    let headers = request.headers();

    if let Some(site) = headers.get("sec-fetch-site") {
        return site
            .to_str()
            .is_ok_and(|site| site == "same-origin" || site == "none");
    }

    if let Some(origin) = headers.get(header::ORIGIN) {
        // An opaque origin ("null") or a non-http(s) scheme is never
        // acceptable for a state-changing request
        let Some(origin_authority) = origin.to_str().ok().and_then(|origin| {
            origin
                .strip_prefix("http://")
                .or_else(|| origin.strip_prefix("https://"))
        }) else {
            return false;
        };

        let Some(host) = headers
            .get(header::HOST)
            .and_then(|host| host.to_str().ok())
            .or_else(|| {
                request
                    .uri()
                    .authority()
                    .map(|authority| authority.as_str())
            })
        else {
            return false;
        };

        return origin_authority.eq_ignore_ascii_case(host);
    }

    true
}

/// Rejection returned by [`UserAuth`] when a request lacks a valid session
/// cookie. Adapts the response format to the caller (HTMX fragment request,
/// JSON fetch, embedded iframe, or standard browser navigation).
pub enum AuthRejection {
    Redirect(Redirect),
    HtmxExpired,
    JsonExpired,
    IframeExpired,
}

impl AuthRejection {
    fn from_headers(headers: &HeaderMap) -> Self {
        let is_htmx = headers
            .get("hx-request")
            .and_then(|v| v.to_str().ok())
            .is_some_and(|v| v.eq_ignore_ascii_case("true"));
        if is_htmx {
            return Self::HtmxExpired;
        }

        let accepts_json = headers
            .get(header::ACCEPT)
            .and_then(|v| v.to_str().ok())
            .is_some_and(|v| v.contains("application/json"));
        if accepts_json {
            return Self::JsonExpired;
        }

        let is_iframe = headers
            .get("sec-fetch-dest")
            .and_then(|v| v.to_str().ok())
            .is_some_and(|v| v.eq_ignore_ascii_case("iframe"));
        if is_iframe {
            return Self::IframeExpired;
        }

        Self::Redirect(Redirect::to(LOGIN_ROUTE))
    }
}

impl IntoResponse for AuthRejection {
    fn into_response(self) -> Response {
        let session_expired_login = format!("{LOGIN_ROUTE}?session_expired=1");
        match self {
            Self::Redirect(redirect) => redirect.into_response(),
            Self::HtmxExpired => (
                StatusCode::UNAUTHORIZED,
                [("HX-Redirect", session_expired_login.as_str())],
            )
                .into_response(),
            Self::JsonExpired => (
                StatusCode::UNAUTHORIZED,
                [(header::CONTENT_TYPE, "application/json")],
                format!(
                    r#"{{"status":"error","error":"Session expired. Please sign in again.","redirect":"{session_expired_login}"}}"#
                ),
            )
                .into_response(),
            Self::IframeExpired => {
                let markup = html! {
                    (DOCTYPE)
                    html {
                        head {
                            meta charset="utf-8";
                            style {
                                (PreEscaped(r#"
                                    body {
                                        font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
                                        margin: 0;
                                        padding: 1rem;
                                        color: #991b1b;
                                        background: #fef2f2;
                                        font-size: 0.9rem;
                                    }
                                "#))
                            }
                        }
                        // The frames that show sensitive data are sandboxed and
                        // may not navigate the page they are in, so a link to the
                        // login page could not work. Reloading the page is a
                        // normal page load, which redirects to the login page.
                        body {
                            "Your session has expired. Reload the page to sign in again."
                        }
                    }
                };
                (StatusCode::UNAUTHORIZED, Html(markup.into_string())).into_response()
            }
        }
    }
}

impl<Api> FromRequestParts<UiState<Api>> for UserAuth
where
    Api: Send + Sync + 'static,
{
    type Rejection = AuthRejection;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &UiState<Api>,
    ) -> Result<Self, Self::Rejection> {
        if !state.requires_auth {
            return Ok(UserAuth::authenticated());
        }

        let jar = CookieJar::from_request_parts(parts, state)
            .await
            .map_err(|_| AuthRejection::from_headers(&parts.headers))?;

        if state.has_valid_auth_cookie(&jar) {
            Ok(UserAuth::authenticated())
        } else {
            Err(AuthRejection::from_headers(&parts.headers))
        }
    }
}

#[cfg(test)]
mod tests;
