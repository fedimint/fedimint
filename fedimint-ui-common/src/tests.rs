use axum::body::to_bytes;
use axum::extract::FromRequestParts;
use axum::http::{Request, StatusCode, header};
use axum::response::IntoResponse;
use axum_extra::extract::CookieJar;
use axum_extra::extract::cookie::Cookie;

use super::UiState;
use crate::auth::UserAuth;

#[test]
fn authentication_requires_matching_cookie() {
    let state = UiState {
        api: (),
        auth_cookie_name: "session".to_owned(),
        auth_cookie_value: "expected-value".to_owned(),
        requires_auth: true,
    };

    let valid = CookieJar::new().add(Cookie::new("session", "expected-value"));
    let wrong_value = CookieJar::new().add(Cookie::new("session", "wrong-value"));
    let wrong_name = CookieJar::new().add(Cookie::new("other", "expected-value"));

    assert!(state.has_valid_auth_cookie(&valid));
    assert!(!state.has_valid_auth_cookie(&wrong_value));
    assert!(!state.has_valid_auth_cookie(&wrong_name));
    assert!(!state.has_valid_auth_cookie(&CookieJar::new()));
}

#[tokio::test]
async fn user_auth_adapts_rejection_for_browser_htmx_json_and_iframe() {
    let state = UiState::new((), true);

    // 1. Standard browser navigation -> 303 redirect to /login
    let (mut parts, ()) = Request::builder().uri("/").body(()).unwrap().into_parts();
    let err = UserAuth::from_request_parts(&mut parts, &state)
        .await
        .err()
        .expect("unauthenticated browser request fails");
    let resp = err.into_response();
    assert_eq!(resp.status(), StatusCode::SEE_OTHER);
    assert_eq!(
        resp.headers()
            .get(header::LOCATION)
            .and_then(|v| v.to_str().ok()),
        Some("/login")
    );

    // 2. HTMX request -> 401 with HX-Redirect to /login?session_expired=1
    let (mut parts, ()) = Request::builder()
        .uri("/ui/channels/fragment")
        .header("hx-request", "true")
        .body(())
        .unwrap()
        .into_parts();
    let err = UserAuth::from_request_parts(&mut parts, &state)
        .await
        .err()
        .expect("unauthenticated htmx request fails");
    let resp = err.into_response();
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(
        resp.headers()
            .get("hx-redirect")
            .and_then(|v| v.to_str().ok()),
        Some("/login?session_expired=1")
    );

    // 3. JSON fetch request -> 401 JSON payload
    let (mut parts, ()) = Request::builder()
        .uri("/ui/federations/join")
        .header(header::ACCEPT, "application/json")
        .body(())
        .unwrap()
        .into_parts();
    let err = UserAuth::from_request_parts(&mut parts, &state)
        .await
        .err()
        .expect("unauthenticated json request fails");
    let resp = err.into_response();
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(
        resp.headers()
            .get(header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok()),
        Some("application/json")
    );
    let body: serde_json::Value =
        serde_json::from_slice(&to_bytes(resp.into_body(), usize::MAX).await.unwrap())
            .expect("valid JSON");
    assert_eq!(body["status"], "error");
    assert_eq!(body["error"], "Session expired. Please sign in again.");
    assert_eq!(body["redirect"], "/login?session_expired=1");

    // 4. Iframe request -> 401 compact HTML. The frame is sandboxed, so it tells
    //    the user what to do instead of linking to the login page.
    let (mut parts, ()) = Request::builder()
        .uri("/ui/mnemonic/iframe")
        .header("sec-fetch-dest", "iframe")
        .body(())
        .unwrap()
        .into_parts();
    let err = UserAuth::from_request_parts(&mut parts, &state)
        .await
        .err()
        .expect("unauthenticated iframe request fails");
    let resp = err.into_response();
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    let body = String::from_utf8(
        to_bytes(resp.into_body(), usize::MAX)
            .await
            .unwrap()
            .to_vec(),
    )
    .unwrap();
    assert!(body.contains("Reload the page to sign in again."));
    assert!(!body.contains("<a "));
}
