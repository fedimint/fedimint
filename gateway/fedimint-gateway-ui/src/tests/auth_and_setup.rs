use axum::body::Body;
use axum::http::{Method, Request, StatusCode, header};
use fedimint_core::util::SafeUrl;
use fedimint_gateway_common::RegisteredProtocol;

use super::{MockGatewayApi, TEST_PASSWORD, body_string, login_cookie, send_req, test_app};
use crate::assets::{GATEWAY_CSS_ROUTE, GATEWAY_ICON_ROUTE, GATEWAY_JS_ROUTE};
use crate::{
    CREATE_WALLET_ROUTE, EXPORT_INVITE_CODES_ROUTE, FEDERATIONS_VIEW_ROUTE, HEALTH_FRAGMENT_ROUTE,
    LOGOUT_ROUTE, RECOVER_WALLET_ROUTE, is_allowed_setup_route,
};

#[tokio::test]
async fn unauthenticated_requests_redirect_browser_and_hx_redirect_htmx() {
    let app = test_app(MockGatewayApi::new(true));

    // Normal browser visit -> 303 redirect to /login
    let resp = send_req(
        &app,
        Request::get("/").body(Body::empty()).expect("request"),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::SEE_OTHER);
    assert_eq!(
        resp.headers()
            .get(header::LOCATION)
            .and_then(|v| v.to_str().ok()),
        Some("/login")
    );

    // HTMX request with expired/missing cookie -> 401 + HX-Redirect
    let resp = send_req(
        &app,
        Request::get(HEALTH_FRAGMENT_ROUTE)
            .header("hx-request", "true")
            .body(Body::empty())
            .expect("request"),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(
        resp.headers()
            .get("hx-redirect")
            .and_then(|v| v.to_str().ok()),
        Some("/login?session_expired=1")
    );
}

#[tokio::test]
async fn login_page_shows_expired_and_logged_out_banners_and_validates_password() {
    let app = test_app(MockGatewayApi::new(true));

    // Expired notice
    let resp = send_req(
        &app,
        Request::get("/login?session_expired=1")
            .body(Body::empty())
            .expect("request"),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    let body = body_string(resp).await;
    assert!(body.contains("Session expired"));

    // Empty password returns inline validation error (never bare Axum 422)
    let resp = send_req(
        &app,
        Request::builder()
            .method(Method::POST)
            .uri("/login")
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .header("hx-request", "true")
            .body(Body::from("password="))
            .expect("request"),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    let body = body_string(resp).await;
    assert!(body.contains("Please enter your password."));

    // Wrong password shows error
    let resp = send_req(
        &app,
        Request::builder()
            .method(Method::POST)
            .uri("/login")
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .header("hx-request", "true")
            .body(Body::from("password=wrong"))
            .expect("request"),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    let body = body_string(resp).await;
    assert!(body.contains("Invalid password"));

    // Valid password succeeds + sets HttpOnly Lax cookie
    let resp = send_req(
        &app,
        Request::builder()
            .method(Method::POST)
            .uri("/login")
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .header("hx-request", "true")
            .body(Body::from(format!("password={TEST_PASSWORD}")))
            .expect("request"),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(
        resp.headers()
            .get("hx-redirect")
            .and_then(|v| v.to_str().ok()),
        Some("/")
    );
    let cookie_hdr = resp
        .headers()
        .get(header::SET_COOKIE)
        .and_then(|v| v.to_str().ok())
        .expect("set-cookie header");
    assert!(cookie_hdr.contains("HttpOnly"));
    assert!(cookie_hdr.contains("SameSite=Lax"));

    // Logout clears cookie and redirects to /login?logged_out=1
    let cookie = cookie_hdr.split(';').next().expect("cookie pair");
    let resp = send_req(
        &app,
        Request::builder()
            .method(Method::POST)
            .uri(LOGOUT_ROUTE)
            .header(header::COOKIE, cookie)
            .body(Body::empty())
            .expect("request"),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::SEE_OTHER);
    assert_eq!(
        resp.headers()
            .get(header::LOCATION)
            .and_then(|v| v.to_str().ok()),
        Some("/login?logged_out=1")
    );
}

#[tokio::test]
async fn csrf_middleware_rejects_cross_site_posts() {
    let app = test_app(MockGatewayApi::new(true));
    let cookie = login_cookie(&app).await;

    let resp = send_req(
        &app,
        Request::builder()
            .method(Method::POST)
            .uri(LOGOUT_ROUTE)
            .header(header::COOKIE, &cookie)
            .header("sec-fetch-site", "cross-site")
            .body(Body::empty())
            .expect("request"),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);
}

#[test]
fn allowed_setup_routes_include_new_gateway_assets_and_block_app_routes() {
    assert!(is_allowed_setup_route("/"));
    assert!(is_allowed_setup_route("/login"));
    assert!(is_allowed_setup_route(GATEWAY_CSS_ROUTE));
    assert!(is_allowed_setup_route(GATEWAY_JS_ROUTE));
    assert!(is_allowed_setup_route(GATEWAY_ICON_ROUTE));
    assert!(is_allowed_setup_route(CREATE_WALLET_ROUTE));
    assert!(is_allowed_setup_route(RECOVER_WALLET_ROUTE));

    assert!(!is_allowed_setup_route(FEDERATIONS_VIEW_ROUTE));
    assert!(!is_allowed_setup_route(EXPORT_INVITE_CODES_ROUTE));
    assert!(!is_allowed_setup_route(HEALTH_FRAGMENT_ROUTE));
}

#[tokio::test]
async fn gateway_static_assets_are_served() {
    let app = test_app(MockGatewayApi::new(false));

    let css = send_req(
        &app,
        Request::get(GATEWAY_CSS_ROUTE)
            .body(Body::empty())
            .expect("req"),
    )
    .await;
    assert_eq!(css.status(), StatusCode::OK);
    assert!(body_string(css).await.contains("[data-theme=\"dark\"]"));

    let js = send_req(
        &app,
        Request::get(GATEWAY_JS_ROUTE)
            .body(Body::empty())
            .expect("req"),
    )
    .await;
    assert_eq!(js.status(), StatusCode::OK);
    assert!(body_string(js).await.contains("htmx:responseError"));

    let icon = send_req(
        &app,
        Request::get(GATEWAY_ICON_ROUTE)
            .body(Body::empty())
            .expect("req"),
    )
    .await;
    assert_eq!(icon.status(), StatusCode::OK);
    assert_eq!(
        icon.headers()
            .get(header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok()),
        Some("image/png")
    );
}

#[tokio::test]
async fn unconfigured_gateway_renders_setup_and_preserves_recovery_words_on_error() {
    let api = MockGatewayApi::new(false);
    let app = test_app(api.clone());
    let cookie = login_cookie(&app).await;

    // Visiting / when unconfigured shows setup chooser
    let resp = send_req(
        &app,
        Request::get("/")
            .header(header::COOKIE, &cookie)
            .body(Body::empty())
            .expect("req"),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    let body = body_string(resp).await;
    assert!(body.contains("Create New Wallet"));
    assert!(body.contains("Recover Existing Wallet"));

    // Submitting invalid BIP39 words renders inline field errors AND keeps all
    // entered words
    let form_body = [
        "word1=abandon",
        "word2=notarealword",
        "word3=abandon",
        "word4=abandon",
        "word5=abandon",
        "word6=abandon",
        "word7=abandon",
        "word8=abandon",
        "word9=abandon",
        "word10=abandon",
        "word11=abandon",
        "word12=about",
    ]
    .join("&");

    let resp = send_req(
        &app,
        Request::builder()
            .method(Method::POST)
            .uri(RECOVER_WALLET_ROUTE)
            .header(header::COOKIE, &cookie)
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .body(Body::from(form_body))
            .expect("req"),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    let body = body_string(resp).await;
    assert!(body.contains("not in the English BIP39 wordlist"));
    assert!(
        body.contains("value=\"notarealword\""),
        "entered word must be preserved"
    );
    assert!(
        body.contains("value=\"about\""),
        "other entered words must be preserved"
    );
    assert!(api.state.lock().expect("lock").last_set_mnemonic.is_none());

    // Submitting valid English BIP39 words where backend rejects checksum preserves
    // words and shows error card
    api.state.lock().expect("lock").set_mnemonic_error =
        Some("Invalid mnemonic checksum".to_owned());
    let valid_words_form = (1..=12)
        .map(|i| {
            let w = if i == 12 { "about" } else { "abandon" };
            format!("word{i}={w}")
        })
        .collect::<Vec<_>>()
        .join("&");

    let resp = send_req(
        &app,
        Request::builder()
            .method(Method::POST)
            .uri(RECOVER_WALLET_ROUTE)
            .header(header::COOKIE, &cookie)
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .body(Body::from(valid_words_form.clone()))
            .expect("req"),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    let body = body_string(resp).await;
    assert!(body.contains("Invalid mnemonic checksum"));
    assert!(body.contains("value=\"about\""));

    // Clearing error allows recovery to succeed and redirect to /
    api.state.lock().expect("lock").set_mnemonic_error = None;
    let resp = send_req(
        &app,
        Request::builder()
            .method(Method::POST)
            .uri(RECOVER_WALLET_ROUTE)
            .header(header::COOKIE, &cookie)
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .body(Body::from(valid_words_form))
            .expect("req"),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::SEE_OTHER);
    assert!(api.state.lock().expect("lock").configured);
}

#[tokio::test]
async fn overview_surfaces_treasury_spendable_onchain_version_hash_and_partial_htmx_nav() {
    let api = MockGatewayApi::new(true);
    api.set_receive_disabled(true);
    let app = test_app(api.clone());
    let cookie = login_cookie(&app).await;

    // Full page load of Overview
    let resp = send_req(
        &app,
        Request::get("/")
            .header(header::COOKIE, &cookie)
            .body(Body::empty())
            .expect("req"),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    let body = body_string(resp).await;
    assert!(body.contains("Total Treasury Balance"));
    assert!(body.contains("Spendable:"));
    assert!(body.contains("850,000 sats"));
    assert!(body.contains("abcdef1"), "short version hash in footer");
    assert!(body.contains("Test Federation"));
    assert!(body.contains("Receives disabled"));
    assert!(body.contains("data-theme-toggle"));
    assert!(body.contains("data-diag-open"));
    assert!(body.contains(GATEWAY_ICON_ROUTE));
    assert!(
        !body.contains("/ui/connectivity-check"),
        "legacy unmounted connectivity widget must not appear"
    );

    // Partial HTMX navigation into #app-main returns fragment + OOB swaps (no
    // DOCTYPE)
    let resp = send_req(
        &app,
        Request::get(FEDERATIONS_VIEW_ROUTE)
            .header(header::COOKIE, &cookie)
            .header("hx-request", "true")
            .header("hx-target", "app-main")
            .body(Body::empty())
            .expect("req"),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    let body = body_string(resp).await;
    assert!(!body.contains("<!DOCTYPE html>"));
    assert!(body.contains("hx-swap-oob=\"true\""));

    // Live health polling endpoint works
    let resp = send_req(
        &app,
        Request::get(HEALTH_FRAGMENT_ROUTE)
            .header(header::COOKIE, &cookie)
            .body(Body::empty())
            .expect("req"),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    let body = body_string(resp).await;
    assert!(body.contains("Running"));
    assert!(body.contains("#891420"));
    // app.js relies on this to log Lightning outages in Diagnostics
    assert!(body.contains("data-gateway-state=\"Running\""));

    // When balances fail, Overview still renders federation ecash + structured
    // error card
    api.state.lock().expect("lock").balances = Err("LND RPC unreachable".to_owned());
    let resp = send_req(
        &app,
        Request::get("/")
            .header(header::COOKIE, &cookie)
            .body(Body::empty())
            .expect("req"),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    let body = body_string(resp).await;
    assert!(body.contains("LND RPC unreachable"));
    assert!(body.contains("Copy Diagnostic"));
    assert!(body.contains("Test Federation"));
}

#[tokio::test]
async fn overview_shows_registration_urls_for_federations() {
    let api = MockGatewayApi::new(true);
    let iroh_url = format!("iroh://{}", "ab".repeat(32));
    {
        let mut state = api.state.lock().expect("lock");
        let registrations = &mut state.gateway_info.registrations;
        let (_, pubkey) = registrations[&RegisteredProtocol::Http];
        registrations.insert(
            RegisteredProtocol::Iroh,
            (SafeUrl::parse(&iroh_url).expect("valid url"), pubkey),
        );
    }
    let app = test_app(api.clone());
    let cookie = login_cookie(&app).await;
    let overview_req = || {
        Request::get("/")
            .header(header::COOKIE, &cookie)
            .body(Body::empty())
            .expect("req")
    };

    let body = body_string(send_req(&app, overview_req()).await).await;
    assert!(body.contains("Register This Gateway with a Federation"));
    assert!(body.contains("data-copy=\"https://gw.example.org/\""));
    assert!(body.contains(&format!("data-copy=\"{iroh_url}\"")));

    api.state
        .lock()
        .expect("lock")
        .gateway_info
        .registrations
        .clear();
    let body = body_string(send_req(&app, overview_req()).await).await;
    assert!(body.contains("No gateway URL available"));
    assert!(!body.contains("Copy URL"));
}
