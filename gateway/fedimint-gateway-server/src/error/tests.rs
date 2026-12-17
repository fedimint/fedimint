use axum::body::to_bytes;
use axum::response::IntoResponse as _;
use reqwest::StatusCode;

use super::{AdminGatewayError, PublicGatewayError};

#[tokio::test]
async fn client_creation_error_includes_inner_cause() {
    let error = AdminGatewayError::ClientCreationError(anyhow::anyhow!(
        "Federation has already been registered"
    ));
    let displayed = error.to_string();
    assert!(
        displayed.contains("Failed to create a federation client"),
        "missing outer message: {displayed}"
    );
    assert!(
        displayed.contains("Federation has already been registered"),
        "missing inner cause: {displayed}"
    );

    let response = error.into_response();
    assert_eq!(response.status(), StatusCode::INTERNAL_SERVER_ERROR);
    let body = String::from_utf8(
        to_bytes(response.into_body(), usize::MAX)
            .await
            .expect("response body reads")
            .to_vec(),
    )
    .expect("valid utf8 body");
    assert!(
        body.contains("Federation has already been registered"),
        "response body missing inner cause: {body}"
    );
}

#[tokio::test]
async fn client_creation_error_includes_the_whole_cause_chain() {
    let error = AdminGatewayError::ClientCreationError(anyhow::anyhow!("root").context("outer"));

    let body = to_bytes(error.into_response().into_body(), usize::MAX)
        .await
        .expect("response body reads");
    let body = std::str::from_utf8(&body).expect("valid utf8 body");
    assert!(body.contains("outer"), "missing outer cause: {body}");
    assert!(body.contains("root"), "missing root cause: {body}");
}

#[tokio::test]
async fn invariant_errors_return_a_sanitized_internal_error() {
    let error =
        PublicGatewayError::Internal(anyhow::anyhow!("configured module did not initialize"));
    assert_eq!(
        error.response_message("Gateway internal error".to_owned(), true),
        "Gateway internal error",
        "debug mode must not expose invariant details"
    );
    let response = error.into_response();

    assert_eq!(response.status(), StatusCode::INTERNAL_SERVER_ERROR);
    assert_eq!(
        to_bytes(response.into_body(), usize::MAX)
            .await
            .expect("response body reads"),
        "Gateway internal error"
    );
}
