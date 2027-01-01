use std::sync::Arc;
use std::time::Duration;

use fedimint_core::task::timeout;
use fedimint_core::util::{FmtCompact as _, SafeUrl};
use fedimint_core::{apply, async_trait_maybe_send};
use futures::StreamExt as _;
use reqwest::{Method, StatusCode};
use serde_json::Value;

use crate::error::{ConnectorError, ServerError};
use crate::{
    Connectivity, DynGatewayConnection, DynGuaridianConnection, IConnection, IGatewayConnection,
    ServerResult,
};

/// The most of an error body to buffer, and how long to wait for it.
const MAX_ERROR_BODY_BYTES: usize = 4096;
const ERROR_BODY_READ_TIMEOUT: Duration = Duration::from_secs(5);

/// The most of an error body to show to the caller.
const MAX_ERROR_EXCERPT_CHARS: usize = 256;

/// Read a complete error body with both a byte limit and a total deadline.
async fn read_error_body(response: reqwest::Response) -> Option<Vec<u8>> {
    timeout(ERROR_BODY_READ_TIMEOUT, async {
        let mut body = Vec::new();
        let chunks = response.bytes_stream();
        futures::pin_mut!(chunks);
        while let Some(chunk) = chunks.next().await {
            let chunk = chunk.ok()?;
            if MAX_ERROR_BODY_BYTES - body.len() < chunk.len() {
                return None;
            }
            body.extend_from_slice(&chunk);
        }
        Some(body)
    })
    .await
    .ok()
    .flatten()
}

/// A printable, length-capped excerpt of a plain-text error body, or `None` if
/// it is JSON or has no text worth showing.
fn error_body_excerpt(body: &[u8]) -> Option<String> {
    if serde_json::from_slice::<Value>(body).is_ok() {
        return None;
    }
    let text = String::from_utf8_lossy(body).replace(char::is_control, " ");
    let text = text.trim();
    if text.is_empty() {
        return None;
    }
    let mut chars = text.chars();
    let mut excerpt: String = chars.by_ref().take(MAX_ERROR_EXCERPT_CHARS).collect();
    if chars.next().is_some() {
        excerpt.push_str("...");
    }
    Some(excerpt)
}

#[derive(Clone, Debug, Default)]
pub(crate) struct HttpConnector {
    client: Arc<reqwest::Client>,
}

#[async_trait::async_trait]
impl crate::Connector for HttpConnector {
    async fn connect_guardian(
        &self,
        _url: &SafeUrl,
        _api_secret: Option<&str>,
    ) -> ServerResult<DynGuaridianConnection> {
        Err(ServerError::InternalClientError(
            "Unsupported transport mechanism".to_string(),
        ))
    }

    async fn connect_gateway(&self, url: &SafeUrl) -> Result<DynGatewayConnection, ConnectorError> {
        let http_connection = HttpConnection {
            client: self.client.clone(),
            base_url: url.clone(),
        };

        Ok(IGatewayConnection::into_dyn(http_connection))
    }

    fn connectivity(&self, _url: &SafeUrl) -> Connectivity {
        Connectivity::Direct
    }
}

#[derive(Debug)]
pub(crate) struct HttpConnection {
    client: Arc<reqwest::Client>,
    base_url: SafeUrl,
}

#[apply(async_trait_maybe_send!)]
impl IConnection for HttpConnection {
    async fn await_disconnection(&self) {
        // `HttpConnection` is a stateless wrapper over a pooled `reqwest::Client`;
        // it never actually disconnects. Returning immediately would make the
        // `ConnectionPool` treat every request as a reconnection and impose its
        // reconnect backoff (a 500ms floor) before each one, so we pend forever.
        std::future::pending().await
    }

    fn is_connected(&self) -> bool {
        // `reqwest::Client` handles TCP/TLS connection pooling internally, so this
        // wrapper is always "connected" and safe to cache. Reporting `false` here
        // forced the `ConnectionPool` to reset the entry to a reconnecting state on
        // every request, penalizing each one with a 500ms reconnect-backoff sleep
        // even though the underlying connection was reused the whole time.
        true
    }
}

#[apply(async_trait_maybe_send!)]
impl IGatewayConnection for HttpConnection {
    async fn request(
        &self,
        password: Option<String>,
        method: Method,
        route: &str,
        payload: Option<Value>,
    ) -> ServerResult<Value> {
        let url = self.base_url.join(route).expect("Invalid base url");
        let mut builder = self.client.request(method, url.clone().to_unsafe());
        if let Some(password) = password.clone() {
            builder = builder.bearer_auth(password);
        }
        if let Some(payload) = payload {
            builder = builder.json(&payload);
        }

        let response = builder
            .send()
            .await
            .map_err(|e| ServerError::ServerError(e.fmt_compact().to_string()))?;

        match response.status() {
            StatusCode::OK => Ok(response
                .json::<Value>()
                .await
                .map_err(|e| ServerError::InvalidResponse(e.fmt_compact().to_string()))?),
            status => {
                let excerpt = read_error_body(response)
                    .await
                    .and_then(|body| error_body_excerpt(&body))
                    .map(|excerpt| format!(": {excerpt}"))
                    .unwrap_or_default();
                Err(ServerError::InvalidRequest(format!(
                    "HTTP request returned unexpected status: {status}{excerpt}"
                )))
            }
        }
    }
}

#[cfg(all(test, not(target_family = "wasm")))]
mod http_tests;
